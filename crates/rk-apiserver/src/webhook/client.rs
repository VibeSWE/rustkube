//! The pooled, strictly verified HTTPS client of admission and conversion
//! webhooks.
//!
//! Trust is **only** the configuration's `caBundle`:
//!
//! * no system / webpki roots, no "insecure skip verify" switch — rustls'
//!   standard WebPKI verification against the bundle alone, plus Go's one
//!   addition: a served certificate byte-equal to a bundle certificate is
//!   its own chain even when it is a CA (`openssl req -x509`), still checked
//!   for validity, name and server-auth usage
//!   ([`crate::server_trust::BundleVerifier`]);
//! * an empty bundle, a bundle with no certificate, a malformed PEM block,
//!   a non-`CERTIFICATE` PEM section or a certificate rustls refuses as a
//!   trust anchor fails the call closed ([`CallError::Trust`]) — a bundle is
//!   never partially trusted;
//! * the server name verified is `<service>.<namespace>.svc` for Service
//!   references and the URL host otherwise;
//! * the bundle is validated when a configuration is installed (`400`), and
//!   any text outside its PEM blocks is refused.
//!
//! Destinations are policed before any dial ([`check_destination`]):
//! loopback, link-local (including the `169.254.169.254` metadata
//! service and `fe80::/10`), unspecified and multicast addresses are
//! refused unless loopback is explicitly allowed for tests
//! ([`WebhookClient::new`]). A refused destination is a call error (the
//! webhook's `failurePolicy` decides); zero bytes are sent.
//!
//! Each [`rustls::ClientConfig`] is built once per distinct bundle (keyed by
//! its SHA-256, bounded cache) and HTTP/1.1 keep-alive connections are pooled
//! per `(address, server name, bundle)` (bounded). Redirects are refused, the
//! response body is bounded ([`MAX_RESPONSE_BYTES`]) and the whole exchange
//! (dial, TLS handshake, request, response) runs under the per-webhook
//! timeout.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};

/// Largest accepted webhook response body (upstream caps admission
/// responses at a few MiB).
pub const MAX_RESPONSE_BYTES: usize = 3 * 1024 * 1024;
/// Most distinct `caBundle`s whose TLS configuration is cached.
const MAX_TLS_CONFIGS: usize = 256;
/// Most pooled idle connections per endpoint.
const MAX_IDLE_PER_ENDPOINT: usize = 4;
/// Most endpoints with pooled idle connections.
const MAX_IDLE_ENDPOINTS: usize = 256;
/// Happy Eyeballs fallback delay between the primary and alternate address
/// families (matching Go `net/dial.go` `defaultFallbackDelay`).
const FALLBACK_DELAY: Duration = Duration::from_millis(300);
/// Minimum per-attempt timeout when serially dialing multiple addresses of the
/// same family (matching Go `net/dial.go` `partialDeadline`).
const SERIAL_MIN_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);
/// First per-try TCP connect timeout for one address; doubles after every
/// unanswered try ([`dial_redial`], F-134).
const CONNECT_TRY_TIMEOUT: Duration = Duration::from_secs(1);

enum Sender {
    H1(http1::SendRequest<Full<Bytes>>),
    H2(http2::SendRequest<Full<Bytes>>),
}

impl Sender {
    fn is_closed(&self) -> bool {
        match self {
            Self::H1(s) => s.is_closed(),
            Self::H2(s) => s.is_closed(),
        }
    }

    fn is_ready(&self) -> bool {
        match self {
            Self::H1(s) => s.is_ready(),
            Self::H2(s) => s.is_ready(),
        }
    }

    async fn ready(&mut self) -> Result<(), hyper::Error> {
        match self {
            Self::H1(s) => s.ready().await,
            Self::H2(s) => s.ready().await,
        }
    }

    fn is_h2(&self) -> bool {
        matches!(self, Self::H2(_))
    }

    async fn send_request(
        &mut self,
        req: http::Request<Full<Bytes>>,
    ) -> Result<http::Response<hyper::body::Incoming>, hyper::Error> {
        match self {
            Self::H1(s) => s.send_request(req).await,
            Self::H2(s) => s.send_request(req).await,
        }
    }
}

/// A failed webhook call. Both kinds are failures of the call (subject to
/// an admission webhook's `failurePolicy`); neither ever sends a byte to an
/// untrusted server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// The trust configuration is unusable (empty / malformed `caBundle`,
    /// invalid server name, `ExternalName` Service, client identity): the
    /// server is never contacted.
    Trust(String),
    /// Dial, TLS, HTTP or timeout failure, or a refused destination.
    Call(String),
}

impl core::fmt::Display for CallError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Trust(e) | Self::Call(e) => f.write_str(e),
        }
    }
}

/// Where one webhook call goes.
#[derive(Debug, Clone, Copy)]
pub struct Endpoint<'a> {
    /// Candidate resolved addresses to dial in order (must be non-empty).
    pub addrs: &'a [SocketAddr],
    /// Configured target port used for the HTTP `Host` header authority
    /// (preserved even when a dial override rewrites the dialed port).
    pub port: u16,
    /// The TLS server name (and `Host` hostname).
    pub server_name: &'a str,
    /// The request path (with leading `/`).
    pub path: &'a str,
    /// The PEM `caBundle`.
    pub ca_bundle: &'a [u8],
}

/// The API server's client certificate for webhook mTLS.
pub struct ClientIdentity {
    /// Leaf-first certificate chain.
    pub chain: Vec<CertificateDer<'static>>,
    /// The leaf's private key.
    pub key: PrivateKeyDer<'static>,
}

impl core::fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientIdentity")
            .field("chain", &self.chain.len())
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl Clone for ClientIdentity {
    fn clone(&self) -> Self {
        Self {
            chain: self.chain.clone(),
            key: self.key.clone_key(),
        }
    }
}

impl ClientIdentity {
    /// Parses and cryptographically validates a PEM-encoded client certificate
    /// chain and private key (PKCS#8, SEC1 EC, or PKCS#1 RSA) for webhook mTLS.
    ///
    /// # Errors
    /// Missing/malformed PEM blocks or a certificate/private-key mismatch.
    pub fn from_pem_bytes(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, String> {
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("parse webhook client certificate PEM: {e}"))?;
        if chain.is_empty() {
            return Err("webhook client certificate PEM contains no certificates".to_owned());
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|e| format!("parse webhook client private key PEM: {e}"))?;
        // Fail fast if the private key does not match the leaf certificate or
        // uses an unsupported algorithm.
        let _verified = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("webhook client TLS config: {e}"))?
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_client_auth_cert(chain.clone(), key.clone_key())
            .map_err(|e| format!("validate webhook client certificate/key pair: {e}"))?;
        Ok(Self { chain, key })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    addr: SocketAddr,
    server_name: String,
    bundle: [u8; 32],
}

/// Maximum idle duration before a pooled HTTP/1.1 webhook connection is
/// evicted on checkout or insertion sweep (90 s).
const IDLE_CONN_TTL: Duration = Duration::from_secs(90);

struct IdleSender {
    sender: Sender,
    last_used: std::time::Instant,
}

struct IdleH2 {
    sender: http2::SendRequest<Full<Bytes>>,
    last_used: std::time::Instant,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DialKey {
    addrs: Vec<SocketAddr>,
    server_name: String,
    bundle: [u8; 32],
}

/// The pooled webhook client (HTTP/2 multiplexed + HTTP/1.1 keep-alive).
pub struct WebhookClient {
    identity: Option<ClientIdentity>,
    allow_loopback: bool,
    configs: Mutex<HashMap<[u8; 32], Arc<rustls::ClientConfig>>>,
    idle: Mutex<HashMap<PoolKey, Vec<IdleSender>>>,
    idle_h2: Mutex<HashMap<PoolKey, IdleH2>>,
    /// Per-destination cold-dial singleflight semaphores so concurrent
    /// validating webhooks coalesce onto one multiplexed HTTP/2 handshake.
    dial_locks: Mutex<HashMap<DialKey, Arc<tokio::sync::Semaphore>>>,
    /// Endpoints recently observed negotiating HTTP/1.1 only; concurrent cold
    /// dials bypass singleflight serialization so H1 callers dial in parallel.
    known_h1: Mutex<HashMap<DialKey, std::time::Instant>>,
}

impl core::fmt::Debug for WebhookClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WebhookClient")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

#[cold]
#[inline(never)]
fn trust(msg: impl Into<String>) -> CallError {
    CallError::Trust(msg.into())
}

#[cold]
#[inline(never)]
fn call(msg: impl Into<String>) -> CallError {
    CallError::Call(msg.into())
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    let p = rustls::crypto::ring::default_provider();
    Arc::new(p)
}

/// Whether `bundle` holds nothing but whitespace-separated PEM blocks
/// (`-----BEGIN <label>-----` … `-----END <label>-----`).
fn only_pem_blocks(bundle: &[u8]) -> bool {
    let Ok(text) = core::str::from_utf8(bundle) else {
        return false;
    };
    let mut rest = text.trim_start();
    while !rest.is_empty() {
        let Some(after_begin) = rest.strip_prefix("-----BEGIN ") else {
            return false;
        };
        let Some((label, body)) = after_begin.split_once("-----") else {
            return false;
        };
        let end = format!("-----END {label}-----");
        let Some(pos) = body.find(&end) else {
            return false;
        };
        rest = body.get(pos + end.len()..).unwrap_or("").trim_start();
    }
    true
}

/// The trust anchors of a PEM `caBundle`, all or nothing.
///
/// # Errors
/// An empty bundle, a bundle without certificates, any malformed or
/// non-`CERTIFICATE` PEM section, text outside the PEM blocks, or a
/// certificate rustls refuses.
pub fn parse_ca_bundle(bundle: &[u8]) -> Result<rustls::RootCertStore, String> {
    if bundle.iter().all(u8::is_ascii_whitespace) {
        return Err(
            "caBundle is empty: refusing to call the webhook without pinned roots".to_owned(),
        );
    }
    if !only_pem_blocks(bundle) {
        return Err("caBundle contains data outside of its PEM blocks".to_owned());
    }
    let sections = bundle.windows(11).filter(|w| *w == b"-----BEGIN ").count();
    let mut store = rustls::RootCertStore::empty();
    let mut certs = 0usize;
    for c in CertificateDer::pem_slice_iter(bundle) {
        let c = c.map_err(|e| format!("caBundle contains an invalid PEM block: {e}"))?;
        store
            .add(c)
            .map_err(|e| format!("caBundle contains an invalid certificate: {e}"))?;
        certs += 1;
    }
    if certs == 0 {
        return Err("caBundle contains no PEM certificate".to_owned());
    }
    if sections != certs {
        return Err("caBundle contains non-certificate PEM sections".to_owned());
    }
    Ok(store)
}

/// The webhook destination policy: loopback (unless `allow_loopback`),
/// link-local (`169.254.0.0/16` — the cloud metadata service — and
/// `fe80::/10`), unspecified, broadcast and multicast addresses are never
/// dialed. IPv4-mapped IPv6 addresses are judged as IPv4.
///
/// # Errors
/// The refusal.
pub fn check_destination(ip: IpAddr, allow_loopback: bool) -> Result<(), CallError> {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    };
    let why = match ip {
        IpAddr::V4(v4) if v4.is_loopback() => (!allow_loopback).then_some("loopback"),
        IpAddr::V4(v4) if v4.is_link_local() => Some("link-local (metadata)"),
        IpAddr::V4(v4) if v4.is_unspecified() => Some("unspecified"),
        IpAddr::V4(v4) if v4.is_broadcast() => Some("broadcast"),
        IpAddr::V4(v4) if v4.is_multicast() => Some("multicast"),
        IpAddr::V6(v6) if v6.is_loopback() => (!allow_loopback).then_some("loopback"),
        IpAddr::V6(v6) if v6.is_unspecified() => Some("unspecified"),
        IpAddr::V6(v6) if v6.is_multicast() => Some("multicast"),
        IpAddr::V6(v6) if v6.segments().first().is_some_and(|s| s & 0xffc0 == 0xfe80) => {
            Some("link-local")
        }
        IpAddr::V4(_) | IpAddr::V6(_) => None,
    };
    match why {
        None => Ok(()),
        Some(why) => Err(call(format!(
            "webhook destination {ip} is not allowed ({why} address)"
        ))),
    }
}

/// The request URL Go's `rest.Client` reports in a transport error
/// (`https://` + `net.JoinHostPort(serverName, port)` + path, the path
/// carrying any `?timeout=` query): the port is always explicit.
#[must_use]
pub fn request_url(server_name: &str, port: u16, path: &str) -> String {
    let bare = server_name.trim_matches(['[', ']']);
    if bare.contains(':') {
        format!("https://[{bare}]:{port}{path}")
    } else {
        format!("https://{bare}:{port}{path}")
    }
}

/// A transport failure in Go's `*url.Error` form, `Post "<url>": <reason>`
/// (what upstream wraps as `failed to call webhook: %w`).
#[cold]
#[inline(never)]
fn post_failed(ep: &Endpoint<'_>, reason: impl core::fmt::Display) -> CallError {
    call(format!(
        "Post {:?}: {reason}",
        request_url(ep.server_name, ep.port, ep.path)
    ))
}

fn host_header(server_name: &str, port: u16) -> String {
    let bare = server_name.trim_matches(['[', ']']);
    let is_v6 = bare.contains(':');
    match (is_v6, port == 443) {
        (true, true) => format!("[{bare}]"),
        (true, false) => format!("[{bare}]:{port}"),
        (false, true) => server_name.to_owned(),
        (false, false) => format!("{server_name}:{port}"),
    }
}

fn bundle_digest(bundle: &[u8]) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, bundle);
    let mut out = [0u8; 32];
    for (o, b) in out.iter_mut().zip(d.as_ref()) {
        *o = *b;
    }
    out
}

#[derive(Debug)]
enum DialErr {
    Error(CallError),
    DeadlineExceeded,
}

impl DialErr {
    fn into_call_error(self) -> CallError {
        match self {
            Self::Error(e) => e,
            Self::DeadlineExceeded => call("context deadline exceeded"),
        }
    }
}

/// Computes the per-attempt deadline for serial dialing across
/// `addrs_remaining` addresses within `deadline` (matching Go `net/dial.go`
/// `partialDeadline`).
fn partial_deadline(
    now: tokio::time::Instant,
    deadline: tokio::time::Instant,
    addrs_remaining: usize,
) -> tokio::time::Instant {
    if addrs_remaining <= 1 {
        return deadline;
    }
    let remaining = deadline.saturating_duration_since(now);
    let div = u32::try_from(addrs_remaining).unwrap_or(u32::MAX);
    let mut attempt = remaining / div;
    if attempt < SERIAL_MIN_ATTEMPT_TIMEOUT {
        attempt = remaining.min(SERIAL_MIN_ATTEMPT_TIMEOUT);
    }
    now.checked_add(attempt).unwrap_or(deadline).min(deadline)
}

/// Dials `addr` until `attempt_dl`, abandoning a connect that has had no
/// answer within the current per-try timeout ([`CONNECT_TRY_TIMEOUT`],
/// doubling per try) and redialing on a FRESH socket (F-134).
///
/// A webhook Service is dialed at its ClusterIP. Right after the Service is
/// created, the node proxy may not have programmed its DNAT yet, so the first
/// SYN leaves untranslated and is black-holed. Its conntrack entry then pins
/// every retransmission of that socket to the untranslated path, so a single
/// connect would hang until the whole webhook deadline (30 s for conversion).
/// A fresh socket has a new source port, a new conntrack entry and therefore a
/// fresh DNAT decision. Only the connect stage is retried (no request byte has
/// been sent), so this is safe for non-idempotent admission calls too. An
/// immediate error (refused, unreachable) is returned at once, as Go's dialer
/// does; only an unanswered connect is redialed.
///
/// Returns `None` once `attempt_dl` passes without a connection.
async fn dial_redial<T, F, Fut>(
    addr: SocketAddr,
    attempt_dl: tokio::time::Instant,
    dial: &F,
) -> Option<std::io::Result<T>>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: core::future::Future<Output = std::io::Result<T>>,
{
    let mut per_try = CONNECT_TRY_TIMEOUT;
    loop {
        let now = tokio::time::Instant::now();
        if now >= attempt_dl {
            return None;
        }
        let try_dl = now
            .checked_add(per_try)
            .map_or(attempt_dl, |t| t.min(attempt_dl));
        if let Ok(res) = tokio::time::timeout_at(try_dl, dial(addr)).await {
            return Some(res);
        }
        per_try = per_try.saturating_mul(2);
    }
}

/// Dials `addrs` sequentially within `deadline`, retaining the first dial
/// error unless the shared `deadline` expires. Each address is redialed on a
/// fresh socket while its connects go unanswered ([`dial_redial`]).
async fn dial_serial_with<T, F, Fut>(
    addrs: &[SocketAddr],
    deadline: Option<tokio::time::Instant>,
    dial: &F,
) -> Result<(SocketAddr, T), DialErr>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: core::future::Future<Output = std::io::Result<T>>,
{
    let mut first_err: Option<CallError> = None;
    for (idx, &addr) in addrs.iter().enumerate() {
        let attempt = match deadline {
            Some(dl) => {
                let now = tokio::time::Instant::now();
                if now >= dl {
                    return Err(DialErr::DeadlineExceeded);
                }
                let attempt_dl = partial_deadline(now, dl, addrs.len().saturating_sub(idx));
                match dial_redial(addr, attempt_dl, dial).await {
                    Some(Ok(conn)) => return Ok((addr, conn)),
                    Some(Err(e)) => call(format!("dial tcp {addr}: {e}")),
                    None => {
                        if attempt_dl >= dl || tokio::time::Instant::now() >= dl {
                            return Err(DialErr::DeadlineExceeded);
                        }
                        call(format!("dial tcp {addr}: i/o timeout"))
                    }
                }
            }
            None => match dial(addr).await {
                Ok(conn) => return Ok((addr, conn)),
                Err(e) => call(format!("dial tcp {addr}: {e}")),
            },
        };
        if first_err.is_none() {
            first_err = Some(attempt);
        }
    }
    Err(DialErr::Error(first_err.unwrap_or_else(|| {
        call("webhook endpoint has no destination addresses")
    })))
}

/// Races `primaries` and `fallbacks` following RFC 6555 / Go `net/dial.go`
/// `dialParallel`:
///
/// * `primaries` (same IP family as `addrs[0]`) starts immediately and is never
///   cancelled early by fallback startup or failure;
/// * `fallbacks` (opposite IP family) starts after `fallback_delay`, or
///   immediately if `primaries` fails earlier;
/// * whichever racer connects first wins and drops the other cleanly;
/// * when all attempts fail before `deadline`, the primary racer's first error
///   is returned; if `deadline` expires, `context deadline exceeded` is
///   returned.
async fn connect_tcp_with<T, F, Fut>(
    addrs: &[SocketAddr],
    deadline: Option<tokio::time::Instant>,
    fallback_delay: Duration,
    dial: F,
) -> Result<(SocketAddr, T), CallError>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: core::future::Future<Output = std::io::Result<T>>,
{
    let Some(&first) = addrs.first() else {
        return Err(call("webhook endpoint has no destination addresses"));
    };
    let primary_is_v6 = first.is_ipv6();
    if addrs.iter().all(|a| a.is_ipv6() == primary_is_v6) {
        return dial_serial_with(addrs, deadline, &dial)
            .await
            .map_err(DialErr::into_call_error);
    }
    let mut primaries = Vec::with_capacity(addrs.len());
    let mut fallbacks = Vec::with_capacity(addrs.len());
    for &addr in addrs {
        if addr.is_ipv6() == primary_is_v6 {
            primaries.push(addr);
        } else {
            fallbacks.push(addr);
        }
    }

    let primary_fut = dial_serial_with(&primaries, deadline, &dial);
    tokio::pin!(primary_fut);

    // Phase 1: primary dials alone for up to `fallback_delay`.
    let delay = tokio::time::sleep(fallback_delay);
    tokio::pin!(delay);
    tokio::select! {
        biased;
        res = &mut primary_fut => {
            match res {
                Ok(conn) => return Ok(conn),
                Err(DialErr::DeadlineExceeded) => return Err(call("context deadline exceeded")),
                Err(DialErr::Error(primary_err)) => {
                    return match dial_serial_with(&fallbacks, deadline, &dial).await {
                        Ok(conn) => Ok(conn),
                        Err(DialErr::DeadlineExceeded) => Err(call("context deadline exceeded")),
                        Err(DialErr::Error(_fallback_err)) => Err(primary_err),
                    };
                }
            }
        }
        () = &mut delay => {}
    }

    // Phase 2: race remaining primary alongside fallbacks up to `deadline`.
    let fallback_fut = dial_serial_with(&fallbacks, deadline, &dial);
    tokio::pin!(fallback_fut);
    let mut primary_err: Option<DialErr> = None;
    let mut fallback_err: Option<DialErr> = None;
    let mut primary_done = false;
    let mut fallback_done = false;
    while !primary_done || !fallback_done {
        tokio::select! {
            biased;
            res = &mut primary_fut, if !primary_done => {
                primary_done = true;
                match res {
                    Ok(conn) => return Ok(conn),
                    Err(e) => primary_err = Some(e),
                }
            }
            res = &mut fallback_fut, if !fallback_done => {
                fallback_done = true;
                match res {
                    Ok(conn) => return Ok(conn),
                    Err(e) => fallback_err = Some(e),
                }
            }
        }
    }

    match (primary_err, fallback_err) {
        (Some(DialErr::DeadlineExceeded), _) | (_, Some(DialErr::DeadlineExceeded)) => {
            Err(call("context deadline exceeded"))
        }
        (Some(DialErr::Error(e)), _) | (None, Some(DialErr::Error(e))) => Err(e),
        (None, None) => Err(call("webhook endpoint has no destination addresses")),
    }
}

impl WebhookClient {
    /// A client presenting `identity` (if any) to webhooks; loopback
    /// destinations are refused unless `allow_loopback` (tests only).
    #[must_use]
    pub fn new(identity: Option<ClientIdentity>, allow_loopback: bool) -> Self {
        Self {
            identity,
            allow_loopback,
            configs: Mutex::new(HashMap::new()),
            idle: Mutex::new(HashMap::new()),
            idle_h2: Mutex::new(HashMap::new()),
            dial_locks: Mutex::new(HashMap::new()),
            known_h1: Mutex::new(HashMap::new()),
        }
    }

    /// Whether loopback destinations are allowed (tests only).
    #[must_use]
    pub const fn allows_loopback(&self) -> bool {
        self.allow_loopback
    }

    /// Number of cached TLS configurations (one per distinct `caBundle`).
    #[must_use]
    pub fn cached_configs(&self) -> usize {
        self.configs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// The (cached) TLS configuration of `bundle`.
    ///
    /// # Errors
    /// [`CallError::Trust`] for an unusable bundle or client identity.
    pub fn tls_config(
        &self,
        bundle: &[u8],
    ) -> Result<(Arc<rustls::ClientConfig>, [u8; 32]), CallError> {
        let digest = bundle_digest(bundle);
        if let Some(c) = self
            .configs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&digest)
        {
            return Ok((Arc::clone(c), digest));
        }
        // All or nothing: every PEM block is a trust anchor, or the call
        // fails closed.
        parse_ca_bundle(bundle).map_err(trust)?;
        let certs = CertificateDer::pem_slice_iter(bundle)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| trust(format!("caBundle contains an invalid PEM block: {e}")))?;
        let verifier =
            crate::server_trust::BundleVerifier::new(certs, provider()).map_err(trust)?;
        let builder = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| trust(format!("webhook tls: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(verifier);
        let mut cfg = match &self.identity {
            None => builder.with_no_client_auth(),
            Some(id) => builder
                .with_client_auth_cert(id.chain.clone(), id.key.clone_key())
                .map_err(|e| trust(format!("webhook client certificate: {e}")))?,
        };
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let cfg = Arc::new(cfg);
        let mut map = self.configs.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() >= MAX_TLS_CONFIGS {
            map.clear();
        }
        map.insert(digest, Arc::clone(&cfg));
        Ok((cfg, digest))
    }

    fn take_idle_h2_any(
        &self,
        addrs: &[SocketAddr],
        key: &mut PoolKey,
    ) -> Option<http2::SendRequest<Full<Bytes>>> {
        let now = std::time::Instant::now();
        let mut h2 = self.idle_h2.lock().unwrap_or_else(PoisonError::into_inner);
        for &addr in addrs {
            key.addr = addr;
            let Some(entry) = h2.get_mut(key) else {
                continue;
            };
            if !entry.sender.is_closed()
                && now.saturating_duration_since(entry.last_used) <= IDLE_CONN_TTL
            {
                entry.last_used = now;
                return Some(entry.sender.clone());
            }
            h2.remove(key);
        }
        None
    }

    fn put_idle_h2(&self, key: PoolKey, s: http2::SendRequest<Full<Bytes>>) {
        if s.is_closed() {
            return;
        }
        let now = std::time::Instant::now();
        let mut h2 = self.idle_h2.lock().unwrap_or_else(PoisonError::into_inner);
        h2.retain(|_, e| {
            !e.sender.is_closed() && now.saturating_duration_since(e.last_used) <= IDLE_CONN_TTL
        });
        if h2.len() >= MAX_IDLE_ENDPOINTS && !h2.contains_key(&key) {
            h2.clear();
        }
        h2.insert(
            key,
            IdleH2 {
                sender: s,
                last_used: now,
            },
        );
    }

    fn take_idle_any(&self, addrs: &[SocketAddr], key: &mut PoolKey) -> Option<Sender> {
        if let Some(h2) = self.take_idle_h2_any(addrs, key) {
            return Some(Sender::H2(h2));
        }
        let now = std::time::Instant::now();
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        for &addr in addrs {
            key.addr = addr;
            let Some(list) = idle.get_mut(key) else {
                continue;
            };
            while let Some(entry) = list.pop() {
                if !entry.sender.is_closed()
                    && now.saturating_duration_since(entry.last_used) <= IDLE_CONN_TTL
                {
                    if list.is_empty() {
                        idle.remove(key);
                    }
                    return Some(entry.sender);
                }
            }
            idle.remove(key);
        }
        None
    }

    #[cfg(test)]
    fn has_idle(&self, addr: SocketAddr, server_name: &str, ca_bundle: &[u8]) -> bool {
        let now = std::time::Instant::now();
        let key = PoolKey {
            addr,
            server_name: server_name.to_owned(),
            bundle: bundle_digest(ca_bundle),
        };
        let has_h2 = self
            .idle_h2
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .is_some_and(|e| {
                !e.sender.is_closed() && now.saturating_duration_since(e.last_used) <= IDLE_CONN_TTL
            });
        if has_h2 {
            return true;
        }
        let idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        idle.get(&key).is_some_and(|list| {
            list.iter().any(|e| {
                !e.sender.is_closed() && now.saturating_duration_since(e.last_used) <= IDLE_CONN_TTL
            })
        })
    }

    fn put_idle(&self, key: PoolKey, s: Sender) {
        if s.is_closed() {
            return;
        }
        if let Sender::H2(h2) = s {
            self.put_idle_h2(key, h2);
            return;
        }
        let now = std::time::Instant::now();
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        idle.retain(|_, list| {
            list.retain(|e| {
                !e.sender.is_closed() && now.saturating_duration_since(e.last_used) <= IDLE_CONN_TTL
            });
            !list.is_empty()
        });
        if idle.len() >= MAX_IDLE_ENDPOINTS && !idle.contains_key(&key) {
            idle.clear();
        }
        let list = idle.entry(key).or_default();
        if list.len() < MAX_IDLE_PER_ENDPOINT {
            list.push(IdleSender {
                sender: s,
                last_used: now,
            });
        }
    }

    /// Dials candidate addresses using Happy Eyeballs (`dialParallel`) across
    /// primary and fallback IP families within `deadline`.
    async fn connect_tcp(
        addrs: &[SocketAddr],
        deadline: Option<tokio::time::Instant>,
    ) -> Result<(SocketAddr, tokio::net::TcpStream), CallError> {
        connect_tcp_with(addrs, deadline, FALLBACK_DELAY, |addr| {
            tokio::net::TcpStream::connect(addr)
        })
        .await
    }

    async fn connect(
        cfg: Arc<rustls::ClientConfig>,
        addrs: &[SocketAddr],
        name: ServerName<'static>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<(SocketAddr, Sender), CallError> {
        let (addr, tcp) = Self::connect_tcp(addrs, deadline).await?;
        let _nodelay = tcp.set_nodelay(true);
        let tls = tokio_rustls::TlsConnector::from(cfg)
            .connect(name, tcp)
            .await
            .map_err(|e| call(format!("tls: failed to verify certificate: {e}")))?;
        let negotiated_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
        if negotiated_h2 {
            let (sender, conn) = Box::pin(
                http2::Builder::new(TokioExecutor::new())
                    .timer(TokioTimer::new())
                    .max_send_buf_size(64 * 1024)
                    .initial_stream_window_size(1024 * 1024)
                    .initial_connection_window_size(2 * 1024 * 1024)
                    .keep_alive_interval(Some(Duration::from_secs(30)))
                    .keep_alive_timeout(Duration::from_secs(20))
                    .handshake::<_, Full<Bytes>>(TokioIo::new(tls)),
            )
            .await
            .map_err(|e| call(format!("http2 handshake: {e}")))?;
            tokio::spawn(async move {
                let _done = conn.await;
            });
            Ok((addr, Sender::H2(sender)))
        } else {
            let (sender, conn) = http1::Builder::new()
                .max_buf_size(64 * 1024)
                .handshake::<_, Full<Bytes>>(TokioIo::new(tls))
                .await
                .map_err(|e| call(format!("http handshake: {e}")))?;
            tokio::spawn(async move {
                let _done = conn.await;
            });
            Ok((addr, Sender::H1(sender)))
        }
    }

    fn make_dial_key(addrs: &[SocketAddr], key: &PoolKey) -> DialKey {
        let mut sorted = addrs.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        DialKey {
            addrs: sorted,
            server_name: key.server_name.clone(),
            bundle: key.bundle,
        }
    }

    fn is_known_h1(&self, dk: &DialKey) -> bool {
        let now = std::time::Instant::now();
        let mut map = self.known_h1.lock().unwrap_or_else(PoisonError::into_inner);
        match map.get(dk) {
            Some(&seen) if now.saturating_duration_since(seen) <= IDLE_CONN_TTL => true,
            Some(_) => {
                map.remove(dk);
                false
            }
            None => false,
        }
    }

    fn mark_protocol(&self, dk: DialKey, is_h2: bool) {
        let now = std::time::Instant::now();
        let mut map = self.known_h1.lock().unwrap_or_else(PoisonError::into_inner);
        if is_h2 {
            map.remove(&dk);
        } else {
            map.retain(|_, &mut seen| now.saturating_duration_since(seen) <= IDLE_CONN_TTL);
            if map.len() >= MAX_IDLE_ENDPOINTS && !map.contains_key(&dk) {
                map.clear();
            }
            map.insert(dk, now);
        }
    }

    fn dial_semaphore(&self, dk: &DialKey) -> Arc<tokio::sync::Semaphore> {
        if let Some(sem) = self
            .dial_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(dk)
            .cloned()
        {
            return sem;
        }
        let fresh = Arc::new(tokio::sync::Semaphore::new(1));
        let key_owned = dk.clone();
        let mut map = self
            .dial_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if map.len() >= MAX_IDLE_ENDPOINTS && !map.contains_key(&key_owned) {
            map.clear();
        }
        Arc::clone(map.entry(key_owned).or_insert(fresh))
    }

    /// Acquires a ready HTTP/2 or HTTP/1.1 sender from the pool or dials a
    /// fresh connection under `deadline`. If a reused pooled sender fails its
    /// pre-send `ready()` check (stale idle connection closed by the peer),
    /// dials a fresh connection once before sending any request bytes.
    async fn acquire_sender(
        &self,
        cfg: Arc<rustls::ClientConfig>,
        addrs: &[SocketAddr],
        name: ServerName<'static>,
        key: &mut PoolKey,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Sender, CallError> {
        if let Some(mut pooled) = self.take_idle_any(addrs, key) {
            if pooled.ready().await.is_ok() {
                return Ok(pooled);
            }
            if pooled.is_h2() {
                self.idle_h2
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(key);
            }
        }
        let dk = Self::make_dial_key(addrs, key);
        let permit = if self.is_known_h1(&dk) {
            None
        } else {
            let sem = self.dial_semaphore(&dk);
            let acquired = match deadline {
                Some(dl) => tokio::time::timeout_at(dl, sem.acquire_owned())
                    .await
                    .map_err(|_elapsed| call("webhook timed out waiting for connection dial"))?
                    .map_err(|_closed| call("webhook dial semaphore closed"))?,
                None => sem
                    .acquire_owned()
                    .await
                    .map_err(|_closed| call("webhook dial semaphore closed"))?,
            };
            if let Some(mut pooled) = self.take_idle_any(addrs, key) {
                if pooled.ready().await.is_ok() {
                    drop(acquired);
                    return Ok(pooled);
                }
                if pooled.is_h2() {
                    self.idle_h2
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(key);
                }
            }
            Some(acquired)
        };
        let connected = Self::connect(cfg, addrs, name, deadline).await;
        let (addr, mut fresh) = match connected {
            Ok(pair) => pair,
            Err(e) => {
                drop(permit);
                return Err(e);
            }
        };
        key.addr = addr;
        if let Err(e) = fresh.ready().await {
            drop(permit);
            return Err(call(format!("connection closed: {e}")));
        }
        let is_h2 = fresh.is_h2();
        if let Sender::H2(ref h2) = fresh {
            self.put_idle_h2(key.clone(), h2.clone());
        }
        self.mark_protocol(dk, is_h2);
        drop(permit);
        Ok(fresh)
    }

    /// POSTs `body` to `ep` within `timeout` (from now); returns the `2xx`
    /// response body. See [`Self::post_until`].
    ///
    /// # Errors
    /// As [`Self::post_until`].
    pub async fn post(
        &self,
        ep: &Endpoint<'_>,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<Vec<u8>, CallError> {
        let deadline = tokio::time::Instant::now().checked_add(timeout);
        self.post_before(ep, body, deadline).await
    }

    /// POSTs `body` to `ep` before the caller's absolute `deadline` — the
    /// SAME instant that already bounded the caller's address lookup, so
    /// destination checks, TLS setup, dial, handshake and the HTTP exchange
    /// never get a fresh budget; returns the `2xx` response body.
    ///
    /// # Errors
    /// [`CallError::Trust`] for an unusable trust configuration (checked
    /// before dialing), [`CallError::Call`] for a passed deadline, an empty
    /// address list, a refused destination ([`check_destination`], checked
    /// on every candidate before dialing) and everything else.
    pub async fn post_until(
        &self,
        ep: &Endpoint<'_>,
        body: Vec<u8>,
        deadline: tokio::time::Instant,
    ) -> Result<Vec<u8>, CallError> {
        self.post_before(ep, body, Some(deadline)).await
    }

    async fn post_before(
        &self,
        ep: &Endpoint<'_>,
        body: Vec<u8>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Vec<u8>, CallError> {
        if deadline.is_some_and(|dl| dl <= tokio::time::Instant::now()) {
            return Err(post_failed(ep, "context deadline exceeded"));
        }
        if ep.addrs.is_empty() {
            return Err(call("webhook endpoint has no destination addresses"));
        }
        for addr in ep.addrs {
            check_destination(addr.ip(), self.allow_loopback)?;
        }
        let (cfg, bundle) = self.tls_config(ep.ca_bundle)?;
        let name = ServerName::try_from(ep.server_name.to_owned()).map_err(|e| {
            trust(format!(
                "invalid webhook server name {:?}: {e}",
                ep.server_name
            ))
        })?;
        let fut = self.exchange(cfg, ep, name, bundle, Bytes::from(body), deadline);
        match deadline {
            Some(dl) => match tokio::time::timeout_at(dl, fut).await {
                Ok(r) => r,
                Err(_elapsed) => Err(post_failed(ep, "context deadline exceeded")),
            },
            None => fut.await,
        }
    }

    async fn exchange(
        &self,
        cfg: Arc<rustls::ClientConfig>,
        ep: &Endpoint<'_>,
        name: ServerName<'static>,
        bundle: [u8; 32],
        body: Bytes,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Vec<u8>, CallError> {
        let Some(&first_addr) = ep.addrs.first() else {
            return Err(call("webhook endpoint has no destination addresses"));
        };
        let mut key = PoolKey {
            addr: first_addr,
            server_name: ep.server_name.to_owned(),
            bundle,
        };
        let mut sender = self
            .acquire_sender(cfg, ep.addrs, name, &mut key, deadline)
            .await
            .map_err(|e| match e {
                CallError::Call(m) => post_failed(ep, m),
                t @ CallError::Trust(_) => t,
            })?;
        let host = host_header(ep.server_name, ep.port);
        let req = if sender.is_h2() {
            http::Request::post(format!("https://{host}{}", ep.path))
                .version(http::Version::HTTP_2)
                .header(http::header::CONTENT_TYPE, "application/json")
                .header(http::header::ACCEPT, "application/json")
                .body(Full::new(body))
                .map_err(|e| call(format!("invalid webhook request: {e}")))?
        } else {
            http::Request::post(ep.path)
                .header(http::header::HOST, host)
                .header(http::header::CONTENT_TYPE, "application/json")
                .header(http::header::ACCEPT, "application/json")
                .body(Full::new(body))
                .map_err(|e| call(format!("invalid webhook request: {e}")))?
        };
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| post_failed(ep, e))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(call(format!(
                "webhook responded with a redirect ({status}): redirects are not followed"
            )));
        }
        let declared = resp
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok());
        if declared.is_some_and(|n| n > MAX_RESPONSE_BYTES) {
            return Err(call(format!(
                "webhook response exceeds {MAX_RESPONSE_BYTES} bytes"
            )));
        }
        let collected = Limited::new(resp.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|e| call(format!("reading webhook response: {e}")))?
            .to_bytes();
        if !status.is_success() {
            // An early HTTP/1.1 error response can finish draining before the
            // server consumes our request body; only recycle H1 if already ready.
            if sender.is_h2() || sender.is_ready() {
                self.put_idle(key, sender);
            }
            let snippet: String = String::from_utf8_lossy(&collected)
                .chars()
                .take(256)
                .collect();
            return Err(call(format!(
                "the server responded with status {}: {snippet}",
                status.as_u16()
            )));
        }
        self.put_idle(key, sender);
        Ok(collected.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_url_is_go_join_host_port() {
        assert_eq!(
            request_url("hooks.webhooks.svc", 443, "/v?timeout=1s"),
            "https://hooks.webhooks.svc:443/v?timeout=1s"
        );
        assert_eq!(request_url("::1", 8443, "/"), "https://[::1]:8443/");
        assert_eq!(request_url("[::1]", 8443, "/"), "https://[::1]:8443/");
    }

    #[test]
    fn bundles_are_all_or_nothing() {
        assert!(parse_ca_bundle(b"").is_err());
        assert!(parse_ca_bundle(b"  \n").is_err());
        assert!(parse_ca_bundle(b"not pem at all").is_err());
        let bad = b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
        assert!(parse_ca_bundle(bad).is_err());
        let garbage_der = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        assert!(parse_ca_bundle(garbage_der).is_err());
        let key = b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        assert!(parse_ca_bundle(key).is_err());
    }

    #[test]
    fn text_outside_pem_blocks_is_refused() {
        assert!(only_pem_blocks(
            b"  -----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n\n"
        ));
        assert!(only_pem_blocks(
            b"-----BEGIN A-----\nx\n-----END A-----\n-----BEGIN B-----\ny\n-----END B-----"
        ));
        for bad in [
            &b"-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\ntrailing garbage"[..],
            b"leading -----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n",
            b"-----BEGIN CERTIFICATE-----\nAA\n",
            b"-----BEGIN CERTIFICATE-----\nAA\n-----END OTHER-----\n",
        ] {
            assert!(!only_pem_blocks(bad));
            let e = parse_ca_bundle(bad).unwrap_err();
            assert!(e.contains("outside of its PEM blocks"), "{e}");
        }
    }

    #[test]
    fn destination_policy() {
        let refused = [
            "127.0.0.1",
            "127.8.9.10",
            "::1",
            "169.254.169.254",
            "fe80::1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ];
        for ip in refused {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(check_destination(ip, false).is_err(), "{ip}");
        }
        for ip in ["127.0.0.1", "::1"] {
            assert!(check_destination(ip.parse().unwrap(), true).is_ok());
        }
        for ip in ["169.254.169.254", "fe80::1", "0.0.0.0"] {
            assert!(check_destination(ip.parse().unwrap(), true).is_err());
        }
        for ip in [
            "10.96.0.1",
            "192.168.1.2",
            "8.8.8.8",
            "2001:db8::1",
            "fd00::1",
        ] {
            assert!(
                check_destination(ip.parse().unwrap(), false).is_ok(),
                "{ip}"
            );
        }
    }

    #[test]
    fn invalid_bundles_fail_before_dialing() {
        let c = WebhookClient::new(None, false);
        assert!(matches!(c.tls_config(b""), Err(CallError::Trust(_))));
        assert_eq!(c.cached_configs(), 0);
    }

    #[test]
    fn host_header_formats_ipv4_ipv6_and_dns() {
        assert_eq!(host_header("localhost", 443), "localhost");
        assert_eq!(host_header("localhost", 8443), "localhost:8443");
        assert_eq!(host_header("127.0.0.1", 8443), "127.0.0.1:8443");
        assert_eq!(host_header("::1", 443), "[::1]");
        assert_eq!(host_header("::1", 8443), "[::1]:8443");
        assert_eq!(host_header("[::1]", 8443), "[::1]:8443");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn post_rejects_empty_and_disallowed_candidates_before_dialing() {
        use std::net::{Ipv4Addr, Ipv6Addr};

        let c_lo = WebhookClient::new(None, true);
        let empty = Endpoint {
            addrs: &[],
            port: 443,
            server_name: "localhost",
            path: "/hook",
            ca_bundle: b"",
        };
        let err = c_lo
            .post(&empty, Vec::new(), Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(err, CallError::Call(_)), "{err:?}");
        assert!(err.to_string().contains("no destination"), "{err}");

        let ok_lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 8443));
        let meta = SocketAddr::from((Ipv4Addr::new(169, 254, 169, 254), 443));
        let mixed = Endpoint {
            addrs: &[ok_lo, meta],
            port: 8443,
            server_name: "localhost",
            path: "/hook",
            ca_bundle: b"",
        };
        let err = c_lo
            .post(&mixed, Vec::new(), Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(err, CallError::Call(_)), "{err:?}");
        assert!(err.to_string().contains("is not allowed"), "{err}");

        let c_strict = WebhookClient::new(None, false);
        let pub_addr = SocketAddr::from((Ipv4Addr::new(10, 96, 0, 1), 443));
        let v6_lo = SocketAddr::from((Ipv6Addr::LOCALHOST, 8443));
        let mixed_strict = Endpoint {
            addrs: &[pub_addr, v6_lo],
            port: 443,
            server_name: "hooks.webhooks.svc",
            path: "/hook",
            ca_bundle: b"",
        };
        let err = c_strict
            .post(&mixed_strict, Vec::new(), Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(err, CallError::Call(_)), "{err:?}");
        assert!(err.to_string().contains("is not allowed"), "{err}");
        assert!(!c_lo.has_idle(ok_lo, "localhost", b""));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn happy_eyeballs_dial_parallel_semantics() {
        use std::io;
        use std::net::{Ipv4Addr, Ipv6Addr};
        use std::time::Instant;

        let primary = SocketAddr::from((Ipv6Addr::LOCALHOST, 8443));
        let fallback = SocketAddr::from((Ipv4Addr::LOCALHOST, 8443));
        let addrs = [primary, fallback];

        // 1. Delayed successful primary (450ms) + immediately refusing alternate
        //    family -> primary is NEVER cancelled by fallback startup or failure
        //    and succeeds within the 2s deadline.
        let dl = Some(tokio::time::Instant::now() + Duration::from_secs(2));
        let (addr, tag) = connect_tcp_with(&addrs, dl, FALLBACK_DELAY, move |a| async move {
            if a == primary {
                tokio::time::sleep(Duration::from_millis(450)).await;
                Ok("primary-ok")
            } else {
                Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "fallback refused",
                ))
            }
        })
        .await
        .unwrap();
        assert_eq!(addr, primary);
        assert_eq!(tag, "primary-ok");

        // 2. Stalled/hanging primary + fast successful alternate family ->
        //    alternate wins shortly after the 300ms fallback delay without
        //    waiting for the 2s deadline.
        let started = Instant::now();
        let dl = Some(tokio::time::Instant::now() + Duration::from_secs(2));
        let (addr, tag) = connect_tcp_with(&addrs, dl, FALLBACK_DELAY, move |a| async move {
            if a == primary {
                core::future::pending::<io::Result<&'static str>>().await
            } else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Ok("fallback-ok")
            }
        })
        .await
        .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(addr, fallback);
        assert_eq!(tag, "fallback-ok");
        assert!(
            elapsed >= Duration::from_millis(250),
            "fallback started too early: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "stalled primary delayed fallback past budget: {elapsed:?}"
        );

        // 3. Immediately refusing primary + fast alternate -> alternate starts
        //    immediately (does NOT wait for the 300ms fallback delay).
        let started = Instant::now();
        let dl = Some(tokio::time::Instant::now() + Duration::from_secs(2));
        let (addr, tag) = connect_tcp_with(&addrs, dl, FALLBACK_DELAY, move |a| async move {
            if a == primary {
                Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "primary refused",
                ))
            } else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Ok("fast-fallback")
            }
        })
        .await
        .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(addr, fallback);
        assert_eq!(tag, "fast-fallback");
        assert!(
            elapsed < Duration::from_millis(200),
            "fallback waited for fallback_delay after fast primary refusal: {elapsed:?}"
        );

        // 4a. All failing (primary fails before fallback delay) -> returns
        //     primary error.
        let dl = Some(tokio::time::Instant::now() + Duration::from_secs(2));
        let err = connect_tcp_with(&addrs, dl, FALLBACK_DELAY, move |a| async move {
            if a == primary {
                Err::<(), _>(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "primary-boom",
                ))
            } else {
                Err::<(), _>(io::Error::new(
                    io::ErrorKind::HostUnreachable,
                    "fallback-boom",
                ))
            }
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("primary-boom"), "{err}");

        // 4b. All failing in Phase 2 (fallback fails first at 300ms, primary
        //     fails later at 380ms) -> still returns primary error.
        let dl = Some(tokio::time::Instant::now() + Duration::from_secs(2));
        let err = connect_tcp_with(&addrs, dl, FALLBACK_DELAY, move |a| async move {
            if a == primary {
                tokio::time::sleep(Duration::from_millis(380)).await;
                Err::<(), _>(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "slow-primary-boom",
                ))
            } else {
                Err::<(), _>(io::Error::new(
                    io::ErrorKind::HostUnreachable,
                    "fast-fallback-boom",
                ))
            }
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("slow-primary-boom"), "{err}");
    }

    /// F-134: a webhook Service ClusterIP dialed before the node proxy has
    /// programmed its DNAT black-holes the first SYN, and conntrack pins that
    /// socket. The connect must be abandoned after the first per-try timeout
    /// and redialed on a fresh socket, not left hanging until the 30 s
    /// conversion deadline.
    #[tokio::test(flavor = "current_thread")]
    async fn blackholed_first_syn_redials_on_a_fresh_socket() {
        use std::io;
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Instant;

        let svc = SocketAddr::from((Ipv4Addr::new(10, 248, 0, 7), 9443));

        // 1. First SYN black-holed (pending forever), the fresh socket
        //    connects: success after ~one per-try timeout, two dials.
        let tries = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&tries);
        let started = Instant::now();
        let dl = Some(tokio::time::Instant::now() + Duration::from_secs(30));
        let (addr, tag) = connect_tcp_with(&[svc], dl, FALLBACK_DELAY, move |_a| {
            let n = counter.fetch_add(1, Ordering::SeqCst);
            async move {
                if n == 0 {
                    core::future::pending::<io::Result<&'static str>>().await
                } else {
                    Ok("fresh-socket")
                }
            }
        })
        .await
        .unwrap();
        let elapsed = started.elapsed();
        assert_eq!((addr, tag), (svc, "fresh-socket"));
        assert_eq!(tries.load(Ordering::SeqCst), 2);
        assert!(
            elapsed >= Duration::from_millis(900),
            "redialed before the first try timed out: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "black-holed first SYN pinned the connect: {elapsed:?}"
        );

        // 2. An immediate error (refused) is NOT redialed: one dial, prompt
        //    failure, the error is kept.
        let tries = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&tries);
        let started = Instant::now();
        let dl = Some(tokio::time::Instant::now() + Duration::from_secs(30));
        let err = connect_tcp_with(&[svc], dl, FALLBACK_DELAY, move |_a| {
            counter.fetch_add(1, Ordering::SeqCst);
            async move {
                Err::<(), _>(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "refused-once",
                ))
            }
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("refused-once"), "{err}");
        assert_eq!(tries.load(Ordering::SeqCst), 1);
        assert!(started.elapsed() < Duration::from_millis(500));

        // 3. Every SYN black-holed: redials (doubling per-try timeouts) until
        //    the caller's deadline, then fails as a deadline, never past it.
        let tries = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&tries);
        let started = Instant::now();
        let dl = Some(tokio::time::Instant::now() + Duration::from_millis(1500));
        let err = connect_tcp_with(&[svc], dl, FALLBACK_DELAY, move |_a| {
            counter.fetch_add(1, Ordering::SeqCst);
            core::future::pending::<io::Result<()>>()
        })
        .await
        .unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            err.to_string().contains("context deadline exceeded"),
            "{err}"
        );
        assert_eq!(
            tries.load(Ordering::SeqCst),
            2,
            "1 s try, then the 0.5 s rest"
        );
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn post_handles_duration_max_without_panicking() {
        use std::net::Ipv4Addr;

        use rk_authn::{CaBootstrapConfig, ClusterCa, SystemClock};

        // Bound, non-listening socket reserves the ephemeral port while
        // immediately rejecting TCP connects with ECONNREFUSED.
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .unwrap();
        let refusing = sock.local_addr().unwrap();

        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
        let client = WebhookClient::new(None, true);
        let addrs = [refusing];
        let ep = Endpoint {
            addrs: &addrs,
            port: 443,
            server_name: "localhost",
            path: "/hook",
            ca_bundle: ca.cert_pem().as_bytes(),
        };
        let err = client
            .post(&ep, b"{}".to_vec(), Duration::MAX)
            .await
            .unwrap_err();
        assert!(matches!(err, CallError::Call(_)), "{err:?}");
        assert!(err.to_string().contains("dial tcp"), "{err}");
        drop(sock);
    }

    async fn spawn_host_recording_tls_server(
        ca: &rk_authn::ClusterCa,
        dns_name: &str,
    ) -> (
        SocketAddr,
        Arc<core::sync::atomic::AtomicUsize>,
        Arc<Mutex<Vec<String>>>,
    ) {
        use core::sync::atomic::{AtomicUsize, Ordering};
        use std::net::Ipv4Addr;

        use rk_authn::{LeafCertSpec, SystemClock};
        use rustls_pki_types::PrivatePkcs8KeyDer;

        let serving = ca
            .sign_leaf(
                &LeafCertSpec::server(
                    "webhook",
                    vec![dns_name.to_owned()],
                    vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                ),
                &SystemClock,
            )
            .unwrap();
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(serving.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(serving.key_pkcs8_der.to_vec())),
            )
            .unwrap();
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let server_addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let seen_hosts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let conns_srv = Arc::clone(&connections);
        let hosts_srv = Arc::clone(&seen_hosts);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                conns_srv.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let hosts = Arc::clone(&hosts_srv);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let svc = hyper::service::service_fn(
                        move |req: hyper::Request<hyper::body::Incoming>| {
                            let hosts = Arc::clone(&hosts);
                            async move {
                                let host = req
                                    .headers()
                                    .get(http::header::HOST)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_owned();
                                hosts.lock().unwrap().push(host);
                                let path = req.uri().path().to_owned();
                                if path == "/early-reject" {
                                    // Reply without reading the request body, simulating an
                                    // early HTTP/1.1 413/400 rejection while upload is pending.
                                    return Ok::<_, core::convert::Infallible>(
                                        hyper::Response::builder()
                                            .status(413)
                                            .body(Full::new(Bytes::from_static(b"too large")))
                                            .unwrap(),
                                    );
                                }
                                let _body = req.into_body().collect().await.unwrap();
                                let (status, payload): (u16, &'static [u8]) = if path == "/fail" {
                                    (500, b"boom")
                                } else {
                                    (200, b"{\"ok\":true}")
                                };
                                Ok::<_, core::convert::Infallible>(
                                    hyper::Response::builder()
                                        .status(status)
                                        .body(Full::new(Bytes::from_static(payload)))
                                        .unwrap(),
                                )
                            }
                        },
                    );
                    let _done = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
        });
        (server_addr, connections, seen_hosts)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stale_pooled_sender_recovers_via_redial_and_preserves_configured_host() {
        use core::sync::atomic::Ordering;

        use rk_authn::{CaBootstrapConfig, ClusterCa, SystemClock};

        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
        let (server_addr, connections, seen_hosts) =
            spawn_host_recording_tls_server(&ca, "hooks.webhooks.svc").await;

        let ca_pem = ca.cert_pem().as_bytes();
        let client = WebhookClient::new(None, true);

        // Seed a pooled sender that reports `!is_closed()` when taken from the
        // pool, then fails pre-send `ready().await` when its peer closes.
        let (client_io, server_io) = tokio::io::duplex(64);
        let (mut stale_sender, stale_conn) = hyper::client::conn::http1::Builder::new()
            .handshake::<_, Full<Bytes>>(TokioIo::new(client_io))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _done = stale_conn.await;
        });
        // Put the sender into the busy state so `is_closed()` stays `false`
        // while `ready().await` yields until the peer closes the connection.
        let pending_req = stale_sender.send_request(
            http::Request::post("/stale")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        );
        let stale_key = PoolKey {
            addr: server_addr,
            server_name: "hooks.webhooks.svc".to_owned(),
            bundle: bundle_digest(ca_pem),
        };
        client.put_idle(stale_key, Sender::H1(stale_sender));
        assert!(client.has_idle(server_addr, "hooks.webhooks.svc", ca_pem));

        // Close the stale peer right after `post()` starts awaiting `ready()`.
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            drop(server_io);
        });

        // Endpoint targets configured Service port 443 even though dialed addr
        // is the ephemeral local test port `server_addr.port()`.
        let addrs = [server_addr];
        let ep = Endpoint {
            addrs: &addrs,
            port: 443,
            server_name: "hooks.webhooks.svc",
            path: "/admit",
            ca_bundle: ca_pem,
        };
        let resp = client
            .post(&ep, b"{}".to_vec(), Duration::from_secs(5))
            .await
            .unwrap();
        drop(pending_req);
        assert_eq!(resp, b"{\"ok\":true}");
        assert_eq!(connections.load(Ordering::SeqCst), 1);

        // Second call reuses the freshly pooled healthy connection.
        let resp2 = client
            .post(&ep, b"{}".to_vec(), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(resp2, b"{\"ok\":true}");
        assert_eq!(connections.load(Ordering::SeqCst), 1);

        // Configured Host authority (port 443 -> bare service DNS name, NOT
        // `hooks.webhooks.svc:<ephemeral_port>`) was sent on both requests.
        let hosts = seen_hosts.lock().unwrap().clone();
        assert_eq!(hosts, vec!["hooks.webhooks.svc", "hooks.webhooks.svc"]);

        // Non-443 configured port is formatted into Host even on the same dialed
        // socket address.
        let ep_8443 = Endpoint {
            addrs: &addrs,
            port: 8443,
            server_name: "hooks.webhooks.svc",
            path: "/admit",
            ca_bundle: ca_pem,
        };
        let resp3 = client
            .post(&ep_8443, b"{}".to_vec(), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(resp3, b"{\"ok\":true}");
        assert_eq!(connections.load(Ordering::SeqCst), 1);
        assert_eq!(
            seen_hosts.lock().unwrap().last().map(String::as_str),
            Some("hooks.webhooks.svc:8443")
        );

        // A drained non-2xx response returns an error while recycling the
        // healthy HTTP/1.1 keep-alive connection so the next call avoids redialing.
        let ep_fail = Endpoint {
            addrs: &addrs,
            port: 443,
            server_name: "hooks.webhooks.svc",
            path: "/fail",
            ca_bundle: ca_pem,
        };
        let err = client
            .post(&ep_fail, b"{}".to_vec(), Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("500"), "{err}");
        assert!(client.has_idle(server_addr, "hooks.webhooks.svc", ca_pem));
        let resp4 = client
            .post(&ep, b"{}".to_vec(), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(resp4, b"{\"ok\":true}");
        assert_eq!(connections.load(Ordering::SeqCst), 1);

        // An early HTTP/1.1 rejection that leaves a large request body unread
        // must not poison the idle pool for the next request.
        let ep_early = Endpoint {
            addrs: &addrs,
            port: 443,
            server_name: "hooks.webhooks.svc",
            path: "/early-reject",
            ca_bundle: ca_pem,
        };
        let err_early = client
            .post(&ep_early, vec![b'x'; 256 * 1024], Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(err_early.to_string().contains("413"), "{err_early}");
        let resp5 = client
            .post(&ep, b"{}".to_vec(), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(resp5, b"{\"ok\":true}");
    }
}
