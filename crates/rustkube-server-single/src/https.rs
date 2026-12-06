//! HTTPS (HTTP/2 + HTTP/1.1 + rustls mTLS) listeners for the main API server
//! (`--bind-addr`) and optional dedicated metrics listener (`--metrics-bind-addr`).
//!
//! Both listeners enforce the exact same [`Authenticator`] (X.509 mTLS, SA JWT,
//! bootstrap tokens, and optional `system:anonymous` fallback controlled by
//! `--anonymous-auth`), impersonation checks,
//! [`Authorizer`] (RBAC + node-scoped graph), `/readyz` `503` readiness gating,
//! RBAC-authoritative gating, and complete single-event request-outcome auditing.
//!
//! Requests for the group-version of a remote `APIService` are proxied to its
//! extension API server ([`ApiPipeline::proxy_aggregated`]: authorization,
//! verified mTLS with the front-proxy client certificate, `X-Remote-*`
//! identity headers) on the main listener, after authentication and before
//! any body is read.

use core::convert::Infallible;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant as StdInstant};

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderValue};
use http::{Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use rk_apiserver::node_proxy::ProxyRoute;
use rk_apiserver::rest::{WatchResponse, error_response, error_response_pretty};
use rk_apiserver::server::{
    BOOKMARK_INTERVAL, BodyError, DEFAULT_WATCH_TIMEOUT, DRAIN_TIMEOUT, MAX_BODY_BYTES,
    ResBody as ProxiedBody, TLS_HANDSHAKE_TIMEOUT, extract_authorization_header,
    next_bookmark_time, watch_deadline,
};
use rk_apiserver::{
    ApiError, ApiPipeline, Authenticator, Authorizer, AuthzAttributes, Credentials, Decision,
    ImpersonationRequest, NodeProxy, PreBodyDecision, RestReply, RestRequest, RestResponse,
    TlsConfig, WatchOut,
};
use rk_client_api::Identity;
use rk_metrics::{Format, MetricsEncoder, PROMETHEUS_CONTENT_TYPE};
use rk_store_api::{KvStore, Revision};
use rk_wire::{EventType, Method, WireFormat};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::audit::{AuditCompletion, AuditDecision, AuditSink, scope_audit_capture};
use crate::error::{ServerError, err_server};

const WATCH_BUFFER: usize = 64;

/// Response body: complete buffer, streamed watch frames, or a response relayed
/// from a node/proxied backend (`pods/log`, `*/proxy`, upgrade handshakes) or
/// an aggregated extension API server (its error is the upstream connection
/// failing mid-stream, which aborts the response).
#[derive(Debug)]
enum ResBody {
    Full(Option<Bytes>),
    Stream(mpsc::Receiver<Bytes>),
    Proxied(ProxiedBody),
}

impl Body for ResBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        match self.get_mut() {
            Self::Full(b) => Poll::Ready(b.take().map(|b| Ok(Frame::data(b)))),
            Self::Stream(rx) => rx.poll_recv(cx).map(|o| o.map(|b| Ok(Frame::data(b)))),
            Self::Proxied(b) => Pin::new(b).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full(b) => b.is_none(),
            Self::Stream(_) => false,
            Self::Proxied(b) => b.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(Some(b)) => SizeHint::with_exact(u64::try_from(b.len()).unwrap_or(u64::MAX)),
            Self::Full(None) => SizeHint::with_exact(0),
            Self::Stream(_) => SizeHint::default(),
            Self::Proxied(b) => b.size_hint(),
        }
    }
}

struct Shared<S: KvStore> {
    pipeline: Arc<ApiPipeline<S>>,
    authn: Arc<dyn Authenticator>,
    authz: Arc<dyn Authorizer>,
    audit: Arc<AuditSink>,
    rbac_authoritative: Arc<AtomicBool>,
    rbac_syncer_healthy: Arc<AtomicBool>,
    metrics_only: bool,
    /// `Some` on the API listener: where the connect subresources
    /// (`pods/{log,exec,attach,portforward,proxy}`, `services/proxy`,
    /// `nodes/proxy`) are relayed (see [`crate::node_proxy`]).
    node_proxy: Option<Arc<NodeProxy>>,
    stop: watch::Receiver<Option<Instant>>,
}

/// Running HTTPS listener handle.
#[derive(Debug)]
pub(crate) struct HttpsHandle {
    addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl HttpsHandle {
    /// Bound socket address.
    #[must_use]
    pub(crate) const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Gracefully stops accepting and drains active connections.
    pub(crate) async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _sent = tx.send(());
        }
        let _joined = (&mut self.task).await;
    }
}

impl Drop for HttpsHandle {
    fn drop(&mut self) {
        if self.shutdown.is_some() {
            self.task.abort();
        }
    }
}

/// Reserves a TCP listener on `addr` without starting to accept connections yet
/// so startup can obtain the ephemeral port before RBAC is authoritative.
pub(crate) async fn bind_tcp_listener(
    addr: SocketAddr,
) -> Result<(TcpListener, SocketAddr), ServerError> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| err_server(format!("bind {addr}: {e}")))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| err_server(format!("local_addr {addr}: {e}")))?;
    Ok((listener, local_addr))
}

/// TLS client-certificate verifier matching upstream Kubernetes
/// `tls.RequestClientCert` (`secure_serving.go:81`): requests a client
/// certificate, enforces TLS 1.2/1.3 `CertificateVerify` proof-of-possession
/// against the presented leaf's public key, and defers CA trust-chain and
/// validity-window checks to [`rk_authn::X509Authenticator`] inside
/// [`rk_authn::AuthenticatorChain`].
///
/// This ensures an expired or untrusted client certificate completes TLS and
/// receives an audited HTTP `401 Unauthorized` (instead of a silent TLS alert),
/// while allowing a valid bearer token on the same connection to authenticate.
#[derive(Debug)]
struct RequestClientCertVerifier {
    subjects: Vec<rustls::DistinguishedName>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::server::danger::ClientCertVerifier for RequestClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &self.subjects
    }

    fn verify_client_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer<'_>,
        intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        // Match Go `crypto/tls/handshake_server.go` (`tls.RequestClientCert`):
        // parse and validate the DER syntax of the leaf and EVERY presented
        // intermediate certificate, and ensure the leaf SPKI is usable for
        // `CertificateVerify` proof-of-possession, without rejecting unknown
        // critical extensions or untrusted/expired chains during TLS.
        let leaf = rk_authn::parse_certificate(end_entity.as_ref()).map_err(|_parse_err| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        let spki = rustls_pki_types::SubjectPublicKeyInfoDer::from(
            leaf.subject_public_key_info_der.as_slice(),
        );
        webpki::RawPublicKeyEntity::try_from(&spki).map_err(|_spki_err| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        for inter in intermediates {
            rk_authn::parse_certificate(inter.as_ref()).map_err(|_parse_err| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
            })?;
        }
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature_spki(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let leaf = rk_authn::parse_certificate(cert.as_ref()).map_err(|_parse_err| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        let spki = rustls_pki_types::SubjectPublicKeyInfoDer::from(
            leaf.subject_public_key_info_der.as_slice(),
        );
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
            &spki,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Verifies a TLS 1.2 `CertificateVerify` signature using the leaf
/// certificate's raw `SubjectPublicKeyInfo` so well-formed certificates
/// carrying unknown critical extensions can still complete TLS PoP.
fn verify_tls12_signature_spki(
    message: &[u8],
    cert: &rustls_pki_types::CertificateDer<'_>,
    dss: &rustls::DigitallySignedStruct,
    supported: &rustls::crypto::WebPkiSupportedAlgorithms,
) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
    let Some((_, possible_algs)) = supported.mapping.iter().find(|(s, _)| *s == dss.scheme) else {
        return Err(rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
    };
    let leaf = rk_authn::parse_certificate(cert.as_ref()).map_err(|_parse_err| {
        rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
    })?;
    let spki = rustls_pki_types::SubjectPublicKeyInfoDer::from(
        leaf.subject_public_key_info_der.as_slice(),
    );
    let raw_key = webpki::RawPublicKeyEntity::try_from(&spki).map_err(|_spki_err| {
        rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
    })?;
    for alg in *possible_algs {
        match raw_key.verify_signature(*alg, message, dss.signature()) {
            Ok(()) => {
                return Ok(rustls::client::danger::HandshakeSignatureValid::assertion());
            }
            Err(webpki::Error::UnsupportedSignatureAlgorithmForPublicKeyContext(_)) => continue,
            Err(_) => {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::BadSignature,
                ));
            }
        }
    }
    Err(rustls::Error::InvalidCertificate(
        rustls::CertificateError::BadSignature,
    ))
}

fn build_rustls_server_config(tls: TlsConfig) -> Result<rustls::ServerConfig, ServerError> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| err_server(format!("build rustls ServerConfig: {e}")))?;
    let builder = if tls.client_ca.is_empty() {
        builder.with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        for c in tls.client_ca {
            roots
                .add(c)
                .map_err(|e| err_server(format!("build rustls ServerConfig: {e}")))?;
        }
        let verifier = Arc::new(RequestClientCertVerifier {
            subjects: roots.subjects(),
            provider,
        });
        builder.with_client_cert_verifier(verifier)
    };
    let mut cfg = builder
        .with_single_cert(tls.cert_chain, tls.key)
        .map_err(|e| err_server(format!("build rustls ServerConfig: {e}")))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Starts serving HTTPS (HTTP/2 + HTTP/1.1 + mTLS) on an already-bound `listener`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_https<S>(
    listener: TcpListener,
    local_addr: SocketAddr,
    tls: TlsConfig,
    pipeline: Arc<ApiPipeline<S>>,
    authn: Arc<dyn Authenticator>,
    authz: Arc<dyn Authorizer>,
    audit: Arc<AuditSink>,
    rbac_authoritative: Arc<AtomicBool>,
    rbac_syncer_healthy: Arc<AtomicBool>,
    metrics_only: bool,
    node_proxy: Option<Arc<NodeProxy>>,
) -> Result<HttpsHandle, ServerError>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let rustls_cfg = build_rustls_server_config(tls)?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (stop_tx, stop_rx) = watch::channel(None);
    let shared = Arc::new(Shared {
        pipeline,
        authn,
        authz,
        audit,
        rbac_authoritative,
        rbac_syncer_healthy,
        metrics_only,
        node_proxy,
        stop: stop_rx,
    });
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(rustls_cfg));
    let task = tokio::spawn(accept_loop(
        listener,
        acceptor,
        shared,
        shutdown_rx,
        stop_tx,
    ));
    Ok(HttpsHandle {
        addr: local_addr,
        shutdown: Some(shutdown_tx),
        task,
    })
}

async fn accept_loop<S>(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    shared: Arc<Shared<S>>,
    mut shutdown: oneshot::Receiver<()>,
    stop_tx: watch::Sender<Option<Instant>>,
) where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let mut conns: Vec<JoinHandle<()>> = Vec::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            res = listener.accept() => {
                let Ok((stream, _)) = res else {
                    // PERF-ALLOW(fast-polling-timer): transient accept error backoff
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                };
                drop(stream.set_nodelay(true));
                conns.retain(|h| !h.is_finished());
                let shared = Arc::clone(&shared);
                let acceptor = acceptor.clone();
                // PERF-ALLOW(spawn-in-loop): one task per accepted connection
                conns.push(tokio::spawn(async move {
                    let Ok(Ok(tls)) =
                        tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
                    else {
                        return;
                    };
                    let certs: Vec<Vec<u8>> = tls
                        .get_ref()
                        .1
                        .peer_certificates()
                        .map(|c| c.iter().map(|d| d.as_ref().to_vec()).collect())
                        .unwrap_or_default();
                    Box::pin(serve_conn(TokioIo::new(tls), certs, shared)).await;
                }));
            }
        }
    }
    if !shared.metrics_only {
        shared.pipeline.begin_shutdown();
    }
    let deadline = Instant::now() + DRAIN_TIMEOUT;
    stop_tx.send_replace(Some(deadline));
    for h in &mut conns {
        drop(tokio::time::timeout_at(deadline, h).await);
    }
    for h in conns {
        h.abort();
    }
}

async fn serve_conn<S, I>(io: TokioIo<I>, certs: Vec<Vec<u8>>, shared: Arc<Shared<S>>)
where
    S: KvStore + 'static,
    S::Watch: 'static,
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut stop = shared.stop.clone();
    let certs: Arc<[Vec<u8>]> = certs.into();
    let mut builder = AutoBuilder::new(TokioExecutor::new());
    builder.http1().timer(TokioTimer::new());
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(1024)
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(20));
    let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
        let shared = Arc::clone(&shared);
        let certs = Arc::clone(&certs);
        async move { Ok::<_, Infallible>(Box::pin(handle(shared, certs, req)).await) }
    });
    // Upgrade-capable: `pods/log` WebSockets and aggregated extension API
    // servers may switch protocols (their `101` is spliced through).
    let conn = builder.serve_connection_with_upgrades(io, svc);
    tokio::pin!(conn);
    tokio::select! {
        _ = &mut conn => {}
        dl = stopped(&mut stop) => {
            conn.as_mut().graceful_shutdown();
            drop(tokio::time::timeout_at(dl, conn).await);
        }
    }
}

async fn stopped(stop: &mut watch::Receiver<Option<Instant>>) -> Instant {
    match stop.wait_for(Option::is_some).await {
        Ok(d) => d.unwrap_or_else(Instant::now),
        Err(_) => Instant::now(),
    }
}

/// Every value of a list-valued header joined with `", "` (`""` when absent).
fn header_list(req: &Request<Incoming>, name: &http::header::HeaderName) -> String {
    let mut out = String::new();
    for v in req.headers().get_all(name) {
        let Ok(v) = v.to_str() else {
            continue;
        };
        if v.trim().is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push_str(", ");
        }
        out.push_str(v);
    }
    out
}

fn header(req: &Request<Incoming>, name: http::header::HeaderName) -> &str {
    req.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

fn warning_value(msg: &str) -> Option<HeaderValue> {
    let mut v = String::with_capacity(msg.len() + 10);
    v.push_str("299 - \"");
    for c in msg.chars() {
        match c {
            '"' | '\\' => {
                v.push('\\');
                v.push(c);
            }
            c if c.is_control() => v.push(' '),
            c => v.push(c),
        }
    }
    v.push('"');
    HeaderValue::from_str(&v).ok()
}

/// Converts a pipeline response with the same wire semantics as
/// `rk-apiserver`'s own HTTPS server: the pipeline's extra headers (`ETag`,
/// `Vary`, `Cache-Control`, **`Content-Encoding`**, `Location`, `Expires`)
/// are forwarded, and `304 Not Modified` carries no body and no
/// `Content-Type` (`HEAD` bodies are dropped once, in [`handle`]).
fn full(r: RestResponse) -> Response<ResBody> {
    let not_modified = r.code == 304;
    let body = if not_modified {
        ResBody::Full(None)
    } else {
        ResBody::Full(Some(Bytes::from(r.body)))
    };
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::from_u16(r.code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let h = resp.headers_mut();
    if !r.content_type.is_empty() && !not_modified {
        h.insert(CONTENT_TYPE, HeaderValue::from_static(r.content_type));
    }
    for (name, value) in &r.headers {
        if let (Ok(n), Ok(v)) = (
            http::header::HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            h.append(n, v);
        }
    }
    for w in r.warnings.iter().take(rk_wire::json::MAX_FIELD_DIAGNOSTICS) {
        if let Some(v) = warning_value(w) {
            h.append(http::header::WARNING, v);
        }
    }
    resp
}

/// `HEAD`: drops a complete body, keeping the `GET` representation's
/// `Content-Length` (no HTTP/2 DATA frame is ever sent).
fn strip_head_body(mut resp: Response<ResBody>) -> Response<ResBody> {
    let status = resp.status();
    // A bodiless response (`304`, or a `HEAD` watch whose `GET` would be an
    // unbounded stream) gets no `Content-Length`.
    let len = match resp.body_mut() {
        ResBody::Full(body) => body.take().map(|b| b.len()),
        ResBody::Stream(_) | ResBody::Proxied(_) => None,
    };
    if let Some(len) = len {
        if status != StatusCode::NO_CONTENT && status != StatusCode::NOT_MODIFIED {
            resp.headers_mut()
                .insert(CONTENT_LENGTH, HeaderValue::from(len));
        }
    }
    resp
}

/// Bytes upstream's `net/http` server still reads from an unconsumed request
/// body after the handler answered, so the client sees the response
/// (`maxPostHandlerReadBytes` in Go's `net/http/server.go`).
const POST_HANDLER_DRAIN_BYTES: usize = 256 << 10;

/// The most an oversized body is ever read (and discarded) for: upstream
/// `limitedReadBody` reads `limit + 1` bytes
/// (`staging/src/k8s.io/apiserver/pkg/endpoints/handlers/rest.go:372-389`),
/// then the post-handler drain.
const OVERSIZED_DRAIN_BUDGET: usize = MAX_BODY_BYTES + 1 + POST_HANDLER_DRAIN_BYTES;

/// Wall-clock bound on discarding an oversized body.
const OVERSIZED_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Reads at most [`MAX_BODY_BYTES`]; a larger body is a `413` like upstream.
/// An HTTP/1.1 client that streams its body without `Expect: 100-continue`
/// only reads the answer once it finished sending, so an oversized body is
/// discarded (never buffered) up to [`OVERSIZED_DRAIN_BUDGET`] bytes /
/// [`OVERSIZED_DRAIN_TIMEOUT`] before answering; beyond that the connection
/// closes after the `413` exactly as upstream's does. A client that sent
/// `Expect: 100-continue` with an oversized `Content-Length` is answered at
/// once and never asked for the body.
async fn read_body(req: Request<Incoming>) -> Result<Bytes, ApiError> {
    let declared = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    let expects_continue = req
        .headers()
        .get(http::header::EXPECT)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"100-continue"));
    let mut body = req.into_body();
    if declared.is_some_and(|n| n > MAX_BODY_BYTES) {
        if !expects_continue {
            drain_body(&mut body, OVERSIZED_DRAIN_BUDGET).await;
        }
        return Err(too_large());
    }
    let mut buf: Vec<u8> = Vec::with_capacity(declared.unwrap_or(0));
    while let Some(frame) = body.frame().await {
        let frame =
            frame.map_err(|e| ApiError::bad_request(format!("error reading request body: {e}")))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        let read = buf.len().saturating_add(data.len());
        if read > MAX_BODY_BYTES {
            drop(buf);
            drain_body(&mut body, OVERSIZED_DRAIN_BUDGET.saturating_sub(read)).await;
            return Err(too_large());
        }
        buf.extend_from_slice(&data);
    }
    Ok(Bytes::from(buf))
}

/// Discards up to `budget` body bytes (bounded in time too) without
/// buffering them.
#[cold]
#[inline(never)]
async fn drain_body(body: &mut Incoming, budget: usize) {
    let drain = async {
        let mut left = budget;
        while left > 0 {
            match body.frame().await {
                Some(Ok(frame)) => {
                    let n = frame.data_ref().map_or(0, Bytes::len);
                    left = left.saturating_sub(n);
                }
                Some(Err(_)) | None => break,
            }
        }
    };
    drop(tokio::time::timeout(OVERSIZED_DRAIN_TIMEOUT, drain).await);
}

/// `errors.NewRequestEntityTooLargeError(fmt.Sprintf("limit is %d", limit))`
/// (`staging/src/k8s.io/apiserver/pkg/endpoints/handlers/rest.go:384-387`).
#[cold]
#[inline(never)]
fn too_large() -> ApiError {
    ApiError::from_status(rk_api_meta::Status::request_entity_too_large(&format!(
        "limit is {MAX_BODY_BYTES}"
    )))
}

fn is_health_path(path: &str) -> bool {
    path == "/healthz"
        || path.starts_with("/healthz/")
        || path == "/livez"
        || path.starts_with("/livez/")
        || path == "/readyz"
        || path.starts_with("/readyz/")
}

fn is_readyz_path(path: &str) -> bool {
    path == "/readyz" || path.starts_with("/readyz/")
}

struct HandleOutcome {
    response: Response<ResBody>,
    identity: Option<Identity>,
    status_code: u16,
    reason: String,
}

/// A non-resource `403`: `errors.NewForbidden(GroupResource{}, "", ..)`
/// always carries `details: {}` (`responsewriters.Forbidden`,
/// `staging/src/k8s.io/apiserver/pkg/endpoints/handlers/responsewriters/errors.go:38-57`).
#[cold]
#[inline(never)]
fn path_forbidden(msg: &str) -> rk_api_meta::Status {
    let mut status = rk_api_meta::Status::failure(403, "Forbidden", msg);
    status.details = Some(Box::default());
    status
}

fn authorize_non_resource(
    authz: &dyn Authorizer,
    identity: &Identity,
    raw_method: &str,
    path: &str,
    accept: &str,
) -> Option<Box<(Response<ResBody>, u16, String)>> {
    let verb = rk_wire::non_resource_verb(raw_method);
    let attrs = AuthzAttributes {
        identity,
        verb: &verb,
        resource_request: false,
        api_group: "",
        api_version: "",
        resource: "",
        subresource: "",
        namespace: "",
        name: "",
        path,
        field_selector: "",
        label_selector: "",
    };
    if let Decision::Deny(reason) = authz.authorize(&attrs) {
        let msg = if reason.is_empty() {
            format!(
                "forbidden: User {:?} cannot {} path {:?}",
                identity.username, attrs.verb, path
            )
        } else {
            format!(
                "forbidden: User {:?} cannot {} path {:?}: {reason}",
                identity.username, attrs.verb, path
            )
        };
        let resp = full(error_response(
            accept,
            &ApiError::from_status(path_forbidden(&msg)),
        ));
        return Some(Box::new((resp, 403, msg)));
    }
    None
}

fn handle_metrics(
    authz: &dyn Authorizer,
    identity: &Identity,
    raw_method: &str,
    accept: &str,
) -> (Response<ResBody>, u16, String) {
    // Upstream `filters/authorization.go:70` + `apiserver/pkg/server/config.go:1138`
    // + `component-base/metrics/http.go:79-85`: authorize the lowercased raw
    // HTTP method token first (`delete`, `propfind`, `post`, `get`, `head`, …),
    // returning 403 when denied. Dispatch on the EXACT same normalized verb
    // (`rk_wire::non_resource_verb`) that authorization evaluated, so a
    // `delete`-only identity can never receive the scrape via a case variant
    // (`delete`, `Delete`, …). On `delete` (profiling is enabled by default
    // upstream and `rustkube-server-single` has no `--profiling` flag to
    // disable it), reset the metrics registry and return `"metrics reset\n"`.
    // Any other authorized method serves the Prometheus/OpenMetrics scrape
    // (`HEAD` body is stripped by `strip_head_body` in `handle`).
    let verb = rk_wire::non_resource_verb(raw_method);
    if let Some(denied) = authorize_non_resource(authz, identity, raw_method, "/metrics", accept) {
        return *denied;
    }
    if verb == "delete" {
        rk_metrics::global().reset();
        let resp = full(RestResponse {
            code: 200,
            content_type: "text/plain; charset=utf-8",
            body: b"metrics reset\n".to_vec(),
            ..RestResponse::default()
        });
        return (resp, 200, String::new());
    }
    let format = if accept.contains("application/openmetrics-text") {
        Format::OpenMetrics100
    } else {
        Format::PrometheusText004
    };
    let mut encoder = MetricsEncoder::new().with_format(format);
    let mut out = String::new();
    let body = encoder.encode_to_string(rk_metrics::global(), &mut out);
    let ct = if format == Format::OpenMetrics100 {
        rk_metrics::OPENMETRICS_CONTENT_TYPE
    } else {
        PROMETHEUS_CONTENT_TYPE
    };
    let resp = full(RestResponse {
        code: 200,
        content_type: ct,
        body: body.as_bytes().to_vec(),
        ..RestResponse::default()
    });
    (resp, 200, String::new())
}

fn handle_readyz_not_ready(
    authz: &dyn Authorizer,
    identity: &Identity,
    raw_method: &str,
    path: &str,
    accept: &str,
    reason_detail: &str,
) -> (Response<ResBody>, u16, String) {
    if let Some(denied) = authorize_non_resource(authz, identity, raw_method, path, accept) {
        return *denied;
    }
    let body = format!("[-]{reason_detail}\nreadyz check failed\n");
    let resp = full(RestResponse {
        code: 503,
        content_type: "text/plain; charset=utf-8",
        body: body.into_bytes(),
        ..RestResponse::default()
    });
    (resp, 503, reason_detail.to_owned())
}

#[allow(clippy::too_many_lines)]
async fn handle_inner<S>(
    shared: &Arc<Shared<S>>,
    certs: &Arc<[Vec<u8>]>,
    req: Request<Incoming>,
    raw_method: &str,
    method: Method,
    target: &str,
    path: &str,
) -> HandleOutcome
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    // Only the first `Accept` header is negotiated: upstream reads
    // `req.Header.Get("Accept")`
    // (`staging/src/k8s.io/apiserver/pkg/endpoints/handlers/negotiation/negotiate.go:52`).
    let accept = header(&req, http::header::ACCEPT).to_owned();
    let content_type = header(&req, CONTENT_TYPE).to_owned();
    let user_agent = header(&req, http::header::USER_AGENT).to_owned();
    let if_none_match = header_list(&req, &http::header::IF_NONE_MATCH);
    let accept_encoding = header_list(&req, &http::header::ACCEPT_ENCODING);
    // EK14: errors answered before `handle` are pretty-printed on the same
    // `isPrettyPrint` negotiation as every other response.
    let pretty = rk_wire::url::pretty_print(
        target
            .split_once('#')
            .map_or(target, |(t, _)| t)
            .split_once('?')
            .map_or("", |(_, q)| q),
        &user_agent,
    );

    // Defense-in-depth: never serve external HTTPS traffic until persisted RBAC is authoritative.
    if !shared.rbac_authoritative.load(Ordering::Acquire) {
        let msg = "server RBAC policy not yet loaded".to_owned();
        let resp = full(error_response(
            &accept,
            &ApiError::from_status(rk_api_meta::Status::failure(
                503,
                "ServiceUnavailable",
                msg.clone(),
            )),
        ));
        return HandleOutcome {
            response: resp,
            identity: None,
            status_code: 503,
            reason: msg,
        };
    }

    let authorization = extract_authorization_header(req.headers());
    let chain: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
    let (imp, imp_err) = match ImpersonationRequest::from_http_headers(req.headers()) {
        Ok(i) => (i, None),
        Err(e) => (ImpersonationRequest::default(), Some(e)),
    };
    let creds = Credentials {
        client_cert_chain: &chain,
        authorization: authorization.as_deref(),
    };
    let identity = match shared.authn.authenticate(&creds).await {
        Ok(caller) => {
            if let Some(e) = imp_err {
                let code = e.code();
                let reason = e.status().message.clone();
                return HandleOutcome {
                    response: full(error_response_pretty(&accept, &e, pretty)),
                    identity: Some(caller),
                    status_code: code,
                    reason,
                };
            }
            if imp.is_empty() {
                caller
            } else {
                match shared
                    .pipeline
                    .impersonate_for_request_with_method(&caller, &imp, raw_method, target)
                    .await
                {
                    Ok(o) => o.identity,
                    Err(e) => {
                        let code = e.code();
                        let reason = e.status().message.clone();
                        return HandleOutcome {
                            response: full(error_response_pretty(&accept, &e, pretty)),
                            identity: Some(caller),
                            status_code: code,
                            reason,
                        };
                    }
                }
            }
        }
        Err(e) => {
            let code = e.code();
            let reason = e.status().message.clone();
            return HandleOutcome {
                response: full(error_response_pretty(&accept, &e, pretty)),
                identity: None,
                status_code: code,
                reason,
            };
        }
    };

    let mut decoded_path_buf = Vec::new();
    let decoded_path = rk_wire::decode_path_allow_dots(path, &mut decoded_path_buf).unwrap_or(path);

    if decoded_path == "/metrics" {
        let (response, status_code, reason) =
            handle_metrics(&*shared.authz, &identity, raw_method, &accept);
        return HandleOutcome {
            response,
            identity: Some(identity),
            status_code,
            reason,
        };
    }
    if shared.metrics_only && !is_health_path(decoded_path) {
        let err = ApiError::route_not_found();
        let code = err.code();
        let reason = err.status().message.clone();
        return HandleOutcome {
            response: full(error_response_pretty(&accept, &err, pretty)),
            identity: Some(identity),
            status_code: code,
            reason,
        };
    }
    if is_readyz_path(decoded_path) {
        if !shared.pipeline.is_ready() {
            let (response, status_code, reason) = handle_readyz_not_ready(
                &*shared.authz,
                &identity,
                raw_method,
                decoded_path,
                &accept,
                "startup failed: server not ready",
            );
            return HandleOutcome {
                response,
                identity: Some(identity),
                status_code,
                reason,
            };
        }
        if !shared.rbac_syncer_healthy.load(Ordering::Acquire) {
            let (response, status_code, reason) = handle_readyz_not_ready(
                &*shared.authz,
                &identity,
                raw_method,
                decoded_path,
                &accept,
                "rbac-syncer failed: RBAC snapshot refresh degraded",
            );
            return HandleOutcome {
                response,
                identity: Some(identity),
                status_code,
                reason,
            };
        }
    }

    // Relay connect subresources (`pods/log`, `pods/exec`, `pods/attach`,
    // `pods/portforward`, `*/proxy`) to the node/backend or proxy a remote
    // `APIService`'s group-version to its extension API server, both before any
    // request body is read and before pre-body `authorize_request`.
    let (identity, req) =
        match Box::pin(try_proxy_request(shared, path, &accept, identity, req)).await {
            ProxyDispatch::Handled(outcome) => return outcome,
            ProxyDispatch::PassThrough(identity, req) => (identity, req),
        };

    // Authorize the route and verb BEFORE reading/buffering the request body
    // using the URL router's percent-decoded classification so unauthorized
    // requests fail closed immediately and public probes (/healthz, /livez,
    // /readyz, /version and subpaths, including percent-encoded forms) skip
    // body collection completely.
    let body = match shared
        .pipeline
        .authorize_request_with_method(raw_method, target, &identity)
        .await
    {
        Ok(PreBodyDecision::SkipBody) => {
            drop(req);
            Bytes::new()
        }
        Ok(PreBodyDecision::Allow) => match read_body(req).await {
            Ok(b) => b,
            Err(e) => {
                let code = e.code();
                let reason = e.status().message.clone();
                return HandleOutcome {
                    response: full(error_response_pretty(&accept, &e, pretty)),
                    identity: Some(identity),
                    status_code: code,
                    reason,
                };
            }
        },
        Err(e) => {
            let code = e.code();
            let reason = e.status().message.clone();
            return HandleOutcome {
                response: full(error_response_pretty(&accept, &e, pretty)),
                identity: Some(identity),
                status_code: code,
                reason,
            };
        }
    };
    let rest = RestRequest {
        method,
        target,
        accept: &accept,
        content_type: &content_type,
        body: &body,
        identity: &identity,
        user_agent: &user_agent,
        raw_items: false,
        if_none_match: &if_none_match,
        accept_encoding: &accept_encoding,
    };
    match shared
        .pipeline
        .handle_preauthorized_with_method(raw_method, &rest)
        .await
    {
        RestReply::Response(r) => {
            let code = r.code;
            let reason = if code >= 400 && r.is_status {
                extract_status_message(&r)
            } else {
                String::new()
            };
            HandleOutcome {
                response: full(r),
                identity: Some(identity),
                status_code: code,
                reason,
            }
        }
        RestReply::List(_) => {
            let err = ApiError::internal("unexpected raw list");
            let code = err.code();
            let reason = err.status().message.clone();
            HandleOutcome {
                response: full(error_response_pretty(&accept, &err, pretty)),
                identity: Some(identity),
                status_code: code,
                reason,
            }
        }
        // `HEAD` never streams (matches `rk-apiserver`): the watch is dropped
        // (cancelling it) and only its headers are sent — no `pump` task, no
        // HTTP/2 DATA frame.
        RestReply::Watch(w) if method == Method::Head => {
            let ct = w.content_type;
            drop(w);
            HandleOutcome {
                response: watch_headers(ct, ResBody::Full(None)),
                identity: Some(identity),
                status_code: 200,
                reason: String::new(),
            }
        }
        RestReply::Watch(w) => HandleOutcome {
            response: stream_watch(w, shared),
            identity: Some(identity),
            status_code: 200,
            reason: String::new(),
        },
    }
}

enum ProxyDispatch {
    Handled(HandleOutcome),
    PassThrough(Identity, Request<Incoming>),
}

async fn try_proxy_request<S>(
    shared: &Arc<Shared<S>>,
    path: &str,
    accept: &str,
    identity: Identity,
    req: Request<Incoming>,
) -> ProxyDispatch
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    // Connect subresources are relayed to the node (or proxied backend) by
    // `NodeProxy`, which authorizes the exact subresource verb (`create` too
    // for exec / attach / portforward upgrades) before it upgrades, admits or
    // dials anything; the request body, if any, is the proxy's to stream.
    if let Some(node_proxy) = &shared.node_proxy {
        if let Some(route) = ProxyRoute::parse(path) {
            let stop = shared.stop.clone();
            let served =
                Box::pin(node_proxy.serve(&shared.pipeline, &identity, route, req, stop)).await;
            return ProxyDispatch::Handled(match served {
                Ok(r) => HandleOutcome {
                    status_code: r.status().as_u16(),
                    response: r.map(ResBody::Proxied),
                    identity: Some(identity),
                    reason: String::new(),
                },
                Err(e) => error_outcome(accept, &e, identity),
            });
        }
    }

    // A remote `APIService`'s group-version: proxied to its extension API
    // server (which authorizes, then stamps the front-proxy identity) before
    // any body is read. The metrics-only listener never aggregates.
    if !shared.metrics_only {
        match shared.pipeline.aggregated_route(path).await {
            Ok(None) => {}
            Ok(Some(route)) => {
                let stop = shared.stop.clone();
                let proxied = shared
                    .pipeline
                    .proxy_aggregated(route, &identity, req, stop)
                    .await;
                return ProxyDispatch::Handled(match proxied {
                    Ok(resp) => HandleOutcome {
                        status_code: resp.status().as_u16(),
                        response: resp.map(ResBody::Proxied),
                        identity: Some(identity),
                        reason: String::new(),
                    },
                    Err(e) => error_outcome(accept, &e, identity),
                });
            }
            Err(e) => return ProxyDispatch::Handled(error_outcome(accept, &e, identity)),
        }
    }

    ProxyDispatch::PassThrough(identity, req)
}

#[cold]
#[inline(never)]
fn error_outcome(accept: &str, e: &ApiError, identity: Identity) -> HandleOutcome {
    HandleOutcome {
        response: full(error_response(accept, e)),
        identity: Some(identity),
        status_code: e.code(),
        reason: e.status().message.clone(),
    }
}

fn extract_status_message(r: &RestResponse) -> String {
    let wf = if r.content_type.starts_with("application/json") {
        WireFormat::Json
    } else {
        WireFormat::Protobuf
    };
    let mut warnings = Vec::new();
    rk_wire::decode::<rk_api_meta::Status>(
        &r.body,
        wf,
        &rk_wire::DecodeOptions::default(),
        &mut warnings,
    )
    .map(|s| s.message)
    .unwrap_or_default()
}

fn build_audit_completion(
    captured: crate::audit::AuditCapture,
    outcome: &mut HandleOutcome,
    raw_method: &str,
    target: &str,
    path: String,
    duration: std::time::Duration,
) -> AuditCompletion {
    let outcome_identity = outcome.identity.take();
    let outcome_status_code = outcome.status_code;
    let outcome_reason = core::mem::take(&mut outcome.reason);
    let (imp_caller, impersonated_user, impersonation_constraint) = match captured.impersonation {
        Some(imp) => (
            Some((
                imp.caller.username,
                imp.caller.uid,
                imp.caller.groups,
                imp.caller.extra,
            )),
            Some(imp.impersonated),
            imp.constraint.to_owned(),
        ),
        None => (None, None, String::new()),
    };
    match captured.authz {
        Some(c) if !crate::audit::is_impersonation_verb(&c.verb) => {
            // Preserve the authentic caller's UID and extras (including bound
            // ServiceAccount extras) on both impersonated and non-impersonated
            // requests (upstream `pkg/audit/request.go:61-69`).
            let (username, uid, groups, extra) =
                imp_caller.unwrap_or_else(|| match outcome_identity {
                    Some(id) if id.username == c.username => {
                        (id.username, id.uid, id.groups, id.extra)
                    }
                    _ => (c.username, c.uid, c.groups, c.extra),
                });
            let reason = if !c.reason.is_empty() {
                c.reason
            } else {
                outcome_reason
            };
            AuditCompletion {
                username,
                uid,
                groups,
                extra,
                verb: c.verb,
                resource_request: c.resource_request,
                api_group: c.api_group,
                api_version: c.api_version,
                resource: c.resource,
                subresource: c.subresource,
                namespace: c.namespace,
                name: c.name,
                path: c.path,
                field_selector: c.field_selector,
                label_selector: c.label_selector,
                decision: c.decision,
                status_code: outcome_status_code,
                duration,
                reason,
                access_review: c.access_review,
                impersonated_user,
                impersonation_constraint,
            }
        }
        maybe_imp_authz => {
            // Either no authorization ran (e.g. 401/400) or the request was
            // rejected during impersonation (`impersonate*` check denied).
            // Upstream `staging/src/k8s.io/apiserver/pkg/audit/request.go:49`
            // and `test/integration/auth/impersonation_test.go` (auth_test.go:1324)
            // ALWAYS record the REQUESTED target attributes (verb, group,
            // resource, namespace, selectors) on the audit event and place the
            // impersonation denial in `responseStatus.message`.
            let (username, uid, groups, extra) =
                imp_caller.unwrap_or_else(|| match outcome_identity {
                    Some(id) => (id.username, id.uid, id.groups, id.extra),
                    None => (
                        String::new(),
                        String::new(),
                        Vec::new(),
                        std::collections::BTreeMap::new(),
                    ),
                });
            let fallback_target =
                rk_apiserver::auth::request_target_from_http_method(raw_method, target);
            let decision = maybe_imp_authz
                .as_ref()
                .map_or(AuditDecision::NotEvaluated, |c| c.decision);
            let reason = if !outcome_reason.is_empty() {
                outcome_reason
            } else {
                maybe_imp_authz.map_or_else(String::new, |c| c.reason)
            };
            let recorded_path = if fallback_target.path.is_empty() {
                path
            } else {
                fallback_target.path
            };
            AuditCompletion {
                username,
                uid,
                groups,
                extra,
                verb: fallback_target.verb,
                resource_request: fallback_target.resource_request,
                api_group: fallback_target.api_group,
                api_version: fallback_target.api_version,
                resource: fallback_target.resource,
                subresource: fallback_target.subresource,
                namespace: fallback_target.namespace,
                name: fallback_target.name,
                path: recorded_path,
                field_selector: fallback_target.field_selector,
                label_selector: fallback_target.label_selector,
                decision,
                status_code: outcome_status_code,
                duration,
                reason,
                access_review: None,
                impersonated_user,
                impersonation_constraint,
            }
        }
    }
}

async fn handle<S>(
    shared: Arc<Shared<S>>,
    certs: Arc<[Vec<u8>]>,
    req: Request<Incoming>,
) -> Response<ResBody>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let started = StdInstant::now();
    let raw_method = req.method().as_str().to_owned();
    let is_head = req.method() == http::Method::HEAD;
    let method = Method::parse(&raw_method);
    let target = req
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |p| p.as_str().to_owned());
    let path = req.uri().path().to_owned();

    let (mut outcome, captured) = scope_audit_capture(handle_inner(
        &shared,
        &certs,
        req,
        &raw_method,
        method,
        &target,
        &path,
    ))
    .await;
    let duration = started.elapsed();

    let completion =
        build_audit_completion(captured, &mut outcome, &raw_method, &target, path, duration);
    shared.audit.record_completion(completion);
    if is_head {
        strip_head_body(outcome.response)
    } else {
        outcome.response
    }
}

fn stream_watch<S: KvStore>(w: WatchResponse, shared: &Shared<S>) -> Response<ResBody> {
    let (tx, rx) = mpsc::channel(WATCH_BUFFER);
    let ct = w.content_type;
    let pipeline = Arc::clone(&shared.pipeline);
    tokio::spawn(pump(
        w,
        tx,
        move || pipeline.store().watch_progress_revision(),
        BOOKMARK_INTERVAL,
        shared.stop.clone(),
    ));
    watch_headers(ct, ResBody::Stream(rx))
}

/// A `200` watch response carrying `body` (the event stream, or nothing
/// for `HEAD`).
fn watch_headers(ct: &'static str, body: ResBody) -> Response<ResBody> {
    let mut resp = Response::new(body);
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(ct));
    resp.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, private"),
    );
    resp
}

fn frame(format: WireFormat, ev: &WatchOut, out: &mut Vec<u8>) -> bool {
    if format == WireFormat::Protobuf {
        rk_wire::write_proto_event_raw(ev.event, &ev.body, out).is_ok()
    } else {
        rk_wire::write_json_event_raw(ev.event, &ev.body, out);
        true
    }
}

enum Step {
    Event(Option<WatchOut>),
    FreshReady,
    Tick,
    Stop,
}

async fn pump(
    mut w: WatchResponse,
    tx: mpsc::Sender<Bytes>,
    progress: impl Fn() -> Revision + Send + 'static,
    every: Duration,
    mut stop: watch::Receiver<Option<Instant>>,
) {
    // Capture the watch deadline once at start (upstream `get.go:281`), keeping
    // the original timeout budget across any WatchList `WaitFresh` wait, and
    // schedule periodic + pre-deadline (`deadline - 2s`) bookmarks
    // (`cache_watcher.go:233-269`, `reflector.go:588,1058`).
    let timeout = w.timeout.unwrap_or(DEFAULT_WATCH_TIMEOUT);
    let start = Instant::now();
    let deadline_at = watch_deadline(start, timeout);
    let has_deadline = deadline_at.is_some();
    let mut timer_armed = !w.stream.is_waiting_fresh();
    let deadline = tokio::time::sleep_until(deadline_at.unwrap_or(start));
    tokio::pin!(deadline);
    let mut next_bm = next_bookmark_time(start, deadline_at, every);
    let bm_sleep = tokio::time::sleep_until(next_bm.unwrap_or(start));
    tokio::pin!(bm_sleep);
    loop {
        let step = tokio::select! {
            ev = core::future::poll_fn(|cx| match w.stream.poll_out(cx) {
                Poll::Ready(ev) => Poll::Ready(Step::Event(ev)),
                Poll::Pending if !timer_armed && !w.stream.is_waiting_fresh() => {
                    Poll::Ready(Step::FreshReady)
                }
                Poll::Pending => Poll::Pending,
            }) => ev,
            () = &mut bm_sleep, if timer_armed && next_bm.is_some() => Step::Tick,
            () = &mut deadline, if timer_armed && has_deadline => Step::Stop,
            () = tx.closed() => Step::Stop,
            _ = stopped(&mut stop) => Step::Stop,
        };
        let rearm = !timer_armed && !w.stream.is_waiting_fresh();
        let ev = match step {
            Step::Event(Some(ev)) => {
                if rearm && ev.event != EventType::Error {
                    timer_armed = true;
                    next_bm = next_bookmark_time(Instant::now(), deadline_at, every);
                    if let Some(at) = next_bm {
                        bm_sleep.as_mut().reset(at);
                    }
                }
                ev
            }
            Step::FreshReady => {
                if rearm {
                    timer_armed = true;
                    next_bm = next_bookmark_time(Instant::now(), deadline_at, every);
                    if let Some(at) = next_bm {
                        bm_sleep.as_mut().reset(at);
                    }
                }
                continue;
            }
            // Sampled before the drain check inside `progress_bookmark_at`.
            Step::Tick => {
                let fired_at = next_bm.unwrap_or_else(Instant::now);
                next_bm = next_bookmark_time(Instant::now().max(fired_at), deadline_at, every);
                if let Some(at) = next_bm {
                    bm_sleep.as_mut().reset(at);
                }
                match w.stream.progress_bookmark_at(progress()) {
                    Some(ev) => ev,
                    None => continue,
                }
            }
            Step::Event(None) | Step::Stop => break,
        };
        let terminal = ev.event == EventType::Error;
        let mut buf = Vec::with_capacity(ev.body.len() + 32);
        if !frame(w.format, &ev, &mut buf) {
            break;
        }
        let sent = tokio::select! {
            r = tx.send(Bytes::from(buf)) => r.is_ok(),
            () = &mut deadline, if timer_armed && has_deadline => false,
            _ = stopped(&mut stop) => false,
        };
        if !sent || terminal {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::server::danger::ClientCertVerifier as _;
    use rustls_pki_types::{CertificateDer, UnixTime};

    #[test]
    fn request_client_cert_verifier_checks_der_syntax_and_pop_signatures() {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = RequestClientCertVerifier {
            subjects: Vec::new(),
            provider,
        };
        assert!(verifier.offer_client_auth());
        assert!(!verifier.client_auth_mandatory());

        // Malformed DER is rejected at the TLS layer.
        let bad_der = CertificateDer::from(vec![0x30_u8, 0x00]);
        assert!(
            verifier
                .verify_client_cert(&bad_der, &[], UnixTime::now())
                .is_err()
        );

        // Syntactically valid untrusted leaf cert is accepted at TLS, while
        // TLS 1.2 & 1.3 CertificateVerify PoP still rejects forged signatures.
        let ca = rk_authn::ClusterCa::generate(
            &rk_authn::CaBootstrapConfig::default(),
            &rk_authn::SystemClock,
        )
        .expect("generate test CA");
        let leaf = ca
            .sign_leaf(
                &rk_authn::LeafCertSpec::client("test-client", Vec::new()),
                &rk_authn::SystemClock,
            )
            .expect("sign test leaf");
        let leaf_der = CertificateDer::from(leaf.cert_der);
        assert!(
            verifier
                .verify_client_cert(&leaf_der, &[], UnixTime::now())
                .is_ok()
        );
        assert!(
            !verifier.supported_verify_schemes().is_empty(),
            "verifier must advertise supported CertificateVerify signature schemes"
        );
    }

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

    /// Builds a syntactically valid self-signed X.509 v3 ECDSA P-256 leaf
    /// certificate carrying an unknown critical extension (OID `1.3.6.1.4.1.99999.1`),
    /// returning `(cert_der, pkcs8_key_der)`.
    fn mint_leaf_with_unknown_critical_ext() -> (Vec<u8>, Vec<u8>) {
        use ring::rand::SystemRandom;
        use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};

        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("generate P-256 key");
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .expect("load P-256 key");

        // Version [0] EXPLICIT INTEGER 2 (v3)
        let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x01]);
        // ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
        let sig_alg = der_seq(&[&der_tlv(
            0x06,
            &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02],
        )]);
        // CN=crit-ext-client
        let atv = der_seq(&[
            &der_tlv(0x06, &[0x55, 0x04, 0x03]),
            &der_tlv(0x0C, b"crit-ext-client"),
        ]);
        let name = der_seq(&[&der_tlv(0x31, &atv)]);
        // Validity: 2020-01-01 .. 2040-01-01
        let validity = der_seq(&[
            &der_tlv(0x17, b"200101000000Z"),
            &der_tlv(0x17, b"400101000000Z"),
        ]);
        // SPKI: id-ecPublicKey + prime256v1 + BIT STRING uncompressed point
        let spki_alg = der_seq(&[
            &der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
            &der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
        ]);
        let mut pub_bits = vec![0x00_u8];
        pub_bits.extend_from_slice(kp.public_key().as_ref());
        let spki = der_seq(&[&spki_alg, &der_tlv(0x03, &pub_bits)]);

        // Unknown critical extension: OID 1.3.6.1.4.1.99999.1, critical=TRUE, value=NULL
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
        let sig = kp.sign(&rng, &tbs).expect("sign TBS");
        let mut sig_bits = vec![0x00_u8];
        sig_bits.extend_from_slice(sig.as_ref());
        let cert_der = der_seq(&[&tbs, &sig_alg, &der_tlv(0x03, &sig_bits)]);
        (cert_der, pkcs8.as_ref().to_vec())
    }

    fn run_in_memory_tls_handshake(
        server_cfg: &Arc<rustls::ServerConfig>,
        client_cfg: &Arc<rustls::ClientConfig>,
    ) -> Result<(), rustls::Error> {
        let mut server = rustls::ServerConnection::new(Arc::clone(server_cfg))?;
        let mut client = rustls::ClientConnection::new(
            Arc::clone(client_cfg),
            rustls_pki_types::ServerName::try_from("localhost").unwrap(),
        )?;
        let mut c2s = Vec::new();
        let mut s2c = Vec::new();
        for _ in 0..32 {
            c2s.clear();
            while client.wants_write() {
                client.write_tls(&mut c2s).expect("client write_tls");
            }
            if !c2s.is_empty() {
                let mut cur = std::io::Cursor::new(&c2s);
                server.read_tls(&mut cur).expect("server read_tls");
                server.process_new_packets()?;
            }
            s2c.clear();
            while server.wants_write() {
                server.write_tls(&mut s2c).expect("server write_tls");
            }
            if !s2c.is_empty() {
                let mut cur = std::io::Cursor::new(&s2c);
                client.read_tls(&mut cur).expect("client read_tls");
                client.process_new_packets()?;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                // Exchange one final flight so TLS 1.3 server CertificateVerify
                // alerts (sent post-ServerFinished) are processed by the client.
                if !client.wants_write() && !server.wants_write() {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    #[derive(Debug)]
    struct FixedClientCert(Arc<rustls::sign::CertifiedKey>);

    impl rustls::client::ResolvesClientCert for FixedClientCert {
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

    #[test]
    fn request_client_cert_verifier_intermediate_der_and_unknown_critical_ext() {
        use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = RequestClientCertVerifier {
            subjects: Vec::new(),
            provider: Arc::clone(&provider),
        };

        // (a) Valid leaf paired with a malformed intermediate DER MUST be rejected at TLS.
        let ca = rk_authn::ClusterCa::generate(
            &rk_authn::CaBootstrapConfig::default(),
            &rk_authn::SystemClock,
        )
        .expect("generate test CA");
        let leaf = ca
            .sign_leaf(
                &rk_authn::LeafCertSpec::client("test-client", Vec::new()),
                &rk_authn::SystemClock,
            )
            .expect("sign test leaf");
        let leaf_der = CertificateDer::from(leaf.cert_der);
        let bad_intermediate = CertificateDer::from(vec![0x30_u8, 0x00]);
        assert!(
            verifier
                .verify_client_cert(&leaf_der, &[bad_intermediate], UnixTime::now())
                .is_err(),
            "malformed intermediate DER must be rejected during TLS handshake"
        );
        // Valid intermediate (CA cert) alongside valid leaf is accepted.
        let good_intermediate = CertificateDer::from(ca.cert_der().to_vec());
        assert!(
            verifier
                .verify_client_cert(&leaf_der, &[good_intermediate], UnixTime::now())
                .is_ok(),
            "well-formed intermediate DER must be accepted"
        );

        // (b) Well-formed leaf carrying an unknown critical extension MUST NOT be rejected
        // by verify_client_cert, AND must still verify TLS 1.2 / 1.3 CertificateVerify PoP.
        let (crit_cert_bytes, crit_key_pkcs8) = mint_leaf_with_unknown_critical_ext();
        let crit_der = CertificateDer::from(crit_cert_bytes);
        assert!(
            webpki::EndEntityCert::try_from(&crit_der).is_err(),
            "sanity check: webpki rejects unknown critical extensions"
        );
        assert!(
            verifier
                .verify_client_cert(&crit_der, &[], UnixTime::now())
                .is_ok(),
            "well-formed leaf with unknown critical extension must pass verify_client_cert"
        );

        // Full in-memory TLS 1.3 AND TLS 1.2 handshakes verifying real PoP
        // (matching key succeeds; mismatched key fails).
        let server_leaf = ca
            .sign_leaf(
                &rk_authn::LeafCertSpec::server(
                    "localhost",
                    vec!["localhost".to_owned()],
                    Vec::new(),
                ),
                &rk_authn::SystemClock,
            )
            .expect("sign server leaf");
        let server_cfg = Arc::new(
            build_rustls_server_config(TlsConfig {
                cert_chain: vec![CertificateDer::from(server_leaf.cert_der)],
                key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    server_leaf.key_pkcs8_der.to_vec(),
                )),
                client_ca: vec![CertificateDer::from(ca.cert_der().to_vec())],
            })
            .expect("build server config"),
        );

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca.cert_der().to_vec()))
            .unwrap();
        let valid_signer = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                crit_key_pkcs8,
            )))
            .unwrap();
        let wrong_signer = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                leaf.key_pkcs8_der.to_vec(),
            )))
            .unwrap();

        for (label, version) in [
            ("TLS 1.3", &rustls::version::TLS13),
            ("TLS 1.2", &rustls::version::TLS12),
        ] {
            let valid_ck = Arc::new(rustls::sign::CertifiedKey::new(
                vec![crit_der.clone()],
                Arc::clone(&valid_signer),
            ));
            let client_ok = Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
                    .with_protocol_versions(&[version])
                    .unwrap()
                    .with_root_certificates(roots.clone())
                    .with_client_cert_resolver(Arc::new(FixedClientCert(valid_ck))),
            );
            assert!(
                run_in_memory_tls_handshake(&server_cfg, &client_ok).is_ok(),
                "{label}: well-formed leaf with unknown critical ext + valid key must complete TLS"
            );

            let forged_ck = Arc::new(rustls::sign::CertifiedKey::new(
                vec![crit_der.clone()],
                Arc::clone(&wrong_signer),
            ));
            let client_forged = Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
                    .with_protocol_versions(&[version])
                    .unwrap()
                    .with_root_certificates(roots.clone())
                    .with_client_cert_resolver(Arc::new(FixedClientCert(forged_ck))),
            );
            assert!(
                run_in_memory_tls_handshake(&server_cfg, &client_forged).is_err(),
                "{label}: unknown critical ext leaf + wrong private key must fail PoP"
            );
        }
    }

    fn ephemeral_pipeline() -> Arc<ApiPipeline<rk_raft_store::RaftStore>> {
        use rk_raft_store::{MemCheckpointStore, RaftConfig, RaftStore};
        use rk_wal::{Geometry, MemStore};

        let geo = Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        let mem_wal = MemStore::new(geo).expect("mem wal");
        let (store, _) = RaftStore::open(
            mem_wal,
            MemCheckpointStore::default(),
            RaftConfig::default(),
        )
        .expect("open ephemeral raft store");
        Arc::new(ApiPipeline::new(store))
    }

    async fn post_test_cm(
        pipeline: &ApiPipeline<rk_raft_store::RaftStore>,
        target: &str,
        name: &str,
    ) -> serde_json::Value {
        let admin = Identity::new("system:admin").with_group("system:masters");
        let body = serde_json::to_vec(&serde_json::json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": name }
        }))
        .expect("encode cm");
        let reply = Box::pin(pipeline.handle(&RestRequest {
            method: Method::Post,
            target,
            accept: "application/json",
            content_type: "application/json",
            body: &body,
            identity: &admin,
            user_agent: "",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        }))
        .await;
        let RestReply::Response(r) = reply else {
            panic!("expected response");
        };
        assert_eq!(r.code, 201);
        serde_json::from_slice(&r.body).expect("json body")
    }

    async fn open_test_watch(
        pipeline: &ApiPipeline<rk_raft_store::RaftStore>,
        target: &str,
    ) -> WatchResponse {
        let admin = Identity::new("system:admin").with_group("system:masters");
        let RestReply::Watch(w) = Box::pin(pipeline.handle(&RestRequest {
            method: Method::Get,
            target,
            accept: "application/json",
            content_type: "application/json",
            body: &[],
            identity: &admin,
            user_agent: "",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        }))
        .await
        else {
            panic!("expected watch reply");
        };
        w
    }

    #[tokio::test]
    async fn watch_pump_advances_idle_bookmarks() {
        use rk_apiserver::pipeline::rv_string;
        use serde_json::Value;

        let pipeline = ephemeral_pipeline();
        let seeded = post_test_cm(&pipeline, "/api/v1/namespaces/default/configmaps", "seed").await;
        let start_rv = seeded
            .get("metadata")
            .and_then(|m| m.get("resourceVersion"))
            .and_then(Value::as_str)
            .expect("resourceVersion")
            .to_owned();

        let watch_target = format!(
            "/api/v1/namespaces/default/configmaps?watch=true&resourceVersion={start_rv}&allowWatchBookmarks=true"
        );
        let w = open_test_watch(&pipeline, &watch_target).await;

        // Advance store via writes outside the watched namespace.
        post_test_cm(&pipeline, "/api/v1/namespaces/other/configmaps", "other-1").await;
        post_test_cm(&pipeline, "/api/v1/namespaces/other/configmaps", "other-2").await;
        let target_progress = pipeline.store().watch_progress_revision();
        assert!(target_progress.get() > start_rv.parse::<u64>().expect("u64 rv"));

        let (tx, mut rx) = mpsc::channel(WATCH_BUFFER);
        let (stop_tx, stop_rx) = watch::channel(None);
        let p_clone = Arc::clone(&pipeline);
        let pump_task = tokio::spawn(pump(
            w,
            tx,
            move || p_clone.store().watch_progress_revision(),
            Duration::from_millis(20),
            stop_rx,
        ));

        let frame = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("bookmark within timeout")
            .expect("watch stream open");
        let parsed: Value = serde_json::from_slice(&frame).expect("valid json frame");
        assert_eq!(parsed.get("type").and_then(Value::as_str), Some("BOOKMARK"));
        let bm_rv = parsed
            .get("object")
            .and_then(|o| o.get("metadata"))
            .and_then(|m| m.get("resourceVersion"))
            .and_then(Value::as_str)
            .expect("bookmark rv");
        assert_eq!(bm_rv, rv_string(target_progress));
        stop_tx.send(Some(Instant::now())).expect("signal stop");
        pump_task.await.expect("pump task finished");
    }

    #[tokio::test]
    async fn watch_pump_opt_out_emits_no_bookmarks_and_preserves_events() {
        use std::sync::atomic::AtomicUsize;

        use rk_apiserver::pipeline::rv_string;
        use serde_json::Value;
        use tokio::sync::Notify;

        let pipeline = ephemeral_pipeline();
        post_test_cm(&pipeline, "/api/v1/namespaces/default/configmaps", "seed").await;
        let start_rv = rv_string(pipeline.store().current_revision());
        let no_bm_target = format!(
            "/api/v1/namespaces/default/configmaps?watch=true&resourceVersion={start_rv}&allowWatchBookmarks=false"
        );
        let w = open_test_watch(&pipeline, &no_bm_target).await;
        post_test_cm(&pipeline, "/api/v1/namespaces/other/configmaps", "other-1").await;

        let (tx, mut rx) = mpsc::channel(WATCH_BUFFER);
        let (stop_tx, stop_rx) = watch::channel(None);
        let ticks = Arc::new(AtomicUsize::new(0));
        let ticked = Arc::new(Notify::new());
        let ticks_cb = Arc::clone(&ticks);
        let ticked_cb = Arc::clone(&ticked);
        let p_clone = Arc::clone(&pipeline);
        let pump_task = tokio::spawn(pump(
            w,
            tx,
            move || {
                ticks_cb.fetch_add(1, Ordering::SeqCst);
                ticked_cb.notify_one();
                p_clone.store().watch_progress_revision()
            },
            Duration::from_millis(15),
            stop_rx,
        ));
        // Wait until at least two ticks have invoked the progress callback: by
        // the time tick #2 runs, tick #1's `progress_bookmark_at` (and any send
        // it would have attempted) has completely finished.
        tokio::time::timeout(Duration::from_secs(2), async {
            while ticks.load(Ordering::SeqCst) < 2 {
                ticked.notified().await;
            }
        })
        .await
        .expect("pump must run progress ticks within timeout");
        assert!(ticks.load(Ordering::SeqCst) >= 2);
        assert!(
            matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "allowWatchBookmarks=false must not emit bookmarks across ticks"
        );
        post_test_cm(
            &pipeline,
            "/api/v1/namespaces/default/configmaps",
            "live-after-ticks",
        )
        .await;
        let frame = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("live event within timeout")
            .expect("watch stream open");
        let parsed: Value = serde_json::from_slice(&frame).expect("valid json frame");
        assert_eq!(parsed.get("type").and_then(Value::as_str), Some("ADDED"));
        assert_eq!(
            parsed
                .get("object")
                .and_then(|o| o.get("metadata"))
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str),
            Some("live-after-ticks")
        );
        stop_tx.send(Some(Instant::now())).expect("signal stop");
        pump_task.await.expect("pump task finished");
    }
}
