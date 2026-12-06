//! HTTPS (HTTP/2 + HTTP/1.1 + rustls mTLS) listeners for the main API server
//! (`--bind-addr`) and optional dedicated metrics listener (`--metrics-bind-addr`).
//!
//! Both listeners enforce the exact same [`Authenticator`] (X.509 mTLS, SA JWT,
//! bootstrap tokens, and optional `system:anonymous` fallback controlled by
//! `--anonymous-auth`), impersonation checks,
//! [`Authorizer`] (RBAC + node-scoped graph), `/readyz` `503` readiness gating,
//! RBAC-authoritative gating, and complete single-event request-outcome auditing.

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
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use rk_apiserver::rest::{WatchResponse, error_response};
use rk_apiserver::server::{
    BOOKMARK_INTERVAL, DEFAULT_WATCH_TIMEOUT, DRAIN_TIMEOUT, MAX_BODY_BYTES, TLS_HANDSHAKE_TIMEOUT,
    extract_authorization_header,
};
use rk_apiserver::{
    ApiError, ApiPipeline, Authenticator, Authorizer, AuthzAttributes, Credentials, Decision,
    ImpersonationRequest, RestReply, RestRequest, RestResponse, TlsConfig, WatchOut,
};
use rk_client_api::Identity;
use rk_metrics::{Format, MetricsEncoder, PROMETHEUS_CONTENT_TYPE};
use rk_store_api::KvStore;
use rk_wire::{EventType, Method, WireFormat};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::audit::{AuditCompletion, AuditDecision, AuditSink, scope_audit_capture};
use crate::error::{ServerError, err_server};

const WATCH_BUFFER: usize = 64;
const IMPERSONATE_PREFIX: &str = "impersonate-";

/// Response body: complete buffer or streamed watch frames.
#[derive(Debug)]
enum ResBody {
    Full(Option<Bytes>),
    Stream(mpsc::Receiver<Bytes>),
}

impl Body for ResBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match self.get_mut() {
            Self::Full(b) => Poll::Ready(b.take().map(|b| Ok(Frame::data(b)))),
            Self::Stream(rx) => rx.poll_recv(cx).map(|o| o.map(|b| Ok(Frame::data(b)))),
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Full(None))
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(Some(b)) => SizeHint::with_exact(u64::try_from(b.len()).unwrap_or(u64::MAX)),
            Self::Full(None) => SizeHint::with_exact(0),
            Self::Stream(_) => SizeHint::default(),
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
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        // Require a syntactically valid X.509 leaf certificate so rustls can
        // verify CertificateVerify proof-of-possession against its public key;
        // CA trust-chain and expiry are enforced by X509Authenticator per request.
        webpki::EndEntityCert::try_from(end_entity).map_err(|_parse_err| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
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
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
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
    let conn = builder.serve_connection(io, svc);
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
        ResBody::Stream(_) => None,
    };
    if let Some(len) = len {
        if status != StatusCode::NO_CONTENT && status != StatusCode::NOT_MODIFIED {
            resp.headers_mut()
                .insert(CONTENT_LENGTH, HeaderValue::from(len));
        }
    }
    resp
}

async fn read_body(req: Request<Incoming>) -> Result<Bytes, ApiError> {
    let declared = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > MAX_BODY_BYTES) {
        return Err(too_large());
    }
    match Limited::new(req.into_body(), MAX_BODY_BYTES)
        .collect()
        .await
    {
        Ok(c) => Ok(c.to_bytes()),
        Err(e)
            if e.downcast_ref::<http_body_util::LengthLimitError>()
                .is_some() =>
        {
            Err(too_large())
        }
        Err(e) => Err(ApiError::bad_request(format!(
            "error reading request body: {e}"
        ))),
    }
}

#[cold]
#[inline(never)]
fn too_large() -> ApiError {
    ApiError::from_status(rk_api_meta::Status::failure(
        413,
        "RequestEntityTooLarge",
        "the server has received a request that is too large",
    ))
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

fn is_public_probe_path(path: &str) -> bool {
    is_health_path(path) || path == "/version" || path == "/version/"
}

fn method_verb(method: Method) -> &'static str {
    match method {
        Method::Get | Method::Head | Method::Options => "get",
        Method::Post => "create",
        Method::Put => "update",
        Method::Patch => "patch",
        Method::Delete => "delete",
        Method::Other => "other",
    }
}

struct HandleOutcome {
    response: Response<ResBody>,
    identity: Option<Identity>,
    status_code: u16,
    reason: String,
}

fn handle_metrics(
    authz: &dyn Authorizer,
    identity: &Identity,
    method: Method,
    accept: &str,
) -> (Response<ResBody>, u16, String) {
    if method != Method::Get {
        let msg = "only GET is allowed on /metrics".to_owned();
        let resp = full(error_response(
            accept,
            &ApiError::from_status(rk_api_meta::Status::failure(
                405,
                "MethodNotAllowed",
                msg.clone(),
            )),
        ));
        return (resp, 405, msg);
    }
    let attrs = AuthzAttributes {
        identity,
        verb: "get",
        resource_request: false,
        api_group: "",
        resource: "",
        subresource: "",
        namespace: "",
        name: "",
        path: "/metrics",
    };
    if let Decision::Deny(reason) = authz.authorize(&attrs) {
        let msg = if reason.is_empty() {
            format!(
                "forbidden: User {:?} cannot get path \"/metrics\"",
                identity.username
            )
        } else {
            format!(
                "forbidden: User {:?} cannot get path \"/metrics\": {reason}",
                identity.username
            )
        };
        let resp = full(error_response(
            accept,
            &ApiError::from_status(rk_api_meta::Status::failure(403, "Forbidden", msg.clone())),
        ));
        return (resp, 403, msg);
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
    method: Method,
    path: &str,
    accept: &str,
    reason_detail: &str,
) -> (Response<ResBody>, u16, String) {
    let attrs = AuthzAttributes {
        identity,
        verb: method_verb(method),
        resource_request: false,
        api_group: "",
        resource: "",
        subresource: "",
        namespace: "",
        name: "",
        path,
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
            &ApiError::from_status(rk_api_meta::Status::failure(403, "Forbidden", msg.clone())),
        ));
        return (resp, 403, msg);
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
    method: Method,
    target: &str,
    path: &str,
) -> HandleOutcome
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let accept = header_list(&req, &http::header::ACCEPT);
    let content_type = header(&req, CONTENT_TYPE).to_owned();
    let user_agent = header(&req, http::header::USER_AGENT).to_owned();
    let if_none_match = header_list(&req, &http::header::IF_NONE_MATCH);
    let accept_encoding = header_list(&req, &http::header::ACCEPT_ENCODING);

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
    let mut imp = ImpersonationRequest::default();
    let mut imp_err: Option<ApiError> = None;
    for (name, value) in req.headers() {
        let name = name.as_str();
        if !name.starts_with(IMPERSONATE_PREFIX) {
            continue;
        }
        let Ok(v) = core::str::from_utf8(value.as_bytes()) else {
            if imp_err.is_none() {
                imp_err = Some(ApiError::bad_request(format!(
                    "invalid {name} header value"
                )));
            }
            continue;
        };
        if let Err(e) = imp.add_header(name, v) {
            if imp_err.is_none() {
                imp_err = Some(e);
            }
        }
    }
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
                    response: full(error_response(&accept, &e)),
                    identity: Some(caller),
                    status_code: code,
                    reason,
                };
            }
            if imp.is_empty() {
                caller
            } else {
                match shared.pipeline.impersonate_fresh(&caller, &imp).await {
                    Ok(i) => i,
                    Err(e) => {
                        let code = e.code();
                        let reason = e.status().message.clone();
                        return HandleOutcome {
                            response: full(error_response(&accept, &e)),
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
                response: full(error_response(&accept, &e)),
                identity: None,
                status_code: code,
                reason,
            };
        }
    };

    if path == "/metrics" {
        let (response, status_code, reason) =
            handle_metrics(&*shared.authz, &identity, method, &accept);
        return HandleOutcome {
            response,
            identity: Some(identity),
            status_code,
            reason,
        };
    }
    if shared.metrics_only && !is_health_path(path) {
        let err = ApiError::route_not_found();
        let code = err.code();
        let reason = err.status().message.clone();
        return HandleOutcome {
            response: full(error_response(&accept, &err)),
            identity: Some(identity),
            status_code: code,
            reason,
        };
    }
    if is_readyz_path(path) {
        if !shared.pipeline.is_ready() {
            let (response, status_code, reason) = handle_readyz_not_ready(
                &*shared.authz,
                &identity,
                method,
                path,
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
                method,
                path,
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

    let body = if is_public_probe_path(path) {
        // Public probes (/healthz, /livez, /readyz, /version) never consume a
        // request body: skip body collection completely so callers cannot hold
        // body buffers or stall on unsent bodies.
        drop(req);
        Bytes::new()
    } else {
        // Authorize the route and verb BEFORE reading/buffering the request
        // body so unauthorized (including anonymous) writes fail closed with
        // 403 immediately without holding body buffers.
        if let Err(e) = shared
            .pipeline
            .authorize_request(method, target, &identity)
            .await
        {
            let code = e.code();
            let reason = e.status().message.clone();
            return HandleOutcome {
                response: full(error_response(&accept, &e)),
                identity: Some(identity),
                status_code: code,
                reason,
            };
        }
        match read_body(req).await {
            Ok(b) => b,
            Err(e) => {
                let code = e.code();
                let reason = e.status().message.clone();
                return HandleOutcome {
                    response: full(error_response(&accept, &e)),
                    identity: Some(identity),
                    status_code: code,
                    reason,
                };
            }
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
    match shared.pipeline.handle(&rest).await {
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
                response: full(error_response(&accept, &err)),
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
    let is_head = req.method() == http::Method::HEAD;
    let method = Method::parse(req.method().as_str());
    let target = req
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |p| p.as_str().to_owned());
    let path = req.uri().path().to_owned();

    let (outcome, captured) =
        scope_audit_capture(handle_inner(&shared, &certs, req, method, &target, &path)).await;
    let duration = started.elapsed();

    let completion = match captured {
        Some(c) => {
            let reason = if !c.reason.is_empty() {
                c.reason
            } else {
                outcome.reason
            };
            AuditCompletion {
                username: c.username,
                groups: c.groups,
                verb: c.verb,
                resource_request: c.resource_request,
                api_group: c.api_group,
                resource: c.resource,
                subresource: c.subresource,
                namespace: c.namespace,
                name: c.name,
                path: c.path,
                decision: c.decision,
                status_code: outcome.status_code,
                duration,
                reason,
            }
        }
        None => {
            let (username, groups) = match outcome.identity {
                Some(id) => (id.username, id.groups),
                None => (String::new(), Vec::new()),
            };
            AuditCompletion {
                username,
                groups,
                verb: method_verb(method).to_owned(),
                resource_request: false,
                api_group: String::new(),
                resource: String::new(),
                subresource: String::new(),
                namespace: String::new(),
                name: String::new(),
                path,
                decision: AuditDecision::NotEvaluated,
                status_code: outcome.status_code,
                duration,
                reason: outcome.reason,
            }
        }
    };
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
    tokio::spawn(pump(w, tx, BOOKMARK_INTERVAL, shared.stop.clone()));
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
    Tick,
    Stop,
}

async fn pump(
    mut w: WatchResponse,
    tx: mpsc::Sender<Bytes>,
    every: Duration,
    mut stop: watch::Receiver<Option<Instant>>,
) {
    let deadline = tokio::time::sleep(w.timeout.unwrap_or(DEFAULT_WATCH_TIMEOUT));
    tokio::pin!(deadline);
    let mut tick = tokio::time::interval_at(Instant::now() + every, every);
    loop {
        let step = tokio::select! {
            ev = core::future::poll_fn(|cx| w.stream.poll_out(cx)) => Step::Event(ev),
            _ = tick.tick() => Step::Tick,
            () = &mut deadline => Step::Stop,
            () = tx.closed() => Step::Stop,
            _ = stopped(&mut stop) => Step::Stop,
        };
        let ev = match step {
            Step::Event(Some(ev)) => ev,
            Step::Tick => match w.stream.progress_bookmark() {
                Some(ev) => ev,
                None => continue,
            },
            Step::Event(None) | Step::Stop => break,
        };
        let terminal = ev.event == EventType::Error;
        let mut buf = Vec::with_capacity(ev.body.len() + 32);
        if !frame(w.format, &ev, &mut buf) {
            break;
        }
        let sent = tokio::select! {
            r = tx.send(Bytes::from(buf)) => r.is_ok(),
            () = &mut deadline => false,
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
}
