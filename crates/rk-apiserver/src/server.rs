//! hyper HTTP/1.1 + HTTP/2 (auto-detected, ALPN `h2` / `http/1.1` over TLS)
//! ingress for [`ApiPipeline`].
//!
//! * Optional rustls TLS with optional mTLS: verified client certificate
//!   chains are handed to the [`Authenticator`] (x509 → `Identity`).
//! * Bodies are capped at [`MAX_BODY_BYTES`] (`413`).
//! * `Warning: 299 - "…"` headers carry `fieldValidation=Warn` findings.
//! * Watches stream newline-delimited JSON or length-prefixed protobuf frames
//!   (`application/vnd.kubernetes.protobuf;stream=watch`) from a dedicated
//!   task with `timeoutSeconds`, periodic progress `BOOKMARK`s and
//!   disconnect detection.
//! * `Impersonate-User` / `-Uid` / `-Group` / `-Extra-*` headers are
//!   authorized for the original caller ([`crate::auth::impersonate`]) before
//!   the request runs as the impersonated identity.
//! * TLS handshakes are bounded by [`TLS_HANDSHAKE_TIMEOUT`].
//! * Watch frames are sent with backpressure, but every `send` races the
//!   watch deadline (`timeoutSeconds`) and server shutdown, so a stalled
//!   client can never pin the pump task.
//! * Connect subresources (`pods/log|exec|attach|portforward`,
//!   `pods|services|nodes/proxy`) are handed — after authentication and
//!   impersonation, before any body is read — to the optional
//!   [`NodeProxy`](crate::node_proxy::NodeProxy) ([`ApiServer::with_node_proxy`]);
//!   connections are served with HTTP/1.1 upgrade support.
//! * Requests for a group-version a remote `APIService` serves are proxied
//!   — after authentication and impersonation, before any body is read —
//!   to its extension API server ([`crate::aggregation`]); a pipeline with
//!   the aggregation layer also gets its background controller.
//! * Discovery / OpenAPI documents answer `If-None-Match` with `304` and
//!   carry their `ETag` / `Vary` / `Cache-Control` / `Content-Encoding`
//!   headers ([`RestResponse::headers`](crate::rest::RestResponse)).
//! * List-valued request headers (`Accept`, `Accept-Encoding`,
//!   `If-None-Match`) sent as several field lines are combined with `, `
//!   (RFC 9110 §5.3) before negotiation.
//! * `HEAD` answers carry the `Content-Length` of the `GET` representation
//!   but an empty body ([`ResBody::Empty`], so no DATA frame is ever sent
//!   over HTTP/2); `304 Not Modified` has no body and no synthesized
//!   `Content-Length: 0`.
//! * Graceful shutdown flips `/readyz` to failing (upstream
//!   `[-]shutdown failed: reason withheld`, `500`) while `/livez` and
//!   `/healthz` stay `200`, stops accepting and drains every connection
//!   against **one shared deadline** ([`DRAIN_TIMEOUT`] from the shutdown
//!   request), after which the remaining connections are aborted.

use core::convert::Infallible;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderValue};
use http::{Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use rk_apf::{ApfConfig, ApfController, ApfError, Permit, WorkEstimate};
use rk_store_api::{KvStore, Revision};
use rk_wire::{EventType, Method, WireFormat};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::auth::{AnonymousAuthenticator, Authenticator, Credentials, ImpersonationRequest};
use crate::error::ApiError;
use crate::node_proxy::{NodeProxy, ProxyRoute};
use crate::pipeline::ApiPipeline;
use crate::rest::{RestReply, RestRequest, RestResponse, WatchOut, WatchResponse, error_response};

/// Maximum request body (`3 MiB`, upstream `MaxRequestBodyBytes`).
pub const MAX_BODY_BYTES: usize = 3 * 1024 * 1024;
/// Default watch lifetime when `timeoutSeconds` is unset (upstream picks a
/// random value in `[30m, 60m)`; we use the lower bound).
pub const DEFAULT_WATCH_TIMEOUT: Duration = Duration::from_secs(1800);
/// Progress-bookmark cadence for `allowWatchBookmarks=true` watches.
pub const BOOKMARK_INTERVAL: Duration = Duration::from_secs(60);
/// Bounded graceful-shutdown drain (one deadline shared by every connection).
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// TLS handshake bound (upstream `http.Server` `TLSHandshakeTimeout`-style
/// 10 s guard against slowloris handshakes).
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default request body read bound (`408 Request Timeout`), preventing a
/// stalled upload from pinning an APF concurrency seat indefinitely.
pub const DEFAULT_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Per-watch frame buffer.
const WATCH_BUFFER: usize = 64;

/// Server TLS material.
#[derive(Debug)]
pub struct TlsConfig {
    /// Serving certificate chain (leaf first).
    pub cert_chain: Vec<CertificateDer<'static>>,
    /// Serving key.
    pub key: PrivateKeyDer<'static>,
    /// Client CA bundle. Non-empty enables optional mTLS (unauthenticated
    /// clients are still admitted and fall through to other authenticators).
    pub client_ca: Vec<CertificateDer<'static>>,
}

impl TlsConfig {
    /// Builds the rustls server config (ring provider, ALPN `h2`,
    /// `http/1.1`).
    pub fn into_rustls(self) -> Result<rustls::ServerConfig, ApiError> {
        let tls_err = |e: &dyn core::fmt::Display| ApiError::internal(format!("tls: {e}"));
        // The ring provider is the workspace TLS backend (no aws-lc / PQ KEMs).
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| tls_err(&e))?;
        let builder = if self.client_ca.is_empty() {
            builder.with_no_client_auth()
        } else {
            let mut roots = rustls::RootCertStore::empty();
            for c in self.client_ca {
                roots.add(c).map_err(|e| tls_err(&e))?;
            }
            let v = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .allow_unauthenticated()
            .build()
            .map_err(|e| tls_err(&e))?;
            builder.with_client_cert_verifier(v)
        };
        let mut cfg = builder
            .with_single_cert(self.cert_chain, self.key)
            .map_err(|e| tls_err(&e))?;
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(cfg)
    }
}

/// Response body error (only a streamed upstream body can fail).
pub type BodyError = Box<dyn std::error::Error + Send + Sync>;

/// Response body: a complete buffer, a bounded watch-frame channel, a
/// streamed node-proxy upstream body, or no body at all.
#[derive(Debug)]
pub enum ResBody {
    /// Complete body (taken on first poll).
    Full(Option<Bytes>),
    /// Streamed watch frames.
    Stream(mpsc::Receiver<Bytes>),
    /// Streamed kubelet / backend body (`pods/log`, `*/proxy`).
    Proxied(crate::node_proxy::ProxyBody),
    /// No body, and no exact size hint: hyper neither sends DATA nor
    /// synthesizes `Content-Length` (`HEAD`, `304`).
    Empty,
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
            Self::Proxied(b) => Pin::new(b)
                .poll_frame(cx)
                .map(|o| o.map(|r| r.map_err(BodyError::from))),
            Self::Empty => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Proxied(b) => b.is_end_stream(),
            _ => matches!(self, Self::Full(None) | Self::Empty),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(Some(b)) => SizeHint::with_exact(u64::try_from(b.len()).unwrap_or(u64::MAX)),
            Self::Full(None) => SizeHint::with_exact(0),
            Self::Proxied(b) => b.size_hint(),
            Self::Stream(_) | Self::Empty => SizeHint::default(),
        }
    }
}

/// Impersonation headers observed on one handled HTTP request (allocated only
/// when at least one `Impersonate-*` header is present).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObservedImpersonation {
    /// `Impersonate-User` (`""` when absent).
    pub user: String,
    /// `Impersonate-Uid` (`""` when absent).
    pub uid: String,
    /// `Impersonate-Group` header values.
    pub groups: Vec<String>,
}

/// HTTP upgrade headers observed on one handled request/response (allocated
/// only when an `Upgrade` header is present on the request or response).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObservedUpgrade {
    /// Request `Upgrade` header (`""` when absent).
    pub request_upgrade: String,
    /// Response `Upgrade` header (`""` when absent).
    pub response_upgrade: String,
    /// Negotiated response subprotocol (`Sec-WebSocket-Protocol` or
    /// `X-Stream-Protocol-Version`, `""` when absent).
    pub protocol: String,
}

/// HTTP metadata recorded for one handled request when a request observer is
/// installed via [`ApiServer::with_request_observer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedRequest {
    /// HTTP method (`GET`, `HEAD`, `POST`, ...).
    pub method: String,
    /// Request target (`/path?query`).
    pub target: String,
    /// Combined `Accept` request header value.
    pub accept: String,
    /// Combined `If-None-Match` request header value.
    pub if_none_match: String,
    /// Combined `Accept-Encoding` request header value.
    pub accept_encoding: String,
    /// Request `Content-Type` header (`""` when absent).
    pub request_content_type: String,
    /// Whether the request requested server dry-run (`dryRun=All` in the query
    /// string or `DeleteOptions.dryRun` containing `"All"` in a `DELETE` body).
    pub dry_run: bool,
    /// HTTP response status code (`200`, `304`, `404`, ...).
    pub status: u16,
    /// Response `Content-Type` header (`""` when absent, e.g. `304`).
    pub content_type: String,
    /// Response `ETag` header (`""` when absent).
    pub etag: String,
    /// Response `Content-Encoding` header (`""` when absent).
    pub content_encoding: String,
    /// Response `Cache-Control` header (`""` when absent).
    pub cache_control: String,
    /// Impersonation headers when present (`None` on ordinary requests).
    pub impersonation: Option<Box<ObservedImpersonation>>,
    /// Upgrade headers when present (`None` on ordinary non-upgrade requests).
    pub upgrade: Option<Box<ObservedUpgrade>>,
}

/// Callback invoked once per handled HTTP request when configured on
/// [`ApiServer`].
pub type RequestObserver = Arc<dyn Fn(&ObservedRequest) + Send + Sync>;

/// Callback invoked when a watch stream emits a terminal `ERROR` event
/// carrying a non-zero Kubernetes `Status.code` (e.g. `410` on watch
/// compaction expiry). Receives `(request_target, status_code)`.
pub type WatchErrorObserver = Arc<dyn Fn(&str, u16) + Send + Sync>;

struct Shared<S: KvStore> {
    pipeline: Arc<ApiPipeline<S>>,
    authn: Arc<dyn Authenticator>,
    apf: Arc<ApfController>,
    node_proxy: Option<Arc<NodeProxy>>,
    bookmark_interval: Duration,
    observer: Option<RequestObserver>,
    watch_error_observer: Option<WatchErrorObserver>,
    body_read_timeout: Duration,
    /// `Some(drain deadline)` once shutdown started.
    stop: watch::Receiver<Option<Instant>>,
    /// [`WatchCloser`] epoch: every bump ends the watch streams in flight.
    watch_epoch: watch::Receiver<u64>,
}

/// Builder for the HTTP ingress.
pub struct ApiServer<S: KvStore> {
    pipeline: Arc<ApiPipeline<S>>,
    authn: Arc<dyn Authenticator>,
    apf: Arc<ApfController>,
    node_proxy: Option<Arc<NodeProxy>>,
    tls: Option<Arc<rustls::ServerConfig>>,
    bookmark_interval: Duration,
    observer: Option<RequestObserver>,
    watch_error_observer: Option<WatchErrorObserver>,
    body_read_timeout: Duration,
}

impl<S: KvStore> core::fmt::Debug for ApiServer<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ApiServer")
            .field("tls", &self.tls.is_some())
            .field("node_proxy", &self.node_proxy.is_some())
            .field("bookmark_interval", &self.bookmark_interval)
            .field("body_read_timeout", &self.body_read_timeout)
            .finish_non_exhaustive()
    }
}

/// Ends every watch stream in flight on a running server **gracefully**,
/// exactly as if each one's `timeoutSeconds` had elapsed: the response body
/// ends cleanly (no `ERROR` event), the server keeps serving, and watches
/// opened afterwards are unaffected.
///
/// Clients re-watch from their last observed `resourceVersion` (an object
/// event or a progress `BOOKMARK`); if compaction has since moved past it
/// they get `410 Gone` and relist. Test harnesses use it to force the
/// re-watch path deterministically instead of waiting minutes for client
/// watch timeouts.
#[derive(Clone, Debug)]
pub struct WatchCloser(Arc<watch::Sender<u64>>);

impl WatchCloser {
    /// Ends the watch streams currently in flight.
    pub fn end_watches(&self) {
        self.0.send_modify(|epoch| *epoch = epoch.wrapping_add(1));
    }
}

/// A running server.
#[derive(Debug)]
pub struct ServerHandle {
    addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
    watch_closer: WatchCloser,
}

impl ServerHandle {
    /// Bound address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// A handle that gracefully ends this server's in-flight watch streams.
    #[must_use]
    pub fn watch_closer(&self) -> WatchCloser {
        self.watch_closer.clone()
    }

    /// Graceful shutdown: readiness off, stop accepting, drain.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _sent = tx.send(());
        }
        drop((&mut self.task).await);
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        if self.shutdown.is_some() {
            self.task.abort();
        }
    }
}

impl<S> ApiServer<S>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    /// Plain-HTTP server with anonymous authentication and bootstrap APF.
    #[must_use]
    pub fn new(pipeline: Arc<ApiPipeline<S>>) -> Self {
        Self {
            pipeline,
            authn: Arc::new(AnonymousAuthenticator),
            apf: Arc::new(ApfController::with_bootstrap(ApfConfig::default())),
            node_proxy: None,
            tls: None,
            bookmark_interval: BOOKMARK_INTERVAL,
            observer: None,
            watch_error_observer: None,
            body_read_timeout: DEFAULT_BODY_READ_TIMEOUT,
        }
    }

    /// Request authenticator.
    #[must_use]
    pub fn with_authenticator(mut self, authn: impl Authenticator + 'static) -> Self {
        let authn: Arc<dyn Authenticator> = Arc::new(authn);
        if let Some(chain) = authn.token_review_chain() {
            self.pipeline.set_token_authenticator(chain);
        }
        self.pipeline.set_token_reviewer(Arc::downgrade(&authn));
        self.authn = authn;
        self
    }

    /// Custom API Priority and Fairness (APF) controller.
    #[must_use]
    pub fn with_apf(mut self, apf: Arc<ApfController>) -> Self {
        self.apf = apf;
        self
    }

    /// Enables TLS.
    pub fn with_tls(mut self, tls: TlsConfig) -> Result<Self, ApiError> {
        self.tls = Some(Arc::new(tls.into_rustls()?));
        Ok(self)
    }

    /// Serves the connect subresources through `proxy` (otherwise they are
    /// `404`, like any unknown subresource) and advertises them —
    /// `pods/{log,exec,attach,portforward,proxy}`, `services/proxy`,
    /// `nodes/proxy` — in legacy and aggregated discovery and OpenAPI
    /// ([`ApiCatalog::set_connect_subresources`](crate::catalog::ApiCatalog::set_connect_subresources)).
    #[must_use]
    pub fn with_node_proxy(mut self, proxy: Arc<NodeProxy>) -> Self {
        self.pipeline.catalog().set_connect_subresources(true);
        self.node_proxy = Some(proxy);
        self
    }

    /// Progress-bookmark cadence.
    #[must_use]
    pub const fn with_bookmark_interval(mut self, d: Duration) -> Self {
        self.bookmark_interval = d;
        self
    }

    /// Installs an optional per-request observer (for access logging or
    /// harness assertions on wire headers / status codes such as `304`).
    #[must_use]
    pub fn with_request_observer(
        mut self,
        observer: impl Fn(&ObservedRequest) + Send + Sync + 'static,
    ) -> Self {
        self.observer = Some(Arc::new(observer));
        self
    }

    /// Installs an optional observer called whenever a watch stream emits a
    /// terminal `ERROR` event carrying a Kubernetes `Status.code` (e.g. `410`).
    #[must_use]
    pub fn with_watch_error_observer(
        mut self,
        observer: impl Fn(&str, u16) + Send + Sync + 'static,
    ) -> Self {
        self.watch_error_observer = Some(Arc::new(observer));
        self
    }

    /// Request body read timeout (`408 Request Timeout`).
    #[must_use]
    pub const fn with_body_read_timeout(mut self, d: Duration) -> Self {
        self.body_read_timeout = d;
        self
    }

    /// Binds `addr` and serves. With the aggregation layer, the stored
    /// `APIService` routes are published before the listener accepts (a
    /// failure is retried before the first request is routed).
    pub async fn bind(self, addr: SocketAddr) -> std::io::Result<ServerHandle> {
        let l = TcpListener::bind(addr).await?;
        if self.pipeline.aggregation_needs_load() {
            let _retried_on_first_request = Box::pin(self.pipeline.aggregation_load()).await;
        }
        self.serve(l)
    }

    /// Serves an already-bound listener on the current tokio runtime.
    pub fn serve(self, listener: TcpListener) -> std::io::Result<ServerHandle> {
        let addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let (stop_tx, stop_rx) = watch::channel(None);
        let (epoch_tx, epoch_rx) = watch::channel(0_u64);
        let shared = Arc::new(Shared {
            pipeline: Arc::clone(&self.pipeline),
            authn: self.authn,
            apf: self.apf,
            node_proxy: self.node_proxy,
            bookmark_interval: self.bookmark_interval,
            observer: self.observer,
            watch_error_observer: self.watch_error_observer,
            body_read_timeout: self.body_read_timeout,
            stop: stop_rx,
            watch_epoch: epoch_rx,
        });
        if self.pipeline.aggregation_enabled() {
            // The availability / registration controller lives as long as
            // the server (it stops with the shutdown signal).
            drop(tokio::spawn(
                Arc::clone(&self.pipeline).run_aggregation_controller(shared.stop.clone()),
            ));
        }
        let acceptor = self.tls.map(tokio_rustls::TlsAcceptor::from);
        let task = tokio::spawn(accept_loop(
            listener,
            acceptor,
            shared,
            shutdown_rx,
            stop_tx,
        ));
        Ok(ServerHandle {
            addr,
            shutdown: Some(shutdown_tx),
            task,
            watch_closer: WatchCloser(Arc::new(epoch_tx)),
        })
    }
}

async fn accept_loop<S>(
    listener: TcpListener,
    acceptor: Option<tokio_rustls::TlsAcceptor>,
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
                    match acceptor {
                        None => Box::pin(serve_conn(TokioIo::new(stream), Vec::new(), shared)).await,
                        Some(a) => {
                            let Ok(Ok(tls)) =
                                tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, a.accept(stream)).await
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
                        }
                    }
                }));
            }
        }
    }
    shared.pipeline.begin_shutdown();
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

/// Resolves to the shared drain deadline once shutdown started.
async fn stopped(stop: &mut watch::Receiver<Option<Instant>>) -> Instant {
    match stop.wait_for(Option::is_some).await {
        Ok(d) => d.unwrap_or_else(Instant::now),
        // Sender gone: the accept loop ended without a deadline.
        Err(_) => Instant::now(),
    }
}

fn header(req: &Request<Incoming>, name: http::header::HeaderName) -> &str {
    req.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

/// A list-valued header (`#element` ABNF): every field line joined with
/// `, ` (RFC 9110 §5.3); non-visible-ASCII lines are skipped.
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

/// `Warning: 299 - "<text>"` value.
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

/// Converts a pipeline response; `head` answers a `HEAD` request (body
/// dropped, the `GET` representation's `Content-Length` kept). **Every**
/// response of [`handle`] — early authentication (`401`), impersonation
/// (`403`) and body-read errors included — goes through here, so a `HEAD`
/// never sends a body (no HTTP/2 DATA frame) whatever its status.
fn build(r: RestResponse, head: bool) -> Response<ResBody> {
    let not_modified = r.code == 304;
    let len = r.body.len();
    let body = if not_modified || head {
        ResBody::Empty
    } else {
        ResBody::Full(Some(Bytes::from(r.body)))
    };
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::from_u16(r.code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let h = resp.headers_mut();
    if head && !not_modified && r.code != 204 {
        h.insert(CONTENT_LENGTH, HeaderValue::from(len));
    }
    if !r.content_type.is_empty() {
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
    // At most as many `Warning` headers as the decoders retain diagnostics.
    for w in r.warnings.iter().take(rk_wire::json::MAX_FIELD_DIAGNOSTICS) {
        if let Some(v) = warning_value(w) {
            h.append(http::header::WARNING, v);
        }
    }
    resp
}

async fn read_body(req: Request<Incoming>, timeout: Duration) -> Result<Bytes, ApiError> {
    let declared = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > MAX_BODY_BYTES) {
        return Err(too_large());
    }
    match tokio::time::timeout(
        timeout,
        Limited::new(req.into_body(), MAX_BODY_BYTES).collect(),
    )
    .await
    {
        Ok(Ok(c)) => Ok(c.to_bytes()),
        Ok(Err(e))
            if e.downcast_ref::<http_body_util::LengthLimitError>()
                .is_some() =>
        {
            Err(too_large())
        }
        Ok(Err(e)) => Err(ApiError::bad_request(format!(
            "error reading request body: {e}"
        ))),
        Err(_elapsed) => Err(body_timeout()),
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

#[cold]
#[inline(never)]
fn body_timeout() -> ApiError {
    ApiError::from_status(rk_api_meta::Status::failure(
        408,
        "Timeout",
        "request body read timed out",
    ))
}

#[cold]
#[inline(never)]
fn apf_rejected_response(err: &ApfError, head: bool) -> Response<ResBody> {
    let json_resp = err.to_status_json_response();
    let (parts, body_str) = json_resp.into_parts();
    let bytes = Bytes::from(body_str);
    let len = bytes.len();
    let body = if head {
        ResBody::Empty
    } else {
        ResBody::Full(Some(bytes))
    };
    let mut resp = Response::new(body);
    *resp.status_mut() = parts.status;
    *resp.headers_mut() = parts.headers;
    if head {
        resp.headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from(len));
    }
    resp
}

/// Every impersonation header (`Impersonate-User`, `-Uid`, `-Group`,
/// `-Extra-*`) starts with this (lower-cased) prefix.
const IMPERSONATE_PREFIX: &str = "impersonate-";

fn resp_header(resp: &Response<ResBody>, name: http::header::HeaderName) -> String {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned()
}

struct RequestMeta<'a> {
    method: Method,
    head: bool,
    target: &'a str,
    accept: &'a str,
    content_type: &'a str,
    user_agent: &'a str,
    if_none_match: &'a str,
    accept_encoding: &'a str,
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
    let method = Method::parse(req.method().as_str());
    let observed_method = shared
        .observer
        .is_some()
        .then(|| req.method().as_str().to_owned());
    let target = req
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |p| p.as_str().to_owned());
    let head = method == Method::Head;
    let accept = header_list(&req, &http::header::ACCEPT);
    let content_type = header(&req, CONTENT_TYPE).to_owned();
    let user_agent = header(&req, http::header::USER_AGENT).to_owned();
    let if_none_match = header_list(&req, &http::header::IF_NONE_MATCH);
    let accept_encoding = header_list(&req, &http::header::ACCEPT_ENCODING);
    let impersonation = shared
        .observer
        .is_some()
        .then(|| {
            let mut user = String::new();
            let mut uid = String::new();
            let mut groups = Vec::new();
            for (name, value) in req.headers() {
                let n = name.as_str();
                if !n.starts_with(IMPERSONATE_PREFIX) {
                    continue;
                }
                let Ok(v) = core::str::from_utf8(value.as_bytes()) else {
                    continue;
                };
                match n {
                    crate::auth::IMPERSONATE_USER => v.clone_into(&mut user),
                    crate::auth::IMPERSONATE_UID => v.clone_into(&mut uid),
                    crate::auth::IMPERSONATE_GROUP => groups.push(v.to_owned()),
                    _ => {}
                }
            }
            (!user.is_empty() || !uid.is_empty() || !groups.is_empty())
                .then(|| Box::new(ObservedImpersonation { user, uid, groups }))
        })
        .flatten();
    let request_upgrade = if shared.observer.is_some() {
        header(&req, http::header::UPGRADE).to_owned()
    } else {
        String::new()
    };
    let meta = RequestMeta {
        method,
        head,
        target: &target,
        accept: &accept,
        content_type: &content_type,
        user_agent: &user_agent,
        if_none_match: &if_none_match,
        accept_encoding: &accept_encoding,
    };
    let (resp, dry_run) = handle_request(&shared, &certs, req, &meta).await;
    if let (Some(obs), Some(method_str)) = (&shared.observer, observed_method) {
        let response_upgrade = resp_header(&resp, http::header::UPGRADE);
        let protocol = {
            let ws = resp_header(
                &resp,
                http::header::HeaderName::from_static("sec-websocket-protocol"),
            );
            if ws.is_empty() {
                resp_header(
                    &resp,
                    http::header::HeaderName::from_static("x-stream-protocol-version"),
                )
            } else {
                ws
            }
        };
        let upgrade =
            (!request_upgrade.is_empty() || !response_upgrade.is_empty() || !protocol.is_empty())
                .then(|| {
                    Box::new(ObservedUpgrade {
                        request_upgrade,
                        response_upgrade,
                        protocol,
                    })
                });
        obs(&ObservedRequest {
            method: method_str,
            target,
            accept,
            if_none_match,
            accept_encoding,
            request_content_type: content_type,
            dry_run,
            status: resp.status().as_u16(),
            content_type: resp_header(&resp, CONTENT_TYPE),
            etag: resp_header(&resp, http::header::ETAG),
            content_encoding: resp_header(&resp, http::header::CONTENT_ENCODING),
            cache_control: resp_header(&resp, http::header::CACHE_CONTROL),
            impersonation,
            upgrade,
        });
    }
    resp
}

// One linear request flow (authn → impersonation → proxies → APF → body →
// pipeline); splitting it would only thread its locals through helpers.
#[allow(clippy::too_many_lines)]
async fn handle_request<S>(
    shared: &Arc<Shared<S>>,
    certs: &[Vec<u8>],
    req: Request<Incoming>,
    meta: &RequestMeta<'_>,
) -> (Response<ResBody>, bool)
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let authorization = req
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let chain: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
    let mut imp = ImpersonationRequest::default();
    let mut imp_err: Option<ApiError> = None;
    for (name, value) in req.headers() {
        let name = name.as_str();
        if !name.starts_with(IMPERSONATE_PREFIX) {
            continue;
        }
        // A malformed (non-UTF-8) `Impersonate-*` value must never be
        // skipped: that would run the request as the original caller. Valid
        // non-ASCII UTF-8 (`Renée`) is accepted like Go's string headers;
        // `HeaderValue::to_str` would reject it.
        let Ok(v) = core::str::from_utf8(value.as_bytes()) else {
            return (
                build(
                    error_response(
                        meta.accept,
                        &ApiError::bad_request(format!("invalid {name} header value")),
                    ),
                    meta.head,
                ),
                false,
            );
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
                return (build(error_response(meta.accept, &e), meta.head), false);
            }
            if imp.is_empty() {
                caller
            } else {
                match shared.pipeline.impersonate_fresh(&caller, &imp).await {
                    Ok(i) => i,
                    Err(e) => return (build(error_response(meta.accept, &e), meta.head), false),
                }
            }
        }
        Err(e) => return (build(error_response(meta.accept, &e), meta.head), false),
    };
    // Aggregated group-versions (a remote `APIService`): see `proxy_aggregated`.
    // Routes are (re)loaded before a request is routed — at first and after
    // a failed post-write relist. While that fails, `/apis…` requests are
    // `503`: never routed by stale routes, never served locally (the
    // pipeline refuses percent-encoded spellings the same way); other paths
    // are never aggregated.
    let mut routable = true;
    if shared.pipeline.aggregation_needs_load() {
        if let Err(e) = Box::pin(shared.pipeline.aggregation_load()).await {
            if req.uri().path().starts_with("/apis") {
                return (build(error_response(meta.accept, &e), meta.head), false);
            }
            routable = false;
        }
    }
    let route = if routable {
        shared.pipeline.aggregation_route(req.uri().path())
    } else {
        None
    };
    if let Some(route) = route {
        return (
            Box::pin(proxy_aggregated(shared, route, &identity, req, meta)).await,
            false,
        );
    }
    // Long-running connect/proxy subresources bypass APF seat acquisition
    // (matching upstream Kubernetes APF longRunningRequestCheck semantics).
    if let Some(np) = &shared.node_proxy {
        if let Some(route) = ProxyRoute::parse(req.uri().path()) {
            let stop = shared.stop.clone();
            let resp = Box::pin(np.serve(&shared.pipeline, &identity, route, req, stop))
                .await
                .unwrap_or_else(|e| build(error_response(meta.accept, &e), meta.head));
            return (resp, false);
        }
    }
    let apf_req = crate::rest::apf_request_info(
        req.method().as_str(),
        meta.method,
        meta.target,
        req.uri(),
        &identity,
    );
    let permit = match shared.apf.acquire(&apf_req, WorkEstimate::single()).await {
        Ok(p) => p,
        Err(err) => return (apf_rejected_response(&err, meta.head), false),
    };
    let body = match read_body(req, shared.body_read_timeout).await {
        Ok(b) => b,
        Err(e) => {
            let mut resp = build(error_response(meta.accept, &e), meta.head);
            permit.write_http_headers(resp.headers_mut());
            return (resp, false);
        }
    };
    let dry_run = shared.observer.is_some()
        && crate::rest::observed_dry_run(meta.method, meta.target, meta.content_type, &body);
    let rest = RestRequest {
        method: meta.method,
        target: meta.target,
        accept: meta.accept,
        content_type: meta.content_type,
        body: &body,
        identity: &identity,
        user_agent: meta.user_agent,
        raw_items: false,
        if_none_match: meta.if_none_match,
        accept_encoding: meta.accept_encoding,
    };
    let resp = match shared.pipeline.handle(&rest).await {
        RestReply::Response(r) => {
            let mut resp = build(r, meta.head);
            permit.write_http_headers(resp.headers_mut());
            resp
        }
        RestReply::List(_) => {
            let mut resp = build(
                error_response(meta.accept, &ApiError::internal("unexpected raw list")),
                meta.head,
            );
            permit.write_http_headers(resp.headers_mut());
            resp
        }
        // `HEAD` never streams: the watch is dropped (cancelling it) and
        // only its headers are sent, so no DATA frame is ever emitted.
        RestReply::Watch(w) if meta.head => {
            permit.finish_watch_init();
            let mut resp = watch_headers(w.content_type, &w.warnings, ResBody::Empty);
            permit.write_http_headers(resp.headers_mut());
            resp
        }
        RestReply::Watch(w) => stream_watch(w, shared, permit, meta.target),
    };
    (resp, dry_run)
}

/// Proxies a request for a remote `APIService`'s group-version to its
/// extension API server ([`crate::aggregation::proxy`]), before any body is
/// read. Like every API request it passes API Priority and Fairness first
/// (classified exactly like local requests), except long-running ones —
/// decided by the request attributes alone (watches, `proxy`, connect
/// subresources: upstream `longRunningRequestCheck`), never by a
/// client-supplied `Upgrade` header, so an ordinary resource request cannot
/// bypass APF by attaching one; the seat is held until the response headers
/// (for discovery: the whole buffered document) arrive.
async fn proxy_aggregated<S>(
    shared: &Arc<Shared<S>>,
    route: Arc<crate::aggregation::Route>,
    identity: &rk_client_api::Identity,
    req: Request<Incoming>,
    meta: &RequestMeta<'_>,
) -> Response<ResBody>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let attrs =
        match crate::aggregation::proxy::request_attrs_of(req.method().as_str(), meta.target) {
            Ok(a) => a,
            Err(e) => return build(error_response(meta.accept, &e), meta.head),
        };
    let permit = if attrs.long_running {
        None
    } else {
        let apf_req = crate::rest::apf_request_info(
            req.method().as_str(),
            meta.method,
            meta.target,
            req.uri(),
            identity,
        );
        match shared.apf.acquire(&apf_req, WorkEstimate::single()).await {
            Ok(p) => Some(p),
            Err(err) => return apf_rejected_response(&err, meta.head),
        }
    };
    let stop = shared.stop.clone();
    let mut resp = Box::pin(crate::aggregation::proxy::serve(
        &shared.pipeline,
        route,
        identity,
        &attrs,
        req,
        stop,
    ))
    .await
    .unwrap_or_else(|e| build(error_response(meta.accept, &e), meta.head));
    if let Some(p) = &permit {
        p.write_http_headers(resp.headers_mut());
    }
    resp
}

fn stream_watch<S: KvStore>(
    w: WatchResponse,
    shared: &Shared<S>,
    permit: Permit,
    target: &str,
) -> Response<ResBody> {
    let (tx, rx) = mpsc::channel(WATCH_BUFFER);
    let mut resp = watch_headers(w.content_type, &w.warnings, ResBody::Stream(rx));
    permit.write_http_headers(resp.headers_mut());
    let init_permit = if w.stream.initial_events_done() {
        permit.finish_watch_init();
        None
    } else {
        Some(permit)
    };
    let pipeline = Arc::clone(&shared.pipeline);
    // Mark the current `WatchCloser` epoch synchronously BEFORE spawning `pump`
    // so an `end_watches()` call racing between `stream_watch` returning and
    // the spawned task's first poll is never missed.
    let mut watch_epoch = shared.watch_epoch.clone();
    watch_epoch.borrow_and_update();
    let watch_err_obs = shared
        .watch_error_observer
        .as_ref()
        .map(|obs| (Arc::clone(obs), target.to_owned()));
    tokio::spawn(pump(
        w,
        tx,
        move || pipeline.store().watch_progress_revision(),
        shared.bookmark_interval,
        shared.stop.clone(),
        watch_epoch,
        init_permit,
        watch_err_obs,
    ));
    resp
}

/// A `200` watch response carrying `body` (the event stream, or nothing
/// for `HEAD`) and the request's `Warning` headers (e.g. a deprecated
/// custom resource version).
fn watch_headers(ct: &'static str, warnings: &[String], body: ResBody) -> Response<ResBody> {
    let mut resp = Response::new(body);
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(ct));
    resp.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, private"),
    );
    for w in warnings.iter().take(rk_wire::json::MAX_FIELD_DIAGNOSTICS) {
        if let Some(v) = warning_value(w) {
            resp.headers_mut().append(http::header::WARNING, v);
        }
    }
    resp
}

/// Frames one encoded event.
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

/// Streams encoded watch events into the response body until the stream
/// ends, `timeoutSeconds` elapses, the client disconnects, the server
/// shuts down or a [`WatchCloser`] ends the watches in flight. Every `send` (bounded channel backpressure) races the same
/// deadline and shutdown signal.
///
/// For watches carrying an initial snapshot (`sendInitialEvents=true` or
/// unset-RV initial-snapshot watches), `init_permit` stays held until the
/// initial-events-end bookmark is emitted (or the hidden initial snapshot
/// finishes, checked before every live frame's send so a stalled live event
/// never keeps the seat) and is released automatically if the stream
/// terminates early.
#[allow(clippy::too_many_arguments)]
async fn pump(
    mut w: WatchResponse,
    tx: mpsc::Sender<Bytes>,
    progress: impl Fn() -> Revision + Send + 'static,
    every: Duration,
    mut stop: watch::Receiver<Option<Instant>>,
    mut epoch: watch::Receiver<u64>,
    mut init_permit: Option<Permit>,
    watch_err_obs: Option<(WatchErrorObserver, String)>,
) {
    let deadline = tokio::time::sleep(w.timeout.unwrap_or(DEFAULT_WATCH_TIMEOUT));
    tokio::pin!(deadline);
    let mut tick = tokio::time::interval_at(Instant::now() + every, every);
    loop {
        let step = tokio::select! {
            ev = core::future::poll_fn(|cx| {
                let p = w.stream.poll_out(cx);
                if matches!(p, Poll::Pending)
                    && init_permit.is_some()
                    && w.stream.initial_events_done()
                {
                    if let Some(permit) = init_permit.take() {
                        permit.finish_watch_init();
                    }
                }
                p
            }) => Step::Event(ev),
            _ = tick.tick() => Step::Tick,
            () = &mut deadline => Step::Stop,
            () = tx.closed() => Step::Stop,
            _ = stopped(&mut stop) => Step::Stop,
            Ok(()) = epoch.changed() => Step::Stop,
        };
        let ev = match step {
            Step::Event(Some(ev)) => ev,
            // Sampled before the drain check inside `progress_bookmark_at`.
            Step::Tick => match w.stream.progress_bookmark_at(progress()) {
                Some(ev) => ev,
                None => continue,
            },
            Step::Event(None) | Step::Stop => break,
        };
        let terminal = ev.event == EventType::Error;
        if terminal && ev.error_code != 0 {
            if let Some((obs, target)) = &watch_err_obs {
                obs(target, ev.error_code);
            }
        }
        let initial_end = ev.initial_events_end;
        // R5 P1-2: a single poll may consume a *hidden* initial-events-end
        // bookmark and return the first live event; the snapshot is then
        // already complete, so the watch-init seat is released BEFORE that
        // live frame's (possibly stalled) send. A visible
        // `k8s.io/initial-events-end` bookmark is still delivered first and
        // releases the seat right after its send below.
        if !initial_end && init_permit.is_some() && w.stream.initial_events_done() {
            if let Some(permit) = init_permit.take() {
                permit.finish_watch_init();
            }
        }
        let mut buf = Vec::with_capacity(ev.body.len() + 32);
        if !frame(w.format, &ev, &mut buf) {
            break;
        }
        let sent = tokio::select! {
            r = tx.send(Bytes::from(buf)) => r.is_ok(),
            () = &mut deadline => false,
            _ = stopped(&mut stop) => false,
            Ok(()) = epoch.changed() => false,
        };
        if !sent || terminal {
            break;
        }
        if initial_end {
            if let Some(permit) = init_permit.take() {
                permit.finish_watch_init();
            }
        }
    }
}
