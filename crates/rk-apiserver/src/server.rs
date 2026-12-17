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
use std::borrow::Cow;
use std::io::{Read as _, Write as _};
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
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::auth::{AnonymousAuthenticator, Authenticator, ConnPeer, ImpersonationRequest};
use crate::compaction::{CompactionConfig, CompactionHooks, CompactionStats, run_compaction_loop};
use crate::error::ApiError;
use crate::httpcache::ContentEncoding;
use crate::node_proxy::{NodeProxy, ProxyRoute};
use crate::pipeline::ApiPipeline;
use crate::rest::{
    RestReply, RestRequest, RestResponse, RestWatch, WatchOut, WatchResponse, error_response,
    error_response_for_request,
};

/// Maximum request body (`3 MiB`, upstream `MaxRequestBodyBytes`).
pub const MAX_BODY_BYTES: usize = 3 * 1024 * 1024;
/// Maximum simultaneous TCP connections accepted by [`ApiServer`] and the
/// single-binary HTTPS listeners (matching the bounded-accept pattern of
/// `rk-kubelet-streaming` and `rk-csi-node`).
pub const MAX_CONNECTIONS: usize = 4096;
/// Upstream's default `minRequestTimeout` (30 m). Built-in and custom
/// resource watches with `timeoutSeconds` unset or `0` live a random
/// `[30m, 60m)` derived from it (`rest::watch_timeout`); a stream
/// that sets no timeout at all uses it as is.
pub const DEFAULT_WATCH_TIMEOUT: Duration = Duration::from_secs(1800);
/// Progress-bookmark cadence for `allowWatchBookmarks=true` watches.
pub const BOOKMARK_INTERVAL: Duration = Duration::from_secs(60);
/// Pre-deadline bookmark lead time (upstream `cache_watcher.go:261`:
/// `c.deadline.Add(-2 * time.Second)`), so clients receive a bookmark near head
/// shortly before the watch expires and avoid a `410` relist
/// (`reflector.go:588,1058`).
pub const PRE_DEADLINE_BOOKMARK_LEAD: Duration = Duration::from_secs(2);
/// Upper bound on finite timer durations (30 years) so wrapping/huge positive
/// `timeoutSeconds` values never overflow `Instant::now() + timeout`.
const MAX_WATCH_TIMER: Duration = Duration::from_secs(30 * 365 * 86_400);

/// Computes a safe Tokio deadline from `start` + `timeout`, returning `None`
/// when `timeout` exceeds [`MAX_WATCH_TIMER`] (effectively unbounded).
#[must_use]
pub fn watch_deadline(start: Instant, timeout: Duration) -> Option<Instant> {
    (timeout <= MAX_WATCH_TIMER)
        .then(|| start.checked_add(timeout))
        .flatten()
}

/// Computes a safe `std::time::Instant` deadline from `start` + `timeout`,
/// returning `None` when `timeout` exceeds [`MAX_WATCH_TIMER`].
#[must_use]
pub(crate) fn std_watch_deadline(
    start: std::time::Instant,
    timeout: Duration,
) -> Option<std::time::Instant> {
    (timeout <= MAX_WATCH_TIMER)
        .then(|| start.checked_add(timeout))
        .flatten()
}

/// Next scheduled periodic or pre-deadline bookmark time (upstream
/// `cache_watcher.go:233-269`): the earlier of `now + every` and
/// `deadline - 2s`, or `None` once that target is no longer strictly in the
/// future.
#[must_use]
pub fn next_bookmark_time(
    now: Instant,
    deadline: Option<Instant>,
    every: Duration,
) -> Option<Instant> {
    let mut target = now.checked_add(every);
    if let Some(dl) = deadline {
        let pretimeout = dl.checked_sub(PRE_DEADLINE_BOOKMARK_LEAD)?;
        if target.is_none_or(|h| pretimeout < h) {
            target = Some(pretimeout);
        }
    }
    target.filter(|&at| at > now)
}

/// `std::time::Instant` variant of [`next_bookmark_time`] for
/// executor-independent timers ([`crate::loopback::LoopbackWatch`]).
#[must_use]
pub(crate) fn next_bookmark_std(
    now: std::time::Instant,
    deadline: Option<std::time::Instant>,
    every: Duration,
) -> Option<std::time::Instant> {
    let mut target = now.checked_add(every);
    if let Some(dl) = deadline {
        let pretimeout = dl.checked_sub(PRE_DEADLINE_BOOKMARK_LEAD)?;
        if target.is_none_or(|h| pretimeout < h) {
            target = Some(pretimeout);
        }
    }
    target.filter(|&at| at > now)
}
/// Bounded graceful-shutdown drain (one deadline shared by every connection).
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// TLS handshake bound (upstream `http.Server` `TLSHandshakeTimeout`-style
/// 10 s guard against slowloris handshakes).
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default request body read bound (`408 Request Timeout`), preventing a
/// stalled upload from pinning an APF concurrency seat indefinitely.
pub const DEFAULT_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Per-watch frame buffer (the MVCC cacher's watch ring already buffers and
/// handles slow-watcher eviction).
const WATCH_BUFFER: usize = 16;
/// Streaming zstd compression level for watch streams (low latency, high throughput).
const WATCH_ZSTD_LEVEL: i32 = 1;
/// Bounded sliding window log (`2^16 = 64 KiB`) per zstd watch stream.
const WATCH_ZSTD_WINDOW_LOG: u32 = 16;
/// Maximum zstd window log (`2^23 = 8 MiB`) accepted on incoming request bodies.
const MAX_REQUEST_ZSTD_WINDOW_LOG: u32 = 23;
/// Scratch buffer capacity threshold above which buffers are shrunk (64 KiB).
const WATCH_SCRATCH_SHRINK_BYTES: usize = 64 * 1024;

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
            Self::Proxied(b) => {
                let frame = Pin::new(&mut *b).poll_frame(cx);
                if b.delivery_expired(cx) {
                    return Poll::Ready(Some(Err(std::io::Error::from(
                        std::io::ErrorKind::TimedOut,
                    )
                    .into())));
                }
                frame.map(|o| o.map(|r| r.map_err(BodyError::from)))
            }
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

struct Shared<S: KvStore> {
    pipeline: Arc<ApiPipeline<S>>,
    authn: Arc<dyn Authenticator>,
    apf: Arc<ApfController>,
    node_proxy: Option<Arc<NodeProxy>>,
    bookmark_interval: Duration,
    observer: Option<RequestObserver>,
    body_read_timeout: Duration,
    /// `Some(drain deadline)` once shutdown started.
    stop: watch::Receiver<Option<Instant>>,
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
    body_read_timeout: Duration,
    compaction: Option<CompactionConfig>,
    max_connections: usize,
}

impl<S: KvStore> core::fmt::Debug for ApiServer<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ApiServer")
            .field("tls", &self.tls.is_some())
            .field("node_proxy", &self.node_proxy.is_some())
            .field("bookmark_interval", &self.bookmark_interval)
            .field("body_read_timeout", &self.body_read_timeout)
            .field("compaction", &self.compaction)
            .finish_non_exhaustive()
    }
}

/// A running server.
#[derive(Debug)]
pub struct ServerHandle {
    addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
    /// The periodic MVCC compactor ([`ApiServer::with_compaction`]); it stops on
    /// the same drain signal as the accept loop and is joined by [`Self::shutdown`].
    compactor: Option<JoinHandle<CompactionStats>>,
}

impl ServerHandle {
    /// Bound address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Graceful shutdown: readiness off, stop accepting, drain, then join the
    /// periodic compactor (it never outlives the returned future, so the store
    /// can be closed right after).
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _sent = tx.send(());
        }
        drop((&mut self.task).await);
        // The accept loop raised the stop signal while draining (and dropped its
        // sender on exit, which also stops the compactor if it died early).
        if let Some(compactor) = self.compactor.take() {
            drop(compactor.await);
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        if self.shutdown.is_some() {
            self.task.abort();
            if let Some(compactor) = &self.compactor {
                compactor.abort();
            }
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
        pipeline.bind_self();
        Self {
            pipeline,
            authn: Arc::new(AnonymousAuthenticator),
            apf: Arc::new(ApfController::with_bootstrap(ApfConfig::default())),
            node_proxy: None,
            tls: None,
            bookmark_interval: BOOKMARK_INTERVAL,
            observer: None,
            body_read_timeout: DEFAULT_BODY_READ_TIMEOUT,
            compaction: None,
            max_connections: MAX_CONNECTIONS,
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

    /// Request body read timeout (`408 Request Timeout`).
    #[must_use]
    pub const fn with_body_read_timeout(mut self, d: Duration) -> Self {
        self.body_read_timeout = d;
        self
    }

    /// Enables periodic time-based MVCC compaction over the server's store for
    /// the lifetime of this [`ApiServer`].
    #[must_use]
    pub const fn with_compaction(mut self, cfg: CompactionConfig) -> Self {
        self.compaction = Some(cfg);
        self
    }

    /// Maximum simultaneous TCP connections accepted (clamped to `>= 1`;
    /// defaults to [`MAX_CONNECTIONS`]).
    #[must_use]
    pub const fn with_max_connections(mut self, max: usize) -> Self {
        self.max_connections = max;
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
        let shared = Arc::new(Shared {
            pipeline: Arc::clone(&self.pipeline),
            authn: self.authn,
            apf: self.apf,
            node_proxy: self.node_proxy,
            bookmark_interval: self.bookmark_interval,
            observer: self.observer,
            body_read_timeout: self.body_read_timeout,
            stop: stop_rx,
        });
        if self.pipeline.aggregation_enabled() {
            // The availability / registration controller lives as long as
            // the server (it stops with the shutdown signal).
            drop(tokio::spawn(
                Arc::clone(&self.pipeline).run_aggregation_controller(shared.stop.clone()),
            ));
        }
        let compactor = self.compaction.filter(|c| c.is_enabled()).map(|cfg| {
            let pipeline = Arc::clone(&self.pipeline);
            let mut stop = shared.stop.clone();
            tokio::spawn(async move {
                // Resolves on the drain signal, or once the accept loop is gone.
                let stop_fut = async move {
                    let _stopped = stop.wait_for(Option::is_some).await;
                };
                Box::pin(run_compaction_loop(
                    pipeline.store(),
                    cfg,
                    CompactionHooks::default(),
                    stop_fut,
                ))
                .await
            })
        });
        let acceptor = self.tls.map(tokio_rustls::TlsAcceptor::from);
        let task = tokio::spawn(accept_loop(
            listener,
            acceptor,
            shared,
            shutdown_rx,
            stop_tx,
            self.max_connections.max(1),
        ));
        Ok(ServerHandle {
            addr,
            shutdown: Some(shutdown_tx),
            task,
            compactor,
        })
    }
}

async fn accept_loop<S>(
    listener: TcpListener,
    acceptor: Option<tokio_rustls::TlsAcceptor>,
    shared: Arc<Shared<S>>,
    mut shutdown: oneshot::Receiver<()>,
    stop_tx: watch::Sender<Option<Instant>>,
    max_connections: usize,
) where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let conn_permits = Arc::new(Semaphore::new(max_connections.max(1)));
    let mut conns: Vec<JoinHandle<()>> = Vec::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            res = listener.accept() => {
                let Ok((stream, peer_addr)) = res else {
                    // PERF-ALLOW(fast-polling-timer): transient accept error backoff
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                };
                conns.retain(|h| !h.is_finished());
                if conns.capacity() > 64 && conns.len() * 4 < conns.capacity() {
                    conns.shrink_to(conns.len().max(16));
                }
                let Ok(permit) = Arc::clone(&conn_permits).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                drop(stream.set_nodelay(true));
                let shared = Arc::clone(&shared);
                let acceptor = acceptor.clone();
                // PERF-ALLOW(spawn-in-loop): one task per accepted connection (bounded by conn_permits)
                conns.push(tokio::spawn(async move {
                    let _permit = permit;
                    match acceptor {
                        None => {
                            Box::pin(serve_conn(
                                TokioIo::new(stream),
                                peer_addr,
                                Arc::from([]),
                                shared,
                            ))
                            .await;
                        }
                        Some(a) => {
                            let Ok(Ok(tls)) =
                                tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, a.accept(stream)).await
                            else {
                                return;
                            };
                            let certs: Arc<[Box<[u8]>]> = tls
                                .get_ref()
                                .1
                                .peer_certificates()
                                .map_or_else(
                                    || Arc::from([]),
                                    |c| {
                                        c.iter()
                                            .map(|d| d.as_ref().to_vec().into_boxed_slice())
                                            .collect::<Vec<_>>()
                                            .into()
                                    },
                                );
                            Box::pin(serve_conn(TokioIo::new(tls), peer_addr, certs, shared)).await;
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

/// Maximum HTTP/1.1 request-head buffer and HTTP/2 header-list size (1 MiB
/// matching upstream Go `http.DefaultMaxHeaderBytes`, plus 64 KiB headroom).
/// Lifts Hyper's default 8 KiB HTTP/1.1 buffer up to `http::Uri`'s 65,534-byte
/// request-target ceiling (`u16` offsets in `http 1.6`) plus up to 1 MiB of
/// HTTP headers, preventing spurious `431 Request Header Fields Too Large` on
/// large `kubectl` queries and headers.
const MAX_HTTP_HEAD_BYTES: usize = 1024 * 1024 + 64 * 1024;
const MAX_HTTP2_HEADER_LIST_BYTES: u32 = 1024 * 1024 + 64 * 1024;

async fn serve_conn<S, I>(
    io: TokioIo<I>,
    peer_addr: SocketAddr,
    certs: Arc<[Box<[u8]>]>,
    shared: Arc<Shared<S>>,
) where
    S: KvStore + 'static,
    S::Watch: 'static,
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut stop = shared.stop.clone();
    let peer = Arc::new(ConnPeer::from_shared(certs));
    let mut builder = AutoBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .max_buf_size(MAX_HTTP_HEAD_BYTES);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(1024)
        .max_send_buf_size(64 * 1024)
        .initial_stream_window_size(256 * 1024)
        .initial_connection_window_size(1024 * 1024)
        .max_header_list_size(MAX_HTTP2_HEADER_LIST_BYTES)
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(20));
    let svc = hyper::service::service_fn(move |mut req: Request<Incoming>| {
        let shared = Arc::clone(&shared);
        let peer = Arc::clone(&peer);
        req.extensions_mut().insert(peer_addr);
        async move { Ok::<_, Infallible>(Box::pin(handle(shared, peer, req)).await) }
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

fn header_from(headers: &http::HeaderMap, name: http::header::HeaderName) -> &str {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

/// A list-valued header (`#element` ABNF): every field line joined with
/// `, ` (RFC 9110 §5.3); non-visible-ASCII lines are skipped. Borrows without
/// allocating for the 99.9% single-header-line (or absent) case.
fn header_list_cow<'a>(
    headers: &'a http::HeaderMap,
    name: &http::header::HeaderName,
) -> Cow<'a, str> {
    let mut first: Option<&'a str> = None;
    let mut out: Option<String> = None;
    for v in headers.get_all(name) {
        let Ok(v) = v.to_str() else {
            continue;
        };
        if v.trim().is_empty() {
            continue;
        }
        if let Some(buf) = &mut out {
            buf.push_str(", ");
            buf.push_str(v);
        } else if let Some(prev) = first {
            let mut buf = String::with_capacity(prev.len() + 2 + v.len());
            buf.push_str(prev);
            buf.push_str(", ");
            buf.push_str(v);
            out = Some(buf);
        } else {
            first = Some(v);
        }
    }
    match out {
        Some(s) => Cow::Owned(s),
        None => Cow::Borrowed(first.unwrap_or("")),
    }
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

/// Adds request-scope warnings (recorded outside dispatch, e.g. by
/// authentication; F-231) as `Warning: 299` headers AHEAD of the dispatch
/// warnings already on the response (upstream's recorder keeps record
/// order, and authentication runs first): a value is never repeated
/// (upstream dedupes per request), and the total stays within the
/// diagnostics cap.
fn append_request_warnings(h: &mut http::HeaderMap, warnings: &[String]) {
    if warnings.is_empty() {
        return;
    }
    let dispatch: Vec<HeaderValue> = h.get_all(http::header::WARNING).iter().cloned().collect();
    h.remove(http::header::WARNING);
    let mut kept: Vec<HeaderValue> = Vec::with_capacity(warnings.len() + dispatch.len());
    for v in warnings
        .iter()
        .filter_map(|w| warning_value(w.as_str()))
        .chain(dispatch)
    {
        if kept.len() >= rk_wire::json::MAX_FIELD_DIAGNOSTICS {
            break;
        }
        if !kept.contains(&v) {
            kept.push(v);
        }
    }
    for v in kept {
        h.append(http::header::WARNING, v);
    }
}

/// Converts a pipeline response; `head` answers a `HEAD` request (body
/// dropped, the `GET` representation's `Content-Length` kept). **Every**
/// response of [`handle`] — early authentication (`401`), impersonation
/// (`403`) and body-read errors included — goes through here, so a `HEAD`
/// never sends a body (no HTTP/2 DATA frame) whatever its status.
fn build(mut r: RestResponse, head: bool) -> Response<ResBody> {
    let not_modified = r.code == 304;
    let len = r.body_len();
    let body = if not_modified || head {
        ResBody::Empty
    } else {
        ResBody::Full(Some(r.take_bytes()))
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

fn parse_request_content_encoding(raw: &str) -> Result<ContentEncoding, ApiError> {
    let mut coding: Option<ContentEncoding> = None;
    for part in raw.split(',') {
        let tok = part.trim();
        if tok.is_empty() || tok.eq_ignore_ascii_case("identity") {
            continue;
        }
        if coding.is_some() {
            return Err(unsupported_content_encoding(raw));
        }
        if tok.eq_ignore_ascii_case("zstd") {
            coding = Some(ContentEncoding::Zstd);
        } else if tok.eq_ignore_ascii_case("gzip") || tok.eq_ignore_ascii_case("x-gzip") {
            coding = Some(ContentEncoding::Gzip);
        } else {
            return Err(unsupported_content_encoding(tok));
        }
    }
    Ok(coding.unwrap_or(ContentEncoding::Identity))
}

fn decompress_request_body(
    raw: Bytes,
    encoding: ContentEncoding,
    max_bytes: usize,
) -> Result<Bytes, ApiError> {
    if encoding == ContentEncoding::Identity || raw.is_empty() {
        return Ok(raw);
    }
    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    match encoding {
        ContentEncoding::Identity => Ok(raw),
        ContentEncoding::Zstd => {
            let out = crate::httpcache::zstd_decompress_bounded(
                raw.as_ref(),
                max_bytes,
                MAX_REQUEST_ZSTD_WINDOW_LOG,
            )
            .map_err(|e| match e {
                crate::httpcache::ZstdDecompressError::TooLarge => too_large(),
                crate::httpcache::ZstdDecompressError::Invalid(msg) => {
                    ApiError::bad_request(format!("invalid zstd request body: {msg}"))
                }
            })?;
            Ok(Bytes::from(out))
        }
        ContentEncoding::Gzip => {
            let mut out = Vec::with_capacity(raw.len().min(max_bytes));
            let dec = flate2::read::MultiGzDecoder::new(raw.as_ref());
            dec.take(cap)
                .read_to_end(&mut out)
                .map_err(|e| ApiError::bad_request(format!("invalid gzip request body: {e}")))?;
            if out.len() > max_bytes {
                return Err(too_large());
            }
            Ok(Bytes::from(out))
        }
    }
}

async fn read_body(
    headers: &http::HeaderMap,
    body: Incoming,
    timeout: Duration,
) -> Result<Bytes, ApiError> {
    let content_encoding = header_list_cow(headers, &http::header::CONTENT_ENCODING);
    let encoding = parse_request_content_encoding(content_encoding.as_ref())?;
    let declared = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > MAX_BODY_BYTES) {
        return Err(too_large());
    }
    let raw =
        match tokio::time::timeout(timeout, Limited::new(body, MAX_BODY_BYTES).collect()).await {
            Ok(Ok(c)) => c.to_bytes(),
            Ok(Err(e))
                if e.downcast_ref::<http_body_util::LengthLimitError>()
                    .is_some() =>
            {
                return Err(too_large());
            }
            Ok(Err(e)) => {
                return Err(ApiError::bad_request(format!(
                    "error reading request body: {e}"
                )));
            }
            Err(_elapsed) => return Err(body_timeout()),
        };
    decompress_request_body(raw, encoding, MAX_BODY_BYTES)
}

#[cold]
#[inline(never)]
fn unsupported_content_encoding(encoding: &str) -> ApiError {
    ApiError::from_status(rk_api_meta::Status::failure(
        415,
        "UnsupportedMediaType",
        format!("unsupported request Content-Encoding: {encoding}"),
    ))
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

/// Drops any response body when the request's classified authorization verb is
/// `head`, matching `rustkube-server-single`'s HTTPS listener.
///
/// Canonical `HEAD` (`preserve_content_length == true`) retains any
/// representation `Content-Length` on buffered/already-stripped responses
/// (RFC 9110 §9.3.2); non-canonical spellings (`head`, `Head`, `hEaD`, …)
/// normalize framing headers to `Content-Length: 0` (omitted on
/// `1xx`/`204`/`304`) with an empty body so HTTP/1.1 and HTTP/2 emit zero body
/// bytes cleanly.
fn strip_head_body(
    mut resp: Response<ResBody>,
    preserve_content_length: bool,
) -> Response<ResBody> {
    let status = resp.status();
    let has_body_length = !status.is_informational()
        && status != StatusCode::NO_CONTENT
        && status != StatusCode::NOT_MODIFIED;
    let empty_body = if preserve_content_length {
        ResBody::Empty
    } else {
        ResBody::Full(None)
    };
    let (len, dropped_stream) = match core::mem::replace(resp.body_mut(), empty_body) {
        ResBody::Full(body) => (body.map(|b| b.len()), false),
        ResBody::Stream(_) | ResBody::Proxied(_) => (None, true),
        ResBody::Empty => (None, false),
    };
    if dropped_stream {
        resp.headers_mut().remove(http::header::TRANSFER_ENCODING);
    }
    if preserve_content_length {
        if let Some(len) = len {
            if has_body_length {
                resp.headers_mut()
                    .insert(CONTENT_LENGTH, HeaderValue::from(len));
            }
        }
    } else {
        resp.headers_mut().remove(CONTENT_LENGTH);
        resp.headers_mut().remove(http::header::TRANSFER_ENCODING);
        if has_body_length {
            resp.headers_mut()
                .insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
        }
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
}

/// Zero-allocation header snapshot for timeout error formatting (`HeaderValue`
/// clones are `Bytes`-backed atomic refcounts; only multi-header `Accept`
/// allocates a comma-joined `String`).
enum TimeoutHeader {
    Empty,
    Single(http::HeaderValue),
    Multi(String),
}

impl TimeoutHeader {
    fn from_single(headers: &http::HeaderMap, name: http::header::HeaderName) -> Self {
        headers.get(name).cloned().map_or(Self::Empty, Self::Single)
    }

    fn from_list(headers: &http::HeaderMap, name: &http::header::HeaderName) -> Self {
        let mut iter = headers.get_all(name).iter();
        let Some(first) = iter.next() else {
            return Self::Empty;
        };
        if iter.next().is_none() {
            return Self::Single(first.clone());
        }
        Self::Multi(header_list_cow(headers, name).into_owned())
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Empty => "",
            Self::Single(v) => v.to_str().unwrap_or(""),
            Self::Multi(s) => s.as_str(),
        }
    }
}

struct TimeoutMeta {
    uri: http::Uri,
    accept: TimeoutHeader,
    user_agent: TimeoutHeader,
}

impl TimeoutMeta {
    fn from_parts(parts: &http::request::Parts) -> Self {
        Self {
            uri: parts.uri.clone(),
            accept: TimeoutHeader::from_list(&parts.headers, &http::header::ACCEPT),
            user_agent: TimeoutHeader::from_single(&parts.headers, http::header::USER_AGENT),
        }
    }

    #[cold]
    #[inline(never)]
    fn timeout_response(&self, head: bool, e: &ApiError) -> (Response<ResBody>, bool) {
        let target = self
            .uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        (
            build(
                error_response_for_request(
                    self.accept.as_str(),
                    target,
                    self.user_agent.as_str(),
                    e,
                ),
                head,
            ),
            false,
        )
    }
}

/// Serve under the deadline measured at receipt. Non-mutating bounded requests
/// run pinned in place (no `Box::pin`, single URL parse threaded into APF and
/// REST); mutating requests run via `serve_detached` so a pending write can
/// settle after the timeout response.
async fn serve_received<S>(
    shared: &Arc<Shared<S>>,
    peer: &Arc<ConnPeer>,
    parts: http::request::Parts,
    body: Incoming,
    head: bool,
    received: crate::request_deadline::Received,
    parsed: Result<(rk_wire::RequestInfo<'_>, Option<rk_wire::WireError>), rk_wire::WireError>,
) -> (Response<ResBody>, bool)
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    if !received.is_bounded() {
        return handle_request_parsed(shared, peer, parts, body, parsed).await;
    }
    let meta = TimeoutMeta::from_parts(&parts);
    if !received.is_mutating() {
        return received
            .serve(
                handle_request_parsed(shared, peer, parts, body, parsed),
                |e| meta.timeout_response(head, &e),
            )
            .await;
    }
    let (shared, peer) = (Arc::clone(shared), Arc::clone(peer));
    let handler = async move { handle_request(&shared, &peer, parts, body).await };
    received
        .serve_detached(handler, |e| meta.timeout_response(head, &e))
        .await
}

fn observed_upgrade(
    resp: &Response<ResBody>,
    request_upgrade: String,
) -> Option<Box<ObservedUpgrade>> {
    let response_upgrade = resp_header(resp, http::header::UPGRADE);
    let protocol = {
        let ws = resp_header(
            resp,
            http::header::HeaderName::from_static("sec-websocket-protocol"),
        );
        if ws.is_empty() {
            resp_header(
                resp,
                http::header::HeaderName::from_static("x-stream-protocol-version"),
            )
        } else {
            ws
        }
    };

    (!request_upgrade.is_empty() || !response_upgrade.is_empty() || !protocol.is_empty()).then(
        || {
            Box::new(ObservedUpgrade {
                request_upgrade,
                response_upgrade,
                protocol,
            })
        },
    )
}
async fn handle<S>(
    shared: Arc<Shared<S>>,
    peer: Arc<ConnPeer>,
    req: Request<Incoming>,
) -> Response<ResBody>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let (parts, body) = req.into_parts();
    let raw_method = parts.method.as_str();
    let method = Method::parse(raw_method);
    let head = method == Method::Head;
    // Clone the `Bytes`-backed `Uri` (zero heap allocation) so `target` and
    // `parsed_url` can borrow from it while `parts` moves into `serve_received`.
    let uri = parts.uri.clone();
    let target = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let mut url_scratch = rk_wire::UrlScratch::new();
    let parsed_url = rk_wire::parse_request_with_body_allow_dots_lenient(
        method,
        target,
        false,
        &mut url_scratch,
    );
    let received = crate::Received::from_parsed(parsed_url.as_ref());
    let is_head_verb = rk_wire::non_resource_verb(raw_method) == "head";
    let obs_capture = shared.observer.is_some().then(|| {
        let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
        let content_type = header_from(&parts.headers, CONTENT_TYPE);
        let if_none_match = header_list_cow(&parts.headers, &http::header::IF_NONE_MATCH);
        let accept_encoding = header_list_cow(&parts.headers, &http::header::ACCEPT_ENCODING);
        let mut user = String::new();
        let mut uid = String::new();
        let mut groups = Vec::new();
        for (name, value) in &parts.headers {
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
        let impersonation = (!user.is_empty() || !uid.is_empty() || !groups.is_empty())
            .then(|| Box::new(ObservedImpersonation { user, uid, groups }));
        (
            raw_method.to_owned(),
            target.to_owned(),
            accept.into_owned(),
            if_none_match.into_owned(),
            accept_encoding.into_owned(),
            content_type.to_owned(),
            header_from(&parts.headers, http::header::UPGRADE).to_owned(),
            impersonation,
        )
    });
    let ((mut resp, dry_run), authn_warnings) = match received {
        Ok(start) => {
            let served = serve_received(&shared, &peer, parts, body, head, start, parsed_url);
            crate::webhook::scope_request_warnings(served).await
        }
        Err(e) => {
            let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
            let user_agent = header_from(&parts.headers, http::header::USER_AGENT);
            (
                (
                    build(
                        error_response_for_request(accept.as_ref(), target, user_agent, &e),
                        head,
                    ),
                    false,
                ),
                Vec::new(),
            )
        }
    };
    append_request_warnings(resp.headers_mut(), &authn_warnings);
    if is_head_verb {
        resp = strip_head_body(resp, head);
    }
    if let (
        Some(obs),
        Some((
            method_str,
            obs_target,
            obs_accept,
            obs_inm,
            obs_ae,
            obs_ct,
            request_upgrade,
            impersonation,
        )),
    ) = (&shared.observer, obs_capture)
    {
        let upgrade = observed_upgrade(&resp, request_upgrade);
        obs(&ObservedRequest {
            method: method_str,
            target: obs_target,
            accept: obs_accept,
            if_none_match: obs_inm,
            accept_encoding: obs_ae,
            request_content_type: obs_ct,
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

/// Borrowed counterpart of [`extract_authorization_header`] (zero heap
/// allocations on the request hot path).
fn extract_authorization_header_borrowed(headers: &http::HeaderMap) -> Option<&str> {
    let mut auth_headers = headers.get_all(http::header::AUTHORIZATION).iter();
    match (auth_headers.next(), auth_headers.next()) {
        (None, _) => None,
        (Some(v), None) => match v.to_str() {
            Ok(s) => Some(s),
            Err(_) => Some("\0"),
        },
        (Some(_), Some(_)) => Some("\0"),
    }
}

/// Extracts a single valid UTF-8 `Authorization` header value, or returns a
/// fail-closed sentinel (`Some("\0")`) when a non-UTF-8 or duplicate
/// `Authorization` header is present so presented malformed credentials never
/// downgrade to anonymous authentication.
#[must_use]
pub fn extract_authorization_header(headers: &http::HeaderMap) -> Option<String> {
    extract_authorization_header_borrowed(headers).map(str::to_owned)
}

async fn handle_request<S>(
    shared: &Arc<Shared<S>>,
    peer: &ConnPeer,
    parts: http::request::Parts,
    body: Incoming,
) -> (Response<ResBody>, bool)
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let method = Method::parse(parts.method.as_str());
    let uri = parts.uri.clone();
    let target = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let mut url_scratch = rk_wire::UrlScratch::new();
    let parsed = rk_wire::parse_request_with_body_allow_dots_lenient(
        method,
        target,
        false,
        &mut url_scratch,
    );
    handle_request_parsed(shared, peer, parts, body, parsed).await
}

// One linear request flow (authn → impersonation → proxies → APF → body →
// pipeline); splitting it would only thread its locals through helpers.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
async fn handle_request_parsed<S>(
    shared: &Arc<Shared<S>>,
    peer: &ConnPeer,
    parts: http::request::Parts,
    body: Incoming,
    parsed: Result<(rk_wire::RequestInfo<'_>, Option<rk_wire::WireError>), rk_wire::WireError>,
) -> (Response<ResBody>, bool)
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let raw_method = parts.method.as_str();
    let method = Method::parse(raw_method);
    let head = method == Method::Head;
    let target = parts
        .uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
    let content_type = header_from(&parts.headers, CONTENT_TYPE);
    let user_agent = header_from(&parts.headers, http::header::USER_AGENT);
    let if_none_match = header_list_cow(&parts.headers, &http::header::IF_NONE_MATCH);
    let accept_encoding = header_list_cow(&parts.headers, &http::header::ACCEPT_ENCODING);
    let authorization = extract_authorization_header_borrowed(&parts.headers);
    let (imp, imp_err) = match ImpersonationRequest::from_http_headers(&parts.headers) {
        Ok(i) => (i, None),
        Err(e) => (ImpersonationRequest::default(), Some(e)),
    };
    let identity: Arc<rk_client_api::Identity> = match shared
        .authn
        .authenticate_arc(peer, authorization)
        .await
    {
        Ok(caller) => {
            if let Err(e) = crate::Received::check_active() {
                return (
                    build(
                        error_response_for_request(accept.as_ref(), target, user_agent, &e),
                        head,
                    ),
                    false,
                );
            }
            if let Some(e) = imp_err {
                return (
                    build(
                        error_response_for_request(accept.as_ref(), target, user_agent, &e),
                        head,
                    ),
                    false,
                );
            }
            if imp.is_empty() {
                caller
            } else {
                match shared
                    .pipeline
                    .impersonate_for_request_with_method(&caller, &imp, raw_method, target)
                    .await
                {
                    Ok(o) => Arc::new(o.identity),
                    Err(e) => {
                        return (
                            build(
                                error_response_for_request(accept.as_ref(), target, user_agent, &e),
                                head,
                            ),
                            false,
                        );
                    }
                }
            }
        }
        Err(e) => {
            return (
                build(
                    error_response_for_request(accept.as_ref(), target, user_agent, &e),
                    head,
                ),
                false,
            );
        }
    };
    // Aggregated group-versions (a remote `APIService`): see `proxy_aggregated`.
    // Routes are (re)loaded before a request is routed — at first and after
    // a failed post-write relist. While that fails, `/apis…` requests are
    // `503`: never routed by stale routes, never served locally (the
    // pipeline refuses percent-encoded spellings the same way); other paths
    // are never aggregated.
    // Only a current snapshot (loaded, epoch current) routes.
    let path = parts.uri.path();
    let route = match shared.pipeline.aggregation_route(path) {
        Ok(r) => r,
        Err(_not_loaded) => match Box::pin(shared.pipeline.aggregation_resolve(path)).await {
            Ok(r) => r,
            Err(e) if path.starts_with("/apis") => {
                return (
                    build(
                        error_response_for_request(accept.as_ref(), target, user_agent, &e),
                        head,
                    ),
                    false,
                );
            }
            Err(_) => None,
        },
    };
    if let Some(route) = route {
        let target_owned = target.to_owned();
        let accept_owned = accept.into_owned();
        let meta = RequestMeta {
            method,
            head,
            target: &target_owned,
            accept: &accept_owned,
        };
        let req = Request::from_parts(parts, body);
        return (
            Box::pin(proxy_aggregated(shared, route, &identity, req, &meta)).await,
            false,
        );
    }
    // Long-running connect/proxy subresources bypass APF seat acquisition
    // (matching upstream Kubernetes APF longRunningRequestCheck semantics).
    if let Some(np) = &shared.node_proxy {
        if let Some(route) = ProxyRoute::parse(path) {
            let accept_owned = accept.into_owned();
            let stop = shared.stop.clone();
            let req = Request::from_parts(parts, body);
            let resp = Box::pin(np.serve(&shared.pipeline, &identity, route, req, stop))
                .await
                .unwrap_or_else(|e| build(error_response(&accept_owned, &e), head));
            return (resp, false);
        }
    }
    let apf_fut = crate::rest::with_apf_request_info_parsed(
        raw_method,
        target,
        parsed.as_ref(),
        &identity,
        |apf_req| shared.apf.acquire_ref(apf_req, WorkEstimate::single()),
    );
    let permit = match apf_fut.await {
        Ok(p) => p,
        Err(err) => return (apf_rejected_response(&err, head), false),
    };
    crate::Received::enter_local_handler();
    let body = match read_body(&parts.headers, body, shared.body_read_timeout).await {
        Ok(b) => b,
        Err(e) => {
            let mut resp = build(
                error_response_for_request(accept.as_ref(), target, user_agent, &e),
                head,
            );
            permit.write_http_headers(resp.headers_mut());
            return (resp, false);
        }
    };
    let dry_run = shared.observer.is_some()
        && crate::rest::observed_dry_run(method, target, content_type, &body);
    let rest = RestRequest {
        method,
        target,
        accept: accept.as_ref(),
        content_type,
        body: &body,
        identity: &identity,
        user_agent,
        raw_items: false,
        if_none_match: if_none_match.as_ref(),
        accept_encoding: accept_encoding.as_ref(),
    };
    let reply = if method == Method::Delete && !body.is_empty() {
        shared
            .pipeline
            .handle_with_method_shared(raw_method, &rest)
            .await
    } else {
        let parsed_ref = match parsed {
            Ok((ref info, query_err)) => Ok((info, query_err)),
            Err(ref e) => Err(e),
        };
        shared
            .pipeline
            .handle_parsed_with_method_shared(raw_method, &rest, parsed_ref)
            .await
    };
    let resp = match reply {
        RestReply::Response(r) => {
            let mut resp = build(r, head);
            permit.write_http_headers(resp.headers_mut());
            resp
        }
        RestReply::List(_) => {
            let mut resp = build(
                error_response(accept.as_ref(), &ApiError::internal("unexpected raw list")),
                head,
            );
            permit.write_http_headers(resp.headers_mut());
            resp
        }
        // `HEAD` never streams: the watch is dropped (cancelling it) and
        // only its headers are sent, so no DATA frame is ever emitted.
        RestReply::Watch(w) if head => {
            permit.finish_watch_init();
            let mut resp =
                match crate::httpcache::negotiate_watch_encoding(accept_encoding.as_ref()) {
                    Some(enc) => watch_headers(w.content_type, enc, &w.warnings, ResBody::Empty),
                    None => watch_not_acceptable(accept.as_ref(), true),
                };
            permit.write_http_headers(resp.headers_mut());
            resp
        }
        RestReply::Watch(w) => {
            if let Some(enc) = crate::httpcache::negotiate_watch_encoding(accept_encoding.as_ref())
            {
                stream_watch(w, enc, shared, permit)
            } else {
                permit.finish_watch_init();
                let mut resp = watch_not_acceptable(accept.as_ref(), false);
                permit.write_http_headers(resp.headers_mut());
                resp
            }
        }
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

#[cold]
#[inline(never)]
fn watch_not_acceptable(accept: &str, head: bool) -> Response<ResBody> {
    let mut r = error_response(
        accept,
        &ApiError::from_status(rk_api_meta::Status::failure(
            406,
            "NotAcceptable",
            "none of the requested content-codings are supported",
        )),
    );
    r.headers.push(("Vary", "Accept-Encoding".to_owned()));
    build(r, head)
}

/// Target uncompressed byte batch size for coalescing immediately-ready watch
/// events before flushing a compressed watch chunk (`24 KiB`).
pub const WATCH_COALESCE_BYTES: usize = 24 * 1024;

/// Stateful per-watch streaming compressor with bounded sliding window and
/// coalesced flush support so bursts (e.g. WatchList initial snapshots) compress
/// across events while idle single events flush with sub-millisecond latency.
pub enum WatchCompressor {
    /// Uncompressed pass-through (zero copy when `WatchOut.framed` is populated).
    Identity,
    /// Streaming zstd compressor with bounded `WATCH_ZSTD_WINDOW_LOG` window.
    Zstd(Box<zstd::stream::write::Encoder<'static, Vec<u8>>>),
    /// Streaming gzip compressor (`Compression::fast()`).
    Gzip(Box<flate2::write::GzEncoder<Vec<u8>>>),
}

impl WatchCompressor {
    /// Creates a compressor for `encoding`, returning `(compressor, active_encoding)`
    /// (falling back to `Identity` if zstd encoder initialization fails).
    #[must_use]
    pub fn new(encoding: ContentEncoding) -> (Self, ContentEncoding) {
        match encoding {
            ContentEncoding::Identity => (Self::Identity, ContentEncoding::Identity),
            ContentEncoding::Zstd => {
                match zstd::stream::write::Encoder::new(Vec::with_capacity(4096), WATCH_ZSTD_LEVEL)
                    .and_then(|mut enc| {
                        enc.window_log(WATCH_ZSTD_WINDOW_LOG)?;
                        Ok(enc)
                    }) {
                    Ok(enc) => (Self::Zstd(Box::new(enc)), ContentEncoding::Zstd),
                    Err(_) => (Self::Identity, ContentEncoding::Identity),
                }
            }
            ContentEncoding::Gzip => (
                Self::Gzip(Box::new(flate2::write::GzEncoder::new(
                    Vec::with_capacity(4096),
                    flate2::Compression::fast(),
                ))),
                ContentEncoding::Gzip,
            ),
        }
    }

    /// Returns `true` when this compressor performs no compression (`Identity`).
    #[inline]
    #[must_use]
    pub const fn is_identity(&self) -> bool {
        matches!(self, Self::Identity)
    }

    /// Feeds one framed watch event into the streaming compressor without
    /// flushing yet (for coalescing bursts of immediately-ready events).
    pub fn write_frame(&mut self, raw: &[u8]) -> bool {
        match self {
            Self::Identity => false,
            Self::Zstd(enc) => enc.write_all(raw).is_ok(),
            Self::Gzip(enc) => enc.write_all(raw).is_ok(),
        }
    }

    /// Flushes all buffered compressed bytes and resets the scratch buffer
    /// (shrinking if it grew past `WATCH_SCRATCH_SHRINK_BYTES`).
    pub fn flush(&mut self) -> Option<Bytes> {
        match self {
            Self::Identity => None,
            Self::Zstd(enc) => {
                enc.flush().ok()?;
                let out = enc.get_mut();
                let chunk = Bytes::copy_from_slice(out);
                out.clear();
                if out.capacity() > WATCH_SCRATCH_SHRINK_BYTES {
                    *out = Vec::new();
                }
                Some(chunk)
            }
            Self::Gzip(enc) => {
                enc.flush().ok()?;
                let out = enc.get_mut();
                let chunk = Bytes::copy_from_slice(out);
                out.clear();
                if out.capacity() > WATCH_SCRATCH_SHRINK_BYTES {
                    *out = Vec::new();
                }
                Some(chunk)
            }
        }
    }

    /// Compresses `raw` and immediately flushes one wire chunk.
    pub fn compress_and_flush(&mut self, raw: &[u8]) -> Option<Bytes> {
        match self {
            Self::Identity => Some(Bytes::copy_from_slice(raw)),
            Self::Zstd(_) | Self::Gzip(_) => {
                if !self.write_frame(raw) {
                    return None;
                }
                self.flush()
            }
        }
    }

    /// Appends `raw` and finalizes the compressed stream with its EOF trailer.
    pub fn finish_with_final(self, raw: &[u8]) -> Option<Bytes> {
        match self {
            Self::Identity => Some(Bytes::copy_from_slice(raw)),
            Self::Zstd(mut enc) => {
                enc.write_all(raw).ok()?;
                let out = enc.finish().ok()?;
                (!out.is_empty()).then(|| Bytes::from(out))
            }
            Self::Gzip(mut enc) => {
                enc.write_all(raw).ok()?;
                let out = enc.finish().ok()?;
                (!out.is_empty()).then(|| Bytes::from(out))
            }
        }
    }

    /// Finalizes the compressed stream and returns any remaining EOF trailer bytes.
    pub fn finish(self) -> Option<Bytes> {
        match self {
            Self::Identity => None,
            Self::Zstd(enc) => enc.finish().ok().filter(|v| !v.is_empty()).map(Bytes::from),
            Self::Gzip(enc) => enc.finish().ok().filter(|v| !v.is_empty()).map(Bytes::from),
        }
    }
}

fn stream_watch<S: KvStore>(
    w: WatchResponse,
    encoding: ContentEncoding,
    shared: &Shared<S>,
    permit: Permit,
) -> Response<ResBody> {
    let (compressor, active_encoding) = WatchCompressor::new(encoding);
    // Reserve one extra slot for compressed watches so the EOF trailer is
    // always delivered synchronously without truncation under backpressure.
    let buf_cap = if compressor.is_identity() {
        WATCH_BUFFER
    } else {
        WATCH_BUFFER + 1
    };
    let (tx, rx) = mpsc::channel(buf_cap);
    let mut resp = watch_headers(
        w.content_type,
        active_encoding,
        &w.warnings,
        ResBody::Stream(rx),
    );
    permit.write_http_headers(resp.headers_mut());
    let init_permit = if w.stream.initial_events_done() {
        permit.finish_watch_init();
        None
    } else {
        Some(permit)
    };
    let pipeline = Arc::clone(&shared.pipeline);
    tokio::spawn(pump(
        w,
        compressor,
        tx,
        move || pipeline.store().watch_progress_revision(),
        shared.bookmark_interval,
        shared.stop.clone(),
        init_permit,
    ));
    resp
}

/// A `200` watch response carrying `body` (the event stream, or nothing
/// for `HEAD`) and the request's `Warning` headers (e.g. a deprecated
/// custom resource version).
fn watch_headers(
    ct: &'static str,
    encoding: ContentEncoding,
    warnings: &[String],
    body: ResBody,
) -> Response<ResBody> {
    let mut resp = Response::new(body);
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(ct));
    resp.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, private"),
    );
    if let Some(ce) = encoding.header_value() {
        resp.headers_mut()
            .insert(http::header::CONTENT_ENCODING, HeaderValue::from_static(ce));
        // Match upstream kube-apiserver / rest.rs: only emit `Vary: Accept-Encoding`
        // when the watch stream is actually compressed (not on identity watches).
        resp.headers_mut().insert(
            http::header::VARY,
            HeaderValue::from_static("Accept-Encoding"),
        );
    }
    for w in warnings.iter().take(rk_wire::json::MAX_FIELD_DIAGNOSTICS) {
        if let Some(v) = warning_value(w) {
            resp.headers_mut().append(http::header::WARNING, v);
        }
    }
    resp
}

/// Frames one encoded event into `out` when [`WatchOut::framed`] is empty.
pub fn frame_watch_event(format: WireFormat, ev: &WatchOut, out: &mut Vec<u8>) -> bool {
    if format == WireFormat::Protobuf {
        rk_wire::write_proto_event_raw(ev.event, &ev.body, out).is_ok()
    } else {
        rk_wire::write_json_event_raw(ev.event, &ev.body, out);
        true
    }
}

/// Returns the wire-framed bytes of `ev`, reusing `ev.framed` zero-copy when
/// populated or framing `ev.body` into `raw_buf` otherwise.
pub fn watch_event_bytes<'a>(
    format: WireFormat,
    ev: &'a WatchOut,
    raw_buf: &'a mut Vec<u8>,
) -> Option<&'a [u8]> {
    if !ev.framed.is_empty() {
        Some(ev.framed.as_ref())
    } else {
        raw_buf.clear();
        raw_buf.reserve(ev.body.len() + 32);
        if !frame_watch_event(format, ev, raw_buf) {
            return None;
        }
        Some(raw_buf.as_slice())
    }
}

enum Step {
    Event(Option<WatchOut>),
    FreshReady,
    Tick,
    Stop,
}

/// Streams encoded watch events into the response body until the stream
/// ends, `timeoutSeconds` elapses, the client disconnects or the server
/// shuts down. Every `send` (bounded channel backpressure) races the same
/// deadline and shutdown signal.
///
/// For watches waiting on WatchList freshness (`WaitFresh`), the watch
/// deadline is captured once when the watch starts (upstream `get.go:281`) and
/// armed once freshness resolves without resetting the timeout budget, so a
/// short `timeoutSeconds` does not discard the `504 ResourceVersionTooLarge`
/// frame while a successful freshness wait keeps the original timeout budget.
/// Client disconnect and server shutdown are still honored during the wait.
///
/// Periodic and pre-deadline (`deadline - 2s`) bookmarks follow upstream
/// `cache_watcher.go:233-269` (`reflector.go:588,1058`).
///
/// For watches carrying an initial snapshot (`sendInitialEvents=true` or
/// unset-RV initial-snapshot watches), `init_permit` stays held until the
/// initial-events-end bookmark is emitted (or the hidden initial snapshot
/// finishes, checked before every live frame's send so a stalled live event
/// never keeps the seat) and is released automatically if the stream
/// terminates early.
fn reset_bookmark_timer(
    bm_sleep: Pin<&mut tokio::time::Sleep>,
    now: Instant,
    deadline_at: Option<Instant>,
    every: Duration,
) -> Option<Instant> {
    let next = next_bookmark_time(now, deadline_at, every);
    if let Some(at) = next {
        bm_sleep.reset(at);
    }
    next
}

fn release_init_permit(init_permit: &mut Option<Permit>) {
    if let Some(permit) = init_permit.take() {
        permit.finish_watch_init();
    }
}

/// One wire-ready watch chunk produced by [`encode_watch_batch`].
#[derive(Debug)]
pub struct CoalescedWatchBatch {
    /// Framed (and possibly compressed) bytes ready to send on the HTTP stream.
    pub chunk: Bytes,
    /// `true` if a terminal `ERROR` event was included (stream must end after send).
    pub terminal: bool,
    /// `true` if the `k8s.io/initial-events-end` bookmark was included in this batch.
    pub initial_events_end: bool,
    /// `true` if the underlying watch stream reached EOF while draining.
    pub stream_ended: bool,
}

/// Encodes `first` and, for compressed watches, opportunistically drains
/// additional immediately-ready events from `stream` (up to [`WATCH_COALESCE_BYTES`])
/// before flushing `comp` once. Stops immediately at terminal `ERROR` events,
/// `k8s.io/initial-events-end` bookmark boundaries, or stream EOF.
///
/// For uncompressed (`WatchCompressor::Identity`) watches, preserves the
/// zero-copy `WatchOut::framed` fast path.
pub fn encode_watch_batch(
    format: WireFormat,
    first: WatchOut,
    stream: &mut dyn RestWatch,
    raw_buf: &mut Vec<u8>,
    comp: &mut Option<WatchCompressor>,
) -> Option<CoalescedWatchBatch> {
    let terminal = first.event == EventType::Error;
    let initial_end = first.initial_events_end;
    // Fast path: uncompressed watch with pre-framed single-pass Bytes — zero copy.
    if comp.as_ref().is_some_and(WatchCompressor::is_identity) {
        if terminal {
            let _ = comp.take();
        }
        let chunk = if !first.framed.is_empty() {
            first.framed
        } else {
            raw_buf.clear();
            raw_buf.reserve(first.body.len() + 32);
            if !frame_watch_event(format, &first, raw_buf) {
                return None;
            }
            let c = Bytes::copy_from_slice(raw_buf);
            if raw_buf.capacity() > WATCH_SCRATCH_SHRINK_BYTES {
                *raw_buf = Vec::new();
            }
            c
        };
        return Some(CoalescedWatchBatch {
            chunk,
            terminal,
            initial_events_end: initial_end,
            stream_ended: false,
        });
    }

    let first_slice = watch_event_bytes(format, &first, raw_buf)?;
    if terminal {
        let chunk = comp.take()?.finish_with_final(first_slice)?;
        if raw_buf.capacity() > WATCH_SCRATCH_SHRINK_BYTES {
            *raw_buf = Vec::new();
        }
        return Some(CoalescedWatchBatch {
            chunk,
            terminal: true,
            initial_events_end: initial_end,
            stream_ended: false,
        });
    }

    let mut raw_bytes = first_slice.len();
    if !comp.as_mut()?.write_frame(first_slice) {
        return None;
    }

    let mut batch_initial_end = initial_end;
    let mut stream_ended = false;
    let mut noop_cx = core::task::Context::from_waker(core::task::Waker::noop());

    while !batch_initial_end && raw_bytes < WATCH_COALESCE_BYTES {
        match stream.poll_out(&mut noop_cx) {
            Poll::Pending => break,
            Poll::Ready(None) => {
                stream_ended = true;
                break;
            }
            Poll::Ready(Some(next_ev)) => {
                let next_terminal = next_ev.event == EventType::Error;
                let next_initial_end = next_ev.initial_events_end;
                let next_slice = watch_event_bytes(format, &next_ev, raw_buf)?;
                raw_bytes = raw_bytes.saturating_add(next_slice.len());
                if next_terminal {
                    batch_initial_end |= next_initial_end;
                    let chunk = comp.take()?.finish_with_final(next_slice)?;
                    if raw_buf.capacity() > WATCH_SCRATCH_SHRINK_BYTES {
                        *raw_buf = Vec::new();
                    }
                    return Some(CoalescedWatchBatch {
                        chunk,
                        terminal: true,
                        initial_events_end: batch_initial_end,
                        stream_ended: false,
                    });
                }
                if !comp.as_mut()?.write_frame(next_slice) {
                    return None;
                }
                if next_initial_end {
                    batch_initial_end = true;
                    break;
                }
            }
        }
    }

    let chunk = if stream_ended {
        comp.take()?.finish()?
    } else {
        comp.as_mut()?.flush()?
    };
    if raw_buf.capacity() > WATCH_SCRATCH_SHRINK_BYTES {
        *raw_buf = Vec::new();
    }
    Some(CoalescedWatchBatch {
        chunk,
        terminal: false,
        initial_events_end: batch_initial_end,
        stream_ended,
    })
}

/// Flushes any final compressed EOF trailer on stream termination.
pub async fn flush_watch_trailer(
    comp: Option<WatchCompressor>,
    tx: &mpsc::Sender<Bytes>,
    stop: &mut watch::Receiver<Option<Instant>>,
) {
    let Some(c) = comp else {
        return;
    };
    if tx.is_closed() {
        return;
    }
    let Some(trailer) = c.finish() else {
        return;
    };
    if let Err(mpsc::error::TrySendError::Full(trailer)) = tx.try_send(trailer) {
        let flush_timeout = tokio::time::sleep(Duration::from_millis(100));
        tokio::pin!(flush_timeout);
        tokio::select! {
            _ = tx.send(trailer) => {}
            () = &mut flush_timeout => {}
            _ = stopped(stop) => {}
        }
    }
}

async fn pump(
    mut w: WatchResponse,
    compressor: WatchCompressor,
    tx: mpsc::Sender<Bytes>,
    progress: impl Fn() -> Revision + Send + 'static,
    every: Duration,
    mut stop: watch::Receiver<Option<Instant>>,
    mut init_permit: Option<Permit>,
) {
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
    let mut raw_buf = Vec::new();
    let mut comp = Some(compressor);
    // Hold one dedicated channel permit for compressed streams so the EOF
    // trailer can always be sent synchronously when the loop exits, even if
    // the data buffer is full at deadline or shutdown.
    let mut trailer_permit = comp
        .as_ref()
        .is_some_and(|c| !c.is_identity() && tx.capacity() >= 2)
        .then(|| tx.try_reserve().ok())
        .flatten();
    loop {
        let step = tokio::select! {
            ev = core::future::poll_fn(|cx| {
                let p = w.stream.poll_out(cx);
                if matches!(p, Poll::Pending) && w.stream.initial_events_done() {
                    release_init_permit(&mut init_permit);
                }
                match p {
                    Poll::Ready(ev) => Poll::Ready(Step::Event(ev)),
                    Poll::Pending if !timer_armed && !w.stream.is_waiting_fresh() => {
                        Poll::Ready(Step::FreshReady)
                    }
                    Poll::Pending => Poll::Pending,
                }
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
                    next_bm =
                        reset_bookmark_timer(bm_sleep.as_mut(), Instant::now(), deadline_at, every);
                }
                ev
            }
            Step::FreshReady => {
                if rearm {
                    timer_armed = true;
                    next_bm =
                        reset_bookmark_timer(bm_sleep.as_mut(), Instant::now(), deadline_at, every);
                }
                continue;
            }
            // Sampled before the drain check inside `progress_bookmark_at`.
            Step::Tick => {
                let fired_at = next_bm.unwrap_or_else(Instant::now);
                next_bm = reset_bookmark_timer(
                    bm_sleep.as_mut(),
                    Instant::now().max(fired_at),
                    deadline_at,
                    every,
                );
                let Some(ev) = w.stream.progress_bookmark_at(progress()) else {
                    continue;
                };
                ev
            }
            Step::Event(None) | Step::Stop => break,
        };
        // Snapshot whether the stream was still in initial delivery before
        // coalescing so a hidden initial-events-end boundary consumed during
        // batching never releases APF watch-init seats before the batch sends.
        let had_init_before_batch = !w.stream.initial_events_done();
        if !had_init_before_batch && !ev.initial_events_end {
            release_init_permit(&mut init_permit);
        }
        // Reserve channel capacity BEFORE advancing the compressor so a
        // deadline or shutdown can never discard a compressed chunk.
        let send_permit = tokio::select! {
            r = tx.reserve() => match r {
                Ok(p) => p,
                Err(_) => break,
            },
            () = &mut deadline, if timer_armed && has_deadline => break,
            _ = stopped(&mut stop) => break,
        };
        let Some(batch) = encode_watch_batch(w.format, ev, &mut *w.stream, &mut raw_buf, &mut comp)
        else {
            break;
        };
        send_permit.send(batch.chunk);
        if batch.initial_events_end || w.stream.initial_events_done() {
            release_init_permit(&mut init_permit);
        }
        if batch.terminal || batch.stream_ended {
            break;
        }
    }
    if let Some(c) = comp.take() {
        if let Some(tp) = trailer_permit.take() {
            if let Some(trailer) = c.finish() {
                tp.send(trailer);
            }
        } else {
            flush_watch_trailer(Some(c), &tx, &mut stop).await;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod bookmark_schedule_tests {
    use super::{PRE_DEADLINE_BOOKMARK_LEAD, next_bookmark_time, watch_deadline};
    use std::time::Duration;
    use tokio::time::Instant;

    #[test]
    fn schedules_periodic_and_pre_deadline_bookmarks_like_upstream() {
        let t0 = Instant::now();
        let every = Duration::from_secs(60);

        // timeoutSeconds=10 -> pre-deadline bookmark at t0 + 8s, then None.
        let dl10 = watch_deadline(t0, Duration::from_secs(10)).unwrap();
        let first = next_bookmark_time(t0, Some(dl10), every);
        assert_eq!(first, Some(dl10 - PRE_DEADLINE_BOOKMARK_LEAD));
        assert_eq!(next_bookmark_time(first.unwrap(), Some(dl10), every), None);

        // timeoutSeconds=125 -> 60s, 120s, 123s (pre-deadline), then None.
        let dl125 = watch_deadline(t0, Duration::from_secs(125)).unwrap();
        let b1 = next_bookmark_time(t0, Some(dl125), every).unwrap();
        assert_eq!(b1, t0 + Duration::from_secs(60));
        let b2 = next_bookmark_time(b1, Some(dl125), every).unwrap();
        assert_eq!(b2, t0 + Duration::from_secs(120));
        let b3 = next_bookmark_time(b2, Some(dl125), every).unwrap();
        assert_eq!(b3, t0 + Duration::from_secs(123));
        assert_eq!(next_bookmark_time(b3, Some(dl125), every), None);

        // timeoutSeconds <= 2s -> no pre-deadline bookmark.
        let dl2 = watch_deadline(t0, Duration::from_secs(2)).unwrap();
        assert_eq!(next_bookmark_time(t0, Some(dl2), every), None);
        let dl1 = watch_deadline(t0, Duration::from_secs(1)).unwrap();
        assert_eq!(next_bookmark_time(t0, Some(dl1), every), None);

        // Huge positive timeout (> 30y) -> unbounded deadline, periodic 60s ticks.
        assert!(watch_deadline(t0, Duration::from_secs(9_223_372_036)).is_none());
        assert_eq!(next_bookmark_time(t0, None, every), Some(t0 + every));
    }

    #[test]
    fn coalesced_watch_compression_batches_frames_and_flushes_trailer() {
        use super::{WatchCompressor, encode_watch_batch, frame_watch_event};
        use crate::httpcache::ContentEncoding;
        use crate::rest::{RestWatch, WatchOut};
        use bytes::Bytes;
        use core::task::{Context, Poll};
        use rk_wire::{EventType, WireFormat};
        use std::collections::VecDeque;

        struct VecWatch(VecDeque<WatchOut>);
        impl RestWatch for VecWatch {
            fn poll_out(&mut self, _cx: &mut Context<'_>) -> Poll<Option<WatchOut>> {
                Poll::Ready(self.0.pop_front())
            }
            fn progress_bookmark(&mut self) -> Option<WatchOut> {
                None
            }
            fn initial_events_done(&self) -> bool {
                true
            }
        }

        let mk = |n: usize, init_end: bool| WatchOut {
            event: if init_end {
                EventType::Bookmark
            } else {
                EventType::Added
            },
            body: Bytes::from(format!(r#"{{"kind":"Pod","metadata":{{"name":"p-{n}"}}}}"#)),
            framed: Bytes::new(),
            resource_version: n.to_string(),
            initial_events_end: init_end,
        };

        for enc in [ContentEncoding::Gzip, ContentEncoding::Zstd] {
            let (comp, active) = WatchCompressor::new(enc);
            assert_eq!(active, enc);
            assert!(!comp.is_identity());
            let mut comp_opt = Some(comp);
            let items = vec![mk(0, false), mk(1, false), mk(2, true)];
            let mut raw_expected = Vec::new();
            for ev in &items {
                assert!(frame_watch_event(WireFormat::Json, ev, &mut raw_expected));
            }
            let mut iter = items.into_iter();
            let first = iter.next().unwrap();
            let mut stream = VecWatch(iter.collect());
            let mut scratch = Vec::new();
            let batch = encode_watch_batch(
                WireFormat::Json,
                first,
                &mut stream,
                &mut scratch,
                &mut comp_opt,
            )
            .unwrap();
            assert!(batch.initial_events_end);
            assert!(!batch.terminal);
            assert!(!batch.stream_ended);
            assert!(!batch.chunk.is_empty());
            let trailer = comp_opt.take().unwrap().finish().unwrap();
            let mut wire = Vec::with_capacity(batch.chunk.len() + trailer.len());
            wire.extend_from_slice(&batch.chunk);
            wire.extend_from_slice(&trailer);
            let decoded = match enc {
                ContentEncoding::Gzip => crate::httpcache::gunzip(&wire, 64 * 1024),
                ContentEncoding::Zstd => zstd::stream::decode_all(wire.as_slice()).unwrap(),
                ContentEncoding::Identity => wire,
            };
            assert_eq!(decoded, raw_expected);
        }
    }

    #[tokio::test]
    async fn accept_loop_enforces_max_connections_cap() {
        use super::{ApiPipeline, ApiServer, Arc, Duration};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpStream;

        let pipe = Arc::new(ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new()));
        let srv = ApiServer::new(pipe)
            .with_max_connections(2)
            .bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = srv.local_addr();

        // Hold both permits with two live TCP connections.
        let mut c1 = TcpStream::connect(addr).await.unwrap();
        let mut c2 = TcpStream::connect(addr).await.unwrap();
        // Send partial HTTP request headers so both connections are accepted and active.
        c1.write_all(b"GET /livez HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        c2.write_all(b"GET /livez HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Third connection exceeds max_connections=2 and must be closed immediately.
        let mut c3 = TcpStream::connect(addr).await.unwrap();
        drop(
            c3.write_all(b"GET /livez HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await,
        );
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), c3.read(&mut buf))
            .await
            .expect("capped connection must close promptly");
        match n {
            Ok(0) | Err(_) => {}
            Ok(k) => panic!(
                "expected capped 3rd connection to be rejected, got {:?}",
                String::from_utf8_lossy(&buf[..k])
            ),
        }

        // Dropping one held connection releases its permit; a new request succeeds.
        drop(c1);
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut c4 = TcpStream::connect(addr).await.unwrap();
        c4.write_all(b"GET /livez HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), c4.read_to_end(&mut resp))
            .await
            .expect("permitted request must complete")
            .unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200"), "unexpected reply: {text}");

        drop(c2);
        srv.shutdown().await;
    }
}
