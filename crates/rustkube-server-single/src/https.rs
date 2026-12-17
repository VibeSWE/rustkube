//! HTTPS (HTTP/2 + HTTP/1.1 + rustls mTLS) listeners for the main API server
//! (`--bind-addr`) and optional dedicated metrics listener (`--metrics-bind-addr`).
//!
//! API requests on both listeners enforce the exact same [`Authenticator`] (X.509 mTLS, SA JWT,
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

#[cfg(feature = "console")]
mod console;
mod snapshot;

use core::convert::Infallible;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::borrow::Cow;
use std::io::Read as _;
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
use rk_apf::{ApfController, ApfError, Permit, WorkEstimate};
use rk_apiserver::httpcache::{ContentEncoding, negotiate_watch_encoding};
use rk_apiserver::node_proxy::ProxyRoute;
use rk_apiserver::rest::{WatchResponse, error_response, error_response_for_request};
use rk_apiserver::server::{
    BOOKMARK_INTERVAL, BodyError, DEFAULT_BODY_READ_TIMEOUT, DEFAULT_WATCH_TIMEOUT, DRAIN_TIMEOUT,
    MAX_BODY_BYTES, MAX_CONNECTIONS, ResBody as ProxiedBody, TLS_HANDSHAKE_TIMEOUT,
    WatchCompressor, encode_watch_batch, flush_watch_trailer, next_bookmark_time, watch_deadline,
};
use rk_apiserver::{
    ApiError, ApiPipeline, Authenticator, Authorizer, AuthzAttributes, ConnPeer, Decision,
    ImpersonationRequest, NodeProxy, PreBodyDecision, Received, RestReply, RestRequest,
    RestResponse, TlsConfig,
};
use rk_client_api::Identity;
use rk_raft_store::ha::{HaRaftStore, Role};
use rk_store_api::{KvStore, Revision};
use rk_wire::{EventType, Method, WireFormat};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::audit::{AuditCompletion, AuditDecision, AuditSink, scope_audit_capture};
use crate::error::{ServerError, err_server};
use crate::ha_server::{RbacFreshness, StartupStatus};
use crate::store::ControlPlaneStore;

const WATCH_BUFFER: usize = 16;
/// Maximum zstd window log (`2^23 = 8 MiB`) accepted on incoming request bodies.
const MAX_REQUEST_ZSTD_WINDOW_LOG: u32 = 23;

/// Response body: complete buffer, streamed watch frames, or a response relayed
/// from a node/proxied backend (`pods/log`, `*/proxy`, upgrade handshakes) or
/// an aggregated extension API server (its error is the upstream connection
/// failing mid-stream, which aborts the response).
#[derive(Debug)]
enum ResBody {
    Full(Option<Bytes>),
    Stream(mpsc::Receiver<Bytes>),
    FallibleStream(rk_apiserver::list_stream::StreamBody),
    FallibleChannel(mpsc::Receiver<Result<Bytes, std::io::Error>>),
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
            Self::FallibleStream(rx) => rx
                .poll_recv(cx)
                .map(|o| o.map(|r| r.map(Frame::data).map_err(BodyError::from))),
            Self::FallibleChannel(rx) => rx
                .poll_recv(cx)
                .map(|o| o.map(|r| r.map(Frame::data).map_err(BodyError::from))),
            Self::Proxied(b) => Pin::new(b).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full(b) => b.is_none(),
            Self::Stream(_) | Self::FallibleStream(_) | Self::FallibleChannel(_) => false,
            Self::Proxied(b) => b.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(Some(b)) => SizeHint::with_exact(u64::try_from(b.len()).unwrap_or(u64::MAX)),
            Self::Full(None) => SizeHint::with_exact(0),
            Self::Stream(_) | Self::FallibleStream(_) | Self::FallibleChannel(_) => {
                SizeHint::default()
            }
            Self::Proxied(b) => b.size_hint(),
        }
    }
}

/// The dedicated metrics listener can never serve console HTML.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ListenerKind {
    Api,
    #[cfg(feature = "console")]
    ApiWithConsole,
    Metrics,
}

impl ListenerKind {
    pub(crate) fn api(_config: &crate::config::ServerConfig) -> Self {
        #[cfg(feature = "console")]
        if _config.enable_console {
            return Self::ApiWithConsole;
        }
        Self::Api
    }
}

pub(crate) use crate::scrape::MetricsSnapshotProvider;

struct Shared<S: KvStore> {
    /// Local applied view for authorized scrapes, including encrypted stores.
    storage_snapshot: fn(&S) -> Arc<rk_mvcc_cacher::Snapshot>,
    /// Optional storage controller gauge snapshot producer.
    metrics_snapshot: Option<MetricsSnapshotProvider>,
    pipeline: Arc<ApiPipeline<S>>,
    authn: Arc<dyn Authenticator>,
    authz: Arc<dyn Authorizer>,
    audit: Arc<AuditSink>,
    rbac_authoritative: Arc<AtomicBool>,
    rbac_syncer_healthy: Arc<AtomicBool>,
    ha_store: Option<Arc<HaRaftStore>>,
    single_store: Option<rk_raft_store::RaftStore>,
    snapshot_slots: Arc<Semaphore>,
    /// `Some` on an HA voter's API listener: the follower RBAC freshness barrier of
    /// mutating requests ([`RbacFreshness`]).
    rbac_fresh: Option<Arc<RbacFreshness>>,
    startup_status: Option<Arc<StartupStatus>>,
    admission_syncer_healthy: Arc<AtomicBool>,
    kind: ListenerKind,
    /// `Some` on the API listener: where the connect subresources
    /// (`pods/{log,exec,attach,portforward,proxy}`, `services/proxy`,
    /// `nodes/proxy`) are relayed (see [`crate::node_proxy`]).
    node_proxy: Option<Arc<NodeProxy>>,
    /// Live API Priority and Fairness (`None` on the metrics-only listener).
    apf: Option<Arc<ApfController>>,
    /// Per-request body read deadline (`408 Request Timeout`).
    body_read_timeout: Duration,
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
    cfg.ticketer = rustls::crypto::ring::Ticketer::new()
        .map_err(|e| err_server(format!("build rustls Ticketer: {e}")))?;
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
    ha_store: Option<Arc<HaRaftStore>>,
    rbac_fresh: Option<Arc<RbacFreshness>>,
    startup_status: Option<Arc<StartupStatus>>,
    admission_syncer_healthy: Arc<AtomicBool>,
    kind: ListenerKind,
    node_proxy: Option<Arc<NodeProxy>>,
    apf: Option<Arc<ApfController>>,
    metrics_snapshot: Option<MetricsSnapshotProvider>,
) -> Result<HttpsHandle, ServerError>
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    let rustls_cfg = build_rustls_server_config(tls)?;
    // The single-flight CRD refresh runs on the pipeline's own task.
    pipeline.bind_self();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (stop_tx, stop_rx) = watch::channel(None);
    let single_store = pipeline.store().raft_store().cloned();
    let shared = Arc::new(Shared {
        storage_snapshot: S::mvcc_snapshot,
        metrics_snapshot,
        pipeline,
        authn,
        authz,
        audit,
        rbac_authoritative,
        rbac_syncer_healthy,
        ha_store,
        single_store,
        snapshot_slots: Arc::new(Semaphore::new(snapshot::MAX_CONCURRENT_SNAPSHOTS)),
        rbac_fresh,
        startup_status,
        admission_syncer_healthy,
        kind,
        node_proxy,
        apf,
        body_read_timeout: DEFAULT_BODY_READ_TIMEOUT,
        stop: stop_rx,
    });
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(rustls_cfg));
    let task = tokio::spawn(accept_loop(
        listener,
        acceptor,
        shared,
        shutdown_rx,
        stop_tx,
        MAX_CONNECTIONS,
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
                    let Ok(Ok(mut tls)) =
                        tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
                    else {
                        return;
                    };
                    // Bound per-connection TLS send/receive buffers on stalled watches.
                    tls.get_mut().1.set_buffer_limit(Some(64 * 1024));
                    let certs: Arc<[Box<[u8]>]> = tls.get_ref().1.peer_certificates().map_or_else(
                        || Arc::from([]),
                        |c| {
                            c.iter()
                                .map(|d| d.as_ref().to_vec().into_boxed_slice())
                                .collect()
                        },
                    );
                    Box::pin(serve_conn(TokioIo::new(tls), peer_addr, certs, shared)).await;
                }));
            }
        }
    }
    if shared.kind != ListenerKind::Metrics {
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

/// Maximum HTTP/1.1 request-head buffer and HTTP/2 header-list size (1 MiB
/// matching upstream Go `http.DefaultMaxHeaderBytes`, plus 64 KiB headroom).
/// Prevents spurious `431 Request Header Fields Too Large` on large `kubectl`
/// queries and headers.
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

/// A list-valued header (`#element` ABNF): every field line joined with `, `
/// (RFC 9110 §5.3); non-visible-ASCII lines are skipped. Borrows without
/// allocating for the common single-header-line or absent case.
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

fn header_from(headers: &http::HeaderMap, name: http::header::HeaderName) -> &str {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

/// Borrowed counterpart of `extract_authorization_header` (zero heap
/// allocations on the request hot path). Returns `Some("\0")` fail-closed on
/// non-UTF-8 or duplicate `Authorization` headers so malformed credentials
/// never downgrade to anonymous.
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

/// Zero-alloc `Cow<'static, str>` for standard HTTP methods; allocates only for
/// custom extension methods.
fn method_cow(m: &http::Method) -> Cow<'static, str> {
    match *m {
        http::Method::GET => Cow::Borrowed("GET"),
        http::Method::POST => Cow::Borrowed("POST"),
        http::Method::PUT => Cow::Borrowed("PUT"),
        http::Method::DELETE => Cow::Borrowed("DELETE"),
        http::Method::PATCH => Cow::Borrowed("PATCH"),
        http::Method::HEAD => Cow::Borrowed("HEAD"),
        http::Method::OPTIONS => Cow::Borrowed("OPTIONS"),
        _ => Cow::Owned(m.as_str().to_owned()),
    }
}

fn warning_value(msg: &str) -> Option<HeaderValue> {
    rk_apiserver::list_stream::warning_header_value(msg)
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

/// Converts a pipeline response with the same wire semantics as
/// `rk-apiserver`'s own HTTPS server: the pipeline's extra headers (`ETag`,
/// `Vary`, `Cache-Control`, **`Content-Encoding`**, `Location`, `Expires`)
/// are forwarded, and `304 Not Modified` carries no body and no
/// `Content-Type` (`head`-classified bodies are dropped once, in [`handle`]).
fn full(r: RestResponse) -> Response<ResBody> {
    let not_modified = r.code == 304;
    let mut r = r;
    let body = if not_modified {
        ResBody::Full(None)
    } else {
        ResBody::Full(Some(r.take_bytes()))
    };
    let mut resp = Response::new(body);
    rk_apiserver::list_stream::apply_response_headers(
        &mut resp,
        r.code,
        r.content_type,
        &r.headers,
        &r.warnings,
        !not_modified,
    );
    resp
}

/// Drops any response body when the request's classified authorization verb
/// is `head`.
///
/// For canonical `HEAD` (`preserve_content_length == true`), keeps the `GET`
/// representation's `Content-Length` on buffered bodies (RFC 9110 §9.3.2; no
/// HTTP/2 DATA frame is ever sent). For non-canonical spellings classified as
/// `head` (e.g. `head`, `Head`, `hEaD`), HTTP framing layers only treat exact
/// `HEAD` as bodiless, so framing headers are normalized to `Content-Length: 0`
/// (omitted on `1xx`/`204`/`304`) alongside the empty body so zero body bytes
/// are emitted cleanly on the wire.
fn strip_head_body(
    mut resp: Response<ResBody>,
    preserve_content_length: bool,
) -> Response<ResBody> {
    let status = resp.status();
    let has_body_length = !status.is_informational()
        && status != StatusCode::NO_CONTENT
        && status != StatusCode::NOT_MODIFIED;
    // Always drop buffered, streamed, and proxied bodies so no handler can
    // ever emit body bytes on the wire for a `head`-classified request.
    let (len, dropped_stream) = match core::mem::replace(resp.body_mut(), ResBody::Full(None)) {
        ResBody::Full(body) => (body.map(|b| b.len()), false),
        ResBody::Stream(_)
        | ResBody::FallibleStream(_)
        | ResBody::FallibleChannel(_)
        | ResBody::Proxied(_) => (None, true),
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

fn parse_request_content_encoding_headers(
    headers: &http::HeaderMap,
) -> Result<ContentEncoding, ApiError> {
    let mut coding: Option<ContentEncoding> = None;
    for val in headers.get_all(http::header::CONTENT_ENCODING) {
        let raw = val
            .to_str()
            .map_err(|_err| ApiError::bad_request("invalid non-ASCII Content-Encoding header"))?;
        let parsed = parse_request_content_encoding(raw)?;
        if parsed != ContentEncoding::Identity {
            if coding.is_some() {
                return Err(unsupported_content_encoding(raw));
            }
            coding = Some(parsed);
        }
    }
    Ok(coding.unwrap_or(ContentEncoding::Identity))
}

fn parse_request_content_encoding(raw: &str) -> Result<ContentEncoding, ApiError> {
    rk_apiserver::httpcache::parse_request_content_encoding(raw)
        .map_err(unsupported_content_encoding)
}

fn decompress_request_body(
    raw: Bytes,
    encoding: ContentEncoding,
    max_bytes: usize,
) -> Result<Bytes, ApiError> {
    if encoding == ContentEncoding::Identity {
        return Ok(raw);
    }
    if raw.is_empty() {
        return Err(ApiError::bad_request(
            "empty request body for compressed Content-Encoding",
        ));
    }
    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut out = Vec::with_capacity(raw.len().min(max_bytes));
    match encoding {
        ContentEncoding::Identity => return Ok(raw),
        ContentEncoding::Zstd => {
            let mut dec = zstd::stream::read::Decoder::new(raw.as_ref())
                .map_err(|e| ApiError::bad_request(format!("invalid zstd request body: {e}")))?;
            dec.window_log_max(MAX_REQUEST_ZSTD_WINDOW_LOG)
                .map_err(|e| ApiError::bad_request(format!("invalid zstd request body: {e}")))?;
            dec.take(cap)
                .read_to_end(&mut out)
                .map_err(|e| ApiError::bad_request(format!("invalid zstd request body: {e}")))?;
        }
        ContentEncoding::Gzip => {
            let dec = flate2::read::MultiGzDecoder::new(raw.as_ref());
            dec.take(cap)
                .read_to_end(&mut out)
                .map_err(|e| ApiError::bad_request(format!("invalid gzip request body: {e}")))?;
        }
    }
    if out.len() > max_bytes {
        return Err(too_large());
    }
    Ok(Bytes::from(out))
}

async fn read_body(
    headers: &http::HeaderMap,
    body: Incoming,
    timeout: Duration,
) -> Result<Bytes, ApiError> {
    let encoding = parse_request_content_encoding_headers(headers)?;
    let declared = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > MAX_BODY_BYTES) {
        return Err(too_large());
    }
    let deadline = Instant::now() + timeout;
    let raw = match tokio::time::timeout_at(deadline, Limited::new(body, MAX_BODY_BYTES).collect())
        .await
    {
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
    if encoding == ContentEncoding::Identity {
        return Ok(raw);
    }
    match tokio::time::timeout_at(
        deadline,
        tokio::task::spawn_blocking(move || decompress_request_body(raw, encoding, MAX_BODY_BYTES)),
    )
    .await
    {
        Ok(Ok(res)) => res,
        Ok(Err(e)) => Err(ApiError::internal(format!(
            "request decompression task failed: {e}"
        ))),
        Err(_elapsed) => Err(body_timeout()),
    }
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
    identity: Option<Arc<Identity>>,
    status_code: u16,
    reason: String,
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
            &ApiError::from_status(rk_api_meta::Status::failure(403, "Forbidden", msg.clone())),
        ));
        return Some(Box::new((resp, 403, msg)));
    }
    None
}

#[allow(clippy::too_many_arguments)]
async fn handle_metrics(
    snapshot: impl FnOnce() -> Arc<rk_mvcc_cacher::Snapshot>,
    apf: Option<Arc<ApfController>>,
    storage_controller: Option<rk_metrics::StorageSnapshot>,
    authz: &dyn Authorizer,
    identity: &Identity,
    raw_method: &str,
    accept: &str,
    accept_encoding: &str,
) -> (Response<ResBody>, u16, String) {
    let verb = rk_wire::non_resource_verb(raw_method);
    if let Some(denied) = authorize_non_resource(authz, identity, raw_method, "/metrics", accept) {
        return *denied;
    }
    let r = crate::scrape::metrics_rest_response_async(
        snapshot,
        apf,
        storage_controller,
        raw_method,
        &verb,
        accept,
        accept_encoding,
    )
    .await;
    let code = r.code;
    let reason = if code >= 400 && r.is_status {
        extract_status_message(&r)
    } else {
        String::new()
    };
    (full(r), code, reason)
}

async fn handle_raft_status(
    ha: &Arc<HaRaftStore>,
    authz: &dyn Authorizer,
    identity: &Identity,
    method: Method,
    accept: &str,
) -> (Response<ResBody>, u16, String) {
    if method != Method::Get {
        let msg = "only GET is allowed on /raft/status".to_owned();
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
        api_version: "",
        resource: "",
        subresource: "",
        namespace: "",
        name: "",
        path: "/raft/status",
        field_selector: "",
        label_selector: "",
    };
    if let Decision::Deny(reason) = authz.authorize(&attrs) {
        let msg = if reason.is_empty() {
            format!(
                "forbidden: User {:?} cannot get path \"/raft/status\"",
                identity.username
            )
        } else {
            format!(
                "forbidden: User {:?} cannot get path \"/raft/status\": {reason}",
                identity.username
            )
        };
        let resp = full(error_response(
            accept,
            &ApiError::from_status(rk_api_meta::Status::failure(403, "Forbidden", msg.clone())),
        ));
        return (resp, 403, msg);
    }
    let store = Arc::clone(ha);
    let sampled = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::task::spawn_blocking(move || store.status()),
    )
    .await;
    let st = match sampled {
        Ok(Ok(Ok(st))) => Some(st),
        _ => None,
    };
    let (commit, applied) = ha.raft_indices();
    let role = st.as_ref().map_or("unknown", |s| match s.role {
        Role::Follower => "follower",
        Role::PreCandidate => "pre-candidate",
        Role::Candidate => "candidate",
        Role::Leader => "leader",
    });
    let payload = serde_json::json!({
        "id": ha.id(),
        "role": role,
        "term": st.as_ref().map_or_else(|| ha.term_hint(), |s| s.term),
        "leader": st.as_ref().map_or_else(|| ha.leader_hint(), |s| s.leader),
        "commit": st.as_ref().map_or(commit, |s| s.commit),
        "applied": st.as_ref().map_or(applied, |s| s.applied),
        "revision": ha.current_revision().get(),
        "poisoned": st.as_ref().is_some_and(|s| s.poisoned) || ha.is_closed(),
        "poison_reason": ha.poison_reason(),
        "wal_v3_missing": st.as_ref().map_or_else(Vec::new, |s| s.wal_v3_missing.clone()),
    });
    let resp = full(RestResponse {
        code: 200,
        content_type: "application/json",
        body: payload.to_string().into_bytes(),
        ..RestResponse::default()
    });
    (resp, 200, String::new())
}

fn readyz_degraded_reason<S: KvStore>(
    shared: &Shared<S>,
) -> Option<std::borrow::Cow<'static, str>> {
    if shared.pipeline.is_shutting_down() {
        Some("shutdown failed: process is shutting down".into())
    } else if let Some(h) = shared.ha_store.as_ref().filter(|h| h.is_closed()) {
        // A stopped replica says why (F-022), e.g. a log entry its WAL cannot persist.
        Some(h.poison_reason().map_or_else(
            || "raft-ha failed: replica closed or poisoned".into(),
            |why| format!("raft-ha failed: replica stopped: {why}").into(),
        ))
    } else if let Some(why) = shared.ha_store.as_deref().and_then(raft_unready_reason) {
        Some(why.into())
    } else if !shared.pipeline.is_ready() {
        Some(
            shared
                .startup_status
                .as_deref()
                .and_then(StartupStatus::get)
                .map_or_else(
                    || "startup failed: server not ready".into(),
                    |detail| format!("startup failed: {detail}").into(),
                ),
        )
    } else if !shared.rbac_syncer_healthy.load(Ordering::Acquire) {
        Some("rbac-syncer failed: RBAC snapshot refresh degraded".into())
    } else {
        None
    }
}

fn ha_raft_healthy<S: KvStore>(shared: &Shared<S>) -> bool {
    shared
        .ha_store
        .as_deref()
        .is_some_and(|h| !h.is_closed() && raft_unready_reason(h).is_none())
}

/// Committed-but-unapplied Raft entries beyond which an HA voter reports
/// `/readyz` `503` while it catches up (e.g. right after a rolling restart).
pub(crate) const READYZ_MAX_APPLY_LAG: u64 = 1024;

/// `/readyz` gate of a live HA voter: `503` while it knows no Raft leader
/// (quorum lost, election in progress, or not yet rejoined after a restart) or
/// while its state machine trails its commit index by more than
/// [`READYZ_MAX_APPLY_LAG`] entries; a load balancer then routes around it.
pub(crate) fn raft_unready_reason(ha: &HaRaftStore) -> Option<&'static str> {
    if ha.leader_hint() == 0 {
        return Some("raft-ha failed: no raft leader (quorum lost or election in progress)");
    }
    let (commit, applied) = ha.raft_indices();
    (commit.saturating_sub(applied) > READYZ_MAX_APPLY_LAG)
        .then_some("raft-ha failed: replica catching up with the raft log")
}

#[allow(clippy::too_many_arguments)]
fn handle_readyz_not_ready(
    authz: &dyn Authorizer,
    identity: &Identity,
    raw_method: &str,
    path: &str,
    accept: &str,
    reason_detail: &str,
    raft_ok: bool,
) -> (Response<ResBody>, u16, String) {
    if let Some(denied) = authorize_non_resource(authz, identity, raw_method, path, accept) {
        return *denied;
    }
    let body = if raft_ok {
        format!("[+]raft-ha ok\n[-]{reason_detail}\nreadyz check failed\n")
    } else {
        format!("[-]{reason_detail}\nreadyz check failed\n")
    };
    let resp = full(RestResponse {
        code: 503,
        content_type: "text/plain; charset=utf-8",
        body: body.into_bytes(),
        ..RestResponse::default()
    });
    (resp, 503, reason_detail.to_owned())
}

#[allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::cognitive_complexity
)]
async fn handle_inner<S>(
    shared: &Arc<Shared<S>>,
    peer: &ConnPeer,
    parts: http::request::Parts,
    body: Incoming,
    raw_method: &str,
    method: Method,
    target: &str,
    path: &str,
) -> HandleOutcome
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    // Defense-in-depth: never serve external HTTPS traffic until persisted RBAC is authoritative.
    if !shared.rbac_authoritative.load(Ordering::Acquire) {
        let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
        let msg = "server RBAC policy not yet loaded".to_owned();
        let resp = full(error_response(
            accept.as_ref(),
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

    let authorization = extract_authorization_header_borrowed(&parts.headers);
    let (imp, imp_err) = match ImpersonationRequest::from_http_headers(&parts.headers) {
        Ok(i) => (i, None),
        Err(e) => (ImpersonationRequest::default(), Some(e)),
    };
    let mut repair_only = false;
    let mut ha_read_barrier: Option<(
        &Arc<rk_raft_store::ha::HaRaftStore>,
        rk_store_api::Revision,
    )> = None;
    let identity: Arc<Identity> = match shared.authn.authenticate_arc(peer, authorization).await {
        Ok(caller) => {
            crate::audit::capture_caller(&caller);
            if let Err(e) = Received::check_active() {
                let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
                let user_agent = header_from(&parts.headers, http::header::USER_AGENT);
                return refused(accept.as_ref(), target, user_agent, &e);
            }
            if let Some(e) = imp_err {
                let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
                let code = e.code();
                let reason = e.status().message.clone();
                return HandleOutcome {
                    response: full(error_response(accept.as_ref(), &e)),
                    identity: Some(caller),
                    status_code: code,
                    reason,
                };
            }
            // HA voter: every RBAC-authorized request — protected reads and new
            // watches included (F-042) — is authorized (impersonation included) only
            // against an RBAC snapshot at least as new as a linearizable read; a
            // mutation or a connect / upgrade subresource also waits until this voter
            // installed its persisted admission configuration (`RbacFreshness`).
            if let Some(fresh) = &shared.rbac_fresh {
                let gated =
                    match policy_gate(method, path, &parts.headers, &caller, !imp.is_empty()) {
                        PolicyGate::Open => Ok(()),
                        PolicyGate::ReadFresh => Box::pin(fresh.ensure_rbac_fresh_rev())
                            .await
                            .map(|rev| ha_read_barrier = Some((fresh.ha(), rev))),
                        PolicyGate::AdmissionOnly => fresh.admission_ready(),
                        // Before admission is installed only a break-glass delete of an
                        // entry that really fails to decode is served (checked once the
                        // body is read: `break_glass_repair_body`).
                        PolicyGate::Repair => {
                            repair_only = fresh.admission_ready().is_err();
                            Ok(())
                        }
                        PolicyGate::Full => Box::pin(fresh.ensure_fresh()).await,
                    };
                if let Err(why) = gated {
                    let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
                    return rbac_not_fresh(accept.as_ref(), caller, why);
                }
            } else if shared.pipeline.rbac_is_dirty()
                && !unimpersonated_master(&caller, !imp.is_empty())
                && !is_health_probe_path(path)
                && Box::pin(shared.pipeline.ensure_rbac_fresh()).await.is_err()
            {
                // F-105 (Astra rc2 #8): a single-node listener has no HA barrier, and
                // what it authorizes itself before the pipeline's own dirty-RBAC
                // check (`/metrics` on the API and the metrics listener, impersonation)
                // must never use the published snapshot while a committed RBAC write
                // is still unpublished. Same exemptions as the HA `policy_gate`: a
                // `system:masters` caller that impersonates is gated too, so this
                // is the unconditional refresh, not `ensure_rbac_fresh_for`.
                let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
                return rbac_not_fresh(accept.as_ref(), caller, RBAC_REFRESHING);
            }
            if shared.kind != ListenerKind::Metrics && !repair_only {
                match admission_mutation_gate(
                    shared.admission_syncer_healthy.load(Ordering::Acquire),
                    method,
                    path,
                    &parts.headers,
                ) {
                    AdmissionGate::Open => {}
                    AdmissionGate::Repair => repair_only = true,
                    AdmissionGate::Refuse => {
                        let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
                        return rbac_not_fresh(accept.as_ref(), caller, NOT_A_REPAIR);
                    }
                }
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
                        let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
                        let code = e.code();
                        let reason = e.status().message.clone();
                        return HandleOutcome {
                            response: full(error_response(accept.as_ref(), &e)),
                            identity: Some(caller),
                            status_code: code,
                            reason,
                        };
                    }
                }
            }
        }
        Err(e) => {
            let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
            let code = e.code();
            let reason = e.status().message.clone();
            return HandleOutcome {
                response: full(error_response(accept.as_ref(), &e)),
                identity: None,
                status_code: code,
                reason,
            };
        }
    };

    // API Priority and Fairness (upstream `WithPriorityAndFairness`: after
    // authentication + impersonation, before authorization). Long-running
    // non-watch requests are served untracked; every tracked response —
    // including `403`s and errors — carries both `X-Kubernetes-PF-*` UIDs.
    let mut permit: Option<Permit> = None;
    if let Some(apf) = shared.apf.as_ref() {
        if let Some(info) = rk_apiserver::flowcontrol::apf_request(
            raw_method, method, target, &parts.uri, &identity,
        ) {
            // Defense-in-depth: never admit tracked traffic under bootstrap
            // placeholder UIDs/policy before persisted APF policy is loaded — except a
            // non-impersonating `system:masters` caller (upstream's mandatory `exempt`
            // flow schema), served untracked so the corrupt-RBAC repair path stays
            // open while an HA voter is still bringing up.
            let not_loaded = shared.pipeline.flowcontrol_apf().is_some()
                && !shared.pipeline.flowcontrol_loaded();
            let exempt = not_loaded && unimpersonated_master(&identity, !imp.is_empty());
            if not_loaded && !exempt {
                let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
                let msg = "server APF policy not yet loaded".to_owned();
                let resp = full(error_response(
                    accept.as_ref(),
                    &ApiError::from_status(rk_api_meta::Status::failure(
                        503,
                        "ServiceUnavailable",
                        msg.clone(),
                    )),
                ));
                return HandleOutcome {
                    response: resp,
                    identity: Some(identity),
                    status_code: 503,
                    reason: msg,
                };
            }
            // An exempt master is served untracked (no placeholder PF UIDs stamped).
            if !exempt {
                let before_apf = Instant::now();
                match apf.acquire(&info, WorkEstimate::single()).await {
                    Ok(p) => {
                        permit = Some(p);
                        if before_apf.elapsed() >= Duration::from_millis(1) {
                            ha_read_barrier = None;
                        }
                    }
                    Err(err) => return apf_rejected(&err, identity),
                }
            }
        }
    }
    let mut outcome = Box::pin(handle_admitted(
        shared,
        parts,
        body,
        raw_method,
        method,
        target,
        path,
        identity,
        &mut permit,
        repair_only,
        ha_read_barrier,
    ))
    .await;
    if let Some(p) = permit {
        p.write_http_headers(outcome.response.headers_mut());
    }
    outcome
}

/// `429 Too Many Requests` (`Retry-After` + both PF UID headers).
#[cold]
#[inline(never)]
fn apf_rejected(err: &ApfError, identity: Arc<Identity>) -> HandleOutcome {
    let (parts, body) = err.to_status_json_response().into_parts();
    let mut response = Response::new(ResBody::Full(Some(Bytes::from(body))));
    *response.status_mut() = parts.status;
    *response.headers_mut() = parts.headers;
    HandleOutcome {
        response,
        identity: Some(identity),
        status_code: parts.status.as_u16(),
        reason: err.to_string(),
    }
}

/// Requests an HA voter serves only behind [`RbacFreshness`]: every mutating verb,
/// every connect subresource (`pods/{exec,attach,portforward,log,proxy}`,
/// `services/proxy`, `nodes/proxy` — `GET` included: an exec / attach / portforward
/// upgrade is a `GET`), any HTTP upgrade and any other method (`CONNECT`).
fn needs_fresh_policy(method: Method, path: &str, headers: &http::HeaderMap) -> bool {
    matches!(
        method,
        Method::Post | Method::Put | Method::Patch | Method::Delete | Method::Other
    ) || headers.contains_key(http::header::UPGRADE)
        || ProxyRoute::parse(path).is_some()
}

/// Which part of an HA voter's [`RbacFreshness`] gate a request must pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PolicyGate {
    /// Not gated: a non-impersonating `system:masters` read (authorized without
    /// RBAC) or a `/healthz` / `/livez` / `/readyz` probe ([`is_health_probe_path`]).
    Open,
    /// Every other read — `GET` / `LIST`, a new `WATCH`, `HEAD`, `OPTIONS`,
    /// impersonated or not: the linearizable RBAC freshness barrier only (F-042: a
    /// voter whose local RBAC publisher lags must never authorize a read with a
    /// grant whose revocation a quorum already acknowledged). No admission gate
    /// (reads are never admitted).
    ReadFresh,
    /// A non-impersonating `system:masters` `DELETE` of a NAMED RBAC or admission configuration object ([`RepairTarget`]): served
    /// like [`Self::AdmissionOnly`] once admission is installed; before that ONLY as
    /// an explicit break-glass repair of an entry that fails to decode
    /// ([`break_glass_repair_body`]), everything else `503`.
    Repair,
    /// Only the initial admission configuration gate: a non-impersonating
    /// `system:masters` caller is authorized without RBAC (freshness moot), but its
    /// ordinary writes never bypass persisted validating policies / webhooks.
    AdmissionOnly,
    /// Admission gate + linearizable RBAC freshness barrier.
    Full,
}

/// The gate for this request: every [`needs_fresh_policy`] request passes the whole
/// gate, except from an authenticated `system:masters` caller that impersonates
/// nobody — whose `DELETE` of a named RBAC or admission configuration object may be
/// the documented corrupt-entry repair (which must stay possible while bringup
/// waits, [`PolicyGate::Repair`]),
/// and whose other mutations / connect requests (collection deletes included) wait
/// only for the admission configuration. Every other request is a read: open for
/// that unimpersonated master and for health probes, else [`PolicyGate::ReadFresh`].
fn policy_gate(
    method: Method,
    path: &str,
    headers: &http::HeaderMap,
    caller: &Identity,
    impersonating: bool,
) -> PolicyGate {
    if !needs_fresh_policy(method, path, headers) {
        if unimpersonated_master(caller, impersonating) || is_health_probe_path(path) {
            PolicyGate::Open
        } else {
            PolicyGate::ReadFresh
        }
    } else if !unimpersonated_master(caller, impersonating) {
        PolicyGate::Full
    } else if method == Method::Delete && RepairTarget::parse(path).is_some() {
        PolicyGate::Repair
    } else {
        PolicyGate::AdmissionOnly
    }
}

/// `/healthz`, `/livez`, `/readyz` or a check below one (`/readyz/etcd`): served
/// without the HA read barrier so a partitioned voter still answers its probes
/// (they disclose health only). Dot segments and percent escapes never qualify.
fn is_health_probe_path(path: &str) -> bool {
    !path.contains("/.")
        && !path.contains('%')
        && ["/healthz", "/livez", "/readyz"].iter().any(|p| {
            path.strip_prefix(p)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
}

/// What [`admission_mutation_gate`] does with one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdmissionGate {
    /// Admission snapshot healthy, or a request that is never admitted (a read).
    Open,
    /// A named admission configuration `DELETE`: served only as a break-glass repair
    /// of an undecodable entry ([`break_glass_repair_body`], after the body is read;
    /// RBAC still authorizes `delete` + `unsafe-delete-ignore-read-errors`).
    Repair,
    /// `503` + `Retry-After: 1` ([`NOT_A_REPAIR`]).
    Refuse,
}

/// F-045: a degraded dynamic admission snapshot (`admission_healthy == false`: a
/// stored admission configuration entry failed to decode at startup, so NO policy
/// or webhook is installed, or later, so the snapshot is stale) must never let a
/// write reach the pipeline with the dynamic hooks inactive. Every
/// [`needs_fresh_policy`] request (any mutating verb, connect subresource or
/// upgrade, from any caller, single-node and HA alike) is refused, except the
/// repair: a `DELETE` of a NAMED admission configuration object, which
/// [`break_glass_repair_body`] then restricts to an undecodable entry. Reads stay
/// open.
fn admission_mutation_gate(
    admission_healthy: bool,
    method: Method,
    path: &str,
    headers: &http::HeaderMap,
) -> AdmissionGate {
    if admission_healthy || !needs_fresh_policy(method, path, headers) {
        AdmissionGate::Open
    } else if method == Method::Delete
        && !headers.contains_key(http::header::UPGRADE)
        && RepairTarget::parse(path).is_some_and(|t| t.is_admission())
    {
        AdmissionGate::Repair
    } else {
        AdmissionGate::Refuse
    }
}

/// F-105: a single-node listener's dirty RBAC snapshot could not be refreshed.
const RBAC_REFRESHING: &str =
    "RBAC authorization state is being refreshed after an RBAC write; retry";

/// Why a mutation is refused while the dynamic admission configuration is not
/// installed (HA bringup) or degraded (F-045) when it is not a break-glass repair
/// of a corrupt RBAC / admission configuration object.
const NOT_A_REPAIR: &str = "admission configuration not installed or degraded (only a \
     break-glass DELETE of an undecodable named RBAC or admission configuration \
     object is served)";

/// The kinds of the corrupt-entry repair path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RepairKind {
    ClusterRoles,
    ClusterRoleBindings,
    Roles,
    RoleBindings,
    /// One of the cluster-scoped [`rk_apiserver::registry::ADMISSION_CONFIGURATION`]
    /// resources, by storage prefix (any served version: the storage key is version
    /// independent).
    Admission(&'static str),
}

/// A NAMED RBAC or admission configuration object addressed by a request path
/// (never a collection).
#[derive(Debug, PartialEq, Eq)]
struct RepairTarget {
    kind: RepairKind,
    namespace: String,
    name: String,
}

impl RepairTarget {
    /// `/apis/rbac.authorization.k8s.io/v1/{clusterroles,clusterrolebindings}/<name>`,
    /// `/apis/rbac.authorization.k8s.io/v1/namespaces/<ns>/{roles,rolebindings}/<name>`
    /// or `/apis/admissionregistration.k8s.io/<version>/<admission resource>/<name>`
    /// (percent-decoded; no empty / dot segments, no subresource, no collection).
    fn parse(path: &str) -> Option<Self> {
        let mut buf = Vec::new();
        let decoded = rk_wire::url::decode_path(path, &mut buf).ok()?;
        let segs: Vec<&str> = decoded.split('/').skip(1).collect();
        if segs.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
            return None;
        }
        if let [
            "apis",
            "admissionregistration.k8s.io",
            _version,
            resource,
            name,
        ] = segs.as_slice()
        {
            let def = rk_apiserver::registry::ADMISSION_CONFIGURATION
                .iter()
                .find(|d| d.resource == *resource && !d.namespaced)?;
            return Some(Self {
                kind: RepairKind::Admission(def.prefix),
                namespace: String::new(),
                name: (*name).to_owned(),
            });
        }
        let ["apis", "rbac.authorization.k8s.io", "v1", rest @ ..] = segs.as_slice() else {
            return None;
        };
        let (namespace, resource, name) = match rest {
            [resource, name] => ("", *resource, *name),
            ["namespaces", ns, resource, name] => (*ns, *resource, *name),
            _ => return None,
        };
        let kind = match (namespace.is_empty(), resource) {
            (true, "clusterroles") => RepairKind::ClusterRoles,
            (true, "clusterrolebindings") => RepairKind::ClusterRoleBindings,
            (false, "roles") => RepairKind::Roles,
            (false, "rolebindings") => RepairKind::RoleBindings,
            _ => return None,
        };
        Some(Self {
            kind,
            namespace: namespace.to_owned(),
            name: name.to_owned(),
        })
    }

    /// Whether this names an admission configuration object (the only repair a
    /// degraded single-node admission snapshot serves, F-045).
    fn is_admission(&self) -> bool {
        matches!(self.kind, RepairKind::Admission(_))
    }

    /// The object's storage key (the one the pipeline's `DELETE` reads first).
    fn key(&self) -> String {
        use rk_apiserver::ApiKind;
        let def = match self.kind {
            RepairKind::ClusterRoles => rk_api_rbac::ClusterRole::DEF,
            RepairKind::ClusterRoleBindings => rk_api_rbac::ClusterRoleBinding::DEF,
            RepairKind::Roles => rk_api_rbac::Role::DEF,
            RepairKind::RoleBindings => rk_api_rbac::RoleBinding::DEF,
            RepairKind::Admission(prefix) => return format!("{prefix}{}", self.name),
        };
        def.key(&self.namespace, &self.name)
    }

    /// Whether `raw` decodes exactly as the pipeline's stored-object read decodes it
    /// (`decode_from_storage`, unknown fields ignored, no length cap); an admission
    /// configuration entry decodes iff the admission syncer decodes it.
    fn decodes(&self, key: &str, raw: &[u8]) -> bool {
        use rk_apiserver::ApiKind;
        let opts = rk_wire::DecodeOptions {
            validation: rk_wire::FieldValidation::Ignore,
            max_len: usize::MAX,
            ..rk_wire::DecodeOptions::default()
        };
        match self.kind {
            RepairKind::ClusterRoles => {
                rk_api_rbac::ClusterRole::decode_from_storage(raw, &opts).is_ok()
            }
            RepairKind::ClusterRoleBindings => {
                rk_api_rbac::ClusterRoleBinding::decode_from_storage(raw, &opts).is_ok()
            }
            RepairKind::Roles => rk_api_rbac::Role::decode_from_storage(raw, &opts).is_ok(),
            RepairKind::RoleBindings => {
                rk_api_rbac::RoleBinding::decode_from_storage(raw, &opts).is_ok()
            }
            RepairKind::Admission(_) => {
                !crate::admission_sync::is_undecodable_entry(key.as_bytes(), raw)
            }
        }
    }
}

/// Before admission is installed (HA bringup: a non-impersonating master's named
/// RBAC / admission configuration `DELETE`) or while it is degraded
/// ([`admission_mutation_gate`]: a named admission configuration `DELETE`), the
/// request passes the gate only as an explicit break-glass request targeting an
/// entry that really fails to decode: a JSON `DeleteOptions` body with
/// `ignoreStoreReadErrorWithClusterBreakingPotential: true` and a stored entry at
/// the object's key that does NOT decode. The body is NOT rewritten to add
/// `preconditions` (upstream `ValidateIgnoreStoreReadError` forbids combining
/// `ignoreStoreReadErrorWithClusterBreakingPotential: true` with `preconditions`,
/// and the pipeline itself refuses both decodable objects with `409` and RBAC
/// kinds lacking `CorruptObjectDeleterProvider` with `500` before storage).
/// Anything else: `Err` (`503` + `Retry-After: 1`).
async fn break_glass_repair_body<S: KvStore>(
    store: &S,
    path: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(), &'static str> {
    use serde_json::Value;
    let target = RepairTarget::parse(path).ok_or(NOT_A_REPAIR)?;
    let mime = content_type.split(';').next().unwrap_or_default().trim();
    if !mime.eq_ignore_ascii_case("application/json") {
        return Err(NOT_A_REPAIR);
    }
    let Ok(Value::Object(opts)) = serde_json::from_slice::<Value>(body) else {
        return Err(NOT_A_REPAIR);
    };
    if opts.get("ignoreStoreReadErrorWithClusterBreakingPotential") != Some(&Value::Bool(true)) {
        return Err(NOT_A_REPAIR);
    }
    let key = target.key();
    let (entry, _) = store
        .get(key.as_bytes(), None)
        .await
        .map_err(|_err| NOT_A_REPAIR)?;
    let entry = entry.ok_or(NOT_A_REPAIR)?;
    if target.decodes(&key, &entry.value) {
        return Err(NOT_A_REPAIR);
    }
    Ok(())
}

/// An authenticated `system:masters` caller acting as itself (no impersonation).
fn unimpersonated_master(caller: &Identity, impersonating: bool) -> bool {
    !impersonating
        && caller
            .groups
            .iter()
            .any(|g| g == rk_client_api::GROUP_SYSTEM_MASTERS)
}

/// `503 Service Unavailable` + `Retry-After: 1`: the follower RBAC freshness barrier
/// (or the initial admission configuration gate) could not be passed
/// ([`RbacFreshness`]).
#[cold]
#[inline(never)]
fn rbac_not_fresh(accept: &str, identity: Arc<Identity>, why: &'static str) -> HandleOutcome {
    let err = ApiError::unavailable(why);
    let code = err.code();
    let reason = err.status().message.clone();
    let mut response = full(error_response(accept, &err));
    response
        .headers_mut()
        .insert(http::header::RETRY_AFTER, HeaderValue::from_static("1"));
    HandleOutcome {
        response,
        identity: Some(identity),
        status_code: code,
        reason,
    }
}

/// Everything after APF admission. A watch takes `permit` (its seats are
/// held until the initial events are sent); otherwise the caller stamps
/// the PF headers and releases it.
#[allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::cognitive_complexity
)]
async fn handle_admitted<S>(
    shared: &Arc<Shared<S>>,
    parts: http::request::Parts,
    body: Incoming,
    raw_method: &str,
    method: Method,
    target: &str,
    path: &str,
    identity: Arc<Identity>,
    permit: &mut Option<Permit>,
    repair_only: bool,
    ha_read_barrier: Option<(&Arc<rk_raft_store::ha::HaRaftStore>, rk_store_api::Revision)>,
) -> HandleOutcome
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let mut decoded_path_buf = Vec::new();
    let decoded_path = rk_wire::decode_path_allow_dots(path, &mut decoded_path_buf).unwrap_or(path);

    if decoded_path == "/metrics" {
        let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
        let accept_encoding = header_list_cow(&parts.headers, &http::header::ACCEPT_ENCODING);
        let storage_controller = shared
            .metrics_snapshot
            .as_ref()
            .and_then(|provider| provider());
        let (response, status_code, reason) = handle_metrics(
            || (shared.storage_snapshot)(shared.pipeline.store()),
            shared.apf.clone(),
            storage_controller,
            &*shared.authz,
            &identity,
            raw_method,
            accept.as_ref(),
            accept_encoding.as_ref(),
        )
        .await;
        return HandleOutcome {
            response,
            identity: Some(identity),
            status_code,
            reason,
        };
    }
    if decoded_path == "/raft/status" && shared.kind != ListenerKind::Metrics {
        if let Some(ha) = &shared.ha_store {
            let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
            let (response, status_code, reason) = Box::pin(handle_raft_status(
                ha,
                &*shared.authz,
                &identity,
                method,
                accept.as_ref(),
            ))
            .await;
            return HandleOutcome {
                response,
                identity: Some(identity),
                status_code,
                reason,
            };
        }
    }
    if decoded_path == "/raft/snapshot" && shared.kind != ListenerKind::Metrics {
        let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
        let (response, status_code, reason) = Box::pin(snapshot::handle_raft_snapshot(
            shared.ha_store.as_ref(),
            shared.single_store.as_ref(),
            &shared.snapshot_slots,
            shared.pipeline.is_shutting_down(),
            &*shared.authz,
            &identity,
            method,
            parts.uri.query(),
            accept.as_ref(),
        ))
        .await;
        return HandleOutcome {
            response,
            identity: Some(identity),
            status_code,
            reason,
        };
    }
    if shared.kind == ListenerKind::Metrics && !is_health_path(decoded_path) {
        let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
        let err = ApiError::route_not_found();
        let code = err.code();
        let reason = err.status().message.clone();
        return HandleOutcome {
            response: full(error_response(accept.as_ref(), &err)),
            identity: Some(identity),
            status_code: code,
            reason,
        };
    }
    if is_readyz_path(decoded_path) {
        let raft_ok = ha_raft_healthy(shared);
        if let Some(detail) = readyz_degraded_reason(shared) {
            let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
            let (response, status_code, reason) = handle_readyz_not_ready(
                &*shared.authz,
                &identity,
                raw_method,
                decoded_path,
                accept.as_ref(),
                &detail,
                raft_ok,
            );
            return HandleOutcome {
                response,
                identity: Some(identity),
                status_code,
                reason,
            };
        }
        if !shared.admission_syncer_healthy.load(Ordering::Acquire) {
            let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
            let (response, status_code, reason) = handle_readyz_not_ready(
                &*shared.authz,
                &identity,
                raw_method,
                decoded_path,
                accept.as_ref(),
                "admission-syncer failed: admission configuration snapshot degraded",
                raft_ok,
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
    let (identity, parts, body) = match Box::pin(try_proxy_request(
        shared,
        path,
        identity,
        parts,
        body,
        repair_only,
    ))
    .await
    {
        ProxyDispatch::Handled(outcome) => return outcome,
        ProxyDispatch::PassThrough(identity, parts, body) => (identity, parts, body),
    };

    let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
    let content_type = header_from(&parts.headers, CONTENT_TYPE);
    let user_agent = header_from(&parts.headers, http::header::USER_AGENT);
    let if_none_match = header_list_cow(&parts.headers, &http::header::IF_NONE_MATCH);
    let accept_encoding = header_list_cow(&parts.headers, &http::header::ACCEPT_ENCODING);

    // Authorize the route and verb BEFORE reading/buffering the request body
    // using the URL router's percent-decoded classification so unauthorized
    // requests fail closed immediately and public probes (/healthz, /livez,
    // /readyz, /version and subpaths, including percent-encoded forms) skip
    // body collection completely.
    let pre_auth = match shared
        .pipeline
        .authorize_request_token(raw_method, target, &identity)
        .await
    {
        Ok(tok) => tok,
        Err(e) => {
            let code = e.code();
            let reason = e.status().message.clone();
            return HandleOutcome {
                response: full(error_response_for_request(
                    accept.as_ref(),
                    target,
                    user_agent,
                    &e,
                )),
                identity: Some(identity),
                status_code: code,
                reason,
            };
        }
    };
    let body = match pre_auth.decision() {
        PreBodyDecision::SkipBody => {
            drop(body);
            Bytes::new()
        }
        PreBodyDecision::Allow => {
            Received::enter_local_handler();
            match read_body(&parts.headers, body, shared.body_read_timeout).await {
                Ok(b) => b,
                Err(e) => {
                    let code = e.code();
                    let reason = e.status().message.clone();
                    return HandleOutcome {
                        response: full(error_response_for_request(
                            accept.as_ref(),
                            target,
                            user_agent,
                            &e,
                        )),
                        identity: Some(identity),
                        status_code: code,
                        reason,
                    };
                }
            }
        }
    };
    if repair_only {
        if let Err(why) = Box::pin(break_glass_repair_body(
            shared.pipeline.store(),
            path,
            content_type,
            &body,
        ))
        .await
        {
            return rbac_not_fresh(accept.as_ref(), identity, why);
        }
    }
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
    // Only reuse the pre-body authorization witness when the live RBAC syncer
    // health gate is still healthy; if RBAC syncer degraded during body
    // collection, fall back to full dispatch-time authorization so
    // `HealthGatedRbacAuthorizer` fails closed.
    let reply = if shared.rbac_syncer_healthy.load(Ordering::Acquire) {
        crate::read_barrier::handle_preauth_with_barrier(
            &shared.pipeline,
            raw_method,
            &rest,
            &pre_auth,
            ha_read_barrier,
        )
        .await
    } else {
        shared
            .pipeline
            .handle_with_method_shared(raw_method, &rest)
            .await
    };
    match reply {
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
        RestReply::Stream(s) => stream_outcome(
            s,
            identity,
            permit.take(),
            rk_wire::non_resource_verb(raw_method) == "head",
        ),
        RestReply::List(_) => {
            let err = ApiError::internal("unexpected raw list");
            let code = err.code();
            let reason = err.status().message.clone();
            HandleOutcome {
                response: full(error_response(accept.as_ref(), &err)),
                identity: Some(identity),
                status_code: code,
                reason,
            }
        }
        // `HEAD` never streams (matches `rk-apiserver`): the watch is dropped
        // (cancelling it) and only its headers are sent — no `pump` task, no
        // HTTP/2 DATA frame.
        RestReply::Watch(w) if rk_wire::non_resource_verb(raw_method) == "head" => {
            if let Some(p) = permit.as_ref() {
                p.finish_watch_init();
            }
            let (response, status_code, reason) =
                match negotiate_watch_encoding(accept_encoding.as_ref()) {
                    Some(enc) => (
                        watch_headers(w.content_type, enc, &w.warnings, ResBody::Full(None)),
                        200,
                        String::new(),
                    ),
                    None => (
                        watch_not_acceptable(accept.as_ref()),
                        406,
                        "none of the requested content-codings are supported".to_owned(),
                    ),
                };
            drop(w);
            HandleOutcome {
                response,
                identity: Some(identity),
                status_code,
                reason,
            }
        }
        RestReply::Watch(w) => match negotiate_watch_encoding(accept_encoding.as_ref()) {
            Some(enc) => HandleOutcome {
                response: stream_watch(w, enc, shared, permit.take()),
                identity: Some(identity),
                status_code: 200,
                reason: String::new(),
            },
            None => {
                if let Some(p) = permit.as_ref() {
                    p.finish_watch_init();
                }
                drop(w);
                HandleOutcome {
                    response: watch_not_acceptable(accept.as_ref()),
                    identity: Some(identity),
                    status_code: 406,
                    reason: "none of the requested content-codings are supported".to_owned(),
                }
            }
        },
    }
}

enum ProxyDispatch {
    Handled(HandleOutcome),
    PassThrough(Arc<Identity>, http::request::Parts, Incoming),
}

async fn try_proxy_request<S>(
    shared: &Arc<Shared<S>>,
    path: &str,
    identity: Arc<Identity>,
    parts: http::request::Parts,
    body: Incoming,
    repair_only: bool,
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
            let accept = header_list_cow(&parts.headers, &http::header::ACCEPT).into_owned();
            if repair_only {
                return ProxyDispatch::Handled(rbac_not_fresh(&accept, identity, NOT_A_REPAIR));
            }
            let req = Request::from_parts(parts, body);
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
                Err(e) => error_outcome(&accept, &e, identity),
            });
        }
    }

    // A remote `APIService`'s group-version: proxied to its extension API
    // server (which authorizes, then stamps the front-proxy identity) before
    // any body is read. The metrics-only listener never aggregates.
    if shared.kind != ListenerKind::Metrics {
        match shared.pipeline.aggregated_route(path).await {
            Ok(None) => {}
            // Before admission is installed a repair candidate is served only as a
            // LOCAL corrupt-entry delete verified by `break_glass_repair_body`;
            // never forwarded to an extension API server.
            Ok(Some(_)) if repair_only => {
                let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
                return ProxyDispatch::Handled(rbac_not_fresh(
                    accept.as_ref(),
                    identity,
                    NOT_A_REPAIR,
                ));
            }
            Ok(Some(route)) => {
                let accept = header_list_cow(&parts.headers, &http::header::ACCEPT).into_owned();
                let req = Request::from_parts(parts, body);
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
                    Err(e) => error_outcome(&accept, &e, identity),
                });
            }
            Err(e) => {
                let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
                return ProxyDispatch::Handled(error_outcome(accept.as_ref(), &e, identity));
            }
        }
    }

    ProxyDispatch::PassThrough(identity, parts, body)
}

#[cold]
#[inline(never)]
fn error_outcome(accept: &str, e: &ApiError, identity: Arc<Identity>) -> HandleOutcome {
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
        r.body_bytes(),
        wf,
        &rk_wire::DecodeOptions::default(),
        &mut warnings,
    )
    .map(|s| s.message)
    .unwrap_or_default()
}

fn unwrap_or_clone_identity(
    id: Arc<Identity>,
) -> (
    String,
    String,
    Vec<String>,
    std::collections::BTreeMap<String, Vec<String>>,
) {
    match Arc::try_unwrap(id) {
        Ok(owned) => (owned.username, owned.uid, owned.groups, owned.extra),
        Err(shared) => (
            shared.username.clone(),
            shared.uid.clone(),
            shared.groups.clone(),
            shared.extra.clone(),
        ),
    }
}

fn build_audit_completion(
    captured: crate::audit::AuditCapture,
    outcome: &mut HandleOutcome,
    raw_method: &str,
    target: &str,
    path: &str,
    duration: std::time::Duration,
) -> AuditCompletion {
    let outcome_identity = outcome.identity.take().or(captured.caller);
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
    let annotations = captured.annotations;
    match captured.authz {
        Some(c) if !crate::audit::is_impersonation_verb(&c.verb) => {
            // Preserve the authentic caller's UID and extras (including bound
            // ServiceAccount extras) on both impersonated and non-impersonated
            // requests (upstream `pkg/audit/request.go:61-69`).
            let (username, uid, groups, extra) =
                imp_caller.unwrap_or_else(|| match outcome_identity {
                    Some(id) if id.username == c.username => unwrap_or_clone_identity(id),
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
                verb: c.verb.into_owned(),
                resource_request: c.resource_request,
                api_group: c.api_group.into_owned(),
                api_version: c.api_version.into_owned(),
                resource: c.resource.into_owned(),
                subresource: c.subresource.into_owned(),
                namespace: c.namespace.into_owned(),
                name: c.name.into_owned(),
                path: c.path,
                field_selector: c.field_selector,
                label_selector: c.label_selector,
                decision: c.decision,
                status_code: outcome_status_code,
                duration,
                reason,
                access_review: c.access_review,
                annotations,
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
                    Some(id) => unwrap_or_clone_identity(id),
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
                path.to_owned()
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
                annotations,
                impersonated_user,
                impersonation_constraint,
            }
        }
    }
}

/// The answer to a request refused before its handler (a malformed
/// `timeout`, or its deadline passed).
fn refused(accept: &str, target: &str, user_agent: &str, e: &ApiError) -> HandleOutcome {
    HandleOutcome {
        response: full(error_response_for_request(accept, target, user_agent, e)),
        identity: None,
        status_code: e.code(),
        reason: e.status().message.clone(),
    }
}

/// [`handle_inner`] under the deadline started at receipt: `504` at the
/// deadline. Even GET and HEAD can submit a last-used stamp during
/// authentication. A bounded request owns its state so that a pending
/// write can settle independently of the response
/// ([`Received::serve_detached`]).
async fn serve_received<S>(
    shared: &Arc<Shared<S>>,
    peer: &Arc<ConnPeer>,
    parts: http::request::Parts,
    body: Incoming,
    raw_method: &str,
    method: Method,
    received: Result<Received, ApiError>,
) -> HandleOutcome
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let uri = parts.uri.clone();
    let target = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let received = match received {
        Ok(bound) if !bound.is_bounded() => {
            return handle_inner(
                shared,
                peer,
                parts,
                body,
                raw_method,
                method,
                target,
                uri.path(),
            )
            .await;
        }
        Ok(bound) => bound,
        Err(e) => {
            let accept = header_list_cow(&parts.headers, &http::header::ACCEPT);
            let user_agent = header_from(&parts.headers, http::header::USER_AGENT);
            return refused(accept.as_ref(), target, user_agent, &e);
        }
    };
    let accept = header_list_cow(&parts.headers, &http::header::ACCEPT).into_owned();
    let user_agent = header_from(&parts.headers, http::header::USER_AGENT).to_owned();
    let (shared, peer) = (Arc::clone(shared), Arc::clone(peer));
    let raw_method = method_cow(&parts.method);
    let handler = async move {
        let uri = parts.uri.clone();
        let target = uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        handle_inner(
            &shared,
            &peer,
            parts,
            body,
            raw_method.as_ref(),
            method,
            target,
            uri.path(),
        )
        .await
    };
    received
        .serve_detached(handler, |e| refused(&accept, target, &user_agent, &e))
        .await
}

/// Only the opted-in public HTML shell is served before request audit and
/// authentication. The console cannot dispatch API calls here. Each browser
/// API request takes the usual authentication, APF, RBAC and audit path.
async fn handle<S>(
    shared: Arc<Shared<S>>,
    peer: Arc<ConnPeer>,
    req: Request<Incoming>,
) -> Response<ResBody>
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    #[cfg(feature = "console")]
    if shared.kind == ListenerKind::ApiWithConsole && console::is_path(req.uri().path()) {
        if !shared.rbac_authoritative.load(Ordering::Acquire)
            || readyz_degraded_reason(&shared).is_some()
            || !shared.admission_syncer_healthy.load(Ordering::Acquire)
            || (shared.pipeline.flowcontrol_apf().is_some()
                && !shared.pipeline.flowcontrol_loaded())
        {
            let mut response = Response::new(ResBody::Full(None));
            *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
            return response;
        }
        return console::response(&req);
    }

    let started = StdInstant::now();
    let (parts, body) = req.into_parts();
    let raw_method = method_cow(&parts.method);
    let is_canonical_head = parts.method == http::Method::HEAD;
    let is_head_verb = rk_wire::non_resource_verb(raw_method.as_ref()) == "head";
    let method = Method::parse(raw_method.as_ref());
    // `http::Uri` is backed by `Bytes`: cloning is an O(1) refcount bump
    // (zero heap allocations) and lets us borrow `target` and `path` across
    // `handle_inner` even when a proxy route consumes `parts`.
    let uri = parts.uri.clone();
    let target = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let path = uri.path();

    let received = Received::at(method, target);
    let dry_run = rk_wire::url::dry_run_label(uri.query().unwrap_or_default());
    let tracked = rk_apiserver::webhook::scope_request_warnings(scope_audit_capture(
        shared.audit.enabled(),
        started,
        Box::pin(serve_received(
            &shared,
            &peer,
            parts,
            body,
            &raw_method,
            method,
            received,
        )),
    ));
    let ((((mut outcome, captured), authn_warnings), webhook), queued) =
        rk_apf::scope_queue_wait(rk_apiserver::webhook::scope_webhook_duration(tracked)).await;
    append_request_warnings(outcome.response.headers_mut(), &authn_warnings);
    let duration = started.elapsed();

    let excluded = Some(queued.saturating_add(webhook));
    if !shared.audit.enabled() {
        if let Some(c) = captured
            .authz
            .as_ref()
            .filter(|c| !crate::audit::is_impersonation_verb(&c.verb))
        {
            shared.audit.record_disabled_metrics(
                c.resource_request,
                &c.verb,
                &c.api_group,
                &c.api_version,
                &c.resource,
                &c.subresource,
                &c.namespace,
                &c.name,
                outcome.status_code,
                duration,
                dry_run,
                excluded,
            );
        } else {
            let fallback_target =
                rk_apiserver::auth::request_target_from_http_method(raw_method.as_ref(), target);
            shared.audit.record_disabled_metrics(
                fallback_target.resource_request,
                &fallback_target.verb,
                &fallback_target.api_group,
                &fallback_target.api_version,
                &fallback_target.resource,
                &fallback_target.subresource,
                &fallback_target.namespace,
                &fallback_target.name,
                outcome.status_code,
                duration,
                dry_run,
                excluded,
            );
        }
    } else {
        let completion = build_audit_completion(
            captured,
            &mut outcome,
            raw_method.as_ref(),
            target,
            path,
            duration,
        );
        shared
            .audit
            .record_with_metrics(completion, dry_run, excluded);
    }
    if is_head_verb {
        strip_head_body(outcome.response, is_canonical_head)
    } else {
        outcome.response
    }
}

#[cold]
#[inline(never)]
fn stream_outcome(
    mut s: rk_apiserver::StreamResponse,
    identity: Arc<Identity>,
    permit: Option<Permit>,
    is_head: bool,
) -> HandleOutcome {
    let mut response = Response::new(ResBody::Full(None));
    rk_apiserver::list_stream::apply_response_headers(
        &mut response,
        s.code,
        s.content_type,
        &s.headers,
        &s.warnings,
        true,
    );
    if let Some(p) = permit {
        p.write_http_headers(response.headers_mut());
        if !is_head {
            s.body.attach_guard(p);
        }
    }
    if !is_head {
        *response.body_mut() = ResBody::FallibleStream(s.body);
    }
    HandleOutcome {
        response,
        identity: Some(identity),
        status_code: s.code,
        reason: String::new(),
    }
}

fn watch_not_acceptable(accept: &str) -> Response<ResBody> {
    let mut r = error_response(
        accept,
        &ApiError::from_status(rk_api_meta::Status::failure(
            406,
            "NotAcceptable",
            "none of the requested content-codings are supported",
        )),
    );
    r.headers.push(("Vary", "Accept-Encoding".to_owned()));
    full(r)
}

/// Streams a watch. An APF `permit` stamps the PF headers and keeps its
/// watch-init seats until the initial events are sent (released at once
/// when there are none).
fn stream_watch<S: KvStore>(
    w: WatchResponse,
    encoding: ContentEncoding,
    shared: &Shared<S>,
    permit: Option<Permit>,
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
    let pipeline = Arc::clone(&shared.pipeline);
    let init_permit = permit.and_then(|p| {
        p.write_http_headers(resp.headers_mut());
        if w.stream.initial_events_done() {
            p.finish_watch_init();
            None
        } else {
            Some(p)
        }
    });
    let watch_list = if w.stream.initial_events_done() {
        None
    } else {
        crate::audit::watch_list_timer()
    };
    tokio::spawn(pump(
        w,
        compressor,
        tx,
        move || pipeline.store().watch_progress_revision(),
        BOOKMARK_INTERVAL,
        shared.stop.clone(),
        init_permit,
        watch_list,
    ));
    resp
}

/// A `200` watch response carrying `body` (the event stream, or nothing
/// for `HEAD`), negotiated `Content-Encoding` / `Vary`, and request `Warning`
/// headers.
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

enum Step {
    Event(Option<rk_apiserver::WatchOut>),
    FreshReady,
    Tick,
    Stop,
}

/// Pumps watch frames with streaming compression, burst coalescing up to
/// `WATCH_COALESCE_BYTES`, zero-copy reuse of pre-framed `WatchOut.framed`
/// bytes, and exact EOF trailer flush. `init_permit` (APF watch-init seats)
/// is released as soon as the initial events are done (handling both hidden
/// and visible `k8s.io/initial-events-end` bookmarks even when live events are
/// already buffered), or when the stream ends.
#[allow(
    clippy::cognitive_complexity,
    clippy::too_many_arguments,
    clippy::too_many_lines
)]
async fn pump(
    mut w: WatchResponse,
    compressor: WatchCompressor,
    tx: mpsc::Sender<Bytes>,
    progress: impl Fn() -> Revision + Send + 'static,
    every: Duration,
    mut stop: watch::Receiver<Option<Instant>>,
    mut init_permit: Option<Permit>,
    mut watch_list: Option<(StdInstant, &rk_metrics::Histogram64<25>)>,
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
            ev = core::future::poll_fn(|cx| match w.stream.poll_out(cx) {
                Poll::Ready(ev) => Poll::Ready(Step::Event(ev)),
                Poll::Pending => {
                    if init_permit.is_some() && w.stream.initial_events_done() {
                        if let Some(permit) = init_permit.take() {
                            permit.finish_watch_init();
                        }
                    }
                    if !timer_armed && !w.stream.is_waiting_fresh() {
                        Poll::Ready(Step::FreshReady)
                    } else {
                        Poll::Pending
                    }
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
        // Snapshot whether the stream was still in initial delivery before
        // coalescing so a hidden initial-events-end boundary consumed during
        // batching never releases APF watch-init seats before the batch sends.
        let had_init_before_batch = !w.stream.initial_events_done();
        if !had_init_before_batch && !ev.initial_events_end {
            if let Some(permit) = init_permit.take() {
                permit.finish_watch_init();
            }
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
        if batch.initial_events_end {
            // Include request handling, snapshot delivery and backpressure.
            // A disconnect, hidden bookmark or failed send is not a sample.
            if let Some((received, hist)) = watch_list.take() {
                hist.observe_duration(
                    &rk_metrics::k8s::APISERVER_WATCH_LIST_BUCKETS,
                    received.elapsed(),
                );
            }
            if let Some(permit) = init_permit.take() {
                permit.finish_watch_init();
            }
        } else if init_permit.is_some() && w.stream.initial_events_done() {
            if let Some(permit) = init_permit.take() {
                permit.finish_watch_init();
            }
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
#[path = "https_deadline_tests.rs"]
mod deadline_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use rk_apiserver::Credentials;

    /// The HA policy barrier covers every mutation and every connect / upgrade
    /// subresource — `GET` exec / attach / portforward included — but no plain read.
    #[test]
    fn fresh_policy_covers_mutations_and_connect_subresources() {
        let none = http::HeaderMap::new();
        let cm = "/api/v1/namespaces/default/configmaps";
        for m in [
            Method::Post,
            Method::Put,
            Method::Patch,
            Method::Delete,
            Method::Other,
        ] {
            assert!(needs_fresh_policy(m, cm, &none), "{m:?}");
        }
        for sub in ["exec", "attach", "portforward", "log", "proxy/healthz"] {
            let path = format!("/api/v1/namespaces/default/pods/p/{sub}");
            assert!(needs_fresh_policy(Method::Get, &path, &none), "{path}");
        }
        assert!(needs_fresh_policy(
            Method::Get,
            "/api/v1/nodes/n1/proxy/stats",
            &none
        ));
        let mut upgrade = http::HeaderMap::new();
        upgrade.insert(http::header::UPGRADE, HeaderValue::from_static("SPDY/3.1"));
        assert!(needs_fresh_policy(Method::Get, cm, &upgrade));
        for m in [Method::Get, Method::Head, Method::Options] {
            assert!(!needs_fresh_policy(m, cm, &none), "{m:?}");
            assert!(!needs_fresh_policy(m, "/readyz", &none), "{m:?}");
        }
    }

    /// F-042: every read but an unimpersonated master's and a health probe's — a new
    /// watch is a `GET` of the collection — passes the HA RBAC freshness barrier.
    #[test]
    fn reads_pass_the_rbac_freshness_barrier() {
        let none = http::HeaderMap::new();
        let crb = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/broken";
        let cms = "/api/v1/namespaces/d/configmaps";
        let master = Identity::new("admin").with_group(rk_client_api::GROUP_SYSTEM_MASTERS);
        let user = Identity::new("alice").with_group("system:authenticated");
        let gate = |m, p, who: &Identity, imp| policy_gate(m, p, &none, who, imp);
        // A master impersonating someone is gated too.
        for m in [Method::Get, Method::Head, Method::Options] {
            for p in [crb, cms, "/api", "/apis", "/version", "/openapi/v2"] {
                assert_eq!(gate(m, p, &user, false), PolicyGate::ReadFresh, "{m:?} {p}");
                assert_eq!(
                    gate(m, p, &master, true),
                    PolicyGate::ReadFresh,
                    "{m:?} {p}"
                );
            }
        }
        // Health probes stay open for everyone; look-alikes do not.
        for p in [
            "/healthz",
            "/livez",
            "/readyz",
            "/readyz/etcd",
            "/livez/ping",
        ] {
            assert_eq!(gate(Method::Get, p, &user, false), PolicyGate::Open, "{p}");
            assert_eq!(gate(Method::Get, p, &user, true), PolicyGate::Open, "{p}");
        }
        for p in [
            "/readyzz",
            "/healthzapi",
            "/readyz/../api/v1/namespaces/d/configmaps",
            "/livez/./x",
            "/healthz%2F..%2Fapi",
            "/api/v1/namespaces/d/configmaps/readyz",
        ] {
            assert_eq!(
                gate(Method::Get, p, &user, false),
                PolicyGate::ReadFresh,
                "{p}"
            );
        }
    }

    /// F-045: while the admission snapshot is degraded every mutating / connect
    /// request is refused except a named admission configuration `DELETE` (then
    /// limited to an undecodable entry by `break_glass_repair_body`); reads and a
    /// healthy snapshot stay open.
    #[test]
    fn degraded_admission_gates_every_mutation_but_the_admission_repair() {
        let none = http::HeaderMap::new();
        let mut upgrade = http::HeaderMap::new();
        upgrade.insert(http::header::UPGRADE, HeaderValue::from_static("SPDY/3.1"));
        let vap = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/bad";
        let vwc = "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations/w";
        let cm = "/api/v1/namespaces/d/configmaps/x";
        let crb = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/b";
        let gate = |healthy, m, p, h| admission_mutation_gate(healthy, m, p, h);
        for m in [
            Method::Post,
            Method::Put,
            Method::Patch,
            Method::Delete,
            Method::Other,
        ] {
            for p in [cm, crb, "/api/v1/namespaces/d/configmaps"] {
                assert_eq!(gate(false, m, p, &none), AdmissionGate::Refuse, "{m:?} {p}");
                assert_eq!(gate(true, m, p, &none), AdmissionGate::Open, "{m:?} {p}");
            }
        }
        for p in [vap, vwc] {
            assert_eq!(gate(false, Method::Delete, p, &none), AdmissionGate::Repair);
            assert_eq!(
                gate(false, Method::Delete, p, &upgrade),
                AdmissionGate::Refuse
            );
            for m in [Method::Post, Method::Put, Method::Patch] {
                assert_eq!(gate(false, m, p, &none), AdmissionGate::Refuse, "{m:?} {p}");
            }
        }
        // Collection deletes of admission configuration are never repairs.
        assert_eq!(
            gate(
                false,
                Method::Delete,
                "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies",
                &none
            ),
            AdmissionGate::Refuse
        );
        // Connect subresources and upgrades are gated; reads are not.
        let exec = "/api/v1/namespaces/d/pods/p/exec";
        assert_eq!(gate(false, Method::Get, exec, &none), AdmissionGate::Refuse);
        assert_eq!(
            gate(false, Method::Get, cm, &upgrade),
            AdmissionGate::Refuse
        );
        for p in [cm, vap, "/api/v1/namespaces/d/configmaps", "/readyz"] {
            assert_eq!(
                gate(false, Method::Get, p, &none),
                AdmissionGate::Open,
                "{p}"
            );
        }
    }

    /// The HA policy gate: a non-impersonating `system:masters` caller's RBAC repair
    /// `DELETE` is open during bringup, its other writes / connect requests wait for
    /// the admission configuration, and every other caller (or a master
    /// impersonating one) passes the whole gate — `503` + `Retry-After: 1` until then.
    #[test]
    fn masters_pass_the_policy_gate_everyone_else_gets_503() {
        let none = http::HeaderMap::new();
        let crb = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/broken";
        let cms = "/api/v1/namespaces/d/configmaps";
        let exec = "/api/v1/namespaces/d/pods/p/exec";
        let master = Identity::new("admin").with_group(rk_client_api::GROUP_SYSTEM_MASTERS);
        let user = Identity::new("alice").with_group("system:authenticated");
        let gate = |m, p, who: &Identity, imp| policy_gate(m, p, &none, who, imp);
        assert_eq!(
            gate(Method::Delete, crb, &master, false),
            PolicyGate::Repair
        );
        // Collection deletes are never repairs (RBAC or not).
        for coll in [
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
            "/apis/rbac.authorization.k8s.io/v1/namespaces/d/rolebindings",
            "/apis/rbac.authorization.k8s.io/v1/clusterroles/",
        ] {
            assert_eq!(
                gate(Method::Delete, coll, &master, false),
                PolicyGate::AdmissionOnly,
                "{coll}"
            );
        }
        for m in [Method::Post, Method::Put, Method::Patch, Method::Delete] {
            assert_eq!(
                gate(m, cms, &master, false),
                PolicyGate::AdmissionOnly,
                "{m:?}"
            );
        }
        for m in [Method::Post, Method::Put, Method::Patch] {
            assert_eq!(
                gate(m, crb, &master, false),
                PolicyGate::AdmissionOnly,
                "{m:?}"
            );
        }
        assert_eq!(
            gate(Method::Get, exec, &master, false),
            PolicyGate::AdmissionOnly
        );
        assert_eq!(gate(Method::Delete, crb, &master, true), PolicyGate::Full);
        assert_eq!(gate(Method::Delete, crb, &user, false), PolicyGate::Full);
        assert_eq!(gate(Method::Post, cms, &user, false), PolicyGate::Full);
        assert_eq!(gate(Method::Get, cms, &master, false), PolicyGate::Open);

        // Only NAMED RBAC objects are repair targets.
        let named = |p| RepairTarget::parse(p).map(|t| (t.kind, t.namespace, t.name));
        assert_eq!(
            named(crb),
            Some((
                RepairKind::ClusterRoleBindings,
                String::new(),
                "broken".to_owned()
            ))
        );
        assert_eq!(
            named("/apis/rbac.authorization.k8s.io/v1/namespaces/d/roles/system%3Ar"),
            Some((RepairKind::Roles, "d".to_owned(), "system:r".to_owned()))
        );
        for p in [
            "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            "/apis/rbac.authorization.k8s.io/v1/clusterroles/",
            "/apis/rbac.authorization.k8s.io/v1/clusterroles/x/status",
            "/apis/rbac.authorization.k8s.io/v1/namespaces/d/roles",
            "/apis/rbac.authorization.k8s.io/v1/namespaces/d/clusterroles/x",
            "/apis/rbac.authorization.k8s.io/v1/roles/x",
            "/apis/rbac.authorization.k8s.io/v1/clusterroles/..",
            "/apis/rbac.authorization.k8s.io/v1beta1/clusterroles/x",
            "/api/v1/namespaces/d/configmaps/x",
            "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies",
            "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/",
            "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/x/status",
            "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/..",
            "/apis/admissionregistration.k8s.io/v1/namespaces/d/validatingadmissionpolicies/x",
            "/apis/admissionregistration.k8s.io/v1/configmaps/x",
            "/apis/admissionregistration.k8s.io/validatingadmissionpolicies/x",
        ] {
            assert_eq!(named(p), None, "{p}");
        }
        // Every admission configuration resource is a named repair target, keyed
        // exactly like the admission syncer's storage key.
        for def in rk_apiserver::registry::ADMISSION_CONFIGURATION {
            let p = format!(
                "/apis/{}/{}/{}/bad%2Dpol",
                def.group, def.version, def.resource
            );
            let t = RepairTarget::parse(&p).expect(&p);
            assert!(t.is_admission(), "{p}");
            assert_eq!(t.key(), def.key("", "bad-pol"), "{p}");
            assert_eq!(
                policy_gate(Method::Delete, &p, &none, &master, false),
                PolicyGate::Repair
            );
        }

        let out = rbac_not_fresh(
            "application/json",
            Arc::new(user),
            "initial admission configuration not installed yet",
        );
        assert_eq!(out.status_code, 503);
        assert_eq!(out.response.status().as_u16(), 503);
        assert_eq!(
            out.response
                .headers()
                .get(http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
    }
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
    async fn watch_list_records_only_a_delivered_initial_bookmark() {
        let pipeline = ephemeral_pipeline();
        post_test_cm(&pipeline, "/api/v1/namespaces/default/configmaps", "seed").await;
        let target = "/api/v1/namespaces/default/configmaps?watch=true&allowWatchBookmarks=true&sendInitialEvents=true&resourceVersionMatch=NotOlderThan";
        for disconnect in [true, false] {
            let watch = open_test_watch(&pipeline, target).await;
            let (tx, mut rx) = mpsc::channel(1);
            let (stop_tx, stop_rx) = watch::channel(None);
            let histogram = rk_metrics::Histogram64::new();
            let watch_task = pump(
                watch,
                WatchCompressor::Identity,
                tx,
                || Revision::INITIAL,
                BOOKMARK_INTERVAL,
                stop_rx,
                None,
                Some((StdInstant::now(), &histogram)),
            );
            let receive = async {
                let first = rx.recv().await.expect("initial object");
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&first).expect("event")["type"],
                    "ADDED"
                );
                if !disconnect {
                    let end = rx.recv().await.expect("end bookmark");
                    assert_eq!(
                        serde_json::from_slice::<serde_json::Value>(&end).expect("bookmark")["type"],
                        "BOOKMARK"
                    );
                }
                rx.close();
                drop(stop_tx);
            };
            tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(watch_task, receive);
            })
            .await
            .expect("watch should stop");
            assert_eq!(histogram.snapshot().count, u64::from(!disconnect));
        }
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
            WatchCompressor::Identity,
            tx,
            move || p_clone.store().watch_progress_revision(),
            Duration::from_millis(20),
            stop_rx,
            None,
            None,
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
            WatchCompressor::Identity,
            tx,
            move || {
                ticks_cb.fetch_add(1, Ordering::SeqCst);
                ticked_cb.notify_one();
                p_clone.store().watch_progress_revision()
            },
            Duration::from_millis(15),
            stop_rx,
            None,
            None,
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

    pub(super) struct FixedTokenAuthn;

    impl Authenticator for FixedTokenAuthn {
        fn authenticate<'a>(
            &'a self,
            creds: &'a Credentials<'a>,
        ) -> rk_apiserver::auth::AuthFuture<'a> {
            let authz = creds.authorization.map(str::to_owned);
            Box::pin(async move {
                match authz.as_deref() {
                    Some("Bearer bob-token") => {
                        Ok(Identity::new("bob")
                            .with_group(rk_client_api::GROUP_SYSTEM_AUTHENTICATED))
                    }
                    _ => Ok(Identity::new("admin").with_group(rk_client_api::GROUP_SYSTEM_MASTERS)),
                }
            })
        }
    }

    pub(super) fn open_ephemeral_store() -> rk_raft_store::RaftStore {
        let geo = rk_wal::Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        let mem_wal = rk_wal::MemStore::new(geo).expect("mem wal");
        let (store, _report) = rk_raft_store::RaftStore::open(
            mem_wal,
            rk_raft_store::MemCheckpointStore::default(),
            rk_raft_store::RaftConfig::default(),
        )
        .expect("open ephemeral store");
        store
    }

    pub(super) fn bob_one_seat_apf(queue: bool, wait_limit: Duration) -> Arc<ApfController> {
        use rk_apf::rk_api_flowcontrol::{
            FlowSchema, FlowSchemaSpec, LimitResponse, LimitedPriorityLevelConfiguration,
            PolicyRulesWithSubjects, PriorityLevelConfiguration,
            PriorityLevelConfigurationReference, PriorityLevelConfigurationSpec,
            QueuingConfiguration, ResourcePolicyRule, Subject, UserSubject,
        };
        use rk_api_meta::ObjectMeta;

        let limit_response = if queue {
            LimitResponse {
                type_: rk_apf::LIMIT_RESPONSE_QUEUE.to_owned(),
                queuing: Some(Box::new(QueuingConfiguration {
                    queues: 4,
                    hand_size: 1,
                    queue_length_limit: 4,
                })),
            }
        } else {
            LimitResponse {
                type_: rk_apf::LIMIT_RESPONSE_REJECT.to_owned(),
                queuing: None,
            }
        };
        let bob_pl = PriorityLevelConfiguration {
            type_meta: PriorityLevelConfiguration::type_meta(),
            metadata: ObjectMeta {
                name: "bob-pl".to_owned(),
                uid: rk_apf::priority_level_uid("bob-pl"),
                ..ObjectMeta::default()
            },
            spec: PriorityLevelConfigurationSpec {
                type_: rk_apf::PRIORITY_LEVEL_TYPE_LIMITED.to_owned(),
                limited: Some(Box::new(LimitedPriorityLevelConfiguration {
                    nominal_concurrency_shares: Some(1),
                    limit_response,
                    lendable_percent: Some(0),
                    borrowing_limit_percent: Some(0),
                })),
                exempt: None,
            },
            ..PriorityLevelConfiguration::default()
        };
        let zero_catch_all = PriorityLevelConfiguration {
            type_meta: PriorityLevelConfiguration::type_meta(),
            metadata: ObjectMeta {
                name: rk_apf::PL_CATCH_ALL.to_owned(),
                uid: rk_apf::priority_level_uid(rk_apf::PL_CATCH_ALL),
                ..ObjectMeta::default()
            },
            spec: PriorityLevelConfigurationSpec {
                type_: rk_apf::PRIORITY_LEVEL_TYPE_LIMITED.to_owned(),
                limited: Some(Box::new(LimitedPriorityLevelConfiguration {
                    nominal_concurrency_shares: Some(0),
                    limit_response: LimitResponse {
                        type_: rk_apf::LIMIT_RESPONSE_REJECT.to_owned(),
                        queuing: None,
                    },
                    lendable_percent: Some(0),
                    borrowing_limit_percent: Some(0),
                })),
                exempt: None,
            },
            ..PriorityLevelConfiguration::default()
        };
        let bob_fs = FlowSchema {
            type_meta: FlowSchema::type_meta(),
            metadata: ObjectMeta {
                name: "bob-fs".to_owned(),
                uid: rk_apf::flow_schema_uid("bob-fs"),
                ..ObjectMeta::default()
            },
            spec: FlowSchemaSpec {
                priority_level_configuration: PriorityLevelConfigurationReference {
                    name: "bob-pl".to_owned(),
                },
                matching_precedence: 50,
                distinguisher_method: None,
                rules: vec![PolicyRulesWithSubjects {
                    subjects: Some(vec![Subject {
                        kind: "User".to_owned(),
                        user: Some(Box::new(UserSubject {
                            name: "bob".to_owned(),
                        })),
                        group: None,
                        service_account: None,
                    }]),
                    resource_rules: vec![ResourcePolicyRule {
                        verbs: Some(vec!["*".to_owned()]),
                        api_groups: Some(vec!["*".to_owned()]),
                        resources: Some(vec!["*".to_owned()]),
                        cluster_scope: true,
                        namespaces: Some(vec!["*".to_owned()]),
                    }],
                    non_resource_rules: Vec::new(),
                }],
            },
            ..FlowSchema::default()
        };
        Arc::new(ApfController::new(
            rk_apf::ApfConfig {
                max_requests_inflight: 1,
                max_mutating_requests_inflight: 0,
                request_wait_limit: wait_limit,
                default_retry_after_secs: 1,
                apiserver_metrics: None,
            },
            &[rk_apf::mandatory_exempt_flow_schema(), bob_fs],
            &[
                rk_apf::mandatory_exempt_priority_level(),
                bob_pl,
                zero_catch_all,
            ],
        ))
    }

    pub(super) async fn spawn_test_conn_server(
        pipeline: Arc<ApiPipeline<rk_raft_store::RaftStore>>,
        apf: Arc<ApfController>,
        body_read_timeout: Duration,
    ) -> (
        SocketAddr,
        oneshot::Sender<()>,
        watch::Sender<Option<Instant>>,
        JoinHandle<()>,
    ) {
        let healthy = Arc::new(AtomicBool::new(true));
        spawn_test_conn_server_with(pipeline, apf, body_read_timeout, None, healthy).await
    }

    async fn spawn_test_conn_server_with(
        pipeline: Arc<ApiPipeline<rk_raft_store::RaftStore>>,
        apf: Arc<ApfController>,
        body_read_timeout: Duration,
        rbac_fresh: Option<Arc<RbacFreshness>>,
        admission_syncer_healthy: Arc<AtomicBool>,
    ) -> (
        SocketAddr,
        oneshot::Sender<()>,
        watch::Sender<Option<Instant>>,
        JoinHandle<()>,
    ) {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("local_addr");
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let (stop_tx, stop_rx) = watch::channel(None);
        let shared = Arc::new(Shared {
            storage_snapshot: ControlPlaneStore::mvcc_snapshot,
            metrics_snapshot: None,
            pipeline,
            authn: Arc::new(FixedTokenAuthn),
            authz: Arc::new(rk_apiserver::AlwaysAllow),
            audit: Arc::new(AuditSink::new(64, None).expect("audit sink")),
            rbac_authoritative: Arc::new(AtomicBool::new(true)),
            rbac_syncer_healthy: Arc::new(AtomicBool::new(true)),
            ha_store: None,
            single_store: None,
            snapshot_slots: Arc::new(Semaphore::new(snapshot::MAX_CONCURRENT_SNAPSHOTS)),
            rbac_fresh,
            startup_status: None,
            admission_syncer_healthy,
            kind: ListenerKind::Api,
            node_proxy: None,
            apf: Some(apf),
            body_read_timeout,
            stop: stop_rx,
        });
        let task = tokio::spawn(async move {
            let mut conns = Vec::new();
            loop {
                tokio::select! {
                    biased;
                    _ = &mut shutdown_rx => break,
                    res = listener.accept() => {
                        let Ok((stream, peer_addr)) = res else { continue; };
                        drop(stream.set_nodelay(true));
                        let shared = Arc::clone(&shared);
                        // PERF-ALLOW(spawn-in-loop): test accept loop
                        conns.push(tokio::spawn(async move {
                            Box::pin(serve_conn(
                                TokioIo::new(stream),
                                peer_addr,
                                Arc::from([]),
                                shared,
                            ))
                            .await;
                        }));
                    }
                }
            }
            for h in conns {
                h.abort();
            }
        });
        (addr, shutdown_tx, stop_tx, task)
    }

    async fn open_h2_small_window(
        addr: SocketAddr,
        path: &str,
        auth: &str,
    ) -> http::Response<Incoming> {
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .adaptive_window(false)
            .initial_stream_window_size(4096)
            .handshake(TokioIo::new(tcp))
            .await
            .expect("h2 handshake");
        tokio::spawn(conn);
        let req = Request::builder()
            .method("GET")
            .uri(format!("http://{addr}{path}"))
            .header("host", addr.to_string())
            .header("authorization", auth)
            .header("accept", "application/json")
            .body(http_body_util::Full::new(Bytes::new()))
            .expect("build request");
        tokio::time::timeout(Duration::from_secs(5), sender.send_request(req))
            .await
            .expect("send request timeout")
            .expect("send request")
    }

    async fn read_watch_events(
        body: &mut Incoming,
        buf: &mut Vec<u8>,
        n: usize,
    ) -> Vec<serde_json::Value> {
        let mut out = Vec::with_capacity(n);
        loop {
            while let Some(pos) = buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = buf.drain(..=pos).collect();
                out.push(serde_json::from_slice(&line).expect("json watch event"));
                if out.len() == n {
                    return out;
                }
            }
            let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
                .await
                .expect("watch frame timeout")
                .expect("watch frame present")
                .expect("watch frame ok");
            if let Ok(d) = frame.into_data() {
                buf.extend_from_slice(&d);
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stalled_request_body_times_out_and_releases_apf_seat() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let store = open_ephemeral_store();
        let pipeline = Arc::new(ApiPipeline::new(store.clone()));
        let apf = bob_one_seat_apf(false, Duration::from_millis(100));
        let (addr, shutdown_tx, stop_tx, task) =
            spawn_test_conn_server(pipeline, Arc::clone(&apf), Duration::from_millis(150)).await;

        let cms = "/api/v1/namespaces/ns/configmaps";
        let mut raw = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let req_bytes = format!(
            "POST {cms} HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer bob-token\r\n\
             Accept: application/json\r\n\
             Content-Type: application/json\r\n\
             Content-Length: 100\r\n\
             \r\n\
             {{\"partial\":"
        );
        raw.write_all(req_bytes.as_bytes())
            .await
            .expect("write partial request");
        raw.flush().await.expect("flush");

        let mut resp_buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), raw.read_to_end(&mut resp_buf))
            .await
            .expect("stalled request body must time out promptly")
            .expect("read 408 response");
        let resp_text = String::from_utf8(resp_buf).expect("UTF-8 HTTP response");
        let (head, body) = resp_text
            .split_once("\r\n\r\n")
            .expect("valid HTTP response framing");
        assert!(
            head.starts_with("HTTP/1.1 408 "),
            "expected 408 Request Timeout, got: {head}"
        );
        let head_lower = head.to_ascii_lowercase();
        assert!(
            head_lower.contains(&format!(
                "x-kubernetes-pf-flowschema-uid: {}",
                rk_apf::flow_schema_uid("bob-fs")
            )),
            "missing FlowSchema UID header on 408 response: {head}"
        );
        assert!(
            head_lower.contains(&format!(
                "x-kubernetes-pf-prioritylevel-uid: {}",
                rk_apf::priority_level_uid("bob-pl")
            )),
            "missing PriorityLevel UID header on 408 response: {head}"
        );
        let status: serde_json::Value = serde_json::from_str(body).expect("Status JSON");
        assert_eq!(status["kind"], "Status");
        assert_eq!(status["code"], 408);
        assert_eq!(status["reason"], "Timeout");

        // The APF seat MUST be freed cleanly so a subsequent request gets 200.
        assert_eq!(apf.metrics().current_seats_in_use, 0);
        let resp = open_h2_small_window(addr, cms, "Bearer bob-token").await;
        assert_eq!(resp.status().as_u16(), 200);
        drop(resp.into_body().collect().await);
        assert_eq!(apf.metrics().current_seats_in_use, 0);

        stop_tx.send_replace(Some(Instant::now()));
        let _ignored = shutdown_tx.send(());
        let _joined = task.await;
        tokio::task::spawn_blocking(move || store.shutdown())
            .await
            .expect("shutdown store");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn watch_releases_init_seat_when_live_events_buffered_after_snapshot() {
        let store = open_ephemeral_store();
        let pipeline = Arc::new(ApiPipeline::new(store.clone()));
        let apf = bob_one_seat_apf(true, Duration::from_secs(2));
        let payload = "x".repeat(2048);
        let admin_id = Identity::new("admin").with_group(rk_client_api::GROUP_SYSTEM_MASTERS);
        let write_opts = rk_apiserver::WriteOpts::new(&admin_id, false);
        let make_cm = |name: String| {
            let mut cm = rk_api_core::ConfigMap::default();
            cm.metadata.name = name;
            cm.data = Some(std::collections::BTreeMap::from([(
                "blob".to_owned(),
                payload.clone(),
            )]));
            cm
        };

        let snapshot_count = 100usize;
        for i in 0..snapshot_count {
            pipeline
                .create::<rk_api_core::ConfigMap>(
                    "ns",
                    make_cm(format!("snap-{i:03}")),
                    &write_opts,
                )
                .await
                .expect("create snapshot cm");
        }

        let (addr, shutdown_tx, stop_tx, task) = spawn_test_conn_server(
            Arc::clone(&pipeline),
            Arc::clone(&apf),
            DEFAULT_BODY_READ_TIMEOUT,
        )
        .await;
        let cms = "/api/v1/namespaces/ns/configmaps";

        // Cover BOTH hidden-snapshot watch and visible `k8s.io/initial-events-end`
        // bookmark watch with live events already buffered behind the snapshot.
        let mut live_seq = 0usize;
        for (query, extra_bookmark) in [
            ("?watch=true&timeoutSeconds=30", 0usize),
            (
                "?watch=true&sendInitialEvents=true&resourceVersionMatch=NotOlderThan&allowWatchBookmarks=true&timeoutSeconds=30",
                1usize,
            ),
        ] {
            let expected_initial = snapshot_count + live_seq + extra_bookmark;
            let watch =
                open_h2_small_window(addr, &format!("{cms}{query}"), "Bearer bob-token").await;
            assert_eq!(watch.status().as_u16(), 200);
            assert_eq!(apf.level_stats("bob-pl").expect("stats").seats_in_use, 1);

            for _ in 0..120 {
                pipeline
                    .create::<rk_api_core::ConfigMap>(
                        "ns",
                        make_cm(format!("live-{live_seq:04}")),
                        &write_opts,
                    )
                    .await
                    .expect("create live cm");
                live_seq += 1;
            }
            assert_eq!(
                apf.level_stats("bob-pl").expect("stats").seats_in_use,
                1,
                "seat must remain held while initial snapshot is still draining ({query})"
            );

            let mut body = watch.into_body();
            let mut buf = Vec::new();
            let init_evs = read_watch_events(&mut body, &mut buf, expected_initial).await;
            if extra_bookmark == 1 {
                assert_eq!(
                    init_evs.last().expect("bookmark")["type"],
                    "BOOKMARK",
                    "visible watch-list must deliver initial-events-end bookmark"
                );
            }

            // Stop reading so the buffered live frames stall on the slow reader.
            // The watch-init seat MUST already be released so a second request
            // on the 1-seat level succeeds promptly.
            let resp = tokio::time::timeout(
                Duration::from_secs(3),
                open_h2_small_window(addr, &format!("{cms}/snap-000"), "Bearer bob-token"),
            )
            .await
            .expect("init seat must be released even when live events are immediately ready");
            assert_eq!(
                resp.status().as_u16(),
                200,
                "second request must not be blocked/rejected after snapshot end ({query})"
            );
            drop(resp.into_body().collect().await);
            assert_eq!(apf.metrics().current_seats_in_use, 0);

            // The watch is still live and delivers buffered live events.
            let live = read_watch_events(&mut body, &mut buf, 1).await;
            assert_eq!(live[0]["type"], "ADDED");
            drop(body);
        }

        stop_tx.send_replace(Some(Instant::now()));
        let _ignored = shutdown_tx.send(());
        let _joined = task.await;
        assert_eq!(apf.metrics().current_seats_in_use, 0);
        tokio::task::spawn_blocking(move || store.shutdown())
            .await
            .expect("shutdown store");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn https_refuses_tracked_traffic_before_apf_policy_loaded() {
        let store = open_ephemeral_store();
        let apf = Arc::new(ApfController::with_bootstrap(rk_apf::ApfConfig::default()));
        let pipeline = Arc::new(ApiPipeline::new(store.clone()).with_flowcontrol(Arc::clone(&apf)));
        assert!(!pipeline.flowcontrol_loaded());

        let (addr, shutdown_tx, stop_tx, task) = spawn_test_conn_server(
            Arc::clone(&pipeline),
            Arc::clone(&apf),
            DEFAULT_BODY_READ_TIMEOUT,
        )
        .await;

        // Before persisted APF policy is loaded, tracked requests MUST be
        // refused with 503 instead of admitting under bootstrap placeholder UIDs.
        let before = open_h2_small_window(addr, "/api/v1/namespaces", "Bearer bob-token").await;
        assert_eq!(before.status().as_u16(), 503);
        drop(before.into_body().collect().await);
        // A non-impersonating `system:masters` caller is exempt (served untracked,
        // never under placeholder UIDs).
        let master = open_h2_small_window(addr, "/api/v1/namespaces", "Bearer admin").await;
        assert_eq!(master.status().as_u16(), 200);
        assert!(
            master
                .headers()
                .get(rk_apf::HEADER_FLOW_SCHEMA_UID)
                .is_none()
        );
        drop(master.into_body().collect().await);

        // Once initial persisted policy load completes, requests succeed with stored UIDs.
        pipeline
            .flowcontrol_pass(true)
            .await
            .expect("initial flowcontrol pass");
        assert!(pipeline.flowcontrol_loaded());

        let stored_exempt_fs = pipeline
            .lookup::<rk_apf::rk_api_flowcontrol::FlowSchema>("", rk_apf::FS_EXEMPT)
            .await
            .expect("lookup exempt fs")
            .expect("exempt fs exists");
        let after = open_h2_small_window(addr, "/api/v1/namespaces", "Bearer admin").await;
        assert_eq!(after.status().as_u16(), 200);
        assert_eq!(
            after
                .headers()
                .get(rk_apf::HEADER_FLOW_SCHEMA_UID)
                .and_then(|v| v.to_str().ok()),
            Some(stored_exempt_fs.metadata.uid.as_str())
        );
        drop(after.into_body().collect().await);

        stop_tx.send_replace(Some(Instant::now()));
        let _ignored = shutdown_tx.send(());
        let _joined = task.await;
        tokio::task::spawn_blocking(move || store.shutdown())
            .await
            .expect("shutdown store");
    }

    /// No peers: a 3-voter replica that never elects a leader (bringup waiting).
    struct NoNet;

    impl rk_raft_store::ha::RaftTransport for NoNet {
        fn send(&self, _msg: rk_raft_store::ha::Message) {}
    }

    async fn send_h2(
        addr: SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, http::HeaderMap, String) {
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .handshake(TokioIo::new(tcp))
            .await
            .expect("h2 handshake");
        tokio::spawn(conn);
        let mut b = Request::builder()
            .method(method)
            .uri(format!("http://{addr}{path}"))
            .header("host", addr.to_string())
            .header("accept", "application/json")
            .header("content-type", "application/json");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let req = b
            .body(http_body_util::Full::new(Bytes::copy_from_slice(body)))
            .expect("build request");
        let resp = tokio::time::timeout(Duration::from_secs(10), sender.send_request(req))
            .await
            .expect("send request timeout")
            .expect("send request");
        let status = resp.status().as_u16();
        let hdrs = resp.headers().clone();
        let raw = resp.into_body().collect().await.expect("body").to_bytes();
        (status, hdrs, String::from_utf8_lossy(&raw).into_owned())
    }

    /// F-045: a single-node listener whose admission snapshot is degraded refuses
    /// every write (`503` + `Retry-After: 1`, nothing stored) and every non-repair
    /// admission configuration `DELETE`, serves reads, and passes ONLY a
    /// break-glass `DELETE` of the undecodable admission entry to the pipeline;
    /// once the snapshot is healthy again ordinary writes are served.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn degraded_admission_refuses_writes_until_the_corrupt_entry_is_repaired() {
        use rk_apiserver::registry::VALIDATINGADMISSIONPOLICIES;
        use rk_store_api::{KvStore as _, TxnRequest};

        let store = open_ephemeral_store();
        let apf = Arc::new(ApfController::with_bootstrap(rk_apf::ApfConfig::default()));
        let pipeline = Arc::new(ApiPipeline::new(store.clone()));
        let mut good = rk_api_admissionregistration::ValidatingAdmissionPolicy::default();
        good.metadata.name = "good".to_owned();
        let mut good_raw = Vec::new();
        {
            use rk_apiserver::ApiKind as _;
            good.stamp_type_meta();
            good.encode_for_storage(&mut good_raw)
                .expect("encode decodable policy");
        }
        let good_key = VALIDATINGADMISSIONPOLICIES.key("", "good");
        store
            .txn(TxnRequest::put(good_key.clone().into_bytes(), good_raw))
            .await
            .expect("seed decodable policy");
        let corrupt_key = VALIDATINGADMISSIONPOLICIES.key("", "corrupt");
        store
            .txn(TxnRequest::put(
                corrupt_key.clone().into_bytes(),
                b"\xff\xff not protobuf".as_slice(),
            ))
            .await
            .expect("seed corrupt policy");
        let healthy = Arc::new(AtomicBool::new(false));
        let (addr, shutdown_tx, stop_tx, task) = spawn_test_conn_server_with(
            Arc::clone(&pipeline),
            apf,
            DEFAULT_BODY_READ_TIMEOUT,
            None,
            Arc::clone(&healthy),
        )
        .await;

        let admin = [("authorization", "Bearer admin")];
        let cms = "/api/v1/namespaces/default/configmaps";
        let cm = br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm"}}"#;
        let vaps = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies";
        let break_glass = br#"{"kind":"DeleteOptions","apiVersion":"v1","ignoreStoreReadErrorWithClusterBreakingPotential":true}"#;
        let refused = [
            ("POST configmap", "POST", cms.to_owned(), cm.as_slice()),
            (
                "DELETE configmap",
                "DELETE",
                format!("{cms}/cm"),
                b"".as_slice(),
            ),
            (
                "POST policy",
                "POST",
                vaps.to_owned(),
                br#"{"metadata":{"name":"n"}}"#.as_slice(),
            ),
            (
                "DELETE decodable policy (break-glass)",
                "DELETE",
                format!("{vaps}/good"),
                break_glass.as_slice(),
            ),
            (
                "DELETE corrupt policy without break-glass",
                "DELETE",
                format!("{vaps}/corrupt"),
                b"".as_slice(),
            ),
            (
                "DELETE policy collection (break-glass)",
                "DELETE",
                vaps.to_owned(),
                break_glass.as_slice(),
            ),
        ];
        for (what, method, path, body) in refused {
            let (code, hdrs, text) = send_h2(addr, method, &path, &admin, body).await;
            assert_eq!(code, 503, "{what}: {text}");
            assert_eq!(
                hdrs.get(http::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()),
                Some("1"),
                "{what}"
            );
        }
        let (code, _, text) = send_h2(addr, "GET", &format!("{cms}/cm"), &admin, b"").await;
        assert_eq!(code, 404, "reads stay open, nothing was written: {text}");
        assert!(
            store
                .get(good_key.as_bytes(), None)
                .await
                .expect("get")
                .0
                .is_some()
        );

        // The break-glass repair of the undecodable entry reaches the pipeline.
        let (code, _, text) = send_h2(
            addr,
            "DELETE",
            &format!("{vaps}/corrupt"),
            &admin,
            break_glass,
        )
        .await;
        assert_eq!(code, 200, "admission repair DELETE: {text}");
        assert!(
            store
                .get(corrupt_key.as_bytes(), None)
                .await
                .expect("get")
                .0
                .is_none()
        );

        // The syncer reports a clean snapshot: ordinary writes are served again.
        healthy.store(true, Ordering::Release);
        let (code, _, text) = send_h2(addr, "POST", cms, &admin, cm).await;
        assert_eq!(code, 201, "write after repair: {text}");

        stop_tx.send_replace(Some(Instant::now()));
        let _ignored = shutdown_tx.send(());
        let _joined = task.await;
        tokio::task::spawn_blocking(move || store.shutdown())
            .await
            .expect("shutdown store");
    }

    /// Astra R4/R6: the documented corrupt-RBAC repair works through the HA HTTPS
    /// handler while bringup is still waiting — no Raft leader, no installed
    /// admission configuration, persisted APF policy not loaded — for a
    /// non-impersonating `system:masters` caller (break-glass `DELETE` of an
    /// undecodable named object), while everyone else (and a master impersonating
    /// someone), an ordinary master write, a master delete of a healthy RBAC object
    /// (break-glass flag or not) and an RBAC collection delete get `503` +
    /// `Retry-After: 1`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::too_many_lines)]
    async fn corrupt_rbac_repair_delete_passes_the_ha_gates_during_bringup() {
        use rk_store_api::{KvStore as _, TxnRequest};

        let store = open_ephemeral_store();
        let corrupt_key = b"/registry/clusterroles/corrupt-rbac-entry";
        let apf = Arc::new(ApfController::with_bootstrap(rk_apf::ApfConfig::default()));
        let pipeline = Arc::new(ApiPipeline::new(store.clone()).with_flowcontrol(Arc::clone(&apf)));
        assert!(!pipeline.flowcontrol_loaded());
        let healthy_key = b"/registry/clusterroles/healthy-role";
        {
            let admin_id = Identity::new("admin").with_group(rk_client_api::GROUP_SYSTEM_MASTERS);
            let mut role = rk_api_rbac::ClusterRole::default();
            role.metadata.name = "healthy-role".to_owned();
            pipeline
                .create::<rk_api_rbac::ClusterRole>(
                    "",
                    role,
                    &rk_apiserver::WriteOpts::new(&admin_id, false),
                )
                .await
                .expect("seed healthy RBAC object");
        }
        // Seeded AFTER the healthy fixture: a create would otherwise trip over the
        // undecodable ClusterRole entry.
        store
            .txn(TxnRequest::put(
                corrupt_key.as_slice(),
                b"\xff\xff\xff\xff\x00corrupt-protobuf".as_slice(),
            ))
            .await
            .expect("seed corrupt RBAC object");
        assert!(
            store
                .get(healthy_key.as_slice(), None)
                .await
                .expect("get")
                .0
                .is_some()
        );

        let mut ha = rk_raft_store::ha::HaConfig::new(0x7e57, 1, &[1, 2, 3]);
        ha.max_entry_bytes = 64 << 10;
        let ha_cfg = rk_raft_store::ha::HaStoreConfig::new(ha);
        let wal = rk_wal::MemStore::new(rk_wal::Geometry {
            segment_len: 4 << 20,
            slots: 8,
        })
        .expect("wal");
        let ha = Arc::new(
            HaRaftStore::open(
                ha_cfg,
                wal,
                rk_raft_store::MemCheckpointStore::default(),
                |_inbound| Ok(NoNet),
            )
            .expect("open HA replica"),
        );
        let publisher = Arc::new(crate::controllers::RbacSnapshotPublisher::new(Arc::new(
            rk_authz::SnapshotStore::new(rk_authz::RbacObjectCache::new().compile()),
        )));
        let admission_installed = Arc::new(AtomicBool::new(false));
        let fresh = Arc::new(RbacFreshness::new(
            Arc::clone(&ha),
            publisher,
            Arc::clone(&admission_installed),
        ));
        let (addr, shutdown_tx, stop_tx, task) = spawn_test_conn_server_with(
            Arc::clone(&pipeline),
            Arc::clone(&apf),
            DEFAULT_BODY_READ_TIMEOUT,
            Some(fresh),
            Arc::new(AtomicBool::new(false)),
        )
        .await;

        let path = "/apis/rbac.authorization.k8s.io/v1/clusterroles/corrupt-rbac-entry";
        let break_glass = br#"{"kind":"DeleteOptions","apiVersion":"v1","ignoreStoreReadErrorWithClusterBreakingPotential":true}"#;
        // Not a master: gated.
        let (code, hdrs, body) = send_h2(
            addr,
            "DELETE",
            path,
            &[("authorization", "Bearer bob-token")],
            break_glass,
        )
        .await;
        assert_eq!(code, 503, "{body}");
        assert_eq!(
            hdrs.get(http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        // A master impersonating someone: gated too.
        let (code, _, body) = send_h2(
            addr,
            "DELETE",
            path,
            &[
                ("authorization", "Bearer admin"),
                ("impersonate-user", "bob"),
            ],
            break_glass,
        )
        .await;
        assert_eq!(code, 503, "{body}");
        // An ordinary master write waits for the admission configuration.
        let (code, hdrs, body) = send_h2(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            &[("authorization", "Bearer admin")],
            br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"early"}}"#,
        )
        .await;
        assert_eq!(code, 503, "ordinary master POST during bringup: {body}");
        assert_eq!(
            hdrs.get(http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        // Before admission is installed a master may NOT delete a healthy (decodable)
        // named RBAC object — not even with the break-glass flag — nor run an RBAC
        // collection delete: `503` + `Retry-After: 1`, objects preserved.
        for (what, target, payload) in [
            (
                "healthy named DELETE (break-glass)",
                "/apis/rbac.authorization.k8s.io/v1/clusterroles/healthy-role",
                break_glass.as_slice(),
            ),
            (
                "healthy named DELETE",
                "/apis/rbac.authorization.k8s.io/v1/clusterroles/healthy-role",
                b"".as_slice(),
            ),
            (
                "corrupt named DELETE without break-glass",
                path,
                br#"{"kind":"DeleteOptions","apiVersion":"v1"}"#.as_slice(),
            ),
            (
                "collection DELETE",
                "/apis/rbac.authorization.k8s.io/v1/clusterroles",
                b"".as_slice(),
            ),
            (
                "collection DELETE (break-glass)",
                "/apis/rbac.authorization.k8s.io/v1/clusterroles",
                break_glass.as_slice(),
            ),
        ] {
            let (code, hdrs, body) = send_h2(
                addr,
                "DELETE",
                target,
                &[("authorization", "Bearer admin")],
                payload,
            )
            .await;
            assert_eq!(code, 503, "{what}: {body}");
            assert_eq!(
                hdrs.get(http::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()),
                Some("1"),
                "{what}"
            );
        }
        for key in [healthy_key.as_slice(), corrupt_key.as_slice()] {
            assert!(
                store.get(key, None).await.expect("get").0.is_some(),
                "{} must be preserved",
                String::from_utf8_lossy(key)
            );
        }
        // The master's own break-glass request for the corrupt RBAC object passes
        // the HA bringup `503` gates and reaches the API pipeline, where upstream
        // `endpoints/handlers/delete.go:147` (`ClusterRole` lacks
        // `CorruptObjectDeleterProvider`) returns `500 InternalError` without
        // mutating storage.
        let (code, _, body) = send_h2(
            addr,
            "DELETE",
            path,
            &[("authorization", "Bearer admin")],
            break_glass,
        )
        .await;
        assert_eq!(code, 500, "repair DELETE must reach pipeline 500: {body}");
        assert!(
            body.contains("no unsafe deleter provided, can not honor ignoreStoreReadErrorWithClusterBreakingPotential"),
            "unexpected pipeline 500 body: {body}"
        );
        assert!(
            store
                .get(corrupt_key.as_slice(), None)
                .await
                .expect("get")
                .0
                .is_some(),
            "corrupt RBAC entry must remain untouched by HTTP unsafe-delete"
        );
        assert!(
            store
                .get(healthy_key.as_slice(), None)
                .await
                .expect("get")
                .0
                .is_some(),
            "healthy RBAC object must be preserved"
        );
        assert!(!admission_installed.load(Ordering::Acquire));

        // F-042: with no quorum the RBAC snapshot cannot be proven current, so every
        // RBAC-authorized read — GET, LIST, a new WATCH, a master impersonating bob —
        // fails closed with a retryable `503` (never the local snapshot's answer),
        // even once admission is installed; a master's own read and a health probe
        // never wait for the barrier.
        admission_installed.store(true, Ordering::Release);
        let cms = "/api/v1/namespaces/default/configmaps";
        for (what, target, hdrs) in [
            (
                "GET",
                "/api/v1/namespaces/default/configmaps/x",
                &[("authorization", "Bearer bob-token")][..],
            ),
            ("LIST", cms, &[("authorization", "Bearer bob-token")][..]),
            (
                "WATCH",
                "/api/v1/namespaces/default/configmaps?watch=true",
                &[("authorization", "Bearer bob-token")][..],
            ),
            (
                "impersonated GET",
                "/api/v1/namespaces/default/configmaps/x",
                &[
                    ("authorization", "Bearer admin"),
                    ("impersonate-user", "bob"),
                ][..],
            ),
        ] {
            let (code, rh, body) = send_h2(addr, "GET", target, hdrs, b"").await;
            assert_eq!(code, 503, "{what}: {body}");
            assert!(body.contains("RBAC freshness barrier"), "{what}: {body}");
            assert_eq!(
                rh.get(http::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()),
                Some("1"),
                "{what}"
            );
        }
        let (code, _, body) = send_h2(
            addr,
            "GET",
            "/api/v1/namespaces/default/configmaps/x",
            &[("authorization", "Bearer admin")],
            b"",
        )
        .await;
        assert!(
            code != 503 && !body.contains("RBAC freshness barrier"),
            "unimpersonated master read is not gated: {code} {body}"
        );
        let (code, _, body) = send_h2(
            addr,
            "GET",
            "/livez",
            &[("authorization", "Bearer bob-token")],
            b"",
        )
        .await;
        assert!(
            !body.contains("RBAC freshness barrier"),
            "health probe is not gated: {code} {body}"
        );

        stop_tx.send_replace(Some(Instant::now()));
        let _ignored = shutdown_tx.send(());
        let _joined = task.await;
        tokio::task::spawn_blocking(move || {
            ha.shutdown();
            store.shutdown();
        })
        .await
        .expect("shutdown stores");
    }

    /// F-072: an HA voter's metrics-only listener carries the same RBAC freshness
    /// barrier as its API listener (`server.rs` HA wiring). With no quorum a
    /// non-master `/metrics` scrape fails closed — `503` + `Retry-After: 1`, never
    /// the local (possibly revoked) grant's `200` — while an unimpersonated master's
    /// scrape and a health probe are not gated.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ha_metrics_listener_scrape_passes_the_rbac_freshness_barrier() {
        let store = open_ephemeral_store();
        let pipeline = Arc::new(ApiPipeline::new(store.clone()));
        let mut cfg = rk_raft_store::ha::HaConfig::new(0x7e58, 1, &[1, 2, 3]);
        cfg.max_entry_bytes = 64 << 10;
        let wal = rk_wal::MemStore::new(rk_wal::Geometry {
            segment_len: 4 << 20,
            slots: 8,
        })
        .expect("wal");
        let ha = Arc::new(
            HaRaftStore::open(
                rk_raft_store::ha::HaStoreConfig::new(cfg),
                wal,
                rk_raft_store::MemCheckpointStore::default(),
                |_inbound| Ok(NoNet),
            )
            .expect("open HA replica"),
        );
        let publisher = Arc::new(crate::controllers::RbacSnapshotPublisher::new(Arc::new(
            rk_authz::SnapshotStore::new(rk_authz::RbacObjectCache::new().compile()),
        )));
        let fresh = Arc::new(RbacFreshness::new(
            Arc::clone(&ha),
            publisher,
            Arc::new(AtomicBool::new(true)),
        ));
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("bind metrics listener");
        let addr = listener.local_addr().expect("local_addr");
        let (stop_tx, stop_rx) = watch::channel(None);
        // Mirrors the HA metrics listener: metrics-only, no APF, no node proxy, and
        // (F-072) the voter's `RbacFreshness`.
        let shared = Arc::new(Shared {
            storage_snapshot: ControlPlaneStore::mvcc_snapshot,
            metrics_snapshot: None,
            pipeline,
            authn: Arc::new(FixedTokenAuthn),
            authz: Arc::new(rk_apiserver::AlwaysAllow),
            audit: Arc::new(AuditSink::new(64, None).expect("audit sink")),
            rbac_authoritative: Arc::new(AtomicBool::new(true)),
            rbac_syncer_healthy: Arc::new(AtomicBool::new(true)),
            ha_store: Some(Arc::clone(&ha)),
            single_store: None,
            snapshot_slots: Arc::new(Semaphore::new(snapshot::MAX_CONCURRENT_SNAPSHOTS)),
            rbac_fresh: Some(fresh),
            startup_status: None,
            admission_syncer_healthy: Arc::new(AtomicBool::new(true)),
            kind: ListenerKind::Metrics,
            node_proxy: None,
            apf: None,
            body_read_timeout: DEFAULT_BODY_READ_TIMEOUT,
            stop: stop_rx,
        });
        let task = tokio::spawn(async move {
            while let Ok((stream, peer_addr)) = listener.accept().await {
                let shared = Arc::clone(&shared);
                // PERF-ALLOW(spawn-in-loop): test accept loop
                tokio::spawn(async move {
                    Box::pin(serve_conn(
                        TokioIo::new(stream),
                        peer_addr,
                        Arc::from([]),
                        shared,
                    ))
                    .await;
                });
            }
        });

        let bob = [("authorization", "Bearer bob-token")];
        let (code, rh, body) = send_h2(addr, "GET", "/metrics", &bob, b"").await;
        assert_eq!(code, 503, "non-master scrape on a lagging voter: {body}");
        assert!(body.contains("RBAC freshness barrier"), "{body}");
        assert_eq!(
            rh.get(http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        let (code, _, body) = send_h2(
            addr,
            "GET",
            "/metrics",
            &[("authorization", "Bearer admin")],
            b"",
        )
        .await;
        assert_eq!(
            code, 200,
            "unimpersonated master scrape is not gated: {body}"
        );
        let (code, _, body) = send_h2(addr, "GET", "/livez", &bob, b"").await;
        assert!(
            code != 503 && !body.contains("RBAC freshness barrier"),
            "health probe is not gated: {code} {body}"
        );

        stop_tx.send_replace(Some(Instant::now()));
        task.abort();
        let _joined = task.await;
        tokio::task::spawn_blocking(move || {
            ha.shutdown();
            store.shutdown();
        })
        .await
        .expect("shutdown stores");
    }

    /// Single-node store whose `list_page` fails on demand: an RBAC write commits, then
    /// the pipeline's post-commit refresh (and every later one) fails, leaving the
    /// published RBAC snapshot behind a committed revocation (F-105).
    #[derive(Clone)]
    pub(super) struct FailListStore {
        pub(super) inner: rk_raft_store::RaftStore,
        pub(super) fail_lists: Arc<AtomicBool>,
        pub(super) delay_commit: Arc<AtomicBool>,
    }

    impl KvStore for FailListStore {
        type Watch = <rk_raft_store::RaftStore as KvStore>::Watch;

        fn current_revision(&self) -> rk_store_api::Revision {
            self.inner.current_revision()
        }

        fn compacted_revision(&self) -> rk_store_api::Revision {
            self.inner.compacted_revision()
        }

        async fn read_index(&self) -> Result<rk_store_api::Revision, rk_store_api::StoreError> {
            self.inner.read_index().await
        }

        async fn get(
            &self,
            key: &[u8],
            at: Option<rk_store_api::Revision>,
        ) -> Result<(Option<rk_store_api::KvEntry>, rk_store_api::Revision), rk_store_api::StoreError>
        {
            self.inner.get(key, at).await
        }

        async fn list_page(
            &self,
            prefix: &[u8],
            start_after: Option<&[u8]>,
            limit: usize,
            at: Option<rk_store_api::Revision>,
        ) -> Result<rk_store_api::ListPage, rk_store_api::StoreError> {
            if self.fail_lists.load(Ordering::Acquire) {
                return Err(rk_store_api::StoreError::Transient(
                    "injected transient list failure (F-105 test)",
                ));
            }
            self.inner.list_page(prefix, start_after, limit, at).await
        }

        async fn txn(
            &self,
            req: rk_store_api::TxnRequest,
        ) -> Result<rk_store_api::TxnOutcome, rk_store_api::StoreError> {
            let result = self.inner.txn(req).await;
            if self.delay_commit.swap(false, Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(350)).await;
            }
            result
        }

        async fn batch_txn(
            &self,
            req: rk_store_api::BatchTxnRequest,
        ) -> Result<rk_store_api::BatchTxnResponse, rk_store_api::StoreError> {
            let result = self.inner.batch_txn(req).await;
            if self.delay_commit.swap(false, Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(350)).await;
            }
            result
        }

        async fn compact(
            &self,
            rev: rk_store_api::Revision,
        ) -> Result<rk_store_api::Revision, rk_store_api::StoreError> {
            self.inner.compact(rev).await
        }

        fn subscribe(
            &self,
            prefix: &[u8],
            from_rev: rk_store_api::Revision,
        ) -> Result<Self::Watch, rk_store_api::StoreError> {
            self.inner.subscribe(prefix, from_rev)
        }

        fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, rk_store_api::StoreError> {
            self.inner.watch_list(prefix)
        }

        fn subscribe_prefixes_from_or_future(
            &self,
            prefixes: &[&[u8]],
            from_rev: rk_store_api::Revision,
        ) -> Result<Self::Watch, rk_store_api::StoreError> {
            self.inner
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
        }
    }

    /// Serves `shared` on a loopback port (test accept loop).
    pub(super) async fn serve_test_listener<S>(
        shared: Arc<Shared<S>>,
    ) -> (SocketAddr, JoinHandle<()>)
    where
        S: KvStore + 'static,
        S::Watch: 'static,
    {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("local_addr");
        let task = tokio::spawn(async move {
            while let Ok((stream, peer_addr)) = listener.accept().await {
                let shared = Arc::clone(&shared);
                // PERF-ALLOW(spawn-in-loop): test accept loop
                tokio::spawn(async move {
                    Box::pin(serve_conn(
                        TokioIo::new(stream),
                        peer_addr,
                        Arc::from([]),
                        shared,
                    ))
                    .await;
                });
            }
        });
        (addr, task)
    }

    /// F-105 (Astra rc2 #8): a committed RBAC revocation whose publication failed
    /// (test-controlled gap between commit and publication) must never let a direct
    /// `/metrics` scrape on either single-node listener (API and `--metrics-bind-addr`)
    /// pass on the previously published grant: `503` + `Retry-After: 1` while the
    /// refresh fails (impersonated scrapes too), `403` once it succeeds. An
    /// unimpersonated master and health probes stay ungated.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::too_many_lines)]
    async fn single_node_metrics_scrape_waits_for_a_committed_rbac_revocation() {
        use rk_api_meta::{DeleteOptions, ObjectMeta};
        use rk_api_rbac::{ClusterRole, ClusterRoleBinding, PolicyRule, RoleRef, Subject};

        let raft = open_ephemeral_store();
        let fail_lists = Arc::new(AtomicBool::new(false));
        let store = FailListStore {
            inner: raft.clone(),
            fail_lists: Arc::clone(&fail_lists),
            delay_commit: Arc::default(),
        };
        let snapshots = Arc::new(rk_authz::SnapshotStore::new(
            rk_authz::RbacObjectCache::new().compile(),
        ));
        let pipeline = Arc::new(
            ApiPipeline::new(store)
                .with_authorizer(crate::authz::ChainAuthorizerAdapter::rbac_only_for_tests(
                    Arc::clone(&snapshots),
                ))
                .with_rbac_snapshot_store(Arc::clone(&snapshots)),
        );
        let authz: Arc<dyn Authorizer> = Arc::new(
            crate::authz::ChainAuthorizerAdapter::rbac_only_for_tests(Arc::clone(&snapshots)),
        );
        let (stop_tx, stop_rx) = watch::channel(None);
        let mut addrs = Vec::new();
        let mut tasks = Vec::new();
        // The single-node API listener and its dedicated metrics listener: no HA
        // barrier (`rbac_fresh: None`), one shared pipeline and authorizer.
        for kind in [ListenerKind::Api, ListenerKind::Metrics] {
            let shared = Arc::new(Shared {
                storage_snapshot: |store: &FailListStore| store.inner.mvcc_snapshot(),
                metrics_snapshot: None,
                pipeline: Arc::clone(&pipeline),
                authn: Arc::new(FixedTokenAuthn),
                authz: Arc::clone(&authz),
                audit: Arc::new(AuditSink::new(64, None).expect("audit sink")),
                rbac_authoritative: Arc::new(AtomicBool::new(true)),
                rbac_syncer_healthy: Arc::new(AtomicBool::new(true)),
                ha_store: None,
                single_store: None,
                snapshot_slots: Arc::new(Semaphore::new(snapshot::MAX_CONCURRENT_SNAPSHOTS)),
                rbac_fresh: None,
                startup_status: None,
                admission_syncer_healthy: Arc::new(AtomicBool::new(true)),
                kind,
                node_proxy: None,
                apf: None,
                body_read_timeout: DEFAULT_BODY_READ_TIMEOUT,
                stop: stop_rx.clone(),
            });
            let (addr, task) = serve_test_listener(shared).await;
            addrs.push(addr);
            tasks.push(task);
        }

        let admin = Identity::new("admin").with_group(rk_client_api::GROUP_SYSTEM_MASTERS);
        let opts = rk_apiserver::WriteOpts::new(&admin, false);
        Box::pin(pipeline.create::<ClusterRole>(
            "",
            ClusterRole {
                metadata: ObjectMeta {
                    name: "f105-metrics".to_owned(),
                    ..ObjectMeta::default()
                },
                rules: Some(vec![PolicyRule {
                    verbs: Some(vec!["get".to_owned()]),
                    non_resource_urls: vec!["/metrics".to_owned()],
                    ..PolicyRule::default()
                }]),
                ..ClusterRole::default()
            },
            &opts,
        ))
        .await
        .expect("clusterrole");
        Box::pin(pipeline.create::<ClusterRoleBinding>(
            "",
            ClusterRoleBinding {
                metadata: ObjectMeta {
                    name: "f105-bob-metrics".to_owned(),
                    ..ObjectMeta::default()
                },
                subjects: vec![Subject {
                    kind: "User".to_owned(),
                    name: "bob".to_owned(),
                    namespace: String::new(),
                    api_group: "rbac.authorization.k8s.io".to_owned(),
                }],
                role_ref: RoleRef {
                    api_group: "rbac.authorization.k8s.io".to_owned(),
                    kind: "ClusterRole".to_owned(),
                    name: "f105-metrics".to_owned(),
                },
                ..ClusterRoleBinding::default()
            },
            &opts,
        ))
        .await
        .expect("clusterrolebinding");

        let bob = [("authorization", "Bearer bob-token")];
        let as_bob = [
            ("authorization", "Bearer admin"),
            ("impersonate-user", "bob"),
        ];
        let master = [("authorization", "Bearer admin")];
        for &addr in &addrs {
            let (code, _, body) = send_h2(addr, "GET", "/metrics", &bob, b"").await;
            assert_eq!(code, 200, "granted scrape on {addr}: {body}");
        }

        // The gap: the revocation commits, its publication (and every refresh) fails.
        fail_lists.store(true, Ordering::Release);
        let revoked = Box::pin(pipeline.delete::<ClusterRoleBinding>(
            "",
            "f105-bob-metrics",
            &DeleteOptions::default(),
            &opts,
        ))
        .await;
        assert!(revoked.is_err(), "the post-commit refresh failure surfaces");
        assert!(
            pipeline.rbac_is_dirty(),
            "a committed RBAC write is unpublished"
        );
        for &addr in &addrs {
            for (who, hdrs) in [("bob", &bob[..]), ("admin as bob", &as_bob[..])] {
                let (code, rh, body) = send_h2(addr, "GET", "/metrics", hdrs, b"").await;
                assert_eq!(code, 503, "{who} on {addr} used the stale grant: {body}");
                assert!(body.contains("being refreshed"), "{body}");
                assert_eq!(
                    rh.get(http::header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok()),
                    Some("1")
                );
            }
            let (code, _, body) = send_h2(addr, "GET", "/metrics", &master, b"").await;
            assert_eq!(code, 200, "unimpersonated master is not gated: {body}");
            // The probe skips this gate (the pipeline's own dirty-RBAC
            // authorizer may still fail closed for a non-master caller).
            let (code, _, body) = send_h2(addr, "GET", "/livez", &bob, b"").await;
            assert!(
                !body.contains("being refreshed"),
                "health probe is not gated: {code} {body}"
            );
        }

        // The store recovers: the next scrape refreshes and enforces the revocation.
        fail_lists.store(false, Ordering::Release);
        for &addr in &addrs {
            let (code, _, body) = send_h2(addr, "GET", "/metrics", &bob, b"").await;
            assert_eq!(code, 403, "revocation enforced on {addr}: {body}");
        }
        assert!(!pipeline.rbac_is_dirty());

        stop_tx.send_replace(Some(Instant::now()));
        for task in tasks {
            task.abort();
            let _joined = task.await;
        }
        drop(pipeline);
        tokio::task::spawn_blocking(move || raft.shutdown())
            .await
            .expect("shutdown store");
    }

    #[tokio::test]
    async fn watch_pump_compresses_and_coalesces_zstd_and_gzip_with_initial_events_end_flush() {
        use std::io::Read as _;

        let pipeline = ephemeral_pipeline();
        for i in 0..4 {
            post_test_cm(
                &pipeline,
                "/api/v1/namespaces/default/configmaps",
                &format!("cm-{i}"),
            )
            .await;
        }
        let target = "/api/v1/namespaces/default/configmaps?watch=true&allowWatchBookmarks=true&sendInitialEvents=true&resourceVersionMatch=NotOlderThan";

        for enc in [ContentEncoding::Zstd, ContentEncoding::Gzip] {
            let watch = open_test_watch(&pipeline, target).await;
            let (compressor, active) = WatchCompressor::new(enc);
            assert_eq!(active, enc);
            let (tx, mut rx) = mpsc::channel(WATCH_BUFFER);
            let (stop_tx, stop_rx) = watch::channel(None);
            let histogram = rk_metrics::Histogram64::new();
            let watch_task = pump(
                watch,
                compressor,
                tx,
                || Revision::INITIAL,
                BOOKMARK_INTERVAL,
                stop_rx,
                None,
                Some((StdInstant::now(), &histogram)),
            );
            let mut wire = Vec::new();
            let receive = async {
                // Coalesced initial burst flushes at the `k8s.io/initial-events-end` boundary.
                let first_chunk = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                    .await
                    .expect("coalesced chunk within timeout")
                    .expect("stream open");
                wire.extend_from_slice(&first_chunk);

                // Wait briefly for the histogram to observe the delivered initial bookmark,
                // then signal shutdown so the compressor emits its clean EOF trailer.
                let deadline = Instant::now() + Duration::from_secs(2);
                while histogram.snapshot().count == 0 && Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                assert_eq!(
                    histogram.snapshot().count,
                    1,
                    "{enc:?}: initial bookmark observed"
                );

                stop_tx.send(Some(Instant::now())).expect("signal stop");
                while let Ok(Some(more)) =
                    tokio::time::timeout(Duration::from_secs(2), rx.recv()).await
                {
                    wire.extend_from_slice(&more);
                }
            };
            tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(watch_task, receive);
            })
            .await
            .expect("watch should finish cleanly");

            let plain = match enc {
                ContentEncoding::Zstd => zstd::stream::decode_all(wire.as_slice())
                    .expect("valid zstd watch stream with EOF trailer"),
                ContentEncoding::Gzip => {
                    let mut out = Vec::new();
                    flate2::read::MultiGzDecoder::new(wire.as_slice())
                        .read_to_end(&mut out)
                        .expect("valid gzip watch stream with EOF trailer");
                    out
                }
                ContentEncoding::Identity => wire,
            };
            let lines: Vec<serde_json::Value> = std::str::from_utf8(&plain)
                .expect("utf8 ndjson")
                .lines()
                .filter(|l| !l.is_empty())
                .map(|l| serde_json::from_str(l).expect("valid watch event json"))
                .collect();
            assert_eq!(lines.len(), 5, "{enc:?}: 4 ADDED + 1 BOOKMARK");
            for ev in lines.iter().take(4) {
                assert_eq!(
                    ev.get("type").and_then(serde_json::Value::as_str),
                    Some("ADDED")
                );
            }
            let bm = lines.get(4).expect("end bookmark");
            assert_eq!(
                bm.get("type").and_then(serde_json::Value::as_str),
                Some("BOOKMARK")
            );
            assert_eq!(
                bm.get("object")
                    .and_then(|o| o.get("metadata"))
                    .and_then(|m| m.get("annotations"))
                    .and_then(|a| a.get("k8s.io/initial-events-end"))
                    .and_then(serde_json::Value::as_str),
                Some("true")
            );
        }
    }

    #[tokio::test]
    async fn watch_pump_reuses_preframed_bytes_zero_copy() {
        struct SinglePreframedWatch {
            ev: Option<rk_apiserver::WatchOut>,
        }
        impl rk_apiserver::RestWatch for SinglePreframedWatch {
            fn poll_out(&mut self, _cx: &mut Context<'_>) -> Poll<Option<rk_apiserver::WatchOut>> {
                Poll::Ready(self.ev.take())
            }
            fn progress_bookmark(&mut self) -> Option<rk_apiserver::WatchOut> {
                None
            }
            fn initial_events_done(&self) -> bool {
                true
            }
        }

        let framed =
            Bytes::from_static(b"{\"type\":\"ADDED\",\"object\":{\"kind\":\"ConfigMap\"}}\n");
        let expected_ptr = framed.as_ptr();
        let expected_len = framed.len();
        let w = WatchResponse {
            content_type: "application/json",
            format: WireFormat::Json,
            timeout: Some(Duration::from_secs(30)),
            warnings: Vec::new(),
            stream: Box::new(SinglePreframedWatch {
                ev: Some(rk_apiserver::WatchOut {
                    event: EventType::Added,
                    body: Bytes::new(),
                    framed,
                    resource_version: "1".to_owned(),
                    initial_events_end: false,
                }),
            }),
        };
        let (tx, mut rx) = mpsc::channel(WATCH_BUFFER);
        let (_stop_tx, stop_rx) = watch::channel(None);
        let pump_task = tokio::spawn(pump(
            w,
            WatchCompressor::Identity,
            tx,
            || Revision::INITIAL,
            BOOKMARK_INTERVAL,
            stop_rx,
            None,
            None,
        ));
        let out = rx.recv().await.expect("pre-framed chunk");
        assert_eq!(out.len(), expected_len);
        assert_eq!(
            out.as_ptr(),
            expected_ptr,
            "uncompressed watch must pass through WatchOut.framed zero-copy"
        );
        assert!(rx.recv().await.is_none());
        pump_task.await.expect("pump done");
    }

    #[test]
    fn decompress_request_body_handles_zstd_gzip_unsupported_and_zip_bomb_cap() {
        use std::io::Write as _;

        assert_eq!(
            parse_request_content_encoding("").expect("empty"),
            ContentEncoding::Identity
        );
        assert_eq!(
            parse_request_content_encoding("identity").expect("identity"),
            ContentEncoding::Identity
        );
        assert_eq!(
            parse_request_content_encoding("zstd").expect("zstd"),
            ContentEncoding::Zstd
        );
        assert_eq!(
            parse_request_content_encoding("gzip").expect("gzip"),
            ContentEncoding::Gzip
        );
        assert_eq!(
            parse_request_content_encoding("x-gzip").expect("x-gzip"),
            ContentEncoding::Gzip
        );
        assert_eq!(
            parse_request_content_encoding("br")
                .expect_err("unsupported br")
                .code(),
            415
        );
        assert_eq!(
            parse_request_content_encoding("gzip, zstd")
                .expect_err("stacked codings")
                .code(),
            415
        );

        let payload = br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-comp"}}"#;
        #[allow(clippy::disallowed_methods, reason = "test fixture")]
        let zstd_bytes = Bytes::from(zstd::bulk::compress(payload, 3).expect("compress zstd"));
        let mut gz_enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz_enc.write_all(payload).expect("write gzip");
        let gzip_bytes = Bytes::from(gz_enc.finish().expect("finish gzip"));

        assert_eq!(
            decompress_request_body(zstd_bytes, ContentEncoding::Zstd, MAX_BODY_BYTES)
                .expect("decode zstd")
                .as_ref(),
            payload
        );
        assert_eq!(
            decompress_request_body(gzip_bytes, ContentEncoding::Gzip, MAX_BODY_BYTES)
                .expect("decode gzip")
                .as_ref(),
            payload
        );

        // Zip-bomb DoS guard: tiny compressed buffer expanding past cap must return 413.
        let bomb = vec![0_u8; 256 * 1024];
        #[allow(clippy::disallowed_methods, reason = "test fixture")]
        let zstd_bomb = Bytes::from(zstd::bulk::compress(&bomb, 3).expect("zstd bomb"));
        assert!(zstd_bomb.len() < 1024);
        let err = decompress_request_body(zstd_bomb, ContentEncoding::Zstd, 4096)
            .expect_err("zstd zip bomb rejected");
        assert_eq!(err.code(), 413);

        let mut gz_bomb_enc =
            flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz_bomb_enc.write_all(&bomb).expect("write gzip bomb");
        let gzip_bomb = Bytes::from(gz_bomb_enc.finish().expect("finish gzip bomb"));
        assert!(gzip_bomb.len() < 1024);
        let err = decompress_request_body(gzip_bomb, ContentEncoding::Gzip, 4096)
            .expect_err("gzip zip bomb rejected");
        assert_eq!(err.code(), 413);
        // Empty compressed body must be rejected as 400 Bad Request, and
        // non-ASCII Content-Encoding headers must be rejected as 400 Bad Request.
        assert_eq!(
            decompress_request_body(Bytes::new(), ContentEncoding::Zstd, MAX_BODY_BYTES)
                .expect_err("empty zstd body rejected")
                .code(),
            400
        );
        assert_eq!(
            decompress_request_body(Bytes::new(), ContentEncoding::Gzip, MAX_BODY_BYTES)
                .expect_err("empty gzip body rejected")
                .code(),
            400
        );
        let mut bad_hdrs = http::HeaderMap::new();
        bad_hdrs.insert(
            http::header::CONTENT_ENCODING,
            HeaderValue::from_bytes(&[0xFF, 0xFE]).expect("non-utf8 header value"),
        );
        assert_eq!(
            parse_request_content_encoding_headers(&bad_hdrs)
                .expect_err("non-ascii Content-Encoding rejected")
                .code(),
            400
        );
    }

    #[test]
    fn watch_headers_and_406_negotiation_parity() {
        let warnings = vec!["deprecated API".to_owned()];
        let z_resp = watch_headers(
            "application/json",
            ContentEncoding::Zstd,
            &warnings,
            ResBody::Full(None),
        );
        assert_eq!(
            z_resp.headers().get(http::header::CONTENT_ENCODING),
            Some(&HeaderValue::from_static("zstd"))
        );
        assert_eq!(
            z_resp.headers().get(http::header::VARY),
            Some(&HeaderValue::from_static("Accept-Encoding"))
        );
        assert!(z_resp.headers().contains_key(http::header::WARNING));

        let id_resp = watch_headers(
            "application/json",
            ContentEncoding::Identity,
            &[],
            ResBody::Full(None),
        );
        assert!(
            !id_resp
                .headers()
                .contains_key(http::header::CONTENT_ENCODING)
        );
        assert!(!id_resp.headers().contains_key(http::header::VARY));

        let na = watch_not_acceptable("application/json");
        assert_eq!(na.status(), StatusCode::NOT_ACCEPTABLE);
        assert_eq!(
            na.headers().get(http::header::VARY),
            Some(&HeaderValue::from_static("Accept-Encoding"))
        );
    }
}
