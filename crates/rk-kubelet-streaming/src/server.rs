//! Authenticated kubelet `:10250` HTTPS server (TLS 1.2/1.3 via `rustls` + `ring`,
//! HTTP/1.1 with upgrades via `hyper`).
//!
//! There is no unauthenticated `:10255` read-only listener: every connection runs over
//! TLS and every HTTP request passes [`KubeletAuthenticator`] (`401` on failure or
//! anonymous identity) and [`KubeletAuthorizer`] (`403` on denial) before dispatching
//! to `/containerLogs`, `/exec`, `/attach`, `/portForward`, `/metrics/resource`,
//! `/stats/summary`, `/healthz`, or `/configz`.

use core::convert::Infallible;
use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::{AUTHORIZATION, UPGRADE};
use http::{Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rk_metrics::PROMETHEUS_CONTENT_TYPE;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;

use crate::auth::{
    Credentials, KubeletAuthenticator, KubeletAuthorizer, authorize_route_async,
    is_unauthenticated_identity,
};
use crate::backend::{
    BoxFuture, ContainerRef, PodRef, PreparedExec, ProcessIo, StreamProxyKind, StreamRequest,
    StreamingBackend,
};
use crate::body::{self, ResBody};
use crate::cadvisor::{self, CadvisorStatsSource};
use crate::compress;
use crate::cri_proxy;
use crate::error::BackendError;
use crate::exec;
use crate::logs::{self, DEFAULT_FOLLOW_POLL, DEFAULT_MAX_TAIL_BYTES, LogOptions};
use crate::node_logs::{self, NodeLogQuery};
use crate::portforward::{self, BackendDialer, NetnsDialer};
use crate::route::{self, Query, Route};
use crate::stats::{self, ResourceStatsSource, StaticStatsSource};
use crate::summary::{self, CollectCtx, Summary, SummaryError, SummaryOptions, SummarySource};
use crate::volume_metrics::{VolumeMetricsSource, encode_volume_metrics};

/// Maximum HTTP/1.1 header + request-line buffer size on the kubelet streaming
/// server (1 MiB query/header budget matching upstream Go
/// `http.DefaultMaxHeaderBytes`, plus 64 KiB headroom).
const MAX_HTTP1_HEAD_BYTES: usize = 1024 * 1024 + 64 * 1024;

/// Most `/stats/summary` collections running at once (each runs on a blocking
/// thread; a request beyond this waits up to [`STATS_SUMMARY_TIMEOUT`]).
pub const MAX_CONCURRENT_STATS_SUMMARY: usize = 4;
/// Longest a `/stats/summary` request waits for its collection (`503` after).
pub const STATS_SUMMARY_TIMEOUT: Duration = Duration::from_secs(15);

/// TLS certificate, private key, and optional client CA bundle for the `:10250` server.
#[derive(Debug)]
pub struct TlsMaterial {
    /// Serving certificate chain (leaf first).
    pub cert_chain: Vec<CertificateDer<'static>>,
    /// Serving private key.
    pub key: PrivateKeyDer<'static>,
    /// Client CA certificates for optional mTLS. When non-empty, clients presenting a
    /// verified certificate authenticate via X.509; clients without a certificate may
    /// still present a `Bearer` token.
    pub client_ca: Vec<CertificateDer<'static>>,
}

impl TlsMaterial {
    /// Build a `rustls::ServerConfig` using the workspace `ring` crypto provider and
    /// `http/1.1` ALPN (required for HTTP/1.1 WebSocket and SPDY/3.1 upgrades).
    ///
    /// # Errors
    /// Invalid certificates, private key, client CA bundle, or ticket key generation failure.
    pub fn into_rustls(self) -> Result<rustls::ServerConfig, BackendError> {
        let tls_err = |e: &dyn core::fmt::Display| BackendError::bad_request(format!("tls: {e}"));
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| tls_err(&e))?;
        let builder = if self.client_ca.is_empty() {
            builder.with_no_client_auth()
        } else {
            let mut roots = rustls::RootCertStore::empty();
            for cert in self.client_ca {
                roots.add(cert).map_err(|e| tls_err(&e))?;
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .allow_unauthenticated()
            .build()
            .map_err(|e| tls_err(&e))?;
            builder.with_client_cert_verifier(verifier)
        };
        let mut cfg = builder
            .with_single_cert(self.cert_chain, self.key)
            .map_err(|e| tls_err(&e))?;
        // Keep TLS resumption stateless (covering both TLS 1.3 and TLS 1.2)
        // with rotating ticket keys scoped to this config.
        cfg.ticketer = rustls::crypto::ring::Ticketer::new().map_err(|e| tls_err(&e))?;
        cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        // Upgrades (WebSocket / SPDY/3.1) run on HTTP/1.1.
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(cfg)
    }
}

/// Stateless ticket producer whose key is atomically replaced whenever the
/// serving certificate rotates so reconnecting clients must complete a full
/// handshake and observe the rotated leaf.
struct RotatableTicketer {
    inner: std::sync::RwLock<Arc<dyn rustls::server::ProducesTickets>>,
}

impl core::fmt::Debug for RotatableTicketer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RotatableTicketer").finish_non_exhaustive()
    }
}

impl RotatableTicketer {
    fn new() -> Result<Self, BackendError> {
        let ticketer = rustls::crypto::ring::Ticketer::new()
            .map_err(|e| BackendError::bad_request(format!("tls: {e}")))?;
        Ok(Self {
            inner: std::sync::RwLock::new(ticketer),
        })
    }

    fn swap(&self, next: Arc<dyn rustls::server::ProducesTickets>) {
        *self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
    }

    fn current(&self) -> Arc<dyn rustls::server::ProducesTickets> {
        Arc::clone(
            &self
                .inner
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

impl rustls::server::ProducesTickets for RotatableTicketer {
    fn enabled(&self) -> bool {
        self.current().enabled()
    }

    fn lifetime(&self) -> u32 {
        self.current().lifetime()
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.current().encrypt(plain)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        self.current().decrypt(cipher)
    }
}

/// A serving certificate + key that can be replaced while the server runs
/// (kubelet serving-certificate rotation, see
/// [`KubeletServer::with_serving_cert`]): every new TLS handshake presents
/// the current pair (replacing the pair rotates the stateless TLS ticket key
/// so cached tickets force a fresh full handshake); established connections
/// and upgraded streams keep theirs. A pair whose key does not match its leaf
/// is refused, so a bad rotation never replaces a working certificate.
pub struct ReloadableServingCert {
    current: std::sync::RwLock<Arc<rustls::sign::CertifiedKey>>,
    ticketer: Arc<RotatableTicketer>,
}

impl core::fmt::Debug for ReloadableServingCert {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReloadableServingCert")
            .field("key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl ReloadableServingCert {
    /// Starts with `cert_chain` (leaf first) and its private `key`.
    ///
    /// # Errors
    /// An empty chain, an unsupported key, or a key that does not match the leaf.
    pub fn new(
        cert_chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, BackendError> {
        Ok(Self {
            current: std::sync::RwLock::new(certified_key(cert_chain, key)?),
            ticketer: Arc::new(RotatableTicketer::new()?),
        })
    }

    /// Atomically replaces the pair presented by new handshakes and rotates
    /// the TLS session ticket key so reconnecting clients cannot resume an
    /// outdated serving identity.
    ///
    /// # Errors
    /// See [`Self::new`]; the current pair and ticket key are then kept.
    pub fn replace(
        &self,
        cert_chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<(), BackendError> {
        let next = certified_key(cert_chain, key)?;
        let next_ticketer = rustls::crypto::ring::Ticketer::new()
            .map_err(|e| BackendError::bad_request(format!("tls: {e}")))?;
        *self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
        // Rotate the ticket key *after* publishing the new cert so no
        // concurrent handshake can mint a new-key ticket for the old cert.
        self.ticketer.swap(next_ticketer);
        Ok(())
    }

    fn ticketer(&self) -> Arc<dyn rustls::server::ProducesTickets> {
        Arc::clone(&self.ticketer) as Arc<dyn rustls::server::ProducesTickets>
    }

    /// The leaf certificate full handshakes present.
    #[must_use]
    pub fn current_leaf(&self) -> Option<CertificateDer<'static>> {
        self.current().cert.first().cloned()
    }

    fn current(&self) -> Arc<rustls::sign::CertifiedKey> {
        Arc::clone(
            &self
                .current
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

impl rustls::server::ResolvesServerCert for ReloadableServingCert {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.current())
    }
}

fn certified_key(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<rustls::sign::CertifiedKey>, BackendError> {
    if cert_chain.is_empty() {
        return Err(BackendError::bad_request(
            "tls: empty serving certificate chain",
        ));
    }
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    rustls::sign::CertifiedKey::from_der(cert_chain, key, &provider)
        .map(Arc::new)
        .map_err(|e| BackendError::bad_request(format!("tls: serving certificate: {e}")))
}

/// Resource and concurrency caps enforced by [`KubeletServer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerLimits {
    /// Maximum concurrent TLS TCP connections (including upgraded tunnels).
    pub max_connections: usize,
    /// Maximum concurrent long-lived streams (`/containerLogs`, `/exec`, `/attach`, `/portForward`).
    pub max_concurrent_streams: usize,
    /// Timeout for the TLS handshake on each accepted connection.
    pub tls_handshake_timeout: Duration,
    /// Timeout for reading HTTP/1.1 request headers.
    pub header_read_timeout: Duration,
    /// Largest WebSocket message accepted on exec/attach/port-forward streams.
    pub max_ws_message: usize,
    /// Server-side byte budget for historical `tailLines` collection.
    pub max_tail_bytes: usize,
    /// Node-wide byte budget shared across all concurrent `tailLines` collections.
    pub max_total_tail_bytes: usize,
    /// Poll interval at EOF for `follow=true` log streams.
    pub log_poll_interval: Duration,
    /// Graceful shutdown drain window before aborting remaining connections/tunnels.
    pub drain_timeout: Duration,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            max_concurrent_streams: 256,
            tls_handshake_timeout: Duration::from_secs(10),
            header_read_timeout: Duration::from_secs(30),
            max_ws_message: 1024 * 1024,
            max_tail_bytes: DEFAULT_MAX_TAIL_BYTES,
            max_total_tail_bytes: crate::tail_budget::DEFAULT_MAX_TOTAL_TAIL_BYTES,
            log_poll_interval: DEFAULT_FOLLOW_POLL,
            drain_timeout: Duration::from_secs(2),
        }
    }
}

struct TaskGuard {
    tracker: Arc<TaskTracker>,
    id: u64,
    done: Arc<AtomicBool>,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        {
            let mut map = match self.tracker.handles.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            map.remove(&self.id);
        }
        if self.tracker.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.tracker.notify.notify_waiters();
        }
    }
}

/// Tracks all background tasks spawned by the server (upgraded exec/attach/portForward
/// sessions and streaming log pumps) so `shutdown().await` waits for clean teardown and
/// can abort stragglers after `drain_timeout`.
struct TaskTracker {
    active: AtomicUsize,
    next_id: AtomicU64,
    notify: Notify,
    handles: Mutex<BTreeMap<u64, AbortHandle>>,
}

impl TaskTracker {
    fn new() -> Self {
        Self {
            active: AtomicUsize::new(0),
            next_id: AtomicU64::new(1),
            notify: Notify::new(),
            handles: Mutex::new(BTreeMap::new()),
        }
    }

    fn guard(self: &Arc<Self>) -> TaskGuard {
        self.active.fetch_add(1, Ordering::SeqCst);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        TaskGuard {
            tracker: Arc::clone(self),
            id,
            done: Arc::new(AtomicBool::new(false)),
        }
    }

    fn spawn<F>(self: &Arc<Self>, fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        // Construct the RAII decrement guard BEFORE `tokio::spawn` and move it into the
        // spawned future so aborting/dropping an unpolled task still decrements `active`.
        let guard = self.guard();
        let id = guard.id;
        let done = Arc::clone(&guard.done);
        let handle = tokio::spawn(async move {
            let _guard = guard;
            fut.await;
        });
        let mut map = match self.handles.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !done.load(Ordering::Acquire) && !handle.is_finished() {
            map.insert(id, handle.abort_handle());
        }
    }

    async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active.load(Ordering::SeqCst) == 0 {
                return;
            }
            notified.await;
        }
    }

    fn abort_all(&self) {
        let map = match self.handles.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        for handle in map.values() {
            handle.abort();
        }
    }
}

/// Summary of a kubelet `/exec`, `/attach`, or `/portForward` upgrade request
/// observed by [`KubeletServer::with_upgrade_observer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedKubeletUpgrade {
    /// Kubelet node name serving this listener.
    pub node: String,
    /// HTTP request method (`GET` or `POST`).
    pub method: String,
    /// HTTP request URI path.
    pub path: String,
    /// Client `Upgrade` request header (empty when absent).
    pub request_upgrade: String,
    /// Server `Upgrade` response header (empty on rejection).
    pub response_upgrade: String,
    /// Negotiated streaming protocol (`v5.channel.k8s.io`, `v4.channel.k8s.io`, ...).
    pub protocol: String,
    /// HTTP response status code (`101`, `400`, `405`, ...).
    pub status: u16,
}

/// Callback invoked for each kubelet `/exec`, `/attach`, or `/portForward` upgrade attempt.
pub type UpgradeObserver = Arc<dyn Fn(&ObservedKubeletUpgrade) + Send + Sync>;

struct SharedState {
    node_name: String,
    authn: Arc<dyn KubeletAuthenticator>,
    authz: Arc<dyn KubeletAuthorizer>,
    backend: Arc<dyn StreamingBackend>,
    dialer: Arc<dyn NetnsDialer>,
    stats: Arc<dyn ResourceStatsSource>,
    cadvisor: Option<Arc<dyn CadvisorStatsSource>>,
    summary: Option<Arc<dyn SummarySource>>,
    volume_metrics: Option<Arc<dyn VolumeMetricsSource>>,
    configz: Option<Bytes>,
    node_log_query: Option<NodeLogQuery>,
    summary_permits: Arc<Semaphore>,
    limits: ServerLimits,
    websockets_enabled: bool,
    upgrade_observer: Option<UpgradeObserver>,
    stream_permits: Arc<Semaphore>,
    tail_budget: crate::tail_budget::TailBudget,
    shutdown: watch::Receiver<bool>,
    tasks: Arc<TaskTracker>,
}

/// Authenticated kubelet `:10250` HTTPS server builder.
pub struct KubeletServer {
    node_name: String,
    tls: Arc<rustls::ServerConfig>,
    authn: Arc<dyn KubeletAuthenticator>,
    authz: Arc<dyn KubeletAuthorizer>,
    backend: Arc<dyn StreamingBackend>,
    dialer: Option<Arc<dyn NetnsDialer>>,
    stats: Arc<dyn ResourceStatsSource>,
    cadvisor: Option<Arc<dyn CadvisorStatsSource>>,
    summary: Option<Arc<dyn SummarySource>>,
    volume_metrics: Option<Arc<dyn VolumeMetricsSource>>,
    configz: Option<Bytes>,
    node_log_query: Option<NodeLogQuery>,
    limits: ServerLimits,
    websockets_enabled: bool,
    upgrade_observer: Option<UpgradeObserver>,
}

impl core::fmt::Debug for KubeletServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KubeletServer")
            .field("node_name", &self.node_name)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl KubeletServer {
    /// Construct a new TLS-only kubelet streaming server for `node_name`.
    ///
    /// # Errors
    /// Invalid [`TlsMaterial`].
    pub fn new(
        node_name: impl Into<String>,
        tls: TlsMaterial,
        authn: Arc<dyn KubeletAuthenticator>,
        authz: Arc<dyn KubeletAuthorizer>,
        backend: Arc<dyn StreamingBackend>,
    ) -> Result<Self, BackendError> {
        let cfg = tls.into_rustls()?;
        Ok(Self {
            node_name: node_name.into(),
            tls: Arc::new(cfg),
            authn,
            authz,
            backend,
            dialer: None,
            stats: Arc::new(StaticStatsSource::default()),
            cadvisor: None,
            summary: None,
            volume_metrics: None,
            configz: None,
            node_log_query: None,
            limits: ServerLimits::default(),
            websockets_enabled: true,
            upgrade_observer: None,
        })
    }

    /// Supply a custom [`NetnsDialer`] for `/portForward` (defaults to calling
    /// [`StreamingBackend::dial`]).
    #[must_use]
    pub fn with_dialer(mut self, dialer: Arc<dyn NetnsDialer>) -> Self {
        self.dialer = Some(dialer);
        self
    }

    /// Supply the [`ResourceStatsSource`] backing `/metrics/resource`.
    #[must_use]
    pub fn with_stats(mut self, stats: Arc<dyn ResourceStatsSource>) -> Self {
        self.stats = stats;
        self
    }

    /// Supply the dedicated [`CadvisorStatsSource`] backing `/metrics/cadvisor`.
    /// Without one, `/metrics/cadvisor` falls back to encoding the
    /// [`ResourceStatsSource`] snapshot.
    #[must_use]
    pub fn with_cadvisor(mut self, cadvisor: Arc<dyn CadvisorStatsSource>) -> Self {
        self.cadvisor = Some(cadvisor);
        self
    }

    /// Supply the [`SummarySource`] backing `/stats/summary`. Without one,
    /// `/stats/summary` is derived from the [`ResourceStatsSource`] snapshot
    /// ([`Summary::from_snapshot`]: counters and working sets only).
    #[must_use]
    pub fn with_summary(mut self, summary: Arc<dyn SummarySource>) -> Self {
        self.summary = Some(summary);
        self
    }

    /// Supply the [`VolumeMetricsSource`] backing `volume_manager_total_volumes`
    /// and `kubelet_volume_stats_*` on `/metrics`.
    #[must_use]
    pub fn with_volume_metrics(mut self, source: Arc<dyn VolumeMetricsSource>) -> Self {
        self.volume_metrics = Some(source);
        self
    }

    /// Serve `document` on `/configz` (`application/json`, `get nodes/configz`
    /// or `get nodes/proxy`): upstream's `component-base/configz` body,
    /// `{"kubeletconfig": {…}}`, rendered once by the embedder from the
    /// configuration the kubelet actually runs with (the kubelet's
    /// configuration is fixed for its lifetime, like upstream's, which sets
    /// it once at start-up). Without one, `/configz` is `404`.
    #[must_use]
    pub fn with_configz(mut self, document: impl Into<Bytes>) -> Self {
        self.configz = Some(document.into());
        self
    }

    /// Serve node log queries on `/logs/` (`get nodes/log`): the host's journal and
    /// `/var/log`, see [`crate::node_logs`]. Off by default, as upstream's
    /// `enableSystemLogQuery`; without it `/logs/` answers with a fixed placeholder.
    #[must_use]
    pub fn with_node_log_query(mut self, query: NodeLogQuery) -> Self {
        self.node_log_query = Some(query);
        self
    }

    /// Serve the (rotatable) `cert` instead of the [`TlsMaterial`] pair given
    /// to [`Self::new`] (whose client CA verification is kept): every new
    /// handshake presents [`ReloadableServingCert`]'s current pair, and
    /// rotating `cert` invalidates prior TLS session tickets.
    #[must_use]
    pub fn with_serving_cert(mut self, cert: Arc<ReloadableServingCert>) -> Self {
        let mut cfg = (*self.tls).clone();
        cfg.ticketer = cert.ticketer();
        cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        cfg.cert_resolver = cert;
        self.tls = Arc::new(cfg);
        self
    }

    /// Override default [`ServerLimits`].
    #[must_use]
    pub const fn with_limits(mut self, limits: ServerLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Enable or disable RFC 6455 WebSocket upgrades on `/exec`, `/attach`, and `/portForward`.
    ///
    /// Defaults to `true`. When `false`, WebSocket upgrades are rejected with `400 Bad Request`
    /// while SPDY/3.1 upgrades remain active (matching a pre-`ExtendWebSocketsToKubelet` node).
    #[must_use]
    pub const fn with_websockets_enabled(mut self, enabled: bool) -> Self {
        self.websockets_enabled = enabled;
        self
    }

    /// Register an observer notified of every `/exec`, `/attach`, and `/portForward` upgrade attempt.
    #[must_use]
    pub fn with_upgrade_observer(mut self, observer: UpgradeObserver) -> Self {
        self.upgrade_observer = Some(observer);
        self
    }

    /// Bind a new TCP listener on `addr` and start serving HTTPS.
    ///
    /// # Errors
    /// TCP bind failure.
    pub async fn bind(self, addr: SocketAddr) -> io::Result<ServerHandle> {
        let listener = TcpListener::bind(addr).await?;
        self.serve_on(listener)
    }

    /// Start serving HTTPS on an already-bound `listener`.
    ///
    /// # Errors
    /// Reading `listener.local_addr()`.
    pub fn serve_on(self, listener: TcpListener) -> io::Result<ServerHandle> {
        self.serve_on_listeners(vec![listener])
    }

    /// Start serving HTTPS on one or more already-bound `listeners` sharing
    /// the same TLS configuration, authenticator, authorizer, and backend.
    ///
    /// The first listener's address is reported by [`ServerHandle::local_addr`].
    ///
    /// # Errors
    /// Empty `listeners` or reading the first listener's `local_addr()`.
    pub fn serve_on_listeners(self, listeners: Vec<TcpListener>) -> io::Result<ServerHandle> {
        let Some(first) = listeners.first() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at least one listener is required",
            ));
        };
        let addr = first.local_addr()?;
        let (stop_tx, stop_rx) = watch::channel(false);
        let dialer = self
            .dialer
            .unwrap_or_else(|| Arc::new(BackendDialer::new(Arc::clone(&self.backend))));
        let state = Arc::new(SharedState {
            node_name: self.node_name,
            authn: self.authn,
            authz: self.authz,
            backend: self.backend,
            dialer,
            stats: self.stats,
            cadvisor: self.cadvisor,
            summary: self.summary,
            volume_metrics: self.volume_metrics,
            configz: self.configz,
            node_log_query: self.node_log_query,
            summary_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_STATS_SUMMARY)),
            limits: self.limits,
            websockets_enabled: self.websockets_enabled,
            upgrade_observer: self.upgrade_observer,
            stream_permits: Arc::new(Semaphore::new(self.limits.max_concurrent_streams.max(1))),
            tail_budget: crate::tail_budget::TailBudget::new(self.limits.max_total_tail_bytes),
            shutdown: stop_rx.clone(),
            tasks: Arc::new(TaskTracker::new()),
        });
        let acceptor = TlsAcceptor::from(self.tls);
        let tasks = listeners
            .into_iter()
            .map(|listener| {
                tokio::spawn(accept_loop(
                    listener,
                    acceptor.clone(),
                    Arc::clone(&state),
                    stop_rx.clone(),
                ))
            })
            .collect();
        Ok(ServerHandle {
            addr,
            shutdown: Some(stop_tx),
            tasks,
        })
    }
}

/// Handle to a running [`KubeletServer`].
#[derive(Debug)]
pub struct ServerHandle {
    addr: SocketAddr,
    shutdown: Option<watch::Sender<bool>>,
    tasks: Vec<JoinHandle<()>>,
}

impl ServerHandle {
    /// Bound socket address (typically `:10250` in production, ephemeral in tests).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stop accepting new connections and drain active connections, log streams, and
    /// upgraded tunnels up to [`ServerLimits::drain_timeout`].
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _sent = tx.send(true);
        }
        for task in self.tasks {
            drop(task.await);
        }
    }
}

/// Initial backoff on transient `listener.accept()` errors (`EMFILE`/`ENFILE`).
const ACCEPT_ERR_BACKOFF_INITIAL: Duration = Duration::from_millis(5);
/// Upper bound on `listener.accept()` error backoff so recovery stays prompt
/// while eliminating 100% CPU busy-spin under fd exhaustion.
const ACCEPT_ERR_BACKOFF_MAX: Duration = Duration::from_millis(200);

const fn next_accept_err_backoff(current: Duration) -> Duration {
    let doubled = current.saturating_mul(2);
    if doubled.as_nanos() > ACCEPT_ERR_BACKOFF_MAX.as_nanos() {
        ACCEPT_ERR_BACKOFF_MAX
    } else {
        doubled
    }
}

async fn accept_loop(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    state: Arc<SharedState>,
    mut stop: watch::Receiver<bool>,
) {
    let conn_permits = Arc::new(Semaphore::new(state.limits.max_connections.max(1)));
    let mut conns = JoinSet::new();
    let mut err_backoff = ACCEPT_ERR_BACKOFF_INITIAL;

    loop {
        while conns.try_join_next().is_some() {}
        let tcp = tokio::select! {
            biased;
            _ = stop.changed() => break,
            res = listener.accept() => match res {
                Ok((stream, _peer)) => {
                    err_backoff = ACCEPT_ERR_BACKOFF_INITIAL;
                    stream
                }
                Err(_) => {
                    tokio::select! {
                        biased;
                        _ = stop.changed() => break,
                        // PERF-ALLOW(fast-polling-timer): bounded accept error backoff (EMFILE/ENFILE)
                        () = tokio::time::sleep(err_backoff) => {}
                    }
                    err_backoff = next_accept_err_backoff(err_backoff);
                    continue;
                }
            },
        };
        let Ok(permit) = Arc::clone(&conn_permits).try_acquire_owned() else {
            drop(tcp);
            continue;
        };
        let acc = acceptor.clone();
        let st = Arc::clone(&state);
        let conn_permit = Arc::new(permit);
        conns.spawn(async move {
            Box::pin(serve_connection(tcp, acc, st, conn_permit)).await;
        });
    }

    let drain = state.limits.drain_timeout;
    let _drained = tokio::time::timeout(drain, async {
        while conns.join_next().await.is_some() {}
        state.tasks.wait().await;
    })
    .await;
    conns.abort_all();
    state.tasks.abort_all();
    while conns.join_next().await.is_some() {}
    state.tasks.wait().await;
}

async fn serve_connection(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    state: Arc<SharedState>,
    conn_permit: Arc<OwnedSemaphorePermit>,
) {
    drop(tcp.set_nodelay(true));
    let Ok(Ok(tls_stream)) =
        tokio::time::timeout(state.limits.tls_handshake_timeout, acceptor.accept(tcp)).await
    else {
        return;
    };

    let peer_certs: Arc<Vec<Vec<u8>>> = Arc::new(
        tls_stream
            .get_ref()
            .1
            .peer_certificates()
            .map(|certs| certs.iter().map(|c| c.as_ref().to_vec()).collect())
            .unwrap_or_default(),
    );

    // F-059: the connection's X.509 memo, dropped with it.
    let x509_cache = Arc::new(rk_authn::X509ConnCache::new());

    let io = TokioIo::new(tls_stream);
    let mut builder = http1::Builder::new();
    builder
        .keep_alive(true)
        .timer(TokioTimer::new())
        .header_read_timeout(state.limits.header_read_timeout)
        .max_buf_size(MAX_HTTP1_HEAD_BYTES);

    let mut stop = state.shutdown.clone();
    let svc = service_fn(move |req: Request<Incoming>| {
        let st = Arc::clone(&state);
        let certs = Arc::clone(&peer_certs);
        let memo = Arc::clone(&x509_cache);
        let permit = Arc::clone(&conn_permit);
        async move {
            Ok::<_, Infallible>(Box::pin(handle_request(req, &certs, &memo, st, permit)).await)
        }
    });

    let conn = builder.serve_connection(io, svc).with_upgrades();
    tokio::pin!(conn);
    if *stop.borrow() {
        conn.as_mut().graceful_shutdown();
    }
    tokio::select! {
        res = &mut conn => {
            drop(res);
        }
        _ = stop.changed() => {
            conn.as_mut().graceful_shutdown();
            drop(conn.await);
        }
    }
}

async fn handle_request(
    req: Request<Incoming>,
    peer_certs: &[Vec<u8>],
    x509_cache: &rk_authn::X509ConnCache,
    state: Arc<SharedState>,
    conn_permit: Arc<OwnedSemaphorePermit>,
) -> Response<ResBody> {
    // 1. Zero-trust authentication (mTLS peer cert or Bearer token; anonymous always 401).
    let cert_slices: Vec<&[u8]> = peer_certs.iter().map(Vec::as_slice).collect();
    let auth_header = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let creds = Credentials {
        client_cert_chain: &cert_slices,
        authorization_header: auth_header,
        x509_cache: Some(x509_cache),
    };
    let identity = match state.authn.authenticate_async(&creds).await {
        Ok(id) if !is_unauthenticated_identity(&id) => id,
        Ok(_) => return body::unauthorized("anonymous requests are disallowed on kubelet"),
        Err(reason) => return body::unauthorized(&reason),
    };

    // 2. Strict path routing (rejects traversal, percent-encoding, bad K8s names).
    let route = match route::parse_route(req.uri().path()) {
        Ok(r) => r,
        Err(err) => return body::from_route_error(&err),
    };

    // 3. Kubelet `nodes/<subresource>` authorization (`403 Forbidden`) before method
    //    filtering, matching upstream `pkg/kubelet/server/server.go:InstallAuthFilter`
    //    so unauthorized callers (e.g. `HEAD /metrics` from `curl -I`) receive `403`
    //    rather than `405`.
    if !authorize_route_async(
        &*state.authz,
        &identity,
        &route,
        req.method(),
        &state.node_name,
    )
    .await
    {
        return body::forbidden("not authorized for kubelet endpoint");
    }

    // 4. HTTP method check (`405 Method Not Allowed` with `Allow`).
    let allowed = route.methods();
    if !allowed.allows(req.method()) {
        return body::method_not_allowed(allowed);
    }

    // 5. Bounded query parsing.
    let query = match Query::parse(req.uri().query().unwrap_or("")) {
        Ok(q) => q,
        Err(err) => return body::from_route_error(&err),
    };

    // 6. Concurrent stream permit for streaming endpoints.
    let permit = if route.is_streaming() {
        match Arc::clone(&state.stream_permits).try_acquire_owned() {
            Ok(p) => Some(p),
            Err(_) => {
                return body::text(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "too many concurrent kubelet streams\n",
                );
            }
        }
    } else {
        None
    };

    // 7. Dispatch.
    Box::pin(dispatch_route(
        route,
        req,
        &query,
        state,
        permit,
        conn_permit,
    ))
    .await
}

async fn dispatch_route(
    route: Route,
    req: Request<Incoming>,
    query: &Query,
    state: Arc<SharedState>,
    permit: Option<OwnedSemaphorePermit>,
    conn_permit: Arc<OwnedSemaphorePermit>,
) -> Response<ResBody> {
    match route {
        Route::Healthz => body::text(StatusCode::OK, "ok"),
        Route::Configz => match &state.configz {
            Some(doc) => body::bytes_with_type(StatusCode::OK, CONFIGZ_CONTENT_TYPE, doc.clone()),
            None => body::from_route_error(&route::RouteError::NotFound),
        },
        Route::Metrics => {
            handle_metrics_endpoint(
                state,
                compress::negotiate(req.headers()),
                MetricsEndpoint::Kubelet,
            )
            .await
        }
        Route::MetricsCadvisor => {
            handle_metrics_endpoint(
                state,
                compress::negotiate(req.headers()),
                MetricsEndpoint::Cadvisor,
            )
            .await
        }
        Route::MetricsProbes => {
            handle_metrics_endpoint(
                state,
                compress::negotiate(req.headers()),
                MetricsEndpoint::Probes,
            )
            .await
        }
        Route::MetricsResource => {
            handle_metrics_endpoint(
                state,
                compress::negotiate(req.headers()),
                MetricsEndpoint::Resource,
            )
            .await
        }
        Route::Pods => match state.backend.kubelet_pods().await {
            Ok(bytes) => {
                body::bytes_with_type(StatusCode::OK, "application/json; charset=utf-8", bytes)
            }
            Err(err) => body::from_backend_error(&err),
        },
        Route::RunningPods => match state.backend.kubelet_running_pods().await {
            Ok(bytes) => {
                body::bytes_with_type(StatusCode::OK, "application/json; charset=utf-8", bytes)
            }
            Err(err) => body::from_backend_error(&err),
        },
        Route::Logs => handle_node_logs(req.uri().path(), query, &state).await,
        Route::StatsSummary => {
            let negotiation = compress::negotiate(req.headers());
            if negotiation == compress::Negotiation::NotAcceptable {
                return body::not_acceptable();
            }
            // ONE request deadline, fixed before anything else: the form body
            // read, the permit wait and the collection all share it.
            let deadline = tokio::time::Instant::now() + STATS_SUMMARY_TIMEOUT;
            // Upstream `Request.ParseForm()`: a form-encoded `POST` body is
            // merged with the query string.
            let form = if req.method() == http::Method::POST && is_form_urlencoded(req.headers()) {
                match Box::pin(read_form_body(req.into_body(), deadline)).await {
                    Ok(form) => Some(form),
                    Err(FormError::TimedOut) => return stats_summary_timed_out(),
                    Err(FormError::Invalid(reason)) => {
                        return body::text(StatusCode::BAD_REQUEST, reason);
                    }
                }
            } else {
                None
            };
            let opts = SummaryOptions::from_query_and_form(query, form.as_ref());
            handle_stats_summary(state, opts, deadline, negotiation).await
        }
        Route::ContainerLogs(mut target) => {
            let negotiation = compress::negotiate(req.headers());
            if let Some(val) = req.headers().get("x-rustkube-pod-uid") {
                let Ok(uid) = val.to_str() else {
                    return body::text(
                        StatusCode::BAD_REQUEST,
                        "invalid x-rustkube-pod-uid header\n",
                    );
                };
                let uid = uid.trim();
                if !route::is_uid(uid) {
                    return body::text(
                        StatusCode::BAD_REQUEST,
                        "invalid x-rustkube-pod-uid header\n",
                    );
                }
                if let Some(ref existing) = target.pod.uid {
                    if existing != uid {
                        return body::text(
                            StatusCode::BAD_REQUEST,
                            "conflicting pod UID in x-rustkube-pod-uid header\n",
                        );
                    }
                } else {
                    target.pod.uid = Some(uid.to_owned());
                }
            }
            handle_container_logs(target, query, negotiation, state, permit).await
        }
        Route::Exec(target) => {
            handle_exec_or_attach(req, target, query, true, state, permit, conn_permit).await
        }
        Route::Attach(target) => {
            handle_exec_or_attach(req, target, query, false, state, permit, conn_permit).await
        }
        Route::PortForward(pod) => {
            handle_port_forward(req, pod, query, state, permit, conn_permit).await
        }
    }
}

/// `/logs/…`: a node log query when enabled, else (and for a bare `/logs/`) the placeholder.
async fn handle_node_logs(
    path: &str,
    query: &Query,
    state: &Arc<SharedState>,
) -> Response<ResBody> {
    let placeholder = || body::text(StatusCode::OK, "logs\n");
    let Some(cfg) = &state.node_log_query else {
        return placeholder();
    };
    let Some(permit) = cfg.try_permit() else {
        return body::text(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many concurrent node log queries\n",
        );
    };
    let file = path.strip_prefix("/logs/").unwrap_or_default();
    match node_logs::prepare(cfg, file, query).await {
        Ok(None) => placeholder(),
        Ok(Some(prepared)) => {
            let (rx, driver) =
                node_logs::run(cfg.clone(), prepared, permit, state.shutdown.clone());
            state.tasks.spawn(driver);
            body::stream_with_encoding(StatusCode::OK, "text/plain; charset=utf-8", rx, None, false)
        }
        Err(refusal) => body::text(refusal.status, format!("{}\n", refusal.message)),
    }
}

/// Render the process-wide kubelet metrics family for `/metrics`.
fn encode_metrics(state: &SharedState) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut encoder = rk_metrics::MetricsEncoder::new();
    let volume_snapshot = state
        .volume_metrics
        .as_ref()
        .map(|source| source.snapshot());
    encoder.encode_custom_to_io(&mut body, |w| {
        rk_metrics::global().encode_kubelet(w)?;
        if let Some(snapshot) = &volume_snapshot {
            encode_volume_metrics(w, snapshot)?;
        }
        Ok(())
    })?;
    Ok(body)
}

#[derive(Clone, Copy)]
enum MetricsEndpoint {
    Kubelet,
    Cadvisor,
    Probes,
    Resource,
}

async fn handle_metrics_endpoint(
    state: Arc<SharedState>,
    negotiation: compress::Negotiation,
    endpoint: MetricsEndpoint,
) -> Response<ResBody> {
    if negotiation == compress::Negotiation::NotAcceptable {
        return body::not_acceptable();
    }
    let encoded = tokio::task::spawn_blocking(move || {
        let mut out = String::new();
        match endpoint {
            MetricsEndpoint::Kubelet => {
                return compress::encode_payload(encode_metrics(&state)?, negotiation);
            }
            MetricsEndpoint::Cadvisor => {
                if let Some(src) = &state.cadvisor {
                    let snap = src.cadvisor_snapshot();
                    cadvisor::encode(&snap, &mut out);
                } else {
                    let snap = state.stats.snapshot();
                    stats::encode_cadvisor(&snap, &mut out);
                }
            }
            MetricsEndpoint::Probes => {
                stats::encode_probe_metrics(&mut out);
            }
            MetricsEndpoint::Resource => {
                let snap = state.stats.snapshot();
                stats::encode(&snap, &mut out);
            }
        }
        compress::encode_payload(out.into_bytes(), negotiation)
    })
    .await;
    match encoded {
        Ok(Ok((payload, applied))) => body::bytes_with_encoding(
            StatusCode::OK,
            PROMETHEUS_CONTENT_TYPE,
            payload,
            applied,
            true,
        ),
        Ok(Err(e)) => body::text(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("encoding metrics response failed: {e}\n"),
        ),
        Err(e) => body::text(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("stats task failed: {e}\n"),
        ),
    }
}

/// `Content-Type` of `/configz` (upstream `configz.handle`).
const CONFIGZ_CONTENT_TYPE: &str = "application/json";

/// Largest form-encoded `POST /stats/summary` body read.
pub const MAX_STATS_SUMMARY_FORM_BYTES: usize = 16 * 1024;

/// `Content-Type: application/x-www-form-urlencoded` (parameters ignored).
fn is_form_urlencoded(headers: &http::HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|m| {
            m.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}

/// Why a form-encoded `POST /stats/summary` body was not read.
enum FormError {
    /// The request deadline passed (`503`, like the collection).
    TimedOut,
    /// Unreadable, oversized or malformed (`400`).
    Invalid(&'static str),
}

/// A form-encoded request body, at most [`MAX_STATS_SUMMARY_FORM_BYTES`] and
/// read before the request's `deadline`, parsed like a query string.
async fn read_form_body(
    req_body: Incoming,
    deadline: tokio::time::Instant,
) -> Result<Query, FormError> {
    use http_body::Body as _;
    let read = async {
        let mut req_body = core::pin::pin!(req_body);
        let mut buf: Vec<u8> = Vec::new();
        while let Some(frame) = core::future::poll_fn(|cx| req_body.as_mut().poll_frame(cx)).await {
            let frame = frame.map_err(|_e| "unreadable request body\n")?;
            if let Ok(data) = frame.into_data() {
                if buf.len().saturating_add(data.len()) > MAX_STATS_SUMMARY_FORM_BYTES {
                    return Err("request body too large\n");
                }
                buf.extend_from_slice(&data);
            }
        }
        Ok::<Vec<u8>, &'static str>(buf)
    };
    let buf = tokio::time::timeout_at(deadline, read)
        .await
        .map_err(|_elapsed| FormError::TimedOut)?
        .map_err(FormError::Invalid)?;
    let text = core::str::from_utf8(&buf)
        .map_err(|_e| FormError::Invalid("request body is not UTF-8\n"))?;
    Query::parse(text).map_err(|_e| FormError::Invalid("malformed form body\n"))
}

fn stats_summary_timed_out() -> Response<ResBody> {
    body::text(
        StatusCode::SERVICE_UNAVAILABLE,
        "stats summary collection timed out\n",
    )
}

/// `/stats/summary`: one collection on a blocking thread, at most
/// [`MAX_CONCURRENT_STATS_SUMMARY`] at once. The ONE request `deadline`
/// ([`STATS_SUMMARY_TIMEOUT`] after the request was routed, already spent on
/// any form body) bounds the permit wait, travels into the collection
/// ([`CollectCtx`]: checked between pods, containers and inside walks, so a
/// timed-out collection stops and releases its permit instead of running on)
/// and bounds the answer: `503` past it, `500` when the body would exceed
/// [`summary::MAX_SUMMARY_BYTES`].
enum StatsSummaryOutcome {
    Ready(bytes::Bytes, Option<compress::ContentEncoding>),
    Summary(SummaryError),
    Compress(io::Error),
}

async fn handle_stats_summary(
    state: Arc<SharedState>,
    opts: SummaryOptions,
    deadline: tokio::time::Instant,
    negotiation: compress::Negotiation,
) -> Response<ResBody> {
    let unavailable = stats_summary_timed_out;
    let Ok(Ok(permit)) =
        tokio::time::timeout_at(deadline, Arc::clone(&state.summary_permits).acquire_owned()).await
    else {
        return unavailable();
    };
    let ctx_deadline = deadline.into_std();
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let ctx = CollectCtx::new(opts, ctx_deadline);
        let s = match &state.summary {
            Some(src) => match src.summary(&state.node_name, &ctx) {
                Ok(s) => s,
                Err(e) => return StatsSummaryOutcome::Summary(e),
            },
            None => Summary::from_snapshot(
                &state.node_name,
                &state.stats.snapshot(),
                summary::unix_now(),
            ),
        };
        if let Err(e) = ctx.check() {
            return StatsSummaryOutcome::Summary(e);
        }
        let mut out = String::new();
        if let Err(e) = summary::encode_summary(&s, opts, &mut out) {
            return StatsSummaryOutcome::Summary(e);
        }
        match compress::encode_payload(out.into_bytes(), negotiation) {
            Ok((payload, applied)) => StatsSummaryOutcome::Ready(payload, applied),
            Err(e) => StatsSummaryOutcome::Compress(e),
        }
    });
    match tokio::time::timeout_at(deadline, task).await {
        Ok(Ok(StatsSummaryOutcome::Ready(payload, applied))) => {
            body::bytes_with_encoding(StatusCode::OK, "application/json", payload, applied, true)
        }
        Ok(Ok(StatsSummaryOutcome::Summary(SummaryError::DeadlineExceeded))) | Err(_) => {
            unavailable()
        }
        Ok(Ok(StatsSummaryOutcome::Summary(e @ SummaryError::TooLarge))) => body::text(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("{e} ({} bytes)\n", summary::MAX_SUMMARY_BYTES),
        ),
        Ok(Ok(StatsSummaryOutcome::Compress(e))) => body::text(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("compressing stats summary failed: {e}\n"),
        ),
        Ok(Err(e)) => body::text(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("stats summary task failed: {e}\n"),
        ),
    }
}

async fn handle_container_logs(
    mut target: ContainerRef,
    query: &Query,
    negotiation: compress::Negotiation,
    state: Arc<SharedState>,
    permit: Option<OwnedSemaphorePermit>,
) -> Response<ResBody> {
    let opts = match LogOptions::from_query(query) {
        Ok(o) => o,
        Err(err) => return body::from_route_error(&err),
    };
    match crate::route::log_pod_uid(query) {
        Ok(Some(uid)) => {
            if let Some(ref existing) = target.pod.uid {
                if existing != &uid {
                    return body::text(
                        StatusCode::BAD_REQUEST,
                        "conflicting pod UID in podUID query parameter\n",
                    );
                }
            } else {
                target.pod.uid = Some(uid);
            }
        }
        Ok(None) => {}
        Err(err) => return body::from_route_error(&err),
    }
    match negotiation {
        compress::Negotiation::NotAcceptable => return body::not_acceptable(),
        compress::Negotiation::Compress { force: true, .. } if opts.follow => {
            return body::not_acceptable();
        }
        compress::Negotiation::Identity | compress::Negotiation::Compress { .. } => {}
    }
    let (tb, max) = (&state.tail_budget, state.limits.max_tail_bytes);
    let Some((tail_permit, max_tail)) = tb.acquire_for_opts(&opts, max, &state.shutdown).await
    else {
        return body::text(StatusCode::SERVICE_UNAVAILABLE, "kubelet shutting down\n");
    };
    let (follow, tasks) = (opts.follow, Arc::clone(&state.tasks));
    match logs::prepare_log_stream(
        Arc::clone(&state.backend),
        target,
        opts,
        max_tail,
        state.limits.log_poll_interval,
        state.shutdown.clone(),
        (permit, tail_permit),
    )
    .await
    {
        Ok((rx, complete, driver)) => {
            tasks.spawn(driver);
            if !follow {
                if let compress::Negotiation::Compress { encoding, force } = negotiation {
                    return serve_compressed_logs(rx, complete, encoding, force, &state).await;
                }
            }
            body::stream_with_encoding(
                StatusCode::OK,
                "text/plain; charset=utf-8",
                rx,
                None,
                !follow,
            )
        }
        Err(err) => body::from_backend_error(&err),
    }
}

async fn serve_compressed_logs(
    mut rx: tokio::sync::mpsc::Receiver<io::Result<bytes::Bytes>>,
    mut complete: tokio::sync::oneshot::Receiver<bool>,
    encoding: compress::ContentEncoding,
    force: bool,
    state: &Arc<SharedState>,
) -> Response<ResBody> {
    let mut probe = Vec::new();
    let mut first = true;
    let mut shutdown = state.shutdown.clone();

    let initial = loop {
        let next = tokio::select! {
            biased;
            _ = shutdown.changed() => {
                return body::text(StatusCode::SERVICE_UNAVAILABLE, "server shutting down\n");
            }
            item = rx.recv() => item,
        };
        match next {
            Some(Ok(chunk)) => {
                if first && !matches!(complete.try_recv(), Ok(true)) {
                    break Some(chunk);
                }
                first = false;
                probe.extend_from_slice(&chunk);
            }
            Some(Err(err)) => {
                return body::text(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("reading container logs failed: {err}\n"),
                );
            }
            None => break None,
        }
    };

    if let Some(initial) = initial {
        let (out_tx, out_rx) = tokio::sync::mpsc::channel(16);
        let stop = state.shutdown.clone();
        state.tasks.spawn(async move {
            compress::pump_compressed_stream(initial, rx, out_tx, encoding, stop).await;
        });
        body::stream_with_encoding(
            StatusCode::OK,
            "text/plain; charset=utf-8",
            out_rx,
            Some(encoding),
            true,
        )
    } else {
        let negotiation = compress::Negotiation::Compress { encoding, force };
        match tokio::task::spawn_blocking(move || compress::encode_payload(probe, negotiation))
            .await
        {
            Ok(Ok((payload, applied))) => body::bytes_with_encoding(
                StatusCode::OK,
                "text/plain; charset=utf-8",
                payload,
                applied,
                true,
            ),
            Ok(Err(err)) => body::text(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("compressing container logs failed: {err}\n"),
            ),
            Err(err) => body::text(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("log compression task failed: {err}\n"),
            ),
        }
    }
}

fn observe_upgrade(
    state: &SharedState,
    method: &http::Method,
    path: &str,
    request_upgrade: &str,
    response_upgrade: &str,
    protocol: &str,
    status: StatusCode,
) {
    if let Some(observer) = &state.upgrade_observer {
        observer(&ObservedKubeletUpgrade {
            node: state.node_name.clone(),
            method: method.as_str().to_owned(),
            path: path.to_owned(),
            request_upgrade: request_upgrade.to_owned(),
            response_upgrade: response_upgrade.to_owned(),
            protocol: protocol.to_owned(),
            status: status.as_u16(),
        });
    }
}

async fn open_proc_source(
    backend: &Arc<dyn StreamingBackend>,
    target: ContainerRef,
    stream_req: &StreamRequest,
    is_exec: bool,
) -> Result<exec::ProcSource, crate::error::BackendError> {
    if is_exec && stream_req.tty && backend.defers_tty_exec() {
        let prepared = backend.check_exec(&target, stream_req).await?;
        return Ok(deferred_tty_exec(
            Arc::clone(backend),
            target,
            stream_req.clone(),
            prepared,
        ));
    }
    if is_exec {
        backend
            .exec(&target, stream_req)
            .await
            .map(exec::ProcSource::Ready)
    } else {
        backend
            .attach(&target, stream_req)
            .await
            .map(exec::ProcSource::Ready)
    }
}

fn reject_upgrade(
    state: &SharedState,
    method: &http::Method,
    path: &str,
    request_upgrade: &str,
    resp: Response<ResBody>,
) -> Response<ResBody> {
    observe_upgrade(state, method, path, request_upgrade, "", "", resp.status());
    resp
}

async fn handle_exec_or_attach(
    req: Request<Incoming>,
    target: ContainerRef,
    query: &Query,
    is_exec: bool,
    state: Arc<SharedState>,
    mut permit: Option<OwnedSemaphorePermit>,
    conn_permit: Arc<OwnedSemaphorePermit>,
) -> Response<ResBody> {
    let req_method = req.method().clone();
    let req_path = req.uri().path().to_owned();
    let req_upgrade = req
        .headers()
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_owned();
    let stream_req = match route::stream_request(query, is_exec) {
        Ok(r) => r,
        Err(err) => {
            return reject_upgrade(
                &state,
                &req_method,
                &req_path,
                &req_upgrade,
                body::from_route_error(&err),
            );
        }
    };
    let upgrade = match exec::negotiate_upgrade(req.version(), req.method(), req.headers()) {
        Ok(u) => u,
        Err(err) => {
            return reject_upgrade(
                &state,
                &req_method,
                &req_path,
                &req_upgrade,
                exec::upgrade_error_response(&err),
            );
        }
    };
    if !state.websockets_enabled && matches!(upgrade, exec::ExecUpgrade::WebSocket { .. }) {
        return reject_upgrade(
            &state,
            &req_method,
            &req_path,
            &req_upgrade,
            exec::upgrade_error_response(&exec::UpgradeError::bad_request(
                "websockets are not supported by this kubelet",
            )),
        );
    }
    let proxy_kind = if is_exec {
        StreamProxyKind::Exec {
            target: &target,
            req: &stream_req,
        }
    } else {
        StreamProxyKind::Attach {
            target: &target,
            req: &stream_req,
        }
    };
    let req = match run_cri_proxy(
        req,
        proxy_kind,
        &[],
        &req_method,
        &req_path,
        &req_upgrade,
        &state,
        &mut permit,
        &conn_permit,
    )
    .await
    {
        cri_proxy::CriProxyOutcome::Handled(resp) => return resp,
        cri_proxy::CriProxyOutcome::Passthrough(req) => *req,
    };

    // A deferred TTY exec is validated now (HTTP errors stay HTTP errors) but started
    // only after the upgrade, sized to the client's first resize: see
    // `StreamingBackend::defers_tty_exec`.
    let proc_src = match open_proc_source(&state.backend, target, &stream_req, is_exec).await {
        Ok(src) => src,
        Err(err) => {
            return reject_upgrade(
                &state,
                &req_method,
                &req_path,
                &req_upgrade,
                body::from_backend_error(&err),
            );
        }
    };

    let (resp_upgrade, proto) = match &upgrade {
        exec::ExecUpgrade::WebSocket { wire_protocol, .. } => ("websocket", *wire_protocol),
        exec::ExecUpgrade::Spdy { wire_protocol, .. } => ("SPDY/3.1", *wire_protocol),
    };
    let resp = exec::upgrade_response(&upgrade);
    observe_upgrade(
        &state,
        &req_method,
        &req_path,
        &req_upgrade,
        resp_upgrade,
        proto,
        resp.status(),
    );
    let opts = stream_req.options();
    let max_ws = state.limits.max_ws_message;
    let mut shutdown = state.shutdown.clone();
    let on_upgrade = hyper::upgrade::on(req);
    state.tasks.spawn(async move {
        // Hold BOTH the connection permit and stream permit for the full lifetime of the
        // upgraded session so max_connections / max_concurrent_streams remain accurate.
        let _conn_permit = conn_permit;
        let _stream_permit = permit;
        let upgraded = tokio::select! {
            biased;
            _ = shutdown.changed() => return,
            res = on_upgrade => match res {
                Ok(u) => u,
                Err(_) => return,
            },
        };
        let io = TokioIo::new(upgraded);
        drop(exec::serve_upgraded_src(io, upgrade, opts, proc_src, max_ws, shutdown).await);
    });
    resp
}

/// A [`exec::ProcSource::AwaitTtySize`] that starts `req` in `target` through
/// [`StreamingBackend::exec_tty`] with the client's initial terminal size, bound to
/// the container instance `prepared` validated before the upgrade.
fn deferred_tty_exec(
    backend: Arc<dyn StreamingBackend>,
    target: ContainerRef,
    req: StreamRequest,
    prepared: PreparedExec,
) -> exec::ProcSource {
    let start: exec::DeferredExec = Box::new(
        move |size| -> BoxFuture<'static, Result<ProcessIo, BackendError>> {
            Box::pin(async move { backend.exec_tty(&target, &req, prepared, size).await })
        },
    );
    exec::ProcSource::AwaitTtySize(start)
}

async fn handle_port_forward(
    req: Request<Incoming>,
    pod: PodRef,
    query: &Query,
    state: Arc<SharedState>,
    mut permit: Option<OwnedSemaphorePermit>,
    conn_permit: Arc<OwnedSemaphorePermit>,
) -> Response<ResBody> {
    let req_method = req.method().clone();
    let req_path = req.uri().path().to_owned();
    let req_upgrade = req
        .headers()
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_owned();
    let upgrade =
        match portforward::negotiate_upgrade(req.version(), req.method(), req.headers(), query) {
            Ok(u) => u,
            Err(err) => {
                return reject_upgrade(
                    &state,
                    &req_method,
                    &req_path,
                    &req_upgrade,
                    exec::upgrade_error_response(&err),
                );
            }
        };
    if !state.websockets_enabled
        && matches!(
            upgrade,
            portforward::PortForwardUpgrade::WsChannel { .. }
                | portforward::PortForwardUpgrade::WsSpdyTunnel { .. }
        )
    {
        return reject_upgrade(
            &state,
            &req_method,
            &req_path,
            &req_upgrade,
            exec::upgrade_error_response(&exec::UpgradeError::bad_request(
                "websockets are not supported by this kubelet",
            )),
        );
    }
    let (ws_ports, cri_ports) = cri_proxy::port_forward_ports(&upgrade);
    let req = match run_cri_proxy(
        req,
        StreamProxyKind::PortForward {
            pod: &pod,
            ports: &cri_ports,
        },
        &ws_ports,
        &req_method,
        &req_path,
        &req_upgrade,
        &state,
        &mut permit,
        &conn_permit,
    )
    .await
    {
        cri_proxy::CriProxyOutcome::Handled(resp) => return resp,
        cri_proxy::CriProxyOutcome::Passthrough(req) => *req,
    };

    // Resolve and pin the Pod identity AND active sandbox (`PodSandboxId`) BEFORE
    // returning `101 Switching Protocols`, matching upstream
    // `pkg/kubelet/server/server.go:1251-1266` (`getPortForward` -> `GetPortForward`)
    // and `pkg/kubelet/kuberuntime/kuberuntime_sandbox.go:355`.
    let target = match state.dialer.resolve_target(&pod).await {
        Ok(resolved) => resolved,
        Err(err) => {
            return reject_upgrade(
                &state,
                &req_method,
                &req_path,
                &req_upgrade,
                body::from_backend_error(&err),
            );
        }
    };
    let (resp_upgrade, proto) = cri_proxy::port_forward_upgrade_meta(&upgrade);
    let resp = portforward::upgrade_response(&upgrade);
    observe_upgrade(
        &state,
        &req_method,
        &req_path,
        &req_upgrade,
        resp_upgrade,
        proto,
        resp.status(),
    );
    let dialer = Arc::clone(&state.dialer);
    let max_ws = state.limits.max_ws_message;
    let mut shutdown = state.shutdown.clone();
    let on_upgrade = hyper::upgrade::on(req);
    state.tasks.spawn(async move {
        let _conn_permit = conn_permit;
        let _stream_permit = permit;
        let upgraded = tokio::select! {
            biased;
            _ = shutdown.changed() => return,
            res = on_upgrade => match res {
                Ok(u) => u,
                Err(_) => return,
            },
        };
        let io = TokioIo::new(upgraded);
        drop(
            portforward::serve_upgraded_target_with_shutdown(
                io, upgrade, target, dialer, max_ws, shutdown,
            )
            .await,
        );
    });
    resp
}

#[allow(clippy::too_many_arguments)]
async fn run_cri_proxy(
    req: Request<Incoming>,
    kind: StreamProxyKind<'_>,
    ws_ports: &[u16],
    req_method: &http::Method,
    req_path: &str,
    req_upgrade: &str,
    state: &Arc<SharedState>,
    permit: &mut Option<OwnedSemaphorePermit>,
    conn_permit: &Arc<OwnedSemaphorePermit>,
) -> cri_proxy::CriProxyOutcome {
    let (outcome, obs, tunnel) = cri_proxy::try_cri_proxy(
        req,
        kind,
        ws_ports,
        &state.backend,
        &state.shutdown,
        permit,
        conn_permit,
    )
    .await;
    if let Some((resp_upgrade, proto, status)) = obs {
        observe_upgrade(
            state,
            req_method,
            req_path,
            req_upgrade,
            &resp_upgrade,
            &proto,
            status,
        );
    }
    if let Some(tunnel) = tunnel {
        state.tasks.spawn(tunnel);
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A backend whose container `app` restarts (a new ID under the same name)
    /// whenever `current` is changed; it records where TTY execs started.
    struct Restarting {
        current: std::sync::Mutex<String>,
        started_in: std::sync::Mutex<Vec<String>>,
    }

    fn refused<T: Send + 'static>() -> BoxFuture<'static, Result<T, BackendError>> {
        Box::pin(core::future::ready(Err(BackendError::internal("not used"))))
    }

    impl StreamingBackend for Restarting {
        fn exec<'a>(
            &'a self,
            _: &'a ContainerRef,
            _: &'a StreamRequest,
        ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
            refused()
        }

        fn defers_tty_exec(&self) -> bool {
            true
        }

        fn check_exec<'a>(
            &'a self,
            _: &'a ContainerRef,
            _: &'a StreamRequest,
        ) -> BoxFuture<'a, Result<PreparedExec, BackendError>> {
            let id = self.current.lock().expect("current").clone();
            Box::pin(core::future::ready(Ok(PreparedExec::bound(id))))
        }

        fn exec_tty<'a>(
            &'a self,
            _: &'a ContainerRef,
            _: &'a StreamRequest,
            prepared: PreparedExec,
            _: Option<crate::backend::TerminalSize>,
        ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
            let current = self.current.lock().expect("current").clone();
            if prepared.container_id() != Some(current.as_str()) {
                return Box::pin(core::future::ready(Err(BackendError::bad_request(
                    "container restarted after the exec was validated",
                ))));
            }
            self.started_in.lock().expect("started").push(current);
            Box::pin(core::future::ready(Ok(ProcessIo {
                stdio: crate::backend::ProcessStdio::Pipes {
                    stdin: None,
                    stdout: None,
                    stderr: None,
                },
                exit: Box::pin(async { Ok(0) }),
                detach_on_stdin_close: false,
            })))
        }

        fn attach<'a>(
            &'a self,
            _: &'a ContainerRef,
            _: &'a StreamRequest,
        ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
            refused()
        }

        fn dial<'a>(
            &'a self,
            _: &'a PodRef,
            _: u16,
        ) -> BoxFuture<'a, Result<std::os::fd::OwnedFd, BackendError>> {
            refused()
        }

        fn log_target(
            &self,
            _: &ContainerRef,
            _: bool,
        ) -> Result<crate::backend::ConfinedLogTarget, BackendError> {
            Err(BackendError::internal("not used"))
        }
    }

    /// Rule 3: the deferred TTY start carries the container instance
    /// `check_exec` validated before the upgrade (upstream `GetExec` binds the
    /// container ID): a restart between the upgrade and the first resize fails
    /// the start (a `Failure` status, see `exec::tests`) instead of running the
    /// command in the replacement.
    #[tokio::test(flavor = "current_thread")]
    async fn deferred_tty_exec_is_bound_to_the_container_validated_before_the_upgrade() {
        let be = Arc::new(Restarting {
            current: std::sync::Mutex::new("c-0".to_owned()),
            started_in: std::sync::Mutex::new(Vec::new()),
        });
        let cloned = Arc::clone(&be);
        let backend: Arc<dyn StreamingBackend> = cloned;
        let target = ContainerRef {
            pod: PodRef {
                namespace: "default".to_owned(),
                name: "web".to_owned(),
                uid: None,
            },
            container: "app".to_owned(),
        };
        let req = StreamRequest {
            tty: true,
            stdin: true,
            stdout: true,
            ..StreamRequest::default()
        };
        let size = Some(crate::backend::TerminalSize {
            width: 80,
            height: 24,
        });
        let open = |target: ContainerRef| {
            let (backend, req) = (Arc::clone(&backend), req.clone());
            async move {
                match open_proc_source(&backend, target, &req, true).await {
                    Ok(exec::ProcSource::AwaitTtySize(start)) => start,
                    Ok(exec::ProcSource::Ready(_)) => panic!("a TTY exec must be deferred"),
                    Err(e) => panic!("pre-upgrade validation: {e}"),
                }
            }
        };

        let start = open(target.clone()).await;
        *be.current.lock().expect("current") = "c-1".to_owned(); // restarted
        let e = start(size)
            .await
            .expect_err("never runs in the replacement");
        assert!(e.to_string().contains("restarted"), "{e}");
        assert!(be.started_in.lock().expect("started").is_empty());

        let start = open(target).await;
        drop(start(size).await.expect("bound to the current instance"));
        assert_eq!(*be.started_in.lock().expect("started"), ["c-1"]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn task_tracker_abort_before_first_poll_completes_wait() {
        let tracker = Arc::new(TaskTracker::new());
        tracker.spawn(std::future::pending::<()>());
        // Abort immediately WITHOUT yielding so the spawned future is never polled.
        tracker.abort_all();
        tokio::time::timeout(Duration::from_secs(1), tracker.wait())
            .await
            .expect("TaskTracker::wait hung after aborting an unpolled task");
    }

    #[test]
    fn accept_err_backoff_grows_bounded_and_caps_at_max() {
        let mut cur = ACCEPT_ERR_BACKOFF_INITIAL;
        let expected = [
            Duration::from_millis(10),
            Duration::from_millis(20),
            Duration::from_millis(40),
            Duration::from_millis(80),
            Duration::from_millis(160),
            ACCEPT_ERR_BACKOFF_MAX,
            ACCEPT_ERR_BACKOFF_MAX,
        ];
        for want in expected {
            cur = next_accept_err_backoff(cur);
            assert_eq!(cur, want);
        }
    }
}
