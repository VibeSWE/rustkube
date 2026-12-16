//! Upstream connections: bounded dial (TCP + verified TLS), one-shot HTTP/1.1
//! client exchanges with upgrade support, the streaming response body, and
//! the bidirectional upgraded-tunnel splice.
//!
//! Deadlines:
//!
//! * **dial** — TCP connect + TLS handshake ([`Dialer::dial`]);
//! * **upload idle** — the longest time a request-body upload may make no
//!   progress: neither a body frame read from the client nor a byte written
//!   to the upstream socket ([`UploadMeter`]; bytes the backend *sends*, such
//!   as repeated `100 Continue` heads, are never upload progress). Enforced
//!   by the body itself ([`UploadBody`]: a client that stops sending) **and**
//!   by an independent watchdog in [`Dialer::send`] over the metered upstream
//!   socket ([`Metered`]) — a backend that stops reading leaves hyper blocked
//!   on TCP / TLS backpressure, no longer polling the body, so only the
//!   watchdog can fire then (`504`);
//! * **response header** — starts only once the complete request (the final
//!   body bytes included) has been written **and flushed** to the upstream
//!   socket (a slow, steady upload is not a slow backend; a final frame hyper
//!   took but cannot write is still an upload), or at once for bodiless
//!   requests ([`Dialer::send`]);
//! * **tunnel idle** — an upgraded tunnel with no byte in either direction
//!   for this long is torn down ([`Activity`], [`idle_watchdog`]).

use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use http_body_util::combinators::BoxBody;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rk_api_meta::Status;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Notify, oneshot, watch};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::target::{Host, Upstream, Via, is_global_unicast};
use crate::error::{ApiError, ApiResult};

/// Upstream request-body error.
pub(crate) type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Upstream request body.
pub(crate) type ReqBody = BoxBody<Bytes, BoxError>;

/// Smallest `max_buf_size` hyper accepts.
const MIN_HEAD_BYTES: usize = 8192;

/// `502 Bad Gateway` (upstream unreachable on upgrade / stream paths, TLS
/// verification failure, bad upgrade answer).
#[cold]
#[inline(never)]
pub(crate) fn bad_gateway(msg: impl core::fmt::Display) -> ApiError {
    ApiError::from_status(Status::failure(
        502,
        "BadGateway",
        format!("error dialing backend: {msg}"),
    ))
}

/// Whether the (chain-verified) kubelet serving leaf `der` identifies
/// `node`: a Subject with more than one `CN` is ambiguous and refused; a
/// `system:node:<name>` subject must name exactly `node`; any other leaf
/// (also one without a `CN`) must carry `node` as an exact, non-wildcard DNS
/// SAN (ignoring ASCII case). Fails closed on a missing or unparseable
/// leaf.
///
/// # Errors
/// Why the leaf does not identify `node`.
pub(crate) fn kubelet_leaf_identifies(der: Option<&[u8]>, node: &str) -> Result<(), String> {
    let der = der.ok_or("no peer certificate")?;
    let leaf = rk_authn::parse_certificate(der).map_err(|e| e.to_string())?;
    if leaf.subject_cn_count > 1 {
        return Err(format!(
            "its subject carries {} common names",
            leaf.subject_cn_count
        ));
    }
    if let Some(cn) = leaf.subject_cn.as_deref() {
        if let Some(named) = cn.strip_prefix(rk_authn::csr::NODE_CN_PREFIX) {
            return if named == node {
                Ok(())
            } else {
                Err(format!("it is the certificate of node {named:?}"))
            };
        }
    }
    if leaf
        .dns_names
        .iter()
        .any(|d| rk_authn::is_exact_dns_name(d) && d.eq_ignore_ascii_case(node))
    {
        Ok(())
    } else {
        Err("no system:node subject or exact DNS SAN names it".to_owned())
    }
}

/// `503 ServiceUnavailable` for ordinary (non-upgrade) proxy reachability
/// failures (TCP connect, DNS resolution, dial timeout, mid-exchange I/O),
/// matching upstream `apimachinery/pkg/util/proxy/transport.go:104`:
/// `errors.NewServiceUnavailable(fmt.Sprintf("error trying to reach service: %v", err))`.
/// TLS verification / handshake errors stay `502 BadGateway: error dialing backend`.
#[cold]
#[inline(never)]
pub(crate) fn service_unavailable_reach(err: ApiError) -> ApiError {
    if err.code() != 502 {
        return err;
    }
    let detail = err
        .message()
        .strip_prefix("error dialing backend: ")
        .unwrap_or_else(|| err.message());
    ApiError::unavailable(format!("error trying to reach service: {detail}"))
}

#[cold]
#[inline(never)]
fn service_unavailable_reach_msg(msg: impl core::fmt::Display) -> ApiError {
    ApiError::unavailable(format!("error trying to reach service: {msg}"))
}

#[cold]
#[inline(never)]
fn gateway_timeout(what: &str) -> ApiError {
    ApiError::from_status(Status::failure(
        504,
        "Timeout",
        format!("timed out waiting for the backend {what}"),
    ))
}

/// A plain or TLS upstream stream.
pub(crate) enum Conn {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

/// Keeps an upstream connection task alive; dropping the last shared handle
/// cancels the task (and closes the upstream socket) — each response body (and
/// any HTTP/2 pool entry) owns a handle, while `_permit` remains per-request so
/// concurrency slots are released as soon as the individual response ends.
#[derive(Debug)]
pub(crate) struct ConnGuard {
    _cancel: std::sync::Arc<oneshot::Sender<()>>,
    /// A concurrency slot held for the request's lifetime (aggregated
    /// requests, [`crate::aggregation::AggregationConfig::max_in_flight`]).
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl ConnGuard {
    /// A guard whose drop resolves the receiving half of `cancel` (the
    /// connection task's cancellation signal).
    pub(crate) fn new(cancel: oneshot::Sender<()>) -> Self {
        Self {
            _cancel: std::sync::Arc::new(cancel),
            _permit: None,
        }
    }

    /// Shares the underlying connection lifetime without cloning any
    /// per-request concurrency permit. Used by multiplexed HTTP/2 pooling so
    /// pool eviction never cancels in-flight response streams.
    #[must_use]
    pub(crate) fn share_conn(&self) -> Self {
        Self {
            _cancel: std::sync::Arc::clone(&self._cancel),
            _permit: None,
        }
    }

    /// Also releases `permit` when the request ends.
    #[must_use]
    pub(crate) fn with_permit(mut self, permit: tokio::sync::OwnedSemaphorePermit) -> Self {
        self._permit = Some(permit);
        self
    }
}

/// Streamed upstream response body (`pods/log`, proxied responses).
#[derive(Debug)]
pub struct ProxyBody {
    /// Bytes already read from `inner` (an oversized `text/html` body that
    /// is relayed unmodified), sent first.
    head: Option<Bytes>,
    source: BodySource,
}

/// HTTP/2 can keep a stream alive after its connection driver has been
/// cancelled. Close the receive stream together with its connection permit.
#[derive(Debug)]
struct UpstreamBody {
    inner: Incoming,
    _connection: ConnGuard,
}

#[derive(Debug)]
enum BodySource {
    Unbounded(UpstreamBody),
    Bounded {
        deadline: Instant,
        expired: oneshot::Receiver<()>,
        stream: Arc<std::sync::Mutex<Option<UpstreamBody>>>,
    },
}

impl ProxyBody {
    pub(crate) const fn new(inner: Incoming, guard: ConnGuard) -> Self {
        Self {
            head: None,
            source: BodySource::Unbounded(UpstreamBody {
                inner,
                _connection: guard,
            }),
        }
    }

    /// A stalled downstream may never poll the body. The timer can take
    /// the entire upstream response in that case. Only the body holds a
    /// strong reference while waiting, so an early drop still closes it.
    pub(crate) fn bounded(inner: Incoming, guard: ConnGuard, deadline: Instant) -> Self {
        let stream = Arc::new(std::sync::Mutex::new(Some(UpstreamBody {
            inner,
            _connection: guard,
        })));
        let weak = Arc::downgrade(&stream);
        let (mut alarm, expired) = oneshot::channel();
        tokio::spawn(async move {
            if tokio::time::timeout_at(deadline, alarm.closed())
                .await
                .is_err()
            {
                if let Some(stream) = weak.upgrade() {
                    let held = stream
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take();
                    drop(held);
                }
                let _closed = alarm.send(());
            }
        });
        Self {
            head: None,
            source: BodySource::Bounded {
                deadline,
                expired,
                stream,
            },
        }
    }

    /// Test after polling: if expiry took the stream concurrently, the
    /// response must report a timeout instead of a clean end of stream.
    pub(crate) fn delivery_expired(&mut self, cx: &mut Context<'_>) -> bool {
        match &mut self.source {
            BodySource::Unbounded(_) => false,
            BodySource::Bounded {
                deadline, expired, ..
            } => Instant::now() >= *deadline || Pin::new(expired).poll(cx).is_ready(),
        }
    }

    fn inspect<T>(&self, f: impl FnOnce(&Incoming) -> T) -> Option<T> {
        match &self.source {
            BodySource::Unbounded(body) => Some(f(&body.inner)),
            BodySource::Bounded { stream, .. } => stream
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .map(|body| f(&body.inner)),
        }
    }

    /// `head` (already read from `inner`) followed by the rest of `inner`.
    pub(crate) fn with_head(head: Bytes, inner: Incoming, guard: ConnGuard) -> Self {
        Self {
            head: (!head.is_empty()).then_some(head),
            ..Self::new(inner, guard)
        }
    }
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.get_mut();
        if let Some(head) = this.head.take() {
            return Poll::Ready(Some(Ok(Frame::data(head))));
        }
        match &mut this.source {
            BodySource::Unbounded(body) => Pin::new(&mut body.inner).poll_frame(cx),
            BodySource::Bounded { stream, .. } => {
                let mut slot = stream
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match slot.as_mut() {
                    Some(body) => Pin::new(&mut body.inner).poll_frame(cx),
                    None => Poll::Ready(None),
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        // A timed-out body still owes its downstream an error frame.
        self.head.is_none() && self.inspect(Body::is_end_stream).unwrap_or(false)
    }

    fn size_hint(&self) -> SizeHint {
        let inner = self.inspect(Body::size_hint).unwrap_or_default();
        let Some(head) = &self.head else {
            return inner;
        };
        let extra = u64::try_from(head.len()).unwrap_or(u64::MAX);
        let mut hint = SizeHint::new();
        hint.set_lower(inner.lower().saturating_add(extra));
        if let Some(upper) = inner.upper() {
            hint.set_upper(upper.saturating_add(extra));
        }
        hint
    }
}

/// Live upgraded-tunnel counter (decremented when the splice task ends).
#[derive(Debug, Default)]
pub(crate) struct TunnelCount(AtomicUsize);

impl TunnelCount {
    pub(crate) fn get(&self) -> usize {
        self.0.load(Ordering::Acquire)
    }
}

/// RAII registration of one tunnel task.
pub(crate) struct TunnelGuard(Arc<TunnelCount>);

impl TunnelGuard {
    pub(crate) fn new(c: Arc<TunnelCount>) -> Self {
        c.0.fetch_add(1, Ordering::AcqRel);
        Self(c)
    }
}

impl Drop for TunnelGuard {
    fn drop(&mut self) {
        self.0.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Dials and talks HTTP/1.1 to kubelets and proxy backends.
pub(crate) struct Dialer {
    pub(crate) kubelet: super::tls::KubeletTls,
    pub(crate) backend: Option<TlsConnector>,
    /// `https:` pod / service endpoints (`None`: refused).
    pub(crate) endpoint: Option<TlsConnector>,
    pub(crate) dial_timeout: Duration,
    pub(crate) header_timeout: Duration,
    pub(crate) upload_idle_timeout: Duration,
    pub(crate) max_headers: usize,
    pub(crate) max_head_bytes: usize,
    pub(crate) allow_non_global_unicast: bool,
    pub(crate) allow_host_network_pods: bool,
}

impl Dialer {
    /// Upstream `node/strategy.go:274` (`isProxyableHostname`) and
    /// `pod/strategy.go:608`: validates that a proxy target resolves exclusively
    /// to global-unicast addresses BEFORE `proxyRedirectsforRootPath` (`301`).
    pub(crate) async fn validate_proxyable(&self, up: &Upstream) -> ApiResult<()> {
        if !up.proxyable_only || self.allow_non_global_unicast {
            return Ok(());
        }
        match &up.host {
            Host::Ip(ip) => {
                if !is_global_unicast(*ip) {
                    return Err(ApiError::bad_request("address not allowed"));
                }
                Ok(())
            }
            Host::Name(n) => {
                let addrs: Vec<SocketAddr> = tokio::net::lookup_host((n.as_str(), 0_u16))
                    .await
                    .map_err(|e| ApiError::bad_request(e.to_string()))?
                    .collect();
                if addrs.is_empty() {
                    return Err(ApiError::bad_request("no addresses for hostname"));
                }
                if addrs.iter().any(|a| !is_global_unicast(a.ip())) {
                    return Err(ApiError::bad_request("address not allowed"));
                }
                Ok(())
            }
        }
    }

    async fn resolve(&self, up: &Upstream) -> ApiResult<Vec<SocketAddr>> {
        let port = up.port.dial_port().map_err(bad_gateway)?;
        let addrs: Vec<SocketAddr> = match &up.host {
            Host::Ip(ip) => vec![SocketAddr::new(*ip, port)],
            Host::Name(n) => tokio::net::lookup_host((n.as_str(), port))
                .await
                .map_err(|e| bad_gateway(format_args!("resolving {n:?}: {e}")))?
                .collect(),
        };
        if addrs.is_empty() {
            return Err(bad_gateway("no addresses for hostname"));
        }
        if up.proxyable_only
            && !self.allow_non_global_unicast
            && addrs.iter().any(|a| !is_global_unicast(a.ip()))
        {
            return Err(ApiError::bad_request("address not allowed"));
        }
        Ok(addrs)
    }

    /// TCP connect + (verified) TLS handshake, bounded by the dial timeout.
    async fn dial_with_mode(&self, up: &Upstream, ordinary_proxy: bool) -> ApiResult<Conn> {
        let map_reach = |msg: String| {
            if ordinary_proxy {
                service_unavailable_reach_msg(msg)
            } else {
                bad_gateway(msg)
            }
        };
        let tls = match &up.via {
            Via::Kubelet { node } => Some(self.kubelet.connector_for(node)?),
            Via::Backend { https: false } | Via::Endpoint { https: false } => None,
            Via::Backend { https: true } => Some(self.backend.clone().ok_or_else(|| {
                bad_gateway("https backends require a configured backend CA bundle")
            })?),
            Via::Endpoint { https: true } => Some(self.endpoint.clone().ok_or_else(|| {
                bad_gateway("https pod / service backends require a configured backend CA bundle")
            })?),
        };
        let fut = async {
            let addrs = match self.resolve(up).await {
                Ok(a) => a,
                Err(e) if ordinary_proxy => return Err(service_unavailable_reach(e)),
                Err(e) => return Err(e),
            };
            let mut last = None;
            let mut tcp = None;
            for a in addrs {
                match TcpStream::connect(a).await {
                    Ok(s) => {
                        tcp = Some(s);
                        break;
                    }
                    Err(e) => last = Some(e),
                }
            }
            let tcp = tcp.ok_or_else(|| {
                map_reach(last.map_or_else(|| "connect failed".to_owned(), |e| e.to_string()))
            })?;
            drop(tcp.set_nodelay(true));
            let Some(tls) = tls else {
                return Ok(Conn::Plain(tcp));
            };
            let name = match &up.host {
                Host::Ip(ip) => ServerName::IpAddress((*ip).into()),
                Host::Name(n) => ServerName::try_from(n.clone())
                    .map_err(|e| bad_gateway(format_args!("invalid server name {n:?}: {e}")))?,
            };
            let s = tls.connect(name, tcp).await.map_err(bad_gateway)?;
            if let Via::Kubelet { node } = &up.via {
                // Before any HTTP byte: a genuine kubelet certificate of
                // ANOTHER node (published at this node's address) is refused.
                let leaf = s.get_ref().1.peer_certificates().and_then(<[_]>::first);
                kubelet_leaf_identifies(leaf.map(AsRef::as_ref), node).map_err(|why| {
                    bad_gateway(format_args!(
                        "kubelet serving certificate does not identify node {node:?}: {why}"
                    ))
                })?;
            }
            Ok(Conn::Tls(Box::new(s)))
        };
        tokio::time::timeout(self.dial_timeout, fut)
            .await
            .map_err(|_elapsed| map_reach("dial timeout".to_owned()))?
    }

    /// Dials `up` and sends one request (upgrades enabled); see
    /// [`Dialer::exchange`]. The returned guard owns the connection task.
    pub(crate) async fn send(
        &self,
        up: &Upstream,
        req: Request<ReqBody>,
    ) -> ApiResult<(Response<Incoming>, ConnGuard)> {
        Box::pin(self.send_proxy(up, req, false)).await
    }

    /// Like [`Dialer::send`], mapping ordinary-proxy reachability failures
    /// (resolve, TCP connect, dial timeout, HTTP exchange I/O) to `503
    /// ServiceUnavailable` while preserving `502 BadGateway: error dialing
    /// backend` for TLS verification / handshake failures.
    pub(crate) async fn send_proxy(
        &self,
        up: &Upstream,
        req: Request<ReqBody>,
        ordinary_proxy: bool,
    ) -> ApiResult<(Response<Incoming>, ConnGuard)> {
        let conn = Box::pin(self.dial_with_mode(up, ordinary_proxy)).await?;
        let sent = Box::pin(self.exchange(conn, req)).await;
        if ordinary_proxy {
            sent.map_err(service_unavailable_reach)
        } else {
            sent
        }
    }

    /// Sends one request over the dialed `io` (upgrades enabled). While
    /// uploading, the upload idle timeout bounds every stretch without
    /// upload progress — no body frame read from the client and no byte
    /// written to the upstream socket — independently of whether hyper still
    /// polls the body (`504` when the backend stopped reading); bytes the
    /// backend sends meanwhile (`100 Continue`, …) never count. The
    /// response-header deadline starts only once the final body bytes were
    /// written **and flushed** to `io` ([`UploadMeter::flushed`]; at once for
    /// bodiless requests). The returned guard owns the connection task.
    pub(crate) async fn exchange<T>(
        &self,
        io: T,
        req: Request<ReqBody>,
    ) -> ApiResult<(Response<Incoming>, ConnGuard)>
    where
        T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let meter = UploadMeter::new();
        let io = Metered::new(io, Arc::clone(&meter));
        let mut b = hyper::client::conn::http1::Builder::new();
        b.max_headers(self.max_headers)
            .max_buf_size(self.max_head_bytes.max(MIN_HEAD_BYTES));
        let (mut sender, conn) = b
            .handshake::<_, ReqBody>(TokioIo::new(io))
            .await
            .map_err(bad_gateway)?;
        let (guard, cancel) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let conn = conn.with_upgrades();
            tokio::select! {
                _done = conn => {}
                _cancelled = cancel => {}
            }
        });
        let (parts, body) = req.into_parts();
        let uploaded = body.is_end_stream();
        let body = UploadBody::new(body, self.upload_idle_timeout, Some(Arc::clone(&meter)));
        let fut = sender.send_request(Request::from_parts(parts, BodyExt::boxed(body)));
        tokio::pin!(fut);
        let early = if uploaded {
            None
        } else {
            // The watchdog runs on this task, not hyper's: it fires even while
            // the connection task is parked on a full socket send buffer.
            let stalled = idle_watchdog(&meter.write, self.upload_idle_timeout);
            tokio::select! {
                r = &mut fut => Some(r),
                () = meter.flushed() => None,
                () = stalled => return Err(gateway_timeout("to accept the request body")),
            }
        };
        let resp = match early {
            Some(r) => r,
            None => tokio::time::timeout(self.header_timeout, &mut fut)
                .await
                .map_err(|_elapsed| gateway_timeout("response headers"))?,
        }
        .map_err(bad_gateway)?;
        Ok((resp, ConnGuard::new(guard)))
    }
}

/// Upload progress of one proxied request: the write-progress clock (body
/// frames read from the client, bytes written to the upstream socket —
/// never bytes read from it), whether the body reached its end, and whether
/// the upstream socket has since been flushed (the request is fully on the
/// wire).
#[derive(Debug)]
pub(crate) struct UploadMeter {
    write: Activity,
    body_eof: AtomicBool,
    flushed: AtomicBool,
    notify: Notify,
}

impl UploadMeter {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            write: Activity::at(Instant::now()),
            body_eof: AtomicBool::new(false),
            flushed: AtomicBool::new(false),
            notify: Notify::new(),
        })
    }

    /// Upload progress (a body frame read, or bytes written upstream).
    fn progress(&self) {
        self.write.touch();
    }

    /// The body yielded its final frame (or its end): from now on, the next
    /// completed upstream flush means the whole request is on the wire.
    fn body_ended(&self) {
        self.body_eof.store(true, Ordering::Release);
    }

    /// An upstream `poll_flush` completed: hyper only flushes the socket
    /// once its whole write buffer was written, so after [`Self::body_ended`]
    /// this covers the final body bytes.
    fn on_flush(&self) {
        if self.body_eof.load(Ordering::Acquire) && !self.flushed.swap(true, Ordering::AcqRel) {
            self.notify.notify_one();
        }
    }

    /// Resolves once the complete request was flushed to the upstream
    /// socket.
    pub(crate) async fn flushed(&self) {
        while !self.flushed.load(Ordering::Acquire) {
            self.notify.notified().await;
        }
    }
}

/// A request body that bounds the gap between two client frames by `idle`
/// (a stalled upload fails the request instead of pinning the upstream
/// connection) and reports every frame read and its end to an
/// [`UploadMeter`].
pub(crate) struct UploadBody {
    inner: ReqBody,
    idle: Duration,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
    meter: Option<Arc<UploadMeter>>,
    ended: bool,
}

impl UploadBody {
    pub(crate) fn new(inner: ReqBody, idle: Duration, meter: Option<Arc<UploadMeter>>) -> Self {
        Self {
            inner,
            idle,
            timer: None,
            meter,
            ended: false,
        }
    }

    fn finish(&mut self) {
        self.timer = None;
        self.ended = true;
        if let Some(m) = &self.meter {
            m.body_ended();
        }
    }
}

impl Drop for UploadBody {
    /// Hyper discarding the body (its declared length was written, or the
    /// exchange failed / answered early, which resolves the request on its
    /// own) leaves nothing more to take: the next completed flush ends the
    /// upload.
    fn drop(&mut self) {
        if !self.ended {
            if let Some(m) = &self.meter {
                m.body_ended();
            }
        }
    }
}

#[cold]
#[inline(never)]
fn upload_stalled(idle: Duration) -> BoxError {
    format!("request body upload stalled for more than {idle:?}").into()
}

impl Body for UploadBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(f))) => {
                this.timer = None;
                if let Some(m) = &this.meter {
                    m.progress();
                }
                // The final frame: hyper writes it, then flushes (that flush,
                // not this hand-off, completes the upload).
                if this.inner.is_end_stream() {
                    this.finish();
                }
                Poll::Ready(Some(Ok(f)))
            }
            Poll::Ready(other) => {
                this.finish();
                Poll::Ready(other)
            }
            Poll::Pending => {
                let idle = this.idle;
                let t = this
                    .timer
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(idle)));
                if t.as_mut().poll(cx).is_ready() {
                    this.timer = None;
                    return Poll::Ready(Some(Err(upload_stalled(idle))));
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The upstream socket of a proxied request: only writes that make progress
/// touch the [`UploadMeter`] (reads — response heads, `100 Continue` — never
/// do), and every completed flush is reported to it.
pub(crate) struct Metered<T> {
    inner: T,
    meter: Arc<UploadMeter>,
}

impl<T> Metered<T> {
    pub(crate) const fn new(inner: T, meter: Arc<UploadMeter>) -> Self {
        Self { inner, meter }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Metered<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Metered<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.inner).poll_write(cx, buf);
        if matches!(r, Poll::Ready(Ok(n)) if n > 0) {
            this.meter.progress();
        }
        r
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.inner).poll_flush(cx);
        if matches!(r, Poll::Ready(Ok(()))) {
            this.meter.on_flush();
        }
        r
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Last-traffic clock shared by both directions of one tunnel.
#[derive(Debug)]
pub(crate) struct Activity {
    base: Instant,
    last_ms: AtomicU64,
}

impl Activity {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::at(Instant::now()))
    }

    const fn at(base: Instant) -> Self {
        Self {
            base,
            last_ms: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let ms = u64::try_from(self.base.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.fetch_max(ms, Ordering::Relaxed);
    }

    fn last(&self) -> Instant {
        self.base + Duration::from_millis(self.last_ms.load(Ordering::Relaxed))
    }
}

/// Resolves once `a` saw no traffic for `idle`.
pub(crate) async fn idle_watchdog(a: &Activity, idle: Duration) {
    loop {
        let deadline = a.last() + idle;
        if Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep_until(deadline).await;
    }
}

/// An I/O object whose successful reads (including EOF) and writes touch an
/// [`Activity`] clock.
pub(crate) struct Tracked<T> {
    inner: T,
    activity: Arc<Activity>,
}

impl<T> Tracked<T> {
    pub(crate) const fn new(inner: T, activity: Arc<Activity>) -> Self {
        Self { inner, activity }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Tracked<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(r, Poll::Ready(Ok(()))) {
            this.activity.touch();
        }
        r
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Tracked<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.inner).poll_write(cx, buf);
        if matches!(r, Poll::Ready(Ok(n)) if n > 0) {
            this.activity.touch();
        }
        r
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Resolves once the shared drain deadline is published (or the server is
/// gone).
pub(crate) async fn stopped(stop: &mut watch::Receiver<Option<Instant>>) {
    drop(stop.wait_for(Option::is_some).await);
}

/// Splices an upgraded client connection and an upgraded upstream
/// connection with bounded (`tokio::io::copy`, 8 KiB) buffers:
///
/// * orderly EOF in **either** direction shuts down the opposite write half
///   (half-close) while the remaining direction keeps flowing; the tunnel
///   ends once both directions finished;
/// * any I/O error, server shutdown, or `idle` without a byte in either
///   direction ends the tunnel at once.
///
/// Dropping both halves closes both sockets: nothing outlives the task.
pub(crate) async fn splice<A, B>(
    client: A,
    upstream: B,
    mut stop: watch::Receiver<Option<Instant>>,
    idle: Duration,
) where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let activity = Activity::new();
    let (mut cr, mut cw) = tokio::io::split(Tracked::new(client, Arc::clone(&activity)));
    let (mut ur, mut uw) = tokio::io::split(Tracked::new(upstream, Arc::clone(&activity)));
    let up = async move {
        let r = tokio::io::copy(&mut cr, &mut uw).await;
        drop(uw.shutdown().await);
        r
    };
    let down = async move {
        let r = tokio::io::copy(&mut ur, &mut cw).await;
        drop(cw.shutdown().await);
        r
    };
    let watchdog = idle_watchdog(&activity, idle);
    tokio::pin!(up, down, watchdog);
    let (mut up_done, mut down_done) = (false, false);
    while !(up_done && down_done) {
        tokio::select! {
            r = &mut up, if !up_done => {
                if r.is_err() {
                    break;
                }
                up_done = true;
            }
            r = &mut down, if !down_done => {
                if r.is_err() {
                    break;
                }
                down_done = true;
            }
            () = stopped(&mut stop) => break,
            () = &mut watchdog => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, duplex};

    fn no_stop() -> (
        watch::Sender<Option<Instant>>,
        watch::Receiver<Option<Instant>>,
    ) {
        watch::channel(None)
    }

    /// A kubelet leaf of another node is refused even with a valid chain:
    /// `system:node:<other>` never matches, and a non-node leaf needs the
    /// node's exact (non-wildcard) DNS name.
    #[test]
    fn kubelet_leaf_must_identify_the_dialed_node() {
        let ca = rk_authn::ClusterCa::generate(
            &rk_authn::CaBootstrapConfig::default(),
            &rk_authn::SystemClock,
        )
        .unwrap();
        let leaf = |cn: &str, dns: &[&str]| {
            let dns = dns.iter().map(|d| (*d).to_owned()).collect();
            let spec = rk_authn::LeafCertSpec::server(cn, dns, vec!["10.0.0.1".parse().unwrap()]);
            ca.sign_leaf(&spec, &rk_authn::SystemClock)
                .unwrap()
                .cert_der
        };
        for (cn, dns) in [
            ("system:node:node-a", &[][..]),
            ("system:node:node-a", &["node-b"][..]),
            ("server", &["node-a"][..]),
            ("server", &["NODE-A", "x"][..]),
        ] {
            assert_eq!(
                kubelet_leaf_identifies(Some(leaf(cn, dns).as_slice()), "node-a"),
                Ok(()),
                "{cn} {dns:?}"
            );
        }
        for (cn, dns) in [
            ("system:node:node-b", &["node-a"][..]),
            ("system:node:NODE-A", &[][..]),
            ("server", &[][..]),
            ("server", &["node-b"][..]),
            ("server", &["*"][..]),
            ("node-a", &["*.node-a"][..]),
        ] {
            assert!(
                kubelet_leaf_identifies(Some(leaf(cn, dns).as_slice()), "node-a").is_err(),
                "{cn} {dns:?}"
            );
        }
        assert!(kubelet_leaf_identifies(None, "node-a").is_err());
        assert!(kubelet_leaf_identifies(Some(&b"junk"[..]), "node-a").is_err());

        // Two Subject CNs (an `O` retyped to `CN`; the signature is not
        // checked here), both naming node-a, with node-a's DNS SAN: refused.
        let mut spec = rk_authn::LeafCertSpec::server(
            "system:node:node-a",
            vec!["node-a".to_owned()],
            vec!["10.0.0.1".parse().unwrap()],
        );
        spec.organizations = vec!["system:node:node-a".to_owned()];
        let mut der = ca
            .sign_leaf(&spec, &rk_authn::SystemClock)
            .unwrap()
            .cert_der;
        assert_eq!(
            kubelet_leaf_identifies(Some(der.as_slice()), "node-a"),
            Ok(())
        );
        let subject = rk_authn::parse_certificate(&der).unwrap().subject_der;
        let at = der
            .windows(subject.len())
            .position(|w| w == subject.as_slice())
            .unwrap();
        let o = subject
            .windows(5)
            .position(|w| w == [0x06, 0x03, 0x55, 0x04, 0x0a])
            .unwrap();
        der[at + o + 4] = 0x03;
        assert_eq!(
            rk_authn::parse_certificate(&der).unwrap().subject_cn_count,
            2
        );
        assert!(kubelet_leaf_identifies(Some(der.as_slice()), "node-a").is_err());
    }

    /// Orderly EOF of one side keeps the other direction flowing, in both
    /// orders, and the tunnel ends once both are done.
    #[tokio::test]
    async fn half_close_preserves_the_remaining_direction() {
        for client_first in [true, false] {
            let (client, mut client_peer) = duplex(1024);
            let (upstream, mut upstream_peer) = duplex(1024);
            let (_tx, stop) = no_stop();
            let task = tokio::spawn(splice(client, upstream, stop, Duration::from_secs(30)));
            if client_first {
                client_peer.write_all(b"req").await.unwrap();
                client_peer.shutdown().await.unwrap();
                let mut got = Vec::new();
                upstream_peer.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, b"req");
                // The upstream still answers after the client's half-close.
                upstream_peer.write_all(b"late-answer").await.unwrap();
                upstream_peer.shutdown().await.unwrap();
                let mut got = Vec::new();
                client_peer.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, b"late-answer");
            } else {
                upstream_peer.write_all(b"banner").await.unwrap();
                upstream_peer.shutdown().await.unwrap();
                let mut got = Vec::new();
                client_peer.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, b"banner");
                // The client may still upload after the upstream's half-close.
                client_peer.write_all(b"late-upload").await.unwrap();
                client_peer.shutdown().await.unwrap();
                let mut got = Vec::new();
                upstream_peer.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, b"late-upload");
            }
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    /// A silent tunnel is torn down after the idle deadline; traffic keeps
    /// it alive.
    #[tokio::test]
    async fn idle_tunnels_are_torn_down() {
        let (client, mut client_peer) = duplex(1024);
        let (upstream, mut upstream_peer) = duplex(1024);
        let (_tx, stop) = no_stop();
        let task = tokio::spawn(splice(client, upstream, stop, Duration::from_millis(500)));
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            client_peer.write_all(b"x").await.unwrap();
            let mut b = [0_u8; 1];
            upstream_peer.read_exact(&mut b).await.unwrap();
        }
        assert!(!task.is_finished());
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        // Both sockets were closed by the torn-down tunnel.
        let mut rest = Vec::new();
        assert_eq!(client_peer.read_to_end(&mut rest).await.unwrap(), 0);
    }

    /// A body fed frame by frame from a channel.
    struct ChanBody(tokio::sync::mpsc::Receiver<Bytes>);

    impl Body for ChanBody {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            self.get_mut()
                .0
                .poll_recv(cx)
                .map(|o| o.map(|b| Ok(Frame::data(b))))
        }
    }

    /// The upload body fails a stalled upload, and its end only marks the
    /// body as ended: the upload completes with the next upstream flush.
    #[tokio::test]
    async fn upload_body_bounds_stalls_and_completes_on_the_following_flush() {
        // Stalled upload: no frame for longer than the idle bound.
        let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(1);
        let meter = UploadMeter::new();
        let mut body = UploadBody::new(
            BodyExt::boxed(ChanBody(rx)),
            Duration::from_millis(200),
            Some(Arc::clone(&meter)),
        );
        tx.send(Bytes::from_static(b"a")).await.unwrap();
        let f = body.frame().await.unwrap().unwrap();
        assert_eq!(f.into_data().unwrap(), "a");
        let e = body.frame().await.unwrap().unwrap_err();
        assert!(e.to_string().contains("stalled"), "{e}");
        assert!(!meter.body_eof.load(Ordering::Acquire));

        // Completed upload: the end of the body arms the flush signal; a
        // flush before it never counts.
        let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(1);
        let meter = UploadMeter::new();
        let mut body = UploadBody::new(
            BodyExt::boxed(ChanBody(rx)),
            Duration::from_millis(200),
            Some(Arc::clone(&meter)),
        );
        tx.send(Bytes::from_static(b"b")).await.unwrap();
        drop(tx);
        assert!(body.frame().await.unwrap().is_ok());
        meter.on_flush();
        assert!(!meter.flushed.load(Ordering::Acquire));
        assert!(body.frame().await.is_none());
        assert!(meter.body_eof.load(Ordering::Acquire));
        assert!(!meter.flushed.load(Ordering::Acquire));
        meter.on_flush();
        tokio::time::timeout(Duration::from_secs(1), meter.flushed())
            .await
            .unwrap();
    }

    fn test_dialer(upload_idle: Duration, header: Duration) -> Dialer {
        let ca = rk_authn::ClusterCa::generate(
            &rk_authn::CaBootstrapConfig::default(),
            &rk_authn::SystemClock,
        )
        .unwrap();
        let kubelet =
            crate::node_proxy::tls::kubelet_client(crate::node_proxy::tls::KubeletClientConfig {
                ca: vec![rustls_pki_types::CertificateDer::from(
                    ca.cert_der().to_vec(),
                )],
                ..crate::node_proxy::tls::KubeletClientConfig::default()
            })
            .unwrap();
        Dialer {
            kubelet,
            backend: None,
            endpoint: None,
            dial_timeout: Duration::from_secs(5),
            header_timeout: header,
            upload_idle_timeout: upload_idle,
            max_headers: 100,
            max_head_bytes: 64 * 1024,
            allow_non_global_unicast: true,
            allow_host_network_pods: false,
        }
    }

    /// Reads one request head off `io`, byte by byte (nothing more).
    async fn read_head<T: AsyncRead + Unpin>(io: &mut T) {
        let mut head = Vec::new();
        let mut b = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            assert_eq!(io.read(&mut b).await.unwrap(), 1, "EOF inside the head");
            head.push(b[0]);
        }
    }

    fn upload(body: ReqBody, len: usize) -> Request<ReqBody> {
        Request::builder()
            .method("PUT")
            .uri("/upload")
            .header("host", "backend")
            .header("content-length", len)
            .body(body)
            .unwrap()
    }

    /// P1-4b: the final body frame is handed to hyper at once (one 2 MiB
    /// frame) but the backend stopped reading after the head, so hyper can
    /// never write / flush it: the upload watchdog (200 ms) still answers
    /// `504`, instead of the request already waiting out the much longer
    /// response-header deadline (5 s).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unflushed_final_frame_keeps_the_upload_watchdog_armed() {
        let d = test_dialer(Duration::from_millis(200), Duration::from_secs(5));
        let (io, mut peer) = duplex(64 * 1024);
        let backend = tokio::spawn(async move {
            read_head(&mut peer).await;
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(peer);
        });
        let len = 2 << 20;
        let body = http_body_util::Full::new(Bytes::from(vec![b'x'; len]))
            .map_err(|never: core::convert::Infallible| match never {})
            .boxed();
        let started = Instant::now();
        let e = tokio::time::timeout(Duration::from_secs(10), d.exchange(io, upload(body, len)))
            .await
            .expect("exchange hung")
            .unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(e.code(), 504, "{e:?}");
        assert!(
            format!("{e:?}").contains("to accept the request body"),
            "{e:?}"
        );
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        backend.abort();
    }

    /// P1-4a: a backend that refuses to read the body but keeps sending
    /// `100 Continue` heads makes no upload progress: still a prompt `504`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn backend_chatter_is_not_upload_progress() {
        let d = test_dialer(Duration::from_millis(200), Duration::from_secs(5));
        let (io, mut peer) = duplex(64 * 1024);
        let backend = tokio::spawn(async move {
            read_head(&mut peer).await;
            loop {
                if peer
                    .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        // A steady client upload (64 KiB frames) hyper stops polling once
        // the socket is full.
        let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(1);
        let feeder = tokio::spawn(async move {
            while tx.send(Bytes::from(vec![b'y'; 64 * 1024])).await.is_ok() {}
        });
        let started = Instant::now();
        let e = tokio::time::timeout(
            Duration::from_secs(10),
            d.exchange(io, upload(BodyExt::boxed(ChanBody(rx)), 64 << 20)),
        )
        .await
        .expect("backend chatter kept a stalled upload alive")
        .unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(e.code(), 504, "{e:?}");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        backend.abort();
        feeder.abort();
    }
}
