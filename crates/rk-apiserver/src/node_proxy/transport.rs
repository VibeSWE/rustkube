//! Upstream connections: bounded dial (TCP + verified TLS), one-shot HTTP/1.1
//! client exchanges with upgrade support, the streaming response body, and
//! the bidirectional upgraded-tunnel splice.
//!
//! Deadlines:
//!
//! * **dial** — TCP connect + TLS handshake ([`Dialer::dial`]);
//! * **upload idle** — the longest time a request-body upload may make no
//!   progress: neither a body frame read from the client nor a byte written
//!   to the upstream socket. Enforced by the body itself ([`UploadBody`]: a
//!   client that stops sending) **and** by an independent watchdog in
//!   [`Dialer::send`] over the metered upstream socket — a backend that stops
//!   reading leaves hyper blocked on TCP / TLS backpressure, no longer
//!   polling the body, so only the watchdog can fire then (`504`);
//! * **response header** — starts only once the request body has been fully
//!   uploaded (a slow, steady upload is not a slow backend), or at once for
//!   bodiless requests ([`Dialer::send`]);
//! * **tunnel idle** — an upgraded tunnel with no byte in either direction
//!   for this long is torn down ([`Activity`], [`idle_watchdog`]).

use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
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
use tokio::sync::{oneshot, watch};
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

/// `502 Bad Gateway` (upstream unreachable, TLS verification failure, bad
/// upgrade answer).
#[cold]
#[inline(never)]
pub(crate) fn bad_gateway(msg: impl core::fmt::Display) -> ApiError {
    ApiError::from_status(Status::failure(
        502,
        "BadGateway",
        format!("error dialing backend: {msg}"),
    ))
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

/// Keeps an upstream connection task alive; dropping it cancels the task
/// (and closes the upstream socket) — the response body owns one, so a
/// client disconnect tears the kubelet / backend stream down at once.
#[derive(Debug)]
pub(crate) struct ConnGuard {
    _cancel: oneshot::Sender<()>,
}

/// Streamed upstream response body (`pods/log`, proxied responses).
#[derive(Debug)]
pub struct ProxyBody {
    inner: Incoming,
    _guard: ConnGuard,
}

impl ProxyBody {
    pub(crate) const fn new(inner: Incoming, guard: ConnGuard) -> Self {
        Self {
            inner,
            _guard: guard,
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
        Pin::new(&mut self.get_mut().inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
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
    pub(crate) kubelet: TlsConnector,
    pub(crate) backend: Option<TlsConnector>,
    pub(crate) dial_timeout: Duration,
    pub(crate) header_timeout: Duration,
    pub(crate) upload_idle_timeout: Duration,
    pub(crate) max_headers: usize,
    pub(crate) max_head_bytes: usize,
    pub(crate) allow_non_global_unicast: bool,
}

impl Dialer {
    async fn resolve(&self, up: &Upstream) -> ApiResult<Vec<SocketAddr>> {
        let addrs: Vec<SocketAddr> = match &up.host {
            Host::Ip(ip) => vec![SocketAddr::new(*ip, up.port)],
            Host::Name(n) => tokio::net::lookup_host((n.as_str(), up.port))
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
    pub(crate) async fn dial(&self, up: &Upstream) -> ApiResult<Conn> {
        let tls = match up.via {
            Via::Kubelet => Some(&self.kubelet),
            Via::Backend { https: false } => None,
            Via::Backend { https: true } => Some(self.backend.as_ref().ok_or_else(|| {
                bad_gateway("https backends require a configured backend CA bundle")
            })?),
        };
        let fut = async {
            let addrs = self.resolve(up).await?;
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
                bad_gateway(last.map_or_else(|| "connect failed".to_owned(), |e| e.to_string()))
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
            Ok(Conn::Tls(Box::new(s)))
        };
        tokio::time::timeout(self.dial_timeout, fut)
            .await
            .map_err(|_elapsed| bad_gateway("dial timeout"))?
    }

    /// Dials `up` and sends one request (upgrades enabled). The
    /// response-header deadline starts once the request body is fully
    /// uploaded (at once for bodiless requests). While uploading, the upload
    /// idle timeout bounds every stretch without progress — no body frame
    /// read and no byte written to the upstream socket — independently of
    /// whether hyper still polls the body (`504` when the backend stopped
    /// reading). The returned guard owns the connection task.
    pub(crate) async fn send(
        &self,
        up: &Upstream,
        req: Request<ReqBody>,
    ) -> ApiResult<(Response<Incoming>, ConnGuard)> {
        let conn = Box::pin(self.dial(up)).await?;
        // Every byte written to (or read from) the upstream socket and every
        // body frame read from the client is upload progress.
        let progress = Activity::new();
        let io = Tracked::new(conn, Arc::clone(&progress));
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
        let (done_tx, done_rx) = oneshot::channel::<()>();
        let body = UploadBody::new(
            body,
            self.upload_idle_timeout,
            (!uploaded).then_some(done_tx),
        )
        .with_progress(Arc::clone(&progress));
        let fut = sender.send_request(Request::from_parts(parts, BodyExt::boxed(body)));
        tokio::pin!(fut);
        let early = if uploaded {
            None
        } else {
            // A dropped sender (hyper discarded the body) also ends the upload.
            // The watchdog runs on this task, not hyper's: it fires even while
            // the connection task is parked on a full socket send buffer.
            let stalled = idle_watchdog(&progress, self.upload_idle_timeout);
            tokio::select! {
                r = &mut fut => Some(r),
                _uploaded = done_rx => None,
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
        Ok((resp, ConnGuard { _cancel: guard }))
    }
}

/// A request body that reports when it has been fully uploaded and bounds
/// the gap between two frames by `idle` (a stalled upload fails the
/// request instead of pinning the upstream connection).
pub(crate) struct UploadBody {
    inner: ReqBody,
    idle: Duration,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
    done: Option<oneshot::Sender<()>>,
    progress: Option<Arc<Activity>>,
}

impl UploadBody {
    pub(crate) fn new(inner: ReqBody, idle: Duration, done: Option<oneshot::Sender<()>>) -> Self {
        Self {
            inner,
            idle,
            timer: None,
            done,
            progress: None,
        }
    }

    /// Every frame read touches `a` (upload progress).
    pub(crate) fn with_progress(mut self, a: Arc<Activity>) -> Self {
        self.progress = Some(a);
        self
    }

    fn finish(&mut self) {
        self.timer = None;
        if let Some(d) = self.done.take() {
            let _sent = d.send(());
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
                if let Some(a) = &this.progress {
                    a.touch();
                }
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
                    this.finish();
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

/// Last-traffic clock shared by both directions of one tunnel.
#[derive(Debug)]
pub(crate) struct Activity {
    base: Instant,
    last_ms: AtomicU64,
}

impl Activity {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            base: Instant::now(),
            last_ms: AtomicU64::new(0),
        })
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

    /// The upload body reports completion and fails a stalled upload.
    #[tokio::test]
    async fn upload_body_signals_completion_and_bounds_stalls() {
        // Stalled upload: no frame for longer than the idle bound.
        let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(1);
        let (done_tx, mut done_rx) = oneshot::channel();
        let mut body = UploadBody::new(
            BodyExt::boxed(ChanBody(rx)),
            Duration::from_millis(200),
            Some(done_tx),
        );
        tx.send(Bytes::from_static(b"a")).await.unwrap();
        let f = body.frame().await.unwrap().unwrap();
        assert_eq!(f.into_data().unwrap(), "a");
        assert!(done_rx.try_recv().is_err());
        let e = body.frame().await.unwrap().unwrap_err();
        assert!(e.to_string().contains("stalled"), "{e}");
        assert!(done_rx.try_recv().is_ok());

        // Completed upload: the end of the body signals completion.
        let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(1);
        let (done_tx, mut done_rx) = oneshot::channel();
        let mut body = UploadBody::new(
            BodyExt::boxed(ChanBody(rx)),
            Duration::from_millis(200),
            Some(done_tx),
        );
        tx.send(Bytes::from_static(b"b")).await.unwrap();
        drop(tx);
        assert!(body.frame().await.unwrap().is_ok());
        assert!(body.frame().await.is_none());
        assert!(done_rx.try_recv().is_ok());
    }
}
