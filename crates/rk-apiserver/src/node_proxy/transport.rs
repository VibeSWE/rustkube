//! Upstream connections: bounded dial (TCP + verified TLS), one-shot HTTP/1.1
//! client exchanges with upgrade support, the streaming response body, and
//! the bidirectional upgraded-tunnel splice.

use core::pin::Pin;
use core::task::{Context, Poll};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response};
use http_body::{Body, Frame, SizeHint};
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

/// Upstream request body.
pub(crate) type ReqBody = BoxBody<Bytes, hyper::Error>;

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

    /// Dials `up` and sends one request (upgrades enabled), bounded by the
    /// response-header timeout. The returned guard owns the connection task.
    pub(crate) async fn send(
        &self,
        up: &Upstream,
        req: Request<ReqBody>,
    ) -> ApiResult<(Response<Incoming>, ConnGuard)> {
        let io = Box::pin(self.dial(up)).await?;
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
        let resp = tokio::time::timeout(self.header_timeout, sender.send_request(req))
            .await
            .map_err(|_elapsed| gateway_timeout("response headers"))?
            .map_err(bad_gateway)?;
        Ok((resp, ConnGuard { _cancel: guard }))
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
/// * client EOF → upstream write half shut down (half-close), the upstream
///   → client direction keeps flowing until the upstream finishes;
/// * upstream EOF → client write half shut down and the tunnel ends;
/// * any I/O error, or server shutdown, ends the tunnel at once.
///
/// Dropping both halves closes both sockets: nothing outlives the task.
pub(crate) async fn splice<A, B>(client: A, upstream: B, mut stop: watch::Receiver<Option<Instant>>)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut ur, mut uw) = tokio::io::split(upstream);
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
    tokio::pin!(up, down);
    let mut up_done = false;
    loop {
        tokio::select! {
            r = &mut up, if !up_done => {
                if r.is_err() {
                    break;
                }
                up_done = true;
            }
            _r = &mut down => break,
            () = stopped(&mut stop) => break,
        }
    }
}
