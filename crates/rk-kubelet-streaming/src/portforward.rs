//! `/portForward/{ns}/{pod}[/{uid}]`: bidirectional TCP forwarding into the pod's network
//! namespace over:
//! * WebSocket `v5.channel.k8s.io` (with `[255, ch]` CLOSE half-close),
//! * WebSocket `v4.channel.k8s.io` (`PortForwardCodec`, closing cleanly when all backends EOF),
//! * WebSocket `SPDY/3.1+portforward.k8s.io` (`WsTunnel` + SPDY/3.1), and
//! * raw SPDY/3.1 `portforward.k8s.io`.
//!
//! Pod sockets are dialed through the [`NetnsDialer`] seam (implemented by
//! [`crate::scm::ScmBackend`] over `SCM_RIGHTS` fd passing and [`NetnsPathDialer`] over
//! [`crate::scm::dial_in_netns`]).

use std::io;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::header::{CONNECTION, HeaderMap, HeaderName, HeaderValue, UPGRADE};
use http::{Method, Response, StatusCode, Version};
use rk_stream::Role;
use rk_stream::spdy::portforward::{
    PROTOCOL_V1 as SPDY_PF_PROTOCOL, PortForwardPairer, PortForwardStreams,
};
use rk_stream::spdy::session::{Session, SessionConfig};
use rk_stream::ws::channel::{PortForwardCodec, PortForwardMsg};
use rk_stream::ws::frame::{CLOSE_NORMAL, CLOSE_PROTOCOL_ERROR, Message, WsCodec};
use rk_stream::ws::handshake::{PortForwardProtocol, SEC_WEBSOCKET_PROTOCOL};
use rk_stream::ws::tunnel::WsTunnel;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;

use crate::backend::{BoxFuture, PodRef, PortForwardTarget, StreamingBackend};
use crate::body::ResBody;
use crate::error::BackendError;
use crate::exec::{
    UpgradeError, header_contains_token, validate_http11_host, validate_ws_handshake,
};
use crate::route::{self, Query};

const HEADER_STREAM_PROTOCOL: &str = "x-stream-protocol-version";
const HEADER_WS_ACCEPT: &str = "sec-websocket-accept";
const WS_PF_V4_BASE64: &str = "v4.base64.channel.k8s.io";
const SPDY_TUNNEL_PREFIX: &str = "SPDY/3.1+";
const K8S_SUFFIX: &str = ".k8s.io";
const ACCEPTED_SPDY_PF: &[&str] = &[SPDY_PF_PROTOCOL];

const MAX_PENDING_PAIRS: usize = 64;
const MAX_ACTIVE_FORWARDS: usize = 128;
const IO_CHUNK_BYTES: usize = 16 * 1024;
/// Bounded read chunk for SPDY -> pod TCP forwarding so unread bytes of large
/// SPDY `DATA` frames stay accounted in `rk_stream`'s receive window and
/// `max_recv_buffer` until the backend actually drains them.
const SPDY_COPY_BUF_BYTES: usize = 8 * 1024;

/// How long the client may keep sending after the backend finished, before the forward ends
/// (containerd's `sandbox_portforward_linux.go` waits the same second).
const BACKEND_EOF_GRACE: Duration = Duration::from_secs(1);
const WS_OUT_CAP: usize = 64;
const PORT_IN_CAP: usize = 32;
/// Maximum ports forwarded on `v5.channel.k8s.io`: channel `255` is reserved for the v5
/// `CLOSE` control frame (`[255, ch]`), so port index `127` (whose error channel would be
/// `2*127 + 1 = 255`) is disallowed on v5 while `128` remains valid on `v4.channel.k8s.io`.
pub const MAX_WS_V5_PORTS: usize = 127;
/// Maximum queued client->pod bytes per forwarded port before backpressure error.
pub const PORT_IN_MAX_BYTES: usize = 256 * 1024;
/// Maximum queued client->pod bytes shared across all ports in a single session.
pub const SESSION_IN_MAX_BYTES: usize = 2 * 1024 * 1024;

/// Seam for dialing a TCP port *inside* a pod's network namespace.
///
/// The returned [`OwnedFd`] is a connected TCP socket (e.g. received from the runtime
/// helper over `SCM_RIGHTS` via [`crate::scm::ScmBackend`]).
pub trait NetnsDialer: Send + Sync + 'static {
    /// Validate and pin `pod`'s identity before upgrading a `/portForward` session
    /// (upstream `pkg/kubelet/server/server.go:1251-1265`). Defaults to accepting `pod`
    /// unchanged for direct test dialers.
    fn resolve_pod<'a>(&'a self, pod: &'a PodRef) -> BoxFuture<'a, Result<PodRef, BackendError>> {
        let pod = pod.clone();
        Box::pin(async move { Ok(pod) })
    }

    /// Validate and pin both the Pod UID and the active sandbox identity (`PodSandboxId`,
    /// upstream `pkg/kubelet/kuberuntime/kuberuntime_sandbox.go:355`) before upgrading a
    /// `/portForward` session.
    fn resolve_target<'a>(
        &'a self,
        pod: &'a PodRef,
    ) -> BoxFuture<'a, Result<PortForwardTarget, BackendError>> {
        Box::pin(async move {
            let pod = self.resolve_pod(pod).await?;
            Ok(PortForwardTarget {
                pod,
                sandbox_id: None,
            })
        })
    }

    /// Dial `127.0.0.1:port` inside `pod`'s network namespace.
    fn dial<'a>(
        &'a self,
        pod: &'a PodRef,
        port: u16,
    ) -> BoxFuture<'a, Result<OwnedFd, BackendError>>;

    /// Dial `127.0.0.1:port` inside the exact sandbox pinned by `target`.
    fn dial_target<'a>(
        &'a self,
        target: &'a PortForwardTarget,
        port: u16,
    ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
        self.dial(&target.pod, port)
    }
}

/// [`NetnsDialer`] backed by any [`StreamingBackend`].
#[derive(Clone)]
pub struct BackendDialer {
    backend: Arc<dyn StreamingBackend>,
}

impl core::fmt::Debug for BackendDialer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BackendDialer").finish_non_exhaustive()
    }
}

impl BackendDialer {
    /// Wrap a [`StreamingBackend`].
    #[must_use]
    pub fn new(backend: Arc<dyn StreamingBackend>) -> Self {
        Self { backend }
    }
}

impl NetnsDialer for BackendDialer {
    fn resolve_pod<'a>(&'a self, pod: &'a PodRef) -> BoxFuture<'a, Result<PodRef, BackendError>> {
        self.backend.resolve_port_forward_pod(pod)
    }

    fn resolve_target<'a>(
        &'a self,
        pod: &'a PodRef,
    ) -> BoxFuture<'a, Result<PortForwardTarget, BackendError>> {
        self.backend.resolve_port_forward_target(pod)
    }

    fn dial<'a>(
        &'a self,
        pod: &'a PodRef,
        port: u16,
    ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
        self.backend.dial(pod, port)
    }

    fn dial_target<'a>(
        &'a self,
        target: &'a PortForwardTarget,
        port: u16,
    ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
        self.backend.dial_target(target, port)
    }
}

impl NetnsDialer for crate::scm::ScmBackend {
    fn dial<'a>(
        &'a self,
        pod: &'a PodRef,
        port: u16,
    ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
        StreamingBackend::dial(self, pod, port)
    }
}

/// Callback resolving a [`PodRef`] to its Linux network namespace path.
pub type NetnsResolver = Arc<dyn Fn(&PodRef) -> Result<PathBuf, BackendError> + Send + Sync>;

/// Direct [`NetnsDialer`] resolving a pod to a Linux netns path (`/proc/<pid>/ns/net`)
/// and calling [`crate::scm::dial_in_netns`] on a blocking thread.
pub struct NetnsPathDialer {
    resolve: NetnsResolver,
    timeout: Duration,
}

impl core::fmt::Debug for NetnsPathDialer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NetnsPathDialer")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl NetnsPathDialer {
    /// Create a dialer using `resolve` to map a pod to its netns path.
    #[must_use]
    pub fn new(resolve: NetnsResolver, timeout: Duration) -> Self {
        Self { resolve, timeout }
    }
}

impl NetnsDialer for NetnsPathDialer {
    fn dial<'a>(
        &'a self,
        pod: &'a PodRef,
        port: u16,
    ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
        let resolve = Arc::clone(&self.resolve);
        let pod_owned = pod.clone();
        let timeout = self.timeout;
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let netns = resolve(&pod_owned)?;
                crate::scm::dial_in_netns(&netns, port, timeout)
            })
            .await
            .map_err(|e| BackendError::internal(format!("netns dial task failed: {e}")))?
        })
    }
}

/// Negotiated transport for a `/portForward` upgrade request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortForwardUpgrade {
    /// WebSocket channel framing (`""`, `v4.channel.k8s.io`, or
    /// `v4.base64.channel.k8s.io`, upstream CRI
    /// `pkg/streaming/portforward/websocket.go:100`); requires `?port=`.
    WsChannel {
        /// `true` for `v4.base64.channel.k8s.io` (base64 text frames).
        base64: bool,
        /// Whether to echo `Sec-WebSocket-Protocol` (`false` for empty offer).
        echo_protocol: bool,
        /// `Sec-WebSocket-Accept` response header value.
        accept: String,
        /// Requested target ports from `?port=`.
        ports: Vec<u16>,
    },
    /// WebSocket `SPDY/3.1+portforward.k8s.io` (SPDY session tunneled over binary WS;
    /// each SPDY stream carries its own target port).
    WsSpdyTunnel {
        /// `Sec-WebSocket-Accept` response header value.
        accept: String,
    },
    /// Raw SPDY/3.1 (`X-Stream-Protocol-Version: portforward.k8s.io`; each SPDY
    /// stream carries its own target port, upstream CRI `httpstream.go:246`).
    Spdy,
}

/// Optional `?port=` query parser retained for compatibility.
///
/// # Errors
/// A present but malformed / zero / oversized `?port=` list.
pub fn spdy_allowed_ports(query: &Query) -> Result<Vec<u16>, UpgradeError> {
    if query.get("port").is_none() {
        return Ok(Vec::new());
    }
    route::ports(query).map_err(|e| UpgradeError::bad_request(e.to_string()))
}

/// Negotiate a `/portForward` HTTP upgrade request matching upstream
/// `pkg/kubelet/server/server.go:1236-1273`, CRI `portforward/websocket.go:100`,
/// and `k8s.io/streaming/pkg/httpstream/httpstream.go:167-200`.
///
/// # Errors
/// [`UpgradeError`] (`405` if WebSocket upgrade is attempted with non-`GET`,
/// `403` with `X-Accepted-Stream-Protocol-Versions: portforward.k8s.io` for a
/// disjoint SPDY protocol offer, `400` for non-HTTP/1.1, missing/empty `Host`,
/// missing/unsupported headers, invalid `Sec-WebSocket-Key`, or invalid/missing
/// `?port=` on channel WebSockets).
pub fn negotiate_upgrade(
    version: Version,
    method: &Method,
    headers: &HeaderMap,
    query: &Query,
) -> Result<PortForwardUpgrade, UpgradeError> {
    validate_http11_host(version, headers)?;
    if !header_contains_token(headers, &CONNECTION, "upgrade") {
        return Err(UpgradeError::bad_request(
            "missing Connection: Upgrade header",
        ));
    }
    let upgrade = headers
        .get(&UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .ok_or_else(|| UpgradeError::bad_request("missing Upgrade header"))?;

    if upgrade.eq_ignore_ascii_case("websocket") {
        let accept = validate_ws_handshake(version, method, headers)?;

        let offered: Vec<&str> = headers
            .get_all(SEC_WEBSOCKET_PROTOCOL)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .collect();

        // Upstream `server.go:1236-1241`: tunneling protocol (`SPDY/3.1+*.k8s.io`)
        // is negotiated via `TunnelingHandler` -> SPDY `Handshake` (disjoint
        // tunneling protocols produce 403 + `X-Accepted-Stream-Protocol-Versions`).
        let tunnel_protos: Vec<&str> = offered
            .iter()
            .copied()
            .filter(|p| p.starts_with(SPDY_TUNNEL_PREFIX) && p.ends_with(K8S_SUFFIX))
            .filter_map(|p| p.strip_prefix(SPDY_TUNNEL_PREFIX))
            .collect();
        if !tunnel_protos.is_empty() {
            if tunnel_protos.contains(&SPDY_PF_PROTOCOL) {
                return Ok(PortForwardUpgrade::WsSpdyTunnel { accept });
            }
            return Err(UpgradeError::forbidden_protocols(
                ACCEPTED_SPDY_PF,
                format!(
                    "unable to upgrade: unable to negotiate protocol: client supports {tunnel_protos:?}, server accepts {ACCEPTED_SPDY_PF:?}"
                ),
            ));
        }

        // Upstream CRI `portforward/websocket.go:100` accepts `""`,
        // `v4.channel.k8s.io`, and `v4.base64.channel.k8s.io` (NOT v5).
        let (base64, echo_protocol) = if offered.is_empty() {
            (false, false)
        } else {
            offered
                .iter()
                .find_map(|&proto| {
                    if proto == PortForwardProtocol::V4Channel.name() {
                        Some((false, true))
                    } else if proto == WS_PF_V4_BASE64 {
                        Some((true, true))
                    } else {
                        None
                    }
                })
                .ok_or_else(|| {
                    UpgradeError::bad_request(
                        "requested protocol(s) are not supported for portForward",
                    )
                })?
        };
        let ports = route::ports(query).map_err(|e| UpgradeError::bad_request(e.to_string()))?;
        Ok(PortForwardUpgrade::WsChannel {
            base64,
            echo_protocol,
            accept,
            ports,
        })
    } else if upgrade.eq_ignore_ascii_case("spdy/3.1") {
        // Upstream `k8s.io/streaming/pkg/httpstream/httpstream.go:171-197`:
        // missing/empty `X-Stream-Protocol-Version` is 400; a disjoint non-empty
        // offer is 403 with `X-Accepted-Stream-Protocol-Versions: portforward.k8s.io`.
        let mut raw_values = headers.get_all(HEADER_STREAM_PROTOCOL).iter();
        if raw_values.next().is_none() {
            return Err(UpgradeError::bad_request(
                "unable to upgrade: header X-Stream-Protocol-Version does not exist",
            ));
        }
        let client_protocols: Vec<&str> = headers
            .get_all(HEADER_STREAM_PROTOCOL)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .collect();
        if client_protocols.is_empty() {
            return Err(UpgradeError::bad_request(
                "unable to upgrade: header X-Stream-Protocol-Version has no valid protocols",
            ));
        }
        if !client_protocols.contains(&SPDY_PF_PROTOCOL) {
            return Err(UpgradeError::forbidden_protocols(
                ACCEPTED_SPDY_PF,
                format!(
                    "unable to upgrade: unable to negotiate protocol: client supports {client_protocols:?}, server accepts {ACCEPTED_SPDY_PF:?}"
                ),
            ));
        }
        Ok(PortForwardUpgrade::Spdy)
    } else {
        Err(UpgradeError::bad_request(format!(
            "unsupported Upgrade protocol {upgrade:?}"
        )))
    }
}

/// Build the `101 Switching Protocols` response for a negotiated [`PortForwardUpgrade`].
pub(crate) fn upgrade_response(upgrade: &PortForwardUpgrade) -> Response<ResBody> {
    let mut resp = Response::new(ResBody::empty());
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = resp.headers_mut();
    headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    match upgrade {
        PortForwardUpgrade::WsChannel {
            base64,
            echo_protocol,
            accept,
            ..
        } => {
            headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
            if let Ok(v) = HeaderValue::from_str(accept) {
                headers.insert(HeaderName::from_static(HEADER_WS_ACCEPT), v);
            }
            if *echo_protocol {
                let proto = if *base64 {
                    WS_PF_V4_BASE64
                } else {
                    PortForwardProtocol::V4Channel.name()
                };
                headers.insert(
                    HeaderName::from_static("sec-websocket-protocol"),
                    HeaderValue::from_static(proto),
                );
            }
        }
        PortForwardUpgrade::WsSpdyTunnel { accept } => {
            headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
            if let Ok(v) = HeaderValue::from_str(accept) {
                headers.insert(HeaderName::from_static(HEADER_WS_ACCEPT), v);
            }
            headers.insert(
                HeaderName::from_static("sec-websocket-protocol"),
                HeaderValue::from_static(PortForwardProtocol::SpdyTunnel.name()),
            );
        }
        PortForwardUpgrade::Spdy => {
            headers.insert(UPGRADE, HeaderValue::from_static("SPDY/3.1"));
            headers.insert(
                HeaderName::from_static(HEADER_STREAM_PROTOCOL),
                HeaderValue::from_static(SPDY_PF_PROTOCOL),
            );
        }
    }
    resp
}

/// Dispatch an already-upgraded port-forward transport.
///
/// # Errors
/// Transport or protocol errors.
pub async fn serve_upgraded<T>(
    io: T,
    upgrade: PortForwardUpgrade,
    pod: PodRef,
    dialer: Arc<dyn NetnsDialer>,
    max_ws_message: usize,
) -> rk_stream::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (_tx, rx) = watch::channel(false);
    serve_upgraded_with_shutdown(io, upgrade, pod, dialer, max_ws_message, rx).await
}

/// Dispatch an already-upgraded port-forward transport with shutdown propagation.
///
/// # Errors
/// Transport or protocol errors.
pub async fn serve_upgraded_with_shutdown<T>(
    io: T,
    upgrade: PortForwardUpgrade,
    pod: PodRef,
    dialer: Arc<dyn NetnsDialer>,
    max_ws_message: usize,
    shutdown: watch::Receiver<bool>,
) -> rk_stream::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let target = PortForwardTarget {
        pod,
        sandbox_id: None,
    };
    serve_upgraded_target_with_shutdown(io, upgrade, target, dialer, max_ws_message, shutdown).await
}

/// Dispatch an already-upgraded port-forward transport pinned to `target`
/// (Pod UID + `PodSandboxId`, upstream `kuberuntime_sandbox.go:355`).
///
/// # Errors
/// Transport or protocol errors.
pub async fn serve_upgraded_target_with_shutdown<T>(
    io: T,
    upgrade: PortForwardUpgrade,
    target: PortForwardTarget,
    dialer: Arc<dyn NetnsDialer>,
    max_ws_message: usize,
    shutdown: watch::Receiver<bool>,
) -> rk_stream::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match upgrade {
        PortForwardUpgrade::Spdy => {
            serve_spdy_target_allowing(io, target, dialer, Vec::new(), shutdown).await
        }
        PortForwardUpgrade::WsSpdyTunnel { .. } => {
            let tunnel = WsTunnel::new(io, Role::Server, max_ws_message);
            serve_spdy_target_allowing(tunnel, target, dialer, Vec::new(), shutdown).await
        }
        PortForwardUpgrade::WsChannel { base64, ports, .. } => {
            let (mut rd, mut wr) = tokio::io::split(io);
            serve_ws_channel_dyn(
                &mut rd,
                &mut wr,
                target,
                ports,
                base64,
                dialer,
                max_ws_message,
                shutdown,
                PORT_IN_MAX_BYTES,
                SESSION_IN_MAX_BYTES,
            )
            .await
        }
    }
}

/// Serve SPDY/3.1 `portforward.k8s.io` (directly or over [`WsTunnel`]).
///
/// # Errors
/// SPDY session errors.
pub async fn serve_spdy<T>(
    io: T,
    pod: PodRef,
    dialer: Arc<dyn NetnsDialer>,
) -> rk_stream::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (_tx, rx) = watch::channel(false);
    serve_spdy_with_shutdown(io, pod, dialer, rx).await
}

/// Serve SPDY/3.1 `portforward.k8s.io` with graceful shutdown and immediate disconnect
/// cancellation.
///
/// # Errors
/// SPDY session errors.
pub async fn serve_spdy_with_shutdown<T>(
    io: T,
    pod: PodRef,
    dialer: Arc<dyn NetnsDialer>,
    shutdown: watch::Receiver<bool>,
) -> rk_stream::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_spdy_allowing(io, pod, dialer, Vec::new(), shutdown).await
}

/// [`serve_spdy_with_shutdown`] restricted to the `allowed` ports (empty: any port).
///
/// # Errors
/// SPDY session errors.
pub async fn serve_spdy_allowing<T>(
    io: T,
    pod: PodRef,
    dialer: Arc<dyn NetnsDialer>,
    allowed: Vec<u16>,
    shutdown: watch::Receiver<bool>,
) -> rk_stream::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let target = PortForwardTarget {
        pod,
        sandbox_id: None,
    };
    serve_spdy_target_allowing(io, target, dialer, allowed, shutdown).await
}

async fn serve_spdy_target_allowing<T>(
    io: T,
    target: PortForwardTarget,
    dialer: Arc<dyn NetnsDialer>,
    allowed: Vec<u16>,
    mut shutdown: watch::Receiver<bool>,
) -> rk_stream::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if *shutdown.borrow() {
        return Ok(());
    }
    let (session, conn) = Session::new(io, Role::Server, SessionConfig::default());
    let mut conn_fut = Box::pin(conn);
    let session_work = session.clone();
    let mut work_fut = Box::pin(drive_spdy_portforward(
        session_work,
        target,
        dialer,
        allowed,
    ));
    tokio::select! {
        biased;
        _ = shutdown.changed() => {
            session.close();
            Ok(())
        }
        conn_res = &mut conn_fut => {
            conn_res
        }
        () = &mut work_fut => {
            tokio::select! {
                biased;
                _ = shutdown.changed() => Ok(()),
                conn_res = &mut conn_fut => conn_res,
            }
        }
    }
}

async fn drive_spdy_portforward(
    session: Session,
    target: PortForwardTarget,
    dialer: Arc<dyn NetnsDialer>,
    allowed: Vec<u16>,
) {
    let mut pairer = PortForwardPairer::new(MAX_PENDING_PAIRS);
    let permits = Arc::new(Semaphore::new(MAX_ACTIVE_FORWARDS));
    let mut tasks = JoinSet::new();

    while let Some(stream) = session.accept().await {
        while tasks.try_join_next().is_some() {}
        if let Ok(Some(pair)) = pairer.push(stream) {
            if !allowed.is_empty() && !allowed.contains(&pair.port) {
                let msg = format!(
                    "error forwarding port {}: the port is not in the requested ports {allowed:?}",
                    pair.port
                );
                drop(pair.error.send(msg.as_bytes()).await);
                drop(pair.error.close());
                drop(pair.data.close());
                continue;
            }
            let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                let msg = format!(
                    "error creating forwarding stream for port {} -> {}: too many active forwards",
                    pair.port, pair.port
                );
                drop(pair.error.send(msg.as_bytes()).await);
                drop(pair.error.close());
                drop(pair.data.close());
                continue;
            };
            let d = Arc::clone(&dialer);
            let t = target.clone();
            tasks.spawn(async move {
                let _permit = permit;
                forward_spdy_pair(d, t, pair).await;
            });
        }
    }

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    session.close();
}

async fn forward_spdy_pair(
    dialer: Arc<dyn NetnsDialer>,
    target: PortForwardTarget,
    pair: PortForwardStreams,
) {
    let PortForwardStreams {
        port, data, error, ..
    } = pair;
    let tcp = match dialer
        .dial_target(&target, port)
        .await
        .and_then(fd_to_tcp_stream)
    {
        Ok(s) => s,
        Err(e) => {
            let msg = format!(
                "error creating forwarding stream for port {port} -> {port}: {}",
                e.message()
            );
            drop(error.send(msg.as_bytes()).await);
            drop(error.close());
            drop(data.close());
            return;
        }
    };

    forward_spdy_io(port, data, error, tcp).await;
}

async fn forward_spdy_io<B>(
    port: u16,
    data: rk_stream::spdy::session::SpdyStream,
    error: rk_stream::spdy::session::SpdyStream,
    backend: B,
) where
    B: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (mut backend_rd, mut backend_wr) = tokio::io::split(backend);
    forward_spdy_io_dyn(port, data, error, &mut backend_rd, &mut backend_wr).await;
}

async fn forward_spdy_io_dyn(
    port: u16,
    data: rk_stream::spdy::session::SpdyStream,
    error: rk_stream::spdy::session::SpdyStream,
    backend_rd: &mut (dyn AsyncRead + Unpin + Send),
    backend_wr: &mut (dyn AsyncWrite + Unpin + Send),
) {
    let (mut spdy_rd, mut spdy_wr) = tokio::io::split(data);

    let copy_err: Option<CopyError> = {
        let backend_write_closed = AtomicBool::new(false);
        let spdy_to_backend = copy_spdy_to_backend(&mut spdy_rd, backend_wr, &backend_write_closed);
        let backend_to_spdy = copy_backend_to_spdy(backend_rd, &mut spdy_wr);
        tokio::pin!(spdy_to_backend);
        tokio::pin!(backend_to_spdy);
        let mut spdy_to_backend_done = false;

        // Match upstream CRI / containerd `PortForward`:
        // - Client-initiated half-close (`spdy_to_backend` EOF) still waits for
        //   `backend_to_spdy` to finish sending the reply.
        // - When the backend closes its socket without draining a large request
        //   body (e.g. HTTP 200 without reading a multi-MiB POST, upstream
        //   `portforward.go` `issue-74551`), `copy_spdy_to_backend` discards the
        //   rest of the body, so the queued reply is still delivered instead of
        //   being aborted with a spurious `errorStream` failure.
        // - Once the backend finishes writing, the client gets up to
        //   `BACKEND_EOF_GRACE` to finish its own half before `data` ends. kubectl
        //   closes the local connection the moment `data` ends; while the client
        //   is still uploading, that is a TCP reset, which can overtake a reply
        //   the client has not read yet.
        let backend_res = loop {
            tokio::select! {
                res = &mut spdy_to_backend, if !spdy_to_backend_done => {
                    spdy_to_backend_done = true;
                    if let Err(e) = res {
                        break Err((e, false));
                    }
                }
                res = &mut backend_to_spdy => break res,
            }
        };
        let replied = match &backend_res {
            Ok(()) => true,
            Err((e, sent_any)) => *sent_any && is_backend_reset(e),
        };
        let mut client_err = None;
        if replied && !spdy_to_backend_done {
            if let Ok(Err(e)) = tokio::time::timeout(BACKEND_EOF_GRACE, spdy_to_backend).await {
                client_err = Some(e);
            }
        }
        match backend_res {
            Ok(()) => client_err,
            // A reset after the reply, from a backend that no longer takes the
            // request, is how a server that ignores the body closes.
            Err(_) if replied && backend_write_closed.load(Ordering::Relaxed) => client_err,
            Err((e, _)) => Some(e),
        }
    };
    if copy_err.is_none() {
        drop(spdy_wr.shutdown().await);
    }

    if let Some(err) = copy_err {
        if !is_benign_spdy_close(&err) {
            let msg = match err {
                CopyError::Backend(e) | CopyError::Spdy(e) => {
                    format!("error copying port {port}: {e}")
                }
            };
            drop(error.send(msg.as_bytes()).await);
        }
    }
    drop(error.close());
    let data = spdy_rd.unsplit(spdy_wr);
    drop(data.close());
}

/// Copies the client's half of a forward to the backend until the client's FIN. Once the
/// backend no longer accepts data it sets `backend_write_closed` and discards the rest, so
/// the client can finish sending while the backend's reply is delivered.
async fn copy_spdy_to_backend(
    spdy_rd: &mut (dyn AsyncRead + Unpin + Send),
    backend_wr: &mut (dyn AsyncWrite + Unpin + Send),
    backend_write_closed: &AtomicBool,
) -> Result<(), CopyError> {
    let mut buf = vec![0u8; SPDY_COPY_BUF_BYTES];
    loop {
        let n = spdy_rd.read(&mut buf).await.map_err(CopyError::Spdy)?;
        if backend_write_closed.load(Ordering::Relaxed) {
            if n == 0 {
                return Ok(());
            }
            continue;
        }
        let res = if n == 0 {
            match backend_wr.shutdown().await {
                Err(e) if e.kind() == io::ErrorKind::NotConnected => Ok(()),
                res => res,
            }
        } else {
            backend_wr.write_all(buf.get(..n).unwrap_or_default()).await
        };
        if let Err(e) = res.map_err(CopyError::Backend) {
            if !is_backend_write_close(&e) {
                return Err(e);
            }
            backend_write_closed.store(true, Ordering::Relaxed);
        }
        if n == 0 {
            return Ok(());
        }
    }
}

/// Copies the backend's half of a forward to the client until the backend's EOF. The caller
/// ends the `data` stream. An error says whether anything reached the client before it.
async fn copy_backend_to_spdy(
    backend_rd: &mut (dyn AsyncRead + Unpin + Send),
    spdy_wr: &mut (dyn AsyncWrite + Unpin + Send),
) -> Result<(), (CopyError, bool)> {
    let mut buf = vec![0u8; IO_CHUNK_BYTES];
    let mut sent_any = false;
    loop {
        let n = backend_rd
            .read(&mut buf)
            .await
            .map_err(|e| (CopyError::Backend(e), sent_any))?;
        if n == 0 {
            return Ok(());
        }
        spdy_wr
            .write_all(buf.get(..n).unwrap_or_default())
            .await
            .map_err(|e| (CopyError::Spdy(e), sent_any))?;
        sent_any = true;
    }
}

enum CopyError {
    Spdy(io::Error),
    Backend(io::Error),
}

/// Backend write-side error indicating the pod closed its TCP socket while the
/// client was still sending (e.g. an HTTP server replying without reading a
/// large request body). The rest of the request is discarded and the reply is
/// still delivered in full.
fn is_backend_write_close(err: &CopyError) -> bool {
    matches!(
        err,
        CopyError::Backend(io_err)
            if matches!(
                io_err.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            )
    )
}

/// Whether the backend reset its TCP connection.
fn is_backend_reset(err: &CopyError) -> bool {
    matches!(err, CopyError::Backend(e) if e.kind() == io::ErrorKind::ConnectionReset)
}

/// Normal client-side SPDY stream teardown conditions that must not be emitted
/// on the SPDY `error` stream.
///
/// Upstream `client-go/tools/portforward` calls `defer dataStream.Reset()`
/// (`RST_STREAM` with `rst::CANCEL`) at the end of every forwarded TCP
/// connection. Because [`rk_stream::spdy::session::SpdyStream`]'s `AsyncRead` /
/// `AsyncWrite` implementation wraps the typed [`rk_stream::Error`] inside the
/// returned [`io::Error`], we downcast it directly on [`CopyError::Spdy`] while
/// keeping backend TCP socket errors (such as `ECONNRESET` / `EPIPE` from a pod
/// process resetting its socket) distinct in [`CopyError::Backend`] so they are
/// always reported on `errorStream`.
fn is_benign_spdy_close(err: &CopyError) -> bool {
    let CopyError::Spdy(io_err) = err else {
        return false;
    };
    matches!(
        io_err
            .get_ref()
            .and_then(|e| e.downcast_ref::<rk_stream::Error>()),
        Some(
            rk_stream::Error::StreamReset(rk_stream::spdy::frame::rst::CANCEL)
                | rk_stream::Error::StreamClosed
                | rk_stream::Error::ConnectionClosed
                | rk_stream::Error::GoneAway
        )
    )
}

// -----------------------------------------------------------------------------
// Bounded per-port and shared session byte budget for WebSocket port-forward.
// -----------------------------------------------------------------------------

fn atomic_try_add(counter: &AtomicUsize, n: usize, limit: usize) -> bool {
    if n == 0 {
        return true;
    }
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        let Some(next) = cur.checked_add(n).filter(|&v| v <= limit) else {
            return false;
        };
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
}

struct SessionBudget {
    used: AtomicUsize,
    limit: usize,
}

impl SessionBudget {
    const fn new(limit: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            limit,
        }
    }

    fn try_add(&self, n: usize) -> bool {
        atomic_try_add(&self.used, n, self.limit)
    }

    fn sub(&self, n: usize) {
        if n > 0 {
            self.used.fetch_sub(n, Ordering::Release);
        }
    }
}

struct PortBudget {
    used: AtomicUsize,
    limit: usize,
    session: Arc<SessionBudget>,
}

impl PortBudget {
    const fn new(limit: usize, session: Arc<SessionBudget>) -> Self {
        Self {
            used: AtomicUsize::new(0),
            limit,
            session,
        }
    }

    fn try_reserve(self: &Arc<Self>, data: Bytes) -> Option<QueuedBytes> {
        let n = data.len();
        if n > 0 {
            if !atomic_try_add(&self.used, n, self.limit) {
                return None;
            }
            if !self.session.try_add(n) {
                self.used.fetch_sub(n, Ordering::Release);
                return None;
            }
        }
        Some(QueuedBytes {
            data,
            budget: Arc::clone(self),
        })
    }
}

struct QueuedBytes {
    data: Bytes,
    budget: Arc<PortBudget>,
}

impl Drop for QueuedBytes {
    fn drop(&mut self) {
        let n = self.data.len();
        if n > 0 {
            self.budget.used.fetch_sub(n, Ordering::Release);
            self.budget.session.sub(n);
        }
    }
}

struct PortSlot {
    port: u16,
    tx: mpsc::Sender<PortIn>,
    budget: Arc<PortBudget>,
}

enum PortIn {
    Data(QueuedBytes),
}

enum WsOut {
    Data(usize, Bytes),
    Error(usize, Bytes),
    PortDone,
    Pong(Bytes),
    Close(Option<(u16, Bytes)>),
}

enum ReadOutcome {
    /// Client sent a WebSocket Close frame or triggered a protocol error (Close queued to writer).
    CloseQueued(rk_stream::Result<()>),
    /// Transport hit abrupt EOF or I/O error; tear down immediately.
    TransportEnded(rk_stream::Result<()>),
}

/// Serve WebSocket `""` / `v4.channel.k8s.io` / `v4.base64.channel.k8s.io` port-forward.
///
/// # Errors
/// WebSocket framing or transport errors.
pub async fn serve_ws_channel<T>(
    io: T,
    pod: PodRef,
    ports: Vec<u16>,
    base64: bool,
    dialer: Arc<dyn NetnsDialer>,
    max_ws_message: usize,
) -> rk_stream::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (_tx, rx) = watch::channel(false);
    serve_ws_channel_with_shutdown(io, pod, ports, base64, dialer, max_ws_message, rx).await
}

/// Serve WebSocket v4 port-forward with shutdown propagation and immediate
/// disconnect cleanup.
///
/// # Errors
/// WebSocket framing or transport errors.
pub async fn serve_ws_channel_with_shutdown<T>(
    io: T,
    pod: PodRef,
    ports: Vec<u16>,
    base64: bool,
    dialer: Arc<dyn NetnsDialer>,
    max_ws_message: usize,
    shutdown: watch::Receiver<bool>,
) -> rk_stream::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let target = PortForwardTarget {
        pod,
        sandbox_id: None,
    };
    let (mut rd, mut wr) = tokio::io::split(io);
    serve_ws_channel_dyn(
        &mut rd,
        &mut wr,
        target,
        ports,
        base64,
        dialer,
        max_ws_message,
        shutdown,
        PORT_IN_MAX_BYTES,
        SESSION_IN_MAX_BYTES,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve_ws_channel_dyn(
    rd: &mut (dyn AsyncRead + Unpin + Send),
    wr: &mut (dyn AsyncWrite + Unpin + Send),
    target: PortForwardTarget,
    ports: Vec<u16>,
    base64: bool,
    dialer: Arc<dyn NetnsDialer>,
    max_ws_message: usize,
    mut shutdown: watch::Receiver<bool>,
    port_in_max_bytes: usize,
    session_in_max_bytes: usize,
) -> rk_stream::Result<()> {
    if *shutdown.borrow() {
        return Ok(());
    }
    let port_count = ports.len();
    let codec_out = PortForwardCodec::new(Role::Server, ports.clone())?;
    let codec_in = PortForwardCodec::new(Role::Server, ports.clone())?;
    let (out_tx, out_rx) = mpsc::channel::<WsOut>(WS_OUT_CAP);
    let session_budget = Arc::new(SessionBudget::new(session_in_max_bytes));

    let mut in_senders: Vec<Option<PortSlot>> = Vec::with_capacity(port_count);
    let mut port_tasks = JoinSet::new();
    for (idx, &port) in ports.iter().enumerate() {
        let (ptx, prx) = mpsc::channel::<PortIn>(PORT_IN_CAP);
        let budget = Arc::new(PortBudget::new(
            port_in_max_bytes,
            Arc::clone(&session_budget),
        ));
        in_senders.push(Some(PortSlot {
            port,
            tx: ptx,
            budget,
        }));
        let d = Arc::clone(&dialer);
        let t = target.clone();
        let otx = out_tx.clone();
        port_tasks.spawn(async move {
            run_ws_port_forward(idx, port, d, t, prx, otx).await;
        });
    }

    let mut reader = Box::pin(ws_pf_read_loop(
        rd,
        codec_in,
        base64,
        in_senders,
        out_tx,
        max_ws_message,
    ));
    let mut writer = Box::pin(ws_pf_write_loop(
        wr,
        codec_out,
        ports,
        base64,
        port_count,
        out_rx,
        max_ws_message,
    ));

    let result = tokio::select! {
        biased;
        _ = shutdown.changed() => Ok(()),
        w_res = &mut writer => {
            // Writer finished (e.g. all ports finished cleanly and Close(1000) was flushed,
            // or write error): abort remaining tasks and return immediately.
            w_res
        }
        r_out = &mut reader => {
            // Client closed or disconnected: stop all backend port forward tasks immediately.
            port_tasks.abort_all();
            match r_out {
                ReadOutcome::CloseQueued(r_res) => {
                    // Let writer flush the queued Close frame (bounded).
                    let w_res = tokio::select! {
                        biased;
                        _ = shutdown.changed() => Ok(()),
                        res = tokio::time::timeout(Duration::from_secs(1), &mut writer) => {
                            res.unwrap_or(Ok(()))
                        }
                    };
                    r_res.and(w_res)
                }
                ReadOutcome::TransportEnded(r_res) => r_res,
            }
        }
    };

    port_tasks.abort_all();
    while port_tasks.join_next().await.is_some() {}
    result
}

async fn run_ws_port_forward(
    idx: usize,
    port: u16,
    dialer: Arc<dyn NetnsDialer>,
    target: PortForwardTarget,
    mut in_rx: mpsc::Receiver<PortIn>,
    out_tx: mpsc::Sender<WsOut>,
) {
    let tcp = match dialer
        .dial_target(&target, port)
        .await
        .and_then(fd_to_tcp_stream)
    {
        Ok(s) => s,
        Err(e) => {
            let msg = format!(
                "error creating forwarding stream for port {port} -> {port}: {}",
                e.message()
            );
            drop(out_tx.send(WsOut::Error(idx, Bytes::from(msg))).await);
            drop(out_tx.send(WsOut::PortDone).await);
            return;
        }
    };

    let (mut tcp_r, mut tcp_w) = tcp.into_split();
    let out_tx_w = out_tx.clone();
    let c2p = async move {
        while let Some(msg) = in_rx.recv().await {
            match msg {
                PortIn::Data(queued) => {
                    if let Err(e) = tcp_w.write_all(&queued.data).await {
                        let msg = format!("error writing to pod port {port}: {e}");
                        drop(out_tx_w.send(WsOut::Error(idx, Bytes::from(msg))).await);
                        break;
                    }
                }
            }
        }
        drop(tcp_w.shutdown().await);
    };
    let out_tx_r = out_tx.clone();
    let p2c = async move {
        let mut buf = vec![0u8; IO_CHUNK_BYTES];
        loop {
            match tcp_r.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let slice = buf.get(..n).unwrap_or_default();
                    if out_tx_r
                        .send(WsOut::Data(idx, Bytes::copy_from_slice(slice)))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(e) => {
                    let msg = format!("error reading from pod port {port}: {e}");
                    drop(out_tx_r.send(WsOut::Error(idx, Bytes::from(msg))).await);
                    break;
                }
            }
        }
    };

    // WebSocket v4 lacks per-channel CLOSE frames: once the pod backend finishes
    // writing and closes its side (p2c EOF), finish this port so the WebSocket
    // closes cleanly once all forwarded ports complete.
    tokio::pin!(c2p);
    tokio::pin!(p2c);
    let mut c2p_open = true;
    loop {
        tokio::select! {
            () = &mut p2c => break,
            () = &mut c2p, if c2p_open => {
                c2p_open = false;
            }
        }
    }
    drop(out_tx.send(WsOut::PortDone).await);
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        let c = |shift: u32| {
            let idx = usize::try_from((n >> shift) & 0x3f).unwrap_or(0);
            char::from(B64_TABLE.get(idx).copied().unwrap_or(b'A'))
        };
        out.push(c(18));
        out.push(c(12));
        out.push(if chunk.len() > 1 { c(6) } else { '=' });
        out.push(if chunk.len() > 2 { c(0) } else { '=' });
    }
    out
}

fn b64_decode(input: &[u8]) -> Option<Vec<u8>> {
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    if !input.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((input.len() / 4) * 3);
    for chunk in input.chunks_exact(4) {
        let a = val(*chunk.first()?)?;
        let b = val(*chunk.get(1)?)?;
        let c_raw = *chunk.get(2)?;
        let d_raw = *chunk.get(3)?;
        out.push((a << 2) | (b >> 4));
        if c_raw != b'=' {
            let c = val(c_raw)?;
            out.push((b << 4) | (c >> 2));
            if d_raw != b'=' {
                let d = val(d_raw)?;
                out.push((c << 6) | d);
            }
        } else if d_raw != b'=' {
            return None;
        }
    }
    Some(out)
}

fn decode_base64_pf_frame(raw: &[u8]) -> Option<Bytes> {
    let (&ch_byte, rest) = raw.split_first()?;
    let ch = ch_byte.checked_sub(b'0')?;
    let decoded = b64_decode(rest)?;
    let mut out = Vec::with_capacity(1 + decoded.len());
    out.push(ch);
    out.extend_from_slice(&decoded);
    Some(Bytes::from(out))
}

fn encode_base64_pf_frame(ws: &mut WsCodec, ch: u8, data: &[u8], out: &mut BytesMut) {
    let b64 = b64_encode(data);
    let mut text = String::with_capacity(2 + b64.len());
    if let Some(c) = char::from_u32(u32::from(b'0') + u32::from(ch)) {
        text.push(c);
    } else {
        return;
    }
    text.push_str(&b64);
    ws.encode(&Message::Text(Bytes::from(text)), out);
}

const PF_INIT_BUF_CAPACITY: usize = 8 * 1024;
const PF_MAX_IDLE_BUF_CAPACITY: usize = 64 * 1024;

fn shrink_if_oversized(buf: &mut BytesMut) {
    if buf.is_empty() && buf.capacity() > PF_MAX_IDLE_BUF_CAPACITY {
        *buf = BytesMut::with_capacity(PF_INIT_BUF_CAPACITY);
    }
}

async fn ws_pf_read_loop(
    rd: &mut (dyn AsyncRead + Unpin + Send),
    mut codec: PortForwardCodec,
    base64: bool,
    mut senders: Vec<Option<PortSlot>>,
    out_tx: mpsc::Sender<WsOut>,
    max_ws_message: usize,
) -> ReadOutcome {
    let mut ws = WsCodec::new(Role::Server, max_ws_message);
    let mut buf = BytesMut::with_capacity(PF_INIT_BUF_CAPACITY);
    loop {
        let msg = match ws.decode(&mut buf) {
            Ok(Some(m)) => m,
            Ok(None) => {
                shrink_if_oversized(&mut buf);
                match rd.read_buf(&mut buf).await {
                    Ok(0) => return ReadOutcome::TransportEnded(Ok(())),
                    Ok(_) => continue,
                    Err(err) => return ReadOutcome::TransportEnded(Err(err.into())),
                }
            }
            Err(err) => {
                drop(
                    out_tx
                        .send(WsOut::Close(Some((CLOSE_PROTOCOL_ERROR, Bytes::new()))))
                        .await,
                );
                return ReadOutcome::CloseQueued(Err(err));
            }
        };
        let frame_bytes = match msg {
            Message::Binary(payload) => {
                if base64 {
                    match decode_base64_pf_frame(&payload) {
                        Some(f) => Some(f),
                        None => {
                            drop(
                                out_tx
                                    .send(WsOut::Close(Some((CLOSE_PROTOCOL_ERROR, Bytes::new()))))
                                    .await,
                            );
                            return ReadOutcome::CloseQueued(Err(rk_stream::Error::Protocol(
                                "invalid base64 portForward frame",
                            )));
                        }
                    }
                } else {
                    Some(payload)
                }
            }
            Message::Text(payload) if base64 => match decode_base64_pf_frame(&payload) {
                Some(f) => Some(f),
                None => {
                    drop(
                        out_tx
                            .send(WsOut::Close(Some((CLOSE_PROTOCOL_ERROR, Bytes::new()))))
                            .await,
                    );
                    return ReadOutcome::CloseQueued(Err(rk_stream::Error::Protocol(
                        "invalid base64 portForward frame",
                    )));
                }
            },
            Message::Text(_) => {
                drop(
                    out_tx
                        .send(WsOut::Close(Some((CLOSE_PROTOCOL_ERROR, Bytes::new()))))
                        .await,
                );
                return ReadOutcome::CloseQueued(Err(rk_stream::Error::Protocol(
                    "text message on binary portForward protocol",
                )));
            }
            Message::Ping(d) => {
                drop(out_tx.send(WsOut::Pong(d)).await);
                None
            }
            Message::Pong(_) => None,
            Message::Close(reason) => {
                let echo = reason.map(|(code, _)| (code, Bytes::new()));
                drop(out_tx.send(WsOut::Close(echo)).await);
                return ReadOutcome::CloseQueued(Ok(()));
            }
        };
        if let Some(payload) = frame_bytes {
            match codec.decode(payload) {
                Ok(Some(PortForwardMsg::Data { index, payload })) => {
                    if let Some(slot) = senders.get_mut(index) {
                        if let Some(entry) = slot.as_ref() {
                            let port = entry.port;
                            let overflow = match entry.budget.try_reserve(payload) {
                                Some(queued) => match entry.tx.try_send(PortIn::Data(queued)) {
                                    Ok(()) => false,
                                    Err(mpsc::error::TrySendError::Full(_)) => true,
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        *slot = None;
                                        false
                                    }
                                },
                                None => true,
                            };
                            if overflow {
                                *slot = None;
                                let msg = format!(
                                    "error forwarding port {port}: send queue backpressure limit exceeded"
                                );
                                drop(out_tx.send(WsOut::Error(index, Bytes::from(msg))).await);
                            }
                        }
                    }
                }
                Ok(Some(PortForwardMsg::Error { .. }) | None) => {}
                Err(err) => {
                    drop(
                        out_tx
                            .send(WsOut::Close(Some((CLOSE_PROTOCOL_ERROR, Bytes::new()))))
                            .await,
                    );
                    return ReadOutcome::CloseQueued(Err(err));
                }
            }
        }
    }
}

async fn ws_pf_write_loop(
    wr: &mut (dyn AsyncWrite + Unpin + Send),
    mut codec: PortForwardCodec,
    ports: Vec<u16>,
    base64: bool,
    mut open_ports: usize,
    mut out_rx: mpsc::Receiver<WsOut>,
    max_ws_message: usize,
) -> rk_stream::Result<()> {
    let mut ws = WsCodec::new(Role::Server, max_ws_message);
    let mut wbuf = BytesMut::with_capacity(PF_INIT_BUF_CAPACITY);

    // Announce all 2*N channels up front with 2-byte LE port prefixes.
    if base64 {
        for (idx, &port) in ports.iter().enumerate() {
            let le = port.to_le_bytes();
            if let (Ok(data_ch), Ok(err_ch)) = (u8::try_from(idx * 2), u8::try_from(idx * 2 + 1)) {
                encode_base64_pf_frame(&mut ws, data_ch, &le, &mut wbuf);
                encode_base64_pf_frame(&mut ws, err_ch, &le, &mut wbuf);
            }
        }
    } else {
        codec.encode_initial(&mut ws, &mut wbuf);
    }
    if !wbuf.is_empty() {
        wr.write_all(&wbuf).await?;
        wr.flush().await?;
        wbuf.clear();
        shrink_if_oversized(&mut wbuf);
    }

    while let Some(msg) = out_rx.recv().await {
        match msg {
            WsOut::Data(idx, bytes) => {
                if base64 {
                    if let Ok(ch) = u8::try_from(idx.saturating_mul(2)) {
                        encode_base64_pf_frame(&mut ws, ch, &bytes, &mut wbuf);
                    }
                } else {
                    drop(codec.encode_data(idx, &bytes, &mut ws, &mut wbuf));
                }
            }
            WsOut::Error(idx, bytes) => {
                if base64 {
                    if let Ok(ch) = u8::try_from(idx.saturating_mul(2).saturating_add(1)) {
                        encode_base64_pf_frame(&mut ws, ch, &bytes, &mut wbuf);
                    }
                } else {
                    drop(codec.encode_error(idx, &bytes, &mut ws, &mut wbuf));
                }
            }
            WsOut::PortDone => {
                open_ports = open_ports.saturating_sub(1);
                if open_ports == 0 {
                    ws.encode(
                        &Message::Close(Some((CLOSE_NORMAL, Bytes::new()))),
                        &mut wbuf,
                    );
                    wr.write_all(&wbuf).await?;
                    wr.flush().await?;
                    drop(wr.shutdown().await);
                    return Ok(());
                }
            }
            WsOut::Pong(d) => {
                ws.encode(&Message::Pong(d), &mut wbuf);
            }
            WsOut::Close(reason) => {
                ws.encode(&Message::Close(reason), &mut wbuf);
                wr.write_all(&wbuf).await?;
                wr.flush().await?;
                drop(wr.shutdown().await);
                return Ok(());
            }
        }
        if !wbuf.is_empty() {
            wr.write_all(&wbuf).await?;
            wr.flush().await?;
            wbuf.clear();
            shrink_if_oversized(&mut wbuf);
        }
    }
    ws.encode(
        &Message::Close(Some((CLOSE_NORMAL, Bytes::new()))),
        &mut wbuf,
    );
    wr.write_all(&wbuf).await?;
    wr.flush().await?;
    drop(wr.shutdown().await);
    Ok(())
}

fn fd_to_tcp_stream(fd: OwnedFd) -> Result<TcpStream, BackendError> {
    let std_stream = std::net::TcpStream::from(fd);
    drop(std_stream.set_nodelay(true));
    std_stream.set_nonblocking(true)?;
    TcpStream::from_std(std_stream).map_err(|e: io::Error| BackendError::from(e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn portforward_upgrade_negotiation() {
        let mut h = HeaderMap::new();
        h.insert(
            http::header::HOST,
            HeaderValue::from_static("localhost:10250"),
        );
        h.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
        h.insert(UPGRADE, HeaderValue::from_static("websocket"));
        h.insert(
            HeaderName::from_static("sec-websocket-version"),
            HeaderValue::from_static("13"),
        );
        h.insert(
            HeaderName::from_static("sec-websocket-key"),
            HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="),
        );
        h.insert(
            HeaderName::from_static("sec-websocket-protocol"),
            HeaderValue::from_static("v5.channel.k8s.io, v4.channel.k8s.io"),
        );
        let q = Query::parse("port=80&port=8080").unwrap();
        // `v5.channel.k8s.io` is skipped; `v4.channel.k8s.io` is negotiated.
        let up = negotiate_upgrade(Version::HTTP_11, &Method::GET, &h, &q).unwrap();
        assert_eq!(
            up,
            PortForwardUpgrade::WsChannel {
                base64: false,
                echo_protocol: true,
                accept: "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=".into(),
                ports: vec![80, 8080],
            }
        );

        // `v5.channel.k8s.io` alone is rejected (CRI `websocket.go:100`).
        let mut h_v5_only = h.clone();
        h_v5_only.insert(
            HeaderName::from_static("sec-websocket-protocol"),
            HeaderValue::from_static("v5.channel.k8s.io"),
        );
        assert_eq!(
            negotiate_upgrade(Version::HTTP_11, &Method::GET, &h_v5_only, &q)
                .unwrap_err()
                .status,
            StatusCode::BAD_REQUEST
        );

        // `v4.base64.channel.k8s.io` and empty subprotocol are both accepted.
        let mut h_b64 = h.clone();
        h_b64.insert(
            HeaderName::from_static("sec-websocket-protocol"),
            HeaderValue::from_static("v4.base64.channel.k8s.io"),
        );
        assert_eq!(
            negotiate_upgrade(Version::HTTP_11, &Method::GET, &h_b64, &q).unwrap(),
            PortForwardUpgrade::WsChannel {
                base64: true,
                echo_protocol: true,
                accept: "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=".into(),
                ports: vec![80, 8080],
            }
        );
        let mut h_empty = h.clone();
        h_empty.remove("sec-websocket-protocol");
        assert_eq!(
            negotiate_upgrade(Version::HTTP_11, &Method::GET, &h_empty, &q).unwrap(),
            PortForwardUpgrade::WsChannel {
                base64: false,
                echo_protocol: false,
                accept: "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=".into(),
                ports: vec![80, 8080],
            }
        );

        // HTTP/1.0 and missing Host rejected with 400.
        assert_eq!(
            negotiate_upgrade(Version::HTTP_10, &Method::GET, &h, &q)
                .unwrap_err()
                .status,
            StatusCode::BAD_REQUEST
        );
        let mut no_host = h.clone();
        no_host.remove(http::header::HOST);
        assert_eq!(
            negotiate_upgrade(Version::HTTP_11, &Method::GET, &no_host, &q)
                .unwrap_err()
                .status,
            StatusCode::BAD_REQUEST
        );

        // POST with Upgrade: websocket rejected with 405.
        assert_eq!(
            negotiate_upgrade(Version::HTTP_11, &Method::POST, &h, &q)
                .unwrap_err()
                .status,
            StatusCode::METHOD_NOT_ALLOWED
        );

        // Missing ?port= fails for v4 WebSocket portforward.
        assert!(negotiate_upgrade(Version::HTTP_11, &Method::GET, &h, &Query::default()).is_err());
        // Legacy `ports=` is rejected.
        assert!(
            negotiate_upgrade(
                Version::HTTP_11,
                &Method::GET,
                &h,
                &Query::parse("ports=80").unwrap()
            )
            .is_err()
        );

        // v4 allows up to 128 ports.
        let q128 = Query::parse(&format!(
            "port={}",
            (1..=128)
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(",")
        ))
        .unwrap();
        let mut h_v4 = h.clone();
        h_v4.insert(
            HeaderName::from_static("sec-websocket-protocol"),
            HeaderValue::from_static("v4.channel.k8s.io"),
        );
        let up128_v4 = negotiate_upgrade(Version::HTTP_11, &Method::GET, &h_v4, &q128).unwrap();
        assert!(matches!(
            up128_v4,
            PortForwardUpgrade::WsChannel { base64: false, ref ports, .. } if ports.len() == 128
        ));

        // SPDY tunnel does not require ?port= and ignores query ?port= (ports come from SPDY streams).
        h.insert(
            HeaderName::from_static("sec-websocket-protocol"),
            HeaderValue::from_static("SPDY/3.1+portforward.k8s.io"),
        );
        assert!(matches!(
            negotiate_upgrade(Version::HTTP_11, &Method::GET, &h, &Query::default()).unwrap(),
            PortForwardUpgrade::WsSpdyTunnel { .. }
        ));
        assert!(matches!(
            negotiate_upgrade(
                Version::HTTP_11,
                &Method::GET,
                &h,
                &Query::parse("port=80,443").unwrap()
            )
            .unwrap(),
            PortForwardUpgrade::WsSpdyTunnel { .. }
        ));
    }

    #[test]
    fn portforward_spdy_upgrade_requires_http11_and_single_non_empty_host() {
        // Raw SPDY/3.1 requires HTTP/1.1 and a single non-empty Host header.
        let mut spdy = HeaderMap::new();
        spdy.insert(
            http::header::HOST,
            HeaderValue::from_static("localhost:10250"),
        );
        spdy.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
        spdy.insert(UPGRADE, HeaderValue::from_static("SPDY/3.1"));
        spdy.insert(
            HeaderName::from_static(HEADER_STREAM_PROTOCOL),
            HeaderValue::from_static("portforward.k8s.io"),
        );
        assert_eq!(
            negotiate_upgrade(Version::HTTP_11, &Method::POST, &spdy, &Query::default()).unwrap(),
            PortForwardUpgrade::Spdy
        );
        assert_eq!(
            negotiate_upgrade(
                Version::HTTP_11,
                &Method::POST,
                &spdy,
                &Query::parse("port=8080").unwrap()
            )
            .unwrap(),
            PortForwardUpgrade::Spdy
        );
        // Disjoint SPDY protocol offer returns 403 and advertises accepted versions
        // (`httpstream.go:189-197`).
        let mut disjoint = spdy.clone();
        disjoint.insert(
            HeaderName::from_static(HEADER_STREAM_PROTOCOL),
            HeaderValue::from_static("v4.channel.k8s.io"),
        );
        let err = negotiate_upgrade(
            Version::HTTP_11,
            &Method::POST,
            &disjoint,
            &Query::default(),
        )
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        assert_eq!(err.accepted_protocols, &["portforward.k8s.io"]);
        assert_eq!(
            negotiate_upgrade(Version::HTTP_10, &Method::POST, &spdy, &Query::default())
                .unwrap_err()
                .status,
            StatusCode::BAD_REQUEST
        );
        let mut spdy_no_host = spdy.clone();
        spdy_no_host.remove(http::header::HOST);
        assert_eq!(
            negotiate_upgrade(
                Version::HTTP_11,
                &Method::POST,
                &spdy_no_host,
                &Query::default()
            )
            .unwrap_err()
            .status,
            StatusCode::BAD_REQUEST
        );
        spdy_no_host.insert(http::header::HOST, HeaderValue::from_static("  "));
        assert_eq!(
            negotiate_upgrade(
                Version::HTTP_11,
                &Method::POST,
                &spdy_no_host,
                &Query::default()
            )
            .unwrap_err()
            .status,
            StatusCode::BAD_REQUEST
        );
        let mut spdy_dup_host = spdy.clone();
        spdy_dup_host.append(http::header::HOST, HeaderValue::from_static("other:10250"));
        assert_eq!(
            negotiate_upgrade(
                Version::HTTP_11,
                &Method::POST,
                &spdy_dup_host,
                &Query::default()
            )
            .unwrap_err()
            .status,
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn shared_session_and_port_byte_budget() {
        let session = Arc::new(SessionBudget::new(100));
        let p0 = Arc::new(PortBudget::new(60, Arc::clone(&session)));
        let p1 = Arc::new(PortBudget::new(60, Arc::clone(&session)));

        let q0 = p0.try_reserve(Bytes::from(vec![0u8; 50])).unwrap();
        // Exceeds per-port limit (50 + 20 > 60).
        assert!(p0.try_reserve(Bytes::from(vec![0u8; 20])).is_none());
        let q1 = p1.try_reserve(Bytes::from(vec![0u8; 40])).unwrap();
        // Exceeds shared session limit (50 + 40 + 20 > 100) and rolls back p1's port count!
        assert!(p1.try_reserve(Bytes::from(vec![0u8; 20])).is_none());
        assert_eq!(p1.used.load(Ordering::Acquire), 40);
        assert_eq!(session.used.load(Ordering::Acquire), 90);
        drop(q0);
        drop(q1);
        assert_eq!(p0.used.load(Ordering::Acquire), 0);
        assert_eq!(p1.used.load(Ordering::Acquire), 0);
        assert_eq!(session.used.load(Ordering::Acquire), 0);
    }

    pub(super) struct MapDialer(pub(super) std::collections::BTreeMap<u16, u16>);

    impl NetnsDialer for MapDialer {
        fn dial<'a>(
            &'a self,
            _pod: &'a PodRef,
            port: u16,
        ) -> BoxFuture<'a, Result<OwnedFd, BackendError>> {
            let target = self.0.get(&port).copied();
            Box::pin(async move {
                let Some(host_port) = target else {
                    return Err(BackendError::from(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("port {port} is closed"),
                    )));
                };
                let stream = tokio::net::TcpStream::connect(("127.0.0.1", host_port))
                    .await
                    .map_err(BackendError::from)?;
                let std_stream = stream.into_std().map_err(BackendError::from)?;
                Ok(OwnedFd::from(std_stream))
            })
        }
    }

    #[tokio::test]
    async fn spdy_client_cancel_teardown_and_closed_port_isolation() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_port = listener.local_addr().unwrap().port();
        let backend_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(buf.get(..n).unwrap_or_default()).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    drop(s.shutdown().await);
                });
            }
        });

        let mut map = std::collections::BTreeMap::new();
        map.insert(8080, backend_port);
        let dialer: Arc<dyn NetnsDialer> = Arc::new(MapDialer(map));
        let pod = PodRef {
            namespace: "default".into(),
            name: "web".into(),
            uid: None,
        };

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let (stop_tx, stop_rx) = watch::channel(false);
        let srv_task = tokio::spawn(serve_spdy_with_shutdown(server_io, pod, dialer, stop_rx));

        let (client, client_conn) = Session::new(client_io, Role::Client, SessionConfig::default());
        let conn_task = tokio::spawn(client_conn);

        async fn recv_exact(
            stream: &mut rk_stream::spdy::session::SpdyStream,
            len: usize,
        ) -> Vec<u8> {
            let mut got = Vec::with_capacity(len);
            while got.len() < len {
                let chunk = stream
                    .recv()
                    .await
                    .unwrap()
                    .expect("stream closed before expected bytes arrived");
                got.extend_from_slice(&chunk);
            }
            got
        }

        // 1. Mimic kubectl client-go teardown: exchange bytes, then RST_STREAM(CANCEL)
        //    on the data stream. The error stream MUST close cleanly with 0 error bytes.
        let mut pair1 = rk_stream::spdy::portforward::open(&client, 8080, "req-1")
            .await
            .unwrap();
        pair1.data.send(b"ping-1").await.unwrap();
        assert_eq!(recv_exact(&mut pair1.data, 6).await, b"ping-1");
        pair1.data.reset(rk_stream::spdy::frame::rst::CANCEL);
        let mut err_bytes = Vec::new();
        while let Some(chunk) = pair1.error.recv().await.unwrap() {
            err_bytes.extend_from_slice(&chunk);
        }
        assert!(
            err_bytes.is_empty(),
            "client RST_STREAM(CANCEL) must not emit error stream text, got: {:?}",
            String::from_utf8_lossy(&err_bytes)
        );

        // 2. Hold an active healthy stream IN FLIGHT on the SAME SPDY session while
        //    dialing a closed/unmapped pod port (8089). The closed port must report
        //    its error on its own errorStream WITHOUT killing the in-flight sibling.
        let mut in_flight = rk_stream::spdy::portforward::open(&client, 8080, "req-inflight")
            .await
            .unwrap();
        in_flight.data.send(b"before-closed").await.unwrap();
        assert_eq!(recv_exact(&mut in_flight.data, 13).await, b"before-closed");

        let mut closed_pair = rk_stream::spdy::portforward::open(&client, 8089, "req-closed")
            .await
            .unwrap();
        let mut closed_err = Vec::new();
        while let Some(chunk) = closed_pair.error.recv().await.unwrap() {
            closed_err.extend_from_slice(&chunk);
        }
        let closed_msg = String::from_utf8_lossy(&closed_err);
        assert!(
            closed_msg.contains("8089") && closed_msg.contains("closed"),
            "expected dial error for closed port 8089, got: {closed_msg:?}"
        );

        // Exchange more bytes over the ALREADY-OPEN healthy stream to prove active
        // sibling streams survive a closed-port dial failure untouched.
        in_flight.data.send(b"after-closed").await.unwrap();
        assert_eq!(recv_exact(&mut in_flight.data, 12).await, b"after-closed");
        in_flight.data.reset(rk_stream::spdy::frame::rst::CANCEL);
        let mut inflight_err = Vec::new();
        while let Some(chunk) = in_flight.error.recv().await.unwrap() {
            inflight_err.extend_from_slice(&chunk);
        }
        assert!(
            inflight_err.is_empty(),
            "in-flight healthy sibling must close errorStream cleanly, got: {:?}",
            String::from_utf8_lossy(&inflight_err)
        );

        client.close();
        let _sent = stop_tx.send(true);
        drop(conn_task.await);
        drop(srv_task.await);
        backend_task.abort();
    }

    #[tokio::test]
    async fn spdy_backend_tcp_reset_reports_on_error_stream() {
        // Backend A (8080): healthy echo server.
        let ok_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_port = ok_listener.local_addr().unwrap().port();
        let ok_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = ok_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 32];
                    if let Ok(n) = s.read(&mut buf).await {
                        drop(s.write_all(buf.get(..n).unwrap_or_default()).await);
                    }
                    drop(s.shutdown().await);
                });
            }
        });

        // Backend B (8082): accepts connection, reads client request, and forcibly
        // resets the TCP socket (SO_LINGER(1, 0) -> TCP RST) before replying.
        let rst_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rst_port = rst_listener.local_addr().unwrap().port();
        let rst_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = rst_listener.accept().await {
                let mut req = [0u8; 13];
                s.read_exact(&mut req).await.unwrap();
                rustix::net::sockopt::set_socket_linger(&s, Some(Duration::ZERO)).unwrap();
                drop(s);
            }
        });

        let mut map = std::collections::BTreeMap::new();
        map.insert(8080, ok_port);
        map.insert(8082, rst_port);
        let dialer: Arc<dyn NetnsDialer> = Arc::new(MapDialer(map));
        let pod = PodRef {
            namespace: "default".into(),
            name: "web".into(),
            uid: None,
        };

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let (stop_tx, stop_rx) = watch::channel(false);
        let srv_task = tokio::spawn(serve_spdy_with_shutdown(server_io, pod, dialer, stop_rx));

        let (client, client_conn) = Session::new(client_io, Role::Client, SessionConfig::default());
        let conn_task = tokio::spawn(client_conn);

        // 1. Backend TCP reset after dial MUST emit a non-empty error on errorStream.
        let mut rst_pair = rk_stream::spdy::portforward::open(&client, 8082, "req-rst")
            .await
            .unwrap();
        rst_pair.data.send(b"trigger-reset").await.unwrap();
        let mut rst_err = Vec::new();
        while let Some(chunk) = rst_pair.error.recv().await.unwrap() {
            rst_err.extend_from_slice(&chunk);
        }
        let rst_msg = String::from_utf8_lossy(&rst_err);
        assert!(
            !rst_msg.is_empty() && rst_msg.contains("8082"),
            "backend TCP reset must report an error on errorStream for port 8082, got: {rst_msg:?}"
        );

        // 2. Client-side RST_STREAM(CANCEL) on a healthy stream still closes errorStream
        //    cleanly with 0 bytes on the same session.
        let mut ok_pair = rk_stream::spdy::portforward::open(&client, 8080, "req-ok")
            .await
            .unwrap();
        ok_pair.data.send(b"hello-ok").await.unwrap();
        let mut got = Vec::new();
        while let Some(chunk) = ok_pair.data.recv().await.unwrap() {
            got.extend_from_slice(&chunk);
        }
        assert_eq!(got, b"hello-ok");
        ok_pair.data.reset(rk_stream::spdy::frame::rst::CANCEL);
        let mut ok_err = Vec::new();
        while let Some(chunk) = ok_pair.error.recv().await.unwrap() {
            ok_err.extend_from_slice(&chunk);
        }
        assert!(
            ok_err.is_empty(),
            "client RST_STREAM(CANCEL) must keep errorStream empty, got: {:?}",
            String::from_utf8_lossy(&ok_err)
        );

        client.close();
        let _sent = stop_tx.send(true);
        drop(conn_task.await);
        drop(srv_task.await);
        ok_task.abort();
        rst_task.abort();
    }

    /// Upstream v1.38 WebSocket-tunneled SPDY port-forward conformance: when the
    /// pod backend writes its reply and closes the TCP socket while the client
    /// leaves its `data` write half open, both `data` and `error` streams MUST
    /// reach clean EOF with zero error bytes instead of timing out.
    #[tokio::test]
    async fn spdy_and_ws_tunnel_close_error_stream_on_backend_eof_without_client_fin() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_port = listener.local_addr().unwrap().port();
        let backend_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    drop(s.write_all(b"banner-reply").await);
                    drop(s.shutdown().await);
                });
            }
        });

        let mut map = std::collections::BTreeMap::new();
        map.insert(8080, backend_port);
        let dialer: Arc<dyn NetnsDialer> = Arc::new(MapDialer(map));
        let pod = PodRef {
            namespace: "default".into(),
            name: "web".into(),
            uid: None,
        };

        // Test over WebSocket SPDY tunnel (`tunneling.k8s.io`), the exact v1.38 path.
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let (stop_tx, stop_rx) = watch::channel(false);
        let srv_task = tokio::spawn(serve_upgraded_with_shutdown(
            server_io,
            PortForwardUpgrade::WsSpdyTunnel {
                accept: String::new(),
            },
            pod,
            dialer,
            64 * 1024,
            stop_rx,
        ));

        let client_tunnel = WsTunnel::new(client_io, Role::Client, 64 * 1024);
        let (client, client_conn) =
            Session::new(client_tunnel, Role::Client, SessionConfig::default());
        let conn_task = tokio::spawn(client_conn);

        let mut pair = rk_stream::spdy::portforward::open(&client, 8080, "req-eof")
            .await
            .unwrap();
        // Deliberately do NOT close or reset `pair.data` before reading both streams to EOF.
        let (data_bytes, err_bytes) = tokio::time::timeout(Duration::from_secs(5), async {
            let mut data_out = Vec::new();
            while let Some(chunk) = pair.data.recv().await.unwrap() {
                data_out.extend_from_slice(&chunk);
            }
            let mut err_out = Vec::new();
            while let Some(chunk) = pair.error.recv().await.unwrap() {
                err_out.extend_from_slice(&chunk);
            }
            (data_out, err_out)
        })
        .await
        .expect("error stream must close promptly on backend EOF without client FIN");
        assert_eq!(data_bytes, b"banner-reply");
        assert!(
            err_bytes.is_empty(),
            "unexpected port-forward error stream bytes: {:?}",
            String::from_utf8_lossy(&err_bytes)
        );

        client.close();
        let _sent = stop_tx.send(true);
        drop(conn_task.await);
        drop(srv_task.await);
        backend_task.abort();
    }

    #[tokio::test]
    async fn spdy_async_read_preserves_typed_cancel_error() {
        let (server_io, client_io) = tokio::io::duplex(16 * 1024);
        let (server, server_conn) = Session::new(server_io, Role::Server, SessionConfig::default());
        let (client, client_conn) = Session::new(client_io, Role::Client, SessionConfig::default());
        let srv_conn_task = tokio::spawn(server_conn);
        let cli_conn_task = tokio::spawn(client_conn);

        let accept_task = tokio::spawn(async move {
            let mut pairer = PortForwardPairer::new(8);
            while let Some(stream) = server.accept().await {
                if let Ok(Some(pair)) = pairer.push(stream) {
                    return pair;
                }
            }
            panic!("session closed before port-forward pair arrived");
        });

        let client_pair = rk_stream::spdy::portforward::open(&client, 8080, "req-cancel-err")
            .await
            .unwrap();
        let mut server_pair = accept_task.await.unwrap();

        client_pair.data.reset(rk_stream::spdy::frame::rst::CANCEL);
        let mut buf = [0u8; 64];
        let err = server_pair
            .data
            .read(&mut buf)
            .await
            .expect_err("reset stream read must return io::Error");
        assert_eq!(
            err.get_ref()
                .and_then(|e| e.downcast_ref::<rk_stream::Error>()),
            Some(&rk_stream::Error::StreamReset(
                rk_stream::spdy::frame::rst::CANCEL
            )),
            "SpdyStream::poll_read must preserve typed rk_stream::Error::StreamReset(CANCEL)"
        );
        assert!(is_benign_spdy_close(&CopyError::Spdy(err)));

        // Non-CANCEL SPDY resets and backend TCP resets must NOT be treated as benign.
        let proto_io: io::Error =
            rk_stream::Error::StreamReset(rk_stream::spdy::frame::rst::PROTOCOL_ERROR).into();
        assert!(!is_benign_spdy_close(&CopyError::Spdy(proto_io)));
        assert!(!is_benign_spdy_close(&CopyError::Backend(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "backend reset"
        ))));

        drop(server_pair);
        drop(client_pair);
        client.close();
        drop(cli_conn_task.await);
        drop(srv_conn_task.await);
    }

    #[tokio::test]
    async fn spdy_stalled_backend_preserves_receive_backpressure() {
        let srv_cfg = SessionConfig {
            initial_window_size: 64 * 1024,
            session_window_size: 128 * 1024,
            max_frame_size: 256 * 1024,
            max_recv_buffer: 128 * 1024,
            ..SessionConfig::default()
        };
        let cli_cfg = SessionConfig {
            max_send_frame: 64 * 1024,
            send_flow_control: rk_stream::spdy::session::SendFlowControl::Enforce,
            ..SessionConfig::default()
        };

        let (server_io, client_io) = tokio::io::duplex(256 * 1024);
        let (server, server_conn) = Session::new(server_io, Role::Server, srv_cfg);
        let (client, client_conn) = Session::new(client_io, Role::Client, cli_cfg);
        let srv_conn_task = tokio::spawn(server_conn);
        let cli_conn_task = tokio::spawn(client_conn);

        // 4 KiB stalled backend: stops reading until we explicitly drain it.
        let (backend_srv, mut backend_peer) = tokio::io::duplex(4 * 1024);
        let server_for_accept = server.clone();
        let fwd_task = tokio::spawn(async move {
            let mut pairer = PortForwardPairer::new(8);
            while let Some(stream) = server_for_accept.accept().await {
                if let Ok(Some(pair)) = pairer.push(stream) {
                    forward_spdy_io(pair.port, pair.data, pair.error, backend_srv).await;
                    return;
                }
            }
        });

        let mut client_pair = rk_stream::spdy::portforward::open(&client, 8080, "req-bp")
            .await
            .unwrap();

        // Fill the stream's 64 KiB initial window in a single DATA frame.
        let first_chunk = vec![0x5Au8; 64 * 1024];
        client_pair.data.send(&first_chunk).await.unwrap();

        // Wait for the server session to receive the frame and park `spdy_to_backend`
        // on the stalled 4 KiB backend.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while server.buffered_bytes() == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        // With bounded `AsyncRead` (SPDY_COPY_BUF_BYTES = 8 KiB) + 4 KiB duplex, at most
        // 12 KiB can have been pulled from `SpdyStream`; the unread remainder (>= 52 KiB)
        // MUST remain accounted in `server.buffered_bytes()` instead of being popped and
        // credited ahead of `backend_wr.write_all`.
        let min_retained = 64 * 1024 - 4 * 1024 - SPDY_COPY_BUF_BYTES;
        let buffered = server.buffered_bytes();
        assert!(
            buffered >= min_retained,
            "expected unread remainder (>= {min_retained} B) to stay in session receive budget while backend is stalled, got {buffered} B"
        );

        // Because receive-window credits were NOT released ahead of backend writes, a
        // subsequent client send MUST block on SPDY flow control while the backend is stalled.
        let second_chunk = vec![0xA5u8; 32 * 1024];
        let blocked = tokio::time::timeout(
            Duration::from_millis(150),
            client_pair.data.send(&second_chunk),
        )
        .await;
        assert!(
            blocked.is_err(),
            "client send past initial window must block while backend is stalled"
        );

        // Now unblock the backend: drain all 96 KiB while the client sends the remaining
        // 32 KiB and half-closes. Every byte must arrive intact and buffered_bytes -> 0.
        let drain_task = tokio::spawn(async move {
            let mut got = Vec::with_capacity(96 * 1024);
            backend_peer.read_to_end(&mut got).await.unwrap();
            got
        });

        client_pair.data.send(&second_chunk).await.unwrap();
        client_pair.data.close().unwrap();

        let drained = drain_task.await.unwrap();
        assert_eq!(drained.len(), 96 * 1024);
        assert!(
            drained
                .get(..64 * 1024)
                .unwrap_or_default()
                .iter()
                .all(|&b| b == 0x5A)
        );
        assert!(
            drained
                .get(64 * 1024..)
                .unwrap_or_default()
                .iter()
                .all(|&b| b == 0xA5)
        );
        assert_eq!(server.buffered_bytes(), 0);

        let mut err_bytes = Vec::new();
        while let Some(chunk) = client_pair.error.recv().await.unwrap() {
            err_bytes.extend_from_slice(&chunk);
        }
        assert!(
            err_bytes.is_empty(),
            "clean drain after backpressure must not emit errorStream text, got: {:?}",
            String::from_utf8_lossy(&err_bytes)
        );

        drop(client_pair);
        client.close();
        server.close();
        fwd_task.await.unwrap();
        drop(cli_conn_task.await);
        drop(srv_conn_task.await);
    }
}

#[cfg(test)]
#[path = "portforward_tests.rs"]
mod early_close_tests;
