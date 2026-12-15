//! `/exec/{ns}/{pod}[/{uid}]/{c}` and `/attach/{ns}/{pod}[/{uid}]/{c}` over WebSocket
//! (`v5.channel.k8s.io` down to `v1`) and SPDY/3.1 (`v4.channel.k8s.io` down to `v1`) via
//! [`rk_stream`].
//!
//! Bridges the protocol-neutral [`ChannelSet`] onto a [`ProcessIo`] (PTY master or
//! separate stdin/stdout/stderr pipes received over `SCM_RIGHTS`):
//! * Channel `0` stdin — driven independently of stdout/stderr reads (zero full-duplex
//!   deadlock). v5 `[255, 0]` / SPDY `FLAG_FIN` half-close drops the stdin pipe write
//!   end, or on a canonical-mode PTY sends the terminal `VEOF` byte(s) so programs
//!   reading stdin see EOF.
//! * Channel `1` stdout & channel `2` stderr (drained to EOF before reporting exit).
//! * Channel `3` error (`metav1.Status` JSON on v4+ with `Success` or `NonZeroExitCode`,
//!   plain text on v1–v3 via [`rk_stream::channel::status`]).
//! * Channel `4` TTY resize (`{"Width":W,"Height":H}` → `TIOCSWINSZ` via `rustix`).
//! * [`ProcessStdio::AttachTty`] (attach to a running TTY container): output from the
//!   runtime's fan-out pipe, input written to the master, resize on the master, and a
//!   stdin half-close that only ends this session's input (never `VEOF`).

use core::fmt;
use std::collections::VecDeque;
use std::io;
use std::os::fd::AsFd;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::{ALLOW, CONNECTION, HOST, HeaderMap, HeaderName, HeaderValue, UPGRADE};
use http::{Method, Response, StatusCode, Version};
use rk_stream::spdy::exec::ExecStreams;
use rk_stream::spdy::session::{Session, SessionConfig};
use rk_stream::ws::channel::{
    ExecCodec, ExecWsConfig, ExecWsOptions, serve_exec_with_options as ws_serve_exec_with_options,
};
use rk_stream::ws::handshake::{SEC_WEBSOCKET_PROTOCOL, accept_key};
use rk_stream::{
    Channel, ChannelMsg, ChannelSet, Role, StreamOptions, StreamProtocol, TerminalSize,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, mpsc, watch};

use crate::backend::{BoxFuture, ProcessIo, ProcessStdio};
use crate::body::{self, ResBody};
use crate::error::BackendError;
use crate::fdio::FdIo;

const CHANNEL_CAPACITY: usize = 32;

/// How long a deferred TTY exec ([`ProcSource::AwaitTtySize`]) waits after the upgrade
/// for the client's first terminal-size event before starting the process unsized.
///
/// kubectl sends its initial size as the first resize frame right after the upgrade,
/// so the wait normally ends within one round trip; a client that never resizes only
/// delays its process start by this bound and is never hung.
pub(crate) const INITIAL_TTY_SIZE_WAIT: Duration = Duration::from_secs(2);

/// Starts a deferred TTY exec with the client's initial terminal size (`None` when the
/// client sent none within [`INITIAL_TTY_SIZE_WAIT`]).
pub(crate) type DeferredExec = Box<
    dyn FnOnce(Option<TerminalSize>) -> BoxFuture<'static, Result<ProcessIo, BackendError>> + Send,
>;

/// Where an upgraded exec/attach session gets its process from.
pub(crate) enum ProcSource {
    /// Already started before the upgrade.
    Ready(ProcessIo),
    /// A TTY exec started only once the client's initial terminal size is known, so the
    /// process never observes a 0x0 window (`stty size`, curses start-up layout).
    AwaitTtySize(DeferredExec),
}

/// The client's first terminal size, or `None` once `wait` elapses or the wire side
/// is gone.
async fn first_tty_size(
    rrx: &mut watch::Receiver<Option<TerminalSize>>,
    wait: Duration,
) -> Option<TerminalSize> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let current = *rrx.borrow_and_update();
        if current.is_some() {
            return current;
        }
        match tokio::time::timeout_at(deadline, rrx.changed()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => return None,
        }
    }
}
const IO_CHUNK_BYTES: usize = 8 * 1024;
/// Maximum slice size pushed into the PTY stdin queue so oversized frames (up to 1 MiB+)
/// stream smoothly into the PTY writer task with zero silent drops.
const PTY_STDIN_SLICE_BYTES: usize = 64 * 1024;
/// Minimum queued client->PTY stdin buffer before exerting async backpressure.
const PTY_STDIN_MIN_QUEUE_BYTES: usize = 1024 * 1024;
/// Liveness WebSocket Ping cadence while stdin writes are stalled in backpressure.
const STALLED_STDIN_PING_INTERVAL: Duration = Duration::from_millis(120);
const HEADER_STREAM_PROTOCOL: &str = "x-stream-protocol-version";
const HEADER_ACCEPTED_STREAM_PROTOCOLS: &str = "x-accepted-stream-protocol-versions";
const HEADER_WS_KEY: &str = "sec-websocket-key";
const HEADER_WS_VERSION: &str = "sec-websocket-version";
const HEADER_WS_ACCEPT: &str = "sec-websocket-accept";

/// Rejection reason during HTTP upgrade negotiation (`400 Bad Request`,
/// `403 Forbidden`, or `405 Method Not Allowed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeError {
    /// HTTP status code (`400`, `403`, or `405`).
    pub status: StatusCode,
    /// Optional `Allow` header value (for `405`).
    pub allow: Option<&'static str>,
    /// Optional `X-Accepted-Stream-Protocol-Versions` header values (for `403`,
    /// upstream `k8s.io/streaming/pkg/httpstream/httpstream.go:189-197`).
    pub accepted_protocols: &'static [&'static str],
    /// Human-readable reason.
    pub reason: String,
}

impl UpgradeError {
    /// `400 Bad Request` upgrade rejection.
    #[cold]
    pub fn bad_request(reason: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            allow: None,
            accepted_protocols: &[],
            reason: reason.into(),
        }
    }

    /// `403 Forbidden` SPDY subprotocol negotiation failure advertising the
    /// accepted stream protocols in `X-Accepted-Stream-Protocol-Versions`
    /// (`k8s.io/streaming/pkg/httpstream/httpstream.go:189-197`).
    #[cold]
    pub fn forbidden_protocols(
        accepted_protocols: &'static [&'static str],
        reason: impl Into<String>,
    ) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            allow: None,
            accepted_protocols,
            reason: reason.into(),
        }
    }

    /// `405 Method Not Allowed` upgrade rejection with `Allow` header.
    #[cold]
    pub fn method_not_allowed(allow: &'static str, reason: impl Into<String>) -> Self {
        Self {
            status: StatusCode::METHOD_NOT_ALLOWED,
            allow: Some(allow),
            accepted_protocols: &[],
            reason: reason.into(),
        }
    }
}

impl fmt::Display for UpgradeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for UpgradeError {}

/// Negotiated transport for an `/exec` or `/attach` upgrade request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecUpgrade {
    /// RFC 6455 WebSocket (`v1`–`v5.channel.k8s.io`).
    WebSocket {
        /// Negotiated Kubernetes channel protocol.
        protocol: StreamProtocol,
        /// Exact client-offered `Sec-WebSocket-Protocol` token echoed verbatim.
        wire_protocol: &'static str,
        /// `Sec-WebSocket-Accept` response header value.
        accept: String,
    },
    /// SPDY/3.1 (`v1`–`v4.channel.k8s.io`).
    Spdy {
        /// Negotiated Kubernetes channel protocol.
        protocol: StreamProtocol,
        /// Exact client-offered `X-Stream-Protocol-Version` token echoed verbatim.
        wire_protocol: &'static str,
    },
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strictly validate an RFC 6455 §4.1 `Sec-WebSocket-Key`: canonical standard base64
/// decoding to exactly 16 bytes (22 base64 chars with zero trailing padding bits + `==`).
#[must_use]
pub fn is_valid_ws_key(key: &str) -> bool {
    let b = key.as_bytes();
    if b.len() != 24 {
        return false;
    }
    if b.get(22..24) != Some(b"==") {
        return false;
    }
    let Some(data) = b.get(..22) else {
        return false;
    };
    let mut last_val = 0u8;
    for &ch in data {
        let Some(v) = b64_val(ch) else {
            return false;
        };
        last_val = v;
    }
    // 16 bytes = 128 bits; 22 base64 chars = 132 bits -> lower 4 bits of char 21 must be 0.
    (last_val & 0x0f) == 0
}

/// Read a header that must appear at most once and return its trimmed ASCII value.
fn single_header<'a>(
    headers: &'a HeaderMap,
    name: &'static str,
) -> Result<Option<&'a str>, UpgradeError> {
    let mut it = headers.get_all(name).iter();
    let Some(first) = it.next() else {
        return Ok(None);
    };
    if it.next().is_some() {
        return Err(UpgradeError::bad_request(format!(
            "duplicate {name} header"
        )));
    }
    let val = first
        .to_str()
        .map_err(|_e| UpgradeError::bad_request(format!("non-ASCII {name} header")))?;
    Ok(Some(val.trim()))
}

/// Validate that an HTTP upgrade request (WebSocket or raw SPDY/3.1) uses `HTTP/1.1`
/// and carries a single non-empty ASCII `Host` header (RFC 9110 §7.2 / RFC 6455 §4.2.1).
pub(crate) fn validate_http11_host(
    version: Version,
    headers: &HeaderMap,
) -> Result<(), UpgradeError> {
    if version != Version::HTTP_11 {
        return Err(UpgradeError::bad_request(
            "protocol upgrade requires HTTP/1.1",
        ));
    }
    let _host = single_header(headers, HOST.as_str())?
        .filter(|h| !h.is_empty())
        .ok_or_else(|| UpgradeError::bad_request("missing or empty Host header"))?;
    Ok(())
}

/// Validate RFC 6455 §4.1 / §4.2.1 WebSocket opening handshake version (`HTTP/1.1`),
/// HTTP method (`GET`), non-empty `Host` header, and WebSocket headers, returning the
/// computed `Sec-WebSocket-Accept` value.
pub(crate) fn validate_ws_handshake(
    version: Version,
    method: &Method,
    headers: &HeaderMap,
) -> Result<String, UpgradeError> {
    validate_http11_host(version, headers)?;
    if *method != Method::GET {
        return Err(UpgradeError::method_not_allowed(
            "GET",
            "WebSocket upgrade requires HTTP GET",
        ));
    }
    let ver = single_header(headers, HEADER_WS_VERSION)?;
    if ver != Some("13") {
        return Err(UpgradeError::bad_request(
            "unsupported or missing Sec-WebSocket-Version (expected 13)",
        ));
    }
    let key = single_header(headers, HEADER_WS_KEY)?
        .filter(|k| !k.is_empty())
        .ok_or_else(|| UpgradeError::bad_request("missing Sec-WebSocket-Key header"))?;
    if !is_valid_ws_key(key) {
        return Err(UpgradeError::bad_request(
            "invalid Sec-WebSocket-Key (must be base64 of 16 bytes)",
        ));
    }
    Ok(accept_key(key))
}

fn match_stream_protocol_token(token: &str) -> Option<(StreamProtocol, &'static str)> {
    match token.trim() {
        "v5.channel.k8s.io" => Some((StreamProtocol::V5, "v5.channel.k8s.io")),
        "v4.channel.k8s.io" => Some((StreamProtocol::V4, "v4.channel.k8s.io")),
        "v3.channel.k8s.io" => Some((StreamProtocol::V3, "v3.channel.k8s.io")),
        "v2.channel.k8s.io" => Some((StreamProtocol::V2, "v2.channel.k8s.io")),
        "v1.channel.k8s.io" => Some((StreamProtocol::V1, "v1.channel.k8s.io")),
        "channel.k8s.io" => Some((StreamProtocol::V1, "channel.k8s.io")),
        _ => None,
    }
}

fn negotiate_stream_protocol(
    headers: &HeaderMap,
    header_name: &str,
    supported: &[StreamProtocol],
) -> Option<(StreamProtocol, &'static str)> {
    headers
        .get_all(header_name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(match_stream_protocol_token)
        .find(|(proto, _wire)| supported.contains(proto))
}

/// Inspect HTTP version, method, and upgrade headers and negotiate either WebSocket or
/// SPDY/3.1 for `/exec` or `/attach`.
///
/// # Errors
/// [`UpgradeError`] (`405` if a WebSocket upgrade is attempted with non-`GET`; `400`
/// when HTTP version is not HTTP/1.1, `Host` is missing/empty, or upgrade headers,
/// `Sec-WebSocket-Key`, version, or subprotocols are invalid).
pub fn negotiate_upgrade(
    version: Version,
    method: &Method,
    headers: &HeaderMap,
) -> Result<ExecUpgrade, UpgradeError> {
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
        let (protocol, wire_protocol) = negotiate_stream_protocol(
            headers,
            SEC_WEBSOCKET_PROTOCOL,
            &StreamProtocol::WEBSOCKET_PREFERENCE,
        )
        .ok_or_else(|| UpgradeError::bad_request("unsupported Sec-WebSocket-Protocol"))?;
        Ok(ExecUpgrade::WebSocket {
            protocol,
            wire_protocol,
            accept,
        })
    } else if upgrade.eq_ignore_ascii_case("spdy/3.1") {
        let (protocol, wire_protocol) = negotiate_stream_protocol(
            headers,
            HEADER_STREAM_PROTOCOL,
            &StreamProtocol::SPDY_PREFERENCE,
        )
        .ok_or_else(|| UpgradeError::bad_request("unsupported X-Stream-Protocol-Version"))?;
        Ok(ExecUpgrade::Spdy {
            protocol,
            wire_protocol,
        })
    } else {
        Err(UpgradeError::bad_request(format!(
            "unsupported Upgrade protocol {upgrade:?}"
        )))
    }
}

/// Build the `101 Switching Protocols` response for a negotiated [`ExecUpgrade`].
pub(crate) fn upgrade_response(upgrade: &ExecUpgrade) -> Response<ResBody> {
    let mut resp = Response::new(ResBody::empty());
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = resp.headers_mut();
    headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    match upgrade {
        ExecUpgrade::WebSocket {
            wire_protocol,
            accept,
            ..
        } => {
            headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
            if let Ok(v) = HeaderValue::from_str(accept) {
                headers.insert(HeaderName::from_static(HEADER_WS_ACCEPT), v);
            }
            headers.insert(
                HeaderName::from_static("sec-websocket-protocol"),
                HeaderValue::from_static(wire_protocol),
            );
        }
        ExecUpgrade::Spdy { wire_protocol, .. } => {
            headers.insert(UPGRADE, HeaderValue::from_static("SPDY/3.1"));
            headers.insert(
                HeaderName::from_static(HEADER_STREAM_PROTOCOL),
                HeaderValue::from_static(wire_protocol),
            );
        }
    }
    resp
}

pub(crate) fn header_contains_token(headers: &HeaderMap, name: &HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

/// Apply a Kubernetes terminal resize event (`TIOCSWINSZ`) to a PTY master fd.
///
/// # Errors
/// Underlying `ioctl(TIOCSWINSZ)` failure.
pub fn set_tty_size<Fd: AsFd>(fd: Fd, size: TerminalSize) -> io::Result<()> {
    let ws = rustix::termios::Winsize {
        ws_row: size.height,
        ws_col: size.width,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    rustix::termios::tcsetwinsize(fd, ws).map_err(io::Error::from)
}

/// Serve a WebSocket exec/attach connection (`v1`–`v5.channel.k8s.io`) backed by `proc_io`.
///
/// # Errors
/// Transport or protocol errors from [`rk_stream`].
pub async fn serve_websocket<T>(
    io: T,
    protocol: StreamProtocol,
    opts: StreamOptions,
    proc_io: ProcessIo,
    max_ws_message: usize,
) -> rk_stream::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (_tx, rx) = watch::channel(false);
    serve_websocket_with_shutdown(io, protocol, opts, proc_io, max_ws_message, rx).await
}

/// Serve a WebSocket exec/attach connection with graceful shutdown propagation and
/// immediate process/fd cleanup on client disconnect.
///
/// # Errors
/// Transport or protocol errors from [`rk_stream`].
pub async fn serve_websocket_with_shutdown<T>(
    io: T,
    protocol: StreamProtocol,
    opts: StreamOptions,
    proc_io: ProcessIo,
    max_ws_message: usize,
    shutdown: watch::Receiver<bool>,
) -> rk_stream::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send,
{
    serve_websocket_src(
        io,
        protocol,
        opts,
        ProcSource::Ready(proc_io),
        max_ws_message,
        shutdown,
    )
    .await
}

async fn serve_websocket_src<T>(
    io: T,
    protocol: StreamProtocol,
    opts: StreamOptions,
    proc_src: ProcSource,
    max_ws_message: usize,
    mut shutdown: watch::Receiver<bool>,
) -> rk_stream::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send,
{
    if *shutdown.borrow() {
        return Ok(());
    }
    let (wire_set, proc_set) = ChannelSet::pair(CHANNEL_CAPACITY);
    let (stdin_stalled_tx, mut stdin_stalled_rx) = watch::channel(false);
    let (ping_tx, ping_rx) = mpsc::channel::<()>(2);
    let (resize_tx, resize_rx) = watch::channel::<Option<TerminalSize>>(None);
    let codec = ExecCodec::new(protocol, Role::Server);
    let ws_opts = ExecWsOptions {
        config: ExecWsConfig {
            max_pending_bytes: max_ws_message.max(PTY_STDIN_MIN_QUEUE_BYTES),
            ..ExecWsConfig::default()
        },
        ping_rx: Some(ping_rx),
        resize_tx: Some(resize_tx),
        // On Close/EOF hand the child only the stdin that fits right now: a client that
        // closed with stdin still queued for a child that never reads it must not hang
        // this session (and its connection/stream permits) on `set.tx`.
        drain_inbound_on_close: false,
        local_close_flushed: None,
    };
    let mut wire = Box::pin(ws_serve_exec_with_options(
        io,
        Role::Server,
        codec,
        wire_set,
        Some(opts),
        max_ws_message,
        ws_opts,
    ));
    let mut process = Box::pin(pump_process(
        proc_src,
        opts,
        proc_set,
        Some(stdin_stalled_tx),
        Some(resize_rx),
        max_ws_message,
    ));
    // While stdin is stalled in backpressure against a non-reading child, send periodic
    // WebSocket Ping liveness probes so an abruptly dropped peer with unread stdin frames
    // still in the TCP receive buffer triggers TCP RST / EPIPE promptly without dropping
    // any stdin bytes for legitimate slow consumers.
    let mut pinger = Box::pin(async move {
        loop {
            while !*stdin_stalled_rx.borrow() {
                if stdin_stalled_rx.changed().await.is_err() {
                    return;
                }
            }
            tokio::select! {
                biased;
                res = stdin_stalled_rx.changed() => {
                    if res.is_err() {
                        return;
                    }
                }
                () = tokio::time::sleep(STALLED_STDIN_PING_INTERVAL) => {
                    if ping_tx.is_closed() {
                        return;
                    }
                    let _sent = ping_tx.try_send(());
                }
            }
        }
    });
    let mut pinger_active = true;
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => return Ok(()),
            wire_res = &mut wire => return wire_res,
            () = &mut process => {
                // Process finished and queued Status; let the wire side flush Status & Close.
                return tokio::select! {
                    biased;
                    _ = shutdown.changed() => Ok(()),
                    wire_res = &mut wire => wire_res,
                };
            }
            () = &mut pinger, if pinger_active => {
                pinger_active = false;
            }
        }
    }
}

/// Serve a SPDY/3.1 exec/attach connection (`v1`–`v4.channel.k8s.io`) backed by `proc_io`.
///
/// # Errors
/// Transport or protocol errors from [`rk_stream`].
pub async fn serve_spdy<T>(
    io: T,
    protocol: StreamProtocol,
    opts: StreamOptions,
    proc_io: ProcessIo,
) -> rk_stream::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (_tx, rx) = watch::channel(false);
    serve_spdy_with_shutdown(io, protocol, opts, proc_io, rx).await
}

/// Serve a SPDY/3.1 exec/attach connection with graceful shutdown propagation and
/// immediate process/fd cleanup on client disconnect.
///
/// # Errors
/// Transport or protocol errors from [`rk_stream`].
pub async fn serve_spdy_with_shutdown<T>(
    io: T,
    protocol: StreamProtocol,
    opts: StreamOptions,
    proc_io: ProcessIo,
    shutdown: watch::Receiver<bool>,
) -> rk_stream::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_spdy_src(io, protocol, opts, ProcSource::Ready(proc_io), shutdown).await
}

async fn serve_spdy_src<T>(
    io: T,
    protocol: StreamProtocol,
    opts: StreamOptions,
    proc_src: ProcSource,
    shutdown: watch::Receiver<bool>,
) -> rk_stream::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if *shutdown.borrow() {
        return Ok(());
    }
    let (session, conn) = Session::new(io, Role::Server, SessionConfig::default());
    drive_spdy_exec(session, Box::pin(conn), protocol, opts, proc_src, shutdown).await
}

async fn drive_spdy_exec(
    session: Session,
    mut conn_fut: std::pin::Pin<
        Box<dyn std::future::Future<Output = rk_stream::Result<()>> + Send>,
    >,
    protocol: StreamProtocol,
    opts: StreamOptions,
    proc_src: ProcSource,
    mut shutdown: watch::Receiver<bool>,
) -> rk_stream::Result<()> {
    let (wire_set, proc_set) = ChannelSet::pair(CHANNEL_CAPACITY);
    let (resize_tx, resize_rx) = watch::channel::<Option<TerminalSize>>(None);
    let session_work = session.clone();
    let mut work_fut = Box::pin(async move {
        let streams = ExecStreams::accept(&session_work, opts, protocol).await?;
        let mut serve_fut = Box::pin(streams.serve_with_resize(wire_set, resize_tx));
        let mut proc_fut = Box::pin(pump_process(
            proc_src,
            opts,
            proc_set,
            None,
            Some(resize_rx),
            PTY_STDIN_MIN_QUEUE_BYTES,
        ));
        let serve_res = tokio::select! {
            res = &mut serve_fut => res,
            () = &mut proc_fut => serve_fut.await,
        };
        session_work.close();
        serve_res
    });
    tokio::select! {
        biased;
        _ = shutdown.changed() => {
            session.close();
            Ok(())
        }
        conn_res = &mut conn_fut => conn_res,
        work_res = &mut work_fut => {
            let conn_res = tokio::select! {
                biased;
                _ = shutdown.changed() => Ok(()),
                res = &mut conn_fut => res,
            };
            work_res.and(conn_res)
        }
    }
}

/// Dispatch an already-upgraded transport to either [`serve_websocket`] or [`serve_spdy`].
///
/// # Errors
/// Transport or protocol errors.
pub async fn serve_upgraded<T>(
    io: T,
    upgrade: ExecUpgrade,
    opts: StreamOptions,
    proc_io: ProcessIo,
    max_ws_message: usize,
) -> rk_stream::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (_tx, rx) = watch::channel(false);
    serve_upgraded_with_shutdown(io, upgrade, opts, proc_io, max_ws_message, rx).await
}

/// Dispatch an already-upgraded transport with shutdown propagation.
///
/// # Errors
/// Transport or protocol errors.
pub async fn serve_upgraded_with_shutdown<T>(
    io: T,
    upgrade: ExecUpgrade,
    opts: StreamOptions,
    proc_io: ProcessIo,
    max_ws_message: usize,
    shutdown: watch::Receiver<bool>,
) -> rk_stream::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_upgraded_src(
        io,
        upgrade,
        opts,
        ProcSource::Ready(proc_io),
        max_ws_message,
        shutdown,
    )
    .await
}

/// [`serve_upgraded_with_shutdown`] over a [`ProcSource`] (deferred TTY exec start).
pub(crate) async fn serve_upgraded_src<T>(
    io: T,
    upgrade: ExecUpgrade,
    opts: StreamOptions,
    proc_src: ProcSource,
    max_ws_message: usize,
    shutdown: watch::Receiver<bool>,
) -> rk_stream::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match upgrade {
        ExecUpgrade::WebSocket { protocol, .. } => {
            serve_websocket_src(io, protocol, opts, proc_src, max_ws_message, shutdown).await
        }
        ExecUpgrade::Spdy { protocol, .. } => {
            serve_spdy_src(io, protocol, opts, proc_src, shutdown).await
        }
    }
}

/// Pump a [`ProcessIo`] against one side of a [`ChannelSet`], finishing with the exit
/// [`rk_stream::channel::status`] message on channel 3.
///
/// A [`ProcSource::AwaitTtySize`] process is started here, after the upgrade, once the
/// client's first resize event arrived (bounded by [`INITIAL_TTY_SIZE_WAIT`]); a start
/// failure is reported as a `Failure` status. Client stdin sent meanwhile stays queued
/// in the bounded channel set and is delivered once the process runs.
async fn pump_process(
    proc_src: ProcSource,
    opts: StreamOptions,
    set: ChannelSet,
    stdin_stalled: Option<watch::Sender<bool>>,
    mut resize_rx: Option<watch::Receiver<Option<TerminalSize>>>,
    max_ws_message: usize,
) {
    let ChannelSet { tx, rx } = set;
    let proc_io = match proc_src {
        ProcSource::Ready(proc_io) => proc_io,
        ProcSource::AwaitTtySize(start) => {
            let size = match resize_rx.as_mut() {
                Some(rrx) => first_tty_size(rrx, INITIAL_TTY_SIZE_WAIT).await,
                None => None,
            };
            match start(size).await {
                // `pump_pty` applies the latest size from `resize_rx` on entry as well.
                Ok(proc_io) => proc_io,
                Err(err) => {
                    let status = rk_stream::channel::status::failure(err.message());
                    drop(tx.send(ChannelMsg::Status(status)).await);
                    return;
                }
            }
        }
    };
    let ProcessIo {
        stdio,
        exit,
        detach_on_stdin_close,
    } = proc_io;
    let exit_res = match stdio {
        ProcessStdio::Pty { master } => {
            pump_pty(
                master,
                opts,
                exit,
                &tx,
                rx,
                stdin_stalled,
                resize_rx,
                max_ws_message,
                detach_on_stdin_close,
            )
            .await
        }
        ProcessStdio::Pipes {
            stdin,
            stdout,
            stderr,
        } => {
            let pipes = PipeStdio {
                stdin,
                stdout,
                stderr,
                tty_master: None,
            };
            pump_pipes(
                pipes,
                opts,
                exit,
                &tx,
                rx,
                stdin_stalled,
                None,
                detach_on_stdin_close,
            )
            .await
        }
        ProcessStdio::AttachTty {
            output,
            master,
            stdin,
        } => {
            let pipes = PipeStdio {
                stdin,
                stdout: Some(output),
                stderr: None,
                tty_master: Some(master),
            };
            pump_pipes(
                pipes,
                opts,
                exit,
                &tx,
                rx,
                stdin_stalled,
                resize_rx,
                detach_on_stdin_close,
            )
            .await
        }
    };

    let status_bytes = match exit_res {
        Ok(0) => rk_stream::channel::status::success(),
        Ok(code) => rk_stream::channel::status::exit_code(code),
        Err(err) => rk_stream::channel::status::failure(err.message()),
    };
    drop(tx.send(ChannelMsg::Status(status_bytes)).await);
}

struct PtyStdinInner {
    chunks: VecDeque<Bytes>,
    queued_bytes: usize,
    eof_requested: bool,
    input_done: bool,
    writer_closed: bool,
}

/// Bounded backpressured stdin queue for PTY sessions: splits large incoming frames into
/// 64 KiB slices and awaits capacity rather than ever silently dropping stdin bytes, while
/// `TIOCSWINSZ` resize events run on an independent out-of-band control channel.
struct PtyStdinQueue {
    inner: Mutex<PtyStdinInner>,
    max_bytes: usize,
    data_notify: Notify,
    space_notify: Notify,
}

impl PtyStdinQueue {
    fn new(max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(PtyStdinInner {
                chunks: VecDeque::new(),
                queued_bytes: 0,
                eof_requested: false,
                input_done: false,
                writer_closed: false,
            }),
            max_bytes: max_bytes.max(PTY_STDIN_MIN_QUEUE_BYTES),
            data_notify: Notify::new(),
            space_notify: Notify::new(),
        }
    }

    async fn push(&self, mut data: Bytes, stdin_stalled: Option<&watch::Sender<bool>>) {
        while !data.is_empty() {
            let take = data.len().min(PTY_STDIN_SLICE_BYTES);
            let slice = data.split_to(take);
            loop {
                let notified = self.space_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                {
                    let mut g = match self.inner.lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    if g.eof_requested || g.input_done || g.writer_closed {
                        if let Some(flag) = stdin_stalled {
                            flag.send_replace(false);
                        }
                        return;
                    }
                    if g.chunks.is_empty()
                        || g.queued_bytes.saturating_add(slice.len()) <= self.max_bytes
                    {
                        g.queued_bytes = g.queued_bytes.saturating_add(slice.len());
                        g.chunks.push_back(slice);
                        drop(g);
                        if let Some(flag) = stdin_stalled {
                            flag.send_replace(false);
                        }
                        self.data_notify.notify_one();
                        break;
                    }
                }
                if let Some(flag) = stdin_stalled {
                    flag.send_replace(true);
                }
                notified.await;
            }
        }
    }

    fn request_eof(&self) {
        let mut g = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        g.eof_requested = true;
        drop(g);
        self.data_notify.notify_one();
    }

    fn finish_input(&self) {
        let mut g = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        g.input_done = true;
        drop(g);
        self.data_notify.notify_one();
    }

    fn close_writer(&self) {
        let mut g = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        g.writer_closed = true;
        drop(g);
        self.space_notify.notify_one();
    }

    async fn next(&self) -> Option<PtyStdinMsg> {
        loop {
            let notified = self.data_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut g = match self.inner.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                if let Some(chunk) = g.chunks.pop_front() {
                    g.queued_bytes = g.queued_bytes.saturating_sub(chunk.len());
                    drop(g);
                    self.space_notify.notify_one();
                    return Some(PtyStdinMsg::Data(chunk));
                }
                if g.eof_requested {
                    g.eof_requested = false;
                    g.input_done = true;
                    return Some(PtyStdinMsg::Close);
                }
                if g.input_done {
                    return None;
                }
            }
            notified.await;
        }
    }
}

enum PtyStdinMsg {
    Data(Bytes),
    Close,
}

async fn send_pty_eof_if_canonical(master_io: &FdIo, at_line_start: bool) {
    let Ok(termios) = rustix::termios::tcgetattr(master_io.fd()) else {
        return;
    };
    if !termios
        .local_modes
        .contains(rustix::termios::LocalModes::ICANON)
    {
        return;
    }
    let eof_byte = termios.special_codes[rustix::termios::SpecialCodeIndex::VEOF];
    if eof_byte == 0 {
        return;
    }
    if at_line_start {
        drop(master_io.write_all(&[eof_byte]).await);
    } else {
        // Mid-line without a trailing newline: first VEOF flushes the buffered partial
        // line to the reader, second VEOF on the now-empty canonical line delivers EOF.
        drop(master_io.write_all(&[eof_byte, eof_byte]).await);
    }
}

/// Upper bound on draining already-queued PTY stdin bytes when an attach
/// session detaches on stdin close (`--leave-stdin-open`), so a container that
/// is not reading its PTY slave cannot hang detach indefinitely.
const PTY_DETACH_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn pump_pty(
    master: std::os::fd::OwnedFd,
    opts: StreamOptions,
    exit: crate::backend::ExitFuture,
    tx: &mpsc::Sender<ChannelMsg>,
    mut rx: mpsc::Receiver<ChannelMsg>,
    stdin_stalled: Option<watch::Sender<bool>>,
    mut resize_rx: Option<watch::Receiver<Option<TerminalSize>>>,
    max_ws_message: usize,
    detach_on_stdin_close: bool,
) -> Result<i32, crate::error::BackendError> {
    let master_io = match FdIo::new(master) {
        Ok(io) => Arc::new(io),
        Err(e) => return Err(crate::error::BackendError::from(e)),
    };
    let reader_io = Arc::clone(&master_io);
    let out_tx = tx.clone();
    let done_fut = async move {
        let out_fut = async move {
            if opts.stdout {
                pump_fd_out(&reader_io, Channel::Stdout, &out_tx, None).await;
            }
        };
        let ((), exit_res) = tokio::join!(out_fut, exit);
        exit_res
    };

    // Unrequested PTY output is still drained concurrently with exit (upstream
    // `io.Discard`), never awaited for EOF: a process writing more than the PTY
    // buffer never deadlocks, and a background child holding the slave cannot
    // keep the session open.
    let discard_io = (!opts.stdout).then(|| Arc::clone(&master_io));
    let discard_fut = async move {
        if let Some(fd) = discard_io {
            drain_fd_ref(&fd).await;
        }
        core::future::pending::<()>().await;
    };

    let stdin_queue = Arc::new(PtyStdinQueue::new(max_ws_message));
    let ctrl_queue = Arc::clone(&stdin_queue);
    let ctrl_io = Arc::clone(&master_io);
    let ctrl_fut = async move {
        let mut stdin_open = opts.stdin;
        let mut detached = false;
        while let Some(msg) = rx.recv().await {
            match msg {
                ChannelMsg::Data(Channel::Stdin, data) if stdin_open => {
                    ctrl_queue.push(data, stdin_stalled.as_ref()).await;
                }
                ChannelMsg::Resize(size) => {
                    drop(set_tty_size(ctrl_io.fd(), size));
                }
                ChannelMsg::Close(Channel::Stdin) if stdin_open => {
                    stdin_open = false;
                    if detach_on_stdin_close {
                        detached = true;
                        break;
                    }
                    ctrl_queue.request_eof();
                }
                _ => {}
            }
        }
        if let Some(ref flag) = stdin_stalled {
            flag.send_replace(false);
        }
        ctrl_queue.finish_input();
        detached
    };

    // Out-of-band resize channel: TIOCSWINSZ preempts full stdin without ever dropping
    // a single byte of client stdin.
    let resize_io = Arc::clone(&master_io);
    let resize_fut = async move {
        let Some(ref mut rrx) = resize_rx else {
            return;
        };
        if let Some(size) = *rrx.borrow_and_update() {
            drop(set_tty_size(resize_io.fd(), size));
        }
        while rrx.changed().await.is_ok() {
            if let Some(size) = *rrx.borrow_and_update() {
                drop(set_tty_size(resize_io.fd(), size));
            }
        }
    };

    let writer_io = Arc::clone(&master_io);
    let writer_fut = async move {
        let mut at_line_start = true;
        while let Some(msg) = stdin_queue.next().await {
            match msg {
                PtyStdinMsg::Data(data) => {
                    if data.is_empty() {
                        continue;
                    }
                    if writer_io.write_all(&data).await.is_err() {
                        break;
                    }
                    at_line_start = data
                        .last()
                        .copied()
                        .is_some_and(|b| b == b'\n' || b == b'\r');
                }
                PtyStdinMsg::Close => {
                    send_pty_eof_if_canonical(&writer_io, at_line_start).await;
                    break;
                }
            }
        }
        stdin_queue.close_writer();
    };

    tokio::pin!(done_fut);
    tokio::pin!(discard_fut);
    tokio::pin!(ctrl_fut);
    tokio::pin!(resize_fut);
    tokio::pin!(writer_fut);

    let mut ctrl_active = true;
    let mut resize_active = true;
    let mut writer_active = opts.stdin;
    let mut detach_after_writer = false;
    let detach_deadline = tokio::time::sleep(PTY_DETACH_DRAIN_TIMEOUT);
    tokio::pin!(detach_deadline);
    loop {
        tokio::select! {
            exit_res = &mut done_fut => return exit_res,
            () = &mut discard_fut => {}
            () = &mut resize_fut, if resize_active => {
                resize_active = false;
            }
            detached = &mut ctrl_fut, if ctrl_active => {
                ctrl_active = false;
                if detached {
                    if !writer_active {
                        return Ok(0);
                    }
                    // Wait (bounded) for `writer_fut` to drain any already-queued
                    // stdin chunks (ctrl_fut already closed input without pushing VEOF).
                    detach_deadline
                        .as_mut()
                        .reset(tokio::time::Instant::now() + PTY_DETACH_DRAIN_TIMEOUT);
                    detach_after_writer = true;
                }
            }
            () = &mut writer_fut, if writer_active => {
                writer_active = false;
                if detach_after_writer {
                    return Ok(0);
                }
            }
            () = &mut detach_deadline, if detach_after_writer => {
                return Ok(0);
            }
        }
    }
}

/// The descriptors [`pump_pipes`] drives.
struct PipeStdio {
    stdin: Option<std::os::fd::OwnedFd>,
    stdout: Option<std::os::fd::OwnedFd>,
    stderr: Option<std::os::fd::OwnedFd>,
    /// A running TTY container's master, resized on channel `4` / out-of-band
    /// resize events ([`ProcessStdio::AttachTty`]); never read here.
    tty_master: Option<std::os::fd::OwnedFd>,
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn pump_pipes(
    pipes: PipeStdio,
    opts: StreamOptions,
    exit: crate::backend::ExitFuture,
    tx: &mpsc::Sender<ChannelMsg>,
    mut rx: mpsc::Receiver<ChannelMsg>,
    stdin_stalled: Option<watch::Sender<bool>>,
    mut resize_rx: Option<watch::Receiver<Option<TerminalSize>>>,
    detach_on_stdin_close: bool,
) -> Result<i32, crate::error::BackendError> {
    let PipeStdio {
        stdin,
        stdout,
        stderr,
        tty_master,
    } = pipes;
    let master = tty_master.as_ref();
    let stdin_io = if opts.stdin {
        stdin
            .map(FdIo::new)
            .transpose()
            .map_err(crate::error::BackendError::from)?
    } else {
        None
    };
    // An output the client did not ask for is still DRAINED (upstream's
    // `io.Discard`): a held but unread pipe would block the process once it
    // fills (~64 KiB), and closing it early could kill it with `SIGPIPE`.
    let (stdout, stdout_unread) = if opts.stdout {
        (stdout, None)
    } else {
        (None, stdout)
    };
    let (stderr, stderr_unread) = if opts.stderr {
        (stderr, None)
    } else {
        (None, stderr)
    };
    let stdout_io = stdout
        .map(FdIo::new)
        .transpose()
        .map_err(crate::error::BackendError::from)?;
    let stderr_io = stderr
        .map(FdIo::new)
        .transpose()
        .map_err(crate::error::BackendError::from)?;
    let discard_out = stdout_unread
        .map(FdIo::new)
        .transpose()
        .map_err(crate::error::BackendError::from)?;
    let discard_err = stderr_unread
        .map(FdIo::new)
        .transpose()
        .map_err(crate::error::BackendError::from)?;

    // An attached TTY's output is interactive: never delayed. Plain pipes coalesce a
    // burst's back-to-back writes into one frame ([`PIPE_OUTPUT_COALESCE`]).
    let out_coalesce = if master.is_some() {
        None
    } else {
        Some(PIPE_OUTPUT_COALESCE)
    };
    let out_tx = tx.clone();
    let err_tx = tx.clone();
    let done_fut = async move {
        let out_fut = async move {
            if let Some(fd) = stdout_io {
                pump_fd_out(&fd, Channel::Stdout, &out_tx, out_coalesce).await;
            }
        };
        let err_fut = async move {
            if let Some(fd) = stderr_io {
                pump_fd_out(&fd, Channel::Stderr, &err_tx, Some(PIPE_OUTPUT_COALESCE)).await;
            }
        };
        let ((), (), exit_res) = tokio::join!(out_fut, err_fut, exit);
        exit_res
    };

    // Drive stdin writes independently of stdout/stderr reads so a blocked stdin pipe
    // never stalls stdout/stderr draining (zero full-duplex deadlock).
    let stdin_fut = async move {
        let mut stdin_io = stdin_io;
        while let Some(msg) = rx.recv().await {
            match msg {
                ChannelMsg::Data(Channel::Stdin, data) => {
                    if let Some(ref s) = stdin_io {
                        if let Some(ref flag) = stdin_stalled {
                            flag.send_replace(true);
                        }
                        let write_res = s.write_all(&data).await;
                        if let Some(ref flag) = stdin_stalled {
                            flag.send_replace(false);
                        }
                        if write_res.is_err() {
                            stdin_io = None;
                        }
                    }
                }
                ChannelMsg::Close(Channel::Stdin) => {
                    // Drop write end immediately so the process receives EOF on stdin
                    // (for an attached TTY or `stdinOnce: false` attach, this only ends
                    // this session's input; when `detach_on_stdin_close` is set, detach
                    // the attach session like upstream `containerd` `ContainerIO.Attach`).
                    stdin_io = None;
                    if detach_on_stdin_close {
                        if let Some(ref flag) = stdin_stalled {
                            flag.send_replace(false);
                        }
                        return true;
                    }
                }
                ChannelMsg::Resize(size) => {
                    if let Some(m) = master {
                        drop(set_tty_size(m, size));
                    }
                }
                _ => {}
            }
        }
        if let Some(ref flag) = stdin_stalled {
            flag.send_replace(false);
        }
        drop(stdin_io);
        false
    };

    // Out-of-band resize (WebSocket): never queued behind a blocked stdin write.
    let resize_fut = async move {
        let (Some(m), Some(rrx)) = (master, resize_rx.as_mut()) else {
            return;
        };
        if let Some(size) = *rrx.borrow_and_update() {
            drop(set_tty_size(m, size));
        }
        while rrx.changed().await.is_ok() {
            if let Some(size) = *rrx.borrow_and_update() {
                drop(set_tty_size(m, size));
            }
        }
    };

    // Drained alongside the session, never awaited for EOF: a background child
    // still holding an unrequested pipe cannot keep the session open.
    let discard_fut = async move {
        tokio::join!(drain_fd(discard_out), drain_fd(discard_err));
        core::future::pending::<()>().await;
    };

    tokio::pin!(done_fut);
    tokio::pin!(stdin_fut);
    tokio::pin!(discard_fut);
    tokio::pin!(resize_fut);

    let mut stdin_active = true;
    let mut resize_active = true;
    loop {
        tokio::select! {
            exit_res = &mut done_fut => return exit_res,
            detached = &mut stdin_fut, if stdin_active => {
                stdin_active = false;
                if detached {
                    return Ok(0);
                }
            }
            () = &mut resize_fut, if resize_active => {
                resize_active = false;
            }
            () = &mut discard_fut => {}
        }
    }
}

/// Reads `fd` to EOF, discarding every byte.
async fn drain_fd_ref(fd: &FdIo) {
    let mut buf = vec![0u8; IO_CHUNK_BYTES];
    while matches!(fd.read(&mut buf).await, Ok(n) if n > 0) {}
}

/// Reads `fd` (if any) to EOF, discarding every byte.
async fn drain_fd(fd: Option<FdIo>) {
    if let Some(fd) = fd {
        drain_fd_ref(&fd).await;
    }
}

/// Pipe (non-TTY) output read within this window of a burst's first read
/// rides the same frame.
///
/// A program's last writes before it exits are typically separate `write(2)`s
/// microseconds apart, e.g. `gzip.Writer.Close` flushes the final deflate block
/// and only then writes the 8-byte CRC32/ISIZE trailer. A reader that wakes
/// between the two would otherwise ship the trailer as its own frame. Consumers
/// such as `sonobuoy retrieve` stop at the tar EOF inside the gzip stream and then
/// reject any non-zero byte still unread on the exec stdout pipe ("non-zero data
/// (byte N) read after tar EOF"). They only work when the stream's tail arrives in
/// the same frame as the data before it. Upstream's multi-hop CRI path
/// (shim → fifo → containerd → kubelet) coalesces those writes in practice.
/// This window gives the single-hop fd pump the same tail framing. Interactive
/// TTY output is never delayed ([`pump_pty`] passes no window).
pub(crate) const PIPE_OUTPUT_COALESCE: Duration = Duration::from_millis(5);

/// Largest coalesced pipe-output frame (upstream `io.Copy` buffer size).
const PIPE_OUTPUT_FRAME_BYTES: usize = 32 * 1024;

/// Forwards `fd` to EOF as `channel` data, byte-exact: every byte read is sent once,
/// in order, and nothing else is ever added to the channel.
///
/// With `coalesce`, after a burst's first read the pump keeps reading for up to
/// that long (or until [`PIPE_OUTPUT_FRAME_BYTES`] are buffered, or EOF), so
/// back-to-back writes, notably a program's final writes before it exits, leave
/// as one frame ([`PIPE_OUTPUT_COALESCE`]).
async fn pump_fd_out(
    fd: &FdIo,
    channel: Channel,
    tx: &mpsc::Sender<ChannelMsg>,
    coalesce: Option<Duration>,
) {
    let Some(window) = coalesce else {
        let mut buf = vec![0u8; IO_CHUNK_BYTES];
        loop {
            match fd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let slice = buf.get(..n).unwrap_or_default();
                    if tx
                        .send(ChannelMsg::Data(channel, Bytes::copy_from_slice(slice)))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
        return;
    };
    let mut buf = vec![0u8; PIPE_OUTPUT_FRAME_BYTES];
    loop {
        let mut filled = match fd.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        let mut eof = false;
        let deadline = tokio::time::Instant::now() + window;
        while let Some(room) = buf.get_mut(filled..).filter(|r| !r.is_empty()) {
            // `FdIo::read` is cancel safe: the syscall runs inside one poll.
            match tokio::time::timeout_at(deadline, fd.read(room)).await {
                Err(_elapsed) => break,
                Ok(Ok(0) | Err(_)) => {
                    eof = true;
                    break;
                }
                Ok(Ok(n)) => filled += n,
            }
        }
        let frame = Bytes::copy_from_slice(buf.get(..filled).unwrap_or_default());
        if tx.send(ChannelMsg::Data(channel, frame)).await.is_err() || eof {
            return;
        }
    }
}

pub(crate) fn upgrade_error_response(err: &UpgradeError) -> Response<ResBody> {
    let mut resp = body::text(err.status, format!("{}\n", err.reason));
    if let Some(allow) = err.allow {
        resp.headers_mut()
            .insert(ALLOW, HeaderValue::from_static(allow));
    }
    for proto in err.accepted_protocols {
        resp.headers_mut().append(
            HeaderName::from_static(HEADER_ACCEPTED_STREAM_PROTOCOLS),
            HeaderValue::from_static(proto),
        );
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_ws_key_validation() {
        assert!(is_valid_ws_key("dGhlIHNhbXBsZSBub25jZQ=="));
        assert!(is_valid_ws_key("AAAAAAAAAAAAAAAAAAAAAA=="));
        assert!(is_valid_ws_key("/////////////////////w=="));
        // Wrong length
        assert!(!is_valid_ws_key(""));
        assert!(!is_valid_ws_key("short"));
        assert!(!is_valid_ws_key("dGhlIHNhbXBsZSBub25jZQ==="));
        // Missing padding
        assert!(!is_valid_ws_key("dGhlIHNhbXBsZSBub25jZQAA"));
        // Invalid base64 char
        assert!(!is_valid_ws_key("dGhlIHNhbXBsZSBub25j!Q=="));
        // Non-zero trailing padding bits ('R' has value 17 -> 17 & 0x0f != 0)
        assert!(!is_valid_ws_key("dGhlIHNhbXBsZSBub25jZR=="));
    }

    #[test]
    fn upgrade_negotiation_ws_spdy_method_and_exact_protocol_echo() {
        let mut h = HeaderMap::new();
        h.insert(HOST, HeaderValue::from_static("localhost:10250"));
        h.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
        h.insert(UPGRADE, HeaderValue::from_static("websocket"));
        h.insert(
            HeaderName::from_static(HEADER_WS_VERSION),
            HeaderValue::from_static("13"),
        );
        h.insert(
            HeaderName::from_static(HEADER_WS_KEY),
            HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="),
        );
        h.insert(
            HeaderName::from_static("sec-websocket-protocol"),
            HeaderValue::from_static("v5.channel.k8s.io, v4.channel.k8s.io"),
        );
        let up = negotiate_upgrade(Version::HTTP_11, &Method::GET, &h).unwrap();
        assert_eq!(
            up,
            ExecUpgrade::WebSocket {
                protocol: StreamProtocol::V5,
                wire_protocol: "v5.channel.k8s.io",
                accept: "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=".into(),
            }
        );

        // HTTP/1.0 WebSocket upgrade rejected with 400 (RFC 6455 §4.2.1).
        assert_eq!(
            negotiate_upgrade(Version::HTTP_10, &Method::GET, &h)
                .unwrap_err()
                .status,
            StatusCode::BAD_REQUEST
        );

        // Missing or empty Host header rejected with 400 (RFC 6455 §4.2.1).
        let mut no_host = h.clone();
        no_host.remove(HOST);
        assert_eq!(
            negotiate_upgrade(Version::HTTP_11, &Method::GET, &no_host)
                .unwrap_err()
                .status,
            StatusCode::BAD_REQUEST
        );
        no_host.insert(HOST, HeaderValue::from_static("   "));
        assert_eq!(
            negotiate_upgrade(Version::HTTP_11, &Method::GET, &no_host)
                .unwrap_err()
                .status,
            StatusCode::BAD_REQUEST
        );

        // POST with Upgrade: websocket must be rejected with 405 Method Not Allowed.
        let err = negotiate_upgrade(Version::HTTP_11, &Method::POST, &h).unwrap_err();
        assert_eq!(err.status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(err.allow, Some("GET"));

        // Exact client-offered token `v1.channel.k8s.io` must be echoed verbatim (not rewritten to `channel.k8s.io`).
        h.insert(
            HeaderName::from_static("sec-websocket-protocol"),
            HeaderValue::from_static("v1.channel.k8s.io"),
        );
        let up_v1 = negotiate_upgrade(Version::HTTP_11, &Method::GET, &h).unwrap();
        assert_eq!(
            up_v1,
            ExecUpgrade::WebSocket {
                protocol: StreamProtocol::V1,
                wire_protocol: "v1.channel.k8s.io",
                accept: "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=".into(),
            }
        );
        let resp = upgrade_response(&up_v1);
        assert_eq!(
            resp.headers().get("sec-websocket-protocol").unwrap(),
            "v1.channel.k8s.io"
        );

        // Invalid Sec-WebSocket-Key rejected with 400.
        h.insert(
            HeaderName::from_static(HEADER_WS_KEY),
            HeaderValue::from_static("not-16-bytes"),
        );
        assert_eq!(
            negotiate_upgrade(Version::HTTP_11, &Method::GET, &h)
                .unwrap_err()
                .status,
            StatusCode::BAD_REQUEST
        );

        // Non-upgrade rejected.
        assert!(negotiate_upgrade(Version::HTTP_11, &Method::GET, &HeaderMap::new()).is_err());
    }

    #[test]
    fn spdy_upgrade_requires_http11_and_single_non_empty_host() {
        let mut spdy = HeaderMap::new();
        spdy.insert(HOST, HeaderValue::from_static("localhost:10250"));
        spdy.insert(CONNECTION, HeaderValue::from_static("keep-alive, Upgrade"));
        spdy.insert(UPGRADE, HeaderValue::from_static("SPDY/3.1"));
        spdy.insert(
            HeaderName::from_static(HEADER_STREAM_PROTOCOL),
            HeaderValue::from_static("v5.channel.k8s.io, v4.channel.k8s.io"),
        );
        assert_eq!(
            negotiate_upgrade(Version::HTTP_11, &Method::POST, &spdy).unwrap(),
            ExecUpgrade::Spdy {
                protocol: StreamProtocol::V4,
                wire_protocol: "v4.channel.k8s.io",
            }
        );
        assert_eq!(
            negotiate_upgrade(Version::HTTP_10, &Method::POST, &spdy)
                .unwrap_err()
                .status,
            StatusCode::BAD_REQUEST
        );
        let mut spdy_no_host = spdy.clone();
        spdy_no_host.remove(HOST);
        assert_eq!(
            negotiate_upgrade(Version::HTTP_11, &Method::POST, &spdy_no_host)
                .unwrap_err()
                .status,
            StatusCode::BAD_REQUEST
        );
        spdy_no_host.insert(HOST, HeaderValue::from_static("   "));
        assert_eq!(
            negotiate_upgrade(Version::HTTP_11, &Method::POST, &spdy_no_host)
                .unwrap_err()
                .status,
            StatusCode::BAD_REQUEST
        );
        let mut spdy_dup_host = spdy.clone();
        spdy_dup_host.append(HOST, HeaderValue::from_static("other:10250"));
        assert_eq!(
            negotiate_upgrade(Version::HTTP_11, &Method::POST, &spdy_dup_host)
                .unwrap_err()
                .status,
            StatusCode::BAD_REQUEST
        );
    }

    /// R1 P1-5: a stdout-only session whose process first writes far more than a
    /// pipe buffer to its (unrequested) stderr neither hangs nor leaks the
    /// stderr bytes: the unrequested pipe is drained to nothing (upstream
    /// `io.Discard`), then stdout and the exit code arrive.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unrequested_stderr_flood_is_drained_not_blocking() {
        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("head -c 262144 /dev/zero >&2; echo out-marker; exit 0")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sh");
        let stdout = child.stdout.take().map(std::os::fd::OwnedFd::from);
        let stderr = child.stderr.take().map(std::os::fd::OwnedFd::from);
        let exit: crate::backend::ExitFuture = Box::pin(async move {
            let status = tokio::task::spawn_blocking(move || child.wait())
                .await
                .expect("join")
                .expect("wait");
            Ok(status.code().unwrap_or(-1))
        });
        let (tx, mut out_rx) = mpsc::channel(1024);
        let (_stdin_tx, stdin_rx) = mpsc::channel(1);
        let opts = StreamOptions {
            stdin: false,
            stdout: true,
            stderr: false,
            tty: false,
        };
        let code = tokio::time::timeout(
            Duration::from_secs(30),
            pump_pipes(
                PipeStdio {
                    stdin: None,
                    stdout,
                    stderr,
                    tty_master: None,
                },
                opts,
                exit,
                &tx,
                stdin_rx,
                None,
                None,
                false,
            ),
        )
        .await
        .expect("a stdout-only exec flooding stderr must not hang")
        .expect("exit");
        assert_eq!(code, 0);
        drop(tx);
        let mut stdout_bytes = Vec::new();
        while let Some(msg) = out_rx.recv().await {
            match msg {
                ChannelMsg::Data(Channel::Stdout, b) => stdout_bytes.extend_from_slice(&b),
                ChannelMsg::Data(Channel::Stderr, b) => {
                    panic!("unrequested stderr leaked {} bytes", b.len())
                }
                _ => {}
            }
        }
        assert_eq!(stdout_bytes, b"out-marker\n");
    }

    /// `sonobuoy retrieve` regression ("non-zero data \r (byte 13) read after tar
    /// EOF"): `/sonobuoy splat` writes a gzip'd tar to exec stdout, and its final
    /// deflate flush and 8-byte gzip trailer are separate `write(2)`s. Stdout must
    /// be byte-exact (every byte once, in order, nothing appended after the
    /// end-of-archive NUL blocks). The trailer must leave in the same frame as the
    /// bytes before it, never alone, because the client stops reading at tar EOF
    /// and rejects any non-zero byte still unread.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pipe_stdout_is_byte_exact_and_never_strands_the_trailing_write() {
        use std::os::fd::OwnedFd;

        fn write_all(fd: &OwnedFd, mut data: &[u8]) {
            while !data.is_empty() {
                let n = rustix::io::write(fd, data).expect("write pipe");
                data = data.get(n..).unwrap_or_default();
            }
        }

        // Pseudo-binary body (every byte value, NULs, `\n`, `\r`), then a final
        // "deflate block" ending in two 512-byte NUL tar EOF blocks, then the
        // trailer as its own write.
        let body: Vec<u8> = (0..20_000u32)
            .map(|i| u8::try_from((i * 7 + i / 3) % 256).unwrap_or(0))
            .collect();
        let mut last_block: Vec<u8> = (0..300u32)
            .map(|i| u8::try_from((i * 13) % 256).unwrap_or(0))
            .collect();
        last_block.extend_from_slice(&[0u8; 1024]);
        let trailer: [u8; 8] = [0x0d, 0x0a, 0xff, 0x00, 0x01, 0x80, 0x0d, 0x7f];
        let mut expected = body.clone();
        expected.extend_from_slice(&last_block);
        expected.extend_from_slice(&trailer);

        let (out_r, out_w) = rustix::pipe::pipe().expect("pipe");
        let (written_tx, written_rx) = tokio::sync::oneshot::channel::<()>();
        let (body_w, last_w) = (body.clone(), last_block.clone());
        std::thread::spawn(move || {
            // Small writes like Go's flate bit writer (~240 B each).
            for chunk in body_w.chunks(240) {
                write_all(&out_w, chunk);
            }
            // Let the pump flush the body, then the program's final writes.
            std::thread::sleep(Duration::from_millis(60));
            for chunk in last_w.chunks(240) {
                write_all(&out_w, chunk);
            }
            write_all(&out_w, &trailer);
            drop(out_w); // the process exits: EOF
            let _sent = written_tx.send(());
        });
        let exit: crate::backend::ExitFuture = Box::pin(async move {
            drop(written_rx.await);
            Ok(0)
        });
        let (tx, mut out_rx) = mpsc::channel(4096);
        let (_stdin_tx, stdin_rx) = mpsc::channel(1);
        let opts = StreamOptions {
            stdin: false,
            stdout: true,
            stderr: false,
            tty: false,
        };
        let code = tokio::time::timeout(
            Duration::from_secs(30),
            pump_pipes(
                PipeStdio {
                    stdin: None,
                    stdout: Some(out_r),
                    stderr: None,
                    tty_master: None,
                },
                opts,
                exit,
                &tx,
                stdin_rx,
                None,
                None,
                false,
            ),
        )
        .await
        .expect("pipe exec must finish")
        .expect("exit");
        assert_eq!(code, 0);
        drop(tx);
        let mut frames: Vec<Bytes> = Vec::new();
        while let Some(msg) = out_rx.recv().await {
            match msg {
                ChannelMsg::Data(Channel::Stdout, b) => frames.push(b),
                other => panic!("unexpected message on a stdout-only exec: {other:?}"),
            }
        }
        let got: Vec<u8> = frames.iter().flat_map(|f| f.iter().copied()).collect();
        assert_eq!(got.len(), expected.len(), "stdout byte count");
        assert!(got == expected, "stdout must be byte-exact");
        assert!(frames.iter().all(|f| !f.is_empty()), "no empty frames");
        let last = frames.last().expect("at least one frame");
        assert!(
            last.ends_with(&trailer) && last.len() >= last_block.len() + trailer.len(),
            "the trailing write must share a frame with the final block (last frame {} B)",
            last.len()
        );
    }

    async fn collect_ws_exec_no_255<R: AsyncRead + Unpin>(
        client_io: &mut R,
        ws: &mut rk_stream::ws::frame::WsCodec,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        use bytes::BytesMut;
        use rk_stream::channel::CLOSE_CHANNEL;
        use rk_stream::ws::frame::Message;
        use tokio::io::AsyncReadExt as _;

        let mut buf = BytesMut::new();
        let (mut got_out, mut got_err, mut got_status, mut closed) =
            (Vec::new(), Vec::new(), Vec::new(), false);
        tokio::time::timeout(Duration::from_secs(10), async {
            while !closed {
                while let Some(msg) = ws.decode(&mut buf).unwrap() {
                    match msg {
                        Message::Binary(p) => {
                            if let Some((&ch, body)) = p.split_first() {
                                assert_ne!(
                                    ch, CLOSE_CHANNEL,
                                    "server must not emit channel 255 on v5 exec: {p:?}"
                                );
                                match ch {
                                    1 => got_out.extend_from_slice(body),
                                    2 => got_err.extend_from_slice(body),
                                    3 => got_status.extend_from_slice(body),
                                    _ => panic!("unexpected exec channel {ch}: {p:?}"),
                                }
                            }
                        }
                        Message::Close(_) => closed = true,
                        _ => {}
                    }
                }
                if !closed {
                    let n = client_io.read_buf(&mut buf).await.unwrap();
                    assert_ne!(n, 0, "EOF before Close");
                }
            }
        })
        .await
        .expect("v5 ws exec did not close");
        (got_out, got_err, got_status)
    }

    /// Regression for upstream `client-go/tools/remotecommand/websocket.go`:
    /// direct kubelet WebSocket `v5.channel.k8s.io` exec honors client → server
    /// `[255, 0]` stdin half-close while never emitting channel `255` frames
    /// server → client.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ws_v5_exec_never_emits_channel_255_while_accepting_stdin_close() {
        use bytes::BytesMut;
        use rk_stream::channel::{CLOSE_CHANNEL, status};
        use rk_stream::ws::frame::{Message, WsCodec};
        use tokio::io::AsyncWriteExt as _;

        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("cat; echo out; echo err >&2; exit 3")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sh");
        let proc_io = ProcessIo {
            stdio: ProcessStdio::Pipes {
                stdin: child.stdin.take().map(std::os::fd::OwnedFd::from),
                stdout: child.stdout.take().map(std::os::fd::OwnedFd::from),
                stderr: child.stderr.take().map(std::os::fd::OwnedFd::from),
            },
            exit: Box::pin(async move {
                let st = tokio::task::spawn_blocking(move || child.wait())
                    .await
                    .expect("join")
                    .expect("wait");
                Ok(st.code().unwrap_or(-1))
            }),
            detach_on_stdin_close: false,
        };
        let opts = StreamOptions {
            stdin: true,
            stdout: true,
            stderr: true,
            tty: false,
        };
        let (server_io, mut client_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(serve_websocket(
            server_io,
            StreamProtocol::V5,
            opts,
            proc_io,
            1 << 20,
        ));
        let mut ws = WsCodec::new(Role::Client, 1 << 20);
        let mut out = BytesMut::new();
        ws.encode(&Message::Binary(Bytes::from_static(b"\x00hi\n")), &mut out);
        ws.encode(
            &Message::Binary(Bytes::from_static(&[CLOSE_CHANNEL, 0])),
            &mut out,
        );
        client_io.write_all(&out).await.unwrap();
        client_io.flush().await.unwrap();

        let (got_out, got_err, got_status) = collect_ws_exec_no_255(&mut client_io, &mut ws).await;
        assert_eq!(got_out, b"hi\nout\n");
        assert_eq!(got_err, b"err\n");
        assert_eq!(
            status::parse(&got_status).unwrap(),
            status::Outcome::ExitCode(3)
        );
        drop(client_io);
        tokio::time::timeout(Duration::from_secs(5), srv)
            .await
            .expect("server task did not finish")
            .unwrap()
            .unwrap();
    }

    /// R2 P1-1: a valid TTY session with `stdin=true, stdout=false` whose
    /// process floods far more than the kernel PTY buffer neither deadlocks
    /// nor forwards any output: the PTY master is drained and discarded
    /// concurrently with process exit.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unrequested_pty_output_flood_is_drained_not_deadlocking() {
        use rustix::pty::OpenptFlags;

        let master =
            rustix::pty::openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
                .expect("openpt");
        rustix::pty::grantpt(&master).expect("grantpt");
        rustix::pty::unlockpt(&master).expect("unlockpt");
        let slave = rustix::pty::ioctl_tiocgptpeer(
            &master,
            OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC,
        )
        .expect("tiocgptpeer");
        let slave_out = slave.try_clone().expect("clone slave stdout");
        let slave_err = slave.try_clone().expect("clone slave stderr");
        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("head -c 262144 /dev/zero | tr '\\0' 'A'; exit 7")
            .stdin(std::process::Stdio::from(slave))
            .stdout(std::process::Stdio::from(slave_out))
            .stderr(std::process::Stdio::from(slave_err))
            .spawn()
            .expect("spawn sh on pty");
        let exit: crate::backend::ExitFuture = Box::pin(async move {
            let status = tokio::task::spawn_blocking(move || child.wait())
                .await
                .expect("join")
                .expect("wait");
            Ok(status.code().unwrap_or(-1))
        });
        let (tx, mut out_rx) = mpsc::channel(1024);
        let (_stdin_tx, stdin_rx) = mpsc::channel(1);
        let opts = StreamOptions {
            stdin: true,
            stdout: false,
            stderr: false,
            tty: true,
        };
        let code = tokio::time::timeout(
            Duration::from_secs(30),
            pump_pty(
                master,
                opts,
                exit,
                &tx,
                stdin_rx,
                None,
                None,
                1 << 20,
                false,
            ),
        )
        .await
        .expect("a tty+stdin-only exec flooding the PTY must not deadlock")
        .expect("exit");
        assert_eq!(code, 7);
        drop(tx);
        if let Some(msg) = out_rx.recv().await {
            panic!("unrequested PTY output leaked: {msg:?}");
        }
    }

    /// R3 P1-5: attaching to a running `tty: true` container forwards the
    /// runtime's output pipe (never the master's echo), writes stdin to the
    /// terminal, applies in-band and out-of-band resizes to the master, and a
    /// stdin half-close only ends this session's input: no `VEOF` reaches the
    /// container's terminal.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attach_tty_forwards_output_writes_stdin_resizes_and_never_sends_veof() {
        use rustix::pty::OpenptFlags;
        use std::os::fd::OwnedFd;

        async fn wait_winsize(fd: &OwnedFd, cols: u16, rows: u16) {
            for _ in 0..1000 {
                let ws = rustix::termios::tcgetwinsize(fd).expect("tcgetwinsize");
                if (ws.ws_col, ws.ws_row) == (cols, rows) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("terminal never resized to {cols}x{rows}");
        }

        let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
        let master = rustix::pty::openpt(flags).expect("openpt");
        rustix::pty::grantpt(&master).expect("grantpt");
        rustix::pty::unlockpt(&master).expect("unlockpt");
        let slave = rustix::pty::ioctl_tiocgptpeer(&master, flags).expect("tiocgptpeer");
        let (out_r, out_w) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).expect("output pipe");
        let (exit_tx, exit_rx) = tokio::sync::oneshot::channel::<i32>();
        let exit: crate::backend::ExitFuture =
            Box::pin(async move { Ok(exit_rx.await.unwrap_or(-1)) });
        let pipes = PipeStdio {
            stdin: Some(master.try_clone().expect("dup master for stdin")),
            stdout: Some(out_r),
            stderr: None,
            tty_master: Some(master.try_clone().expect("dup master for resize")),
        };
        let opts = StreamOptions {
            stdin: true,
            stdout: true,
            stderr: false,
            tty: true,
        };
        let (tx, mut out_rx) = mpsc::channel(64);
        let (in_tx, in_rx) = mpsc::channel(8);
        let (resize_tx, resize_rx) = watch::channel::<Option<TerminalSize>>(None);
        let pump = tokio::spawn(async move {
            pump_pipes(pipes, opts, exit, &tx, in_rx, None, Some(resize_rx), false).await
        });

        // In-band resize, then a line of input: both reach the terminal in order.
        in_tx
            .send(ChannelMsg::Resize(TerminalSize {
                width: 100,
                height: 40,
            }))
            .await
            .expect("send resize");
        in_tx
            .send(ChannelMsg::Data(
                Channel::Stdin,
                Bytes::from_static(b"ping\n"),
            ))
            .await
            .expect("send stdin");
        let reader = slave.try_clone().expect("dup slave");
        let line = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::task::spawn_blocking(move || {
                let mut buf = [0u8; 64];
                let n = rustix::io::read(&reader, &mut buf).expect("read terminal");
                buf[..n].to_vec()
            }),
        )
        .await
        .expect("stdin never reached the container terminal")
        .expect("join");
        assert_eq!(line, b"ping\n");
        wait_winsize(&slave, 100, 40).await;

        // Output comes from the runtime's fan-out pipe only; the master's echo of
        // "ping" is never read or forwarded.
        rustix::io::write(&out_w, b"from-the-container").expect("write output");
        match tokio::time::timeout(Duration::from_secs(10), out_rx.recv())
            .await
            .expect("output never forwarded")
        {
            Some(ChannelMsg::Data(Channel::Stdout, data)) => {
                assert_eq!(&data[..], b"from-the-container");
            }
            other => panic!("expected the container output on stdout, got {other:?}"),
        }

        // A stdin half-close followed (in order) by a resize: once the resize
        // lands the close has been processed, and the terminal saw no VEOF.
        in_tx
            .send(ChannelMsg::Close(Channel::Stdin))
            .await
            .expect("send close");
        in_tx
            .send(ChannelMsg::Resize(TerminalSize {
                width: 132,
                height: 50,
            }))
            .await
            .expect("send resize");
        wait_winsize(&slave, 132, 50).await;
        rustix::io::ioctl_fionbio(&slave, true).expect("nonblocking slave");
        let mut buf = [0u8; 8];
        match rustix::io::read(&slave, &mut buf) {
            Err(e) if e == rustix::io::Errno::AGAIN => {}
            other => panic!("closing an attach's stdin must not send VEOF: {other:?}"),
        }

        // The out-of-band (WebSocket) resize path reaches the same master.
        resize_tx.send_replace(Some(TerminalSize {
            width: 80,
            height: 24,
        }));
        wait_winsize(&slave, 80, 24).await;

        drop(out_w);
        drop(in_tx);
        exit_tx.send(0).expect("exit");
        let code = tokio::time::timeout(Duration::from_secs(10), pump)
            .await
            .expect("pump never finished")
            .expect("join")
            .expect("exit code");
        assert_eq!(code, 0);
        if let Some(msg) = out_rx.recv().await {
            panic!("unexpected trailing output (master echo leaked?): {msg:?}");
        }
        drop(master);
    }

    fn exited_process(code: i32) -> ProcessIo {
        ProcessIo {
            stdio: ProcessStdio::Pipes {
                stdin: None,
                stdout: None,
                stderr: None,
            },
            exit: Box::pin(async move { Ok(code) }),
            detach_on_stdin_close: false,
        }
    }

    /// F-359 (`kubectl run --attach --leave-stdin-open`): when
    /// `detach_on_stdin_close` is set, receiving `ChannelMsg::Close(Stdin)`
    /// flushes prior stdin bytes, drops the session's stdin handle, and
    /// finishes the attach stream with `Status::success()` even though the
    /// container's stdout and exit future stay open.
    #[tokio::test]
    async fn attach_detaches_cleanly_on_stdin_close_when_leave_stdin_open() {
        let (in_r, in_w) = rustix::pipe::pipe().unwrap();
        let (_out_r_keep, out_w_keep) = rustix::pipe::pipe().unwrap();
        let (out_r, _out_w_drop) = rustix::pipe::pipe().unwrap();
        drop(_out_r_keep);
        // Hold `out_w_keep` open so stdout never hits EOF while the container stays running.
        let _keep_open = out_w_keep;

        let proc_io = ProcessIo {
            stdio: ProcessStdio::Pipes {
                stdin: Some(in_w),
                stdout: Some(out_r),
                stderr: None,
            },
            exit: Box::pin(core::future::pending()),
            detach_on_stdin_close: true,
        };
        let opts = StreamOptions {
            stdin: true,
            stdout: true,
            stderr: false,
            tty: false,
        };
        let (client_set, proc_set) = ChannelSet::pair(16);
        let pump = tokio::spawn(pump_process(
            ProcSource::Ready(proc_io),
            opts,
            proc_set,
            None,
            None,
            64 * 1024,
        ));

        client_set
            .tx
            .send(ChannelMsg::Data(
                Channel::Stdin,
                Bytes::from_static(b"abcd1234\n"),
            ))
            .await
            .unwrap();
        client_set
            .tx
            .send(ChannelMsg::Close(Channel::Stdin))
            .await
            .unwrap();

        let mut rx = client_set.rx;
        let status = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(msg) = rx.recv().await {
                if let ChannelMsg::Status(s) = msg {
                    return s;
                }
            }
            panic!("channel closed without Status");
        })
        .await
        .expect("attach must detach promptly on stdin close");
        assert!(
            std::str::from_utf8(&status)
                .unwrap_or("")
                .contains("\"Success\""),
            "expected Success status, got {:?}",
            String::from_utf8_lossy(&status)
        );
        pump.await.unwrap();

        let in_r_io = FdIo::new(in_r).unwrap();
        let mut buf = [0_u8; 32];
        let n = in_r_io.read(&mut buf).await.unwrap();
        assert_eq!(buf.get(..n).unwrap(), b"abcd1234\n");
    }

    /// A deferred TTY exec starter that records the size it was started with.
    fn recording_start(
        seen: &Arc<Mutex<Vec<Option<TerminalSize>>>>,
        result: Result<i32, &'static str>,
    ) -> DeferredExec {
        let seen = Arc::clone(seen);
        Box::new(
            move |size| -> BoxFuture<'static, Result<ProcessIo, BackendError>> {
                seen.lock().expect("seen lock").push(size);
                Box::pin(async move { result.map(exited_process).map_err(BackendError::internal) })
            },
        )
    }

    async fn final_status(rx: &mut mpsc::Receiver<ChannelMsg>) -> Bytes {
        loop {
            match rx.recv().await {
                Some(ChannelMsg::Status(status)) => return status,
                Some(_) => {}
                None => panic!("no status was sent"),
            }
        }
    }

    const TTY_OPTS: StreamOptions = StreamOptions {
        stdin: true,
        stdout: true,
        stderr: false,
        tty: true,
    };

    /// Regression (`kubectl exec -it -- stty size` printed `0 0` / failed): a
    /// deferred TTY exec is not started before the client's first resize, and is
    /// started with exactly that size.
    #[tokio::test]
    async fn deferred_tty_exec_starts_only_with_the_first_resize() {
        let (wire, proc_set) = ChannelSet::pair(CHANNEL_CAPACITY);
        let ChannelSet {
            tx: wire_tx,
            rx: mut wire_rx,
        } = wire;
        let (resize_tx, resize_rx) = watch::channel::<Option<TerminalSize>>(None);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let pump = tokio::spawn(pump_process(
            ProcSource::AwaitTtySize(recording_start(&seen, Ok(0))),
            TTY_OPTS,
            proc_set,
            None,
            Some(resize_rx),
            PTY_STDIN_MIN_QUEUE_BYTES,
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            seen.lock().expect("seen lock").is_empty(),
            "the process must not start before the client's initial size"
        );
        let size = TerminalSize {
            width: 132,
            height: 43,
        };
        resize_tx.send_replace(Some(size));
        drop(wire_tx);
        tokio::time::timeout(Duration::from_secs(5), pump)
            .await
            .expect("the session ends once the started process exits")
            .expect("pump task");
        assert_eq!(*seen.lock().expect("seen lock"), vec![Some(size)]);
        assert_eq!(
            final_status(&mut wire_rx).await,
            rk_stream::channel::status::success()
        );
    }

    /// A client that never resizes is not hung: the wait is bounded and the process
    /// then starts unsized; a vanished wire side ends the wait at once.
    #[tokio::test]
    async fn initial_tty_size_wait_is_bounded_and_ends_with_the_wire() {
        let (resize_tx, mut resize_rx) = watch::channel::<Option<TerminalSize>>(None);
        let started = tokio::time::Instant::now();
        assert_eq!(
            first_tty_size(&mut resize_rx, Duration::from_millis(150)).await,
            None
        );
        assert!(started.elapsed() >= Duration::from_millis(150));

        drop(resize_tx);
        let started = tokio::time::Instant::now();
        assert_eq!(
            first_tty_size(&mut resize_rx, Duration::from_secs(30)).await,
            None
        );
        assert!(started.elapsed() < Duration::from_secs(5));

        let (resize_tx, mut resize_rx) = watch::channel(Some(TerminalSize {
            width: 80,
            height: 24,
        }));
        assert_eq!(
            first_tty_size(&mut resize_rx, Duration::from_millis(1)).await,
            Some(TerminalSize {
                width: 80,
                height: 24
            })
        );
        drop(resize_tx);
    }

    /// A deferred start that fails after the upgrade is reported as a `Failure`
    /// status, never a silently dropped session.
    #[tokio::test]
    async fn deferred_tty_exec_start_failure_is_a_failure_status() {
        let (wire, proc_set) = ChannelSet::pair(CHANNEL_CAPACITY);
        let ChannelSet {
            tx: wire_tx,
            rx: mut wire_rx,
        } = wire;
        let (resize_tx, resize_rx) = watch::channel(Some(TerminalSize {
            width: 80,
            height: 24,
        }));
        let seen = Arc::new(Mutex::new(Vec::new()));
        tokio::time::timeout(
            Duration::from_secs(5),
            pump_process(
                ProcSource::AwaitTtySize(recording_start(&seen, Err("container is gone"))),
                TTY_OPTS,
                proc_set,
                None,
                Some(resize_rx),
                PTY_STDIN_MIN_QUEUE_BYTES,
            ),
        )
        .await
        .expect("a failed deferred start ends the session");
        drop((wire_tx, resize_tx));
        assert_eq!(seen.lock().expect("seen lock").len(), 1);
        assert_eq!(
            final_status(&mut wire_rx).await,
            rk_stream::channel::status::failure("container is gone")
        );
    }

    #[tokio::test]
    async fn pty_attach_detach_drains_queued_stdin_before_returning() {
        use rustix::pty::OpenptFlags;

        let master =
            rustix::pty::openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
                .expect("openpt");
        rustix::pty::grantpt(&master).expect("grantpt");
        rustix::pty::unlockpt(&master).expect("unlockpt");
        let slave = rustix::pty::ioctl_tiocgptpeer(
            &master,
            OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC,
        )
        .expect("tiocgptpeer");
        // Container runtime holds the PTY master open across attach/detach.
        let keepalive_master = master.try_clone().expect("clone master");
        let (tx, _out_rx) = mpsc::channel(CHANNEL_CAPACITY);
        let (in_tx, in_rx) = mpsc::channel(CHANNEL_CAPACITY);
        // Queue stdin data and immediate stdin close back-to-back before pump_pty polls.
        in_tx
            .send(ChannelMsg::Data(
                Channel::Stdin,
                Bytes::from_static(b"hello-pty\n"),
            ))
            .await
            .expect("send stdin");
        in_tx
            .send(ChannelMsg::Close(Channel::Stdin))
            .await
            .expect("send close");

        let (_exit_tx, exit_rx) =
            tokio::sync::oneshot::channel::<Result<i32, crate::error::BackendError>>();
        let exit: crate::backend::ExitFuture = Box::pin(async move {
            exit_rx
                .await
                .unwrap_or_else(|_| Err(crate::error::BackendError::internal("dropped")))
        });
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            pump_pty(
                master,
                TTY_OPTS,
                exit,
                &tx,
                in_rx,
                None,
                None,
                PTY_STDIN_MIN_QUEUE_BYTES,
                true,
            ),
        )
        .await
        .expect("pty detach must complete without waiting for container exit");
        assert_eq!(res.expect("detach succeeds with exit 0"), 0);

        let line = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(move || {
                let mut buf = [0u8; 64];
                let n = rustix::io::read(&slave, &mut buf).expect("read pty slave");
                buf.get(..n).unwrap_or(&[]).to_vec()
            }),
        )
        .await
        .expect("queued stdin must reach PTY slave before detach")
        .expect("join");
        assert_eq!(line, b"hello-pty\n");
        drop(keepalive_master);
    }

    #[tokio::test]
    async fn pty_attach_detach_bounds_drain_when_slave_is_unreadable() {
        use rustix::pty::OpenptFlags;
        use rustix::termios::{OptionalActions, tcgetattr, tcsetattr};

        let master =
            rustix::pty::openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
                .expect("openpt");
        rustix::pty::grantpt(&master).expect("grantpt");
        rustix::pty::unlockpt(&master).expect("unlockpt");
        let slave = rustix::pty::ioctl_tiocgptpeer(
            &master,
            OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC,
        )
        .expect("tiocgptpeer");
        // Raw PTY slave with no reader fills the kernel TTY input buffer well below 64 KiB.
        let mut t = tcgetattr(&slave).expect("tcgetattr");
        t.make_raw();
        tcsetattr(&slave, OptionalActions::Now, &t).expect("tcsetattr");
        let _keepalive_master = master.try_clone().expect("clone master");

        let (tx, _out_rx) = mpsc::channel(CHANNEL_CAPACITY);
        let (in_tx, in_rx) = mpsc::channel(CHANNEL_CAPACITY);
        in_tx
            .send(ChannelMsg::Data(
                Channel::Stdin,
                Bytes::from(vec![b'x'; 65_536]),
            ))
            .await
            .expect("send 64 KiB stdin");
        in_tx
            .send(ChannelMsg::Close(Channel::Stdin))
            .await
            .expect("send close");

        let (_exit_tx, exit_rx) =
            tokio::sync::oneshot::channel::<Result<i32, crate::error::BackendError>>();
        let exit: crate::backend::ExitFuture = Box::pin(async move {
            exit_rx
                .await
                .unwrap_or_else(|_| Err(crate::error::BackendError::internal("dropped")))
        });
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            pump_pty(
                master,
                TTY_OPTS,
                exit,
                &tx,
                in_rx,
                None,
                None,
                PTY_STDIN_MIN_QUEUE_BYTES,
                true,
            ),
        )
        .await
        .expect("pty detach must stay bounded even when slave is not reading");
        assert_eq!(res.expect("bounded detach succeeds with exit 0"), 0);
        drop(slave);
    }
}
