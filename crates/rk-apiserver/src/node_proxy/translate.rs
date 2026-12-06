//! Stream translation at the API server (upstream
//! `TranslateStreamCloseWebsocketRequests`, `PortForwardWebsockets` and the
//! `wsstream` log reader) for kubelets that only speak SPDY/3.1.
//!
//! * [`exec`]: a WebSocket `v1`–`v5.channel.k8s.io` exec / attach client
//!   bridged onto one SPDY session (`v1`–`v4.channel.k8s.io`). Status
//!   payloads are converted between plain-text (`< v4`) and JSON `Status`
//!   (`v4+`) framings; a v5 client's stdin half-close becomes a SPDY `FIN`.
//! * [`port_forward`]: `v4` / `v5.channel.k8s.io` port-forward framing (two
//!   channels per requested port, port-prefixed first frames; v5 adds the
//!   `[255, channel]` half-close signal both ways) bridged onto per-port SPDY
//!   `data` / `error` stream pairs.
//! * [`spdy_port_forward`]: a SPDY `portforward.k8s.io` client (raw
//!   SPDY/3.1, or `SPDY/3.1+portforward.k8s.io` over WebSocket) whose
//!   admitted `PodPortForwardOptions.ports` are restricted: its session is
//!   terminated at the API server and only stream pairs for admitted ports
//!   are re-opened on the kubelet's SPDY session (any other port gets an
//!   error-stream message and is never dialed).
//! * [`logs`]: a plain `/containerLogs` body framed as `binary.k8s.io`
//!   binary messages or `base64.binary.k8s.io` base64 text messages.
//!
//! Every bridge is bounded (fixed-capacity queues, messages of at most
//! [`super::MAX_WS_MESSAGE`] bytes) and ends with either peer, at its
//! inactivity deadline, or at server shutdown; dropping it closes both
//! connections.

use std::future::poll_fn;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use rk_stream::channel::status;
use rk_stream::spdy::exec::ExecStreams;
use rk_stream::spdy::portforward::{self as spdy_pf, PortForwardPairer, PortForwardStreams};
use rk_stream::spdy::session::{Session, SessionConfig, SpdyStream};
use rk_stream::ws::channel::{
    ExecCodec, ExecWsConfig, ExecWsOptions, PortForwardCodec, PortForwardMsg,
    serve_exec_with_options,
};
use rk_stream::ws::frame::{
    CLOSE_INTERNAL_ERROR, CLOSE_NORMAL, CLOSE_PROTOCOL_ERROR, Message, WsCodec,
};
use rk_stream::ws::handshake::PortForwardProtocol;
use rk_stream::{Channel, ChannelMsg, ChannelSet, Role, StreamOptions, StreamProtocol};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

use super::MAX_WS_MESSAGE;
use super::transport::{Activity, ProxyBody, Tracked, idle_watchdog, stopped};
use crate::error::{ApiError, ApiResult};

/// The v4 base64 channel protocol (upstream CRI `pkg/streaming/portforward/websocket.go:100`).
pub(crate) const V4_BASE64_CHANNEL: &str = "v4.base64.channel.k8s.io";
/// SPDY-over-WebSocket tunneling prefix (`apimachinery/pkg/util/portforward/constants.go:22`).
const SPDY_TUNNEL_PREFIX: &str = "SPDY/3.1+";
/// Kubernetes subprotocol suffix (`apimachinery/pkg/util/portforward/constants.go:21`).
const K8S_SUFFIX: &str = ".k8s.io";
/// Messages queued per bridge direction.
const QUEUE: usize = 16;
/// Most error-stream bytes surfaced per forwarded port.
const MAX_PORT_ERROR: usize = 4096;
/// Grace for the close handshake / trailing error text once a bridge ended.
const GRACE: Duration = Duration::from_secs(1);
/// Client → kubelet bytes queued across **all** ports of one port-forward
/// (a backpressured connection forwarding 127 ports cannot pin more).
pub(crate) const PF_UPLOAD_BUDGET: usize = 8 << 20;
// A single (maximal) client message always fits the budget: acquiring it
// can wait for other ports' uploads to drain, never deadlock.
const _: () = assert!(MAX_WS_MESSAGE <= PF_UPLOAD_BUDGET);
/// Half-formed SPDY port-forward stream pairs held per restricted session
/// (kubelet `MAX_PENDING_PAIRS`).
const PF_MAX_PENDING_PAIRS: usize = 64;
/// Concurrently bridged SPDY port-forward stream pairs per restricted
/// session (kubelet `MAX_ACTIVE_FORWARDS`).
const PF_MAX_ACTIVE_PAIRS: usize = 128;
/// Largest log chunk per WebSocket message (base64 grows it by 4/3).
const LOG_CHUNK: usize = MAX_WS_MESSAGE / 2;

/// `pods/log` WebSocket subprotocols (upstream `wsstream` reader protocols).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFraming {
    /// No subprotocol offered: binary messages, no protocol echoed.
    Default,
    /// `binary.k8s.io`: binary messages.
    Binary,
    /// `base64.binary.k8s.io`: base64 text messages.
    Base64,
}

impl LogFraming {
    /// The first offered protocol (client order) the API server supports; an
    /// offer with none supported is a `400`.
    ///
    /// # Errors
    /// Only unsupported subprotocols were offered.
    pub fn negotiate(offered: &[String]) -> ApiResult<Self> {
        if offered.is_empty() {
            return Ok(Self::Default);
        }
        offered
            .iter()
            .find_map(|p| match p.as_str() {
                "binary.k8s.io" => Some(Self::Binary),
                "base64.binary.k8s.io" => Some(Self::Base64),
                _ => None,
            })
            .ok_or_else(|| {
                ApiError::bad_request(
                    "requested protocol(s) are not supported (want binary.k8s.io or base64.binary.k8s.io)",
                )
            })
    }

    /// The `Sec-WebSocket-Protocol` to echo.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self {
            Self::Default => None,
            Self::Binary => Some("binary.k8s.io"),
            Self::Base64 => Some("base64.binary.k8s.io"),
        }
    }
}

/// WebSocket port-forward framings matching upstream
/// `pkg/registry/core/pod/rest/subresources.go:303` (`SPDY/3.1+*.k8s.io` tunnel)
/// and CRI `pkg/streaming/portforward/websocket.go:100` (`""`,
/// `v4.channel.k8s.io`, `v4.base64.channel.k8s.io`).
///
/// `v5.channel.k8s.io` is not an upstream port-forward subprotocol and is
/// rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortForwardFraming {
    /// Binary or base64 v4 channel framing (`""`, `v4.channel.k8s.io`, or
    /// `v4.base64.channel.k8s.io`); requires `?ports=`.
    Channel {
        /// Base64-encoded text frames (`v4.base64.channel.k8s.io`).
        base64: bool,
        /// Echo `Sec-WebSocket-Protocol` in `101` (`false` when client offered none).
        echo_protocol: bool,
    },
    /// `SPDY/3.1+<proto>.k8s.io`: a SPDY session tunnelled through binary
    /// WebSocket messages, spliced to the kubelet's SPDY connection as bytes.
    SpdyTunnel {
        /// Stripped SPDY protocols (`X-Stream-Protocol-Version`) to offer upstream.
        spdy_protocols: Vec<String>,
    },
}

impl PortForwardFraming {
    /// Negotiates a WebSocket port-forward framing per upstream
    /// `subresources.go:303-305`, `streamtunnel.go:119-127`, and CRI
    /// `portforward/websocket.go:100`.
    ///
    /// # Errors
    /// No supported framing offered (`400`), or channel framing without any
    /// `?ports=` (`400`, upstream `"query parameter \"port\" is required"`).
    pub fn negotiate(offered: &[String], ports: &[u16]) -> ApiResult<Self> {
        // Upstream `subresources.go:304` checks `IsWebSocketRequestWithTunnelingProtocol`
        // first (`SPDY/3.1+*.k8s.io`), routing to `TunnelingHandler` which strips the
        // `SPDY/3.1+` prefix and negotiates `X-Stream-Protocol-Version` with the kubelet.
        let spdy_protocols: Vec<String> = offered
            .iter()
            .map(|p| p.trim())
            .filter(|p| p.starts_with(SPDY_TUNNEL_PREFIX) && p.ends_with(K8S_SUFFIX))
            .filter_map(|p| p.strip_prefix(SPDY_TUNNEL_PREFIX))
            .map(str::to_owned)
            .collect();
        if !spdy_protocols.is_empty() {
            return Ok(Self::SpdyTunnel { spdy_protocols });
        }

        let framing = if offered.is_empty() {
            Self::Channel {
                base64: false,
                echo_protocol: false,
            }
        } else {
            offered
                .iter()
                .find_map(|p| match p.trim() {
                    "" => Some(Self::Channel {
                        base64: false,
                        echo_protocol: false,
                    }),
                    p if p == PortForwardProtocol::V4Channel.name() => Some(Self::Channel {
                        base64: false,
                        echo_protocol: true,
                    }),
                    V4_BASE64_CHANNEL => Some(Self::Channel {
                        base64: true,
                        echo_protocol: true,
                    }),
                    _ => None,
                })
                .ok_or_else(|| {
                    ApiError::bad_request(
                        "requested protocol(s) are not supported (want SPDY/3.1+portforward.k8s.io, v4.channel.k8s.io, v4.base64.channel.k8s.io, or empty)",
                    )
                })?
        };
        if matches!(framing, Self::Channel { .. }) && ports.is_empty() {
            return Err(ApiError::bad_request(
                "query parameter \"port\" is required",
            ));
        }
        Ok(framing)
    }

    /// The `Sec-WebSocket-Protocol` to echo for channel framings (`None` when
    /// the empty subprotocol was negotiated).
    #[must_use]
    pub fn name(&self) -> Option<&'static str> {
        match self {
            Self::Channel {
                echo_protocol: false,
                ..
            } => None,
            Self::Channel {
                base64: false,
                echo_protocol: true,
            } => Some(PortForwardProtocol::V4Channel.name()),
            Self::Channel {
                base64: true,
                echo_protocol: true,
            } => Some(V4_BASE64_CHANNEL),
            Self::SpdyTunnel { .. } => Some(PortForwardProtocol::SpdyTunnel.name()),
        }
    }
}

/// Aborts a spawned task when dropped.
struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A SPDY client session over the kubelet connection, its driver spawned.
fn spdy_session<U>(upstream: U) -> (Session, AbortOnDrop<()>)
where
    U: AsyncRead + AsyncWrite + Send + 'static,
{
    let (session, conn) = Session::new(upstream, Role::Client, SessionConfig::default());
    let task = tokio::spawn(async move {
        drop(conn.await);
    });
    (session, AbortOnDrop(task))
}

/// Normalizes a kubelet error-channel payload received under `spdy` to the
/// JSON `Status` the WebSocket codec re-encodes for the client's protocol.
fn status_json(spdy: StreamProtocol, payload: Bytes) -> Bytes {
    if spdy.json_status() {
        payload
    } else if payload.is_empty() {
        status::success()
    } else {
        status::failure(&String::from_utf8_lossy(&payload))
    }
}

/// WebSocket exec / attach ⇄ SPDY: `client` is the upgraded WebSocket
/// connection, `upstream` the upgraded kubelet connection, `(ws, spdy)`
/// their protocols, `opts` the request's channels.
///
/// Once the kubelet finished (every output channel ended, exit status
/// queued), the queued stdout / stderr / status frames keep draining to the
/// client for as long as it makes progress: only the inactivity deadline
/// (`idle`, reset by every byte written) bounds that drain. The short
/// `close_grace` for the client's Close reply starts only after every
/// queued frame and our Close have been flushed.
pub(crate) async fn exec<C, U>(
    client: C,
    upstream: U,
    (ws, spdy): (StreamProtocol, StreamProtocol),
    opts: StreamOptions,
    mut stop: watch::Receiver<Option<Instant>>,
    idle: Duration,
    close_grace: Duration,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let activity = Activity::new();
    let (session, _driver) = spdy_session(Tracked::new(upstream, activity.clone()));
    let (ws_side, bridge_side) = ChannelSet::pair(QUEUE);
    let (flushed_tx, flushed_rx) = oneshot::channel::<()>();
    let ws_task = serve_exec_with_options(
        Tracked::new(client, activity.clone()),
        Role::Server,
        ExecCodec::new(ws, Role::Server),
        ws_side,
        Some(opts),
        MAX_WS_MESSAGE,
        ExecWsOptions {
            // No liveness timers: the bridge's inactivity deadline governs.
            config: ExecWsConfig {
                pong_timeout: None,
                ..ExecWsConfig::default()
            },
            local_close_flushed: Some(flushed_tx),
            ..ExecWsOptions::default()
        },
    );
    let bridge = bridge_exec(&session, bridge_side, spdy, opts);
    let mut ws_task = core::pin::pin!(ws_task);
    let mut bridge = core::pin::pin!(bridge);
    let watchdog = idle_watchdog(&activity, idle);
    let mut watchdog = core::pin::pin!(watchdog);
    tokio::select! {
        // The client went away: nothing left to deliver.
        _ = &mut ws_task => {}
        () = &mut bridge => {
            // The kubelet finished: drain every queued frame (bounded by
            // inactivity only), then give the close handshake its grace.
            tokio::select! {
                _ = &mut ws_task => {}
                flushed = flushed_rx => {
                    if flushed.is_ok() {
                        tokio::select! {
                            _ = &mut ws_task => {}
                            () = tokio::time::sleep(close_grace) => {}
                            () = stopped(&mut stop) => {}
                            () = &mut watchdog => {}
                        }
                    }
                }
                () = stopped(&mut stop) => {}
                () = &mut watchdog => {}
            }
        }
        () = stopped(&mut stop) => {}
        () = &mut watchdog => {}
    }
    session.close();
}

/// Opens the SPDY streams and relays channel events both ways; returns once
/// the kubelet ended every output channel (after sending the final status).
async fn bridge_exec(session: &Session, ws: ChannelSet, spdy: StreamProtocol, opts: StreamOptions) {
    let ChannelSet {
        tx: to_ws,
        rx: mut from_ws,
    } = ws;
    let streams = match ExecStreams::open(session, opts, spdy).await {
        Ok(s) => s,
        Err(e) => {
            let msg = format!("error dialing the kubelet streams: {e}");
            drop(to_ws.send(ChannelMsg::Status(status::failure(&msg))).await);
            return;
        }
    };
    let (spdy_side, bridge) = ChannelSet::pair(QUEUE);
    let ChannelSet {
        tx: to_spdy,
        rx: mut from_spdy,
    } = bridge;
    let run = streams.run_client(spdy_side);
    let up = async move {
        while let Some(msg) = from_ws.recv().await {
            let forward = matches!(
                msg,
                ChannelMsg::Data(Channel::Stdin, _)
                    | ChannelMsg::Close(Channel::Stdin)
                    | ChannelMsg::Resize(_)
            );
            if forward && to_spdy.send(msg).await.is_err() {
                break;
            }
        }
        // Dropping `to_spdy` half-closes the kubelet's stdin.
        drop(to_spdy);
        core::future::pending::<()>().await;
    };
    let down = async {
        let mut sent_status = false;
        while let Some(msg) = from_spdy.recv().await {
            let msg = match msg {
                ChannelMsg::Status(payload) => {
                    sent_status = true;
                    ChannelMsg::Status(status_json(spdy, payload))
                }
                ChannelMsg::Data(Channel::Stdout | Channel::Stderr, _) => msg,
                // Upstream `v5.channel.k8s.io` remotecommand has no server → client
                // `[255, ch]` close signal (`client-go/tools/remotecommand/websocket.go`
                // logs `"Unknown stream, discarding message" id=255`); SPDY stdout /
                // stderr FINs are therefore not forwarded to the WebSocket side.
                _ => continue,
            };
            if to_ws.send(msg).await.is_err() {
                return sent_status;
            }
        }
        sent_status
    };
    let finish = async {
        let (result, sent_status) = tokio::join!(run, down);
        if !sent_status {
            let status = match result {
                Ok(()) => status::success(),
                Err(e) => status::failure(&format!("error streaming from the kubelet: {e}")),
            };
            drop(to_ws.send(ChannelMsg::Status(status)).await);
        }
    };
    tokio::select! {
        () = finish => {}
        () = up => {}
    }
}

/// Bridge output towards the WebSocket client of a port-forward.
#[derive(Debug)]
enum Out {
    Data(usize, Bytes),
    Error(usize, Bytes),
    Pong(Bytes),
    Close(u16),
}

/// WebSocket `""` / `v4.channel.k8s.io` / `v4.base64.channel.k8s.io`
/// port-forward ⇄ SPDY `portforward.k8s.io`. The forward ends (normal Close)
/// once the kubelet ended every port's data stream, or with the client.
pub(crate) async fn port_forward<C, U>(
    client: C,
    upstream: U,
    ports: Vec<u16>,
    base64: bool,
    mut stop: watch::Receiver<Option<Instant>>,
    idle: Duration,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(codec) = PortForwardCodec::new(Role::Server, ports.clone()) else {
        return;
    };
    let activity = Activity::new();
    let (session, _driver) = spdy_session(Tracked::new(upstream, activity.clone()));
    let (rd, wr) = tokio::io::split(Tracked::new(client, activity.clone()));
    let (out_tx, out_rx) = mpsc::channel::<Out>(QUEUE);
    let mut inputs = Vec::with_capacity(ports.len());
    let mut tasks = JoinSet::new();
    let budget = Arc::new(Semaphore::new(PF_UPLOAD_BUDGET));
    for (index, &port) in ports.iter().enumerate() {
        let (tx, rx) = mpsc::channel::<Upload>(QUEUE);
        inputs.push(tx);
        tasks.spawn(forward_port(
            session.clone(),
            index,
            port,
            rx,
            out_tx.clone(),
        ));
    }
    let all_done = {
        let out = out_tx.clone();
        async move {
            while tasks.join_next().await.is_some() {}
            drop(out.send(Out::Close(CLOSE_NORMAL)).await);
            core::future::pending::<()>().await;
        }
    };
    let reader = async move {
        pf_reader(rd, codec.clone(), (inputs, budget), out_tx, base64).await;
        core::future::pending::<()>().await;
    };
    let writer = pf_writer(wr, ports, base64, out_rx);
    let watchdog = idle_watchdog(&activity, idle);
    tokio::select! {
        () = writer => {}
        () = reader => {}
        () = all_done => {}
        () = stopped(&mut stop) => {}
        () = watchdog => {}
    }
    session.close();
}

/// One client upload chunk queued for a port, holding its share of the
/// connection's [`PF_UPLOAD_BUDGET`] until the kubelet stream took it.
type Upload = (Bytes, Option<OwnedSemaphorePermit>);

/// Decodes a `v4.base64.channel.k8s.io` client frame (`[channel_char, base64...]`)
/// into the raw `[channel_byte, bytes...]` representation expected by
/// [`PortForwardCodec`], matching upstream `wsstream/conn.go:375-387,446-452`.
fn decode_base64_pf_frame(raw: &[u8]) -> Option<Bytes> {
    let (&ch_byte, rest) = raw.split_first()?;
    let ch = ch_byte.checked_sub(b'0')?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(rest)
        .ok()?;
    let mut out = Vec::with_capacity(1 + decoded.len());
    out.push(ch);
    out.extend_from_slice(&decoded);
    Some(Bytes::from(out))
}

/// Encodes a channel frame as `v4.base64.channel.k8s.io` text message
/// (`string('0' + ch) + base64(data)`), matching upstream `wsstream/conn.go:402-407`.
fn encode_base64_pf_frame(ws: &mut WsCodec, ch: u8, data: &[u8], out: &mut BytesMut) {
    let b64 = base64::engine::general_purpose::STANDARD.encode(data);
    let mut text = String::with_capacity(2 + b64.len());
    if let Some(c) = char::from_u32(u32::from(b'0') + u32::from(ch)) {
        text.push(c);
    } else {
        return;
    }
    text.push_str(&b64);
    ws.encode(&Message::Text(Bytes::from(text)), out);
}

/// Decodes client messages: data to its port's SPDY stream, pings answered,
/// Close (or EOF / a protocol error) ends the forward. Queued upload bytes
/// across all ports are bounded by the shared `budget` ([`PF_UPLOAD_BUDGET`]).
async fn pf_reader<R: AsyncRead + Unpin>(
    mut rd: R,
    mut codec: PortForwardCodec,
    (inputs, budget): (Vec<mpsc::Sender<Upload>>, Arc<Semaphore>),
    out: mpsc::Sender<Out>,
    base64: bool,
) {
    let inputs: Vec<Option<mpsc::Sender<Upload>>> = inputs.into_iter().map(Some).collect();
    let mut ws = WsCodec::new(Role::Server, MAX_WS_MESSAGE);
    let mut buf = BytesMut::with_capacity(8 * 1024);
    loop {
        loop {
            match ws.decode(&mut buf) {
                Ok(Some(Message::Binary(payload))) => {
                    let frame = if base64 {
                        match decode_base64_pf_frame(&payload) {
                            Some(f) => f,
                            None => {
                                drop(out.send(Out::Close(CLOSE_PROTOCOL_ERROR)).await);
                                return;
                            }
                        }
                    } else {
                        payload
                    };
                    match codec.decode(frame) {
                        Ok(Some(PortForwardMsg::Data { index, payload })) => {
                            if let Some(Some(tx)) = inputs.get(index) {
                                let permit = match u32::try_from(payload.len()) {
                                    Ok(0) => None,
                                    Ok(n) => Arc::clone(&budget).acquire_many_owned(n).await.ok(),
                                    Err(_) => {
                                        drop(out.send(Out::Close(CLOSE_PROTOCOL_ERROR)).await);
                                        return;
                                    }
                                };
                                drop(tx.send((payload, permit)).await);
                            }
                        }
                        Ok(_) => {}
                        Err(_) => {
                            drop(out.send(Out::Close(CLOSE_PROTOCOL_ERROR)).await);
                            return;
                        }
                    }
                }
                Ok(Some(Message::Text(payload))) if base64 => {
                    let Some(frame) = decode_base64_pf_frame(&payload) else {
                        drop(out.send(Out::Close(CLOSE_PROTOCOL_ERROR)).await);
                        return;
                    };
                    match codec.decode(frame) {
                        Ok(Some(PortForwardMsg::Data { index, payload })) => {
                            if let Some(Some(tx)) = inputs.get(index) {
                                let permit = match u32::try_from(payload.len()) {
                                    Ok(0) => None,
                                    Ok(n) => Arc::clone(&budget).acquire_many_owned(n).await.ok(),
                                    Err(_) => {
                                        drop(out.send(Out::Close(CLOSE_PROTOCOL_ERROR)).await);
                                        return;
                                    }
                                };
                                drop(tx.send((payload, permit)).await);
                            }
                        }
                        Ok(_) => {}
                        Err(_) => {
                            drop(out.send(Out::Close(CLOSE_PROTOCOL_ERROR)).await);
                            return;
                        }
                    }
                }
                Ok(Some(Message::Ping(p))) => drop(out.send(Out::Pong(p)).await),
                Ok(Some(Message::Text(_) | Message::Pong(_))) => {}
                Ok(Some(Message::Close(_))) => {
                    drop(out.send(Out::Close(CLOSE_NORMAL)).await);
                    return;
                }
                Ok(None) => break,
                Err(_) => {
                    drop(out.send(Out::Close(CLOSE_PROTOCOL_ERROR)).await);
                    return;
                }
            }
        }
        match rd.read_buf(&mut buf).await {
            Ok(0) | Err(_) => {
                drop(out.send(Out::Close(CLOSE_NORMAL)).await);
                return;
            }
            Ok(_) => {}
        }
    }
}

/// Encodes bridge output (port prefixes first, as kubelet does) until a
/// Close is sent or the client is gone.
async fn pf_writer<W: AsyncWrite + Unpin>(
    mut wr: W,
    ports: Vec<u16>,
    base64: bool,
    mut rx: mpsc::Receiver<Out>,
) {
    let Ok(mut codec) = PortForwardCodec::new(Role::Server, ports.clone()) else {
        return;
    };
    let mut ws = WsCodec::new(Role::Server, MAX_WS_MESSAGE);
    let mut buf = BytesMut::new();
    if base64 {
        for (idx, &port) in ports.iter().enumerate() {
            let le = port.to_le_bytes();
            if let (Ok(data_ch), Ok(err_ch)) = (u8::try_from(idx * 2), u8::try_from(idx * 2 + 1)) {
                encode_base64_pf_frame(&mut ws, data_ch, &le, &mut buf);
                encode_base64_pf_frame(&mut ws, err_ch, &le, &mut buf);
            }
        }
    } else {
        codec.encode_initial(&mut ws, &mut buf);
    }
    if wr.write_all(&buf).await.is_err() || wr.flush().await.is_err() {
        return;
    }
    buf.clear();
    while let Some(out) = rx.recv().await {
        let mut last = false;
        let encoded = match out {
            Out::Data(index, data) => {
                if base64 {
                    match u8::try_from(index * 2) {
                        Ok(ch) => {
                            encode_base64_pf_frame(&mut ws, ch, &data, &mut buf);
                            Ok(())
                        }
                        Err(_) => return,
                    }
                } else {
                    codec.encode_data(index, &data, &mut ws, &mut buf)
                }
            }
            Out::Error(index, text) => {
                if base64 {
                    match u8::try_from(index * 2 + 1) {
                        Ok(ch) => {
                            encode_base64_pf_frame(&mut ws, ch, &text, &mut buf);
                            Ok(())
                        }
                        Err(_) => return,
                    }
                } else {
                    codec.encode_error(index, &text, &mut ws, &mut buf)
                }
            }
            Out::Pong(p) => {
                ws.encode(&Message::Pong(p), &mut buf);
                Ok(())
            }
            Out::Close(code) => {
                last = true;
                ws.encode(&Message::Close(Some((code, Bytes::new()))), &mut buf);
                Ok(())
            }
        };
        if encoded.is_err() {
            return;
        }
        if wr.write_all(&buf).await.is_err() || wr.flush().await.is_err() {
            return;
        }
        buf.clear();
        if last {
            drop(tokio::time::timeout(GRACE, wr.shutdown()).await);
            return;
        }
    }
}

/// One forwarded port: a SPDY `data` / `error` stream pair (request id = the
/// port's index); kubelet data and error text flow to the client, client
/// data to the kubelet (its end FINs the stream).
async fn forward_port(
    session: Session,
    index: usize,
    port: u16,
    mut input: mpsc::Receiver<Upload>,
    out: mpsc::Sender<Out>,
) {
    let PortForwardStreams {
        data, mut error, ..
    } = match spdy_pf::open(&session, port, &index.to_string()).await {
        Ok(s) => s,
        Err(e) => {
            let msg = format!("error forwarding port {port}: {e}");
            drop(out.send(Out::Error(index, Bytes::from(msg))).await);
            return;
        }
    };
    // `Err(reason)`: the data stream was reset / failed (not a clean FIN).
    let down = async {
        loop {
            match poll_fn(|cx| data.poll_recv(cx)).await {
                Ok(Some(chunk)) => {
                    if out.send(Out::Data(index, chunk)).await.is_err() {
                        return Ok(());
                    }
                }
                Ok(None) => return Ok(()),
                Err(e) => return Err(e.to_string()),
            }
        }
    };
    let up = async {
        while let Some((chunk, permit)) = input.recv().await {
            let sent = data.send(&chunk).await;
            drop(permit);
            if sent.is_err() {
                break;
            }
        }
        // Stop taking client bytes for this port (queued ones are dropped
        // with their budget), then FIN the kubelet's data stream.
        input.close();
        drop(data.close());
    };
    tokio::pin!(down, up);
    let (mut down_done, mut up_done, mut error_done) = (false, false, false);
    let mut text = Vec::new();
    let mut failure: Option<String> = None;
    // WebSocket v4 lacks per-channel half-close: once the backend finishes
    // writing (`down_done`), the port is done (matching `portforward.rs:1028`).
    while !down_done && failure.is_none() && text.is_empty() {
        tokio::select! {
            r = &mut down, if !down_done => {
                down_done = true;
                if let Err(e) = r {
                    failure = Some(e);
                }
            }
            () = &mut up, if !up_done => up_done = true,
            chunk = error.recv(), if !error_done => match chunk {
                Ok(Some(chunk)) => push_error(&mut text, &chunk),
                Ok(None) => error_done = true,
                Err(e) => {
                    error_done = true;
                    failure = Some(error_reset(&e));
                }
            },
        }
    }
    if !error_done {
        if let Ok(Err(reason)) =
            tokio::time::timeout(GRACE, read_error(&mut error, &mut text)).await
        {
            failure.get_or_insert(reason);
        }
    }
    if text.is_empty() {
        if let Some(reason) = failure {
            text = format!("error forwarding port {port}: {reason}").into_bytes();
        }
    }
    if !text.is_empty() {
        drop(out.send(Out::Error(index, Bytes::from(text))).await);
    }
}

/// Appends `chunk` to the port's error text (bounded by [`MAX_PORT_ERROR`]).
fn push_error(text: &mut Vec<u8>, chunk: &[u8]) {
    let room = MAX_PORT_ERROR.saturating_sub(text.len());
    text.extend_from_slice(chunk.get(..room.min(chunk.len())).unwrap_or_default());
}

/// Reads the rest of a port's error stream into `text`. `Err(reason)`: the
/// kubelet reset the stream — a failure, never a clean EOF.
async fn read_error(error: &mut SpdyStream, text: &mut Vec<u8>) -> Result<(), String> {
    loop {
        match error.recv().await {
            Ok(Some(chunk)) => push_error(text, &chunk),
            Ok(None) => return Ok(()),
            Err(e) => return Err(error_reset(&e)),
        }
    }
}

/// The failure reason for a reset port `error` stream.
#[cold]
#[inline(never)]
fn error_reset(e: &dyn core::fmt::Display) -> String {
    format!("the error stream was reset: {e}")
}

/// SPDY `portforward.k8s.io` client ⇄ kubelet SPDY session, restricted to
/// the admitted `allowed` ports (never empty here: an unrestricted SPDY
/// port-forward is spliced as bytes). The client's SPDY session is
/// terminated at the API server, its `data` / `error` stream pairs are
/// paired ([`PortForwardPairer`]), and:
///
/// * a pair for an admitted port is re-opened on the kubelet's session
///   (same `port` / `requestid`) and bridged: data both ways with
///   half-close, kubelet error text relayed the moment it arrives;
/// * a pair for any other port gets an error-stream message and its data
///   stream is closed — nothing is opened on the kubelet's session, so the
///   kubelet never dials it.
///
/// Ends with either session, at the inactivity deadline, or at shutdown.
#[allow(dead_code)]
pub(crate) async fn spdy_port_forward<C, U>(
    client: C,
    upstream: U,
    allowed: Vec<u16>,
    mut stop: watch::Receiver<Option<Instant>>,
    idle: Duration,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let activity = Activity::new();
    let (kubelet, kubelet_conn) = Session::new(
        Tracked::new(upstream, activity.clone()),
        Role::Client,
        SessionConfig::default(),
    );
    let (session, client_conn) = Session::new(
        Tracked::new(client, activity.clone()),
        Role::Server,
        SessionConfig::default(),
    );
    let bridge = async {
        let mut pairer = PortForwardPairer::new(PF_MAX_PENDING_PAIRS);
        let mut tasks = JoinSet::new();
        while let Some(stream) = session.accept().await {
            while tasks.try_join_next().is_some() {}
            // Invalid streams were reset by the pairer.
            let Ok(Some(pair)) = pairer.push(stream) else {
                continue;
            };
            let refusal = if !allowed.contains(&pair.port) {
                Some(format!(
                    "error forwarding port {}: the port is not among the admitted ports {allowed:?}",
                    pair.port
                ))
            } else if tasks.len() >= PF_MAX_ACTIVE_PAIRS {
                Some(format!(
                    "error forwarding port {}: too many active forwards",
                    pair.port
                ))
            } else {
                None
            };
            match refusal {
                Some(msg) => {
                    tasks.spawn(refuse_pf_pair(pair, msg));
                }
                None => {
                    tasks.spawn(bridge_pf_pair(kubelet.clone(), pair));
                }
            }
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    };
    let watchdog = idle_watchdog(&activity, idle);
    tokio::select! {
        () = bridge => {}
        _ = client_conn => {}
        _ = kubelet_conn => {}
        () = stopped(&mut stop) => {}
        () = watchdog => {}
    }
    session.close();
    kubelet.close();
}

/// Refuses one client stream pair: `msg` on its error stream, its data
/// stream closed; nothing reaches the kubelet.
async fn refuse_pf_pair(pair: PortForwardStreams, msg: String) {
    drop(pair.error.send(msg.as_bytes()).await);
    drop(pair.error.close());
    drop(pair.data.close());
}

/// Bridges one admitted client stream pair onto a fresh kubelet pair.
async fn bridge_pf_pair(kubelet: Session, pair: PortForwardStreams) {
    let PortForwardStreams {
        port,
        request_id,
        data: mut client_data,
        error: client_error,
    } = pair;
    let PortForwardStreams {
        data: mut kubelet_data,
        error: mut kubelet_error,
        ..
    } = match spdy_pf::open(&kubelet, port, &request_id).await {
        Ok(s) => s,
        Err(e) => {
            let msg = format!("error forwarding port {port}: {e}");
            refuse_pf_pair(
                PortForwardStreams {
                    port,
                    request_id,
                    data: client_data,
                    error: client_error,
                },
                msg,
            )
            .await;
            return;
        }
    };
    {
        let splice = tokio::io::copy_bidirectional(&mut client_data, &mut kubelet_data);
        // `true`: the kubelet ended its error stream cleanly without any
        // error text; `false`: it carried an error, was reset, or the
        // client's error stream is gone.
        let relay = async {
            let mut carried = false;
            loop {
                match kubelet_error.recv().await {
                    Ok(Some(chunk)) => {
                        carried = true;
                        if client_error.send(&chunk).await.is_err() {
                            return false;
                        }
                    }
                    Ok(None) => return !carried,
                    Err(_) => return false,
                }
            }
        };
        tokio::pin!(splice, relay);
        // A clean, empty error-stream EOF is no failure: the data splice runs
        // to completion (bounded by the tunnel's inactivity deadline only),
        // so a slowly draining client never loses tail bytes. After error
        // text or a reset, the data only gets the grace to finish.
        tokio::select! {
            _ = &mut splice => drop(tokio::time::timeout(GRACE, relay).await),
            clean = &mut relay => {
                if clean {
                    drop(splice.await);
                } else {
                    drop(tokio::time::timeout(GRACE, splice).await);
                }
            }
        }
    }
    drop(client_error.close());
}

/// WebSocket `pods/log`: every kubelet body chunk becomes one (or more)
/// binary or base64 text messages; a normal Close ends clean EOF and
/// `CLOSE_INTERNAL_ERROR` (1011) signals an upstream stream error.
pub(crate) async fn logs<C>(
    client: C,
    body: ProxyBody,
    framing: LogFraming,
    stop: watch::Receiver<Option<Instant>>,
    idle: Duration,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    logs_body(client, body, framing, stop, idle).await;
}

async fn logs_body<C, B>(
    client: C,
    mut body: B,
    framing: LogFraming,
    mut stop: watch::Receiver<Option<Instant>>,
    idle: Duration,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: http_body::Body<Data = Bytes> + Unpin + Send + 'static,
{
    let activity = Activity::new();
    let (mut rd, mut wr) = tokio::io::split(Tracked::new(client, activity.clone()));
    let (pong_tx, mut pong_rx) = mpsc::channel::<Bytes>(4);
    let message = move |chunk: Bytes| match framing {
        LogFraming::Default | LogFraming::Binary => Message::Binary(chunk),
        LogFraming::Base64 => Message::Text(Bytes::from(
            base64::engine::general_purpose::STANDARD.encode(&chunk),
        )),
    };
    let writer = async move {
        let mut ws = WsCodec::new(Role::Server, MAX_WS_MESSAGE);
        // Upstream `wsstream.Reader` (`ping: true`) first sends one empty
        // message (binary, or empty text for base64): the stream is live
        // even before the first log byte (`follow=true` on a quiet pod).
        let mut buf = BytesMut::new();
        ws.encode(&message(Bytes::new()), &mut buf);
        if wr.write_all(&buf).await.is_err() || wr.flush().await.is_err() {
            return;
        }
        buf.clear();
        let mut pongs_open = true;
        let mut stream_err = false;
        loop {
            let frame = tokio::select! {
                biased;
                pong = pong_rx.recv(), if pongs_open => {
                    match pong {
                        Some(p) => ws.encode(&Message::Pong(p), &mut buf),
                        None => pongs_open = false,
                    }
                    None
                }
                frame = body.frame() => match frame {
                    Some(Ok(frame)) => Some(frame),
                    Some(Err(_)) => {
                        stream_err = true;
                        break;
                    }
                    None => break,
                },
            };
            if let Some(data) = frame.and_then(|f| f.into_data().ok()) {
                let mut rest = data;
                while !rest.is_empty() {
                    let chunk = rest.split_to(rest.len().min(LOG_CHUNK));
                    ws.encode(&message(chunk), &mut buf);
                }
            }
            if buf.is_empty() {
                continue;
            }
            if wr.write_all(&buf).await.is_err() || wr.flush().await.is_err() {
                return;
            }
            buf.clear();
        }
        let close_code = if stream_err {
            CLOSE_INTERNAL_ERROR
        } else {
            CLOSE_NORMAL
        };
        ws.encode(&Message::Close(Some((close_code, Bytes::new()))), &mut buf);
        if wr.write_all(&buf).await.is_ok() && wr.flush().await.is_ok() {
            drop(tokio::time::timeout(GRACE, wr.shutdown()).await);
        }
    };
    // Client data messages are discarded, Pings answered; its Close (or
    // EOF) ends the stream.
    let reader = async move {
        let mut ws = WsCodec::new(Role::Server, MAX_WS_MESSAGE);
        let mut buf = BytesMut::with_capacity(4096);
        loop {
            loop {
                match ws.decode(&mut buf) {
                    Ok(Some(Message::Close(_))) | Err(_) => return,
                    Ok(Some(Message::Ping(p))) => {
                        // A full queue means pongs are already pending.
                        drop(pong_tx.try_send(p));
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                }
            }
            match rd.read_buf(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    };
    let watchdog = idle_watchdog(&activity, idle);
    tokio::select! {
        () = writer => {}
        () = reader => {}
        () = stopped(&mut stop) => {}
        () = watchdog => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::pin::Pin;
    use core::task::{Context, Poll, ready};
    use tokio::io::{DuplexStream, ReadBuf, duplex};

    /// A slow but steady reader: at most `chunk` bytes per `tick`.
    struct Slow<T> {
        inner: T,
        chunk: usize,
        tick: Duration,
        sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    }

    impl<T: AsyncRead + Unpin> AsyncRead for Slow<T> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let this = self.get_mut();
            if let Some(s) = this.sleep.as_mut() {
                ready!(s.as_mut().poll(cx));
            }
            let mut tmp = vec![0_u8; this.chunk.min(buf.remaining())];
            let mut rb = ReadBuf::new(&mut tmp);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            buf.put_slice(rb.filled());
            this.sleep = Some(Box::pin(tokio::time::sleep(this.tick)));
            Poll::Ready(Ok(()))
        }
    }

    impl<T: AsyncWrite + Unpin> AsyncWrite for Slow<T> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    const STDOUT_ONLY: StreamOptions = StreamOptions {
        stdin: false,
        stdout: true,
        stderr: false,
        tty: false,
    };

    /// A SPDY (`v4.channel.k8s.io`) kubelet that writes `chunks` stdout
    /// chunks of `chunk` bytes (chunk `i` filled with `b'a' + i % 26`) as
    /// fast as the session takes them, then a success `Status`.
    async fn spdy_kubelet(io: DuplexStream, chunks: usize, chunk: usize) {
        let (session, conn) = Session::new(io, Role::Server, SessionConfig::default());
        let driver = tokio::spawn(async move {
            drop(conn.await);
        });
        let streams = ExecStreams::accept(&session, STDOUT_ONLY, StreamProtocol::V4)
            .await
            .unwrap();
        let (wire, app) = ChannelSet::pair(QUEUE);
        let serve = tokio::spawn(streams.serve(wire));
        for i in 0..chunks {
            let fill = b'a' + u8::try_from(i % 26).unwrap();
            app.tx
                .send(ChannelMsg::Data(
                    Channel::Stdout,
                    Bytes::from(vec![fill; chunk]),
                ))
                .await
                .unwrap();
        }
        app.tx
            .send(ChannelMsg::Status(status::success()))
            .await
            .unwrap();
        drop(app);
        drop(serve.await);
        drop(driver.await);
    }

    fn no_stop() -> (
        watch::Sender<Option<Instant>>,
        watch::Receiver<Option<Instant>>,
    ) {
        watch::channel(None)
    }

    /// P1: once the kubelet finished, queued tail output and the exit
    /// status keep draining to a slow but steadily reading client for far
    /// longer than the close grace (bounded by inactivity only).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exec_drains_tail_output_to_a_slow_client_past_the_close_grace() {
        const CHUNKS: usize = 64;
        const CHUNK: usize = 8 * 1024;
        let close_grace = Duration::from_millis(100);
        let (client_io, client_peer) = duplex(4 * 1024);
        let (up_io, kubelet_io) = duplex(64 * 1024);
        let kubelet = tokio::spawn(spdy_kubelet(kubelet_io, CHUNKS, CHUNK));
        let (_stop_tx, stop) = no_stop();
        let bridge = tokio::spawn(exec(
            client_io,
            up_io,
            (StreamProtocol::V5, StreamProtocol::V4),
            STDOUT_ONLY,
            stop,
            Duration::from_secs(2),
            close_grace,
        ));
        // ~500 KB/s: draining what is still queued once the kubelet is done
        // takes several close graces.
        let slow = Slow {
            inner: client_peer,
            chunk: 2048,
            tick: Duration::from_millis(4),
            sleep: None,
        };
        let (wire, mut app) = ChannelSet::pair(QUEUE);
        let pump = tokio::spawn(serve_exec_with_options(
            slow,
            Role::Client,
            ExecCodec::new(StreamProtocol::V5, Role::Client),
            wire,
            None,
            MAX_WS_MESSAGE,
            ExecWsOptions::default(),
        ));
        let started = Instant::now();
        let (mut stdout, mut st) = (Vec::new(), None);
        while let Some(m) = tokio::time::timeout(Duration::from_secs(20), app.rx.recv())
            .await
            .unwrap()
        {
            match m {
                ChannelMsg::Data(Channel::Stdout, d) => stdout.extend_from_slice(&d),
                ChannelMsg::Status(s) => st = Some(s),
                _ => {}
            }
        }
        let elapsed = started.elapsed();
        assert_eq!(stdout.len(), CHUNKS * CHUNK, "tail output truncated");
        for (i, c) in stdout.chunks(CHUNK).enumerate() {
            let fill = b'a' + u8::try_from(i % 26).unwrap();
            assert!(c.iter().all(|&b| b == fill), "chunk {i} corrupted");
        }
        let st = st.expect("exit status lost");
        assert_eq!(
            status::parse_for(StreamProtocol::V5, &st).unwrap(),
            status::Outcome::Success
        );
        assert!(elapsed > close_grace * 3, "drain took only {elapsed:?}");
        drop(app.tx);
        pump.await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(5), bridge)
            .await
            .unwrap()
            .unwrap();
        kubelet.await.unwrap();
    }

    /// A client that stops reading entirely is still torn down at the
    /// inactivity deadline (the drain is not unbounded).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exec_to_a_stalled_client_ends_at_the_inactivity_deadline() {
        let idle = Duration::from_millis(300);
        let (client_io, _client_peer) = duplex(4 * 1024);
        let (up_io, kubelet_io) = duplex(64 * 1024);
        let kubelet = tokio::spawn(spdy_kubelet(kubelet_io, 64, 8 * 1024));
        let (_stop_tx, stop) = no_stop();
        let started = Instant::now();
        tokio::time::timeout(
            Duration::from_secs(5),
            Box::pin(exec(
                client_io,
                up_io,
                (StreamProtocol::V5, StreamProtocol::V4),
                STDOUT_ONLY,
                stop,
                idle,
                Duration::from_millis(100),
            )),
        )
        .await
        .expect("a stalled client pinned the bridge");
        assert!(started.elapsed() >= idle);
        kubelet.abort();
    }

    fn offer(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn log_framings_follow_the_client_order() {
        assert_eq!(LogFraming::negotiate(&[]).unwrap(), LogFraming::Default);
        assert_eq!(LogFraming::Default.name(), None);
        let f = LogFraming::negotiate(&offer(&["base64.binary.k8s.io", "binary.k8s.io"])).unwrap();
        assert_eq!(f, LogFraming::Base64);
        assert_eq!(f.name(), Some("base64.binary.k8s.io"));
        let f = LogFraming::negotiate(&offer(&["x", "binary.k8s.io"])).unwrap();
        assert_eq!(f, LogFraming::Binary);
        let e = LogFraming::negotiate(&offer(&["v5.channel.k8s.io"])).unwrap_err();
        assert_eq!(e.code(), 400);
    }

    #[test]
    fn port_forward_framings() {
        // Tunneling protocol takes precedence (`subresources.go:304`), even when
        // listed after a channel protocol and without `?ports=`.
        let both = offer(&["v4.channel.k8s.io", "SPDY/3.1+portforward.k8s.io"]);
        assert_eq!(
            PortForwardFraming::negotiate(&both, &[]).unwrap(),
            PortForwardFraming::SpdyTunnel {
                spdy_protocols: vec!["portforward.k8s.io".to_owned()],
            }
        );
        // Empty offer selects default binary v4 with no echoed subprotocol.
        let empty = PortForwardFraming::negotiate(&[], &[80]).unwrap();
        assert_eq!(
            empty,
            PortForwardFraming::Channel {
                base64: false,
                echo_protocol: false
            }
        );
        assert_eq!(empty.name(), None);
        // `v4.channel.k8s.io` and `v4.base64.channel.k8s.io` both work.
        let v4 = PortForwardFraming::negotiate(&offer(&["v4.channel.k8s.io"]), &[80]).unwrap();
        assert_eq!(v4.name(), Some("v4.channel.k8s.io"));
        let b64 =
            PortForwardFraming::negotiate(&offer(&["v4.base64.channel.k8s.io"]), &[80]).unwrap();
        assert_eq!(
            b64,
            PortForwardFraming::Channel {
                base64: true,
                echo_protocol: true
            }
        );
        assert_eq!(b64.name(), Some("v4.base64.channel.k8s.io"));
        // `v5.channel.k8s.io` alone is rejected (CRI `websocket.go:100`).
        assert_eq!(
            PortForwardFraming::negotiate(&offer(&["v5.channel.k8s.io"]), &[80])
                .unwrap_err()
                .code(),
            400
        );
        // Channel framing needs ports.
        assert_eq!(
            PortForwardFraming::negotiate(&offer(&["v4.channel.k8s.io"]), &[])
                .unwrap_err()
                .code(),
            400
        );
        assert_eq!(
            PortForwardFraming::negotiate(&offer(&["v3.channel.k8s.io"]), &[80])
                .unwrap_err()
                .code(),
            400
        );
    }

    /// A fake SPDY kubelet session (server role) over `io`: accepts one
    /// port-forward stream pair and hands it to `then`.
    async fn kubelet_pair<F, Fut>(io: DuplexStream, then: F)
    where
        F: FnOnce(PortForwardStreams) -> Fut,
        Fut: core::future::Future<Output = ()>,
    {
        let (session, conn) = Session::new(io, Role::Server, SessionConfig::default());
        let driver = AbortOnDrop(tokio::spawn(async move {
            drop(conn.await);
        }));
        let mut pairer = PortForwardPairer::new(4);
        let pair = loop {
            let stream = session.accept().await.expect("kubelet session ended");
            if let Ok(Some(pair)) = pairer.push(stream) {
                break pair;
            }
        };
        then(pair).await;
        drop(driver);
    }

    /// P1-2: the kubelet resets a port's **error** stream (no text) while its
    /// data stream stays open and the client stays quiet: the reset is a
    /// failure, not a clean EOF — the WebSocket client promptly gets an error
    /// on the port's error channel, and the port (then the forward) ends.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn port_forward_reports_a_reset_error_stream_to_a_quiet_client() {
        const PORT: u16 = 8080;
        let (client_io, mut client_peer) = duplex(64 * 1024);
        let (up_io, kubelet_io) = duplex(64 * 1024);
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let kubelet = tokio::spawn(kubelet_pair(kubelet_io, |pair| async move {
            pair.error
                .reset(rk_stream::spdy::frame::rst::INTERNAL_ERROR);
            // The data stream stays open until the test is done.
            drop(release_rx.await);
            drop(pair);
        }));
        let (_stop_tx, stop) = no_stop();
        let bridge = tokio::spawn(port_forward(
            client_io,
            up_io,
            vec![PORT],
            false,
            stop,
            Duration::from_secs(30),
        ));
        let started = Instant::now();
        let mut ws = WsCodec::new(Role::Client, MAX_WS_MESSAGE);
        let mut codec = PortForwardCodec::new(Role::Client, vec![PORT]).unwrap();
        let mut buf = BytesMut::new();
        let (mut error, mut closed) = (None, false);
        tokio::time::timeout(Duration::from_secs(5), async {
            while !closed {
                while let Some(msg) = ws.decode(&mut buf).unwrap() {
                    match msg {
                        Message::Binary(p) => {
                            if let Some(PortForwardMsg::Error { index: 0, payload }) =
                                codec.decode(p).unwrap()
                            {
                                if !payload.is_empty() && error.is_none() {
                                    error = Some((payload, started.elapsed()));
                                }
                            }
                        }
                        Message::Close(_) => closed = true,
                        _ => {}
                    }
                }
                if !closed {
                    let n = client_peer.read_buf(&mut buf).await.unwrap();
                    assert_ne!(n, 0, "EOF before Close");
                }
            }
        })
        .await
        .expect("a reset error stream left a quiet client hanging");
        let (payload, elapsed) = error.expect("no error for a reset error stream");
        let text = String::from_utf8_lossy(&payload);
        assert!(
            text.contains(&PORT.to_string()) && text.contains("reset"),
            "{text:?}"
        );
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        tokio::time::timeout(Duration::from_secs(5), bridge)
            .await
            .expect("the forward did not end")
            .unwrap();
        let _sent = release_tx.send(());
        drop(kubelet.await);
    }

    /// The kubelet FINs its data half and then resets the error stream well
    /// inside the post-data grace: the client gets an error on the port's error
    /// channel before the normal Close, never a silent Close.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn port_forward_reports_error_stream_reset_after_both_data_halves_fin() {
        const PORT: u16 = 8080;
        let (client_io, mut client_peer) = duplex(64 * 1024);
        let (up_io, kubelet_io) = duplex(64 * 1024);
        let kubelet = tokio::spawn(kubelet_pair(kubelet_io, |pair| async move {
            pair.data.close().unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            pair.error
                .reset(rk_stream::spdy::frame::rst::INTERNAL_ERROR);
            tokio::time::sleep(Duration::from_millis(200)).await;
            drop(pair);
        }));
        let (_stop_tx, stop) = no_stop();
        let bridge = tokio::spawn(port_forward(
            client_io,
            up_io,
            vec![PORT],
            false,
            stop,
            Duration::from_secs(30),
        ));
        let mut ws = WsCodec::new(Role::Client, MAX_WS_MESSAGE);
        let mut codec = PortForwardCodec::new(Role::Client, vec![PORT]).unwrap();
        let mut buf = BytesMut::new();
        let (mut error, mut closed) = (None, false);
        tokio::time::timeout(Duration::from_secs(5), async {
            while !closed {
                while let Some(msg) = ws.decode(&mut buf).unwrap() {
                    match msg {
                        Message::Binary(p) => {
                            if let Some(PortForwardMsg::Error { index: 0, payload }) =
                                codec.decode(p).unwrap()
                            {
                                if !payload.is_empty() && error.is_none() {
                                    error = Some(payload);
                                }
                            }
                        }
                        Message::Close(_) => closed = true,
                        _ => {}
                    }
                }
                if !closed {
                    let n = client_peer.read_buf(&mut buf).await.unwrap();
                    assert_ne!(n, 0, "EOF before Close");
                }
            }
        })
        .await
        .expect("the forward never closed");
        let payload = error.expect("a reset error stream ended in a silent normal Close");
        let text = String::from_utf8_lossy(&payload);
        assert!(
            text.contains(&PORT.to_string()) && text.contains("reset"),
            "{text:?}"
        );
        tokio::time::timeout(Duration::from_secs(5), bridge)
            .await
            .expect("the forward did not end")
            .unwrap();
        kubelet.await.unwrap();
    }

    /// P1-4: the kubelet ends its error stream cleanly (empty EOF) right away,
    /// then streams a download that a slow but steady client drains for well
    /// past [`GRACE`]: the restricted bridge delivers every byte (no 1 s kill
    /// timer on the data splice after a clean error-stream EOF).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restricted_pf_pair_drains_past_the_grace_after_a_clean_error_eof() {
        const PORT: u16 = 8080;
        const TOTAL: usize = 1 << 20;
        let (kubelet_side, kubelet_io) = duplex(16 * 1024);
        let (server_io, client_io) = duplex(16 * 1024);
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let kubelet = tokio::spawn(kubelet_pair(kubelet_io, |pair| async move {
            pair.error.close().unwrap();
            let body: Vec<u8> = (0..TOTAL).map(|i| u8::try_from(i % 251).unwrap()).collect();
            pair.data.send(&body).await.unwrap();
            pair.data.close().unwrap();
            let mut data = pair.data;
            while let Ok(Some(_)) = data.recv().await {}
            // Keep the session (and its queued tail) up until the test is done.
            drop(release_rx.await);
        }));
        // The API server's two sessions: kubelet (client role) and the
        // terminated client session (server role).
        let (kubelet_session, kubelet_conn) =
            Session::new(kubelet_side, Role::Client, SessionConfig::default());
        let _kubelet_conn = AbortOnDrop(tokio::spawn(async move {
            drop(kubelet_conn.await);
        }));
        let bridge = tokio::spawn(async move {
            let (session, conn) = Session::new(server_io, Role::Server, SessionConfig::default());
            let _conn = AbortOnDrop(tokio::spawn(async move {
                drop(conn.await);
            }));
            let mut pairer = PortForwardPairer::new(4);
            let pair = loop {
                let stream = session.accept().await.expect("client session ended");
                if let Ok(Some(pair)) = pairer.push(stream) {
                    break pair;
                }
            };
            bridge_pf_pair(kubelet_session, pair).await;
            // Like `spdy_port_forward`, the client session outlives the pair
            // (its queued tail + FIN still flush): kept until joined.
            (session, _conn)
        });
        let (client, client_conn) = Session::new(client_io, Role::Client, SessionConfig::default());
        let _client_conn = AbortOnDrop(tokio::spawn(async move {
            drop(client_conn.await);
        }));
        let mut s = spdy_pf::open(&client, PORT, "1").await.unwrap();
        s.data.close().unwrap();
        let started = Instant::now();
        let mut got = Vec::with_capacity(TOTAL);
        let end = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                match s.data.recv().await {
                    Ok(Some(chunk)) => {
                        got.extend_from_slice(&chunk);
                        // ~650 KB/s: the whole download takes > 1.5 s.
                        let pause = u64::try_from(chunk.len()).unwrap() * 3 / 2;
                        tokio::time::sleep(Duration::from_micros(pause)).await;
                    }
                    Ok(None) => return Ok(()),
                    Err(e) => return Err(e),
                }
            }
        })
        .await
        .expect("download hung");
        let elapsed = started.elapsed();
        assert!(
            end.is_ok() && got.len() == TOTAL,
            "tail truncated after {elapsed:?}: {} of {TOTAL} bytes ({end:?})",
            got.len()
        );
        assert!(
            got.iter()
                .enumerate()
                .all(|(i, &b)| b == u8::try_from(i % 251).unwrap()),
            "download corrupted"
        );
        assert!(elapsed > GRACE + GRACE / 5, "drain took only {elapsed:?}");
        let mut err = Vec::new();
        drop(
            tokio::time::timeout(Duration::from_secs(5), async {
                while let Ok(Some(c)) = s.error.recv().await {
                    err.extend_from_slice(&c);
                }
            })
            .await,
        );
        assert!(err.is_empty(), "unexpected error text {err:?}");
        let (session, _conn) = tokio::time::timeout(Duration::from_secs(5), bridge)
            .await
            .expect("the bridge did not end")
            .unwrap();
        session.close();
        let _sent = release_tx.send(());
        tokio::time::timeout(Duration::from_secs(5), kubelet)
            .await
            .expect("the kubelet did not end")
            .unwrap();
    }

    #[test]
    fn statuses_normalize_to_json() {
        let json = Bytes::from_static(br#"{"status":"Success"}"#);
        assert_eq!(status_json(StreamProtocol::V4, json.clone()), json);
        assert_eq!(
            status_json(StreamProtocol::V3, Bytes::new()),
            status::success()
        );
        let failed = status_json(StreamProtocol::V2, Bytes::from_static(b"boom"));
        assert!(
            matches!(status::parse(&failed).unwrap(), status::Outcome::Failure(m) if m == "boom")
        );
    }

    /// R9 P2-1: WebSocket `pods/log` MUST send `CLOSE_INTERNAL_ERROR` (1011) — never
    /// `CLOSE_NORMAL` (1000) — when the upstream kubelet log body yields a stream error,
    /// while clean EOF still sends `CLOSE_NORMAL` (1000).
    #[tokio::test]
    async fn ws_logs_close_code_distinguishes_stream_error_from_clean_eof() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        use http_body::{Body as HttpBody, Frame};

        struct SeqBody {
            items: std::collections::VecDeque<Result<Frame<Bytes>, std::io::Error>>,
        }

        impl HttpBody for SeqBody {
            type Data = Bytes;
            type Error = std::io::Error;

            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                Poll::Ready(self.items.pop_front())
            }
        }

        for (with_err, want_code) in [(false, CLOSE_NORMAL), (true, CLOSE_INTERNAL_ERROR)] {
            let mut items = std::collections::VecDeque::new();
            items.push_back(Ok(Frame::data(Bytes::from_static(b"line-1\n"))));
            if with_err {
                items.push_back(Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "lease probe unavailable",
                )));
            }
            let body = SeqBody { items };
            let (server_io, mut client_io) = duplex(16 * 1024);
            let (_stop_tx, stop_rx) = watch::channel(None);
            let task = tokio::spawn(logs_body(
                server_io,
                body,
                LogFraming::Binary,
                stop_rx,
                Duration::from_secs(5),
            ));

            let mut ws = WsCodec::new(Role::Client, MAX_WS_MESSAGE);
            let mut rbuf = BytesMut::new();
            let mut data = Vec::new();
            let mut close_code = None;
            tokio::time::timeout(Duration::from_secs(5), async {
                while close_code.is_none() {
                    while let Some(msg) = ws.decode(&mut rbuf).unwrap() {
                        match msg {
                            Message::Binary(b) => data.extend_from_slice(&b),
                            Message::Close(Some((code, _))) => {
                                close_code = Some(code);
                                break;
                            }
                            Message::Close(None) => {
                                close_code = Some(0);
                                break;
                            }
                            _ => {}
                        }
                    }
                    if close_code.is_none() {
                        let n = client_io.read_buf(&mut rbuf).await.unwrap();
                        assert_ne!(n, 0, "EOF before WebSocket Close frame");
                    }
                }
            })
            .await
            .expect("ws logs stream did not close");
            assert_eq!(data, b"line-1\n");
            assert_eq!(
                close_code,
                Some(want_code),
                "with_err={with_err}: unexpected WebSocket close status"
            );
            drop(client_io);
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    /// Reads raw WebSocket frames from `peer` until `Close`, failing if any
    /// binary frame carries channel `255` (`CLOSE_CHANNEL`).
    async fn collect_ws_exec_no_255<R: AsyncRead + Unpin>(
        peer: &mut R,
        ws: &mut WsCodec,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut buf = BytesMut::new();
        let (mut stdout, mut stderr, mut err_ch, mut closed) =
            (Vec::new(), Vec::new(), Vec::new(), false);
        tokio::time::timeout(Duration::from_secs(5), async {
            while !closed {
                while let Some(msg) = ws.decode(&mut buf).unwrap() {
                    match msg {
                        Message::Binary(p) => {
                            if let Some((&ch, body)) = p.split_first() {
                                assert_ne!(
                                    ch,
                                    rk_stream::channel::CLOSE_CHANNEL,
                                    "server must not emit channel 255 on v5 exec: {p:?}"
                                );
                                match ch {
                                    1 => stdout.extend_from_slice(body),
                                    2 => stderr.extend_from_slice(body),
                                    3 => err_ch.extend_from_slice(body),
                                    _ => panic!("unexpected exec channel {ch}: {p:?}"),
                                }
                            }
                        }
                        Message::Close(_) => closed = true,
                        _ => {}
                    }
                }
                if !closed {
                    let n = peer.read_buf(&mut buf).await.unwrap();
                    assert_ne!(n, 0, "EOF before Close");
                }
            }
        })
        .await
        .expect("translated v5 exec did not close");
        (stdout, stderr, err_ch)
    }

    /// Regression for upstream `client-go/tools/remotecommand/websocket.go`:
    /// `v5.channel.k8s.io` exec/attach translation must honor client → server
    /// `[255, 0]` stdin half-close, while NEVER emitting server → client
    /// channel `255` frames when SPDY stdout/stderr streams FIN.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exec_v5_translation_never_emits_channel_255_and_honors_stdin_close() {
        let opts = StreamOptions {
            stdin: true,
            stdout: true,
            stderr: true,
            tty: false,
        };
        let (client_io, mut client_peer) = duplex(64 * 1024);
        let (up_io, kubelet_io) = duplex(64 * 1024);
        let kubelet = tokio::spawn(async move {
            let (session, conn) = Session::new(kubelet_io, Role::Server, SessionConfig::default());
            let driver = tokio::spawn(async move {
                drop(conn.await);
            });
            let streams = ExecStreams::accept(&session, opts, StreamProtocol::V4)
                .await
                .unwrap();
            let (wire, mut app) = ChannelSet::pair(QUEUE);
            let serve = tokio::spawn(streams.serve(wire));
            let mut stdin = Vec::new();
            while let Some(msg) = app.rx.recv().await {
                match msg {
                    ChannelMsg::Data(Channel::Stdin, d) => stdin.extend_from_slice(&d),
                    ChannelMsg::Close(Channel::Stdin) => break,
                    _ => {}
                }
            }
            for msg in [
                ChannelMsg::Data(Channel::Stdout, Bytes::from(stdin)),
                ChannelMsg::Data(Channel::Stdout, Bytes::from_static(b"out\n")),
                ChannelMsg::Data(Channel::Stderr, Bytes::from_static(b"err\n")),
                ChannelMsg::Status(status::exit_code(3)),
            ] {
                app.tx.send(msg).await.unwrap();
            }
            drop(app);
            drop(serve.await);
            drop(driver.await);
        });
        let (_stop_tx, stop) = no_stop();
        let bridge = tokio::spawn(exec(
            client_io,
            up_io,
            (StreamProtocol::V5, StreamProtocol::V4),
            opts,
            stop,
            Duration::from_secs(10),
            Duration::from_millis(200),
        ));
        let mut ws = WsCodec::new(Role::Client, MAX_WS_MESSAGE);
        let mut out = BytesMut::new();
        ws.encode(&Message::Binary(Bytes::from_static(b"\x00hi\n")), &mut out);
        ws.encode(
            &Message::Binary(Bytes::from_static(&[rk_stream::channel::CLOSE_CHANNEL, 0])),
            &mut out,
        );
        client_peer.write_all(&out).await.unwrap();
        client_peer.flush().await.unwrap();

        let (stdout, stderr, err_ch) = collect_ws_exec_no_255(&mut client_peer, &mut ws).await;
        assert_eq!(stdout, b"hi\nout\n");
        assert_eq!(stderr, b"err\n");
        assert_eq!(
            status::parse(&err_ch).unwrap(),
            status::Outcome::ExitCode(3)
        );
        drop(client_peer);
        tokio::time::timeout(Duration::from_secs(5), bridge)
            .await
            .expect("bridge did not finish")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), kubelet)
            .await
            .expect("kubelet did not finish")
            .unwrap();
    }
}
