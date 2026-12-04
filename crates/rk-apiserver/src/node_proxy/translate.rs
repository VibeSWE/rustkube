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
//! * [`logs`]: a plain `/containerLogs` body framed as `binary.k8s.io`
//!   binary messages or `base64.binary.k8s.io` base64 text messages.
//!
//! Every bridge is bounded (fixed-capacity queues, messages of at most
//! [`super::MAX_WS_MESSAGE`] bytes) and ends with either peer, at its
//! inactivity deadline, or at server shutdown; dropping it closes both
//! connections.

use std::future::poll_fn;
use std::time::Duration;

use base64::Engine as _;
use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use rk_stream::channel::CLOSE_CHANNEL;
use rk_stream::channel::status;
use rk_stream::spdy::exec::ExecStreams;
use rk_stream::spdy::portforward::{self as spdy_pf, PortForwardStreams};
use rk_stream::spdy::session::{Session, SessionConfig};
use rk_stream::ws::channel::{ExecCodec, PortForwardCodec, PortForwardMsg, serve_exec};
use rk_stream::ws::frame::{CLOSE_NORMAL, CLOSE_PROTOCOL_ERROR, Message, WsCodec, opcode};
use rk_stream::ws::handshake::PortForwardProtocol;
use rk_stream::{Channel, ChannelMsg, ChannelSet, Role, StreamOptions, StreamProtocol};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

use super::MAX_WS_MESSAGE;
use super::transport::{Activity, ProxyBody, Tracked, idle_watchdog, stopped};
use crate::error::{ApiError, ApiResult};

/// The v5 channel protocol (port-forward framing of v4 plus half-close).
const V5_CHANNEL: &str = "v5.channel.k8s.io";
/// Messages queued per bridge direction.
const QUEUE: usize = 16;
/// Most error-stream bytes surfaced per forwarded port.
const MAX_PORT_ERROR: usize = 4096;
/// Grace for the close handshake / trailing error text once a bridge ended.
const GRACE: Duration = Duration::from_secs(1);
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

/// WebSocket port-forward framings the API server terminates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortForwardFraming {
    /// `v4.channel.k8s.io` (`v5: false`) or `v5.channel.k8s.io` (`v5: true`,
    /// with `[255, channel]` half-close) channel framing; requires `?ports=`.
    Channel {
        /// `v5.channel.k8s.io`.
        v5: bool,
    },
    /// `SPDY/3.1+portforward.k8s.io`: a SPDY session tunnelled through binary
    /// messages, spliced to the kubelet's SPDY connection as bytes.
    SpdyTunnel,
}

impl PortForwardFraming {
    /// The first offered framing (client order).
    ///
    /// # Errors
    /// No supported framing offered (`400`), or channel framing without any
    /// `?ports=` (`400`, upstream "query parameter \"port\" is required").
    pub fn negotiate(offered: &[String], ports: &[u16]) -> ApiResult<Self> {
        let framing = offered
            .iter()
            .find_map(|p| match p.trim() {
                V5_CHANNEL => Some(Self::Channel { v5: true }),
                p => match PortForwardProtocol::from_name(p)? {
                    PortForwardProtocol::V4Channel => Some(Self::Channel { v5: false }),
                    PortForwardProtocol::SpdyTunnel => Some(Self::SpdyTunnel),
                },
            })
            .ok_or_else(|| {
                ApiError::bad_request(
                    "none of the offered Sec-WebSocket-Protocol values is supported (want SPDY/3.1+portforward.k8s.io, v5.channel.k8s.io or v4.channel.k8s.io)",
                )
            })?;
        if matches!(framing, Self::Channel { .. }) && ports.is_empty() {
            return Err(ApiError::bad_request(
                "query parameter \"ports\" is required for channel port forwarding",
            ));
        }
        Ok(framing)
    }

    /// The `Sec-WebSocket-Protocol` to echo.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Channel { v5: true } => V5_CHANNEL,
            Self::Channel { v5: false } => PortForwardProtocol::V4Channel.name(),
            Self::SpdyTunnel => PortForwardProtocol::SpdyTunnel.name(),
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
/// connection (protocol `ws`), `upstream` the upgraded kubelet connection
/// (protocol `spdy`), `opts` the request's channels.
pub(crate) async fn exec<C, U>(
    client: C,
    upstream: U,
    ws: StreamProtocol,
    spdy: StreamProtocol,
    opts: StreamOptions,
    mut stop: watch::Receiver<Option<Instant>>,
    idle: Duration,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let activity = Activity::new();
    let (session, _driver) = spdy_session(Tracked::new(upstream, activity.clone()));
    let (ws_side, bridge_side) = ChannelSet::pair(QUEUE);
    let ws_task = serve_exec(
        Tracked::new(client, activity.clone()),
        Role::Server,
        ExecCodec::new(ws, Role::Server),
        ws_side,
        Some(opts),
        MAX_WS_MESSAGE,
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
            // The kubelet finished: let the close handshake complete.
            tokio::select! {
                _ = &mut ws_task => {}
                () = tokio::time::sleep(GRACE * 5) => {}
                () = stopped(&mut stop) => {}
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
                ChannelMsg::Data(Channel::Stdout | Channel::Stderr, _)
                | ChannelMsg::Close(Channel::Stdout | Channel::Stderr) => msg,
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
    /// v5: the kubelet ended port `index`'s data stream.
    Eof(usize),
    Pong(Bytes),
    Close(u16),
}

/// WebSocket `v4` / `v5.channel.k8s.io` port-forward ⇄ SPDY
/// `portforward.k8s.io`. The forward ends (normal Close) once the kubelet
/// ended every port's data stream, or with the client.
pub(crate) async fn port_forward<C, U>(
    client: C,
    upstream: U,
    ports: Vec<u16>,
    v5: bool,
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
    for (index, &port) in ports.iter().enumerate() {
        let (tx, rx) = mpsc::channel::<Bytes>(QUEUE);
        inputs.push(tx);
        tasks.spawn(forward_port(
            session.clone(),
            index,
            port,
            rx,
            out_tx.clone(),
            v5,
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
        pf_reader(rd, codec.clone(), inputs, out_tx, v5).await;
        core::future::pending::<()>().await;
    };
    let writer = pf_writer(wr, PortForwardCodec::new(Role::Server, ports).ok(), out_rx);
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

/// Decodes client messages: data to its port's SPDY stream (a v5
/// `[255, data channel]` half-closes it), pings answered, Close (or EOF / a
/// protocol error) ends the forward.
async fn pf_reader<R: AsyncRead + Unpin>(
    mut rd: R,
    mut codec: PortForwardCodec,
    inputs: Vec<mpsc::Sender<Bytes>>,
    out: mpsc::Sender<Out>,
    v5: bool,
) {
    let mut inputs: Vec<Option<mpsc::Sender<Bytes>>> = inputs.into_iter().map(Some).collect();
    let mut ws = WsCodec::new(Role::Server, MAX_WS_MESSAGE);
    let mut buf = BytesMut::with_capacity(8 * 1024);
    loop {
        loop {
            match ws.decode(&mut buf) {
                Ok(Some(Message::Binary(payload)))
                    if v5 && payload.first() == Some(&CLOSE_CHANNEL) =>
                {
                    let &[_, channel] = payload.as_ref() else {
                        drop(out.send(Out::Close(CLOSE_PROTOCOL_ERROR)).await);
                        return;
                    };
                    // Error channels are server → client only: ignore.
                    if channel % 2 == 0 {
                        if let Some(slot) = inputs.get_mut(usize::from(channel / 2)) {
                            // Dropping the sender FINs the kubelet's data stream.
                            *slot = None;
                        }
                    }
                }
                Ok(Some(Message::Binary(payload))) => match codec.decode(payload) {
                    Ok(Some(PortForwardMsg::Data { index, payload })) => {
                        if let Some(Some(tx)) = inputs.get(index) {
                            // A finished port drops its receiver: discard.
                            drop(tx.send(payload).await);
                        }
                    }
                    Ok(_) => {}
                    Err(_) => {
                        drop(out.send(Out::Close(CLOSE_PROTOCOL_ERROR)).await);
                        return;
                    }
                },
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
    codec: Option<PortForwardCodec>,
    mut rx: mpsc::Receiver<Out>,
) {
    let Some(mut codec) = codec else {
        return;
    };
    let mut ws = WsCodec::new(Role::Server, MAX_WS_MESSAGE);
    let mut buf = BytesMut::new();
    codec.encode_initial(&mut ws, &mut buf);
    if wr.write_all(&buf).await.is_err() || wr.flush().await.is_err() {
        return;
    }
    buf.clear();
    while let Some(out) = rx.recv().await {
        let mut last = false;
        let encoded = match out {
            Out::Data(index, data) => codec.encode_data(index, &data, &mut ws, &mut buf),
            Out::Error(index, text) => codec.encode_error(index, &text, &mut ws, &mut buf),
            Out::Eof(index) => match u8::try_from(index * 2) {
                Ok(channel) => {
                    ws.encode_frame(opcode::BINARY, &[&[CLOSE_CHANNEL, channel]], &mut buf);
                    Ok(())
                }
                Err(_) => return,
            },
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
/// data to the kubelet (its end FINs the stream). Done when the kubelet ends
/// the data stream (signalled to a v5 client).
async fn forward_port(
    session: Session,
    index: usize,
    port: u16,
    mut input: mpsc::Receiver<Bytes>,
    out: mpsc::Sender<Out>,
    v5: bool,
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
    let down = async {
        while let Ok(Some(chunk)) = poll_fn(|cx| data.poll_recv(cx)).await {
            if out.send(Out::Data(index, chunk)).await.is_err() {
                return;
            }
        }
        if v5 {
            drop(out.send(Out::Eof(index)).await);
        }
    };
    let up = async {
        while let Some(chunk) = input.recv().await {
            if data.send(&chunk).await.is_err() {
                break;
            }
        }
        drop(data.close());
        core::future::pending::<()>().await;
    };
    tokio::select! {
        () = down => {}
        () = up => {}
    }
    let mut text = Vec::new();
    let read_error = async {
        while let Ok(Some(chunk)) = error.recv().await {
            let room = MAX_PORT_ERROR.saturating_sub(text.len());
            text.extend_from_slice(chunk.get(..room.min(chunk.len())).unwrap_or_default());
        }
    };
    drop(tokio::time::timeout(GRACE, read_error).await);
    if !text.is_empty() {
        drop(out.send(Out::Error(index, Bytes::from(text))).await);
    }
}

/// WebSocket `pods/log`: every kubelet body chunk becomes one (or more)
/// binary or base64 text messages; a normal Close ends the stream.
pub(crate) async fn logs<C>(
    client: C,
    mut body: ProxyBody,
    framing: LogFraming,
    mut stop: watch::Receiver<Option<Instant>>,
    idle: Duration,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let activity = Activity::new();
    let (mut rd, mut wr) = tokio::io::split(Tracked::new(client, activity.clone()));
    let writer = async move {
        let mut ws = WsCodec::new(Role::Server, MAX_WS_MESSAGE);
        let mut buf = BytesMut::new();
        while let Some(Ok(frame)) = body.frame().await {
            let Ok(data) = frame.into_data() else {
                continue;
            };
            let mut rest = data;
            while !rest.is_empty() {
                let chunk = rest.split_to(rest.len().min(LOG_CHUNK));
                let msg = match framing {
                    LogFraming::Default | LogFraming::Binary => Message::Binary(chunk),
                    LogFraming::Base64 => Message::Text(Bytes::from(
                        base64::engine::general_purpose::STANDARD.encode(&chunk),
                    )),
                };
                ws.encode(&msg, &mut buf);
            }
            if wr.write_all(&buf).await.is_err() || wr.flush().await.is_err() {
                return;
            }
            buf.clear();
        }
        ws.encode(
            &Message::Close(Some((CLOSE_NORMAL, Bytes::new()))),
            &mut buf,
        );
        if wr.write_all(&buf).await.is_ok() && wr.flush().await.is_ok() {
            drop(tokio::time::timeout(GRACE, wr.shutdown()).await);
        }
    };
    // Client messages are discarded; its Close (or EOF) ends the stream.
    let reader = async move {
        let mut ws = WsCodec::new(Role::Server, MAX_WS_MESSAGE);
        let mut buf = BytesMut::with_capacity(4096);
        loop {
            loop {
                match ws.decode(&mut buf) {
                    Ok(Some(Message::Close(_))) | Err(_) => return,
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
        let both = offer(&["v4.channel.k8s.io", "SPDY/3.1+portforward.k8s.io"]);
        assert_eq!(
            PortForwardFraming::negotiate(&both, &[80]).unwrap(),
            PortForwardFraming::Channel { v5: false }
        );
        assert_eq!(
            PortForwardFraming::Channel { v5: false }.name(),
            "v4.channel.k8s.io"
        );
        let v5 = offer(&["v5.channel.k8s.io", "v4.channel.k8s.io"]);
        let f = PortForwardFraming::negotiate(&v5, &[80]).unwrap();
        assert_eq!(f, PortForwardFraming::Channel { v5: true });
        assert_eq!(f.name(), "v5.channel.k8s.io");
        // Channel framing needs ports; the SPDY tunnel carries them in-band.
        assert_eq!(
            PortForwardFraming::negotiate(&both, &[])
                .unwrap_err()
                .code(),
            400
        );
        let tunnel = offer(&["SPDY/3.1+portforward.k8s.io"]);
        assert_eq!(
            PortForwardFraming::negotiate(&tunnel, &[]).unwrap(),
            PortForwardFraming::SpdyTunnel
        );
        assert_eq!(
            PortForwardFraming::SpdyTunnel.name(),
            "SPDY/3.1+portforward.k8s.io"
        );
        assert_eq!(
            PortForwardFraming::negotiate(&offer(&["v3.channel.k8s.io"]), &[80])
                .unwrap_err()
                .code(),
            400
        );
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
}
