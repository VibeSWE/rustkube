//! Kubernetes WebSocket channel protocols on top of [`WsCodec`].
//!
//! * [`ExecCodec`]: `v1`–`v5.channel.k8s.io` exec/attach — one leading channel byte per
//!   binary message; resize JSON on channel 4 (v3+); `Status` on channel 3 (JSON v4+,
//!   plain text before); v5 `[255, ch]` CLOSE (KEP-4006).
//! * [`serve_exec`]: pumps a WebSocket transport ⇄ [`ChannelSet`] (ping/pong + close handshake).
//! * [`PortForwardCodec`]: `v4.channel.k8s.io` port-forward — channels `2i` (data) and
//!   `2i+1` (error) per requested port, the first message on every channel prefixed with
//!   the port as 2-byte little-endian.
//!
//! Inbound handling mirrors upstream `wsstream`: messages for channels that do not exist,
//! are not enabled for the request, flow the wrong way (e.g. a client writing to stdout)
//! or were already half-closed are dropped; only a malformed v5 CLOSE signal (or one
//! naming a nonexistent channel) is fatal.

use bytes::{Buf, Bytes, BytesMut};
use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

use super::frame::{CLOSE_NORMAL, CLOSE_PROTOCOL_ERROR, Message, WsCodec, opcode};
use crate::Role;
use crate::channel::{
    CLOSE_CHANNEL, Channel, ChannelMsg, ChannelSet, StreamOptions, StreamProtocol, TerminalSize,
    status,
};
use crate::error::{Error, Result};
use crate::util::{join2_drain, shrink_if_empty_and_large};

const fn bit(channel: Channel) -> u8 {
    1 << channel as u8
}

/// Translates WebSocket binary messages ⇄ [`ChannelMsg`] for one negotiated protocol and
/// one end of the connection.
#[derive(Debug, Clone)]
pub struct ExecCodec {
    protocol: StreamProtocol,
    local: Role,
    /// Channels in use (bit per [`Channel`]).
    enabled: u8,
    /// Inbound channels half-closed by a v5 `[255, ch]` signal.
    closed: u8,
}

impl ExecCodec {
    /// Codec for the negotiated `protocol` at the `local` end, with every channel the
    /// protocol defines enabled (restrict with [`ExecCodec::with_options`]).
    pub fn new(protocol: StreamProtocol, local: Role) -> Self {
        let mut enabled =
            bit(Channel::Stdin) | bit(Channel::Stdout) | bit(Channel::Stderr) | bit(Channel::Error);
        if protocol.supports_resize() {
            enabled |= bit(Channel::Resize);
        }
        Self {
            protocol,
            local,
            enabled,
            closed: 0,
        }
    }

    /// Enable only the channels the request's `opts` use (`error` always; `resize` only
    /// with a TTY on v3+). Messages on other channels are dropped.
    #[must_use]
    pub fn with_options(mut self, opts: StreamOptions) -> Self {
        for ch in Channel::ALL {
            if !opts.expects(ch) {
                self.enabled &= !bit(ch);
            }
        }
        self
    }

    /// Negotiated protocol.
    pub fn protocol(&self) -> StreamProtocol {
        self.protocol
    }

    /// The end this codec runs at.
    pub fn role(&self) -> Role {
        self.local
    }

    /// Whether `channel` is enabled for this exchange.
    pub fn is_enabled(&self, channel: Channel) -> bool {
        self.enabled & bit(channel) != 0
    }

    /// Whether data on `channel` flows *towards* this end.
    fn is_inbound(&self, channel: Channel) -> bool {
        channel.is_client_to_server() == (self.local == Role::Server)
    }

    /// Decode one binary message payload. Empty messages (upstream's "connection
    /// established" signal and keepalives) and dropped messages (see the module docs)
    /// decode to `None`.
    pub fn decode(&mut self, mut payload: Bytes) -> Result<Option<ChannelMsg>> {
        let Some(&id) = payload.first() else {
            return Ok(None);
        };
        if id == CLOSE_CHANNEL && self.protocol.supports_close() {
            let [_, target] = payload[..] else {
                return Err(Error::Protocol(
                    "v5 CLOSE signal must be exactly [255, channel]",
                ));
            };
            let channel = Channel::from_u8(target).ok_or(Error::InvalidChannel(target))?;
            if !self.accepts(channel) {
                return Ok(None);
            }
            self.closed |= bit(channel);
            return Ok(Some(ChannelMsg::Close(channel)));
        }
        // Unknown ids — including 255 before v5 — are ignored, as upstream does.
        let Some(channel) = Channel::from_u8(id) else {
            return Ok(None);
        };
        if !self.accepts(channel) {
            return Ok(None);
        }
        payload.advance(1);
        if payload.is_empty() {
            return Ok(None);
        }
        Ok(Some(match channel {
            Channel::Resize => {
                let (sizes, _) = TerminalSize::decode_stream(&payload)?;
                match sizes.last() {
                    Some(size) => ChannelMsg::Resize(*size),
                    None => return Err(Error::Json),
                }
            }
            Channel::Error => ChannelMsg::Status(payload),
            data => ChannelMsg::Data(data, payload),
        }))
    }

    /// Whether inbound traffic on `channel` is surfaced: enabled, flowing towards us and
    /// not yet half-closed.
    fn accepts(&self, channel: Channel) -> bool {
        self.is_enabled(channel) && self.is_inbound(channel) && self.closed & bit(channel) == 0
    }

    /// Encode `msg` as one binary WebSocket frame into `dst`.
    ///
    /// Fails with [`Error::InvalidChannel`] for a channel this end may not write (e.g. a
    /// client writing stdout, a server writing resize), that the protocol lacks, or that
    /// is not enabled for this exchange (e.g. stdout on a server restricted with
    /// [`ExecCodec::with_options`] to `stdout: false`).
    /// `Close` is a no-op before v5 (those protocols cannot half-close a channel) and on
    /// the server side (upstream `v5.channel.k8s.io` remotecommand defines `[255, ch]`
    /// client → server only; `client-go/tools/remotecommand/websocket.go` logs
    /// `"Unknown stream, discarding message" id=255` if a server emits it). A `Status` is
    /// rendered as plain text — or omitted on success — before v4.
    pub fn encode(&self, msg: &ChannelMsg, ws: &mut WsCodec, dst: &mut BytesMut) -> Result<()> {
        let outbound = |ch: Channel| {
            if self.is_inbound(ch) || !self.is_enabled(ch) {
                Err(Error::InvalidChannel(ch as u8))
            } else {
                Ok(())
            }
        };
        match msg {
            ChannelMsg::Data(ch, data) => {
                outbound(*ch)?;
                if matches!(ch, Channel::Error | Channel::Resize) {
                    return Err(Error::InvalidChannel(*ch as u8));
                }
                ws.encode_frame(opcode::BINARY, &[&[*ch as u8], data], dst);
            }
            ChannelMsg::Status(payload) => {
                outbound(Channel::Error)?;
                if let Some(payload) = status::encode_for(self.protocol, payload) {
                    ws.encode_frame(opcode::BINARY, &[&[Channel::Error as u8], &payload], dst);
                }
            }
            ChannelMsg::Resize(size) => {
                outbound(Channel::Resize)?;
                if !self.protocol.supports_resize() {
                    return Err(Error::InvalidChannel(Channel::Resize as u8));
                }
                ws.encode_frame(
                    opcode::BINARY,
                    &[&[Channel::Resize as u8], &size.to_json()],
                    dst,
                );
            }
            ChannelMsg::Close(ch) => {
                outbound(*ch)?;
                // Upstream `v5.channel.k8s.io` remotecommand defines `[255, ch]`
                // CLOSE strictly client → server (for stdin half-close; KEP-4006).
                // `client-go/tools/remotecommand/websocket.go` does not register
                // stream 255 in `readDemuxLoop` and logs `"Unknown stream,
                // discarding message" id=255` to stderr if a server emits it;
                // server → client completion is signaled by the final `Status` on
                // channel 3 followed by the WebSocket Close frame.
                if self.protocol.supports_close() && self.local == Role::Client {
                    ws.encode_frame(opcode::BINARY, &[&[CLOSE_CHANNEL, *ch as u8]], dst);
                }
            }
        }
        Ok(())
    }

    /// Server side: the empty message upstream kubelet writes on the lowest writable
    /// channel to tell the client the streams are established.
    pub fn encode_ready(&self, opts: StreamOptions, ws: &mut WsCodec, dst: &mut BytesMut) {
        let channel = if opts.stdout {
            Channel::Stdout
        } else if opts.expects(Channel::Stderr) {
            Channel::Stderr
        } else {
            Channel::Error
        };
        ws.encode_frame(opcode::BINARY, &[&[channel as u8]], dst);
    }
}

/// Backpressure and liveness tuning for [`serve_exec_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecWsConfig {
    /// Maximum decoded inbound events queued while `set.tx` is full. Default: `16`.
    pub max_pending_events: usize,
    /// Maximum aggregate payload bytes queued while `set.tx` is full, enforced strictly
    /// (`queued + next <= max`; an empty queue still admits one frame larger than a tiny
    /// cap). One further decoded data frame may be parked; only then do socket reads
    /// pause. Default: `1 MiB`.
    pub max_pending_bytes: usize,
    /// Cadence of unsolicited WebSocket `Ping` probes while inbound backpressure is
    /// active (only with a `pong_timeout`: a probe nobody times out detects nothing).
    /// Default: `5s`.
    pub backpressure_ping_interval: Duration,
    /// Maximum time to wait for a `Pong` after a liveness `Ping` is requested, also
    /// bounding every socket write/flush/shutdown issued meanwhile and every write left
    /// once socket reads are over. The Pong wait (never an in-progress write) is suspended
    /// while socket reads are paused by a parked data frame (a Pong could not be observed).
    ///
    /// `None` disables every liveness timer — Pong and write deadlines, backpressure probes
    /// and the `close_send_timeout` bound — so the pump never touches the Tokio time driver
    /// (what plain [`serve_exec`] uses). Default: `Some(10s)`.
    pub pong_timeout: Option<Duration>,
    /// Bound on waiting for writer-queue room for a `Close` reply when that queue is full
    /// (an expired wait is an error). An ordinary close never waits. Applies only with a
    /// `pong_timeout`. Default: `2s`.
    pub close_send_timeout: Duration,
}

impl Default for ExecWsConfig {
    fn default() -> Self {
        Self {
            max_pending_events: 16,
            max_pending_bytes: 1024 * 1024,
            backpressure_ping_interval: Duration::from_secs(5),
            pong_timeout: Some(Duration::from_secs(10)),
            close_send_timeout: Duration::from_secs(2),
        }
    }
}

/// Optional hooks and tuning passed to [`serve_exec_with_options`].
#[derive(Debug)]
pub struct ExecWsOptions {
    /// Backpressure and Pong-timeout configuration.
    pub config: ExecWsConfig,
    /// Optional external trigger for unsolicited WebSocket `Ping` frames (e.g. when a
    /// downstream pipe write is stalled).
    pub ping_rx: Option<mpsc::Receiver<()>>,
    /// Optional out-of-band resize channel (`latest-wins`, O(1) memory) so `Resize`
    /// events preempt backpressured stdin without touching `set.tx`.
    pub resize_tx: Option<watch::Sender<Option<TerminalSize>>>,
    /// After the peer's Close (or EOF), wait for the consumer to take every
    /// already-decoded event before `set.tx` drops (default `true`: a WebSocket client
    /// still receives every buffered stdout frame and the final `Status`, in order).
    ///
    /// With `false` (kubelet server side) the Close is echoed, queued events are handed
    /// over only while `set.tx` has room (`try_send`, FIFO, stopping at the first that does
    /// not fit) and `set.tx` then drops at once, so unread stdin for a child that never
    /// reads it can neither hang the session nor pin its permits.
    pub drain_inbound_on_close: bool,
    /// Fired once `set.rx` ended and every message it carried **plus** the
    /// resulting normal `Close` frame have been written and flushed to the
    /// transport — i.e. when only the peer's Close reply is still awaited.
    /// A proxy bounds the close handshake from this point on, so a slow but
    /// steadily draining peer never loses queued tail output. Not fired when
    /// the pump ends for any other reason (peer Close first, errors).
    pub local_close_flushed: Option<oneshot::Sender<()>>,
}

impl Default for ExecWsOptions {
    fn default() -> Self {
        Self {
            config: ExecWsConfig::default(),
            ping_rx: None,
            resize_tx: None,
            drain_inbound_on_close: true,
            local_close_flushed: None,
        }
    }
}

/// Pump a WebSocket exec/attach transport ⇄ a [`ChannelSet`] until the closing handshake
/// completes.
///
/// Decoded client/server messages go to `set.tx` through a strictly bounded queue (a slow
/// consumer eventually pauses socket reads; control frames are serviced until then);
/// messages from `set.rx` are encoded to the socket. When `set.rx` ends, a normal Close
/// frame is sent. When the peer's Close (or EOF) arrives it is echoed at once, and every
/// already-decoded event is still delivered to `set.tx` before the pump returns. Pings are
/// answered. With `ready` (server side), the codec is restricted to the request's channels
/// and the ready signal is sent first. `codec` must have been built for `role`.
///
/// No liveness deadlines are enforced (`pong_timeout: None`; see
/// [`serve_exec_with_options`] for them), so the pump never creates a Tokio timer and runs
/// on a runtime without a time driver — even when the transport's Close write, flush or
/// shutdown returns `Poll::Pending`.
pub async fn serve_exec<T>(
    io: T,
    role: Role,
    codec: ExecCodec,
    set: ChannelSet,
    ready: Option<StreamOptions>,
    max_message: usize,
) -> Result<()>
where
    T: AsyncRead + AsyncWrite,
{
    serve_exec_with_options(
        io,
        role,
        codec,
        set,
        ready,
        max_message,
        ExecWsOptions {
            config: ExecWsConfig {
                pong_timeout: None,
                ..ExecWsConfig::default()
            },
            ..ExecWsOptions::default()
        },
    )
    .await
}

/// Like [`serve_exec`], with an optional channel triggering unsolicited WebSocket `Ping`
/// frames (e.g. for peer-liveness detection while inbound backpressure is active).
pub async fn serve_exec_with_ping<T>(
    io: T,
    role: Role,
    codec: ExecCodec,
    set: ChannelSet,
    ready: Option<StreamOptions>,
    max_message: usize,
    ping_rx: mpsc::Receiver<()>,
) -> Result<()>
where
    T: AsyncRead + AsyncWrite,
{
    serve_exec_with_options(
        io,
        role,
        codec,
        set,
        ready,
        max_message,
        ExecWsOptions {
            ping_rx: Some(ping_rx),
            ..ExecWsOptions::default()
        },
    )
    .await
}

/// Like [`serve_exec`], with explicit backpressure/liveness configuration (Pong and write
/// deadlines by default), unsolicited `Ping` trigger, optional out-of-band resize delivery
/// and Close-drain policy. Timers are created lazily — only once a deadline is armed *and*
/// an operation is actually pending, a backpressure probe is due or the writer queue is
/// full — so ordinary traffic and an ordinary close need no Tokio time driver.
pub async fn serve_exec_with_options<T>(
    io: T,
    role: Role,
    codec: ExecCodec,
    set: ChannelSet,
    ready: Option<StreamOptions>,
    max_message: usize,
    options: ExecWsOptions,
) -> Result<()>
where
    T: AsyncRead + AsyncWrite,
{
    if codec.role() != role {
        return Err(Error::Protocol("exec codec built for the other role"));
    }
    let codec = match ready {
        Some(opts) => codec.with_options(opts),
        None => codec,
    };
    let (rd, wr) = tokio::io::split(io);
    let ChannelSet { tx, rx } = set;
    let config = options.config;
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<Message>(4);
    let (liveness_ping_tx, liveness_ping_rx) = mpsc::channel::<()>(2);
    let (pong_tx, pong_rx) = watch::channel::<u64>(0);
    let (paused_tx, paused_rx) = watch::channel(false);
    let mut inbound = Inbound::new(
        codec.clone(),
        tx,
        ctrl_tx,
        pong_tx,
        options.resize_tx,
        config,
    );
    inbound.drain_on_close = options.drain_inbound_on_close;
    let reader = exec_read_loop(
        rd,
        role,
        inbound,
        liveness_ping_tx,
        paused_tx,
        max_message,
        config,
    );
    let live = Liveness::new(
        config.pong_timeout,
        pong_rx,
        paused_rx,
        options.ping_rx,
        liveness_ping_rx,
    );
    let writer = exec_write_loop(
        wr,
        role,
        codec,
        (rx, ctrl_rx),
        live,
        ready,
        options.local_close_flushed,
    );
    // A reader failure queues `Close(1002)` for the writer: let the writer put it on the
    // wire (and flush, bounded by `pong_timeout`) before the reader's error is reported.
    // A writer error (Pong timeout, stalled write, EPIPE) cancels the reader immediately.
    join2_drain(Box::pin(reader), Box::pin(writer)).await
}

fn msg_payload_len(msg: &ChannelMsg) -> usize {
    match msg {
        ChannelMsg::Data(_, b) | ChannelMsg::Status(b) => b.len(),
        ChannelMsg::Close(_) | ChannelMsg::Resize(_) => 0,
    }
}

/// `now + d`, saturating far in the future instead of panicking on overflow.
fn instant_after(d: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(d)
        .or_else(|| now.checked_add(Duration::from_secs(1 << 30)))
        .unwrap_or(now)
}

/// Strictly bounded FIFO of decoded inbound events waiting for `set.tx` capacity, plus an
/// O(1) latest-wins `Resize` slot (used only without an out-of-band `resize_tx`).
///
/// Admission is strict: an event is queued only while `len < max_pending_events` **and**
/// `bytes + payload <= max_pending_bytes`. The single exception is an *empty* FIFO, which
/// always admits one event so a frame (itself capped by `max_message`) larger than a tiny
/// custom `max_pending_bytes` cannot wedge the stream. Hence queued bytes never exceed
/// `max(max_pending_bytes, largest single frame)`, and never exceed `max_pending_bytes`
/// whenever each frame fits it (two 600 KiB frames never share a 1 MiB FIFO).
#[derive(Debug)]
struct PendingInbound {
    data: VecDeque<ChannelMsg>,
    bytes: usize,
    resize: Option<TerminalSize>,
    max_events: usize,
    max_bytes: usize,
}

impl PendingInbound {
    fn new(config: ExecWsConfig) -> Self {
        Self {
            data: VecDeque::new(),
            bytes: 0,
            resize: None,
            max_events: config.max_pending_events.max(1),
            max_bytes: config.max_pending_bytes.max(1),
        }
    }

    fn is_empty(&self) -> bool {
        self.data.is_empty() && self.resize.is_none()
    }

    /// Queue `msg`, or hand it back when it does not fit (the caller parks it and pauses
    /// socket reads). A `Resize` always fits: it overwrites the latest-wins slot.
    fn offer(&mut self, msg: ChannelMsg) -> Option<ChannelMsg> {
        if let ChannelMsg::Resize(size) = msg {
            self.resize = Some(size);
            return None;
        }
        let len = msg_payload_len(&msg);
        let fits = self.data.is_empty()
            || (self.data.len() < self.max_events
                && self.bytes.saturating_add(len) <= self.max_bytes);
        if !fits {
            return Some(msg);
        }
        self.bytes = self.bytes.saturating_add(len);
        self.data.push_back(msg);
        None
    }

    /// Next event to deliver. The latest `Resize` preempts queued data; because every
    /// `Resize` overwrites the slot, an older size is never delivered after a newer one.
    fn pop_next(&mut self) -> Option<ChannelMsg> {
        if let Some(size) = self.resize.take() {
            return Some(ChannelMsg::Resize(size));
        }
        let ev = self.data.pop_front()?;
        self.bytes = self.bytes.saturating_sub(msg_payload_len(&ev));
        Some(ev)
    }

    fn clear(&mut self) {
        self.data.clear();
        self.bytes = 0;
        self.resize = None;
    }
}

/// What one decoded WebSocket message asks the reader to do next.
enum Flow {
    Continue,
    Close(Option<(u16, Bytes)>),
    Fail(Error),
}

/// What [`Inbound::wait`] woke up for.
enum ReadStep {
    Permit(std::result::Result<mpsc::OwnedPermit<ChannelMsg>, mpsc::error::SendError<()>>),
    PongPermit(std::result::Result<mpsc::OwnedPermit<Message>, mpsc::error::SendError<()>>),
    Read(std::io::Result<usize>),
    PingTick,
}

/// Reader-side state of [`exec_read_loop`].
struct Inbound {
    codec: ExecCodec,
    tx: mpsc::Sender<ChannelMsg>,
    ctrl: mpsc::Sender<Message>,
    pong_tx: watch::Sender<u64>,
    resize_tx: Option<watch::Sender<Option<TerminalSize>>>,
    pending: PendingInbound,
    /// One decoded data event that did not fit `pending`: socket reads pause (and only
    /// then) until the consumer frees enough room for it.
    stalled: Option<ChannelMsg>,
    /// Latest `Ping` payload not yet answered because `ctrl` was full (RFC 6455 §5.5.3:
    /// answering the most recent Ping suffices).
    pong_due: Option<Bytes>,
    /// [`ExecWsOptions::drain_inbound_on_close`].
    drain_on_close: bool,
}

impl Inbound {
    fn new(
        codec: ExecCodec,
        tx: mpsc::Sender<ChannelMsg>,
        ctrl: mpsc::Sender<Message>,
        pong_tx: watch::Sender<u64>,
        resize_tx: Option<watch::Sender<Option<TerminalSize>>>,
        config: ExecWsConfig,
    ) -> Self {
        Self {
            codec,
            tx,
            ctrl,
            pong_tx,
            resize_tx,
            pending: PendingInbound::new(config),
            stalled: None,
            pong_due: None,
            drain_on_close: true,
        }
    }

    fn on_message(&mut self, msg: Message) -> Flow {
        match msg {
            Message::Binary(payload) => match self.codec.decode(payload) {
                Ok(Some(ev)) => {
                    self.on_event(ev);
                    Flow::Continue
                }
                Ok(None) => Flow::Continue,
                Err(err) => Flow::Fail(err),
            },
            Message::Text(_) => {
                Flow::Fail(Error::Protocol("text message on a binary channel protocol"))
            }
            Message::Ping(data) => {
                if self.pong_due.is_some() {
                    self.pong_due = Some(data);
                } else if let Err(mpsc::error::TrySendError::Full(Message::Pong(data))) =
                    self.ctrl.try_send(Message::Pong(data))
                {
                    self.pong_due = Some(data);
                }
                Flow::Continue
            }
            Message::Pong(_) => {
                self.pong_tx.send_modify(|n| *n = n.wrapping_add(1));
                Flow::Continue
            }
            Message::Close(reason) => Flow::Close(reason.map(|(code, _)| (code, Bytes::new()))),
        }
    }

    /// Route one decoded event: `Resize` out-of-band when possible, otherwise straight to
    /// `set.tx` when nothing is queued ahead of it, otherwise into the bounded FIFO — or
    /// park it in `stalled` when it does not fit.
    fn on_event(&mut self, ev: ChannelMsg) {
        if let (ChannelMsg::Resize(size), Some(rtx)) = (&ev, &self.resize_tx) {
            rtx.send_replace(Some(*size));
            return;
        }
        let ev = if self.pending.is_empty() {
            match self.tx.try_send(ev) {
                Err(mpsc::error::TrySendError::Full(ev)) => ev,
                // Delivered, or the consumer is gone (dropped, as upstream does).
                Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => return,
            }
        } else {
            ev
        };
        self.stalled = self.pending.offer(ev);
    }

    fn on_permit(
        &mut self,
        permit: std::result::Result<mpsc::OwnedPermit<ChannelMsg>, mpsc::error::SendError<()>>,
    ) {
        let Ok(permit) = permit else {
            // The consumer is gone: nothing queued can ever be delivered.
            self.pending.clear();
            self.stalled = None;
            return;
        };
        if let Some(ev) = self.pending.pop_next() {
            permit.send(ev);
        }
        if let Some(ev) = self.stalled.take() {
            self.stalled = self.pending.offer(ev);
        }
    }

    fn on_pong_permit(
        &mut self,
        permit: std::result::Result<mpsc::OwnedPermit<Message>, mpsc::error::SendError<()>>,
    ) {
        if let (Ok(permit), Some(data)) = (permit, self.pong_due.take()) {
            permit.send(Message::Pong(data));
        }
    }

    /// Wait for consumer capacity (while events are queued), `ctrl` capacity (while a Pong
    /// is owed), more socket bytes (unless a frame is parked) or the next liveness tick.
    async fn wait<R: AsyncRead + Unpin>(
        &self,
        rd: &mut R,
        buf: &mut BytesMut,
        tick: Option<Instant>,
    ) -> ReadStep {
        let mut reserve = pin!((!self.pending.is_empty()).then(|| self.tx.clone().reserve_owned()));
        let mut pong = pin!(
            self.pong_due
                .is_some()
                .then(|| self.ctrl.clone().reserve_owned())
        );
        let mut read = pin!(if self.stalled.is_none() {
            if buf.is_empty() && buf.capacity() == 0 {
                buf.reserve(8 * 1024);
            }
            Some(rd.read_buf(buf))
        } else {
            None
        });
        let mut tick = pin!(tick.map(tokio::time::sleep_until));
        poll_fn(|cx| {
            if let Some(Poll::Ready(res)) = reserve.as_mut().as_pin_mut().map(|f| f.poll(cx)) {
                return Poll::Ready(ReadStep::Permit(res));
            }
            if let Some(Poll::Ready(res)) = pong.as_mut().as_pin_mut().map(|f| f.poll(cx)) {
                return Poll::Ready(ReadStep::PongPermit(res));
            }
            if let Some(Poll::Ready(res)) = read.as_mut().as_pin_mut().map(|f| f.poll(cx)) {
                return Poll::Ready(ReadStep::Read(res));
            }
            if let Some(Poll::Ready(())) = tick.as_mut().as_pin_mut().map(|f| f.poll(cx)) {
                return Poll::Ready(ReadStep::PingTick);
            }
            Poll::Pending
        })
        .await
    }

    /// The peer closed (`close` holds the echo) or hit EOF (`None`): echo the Close at
    /// once, then hand over every already-decoded event — coalesced `Resize`, the FIFO, the
    /// parked frame — in order before `set.tx` drops. With `drain_on_close`, waits for the consumer
    /// (stopping early only if it dropped its receiver); without, hands over only what
    /// fits right now, so a consumer that never reads cannot hang the close. A Close echo
    /// that could not be queued is reported as an error.
    async fn finish(
        mut self,
        close: Option<Option<(u16, Bytes)>>,
        close_send_timeout: Option<Duration>,
    ) -> Result<()> {
        let reply = match close {
            Some(echo) => send_close_reply(&self.ctrl, echo, close_send_timeout).await,
            None => Ok(()),
        };
        while let Some(ev) = self.pending.pop_next().or_else(|| self.stalled.take()) {
            let delivered = if self.drain_on_close {
                self.tx.send(ev).await.is_ok()
            } else {
                self.tx.try_send(ev).is_ok()
            };
            if !delivered {
                break;
            }
        }
        reply
    }
}

/// Inbound pump: socket → `set.tx`.
///
/// While no frame is parked, socket reads never stop, so `Ping` (→ `Pong`), `Pong`
/// (→ liveness), `Resize` (→ out-of-band / latest-wins slot) and `Close` are serviced even
/// when [`PendingInbound`] is full. Only a data frame that does not fit is parked (one
/// slot) and pauses reads until the consumer frees room; the pause is published on
/// `paused_tx` so the writer never enforces a Pong deadline whose Pong it cannot see. On
/// `Close` (or EOF) every already-decoded event is still handed over, in order (see
/// [`ExecWsOptions::drain_inbound_on_close`]).
async fn exec_read_loop<R: AsyncRead + Unpin>(
    mut rd: R,
    role: Role,
    mut inb: Inbound,
    liveness_ping_tx: mpsc::Sender<()>,
    paused_tx: watch::Sender<bool>,
    max_message: usize,
    config: ExecWsConfig,
) -> Result<()> {
    // Every reader-side timer (Close-queue wait, backpressure probes) needs a Pong deadline.
    let close_send_timeout = config.pong_timeout.map(|_| config.close_send_timeout);
    let mut ws = WsCodec::new(role, max_message);
    let mut buf = BytesMut::with_capacity(8 * 1024);
    let mut next_tick: Option<Instant> = None;
    let close = 'pump: loop {
        while inb.stalled.is_none() {
            let flow = match ws.decode(&mut buf) {
                Ok(Some(msg)) => inb.on_message(msg),
                Ok(None) => break,
                Err(err) => Flow::Fail(err),
            };
            match flow {
                Flow::Continue => {}
                Flow::Close(echo) => break 'pump Some(echo),
                Flow::Fail(err) => {
                    return close_with_protocol_error(&inb.ctrl, err, close_send_timeout).await;
                }
            }
        }
        shrink_if_empty_and_large(&mut buf);
        let paused = inb.stalled.is_some();
        if *paused_tx.borrow() != paused {
            paused_tx.send_replace(paused);
        }
        // Probe liveness periodically while inbound backpressure is active.
        if inb.pending.is_empty() || config.pong_timeout.is_none() {
            next_tick = None;
        } else if next_tick.is_none() {
            next_tick = Some(instant_after(config.backpressure_ping_interval));
        }
        match inb.wait(&mut rd, &mut buf, next_tick).await {
            ReadStep::Permit(permit) => inb.on_permit(permit),
            ReadStep::PongPermit(permit) => inb.on_pong_permit(permit),
            ReadStep::Read(Ok(0)) => break 'pump None,
            ReadStep::Read(Ok(_)) => {}
            ReadStep::Read(Err(err)) => return Err(err.into()),
            ReadStep::PingTick => {
                let _sent = liveness_ping_tx.try_send(());
                next_tick = Some(instant_after(config.backpressure_ping_interval));
            }
        }
    };
    // Socket reads are over: Pongs can no longer be observed.
    paused_tx.send_replace(true);
    inb.finish(close, close_send_timeout).await
}

/// Hand a `Close` reply to the writer task.
///
/// An ordinary close finds room in `ctrl` and completes synchronously via `try_send` —
/// no timer, so it works without a Tokio time driver. Only when `ctrl` is full does it
/// wait — bounded by `timeout` when one is configured, and an expired wait is an error
/// (`TimedOut`), never a silent `Ok`. A writer that already exited needs no echo (`Ok`).
async fn send_close_reply(
    ctrl: &mpsc::Sender<Message>,
    echo: Option<(u16, Bytes)>,
    timeout: Option<Duration>,
) -> Result<()> {
    let msg = match ctrl.try_send(Message::Close(echo)) {
        Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => return Ok(()),
        Err(mpsc::error::TrySendError::Full(msg)) => msg,
    };
    let Some(timeout) = timeout else {
        // No timers configured: the writer drains `ctrl` (or exits, failing the send).
        let _queued_or_writer_gone = ctrl.send(msg).await;
        return Ok(());
    };
    match tokio::time::timeout(timeout, ctrl.send(msg)).await {
        // Queued, or the writer exited meanwhile.
        Ok(_queued_or_writer_gone) => Ok(()),
        Err(_elapsed) => Err(close_reply_timed_out()),
    }
}

#[cold]
#[inline(never)]
fn close_reply_timed_out() -> Error {
    Error::Io(std::io::ErrorKind::TimedOut)
}

/// Ask the writer to send `Close(1002)` and fail with `err`.
async fn close_with_protocol_error(
    ctrl: &mpsc::Sender<Message>,
    err: Error,
    timeout: Option<Duration>,
) -> Result<()> {
    // This fails either way; the protocol violation (root cause) outranks a Close-queue
    // timeout.
    let _close_queued =
        send_close_reply(ctrl, Some((CLOSE_PROTOCOL_ERROR, Bytes::new())), timeout).await;
    Err(err)
}

/// A non-completion wake-up of [`Liveness::poll_once`].
#[derive(Debug, Clone, Copy)]
enum LiveEvent {
    PingRequested,
    PongSeen,
    PauseChanged,
    ReaderGone,
    Timeout,
}

enum Polled<T> {
    Done(T),
    Live(LiveEvent),
}

/// Writer-side peer liveness.
///
/// A Ping request arms the Pong deadline *before* the Ping is written, and every socket
/// write, flush and shutdown is raced against it, so neither a silent peer nor a stalled
/// write can outlive `pong_timeout`. Two views of the one deadline are enforced:
///
/// * [`Liveness::effective_pong_deadline`] (idle wait for the next writer event) is
///   suspended while the reader has paused socket reads (a parked data frame: a Pong could
///   not be seen) and restarts in full when reads resume.
/// * [`Liveness::effective_io_deadline`] (an in-progress write/flush/shutdown) is never
///   suspended: a paused reader only extends it to a full `pong_timeout` from the start of
///   that operation, so a parked frame plus a stalled socket write still terminates.
///
/// Once the reader is gone, remaining writes are bounded by `pong_timeout`. Without a
/// `pong_timeout` no deadline is ever armed. Timers are created lazily — only once a
/// deadline is armed *and* an operation is actually pending — so ordinary traffic and
/// Close need no Tokio time driver.
struct Liveness {
    timeout: Option<Duration>,
    pong_rx: watch::Receiver<u64>,
    paused_rx: watch::Receiver<bool>,
    ping_rx: Option<mpsc::Receiver<()>>,
    liveness_rx: Option<mpsc::Receiver<()>>,
    reader_alive: bool,
    /// A Ping is outstanding (its deadline is running unless reads are paused).
    awaiting: bool,
    /// A requested Ping has not been encoded yet.
    ping_due: bool,
    /// Our Close went out: no further Pings.
    closing: bool,
    deadline: Option<Instant>,
}

impl Liveness {
    fn new(
        timeout: Option<Duration>,
        pong_rx: watch::Receiver<u64>,
        paused_rx: watch::Receiver<bool>,
        ping_rx: Option<mpsc::Receiver<()>>,
        liveness_rx: mpsc::Receiver<()>,
    ) -> Self {
        Self {
            timeout,
            pong_rx,
            paused_rx,
            ping_rx,
            liveness_rx: Some(liveness_rx),
            reader_alive: true,
            awaiting: false,
            ping_due: false,
            closing: false,
            deadline: None,
        }
    }

    /// Start the Pong deadline (if no probe is outstanding). Only a Pong arriving after
    /// this point clears it.
    fn arm(&mut self) {
        if !self.awaiting {
            self.pong_rx.borrow_and_update();
            self.awaiting = true;
            if self.reader_alive {
                self.deadline = self.timeout.map(instant_after);
            }
        }
    }

    /// Whether the reader has paused socket reads (a parked inbound data frame).
    fn reads_paused(&self) -> bool {
        self.reader_alive && *self.paused_rx.borrow()
    }

    /// Deadline enforced while idle (waiting for the Pong): none while socket reads are
    /// paused, since the Pong could not be observed.
    fn effective_pong_deadline(&self) -> Option<Instant> {
        if self.reads_paused() {
            None
        } else {
            self.deadline
        }
    }

    /// Deadline enforced on an in-progress socket write/flush/shutdown: never disabled by
    /// paused reads. While paused (the Pong wait is suspended, so `deadline` may be stale)
    /// the operation still gets a full `pong_timeout` from its start, held in `op_floor`
    /// (computed once per operation, lazily).
    fn effective_io_deadline(&self, op_floor: &mut Option<Instant>) -> Option<Instant> {
        let deadline = self.deadline?;
        if !self.reads_paused() {
            return Some(deadline);
        }
        let floor = *op_floor.get_or_insert_with(|| self.timeout.map_or(deadline, instant_after));
        Some(deadline.max(floor))
    }

    /// Apply a liveness event. Returns `Ok(true)` when a new Ping was requested and
    /// `Err(ConnectionClosed)` when the deadline expired.
    fn apply(&mut self, ev: LiveEvent) -> Result<bool> {
        match ev {
            LiveEvent::PingRequested => {
                if self.closing {
                    return Ok(false);
                }
                self.arm();
                self.ping_due = true;
                return Ok(true);
            }
            LiveEvent::PongSeen => {
                self.awaiting = false;
                if self.reader_alive {
                    self.deadline = None;
                }
            }
            LiveEvent::PauseChanged => {
                if self.awaiting && !*self.paused_rx.borrow() {
                    // Reads resumed: give the peer a full window to answer.
                    self.deadline = self.timeout.map(instant_after);
                }
            }
            LiveEvent::ReaderGone => {
                self.reader_alive = false;
                // Remaining writes are bounded — only when deadlines are configured, so
                // a timer-free pump stays timer-free through its Close.
                self.deadline = self.timeout.map(instant_after);
            }
            LiveEvent::Timeout => return Err(Error::ConnectionClosed),
        }
        Ok(false)
    }

    /// Poll `fut` (first, so a ready operation never creates a timer) and the liveness
    /// inputs until one of them fires; `deadline` is the caller's view of the deadline.
    async fn poll_once<F: Future>(
        &mut self,
        mut fut: Pin<&mut F>,
        deadline: Option<Instant>,
    ) -> Polled<F::Output> {
        let reader_alive = self.reader_alive;
        let awaiting = self.awaiting;
        let Self {
            pong_rx,
            paused_rx,
            ping_rx,
            liveness_rx,
            ..
        } = self;
        let mut pong_changed = pin!(if reader_alive && awaiting {
            Some(pong_rx.changed())
        } else {
            None
        });
        let mut paused_changed = pin!(if reader_alive {
            Some(paused_rx.changed())
        } else {
            None
        });
        let mut sleep = pin!(None::<tokio::time::Sleep>);
        poll_fn(|cx| {
            if let Poll::Ready(out) = fut.as_mut().poll(cx) {
                return Poll::Ready(Polled::Done(out));
            }
            if let Some(Poll::Ready(res)) = paused_changed.as_mut().as_pin_mut().map(|f| f.poll(cx))
            {
                return Poll::Ready(Polled::Live(if res.is_ok() {
                    LiveEvent::PauseChanged
                } else {
                    LiveEvent::ReaderGone
                }));
            }
            if let Some(Poll::Ready(res)) = pong_changed.as_mut().as_pin_mut().map(|f| f.poll(cx)) {
                return Poll::Ready(Polled::Live(if res.is_ok() {
                    LiveEvent::PongSeen
                } else {
                    LiveEvent::ReaderGone
                }));
            }
            if poll_ping_request(ping_rx, cx) || poll_ping_request(liveness_rx, cx) {
                return Poll::Ready(Polled::Live(LiveEvent::PingRequested));
            }
            if let Some(at) = deadline {
                if sleep.is_none() {
                    sleep.set(Some(tokio::time::sleep_until(at)));
                }
                if let Some(Poll::Ready(())) = sleep.as_mut().as_pin_mut().map(|s| s.poll(cx)) {
                    return Poll::Ready(Polled::Live(LiveEvent::Timeout));
                }
            }
            Poll::Pending
        })
        .await
    }

    /// Drive a socket operation to completion under the write deadline
    /// ([`Liveness::effective_io_deadline`], enforced even while reads are paused). A Ping
    /// requested meanwhile only sets `ping_due`: the caller sends it before idling.
    async fn guard_io<F: Future>(&mut self, fut: F) -> Result<F::Output> {
        let mut fut = pin!(fut);
        let mut op_floor = None;
        loop {
            let deadline = self.effective_io_deadline(&mut op_floor);
            match self.poll_once(fut.as_mut(), deadline).await {
                Polled::Done(out) => return Ok(out),
                Polled::Live(ev) => {
                    self.apply(ev)?;
                }
            }
        }
    }

    /// Wait for the next writer event; `Ok(None)` when a Ping was requested first.
    async fn guard_idle<F: Future>(&mut self, fut: F) -> Result<Option<F::Output>> {
        let mut fut = pin!(fut);
        loop {
            let deadline = self.effective_pong_deadline();
            match self.poll_once(fut.as_mut(), deadline).await {
                Polled::Done(out) => return Ok(Some(out)),
                Polled::Live(ev) => {
                    if self.apply(ev)? {
                        return Ok(None);
                    }
                }
            }
        }
    }
}

/// `true` when a Ping request is ready on `rx`; a closed channel is retired.
fn poll_ping_request(rx: &mut Option<mpsc::Receiver<()>>, cx: &mut std::task::Context<'_>) -> bool {
    let Some(r) = rx else {
        return false;
    };
    match r.poll_recv(cx) {
        Poll::Ready(Some(())) => true,
        Poll::Ready(None) => {
            *rx = None;
            false
        }
        Poll::Pending => false,
    }
}

enum WriteNext {
    Data(ChannelMsg),
    Ctrl(Message),
    LocalDone,
    PeerDone,
}

async fn next_write_event(
    rx: &mut mpsc::Receiver<ChannelMsg>,
    ctrl: &mut mpsc::Receiver<Message>,
    local_open: bool,
) -> WriteNext {
    poll_fn(|cx| {
        if let Poll::Ready(msg) = ctrl.poll_recv(cx) {
            return Poll::Ready(msg.map_or(WriteNext::PeerDone, WriteNext::Ctrl));
        }
        if local_open {
            if let Poll::Ready(msg) = rx.poll_recv(cx) {
                return Poll::Ready(msg.map_or(WriteNext::LocalDone, WriteNext::Data));
            }
        }
        Poll::Pending
    })
    .await
}

/// Write and flush `buf` under the liveness deadline; on expiry, shut the transport down
/// (bounded) and fail with [`Error::ConnectionClosed`].
async fn flush_guarded<W: AsyncWrite + Unpin>(
    wr: &mut W,
    buf: &[u8],
    live: &mut Liveness,
) -> Result<()> {
    let res = live
        .guard_io(async {
            wr.write_all(buf).await?;
            wr.flush().await
        })
        .await;
    match res {
        Ok(io) => io.map_err(Error::from),
        Err(err) => Err(abort_transport(wr, err).await),
    }
}

/// Best-effort transport shutdown, still bounded by the liveness deadline.
async fn shutdown_guarded<W: AsyncWrite + Unpin>(wr: &mut W, live: &mut Liveness) {
    let _shutdown = live.guard_io(wr.shutdown()).await;
}

async fn abort_transport<W: AsyncWrite + Unpin>(wr: &mut W, err: Error) -> Error {
    // Timers exist here: a deadline just fired.
    let _shutdown = tokio::time::timeout(Duration::from_millis(50), wr.shutdown()).await;
    err
}

/// Outbound pump: `set.rx` + control replies + liveness Pings → socket.
async fn exec_write_loop<W: AsyncWrite + Unpin>(
    mut wr: W,
    role: Role,
    codec: ExecCodec,
    queues: (mpsc::Receiver<ChannelMsg>, mpsc::Receiver<Message>),
    mut live: Liveness,
    ready: Option<StreamOptions>,
    mut close_flushed: Option<oneshot::Sender<()>>,
) -> Result<()> {
    let (mut rx, mut ctrl) = queues;
    let mut ws = WsCodec::new(role, usize::MAX);
    let mut buf = BytesMut::with_capacity(8 * 1024);
    if let Some(opts) = ready {
        codec.encode_ready(opts, &mut ws, &mut buf);
    }
    let mut local_open = true;
    loop {
        // A Ping requested while a write was in flight (inside `guard_io`) is sent here,
        // right after that write and BEFORE idling: its deadline is already running.
        if live.ping_due && !live.closing {
            live.ping_due = false;
            // Normally already armed when requested: the deadline runs BEFORE the write.
            live.arm();
            ws.encode(&Message::Ping(Bytes::new()), &mut buf);
        }
        if !buf.is_empty() {
            flush_guarded(&mut wr, &buf, &mut live).await?;
            buf.clear();
            shrink_if_empty_and_large(&mut buf);
            if !local_open {
                // Every `set.rx` message and our Close are on the wire.
                if let Some(t) = close_flushed.take() {
                    let _sent = t.send(());
                }
            }
            // Re-check `ping_due` before `guard_idle`.
            continue;
        }
        let next = match live
            .guard_idle(next_write_event(&mut rx, &mut ctrl, local_open))
            .await
        {
            Ok(Some(next)) => next,
            Ok(None) => continue,
            Err(err) => return Err(abort_transport(&mut wr, err).await),
        };
        match next {
            WriteNext::Data(msg) => {
                if !live.closing {
                    match codec.encode(&msg, &mut ws, &mut buf) {
                        // A message this end may not send is dropped, not fatal.
                        Ok(()) | Err(Error::InvalidChannel(_)) => {}
                        Err(err) => return Err(err),
                    }
                }
            }
            WriteNext::Ctrl(Message::Close(reason)) => {
                if !live.closing {
                    ws.encode(&Message::Close(reason), &mut buf);
                }
                flush_guarded(&mut wr, &buf, &mut live).await?;
                shutdown_guarded(&mut wr, &mut live).await;
                return Ok(());
            }
            WriteNext::Ctrl(msg) => ws.encode(&msg, &mut buf),
            WriteNext::LocalDone => {
                local_open = false;
                live.closing = true;
                ws.encode(
                    &Message::Close(Some((CLOSE_NORMAL, Bytes::new()))),
                    &mut buf,
                );
            }
            WriteNext::PeerDone => {
                flush_guarded(&mut wr, &buf, &mut live).await?;
                shutdown_guarded(&mut wr, &mut live).await;
                return Ok(());
            }
        }
    }
}

/// Events decoded by [`PortForwardCodec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortForwardMsg {
    /// Bytes on the data channel of port number `index` (position in the request's port list).
    Data {
        /// Port index.
        index: usize,
        /// Payload.
        payload: Bytes,
    },
    /// Bytes on the error channel of port `index`.
    Error {
        /// Port index.
        index: usize,
        /// Payload (error text).
        payload: Bytes,
    },
}

/// Most ports one `v4.channel.k8s.io` port-forward request may carry: two channels per
/// port must fit the one-byte channel id without wrapping (upstream caps it the same way).
pub const MAX_PORT_FORWARD_PORTS: usize = 128;

/// `v4.channel.k8s.io` port-forward codec.
///
/// The server prefixes the first message it sends on every channel with the port
/// (2-byte little-endian); the client strips and validates that prefix. Client → server
/// data carries no prefix, and client → server bytes on an error (odd) channel are
/// discarded, as upstream `wsstream` does (the error channel is write-only for the server).
#[derive(Debug, Clone)]
pub struct PortForwardCodec {
    role: Role,
    ports: Vec<u16>,
    /// Per channel: has the port prefix been sent (server) / received (client)?
    prefixed: Vec<bool>,
}

impl PortForwardCodec {
    /// Codec for the requested `ports` (in `?ports=` order). Fails for more than
    /// [`MAX_PORT_FORWARD_PORTS`] ports, whose channel ids would wrap and alias.
    pub fn new(role: Role, ports: Vec<u16>) -> Result<Self> {
        if ports.len() > MAX_PORT_FORWARD_PORTS {
            return Err(Error::Protocol(
                "port-forward request with more than 128 ports",
            ));
        }
        let channels = ports.len() * 2;
        Ok(Self {
            role,
            ports,
            prefixed: vec![false; channels],
        })
    }

    /// Requested ports.
    pub fn ports(&self) -> &[u16] {
        &self.ports
    }

    /// Server: announce every channel up-front, as kubelet does on connect.
    pub fn encode_initial(&mut self, ws: &mut WsCodec, dst: &mut BytesMut) {
        for (channel, prefixed) in self.prefixed.iter_mut().enumerate() {
            if !*prefixed {
                let Ok(ch_u8) = u8::try_from(channel) else {
                    break;
                };
                if let Some(&port_num) = self.ports.get(channel / 2) {
                    *prefixed = true;
                    let port = port_num.to_le_bytes();
                    ws.encode_frame(opcode::BINARY, &[&[ch_u8], &port], dst);
                }
            }
        }
    }

    /// Encode data for port `index`.
    pub fn encode_data(
        &mut self,
        index: usize,
        data: &[u8],
        ws: &mut WsCodec,
        dst: &mut BytesMut,
    ) -> Result<()> {
        self.encode(index.saturating_mul(2), data, ws, dst)
    }

    /// Encode an error message for port `index`. Server only: the client may not write
    /// error channels ([`Error::InvalidChannel`]).
    pub fn encode_error(
        &mut self,
        index: usize,
        data: &[u8],
        ws: &mut WsCodec,
        dst: &mut BytesMut,
    ) -> Result<()> {
        let channel = index.saturating_mul(2).saturating_add(1);
        if self.role == Role::Client {
            return Err(Error::InvalidChannel(
                u8::try_from(channel).unwrap_or(u8::MAX),
            ));
        }
        self.encode(channel, data, ws, dst)
    }

    fn encode(
        &mut self,
        channel: usize,
        data: &[u8],
        ws: &mut WsCodec,
        dst: &mut BytesMut,
    ) -> Result<()> {
        let Some(prefixed) = self.prefixed.get_mut(channel) else {
            return Err(Error::InvalidChannel(
                u8::try_from(channel).unwrap_or(u8::MAX),
            ));
        };
        let Ok(ch_u8) = u8::try_from(channel) else {
            return Err(Error::InvalidChannel(u8::MAX));
        };
        let id = [ch_u8];
        if self.role == Role::Server && !*prefixed {
            let Some(&port_num) = self.ports.get(channel / 2) else {
                return Err(Error::InvalidChannel(ch_u8));
            };
            *prefixed = true;
            let port = port_num.to_le_bytes();
            ws.encode_frame(opcode::BINARY, &[&id, &port, data], dst);
        } else {
            ws.encode_frame(opcode::BINARY, &[&id, data], dst);
        }
        Ok(())
    }

    /// Decode one binary message payload; `None` for prefix-only or empty messages.
    pub fn decode(&mut self, mut payload: Bytes) -> Result<Option<PortForwardMsg>> {
        let Some(&id) = payload.first() else {
            return Ok(None);
        };
        payload.advance(1);
        let channel = usize::from(id);
        let Some(prefixed) = self.prefixed.get_mut(channel) else {
            return Err(Error::InvalidChannel(id));
        };
        if self.role == Role::Client && !*prefixed {
            let Some(&[b0, b1]) = payload.first_chunk::<2>() else {
                return Err(Error::Protocol(
                    "port-forward channel opened without a port prefix",
                ));
            };
            let port = u16::from_le_bytes([b0, b1]);
            if self.ports.get(channel / 2) != Some(&port) {
                return Err(Error::Protocol(
                    "port-forward prefix names an unexpected port",
                ));
            }
            payload.advance(2);
            *prefixed = true;
        }
        if self.role == Role::Server && channel % 2 == 1 {
            // Error channels are server → client only.
            return Ok(None);
        }
        if payload.is_empty() {
            return Ok(None);
        }
        let index = channel / 2;
        Ok(Some(if channel % 2 == 0 {
            PortForwardMsg::Data { index, payload }
        } else {
            PortForwardMsg::Error { index, payload }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encode `msg` with `codec` and return the binary payload the peer receives.
    fn wire(codec: &ExecCodec, msg: &ChannelMsg) -> Bytes {
        let role = codec.role();
        let mut ws = WsCodec::new(role, 1 << 20);
        let mut peer = WsCodec::new(
            if role == Role::Client {
                Role::Server
            } else {
                Role::Client
            },
            1 << 20,
        );
        let mut buf = BytesMut::new();
        codec.encode(msg, &mut ws, &mut buf).unwrap();
        if buf.is_empty() {
            return Bytes::new();
        }
        match peer.decode(&mut buf).unwrap().unwrap() {
            Message::Binary(b) => b,
            other => panic!("unexpected {other:?}"),
        }
    }

    fn size(width: u16, height: u16) -> TerminalSize {
        TerminalSize { width, height }
    }

    #[test]
    fn exec_channels_round_trip_per_protocol() {
        let client = ExecCodec::new(StreamProtocol::V5, Role::Client);
        let mut server = ExecCodec::new(StreamProtocol::V5, Role::Server);
        for msg in [
            ChannelMsg::Data(Channel::Stdin, Bytes::from_static(b"ls\n")),
            ChannelMsg::Resize(size(80, 24)),
        ] {
            assert_eq!(server.decode(wire(&client, &msg)).unwrap(), Some(msg));
        }
        let mut client_rx = ExecCodec::new(StreamProtocol::V5, Role::Client);
        for msg in [
            ChannelMsg::Data(Channel::Stdout, Bytes::from_static(b"out")),
            ChannelMsg::Data(Channel::Stderr, Bytes::from_static(b"err")),
            ChannelMsg::Status(crate::channel::status::exit_code(2)),
        ] {
            assert_eq!(client_rx.decode(wire(&server, &msg)).unwrap(), Some(msg));
        }
        // Server → client Close on v5 must emit nothing on the wire (upstream
        // `client-go/tools/remotecommand/websocket.go` only accepts `[255, ch]`
        // client → server and logs `"Unknown stream, discarding message" id=255`).
        for ch in [Channel::Stdout, Channel::Stderr, Channel::Error] {
            assert!(
                wire(&server, &ChannelMsg::Close(ch)).is_empty(),
                "server must not emit v5 CLOSE frame for {ch:?}"
            );
        }
        // Exact v5 CLOSE bytes: [255, 0].
        let close = wire(&client, &ChannelMsg::Close(Channel::Stdin));
        assert_eq!(&close[..], &[255, 0]);
        assert_eq!(
            server.decode(close).unwrap(),
            Some(ChannelMsg::Close(Channel::Stdin))
        );
        // Exact resize bytes.
        assert_eq!(
            &wire(&client, &ChannelMsg::Resize(size(1, 2)))[..],
            b"\x04{\"Width\":1,\"Height\":2}"
        );
    }

    #[test]
    fn version_gating() {
        let v4 = ExecCodec::new(StreamProtocol::V4, Role::Client);
        assert!(wire(&v4, &ChannelMsg::Close(Channel::Stdin)).is_empty());
        let mut v4_server = ExecCodec::new(StreamProtocol::V4, Role::Server);
        // 255 is not a channel before v5: ignored like any unknown channel (upstream).
        assert_eq!(
            v4_server.decode(Bytes::from_static(&[255, 0])).unwrap(),
            None
        );
        assert_eq!(v4_server.decode(Bytes::from_static(&[9, 1])).unwrap(), None);
        let v2 = ExecCodec::new(StreamProtocol::V2, Role::Client);
        let mut ws = WsCodec::new(Role::Client, 64);
        assert!(
            v2.encode(
                &ChannelMsg::Resize(size(1, 1)),
                &mut ws,
                &mut BytesMut::new()
            )
            .is_err()
        );
        // v2 has no resize channel: the message is dropped.
        let mut v2_server = ExecCodec::new(StreamProtocol::V2, Role::Server);
        assert_eq!(
            v2_server.decode(Bytes::from_static(b"\x04{}")).unwrap(),
            None
        );
        // v1–v3 error channel is plain text; it is surfaced raw.
        let mut v2_client = ExecCodec::new(StreamProtocol::V2, Role::Client);
        assert_eq!(
            v2_client.decode(Bytes::from_static(b"\x03boom")).unwrap(),
            Some(ChannelMsg::Status(Bytes::from_static(b"boom")))
        );
        // Ready signal / empty messages are not events.
        let mut v4_client = ExecCodec::new(StreamProtocol::V4, Role::Client);
        assert_eq!(v4_client.decode(Bytes::from_static(&[1])).unwrap(), None);
        assert_eq!(v4_client.decode(Bytes::new()).unwrap(), None);
        // Go's json.Encoder appends a newline: still one resize event.
        assert_eq!(
            ExecCodec::new(StreamProtocol::V3, Role::Server)
                .decode(Bytes::from_static(b"\x04{\"Width\":3,\"Height\":4}\n"))
                .unwrap(),
            Some(ChannelMsg::Resize(size(3, 4)))
        );
    }

    #[test]
    fn plain_text_status_before_v4() {
        for proto in [StreamProtocol::V1, StreamProtocol::V2, StreamProtocol::V3] {
            let server = ExecCodec::new(proto, Role::Server);
            assert!(
                wire(
                    &server,
                    &ChannelMsg::Status(crate::channel::status::success())
                )
                .is_empty(),
                "success sends nothing before v4"
            );
            assert_eq!(
                &wire(
                    &server,
                    &ChannelMsg::Status(crate::channel::status::exit_code(3))
                )[..],
                b"\x03command terminated with non-zero exit code: 3"
            );
        }
        let v4 = ExecCodec::new(StreamProtocol::V4, Role::Server);
        let json = crate::channel::status::exit_code(3);
        let payload = wire(&v4, &ChannelMsg::Status(json.clone()));
        assert_eq!(&payload[1..], &json[..]);
    }

    #[test]
    fn exec_enforces_enabled_channels_and_direction() {
        let opts = StreamOptions {
            stdin: false,
            stdout: true,
            stderr: true,
            tty: false,
        };
        let mut server = ExecCodec::new(StreamProtocol::V5, Role::Server).with_options(opts);
        // stdin not requested: dropped.
        assert_eq!(
            server.decode(Bytes::from_static(b"\x00evil")).unwrap(),
            None
        );
        // A client may not write stdout/stderr/error: dropped.
        for id in [1u8, 2, 3] {
            assert_eq!(
                server.decode(Bytes::from(vec![id, b'x'])).unwrap(),
                None,
                "{id}"
            );
        }
        // Resize without a TTY: dropped.
        assert_eq!(
            server
                .decode(Bytes::from_static(b"\x04{\"Width\":1,\"Height\":1}"))
                .unwrap(),
            None
        );
        // Closing a channel the client does not write is ignored.
        assert_eq!(server.decode(Bytes::from_static(&[255, 1])).unwrap(), None);

        // Events after a v5 CLOSE are ignored; a second CLOSE is a no-op.
        let mut server = ExecCodec::new(StreamProtocol::V5, Role::Server);
        assert_eq!(
            server.decode(Bytes::from_static(b"\x00a")).unwrap(),
            Some(ChannelMsg::Data(Channel::Stdin, Bytes::from_static(b"a")))
        );
        assert_eq!(
            server.decode(Bytes::from_static(&[255, 0])).unwrap(),
            Some(ChannelMsg::Close(Channel::Stdin))
        );
        assert_eq!(
            server.decode(Bytes::from_static(b"\x00late")).unwrap(),
            None
        );
        assert_eq!(server.decode(Bytes::from_static(&[255, 0])).unwrap(), None);

        // The client drops what only a client may send (stdin, resize).
        let mut client = ExecCodec::new(StreamProtocol::V5, Role::Client);
        assert_eq!(client.decode(Bytes::from_static(b"\x00x")).unwrap(), None);
        assert_eq!(
            client
                .decode(Bytes::from_static(b"\x04{\"Width\":1,\"Height\":1}"))
                .unwrap(),
            None
        );

        // Encoding refuses the wrong direction.
        let mut ws = WsCodec::new(Role::Client, 1 << 10);
        let client = ExecCodec::new(StreamProtocol::V5, Role::Client);
        for msg in [
            ChannelMsg::Data(Channel::Stdout, Bytes::from_static(b"x")),
            ChannelMsg::Status(Bytes::from_static(b"{}")),
            ChannelMsg::Close(Channel::Stdout),
        ] {
            assert!(
                client.encode(&msg, &mut ws, &mut BytesMut::new()).is_err(),
                "{msg:?}"
            );
        }
    }

    /// A server restricted to `stdout: false` (or no TTY) can never put stdout, stderr,
    /// resize or their v5 CLOSE on the wire; the always-enabled error channel still works.
    #[test]
    fn encode_refuses_disabled_channels() {
        let opts = StreamOptions {
            stdin: true,
            stdout: false,
            stderr: true,
            tty: true, // stderr is merged into stdout with a TTY
        };
        let server = ExecCodec::new(StreamProtocol::V5, Role::Server).with_options(opts);
        let mut ws = WsCodec::new(Role::Server, 1 << 10);
        for msg in [
            ChannelMsg::Data(Channel::Stdout, Bytes::from_static(b"leak")),
            ChannelMsg::Data(Channel::Stderr, Bytes::from_static(b"leak")),
            ChannelMsg::Close(Channel::Stdout),
            ChannelMsg::Close(Channel::Stderr),
        ] {
            let mut buf = BytesMut::new();
            assert!(
                matches!(
                    server.encode(&msg, &mut ws, &mut buf),
                    Err(Error::InvalidChannel(_))
                ),
                "{msg:?}"
            );
            assert!(buf.is_empty(), "{msg:?} reached the wire");
        }
        let status = ChannelMsg::Status(crate::channel::status::exit_code(1));
        assert!(!wire(&server, &status).is_empty());

        // A client without a TTY never sends resize; without stdin, never stdin or its CLOSE.
        let opts = StreamOptions {
            stdin: false,
            stdout: true,
            stderr: true,
            tty: false,
        };
        let client = ExecCodec::new(StreamProtocol::V5, Role::Client).with_options(opts);
        let mut ws = WsCodec::new(Role::Client, 1 << 10);
        for msg in [
            ChannelMsg::Resize(size(80, 24)),
            ChannelMsg::Data(Channel::Stdin, Bytes::from_static(b"x")),
            ChannelMsg::Close(Channel::Stdin),
        ] {
            let mut buf = BytesMut::new();
            assert!(client.encode(&msg, &mut ws, &mut buf).is_err(), "{msg:?}");
            assert!(buf.is_empty(), "{msg:?} reached the wire");
        }
    }

    /// A malformed v5 CLOSE fails the pump, but only after the `Close(1002)` the reader
    /// queued has been written and flushed to the peer.
    #[tokio::test]
    async fn malformed_v5_close_flushes_close_1002_before_failing() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (a, mut b) = tokio::io::duplex(4096);
        let (front, backend) = ChannelSet::pair(8);
        let opts = StreamOptions {
            stdin: true,
            stdout: true,
            stderr: false,
            tty: false,
        };
        let mut peer = WsCodec::new(Role::Client, 1 << 16);
        let mut wire = BytesMut::new();
        peer.encode(
            &Message::Binary(Bytes::from_static(&[CLOSE_CHANNEL])),
            &mut wire,
        );
        b.write_all(&wire).await.unwrap();
        let codec = ExecCodec::new(StreamProtocol::V5, Role::Server);
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            serve_exec(a, Role::Server, codec, front, Some(opts), 1 << 16),
        )
        .await
        .unwrap();
        assert!(matches!(res, Err(Error::Protocol(_))), "{res:?}");
        let mut back = BytesMut::new();
        while b.read_buf(&mut back).await.unwrap() > 0 {}
        let mut frames = Vec::new();
        while let Some(msg) = peer.decode(&mut back).unwrap() {
            frames.push(msg);
        }
        assert_eq!(
            frames.last(),
            Some(&Message::Close(Some((CLOSE_PROTOCOL_ERROR, Bytes::new())))),
            "{frames:?}"
        );
        drop(backend);
    }

    /// P2-5: admission is strict — `bytes + len <= max_pending_bytes` — so two 600 KiB
    /// frames never share a 1 MiB queue; an empty queue still admits one oversized frame.
    #[test]
    fn pending_inbound_admission_is_strict() {
        let frame =
            |fill: u8, len: usize| ChannelMsg::Data(Channel::Stdin, Bytes::from(vec![fill; len]));
        let cfg = ExecWsConfig {
            max_pending_bytes: 1024 * 1024,
            ..ExecWsConfig::default()
        };
        let mut q = PendingInbound::new(cfg);
        assert!(q.offer(frame(1, 600 * 1024)).is_none());
        let back = q.offer(frame(2, 600 * 1024));
        assert!(matches!(&back, Some(ChannelMsg::Data(_, b)) if b[0] == 2));
        assert_eq!(q.bytes, 600 * 1024);
        assert!(q.bytes <= cfg.max_pending_bytes);
        // Small frames fill up to (and exactly to) the cap, never past it.
        let mut q = PendingInbound::new(cfg);
        for i in 0..16u8 {
            assert!(q.offer(frame(i, 64 * 1024)).is_none(), "{i}");
        }
        assert_eq!(q.bytes, 1024 * 1024);
        assert!(q.offer(frame(99, 1)).is_some());
        // A Resize never consumes the data budget and is delivered first.
        assert!(q.offer(ChannelMsg::Resize(size(9, 9))).is_none());
        assert_eq!(q.pop_next(), Some(ChannelMsg::Resize(size(9, 9))));
        assert!(matches!(q.pop_next(), Some(ChannelMsg::Data(_, b)) if b[0] == 0));
        assert_eq!(q.bytes, 15 * 64 * 1024);
        // The event cap is strict too.
        let mut q = PendingInbound::new(ExecWsConfig {
            max_pending_events: 2,
            ..cfg
        });
        assert!(q.offer(frame(1, 1)).is_none());
        assert!(q.offer(frame(2, 1)).is_none());
        assert!(q.offer(frame(3, 1)).is_some());
        // Tiny custom cap: an empty queue admits exactly one larger frame.
        let mut q = PendingInbound::new(ExecWsConfig {
            max_pending_bytes: 1024,
            ..cfg
        });
        assert!(q.offer(frame(1, 4096)).is_none());
        assert!(q.offer(frame(2, 1)).is_some());
    }

    /// P1-3 / P2-6: with room in the writer queue a Close reply is queued synchronously —
    /// no timer, so it works on a runtime without a time driver.
    #[test]
    fn close_reply_with_room_needs_no_time_driver() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let (ctrl, mut ctrl_rx) = mpsc::channel::<Message>(1);
        rt.block_on(async {
            let echo = Some((CLOSE_NORMAL, Bytes::new()));
            assert_eq!(
                send_close_reply(&ctrl, echo.clone(), Some(Duration::from_secs(2))).await,
                Ok(())
            );
            assert_eq!(ctrl_rx.recv().await, Some(Message::Close(echo)));
        });
        // A writer that already exited needs no echo.
        drop(ctrl_rx);
        assert_eq!(
            rt.block_on(send_close_reply(&ctrl, None, Some(Duration::from_secs(2)))),
            Ok(())
        );
    }

    /// P1-3: a full writer queue that never drains makes the bounded Close reply fail
    /// instead of silently reporting success.
    #[tokio::test]
    async fn close_reply_into_full_queue_times_out_with_error() {
        let (ctrl, mut ctrl_rx) = mpsc::channel::<Message>(1);
        ctrl.try_send(Message::Ping(Bytes::new())).unwrap();
        let res = send_close_reply(&ctrl, None, Some(Duration::from_millis(50))).await;
        assert_eq!(res, Err(Error::Io(std::io::ErrorKind::TimedOut)));
        // Once the writer drains, the same reply goes through.
        assert_eq!(ctrl_rx.recv().await, Some(Message::Ping(Bytes::new())));
        assert_eq!(
            send_close_reply(&ctrl, None, Some(Duration::from_millis(50))).await,
            Ok(())
        );
    }

    #[test]
    fn v5_close_must_be_exactly_two_bytes() {
        let mut server = ExecCodec::new(StreamProtocol::V5, Role::Server);
        for bad in [&[255u8][..], &[255, 0, 0], &[255, 0, 1, 2]] {
            assert!(
                matches!(
                    server.decode(Bytes::copy_from_slice(bad)),
                    Err(Error::Protocol(_))
                ),
                "{bad:?}"
            );
        }
        assert_eq!(
            server.decode(Bytes::from_static(&[255, 7])),
            Err(Error::InvalidChannel(7))
        );
        assert_eq!(
            server.decode(Bytes::from_static(&[255, 0])).unwrap(),
            Some(ChannelMsg::Close(Channel::Stdin))
        );
    }

    #[test]
    fn port_forward_prefix_on_first_frame_per_channel() {
        let mut server = PortForwardCodec::new(Role::Server, vec![8080, 443]).unwrap();
        let mut client = PortForwardCodec::new(Role::Client, vec![8080, 443]).unwrap();
        let mut sws = WsCodec::new(Role::Server, 1 << 16);
        let mut cws = WsCodec::new(Role::Client, 1 << 16);
        let mut buf = BytesMut::new();
        server.encode_initial(&mut sws, &mut buf);
        let mut frames = Vec::new();
        while let Some(Message::Binary(b)) = cws.decode(&mut buf).unwrap() {
            frames.push(b);
        }
        // 8080 = 0x1F90 → LE [0x90, 0x1F]; 443 = 0x01BB → [0xBB, 0x01].
        assert_eq!(
            frames,
            [
                &[0, 0x90, 0x1F][..],
                &[1, 0x90, 0x1F],
                &[2, 0xBB, 0x01],
                &[3, 0xBB, 0x01]
            ]
        );
        for f in frames {
            assert_eq!(client.decode(f).unwrap(), None);
        }
        server.encode_data(1, b"hello", &mut sws, &mut buf).unwrap();
        let Some(Message::Binary(b)) = cws.decode(&mut buf).unwrap() else {
            panic!()
        };
        assert_eq!(&b[..], b"\x02hello", "no second prefix");
        assert_eq!(
            client.decode(b).unwrap(),
            Some(PortForwardMsg::Data {
                index: 1,
                payload: Bytes::from_static(b"hello")
            })
        );

        // Lazily prefixed first frame (data + prefix in one message), then the client
        // sends unprefixed data back.
        let mut server = PortForwardCodec::new(Role::Server, vec![5000]).unwrap();
        let mut client = PortForwardCodec::new(Role::Client, vec![5000]).unwrap();
        server
            .encode_error(0, b"refused", &mut sws, &mut buf)
            .unwrap();
        let Some(Message::Binary(b)) = cws.decode(&mut buf).unwrap() else {
            panic!()
        };
        assert_eq!(&b[..], b"\x01\x88\x13refused");
        assert_eq!(
            client.decode(b).unwrap(),
            Some(PortForwardMsg::Error {
                index: 0,
                payload: Bytes::from_static(b"refused")
            })
        );
        client.encode_data(0, b"GET /", &mut cws, &mut buf).unwrap();
        let Some(Message::Binary(b)) = sws.decode(&mut buf).unwrap() else {
            panic!()
        };
        assert_eq!(&b[..], b"\x00GET /");
        assert_eq!(
            server.decode(b).unwrap(),
            Some(PortForwardMsg::Data {
                index: 0,
                payload: Bytes::from_static(b"GET /")
            })
        );

        // Wrong port in prefix / unknown channel.
        let mut client = PortForwardCodec::new(Role::Client, vec![80]).unwrap();
        assert!(client.decode(Bytes::from_static(&[0, 81, 0])).is_err());
        assert_eq!(
            client.decode(Bytes::from_static(&[2, 80, 0])),
            Err(Error::InvalidChannel(2))
        );
    }

    #[test]
    fn port_forward_caps_ports_and_discards_client_error_channel_bytes() {
        // 129 ports would need channel 257, which wraps to 1 and aliases port 1's error
        // channel: rejected. 128 ports (channels 0..=255) are fine.
        assert!(PortForwardCodec::new(Role::Server, (1..=129).collect()).is_err());
        assert!(PortForwardCodec::new(Role::Client, (1..=129).collect()).is_err());
        let mut server = PortForwardCodec::new(Role::Server, (1..=128).collect()).unwrap();
        assert_eq!(
            server.decode(Bytes::from_static(&[254, b'x'])).unwrap(),
            Some(PortForwardMsg::Data {
                index: 127,
                payload: Bytes::from_static(b"x")
            })
        );
        // Client → server bytes on an error (odd) channel are discarded.
        assert_eq!(server.decode(Bytes::from_static(&[1, b'x'])).unwrap(), None);
        assert_eq!(
            server.decode(Bytes::from_static(&[255, b'x'])).unwrap(),
            None
        );
        // ...and a client may not write one.
        let mut client = PortForwardCodec::new(Role::Client, vec![80]).unwrap();
        let mut ws = WsCodec::new(Role::Client, 1 << 10);
        assert_eq!(
            client.encode_error(0, b"x", &mut ws, &mut BytesMut::new()),
            Err(Error::InvalidChannel(1))
        );
    }
}
