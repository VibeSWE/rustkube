//! SPDY/3.1 session: stream multiplexing, the stream state machine and flow control.
//!
//! [`Session::new`] splits any `AsyncRead + AsyncWrite` transport into a cloneable
//! [`Session`] handle (open / accept / ping / close) and a [`Connection`] future that the
//! caller drives (typically `tokio::spawn`). The crate never spawns tasks itself.
//!
//! # Memory bounds
//!
//! * **Read side.** At most one frame (≤ [`SessionConfig::max_frame_size`]) is buffered
//!   by the reader. Each stream buffers at most its receive window
//!   ([`SessionConfig::initial_window_size`]), and all streams together at most
//!   [`SessionConfig::max_recv_buffer`]. We grant window (`WINDOW_UPDATE`) only as the
//!   application consumes, so a flow-control-respecting peer can never overrun the buffer.
//!   A peer that ignores windows — Go `moby/spdystream`, i.e. every `kubectl`/kubelet,
//!   implements no flow control — is throttled by *TCP backpressure*: the reader stops
//!   reading the socket until the slow stream drains (or, with
//!   [`SessionConfig::strict_recv_window`], the stream is reset with
//!   `FLOW_CONTROL_ERROR` and a session-window overrun ends the session with
//!   `GOAWAY(PROTOCOL_ERROR)`). Either way the heap never grows with a slow reader:
//!   without strict mode an *empty* stream may accept one frame larger than its window
//!   (spdystream frames are not window-sized), but only while the connection-wide buffer
//!   is empty too, so the total stays below `max_recv_buffer + max_frame_size`.
//! * **Header blocks.** Decompressed blocks are capped ([`SessionConfig::max_header_block`]);
//!   trailing `HEADERS` frames are capped per stream ([`MAX_TRAILING_HEADER_FRAMES`],
//!   [`MAX_TRAILING_HEADER_BYTES`]) and the stream is reset with `FRAME_TOO_LARGE` beyond.
//! * **Write side.** Senders encode straight into one shared output buffer; `DATA` writers
//!   park once it holds [`SessionConfig::write_buffer`] bytes, and the reader parks before
//!   generating control replies (PING echoes, `RST_STREAM`) past twice that.
//!
//! # Lifecycle
//!
//! [`Session::close`] (or dropping every handle) sends `GOAWAY`, flushes and half-closes
//! the transport; from then on every write fails with [`Error::ConnectionClosed`] instead
//! of being queued behind a writer that will never run again. Dropping the [`Connection`]
//! — even one that was never polled — terminates the session and wakes every parked
//! handle. A peer `GOAWAY` fails every local stream the peer did not process
//! (`id > last_good_stream_id`) with [`Error::GoneAway`]; streams at or below it drain.
//!
//! Wakers are collected while the session mutex is held and only invoked after it is
//! released, so a woken task never immediately contends on the lock it was woken from.
//!
//! # Send-side flow control and `spdystream`
//!
//! Go `spdystream` never sends `WINDOW_UPDATE`; a sender that honoured SPDY/3.1 windows
//! against it would stall after 64 KiB. [`SendFlowControl::Auto`] (the default) therefore
//! enforces windows only once the peer has proven it implements flow control by sending a
//! `SETTINGS` or `WINDOW_UPDATE` frame — which every `rk-stream` peer does on connect.
//! Window accounting always runs, so a later switch to enforcement stays exact. A
//! `WINDOW_UPDATE` that would push a window past 2³¹−1 (SPDY/3.1 §2.6.8) resets the
//! stream with `FLOW_CONTROL_ERROR` (or, for the session window, ends the session with
//! `GOAWAY(PROTOCOL_ERROR)`).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::ops::{Deref, DerefMut};
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::frame::{
    self, DEFAULT_WINDOW, FLAG_FIN, FLAG_UNIDIRECTIONAL, Frame, Setting, goaway, kind, rst,
};
use super::headers::{HeaderDecoder, HeaderEncoder, Headers};
use crate::error::{Error, Result};
use crate::util::{MAX_RETAINED_BUF, shrink_if_empty_and_large};

/// Largest SPDY/3.1 flow-control window (2³¹ − 1).
const MAX_WINDOW: i64 = 0x7FFF_FFFF;

/// Reused buffers above this capacity are dropped rather than pinned for the session's
/// life (see `recycle_out` and `drop_reused_if_large`).
const MAX_RETAINED: usize = MAX_RETAINED_BUF;

/// Trailing `HEADERS` frames accepted per stream; one more resets it (`FRAME_TOO_LARGE`).
pub const MAX_TRAILING_HEADER_FRAMES: u8 = 4;

/// Decoded bytes (names + values) accepted across a stream's trailing `HEADERS` frames.
pub const MAX_TRAILING_HEADER_BYTES: usize = 8 * 1024;

/// Which end of the connection this session is. Clients use odd stream and ping ids,
/// servers even ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Initiated the transport (e.g. `kubectl`, the apiserver dialing a kubelet).
    Client,
    /// Accepted the transport.
    Server,
}

impl Role {
    fn first_stream_id(self) -> u32 {
        match self {
            Self::Client => 1,
            Self::Server => 2,
        }
    }

    /// Parity (`id & 1`) of ids this role allocates.
    fn parity(self) -> u32 {
        self.first_stream_id() & 1
    }
}

/// Send-side flow-control policy (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SendFlowControl {
    /// Enforce once the peer has sent `SETTINGS` or `WINDOW_UPDATE`.
    #[default]
    Auto,
    /// Always enforce SPDY/3.1 stream and session windows.
    Enforce,
    /// Never block on peer windows (TCP backpressure only).
    Ignore,
}

/// Session tuning knobs. The defaults suit kubectl exec / port-forward traffic.
///
/// Out-of-range values are clamped by [`Session::new`]: windows to `1..=2³¹−1` (the
/// session window to at least the SPDY/3.1 default of 64 KiB, which cannot be shrunk),
/// and every size or capacity to at least 1.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Receive window granted to every stream, and the per-stream buffer bound.
    pub initial_window_size: u32,
    /// SPDY/3.1 session-level receive window advertised to the peer.
    pub session_window_size: u32,
    /// Largest `DATA` payload this side emits.
    pub max_send_frame: usize,
    /// Largest frame payload accepted from the peer (any frame type).
    pub max_frame_size: usize,
    /// Largest decompressed header block accepted.
    pub max_header_block: usize,
    /// Live streams (both directions) before new peer streams are refused.
    pub max_concurrent_streams: usize,
    /// Received-but-unread bytes buffered across *all* streams before the reader stops
    /// reading the transport.
    pub max_recv_buffer: usize,
    /// Output buffer high-water mark at which `DATA` writers park.
    pub write_buffer: usize,
    /// Send-side flow-control policy.
    pub send_flow_control: SendFlowControl,
    /// Enforce SPDY/3.1 receive windows exactly: a stream whose peer overruns its window
    /// is reset (`FLOW_CONTROL_ERROR`) and a session-window overrun ends the session,
    /// instead of applying TCP backpressure. Leave off when talking to `spdystream`.
    pub strict_recv_window: bool,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            initial_window_size: DEFAULT_WINDOW,
            session_window_size: 1 << 20,
            max_send_frame: 32 * 1024,
            max_frame_size: 1 << 20,
            max_header_block: 64 * 1024,
            max_concurrent_streams: 256,
            max_recv_buffer: 2 << 20,
            write_buffer: 64 * 1024,
            send_flow_control: SendFlowControl::Auto,
            strict_recv_window: false,
        }
    }
}

impl SessionConfig {
    fn normalized(mut self) -> Self {
        let max_window = u32::try_from(MAX_WINDOW).unwrap_or(u32::MAX);
        self.initial_window_size = self.initial_window_size.clamp(1, max_window);
        self.session_window_size = self.session_window_size.clamp(DEFAULT_WINDOW, max_window);
        self.max_send_frame = self.max_send_frame.clamp(1, frame::MAX_FRAME_LEN);
        self.max_frame_size = self.max_frame_size.clamp(1, frame::MAX_FRAME_LEN);
        self.max_header_block = self.max_header_block.max(1);
        self.max_recv_buffer = self.max_recv_buffer.max(1);
        self.write_buffer = self.write_buffer.max(1);
        self
    }
}

#[derive(Debug)]
enum Reply {
    /// Locally opened; waiting for the peer's `SYN_REPLY`.
    Awaiting(Option<Waker>),
    /// Locally opened; `SYN_REPLY` received.
    Received(Headers),
    /// Peer opened; we have not replied yet.
    Pending,
    /// Peer opened; we replied.
    Sent,
}

#[derive(Debug)]
struct Slot {
    syn_headers: Option<Headers>,
    reply: Reply,
    extra_headers: Headers,
    extra_header_frames: u8,
    extra_headers_bytes: usize,
    recv: VecDeque<Bytes>,
    recv_bytes: usize,
    recv_fin: bool,
    recv_unacked: u32,
    recv_waker: Option<Waker>,
    send_window: i64,
    local_fin: bool,
    send_waker: Option<Waker>,
    reset: Option<u32>,
    /// Locally opened stream the peer's `GOAWAY` declared unprocessed.
    refused_by_goaway: bool,
}

impl Slot {
    fn new(reply: Reply, send_window: i64) -> Self {
        Self {
            syn_headers: None,
            reply,
            extra_headers: Headers::new(),
            extra_header_frames: 0,
            extra_headers_bytes: 0,
            recv: VecDeque::new(),
            recv_bytes: 0,
            recv_fin: false,
            recv_unacked: 0,
            recv_waker: None,
            send_window,
            local_fin: false,
            send_waker: None,
            reset: None,
            refused_by_goaway: false,
        }
    }

    /// Queue every task parked on this stream for waking (after the lock is released).
    fn wake_all(&mut self, wakes: &mut Vec<Waker>) {
        wakes.extend(self.recv_waker.take());
        wakes.extend(self.send_waker.take());
        if let Reply::Awaiting(waker) = &mut self.reply {
            wakes.extend(waker.take());
        }
    }

    fn wake_recv(&mut self, wakes: &mut Vec<Waker>) {
        wakes.extend(self.recv_waker.take());
    }
}

#[derive(Debug)]
enum Ping {
    Waiting(Option<Waker>),
    Answered,
}

#[derive(Debug)]
struct Inner {
    role: Role,
    cfg: SessionConfig,
    next_stream_id: u32,
    last_peer_stream_id: u32,
    next_ping_id: u32,
    // PERF-ALLOW(siphash-internal-key): peer-supplied SPDY stream_id from untrusted wire frames requires HashDoS-resistant SipHash
    streams: HashMap<u32, Slot>,
    accept_queue: VecDeque<u32>,
    accept_waker: Option<Waker>,
    out: BytesMut,
    /// Reused compressed header block: one allocation per session, not per frame.
    header_block: BytesMut,
    encoder: HeaderEncoder,
    writer_waker: Option<Waker>,
    out_waiters: Vec<Waker>,
    reader_waker: Option<Waker>,
    peer_flow_control: bool,
    peer_initial_window: i64,
    session_send_window: i64,
    session_recv_unacked: u32,
    /// Bytes received on the session minus bytes granted back via session `WINDOW_UPDATE`.
    session_recv_outstanding: u64,
    /// Received-but-unread bytes across all streams.
    recv_buffered: usize,
    pings: BTreeMap<u32, Ping>,
    goaway_sent: bool,
    goaway_received: bool,
    shutdown: bool,
    writer_done: bool,
    closed: Option<Error>,
    handles: usize,
    /// Wakers to invoke once the lock is released (see `Guard`).
    wakes: Vec<Waker>,
}

impl Inner {
    fn enforce_send_window(&self) -> bool {
        match self.cfg.send_flow_control {
            SendFlowControl::Auto => self.peer_flow_control,
            SendFlowControl::Enforce => true,
            SendFlowControl::Ignore => false,
        }
    }

    /// Whether anything appended to `out` can still reach the transport.
    fn can_emit(&self) -> bool {
        self.closed.is_none() && !self.writer_done
    }

    fn wake_writer(&mut self) {
        self.wakes.extend(self.writer_waker.take());
    }

    fn wake_reader(&mut self) {
        self.wakes.extend(self.reader_waker.take());
    }

    /// Wake tasks parked on output-buffer space or send windows.
    fn wake_senders(&mut self) {
        self.wakes.append(&mut self.out_waiters);
        for slot in self.streams.values_mut() {
            self.wakes.extend(slot.send_waker.take());
        }
    }

    fn encode_headers_frame(&mut self, kind: u16, flags: u8, stream_id: u32, headers: &Headers) {
        if !self.can_emit() {
            return;
        }
        self.header_block.clear();
        self.encoder.encode(headers, &mut self.header_block);
        if kind == frame::kind::SYN_STREAM {
            frame::encode_syn_stream(&mut self.out, flags, stream_id, 0, &self.header_block);
        } else {
            frame::encode_reply_or_headers(
                &mut self.out,
                kind,
                flags,
                stream_id,
                &self.header_block,
            );
        }
        drop_reused_if_large(&mut self.header_block);
        self.wake_writer();
    }

    fn send_rst(&mut self, stream_id: u32, status: u32) {
        if self.can_emit() {
            frame::encode_rst_stream(&mut self.out, stream_id, status);
            self.wake_writer();
        }
    }

    /// Reset a stream locally and tell the peer.
    fn reset_stream(&mut self, stream_id: u32, status: u32) {
        let Some(slot) = self.streams.get_mut(&stream_id) else {
            return;
        };
        if slot.reset.is_some() {
            return;
        }
        slot.reset = Some(status);
        slot.wake_all(&mut self.wakes);
        self.send_rst(stream_id, status);
    }

    fn send_goaway(&mut self, status: u32) {
        if !self.goaway_sent && self.can_emit() {
            self.goaway_sent = true;
            frame::encode_goaway(&mut self.out, self.last_peer_stream_id, status);
            self.wake_writer();
        }
    }

    /// Graceful local shutdown: `GOAWAY`, flush, half-close the transport. Writes are
    /// refused from here on.
    fn close(&mut self) {
        self.send_goaway(goaway::OK);
        self.shutdown = true;
        self.wake_writer();
        self.wake_senders();
    }

    /// Terminal failure: every parked task observes `err`.
    fn fail(&mut self, err: Error) {
        if self.closed.is_none() {
            self.closed = Some(err);
        }
        self.wake_writer();
        self.wake_reader();
        self.wakes.extend(self.accept_waker.take());
        self.wakes.append(&mut self.out_waiters);
        for slot in self.streams.values_mut() {
            slot.wake_all(&mut self.wakes);
        }
        for ping in self.pings.values_mut() {
            if let Ping::Waiting(waker) = ping {
                self.wakes.extend(waker.take());
            }
        }
    }

    fn check_open(&self) -> Result<()> {
        match &self.closed {
            Some(err) => Err(err.clone()),
            None => Ok(()),
        }
    }

    /// Like [`Inner::check_open`], but also fails once the local side has shut down its
    /// transport (or is about to): nothing written now could ever be sent.
    fn check_writable(&self) -> Result<()> {
        self.check_open()?;
        if self.shutdown || self.writer_done {
            return Err(Error::ConnectionClosed);
        }
        Ok(())
    }

    /// Credit `len` consumed (or discarded) bytes to the session receive window.
    fn credit_session(&mut self, len: usize) {
        let delta = u32::try_from(len).unwrap_or(u32::MAX);
        self.session_recv_unacked = self.session_recv_unacked.saturating_add(delta);
        if self.session_recv_unacked >= self.cfg.session_window_size / 2 && self.can_emit() {
            frame::encode_window_update(&mut self.out, 0, self.session_recv_unacked);
            self.session_recv_outstanding = self
                .session_recv_outstanding
                .saturating_sub(u64::from(self.session_recv_unacked));
            self.session_recv_unacked = 0;
            self.wake_writer();
        }
    }

    fn is_peer_id(&self, stream_id: u32) -> bool {
        stream_id & 1 != self.role.parity()
    }

    fn release_handle(&mut self) {
        self.handles -= 1;
        if self.handles == 0 {
            self.close();
        }
    }
}

#[derive(Debug)]
struct Shared {
    inner: Mutex<Inner>,
}

impl Shared {
    fn lock(&self) -> Guard<'_> {
        Guard(Some(
            self.inner.lock().unwrap_or_else(PoisonError::into_inner),
        ))
    }
}

/// Lock guard that wakes the tasks queued in [`Inner::wakes`] *after* unlocking.
struct Guard<'a>(Option<MutexGuard<'a, Inner>>);

impl Deref for Guard<'_> {
    type Target = Inner;
    #[allow(clippy::expect_used)] // RAII invariant: Option is only taken in Drop
    fn deref(&self) -> &Inner {
        self.0.as_ref().expect("guard is only emptied in Drop")
    }
}

impl DerefMut for Guard<'_> {
    #[allow(clippy::expect_used)] // RAII invariant: Option is only taken in Drop
    fn deref_mut(&mut self) -> &mut Inner {
        self.0.as_mut().expect("guard is only emptied in Drop")
    }
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if let Some(mut guard) = self.0.take() {
            let wakes = core::mem::take(&mut guard.wakes);
            drop(guard);
            for waker in wakes {
                waker.wake();
            }
        }
    }
}

/// Data that could not be buffered yet because the target stream (or the connection's
/// aggregate receive buffer) is full.
struct PendingData {
    stream_id: u32,
    data: Bytes,
    fin: bool,
}

/// Cloneable handle to a SPDY/3.1 session.
#[derive(Debug)]
pub struct Session {
    shared: Arc<Shared>,
}

impl Clone for Session {
    fn clone(&self) -> Self {
        self.shared.lock().handles += 1;
        Self {
            shared: self.shared.clone(),
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.shared.lock().release_handle();
    }
}

/// The future that drives a session's transport. It resolves when both directions of
/// the transport are finished, or with the first fatal error. Dropping it — polled or
/// not — aborts the session and wakes every handle parked on it.
#[must_use = "the connection future must be polled (e.g. spawned) for the session to make progress"]
pub struct Connection {
    // Field order matters: the transport (inside `fut`) is dropped before `guard` fails
    // the session.
    fut: Pin<Box<dyn Future<Output = Result<()>> + Send>>,
    guard: CloseGuard,
}

impl core::fmt::Debug for Connection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Connection")
    }
}

impl Future for Connection {
    type Output = Result<()>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let res = std::task::ready!(self.fut.as_mut().poll(cx));
        self.guard.close();
        Poll::Ready(res)
    }
}

impl Session {
    /// Start a session over `io`. The returned [`Connection`] must be polled.
    pub fn new<T>(io: T, role: Role, cfg: SessionConfig) -> (Self, Connection)
    where
        T: AsyncRead + AsyncWrite + Send + 'static,
    {
        let cfg = cfg.normalized();
        let mut out = BytesMut::with_capacity(4096);
        // Advertise our stream window (also signals that we implement flow control) and
        // raise the SPDY/3.1 session window from its fixed 64 KiB default.
        frame::encode_settings(
            &mut out,
            0,
            &[Setting {
                flags: 0,
                id: frame::SETTINGS_INITIAL_WINDOW_SIZE,
                value: cfg.initial_window_size,
            }],
        );
        if cfg.session_window_size > DEFAULT_WINDOW {
            frame::encode_window_update(&mut out, 0, cfg.session_window_size - DEFAULT_WINDOW);
        }
        let inner = Inner {
            role,
            next_stream_id: role.first_stream_id(),
            last_peer_stream_id: 0,
            next_ping_id: role.first_stream_id(),
            streams: HashMap::new(),
            accept_queue: VecDeque::new(),
            accept_waker: None,
            out,
            header_block: BytesMut::new(),
            encoder: HeaderEncoder::default(),
            writer_waker: None,
            out_waiters: Vec::new(),
            reader_waker: None,
            peer_flow_control: false,
            peer_initial_window: i64::from(DEFAULT_WINDOW),
            session_send_window: i64::from(DEFAULT_WINDOW),
            session_recv_unacked: 0,
            session_recv_outstanding: 0,
            recv_buffered: 0,
            pings: BTreeMap::new(),
            goaway_sent: false,
            goaway_received: false,
            shutdown: false,
            writer_done: false,
            closed: None,
            handles: 1,
            wakes: Vec::new(),
            cfg,
        };
        let shared = Arc::new(Shared {
            inner: Mutex::new(inner),
        });
        let (rd, wr) = tokio::io::split(io);
        // The guard exists from the start, so dropping a never-polled `Connection` still
        // closes the session.
        let guard = CloseGuard(shared.clone());
        let fut = Box::pin(drive(shared.clone(), rd, wr));
        (Self { shared }, Connection { fut, guard })
    }

    /// Which end this session is.
    pub fn role(&self) -> Role {
        self.shared.lock().role
    }

    /// Open a stream with `headers` and wait for the peer's `SYN_REPLY` (as client-go's
    /// `CreateStream` + `WaitTimeout` do). With `fin`, the local half is closed at once.
    ///
    /// Fails with [`Error::GoneAway`] if the peer sent (or sends while we wait) a
    /// `GOAWAY` whose `last_good_stream_id` excludes this stream.
    pub async fn open_stream(&self, headers: Headers, fin: bool) -> Result<SpdyStream> {
        let stream_id = {
            let mut inner = self.shared.lock();
            if inner.goaway_received || inner.goaway_sent {
                return Err(Error::GoneAway);
            }
            inner.check_writable()?;
            let stream_id = inner.next_stream_id;
            if stream_id > frame::MAX_STREAM_ID {
                return Err(Error::Protocol("stream ids exhausted"));
            }
            inner.next_stream_id += 2;
            let mut slot = Slot::new(Reply::Awaiting(None), inner.peer_initial_window);
            slot.local_fin = fin;
            inner.streams.insert(stream_id, slot);
            inner.handles += 1;
            inner.encode_headers_frame(
                kind::SYN_STREAM,
                if fin { FLAG_FIN } else { 0 },
                stream_id,
                &headers,
            );
            stream_id
        };
        // Construct the handle first: if this future is dropped, `Drop` cancels the stream.
        let mut stream = SpdyStream::new(self.shared.clone(), stream_id, headers);
        let reply = poll_fn(|cx| {
            let mut inner = self.shared.lock();
            let closed = inner.closed.clone();
            let Some(slot) = inner.streams.get_mut(&stream_id) else {
                return Poll::Ready(Err(Error::ConnectionClosed));
            };
            if slot.refused_by_goaway {
                return Poll::Ready(Err(Error::GoneAway));
            }
            match &mut slot.reply {
                // Opened. A reset that raced in after the reply surfaces on first use,
                // after any data the peer sent before it.
                Reply::Received(headers) => Poll::Ready(Ok(headers.clone())),
                Reply::Awaiting(waker) => match (slot.reset, closed) {
                    (Some(status), _) => Poll::Ready(Err(Error::StreamReset(status))),
                    (None, Some(err)) => Poll::Ready(Err(err)),
                    (None, None) => {
                        *waker = Some(cx.waker().clone());
                        Poll::Pending
                    }
                },
                Reply::Pending | Reply::Sent => {
                    Poll::Ready(Err(Error::Protocol("reply state on local stream")))
                }
            }
        })
        .await?;
        stream.reply_headers = Some(reply);
        Ok(stream)
    }

    /// Next peer-initiated stream, or `None` once the connection is closed.
    pub async fn accept(&self) -> Option<SpdyStream> {
        poll_fn(|cx| {
            let mut inner = self.shared.lock();
            while let Some(stream_id) = inner.accept_queue.pop_front() {
                let Some(slot) = inner.streams.get_mut(&stream_id) else {
                    continue;
                };
                let headers = slot.syn_headers.take().unwrap_or_default();
                inner.handles += 1;
                drop(inner);
                return Poll::Ready(Some(SpdyStream::new(
                    self.shared.clone(),
                    stream_id,
                    headers,
                )));
            }
            if inner.closed.is_some() {
                return Poll::Ready(None);
            }
            inner.accept_waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    /// Send a `PING` and wait for its echo.
    pub async fn ping(&self) -> Result<()> {
        let id = {
            let mut inner = self.shared.lock();
            inner.check_writable()?;
            let id = inner.next_ping_id;
            inner.next_ping_id = if id > 0x7FFF_FFFD {
                inner.role.first_stream_id()
            } else {
                id + 2
            };
            inner.pings.insert(id, Ping::Waiting(None));
            frame::encode_ping(&mut inner.out, id);
            inner.wake_writer();
            id
        };
        let result = poll_fn(|cx| {
            let mut inner = self.shared.lock();
            let closed = inner.closed.clone();
            match inner.pings.get_mut(&id) {
                Some(Ping::Answered) | None => Poll::Ready(Ok(())),
                Some(Ping::Waiting(waker)) => match closed {
                    Some(err) => Poll::Ready(Err(err)),
                    None => {
                        *waker = Some(cx.waker().clone());
                        Poll::Pending
                    }
                },
            }
        })
        .await;
        self.shared.lock().pings.remove(&id);
        result
    }

    /// Gracefully close: send `GOAWAY`, flush, and half-close the transport. Streams
    /// already open keep receiving until the peer closes; further writes fail with
    /// [`Error::ConnectionClosed`].
    pub fn close(&self) {
        self.shared.lock().close();
    }

    /// `true` once the peer sent `GOAWAY`.
    pub fn is_gone_away(&self) -> bool {
        self.shared.lock().goaway_received
    }

    /// `true` once the connection has terminated.
    pub fn is_closed(&self) -> bool {
        self.shared.lock().closed.is_some()
    }

    /// Received-but-unread bytes buffered across all streams (bounded by
    /// `max(max_recv_buffer, max_frame_size)`).
    pub fn buffered_bytes(&self) -> usize {
        self.shared.lock().recv_buffered
    }
}

/// One SPDY stream. Implements [`AsyncRead`] / [`AsyncWrite`]; `poll_shutdown` sends
/// `FLAG_FIN`. Dropping a stream that is not closed in both directions resets it with
/// `CANCEL`.
#[derive(Debug)]
pub struct SpdyStream {
    shared: Arc<Shared>,
    id: u32,
    headers: Headers,
    reply_headers: Option<Headers>,
}

impl SpdyStream {
    fn new(shared: Arc<Shared>, id: u32, headers: Headers) -> Self {
        Self {
            shared,
            id,
            headers,
            reply_headers: None,
        }
    }

    /// Stream id.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// `SYN_STREAM` headers (sent for local streams, received for accepted ones).
    pub fn headers(&self) -> &Headers {
        &self.headers
    }

    /// `SYN_REPLY` headers of a locally opened stream.
    pub fn reply_headers(&self) -> Option<&Headers> {
        self.reply_headers.as_ref()
    }

    /// Headers received in `HEADERS` frames so far.
    pub fn trailing_headers(&self) -> Headers {
        self.with_slot(|_, slot| Ok(slot.extra_headers.clone()))
            .unwrap_or_default()
    }

    fn with_slot<R>(&self, f: impl FnOnce(&mut Inner, &mut Slot) -> Result<R>) -> Result<R> {
        let mut guard = self.shared.lock();
        let inner = &mut *guard;
        let mut slot = inner.streams.remove(&self.id).ok_or(Error::StreamClosed)?;
        let result = f(inner, &mut slot);
        inner.streams.insert(self.id, slot);
        result
    }

    /// Reply to an accepted stream (`SYN_REPLY`). With `fin`, the local half closes too.
    pub fn reply(&self, headers: &Headers, fin: bool) -> Result<()> {
        self.with_slot(|inner, slot| {
            inner.check_writable()?;
            if let Some(status) = slot.reset {
                return Err(Error::StreamReset(status));
            }
            if !matches!(slot.reply, Reply::Pending) {
                return Err(Error::Protocol("stream already replied or locally opened"));
            }
            slot.reply = Reply::Sent;
            slot.local_fin |= fin;
            inner.encode_headers_frame(
                kind::SYN_REPLY,
                if fin { FLAG_FIN } else { 0 },
                self.id,
                headers,
            );
            Ok(())
        })
    }

    /// Send a `HEADERS` frame.
    pub fn send_headers(&self, headers: &Headers, fin: bool) -> Result<()> {
        self.with_slot(|inner, slot| {
            inner.check_writable()?;
            if let Some(status) = slot.reset {
                return Err(Error::StreamReset(status));
            }
            if slot.local_fin {
                return Err(Error::StreamClosed);
            }
            ensure_replied(inner, slot, self.id);
            slot.local_fin |= fin;
            inner.encode_headers_frame(
                kind::HEADERS,
                if fin { FLAG_FIN } else { 0 },
                self.id,
                headers,
            );
            Ok(())
        })
    }

    /// Receive the next chunk; `Ok(None)` after the peer's `FLAG_FIN`.
    pub async fn recv(&mut self) -> Result<Option<Bytes>> {
        poll_fn(|cx| self.poll_recv(cx)).await
    }

    /// Poll form of [`SpdyStream::recv`].
    pub fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>>> {
        self.poll_take(cx, usize::MAX)
    }

    /// Take at most `max` (≥ 1) bytes off the front of the receive queue.
    ///
    /// A chunk larger than `max` is split *in place*: the remainder stays queued on the
    /// stream, so it keeps counting against the stream window and the connection-wide
    /// [`SessionConfig::max_recv_buffer`]. Only bytes actually handed to the caller are
    /// released from `recv_buffered` and credited back to the peer's windows.
    fn poll_take(&self, cx: &mut Context<'_>, max: usize) -> Poll<Result<Option<Bytes>>> {
        let mut guard = self.shared.lock();
        let inner = &mut *guard;
        let window = inner.cfg.initial_window_size;
        let Some(slot) = inner.streams.get_mut(&self.id) else {
            return Poll::Ready(Err(Error::StreamClosed));
        };
        let taken = match slot.recv.front_mut() {
            Some(front) if front.len() > max => Some(front.split_to(max)),
            Some(_) => slot.recv.pop_front(),
            None => None,
        };
        if let Some(chunk) = taken {
            let len = chunk.len();
            slot.recv_bytes -= len;
            let mut update = None;
            if !slot.recv_fin && slot.reset.is_none() {
                slot.recv_unacked = slot
                    .recv_unacked
                    .saturating_add(u32::try_from(len).unwrap_or(u32::MAX));
                if slot.recv_unacked >= window / 2 {
                    update = Some(core::mem::take(&mut slot.recv_unacked));
                }
            }
            inner.recv_buffered -= len;
            if let Some(delta) = update {
                if inner.can_emit() {
                    frame::encode_window_update(&mut inner.out, self.id, delta);
                    inner.wake_writer();
                }
            }
            inner.credit_session(len);
            inner.wake_reader();
            return Poll::Ready(Ok(Some(chunk)));
        }
        if slot.recv_fin {
            return Poll::Ready(Ok(None));
        }
        if let Some(status) = slot.reset {
            return Poll::Ready(Err(Error::StreamReset(status)));
        }
        if let Some(err) = &inner.closed {
            return Poll::Ready(Err(err.clone()));
        }
        slot.recv_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    /// Send all of `data`, honouring flow control and output-buffer backpressure.
    pub async fn send(&self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            let n = poll_fn(|cx| self.poll_send(cx, data)).await?;
            data = data.get(n..).unwrap_or_default();
        }
        Ok(())
    }

    /// Encode a prefix of `data` as one `DATA` frame; returns how many bytes were taken.
    ///
    /// Fails with [`Error::ConnectionClosed`] once the session is closing or its writer
    /// has shut the transport down: bytes are never queued where nothing will send them.
    pub fn poll_send(&self, cx: &mut Context<'_>, data: &[u8]) -> Poll<Result<usize>> {
        let mut guard = self.shared.lock();
        let inner = &mut *guard;
        if let Err(err) = inner.check_writable() {
            return Poll::Ready(Err(err));
        }
        if inner.out.len() >= inner.cfg.write_buffer {
            if !inner.out_waiters.iter().any(|w| w.will_wake(cx.waker())) {
                inner.out_waiters.push(cx.waker().clone());
            }
            return Poll::Pending;
        }
        let enforce = inner.enforce_send_window();
        let session_window = inner.session_send_window;
        let max_frame = inner.cfg.max_send_frame;
        let Some(mut slot) = inner.streams.remove(&self.id) else {
            return Poll::Ready(Err(Error::StreamClosed));
        };
        let result = (|| {
            if let Some(status) = slot.reset {
                return Poll::Ready(Err(Error::StreamReset(status)));
            }
            if slot.local_fin {
                return Poll::Ready(Err(Error::StreamClosed));
            }
            if data.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let mut n = data.len().min(max_frame);
            if enforce {
                let window = slot.send_window.min(session_window);
                if window <= 0 {
                    slot.send_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                n = n.min(usize::try_from(window).unwrap_or(usize::MAX));
            }
            ensure_replied(inner, &mut slot, self.id);
            let chunk = data.get(..n).unwrap_or(data);
            frame::encode_data(&mut inner.out, self.id, 0, chunk);
            let n_i64 = i64::try_from(n).unwrap_or(i64::MAX);
            slot.send_window -= n_i64;
            inner.session_send_window -= n_i64;
            inner.wake_writer();
            Poll::Ready(Ok(n))
        })();
        inner.streams.insert(self.id, slot);
        result
    }

    /// Half-close the local side (`FLAG_FIN`). Idempotent.
    pub fn close(&self) -> Result<()> {
        self.with_slot(|inner, slot| {
            if slot.local_fin || slot.reset.is_some() {
                return Ok(());
            }
            inner.check_writable()?;
            slot.local_fin = true;
            if matches!(slot.reply, Reply::Pending) {
                slot.reply = Reply::Sent;
                inner.encode_headers_frame(kind::SYN_REPLY, FLAG_FIN, self.id, &Headers::new());
            } else {
                frame::encode_data(&mut inner.out, self.id, FLAG_FIN, &[]);
                inner.wake_writer();
            }
            Ok(())
        })
    }

    /// Abort the stream with `RST_STREAM(status)` (see [`frame::rst`]).
    pub fn reset(&self, status: u32) {
        self.shared.lock().reset_stream(self.id, status);
    }

    /// Bytes received and buffered but not yet read by the application. Bounded by
    /// `max(initial_window_size, one inbound frame)` whatever the peer does.
    pub fn buffered_bytes(&self) -> usize {
        self.with_slot(|_, slot| Ok(slot.recv_bytes)).unwrap_or(0)
    }

    /// `true` once the peer half-closed (all data may not have been read yet).
    pub fn is_remote_closed(&self) -> bool {
        self.with_slot(|_, slot| Ok(slot.recv_fin)).unwrap_or(true)
    }
}

/// Accepted streams must carry a `SYN_REPLY` before any data (`spdystream` drops data on
/// unreplied streams), so the first write auto-replies with empty headers.
fn ensure_replied(inner: &mut Inner, slot: &mut Slot, stream_id: u32) {
    if matches!(slot.reply, Reply::Pending) {
        slot.reply = Reply::Sent;
        inner.encode_headers_frame(kind::SYN_REPLY, 0, stream_id, &Headers::new());
    }
}

impl Drop for SpdyStream {
    fn drop(&mut self) {
        let mut inner = self.shared.lock();
        if let Some(slot) = inner.streams.remove(&self.id) {
            let done = (slot.local_fin && slot.recv_fin) || slot.reset.is_some();
            if !done {
                inner.send_rst(self.id, rst::CANCEL);
            }
            let buffered = slot.recv_bytes;
            inner.recv_buffered -= buffered;
            inner.credit_session(buffered);
            inner.wake_reader();
        }
        inner.release_handle();
    }
}

impl AsyncRead for SpdyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // Copy straight out of the stream's queue: nothing is ever parked outside the
        // session's receive accounting (`recv_buffered` / the receive windows).
        match self.poll_take(cx, buf.remaining()) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(None)) => Poll::Ready(Ok(())),
            Poll::Ready(Ok(Some(chunk))) => {
                buf.put_slice(&chunk);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err.into())),
        }
    }
}

impl AsyncWrite for SpdyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.poll_send(cx, buf).map_err(Into::into)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(self.close().map_err(Into::into))
    }
}

// ---------------------------------------------------------------------------------------
// Transport driver
// ---------------------------------------------------------------------------------------

/// Fails the session (waking every parked handle) when the [`Connection`] completes or
/// is dropped, whether or not it was ever polled.
struct CloseGuard(Arc<Shared>);

impl CloseGuard {
    fn close(&self) {
        self.0.lock().fail(Error::ConnectionClosed);
    }
}

impl Drop for CloseGuard {
    fn drop(&mut self) {
        self.close();
    }
}

async fn drive<R, W>(shared: Arc<Shared>, rd: R, wr: W) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = pin!(read_loop(shared.clone(), rd));
    let mut writer = pin!(write_loop(shared.clone(), wr));
    let (mut reader_done, mut writer_done) = (false, false);
    let mut reader_err = None;
    poll_fn(|cx| {
        let reader_poll = if reader_done {
            Poll::Pending
        } else {
            reader.as_mut().poll(cx)
        };
        if let Poll::Ready(res) = reader_poll {
            reader_done = true;
            let mut inner = shared.lock();
            match res {
                Ok(()) => inner.fail(Error::ConnectionClosed),
                Err(err) => {
                    if matches!(
                        err,
                        Error::Protocol(_) | Error::FrameTooLarge { .. } | Error::HeaderBlock(_)
                    ) {
                        inner.send_goaway(goaway::PROTOCOL_ERROR);
                    }
                    inner.fail(err.clone());
                    reader_err = Some(err);
                }
            }
        }
        let writer_poll = if writer_done {
            Poll::Pending
        } else {
            writer.as_mut().poll(cx)
        };
        if let Poll::Ready(res) = writer_poll {
            writer_done = true;
            if let Err(err) = res {
                shared.lock().fail(err.clone());
                return Poll::Ready(Err(err));
            }
        }
        if reader_done && writer_done {
            Poll::Ready(reader_err.take().map_or(Ok(()), Err))
        } else {
            Poll::Pending
        }
    })
    .await
}

async fn write_loop<W: AsyncWrite + Unpin>(shared: Arc<Shared>, mut wr: W) -> Result<()> {
    loop {
        let chunk = poll_fn(|cx| {
            let mut inner = shared.lock();
            if !inner.out.is_empty() {
                return Poll::Ready(Some(inner.out.split()));
            }
            if inner.shutdown || inner.closed.is_some() {
                // From here on nothing drains `out`: refuse further writes and wake every
                // parked writer so it observes the error instead of hanging.
                inner.writer_done = true;
                inner.wake_senders();
                return Poll::Ready(None);
            }
            inner.writer_waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await;
        let Some(chunk) = chunk else {
            // Best-effort transport half-close on session writer shutdown.
            drop(wr.shutdown().await);
            return Ok(());
        };
        wr.write_all(&chunk).await?;
        wr.flush().await?;
        let mut guard = shared.lock();
        let inner = &mut *guard;
        recycle_out(&mut inner.out, chunk);
        inner.wakes.append(&mut inner.out_waiters);
        inner.wake_reader();
    }
}

/// Hand a drained write buffer back to `out` when no producer wrote meanwhile, so the
/// next write reuses its capacity instead of allocating a fresh buffer. Oversized buffers
/// are not recycled: keeping one would pin its capacity for the session's life.
fn recycle_out(out: &mut BytesMut, mut drained: BytesMut) {
    if out.is_empty() && drained.capacity() <= MAX_RETAINED {
        drained.clear();
        *out = drained;
    }
}

/// A reused buffer above the retention cap is replaced by a fresh empty one.
fn drop_reused_if_large(buf: &mut BytesMut) {
    if buf.capacity() > MAX_RETAINED {
        *buf = BytesMut::new();
    }
}

async fn read_loop<R: AsyncRead + Unpin>(shared: Arc<Shared>, mut rd: R) -> Result<()> {
    let (max_frame, max_header_block) = {
        let inner = shared.lock();
        (inner.cfg.max_frame_size, inner.cfg.max_header_block)
    };
    let mut buf = BytesMut::with_capacity(16 * 1024);
    let mut decoder = HeaderDecoder::new(max_header_block);
    loop {
        // Never generate control replies faster than the peer drains them.
        poll_fn(|cx| {
            let mut inner = shared.lock();
            if inner.writer_done {
                // Nobody drains `out` any more: drop replies instead of accumulating them.
                inner.out.clear();
            }
            if inner.closed.is_some() || inner.out.len() <= 2 * inner.cfg.write_buffer {
                Poll::Ready(())
            } else {
                inner.reader_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await;
        match frame::decode(&mut buf, max_frame)? {
            Some(frame) => {
                shrink_if_empty_and_large(&mut buf);
                if let Some(mut pending) = handle_frame(&shared, frame, &mut decoder)? {
                    poll_fn(|cx| poll_deliver(&shared, cx, &mut pending)).await;
                }
            }
            None => {
                shrink_if_empty_and_large(&mut buf);
                if buf.capacity() - buf.len() < 4096 {
                    buf.reserve(16 * 1024);
                }
                if rd.read_buf(&mut buf).await? == 0 {
                    return if buf.is_empty() {
                        Ok(())
                    } else {
                        Err(Error::Protocol("EOF inside a frame"))
                    };
                }
            }
        }
    }
}

/// Buffer `pending` on its stream if both the stream and the connection-wide receive
/// buffer have room. Returns `false` (leaving `pending` intact) when the reader must wait.
fn try_buffer(inner: &mut Inner, pending: &mut PendingData) -> bool {
    let window = inner.cfg.initial_window_size as usize;
    let strict = inner.cfg.strict_recv_window;
    let cap = inner.cfg.max_recv_buffer;
    let len = pending.data.len();
    let conn_buffered = inner.recv_buffered;
    let Some(slot) = inner.streams.get_mut(&pending.stream_id) else {
        inner.credit_session(len);
        return true;
    };
    if slot.reset.is_some() {
        inner.credit_session(len);
        return true;
    }
    if len > 0 {
        // Without strict windows an *empty* stream may take one oversized frame (peers
        // without flow control do not size frames to our window) — but only while the
        // whole connection's buffer is empty as well, bounding the total.
        let stream_fits = slot.recv_bytes + len <= window || (!strict && slot.recv_bytes == 0);
        let conn_fits = conn_buffered + len <= cap || conn_buffered == 0;
        if !(stream_fits && conn_fits) {
            return false;
        }
        slot.recv_bytes += len;
        slot.recv.push_back(core::mem::take(&mut pending.data));
        inner.recv_buffered += len;
    }
    slot.recv_fin |= pending.fin;
    slot.wake_recv(&mut inner.wakes);
    true
}

fn poll_deliver(shared: &Shared, cx: &mut Context<'_>, pending: &mut PendingData) -> Poll<()> {
    let mut inner = shared.lock();
    if inner.closed.is_some() {
        return Poll::Ready(());
    }
    if try_buffer(&mut inner, pending) {
        return Poll::Ready(());
    }
    inner.reader_waker = Some(cx.waker().clone());
    Poll::Pending
}

fn handle_frame(
    shared: &Shared,
    frame: Frame,
    decoder: &mut HeaderDecoder,
) -> Result<Option<PendingData>> {
    match frame {
        Frame::Data {
            flags,
            stream_id,
            data,
        } => handle_data_frame(shared, flags, stream_id, data),
        Frame::SynStream {
            flags,
            stream_id,
            header_block,
            ..
        } => {
            handle_syn_stream(shared, flags, stream_id, &header_block, decoder)?;
            Ok(None)
        }
        Frame::SynReply {
            flags,
            stream_id,
            header_block,
        } => {
            handle_syn_reply(shared, flags, stream_id, &header_block, decoder)?;
            Ok(None)
        }
        Frame::Headers {
            flags,
            stream_id,
            header_block,
        } => {
            handle_headers_frame(shared, flags, stream_id, &header_block, decoder)?;
            Ok(None)
        }
        Frame::RstStream { stream_id, status } => {
            let mut guard = shared.lock();
            let inner = &mut *guard;
            if let Some(slot) = inner.streams.get_mut(&stream_id) {
                slot.reset.get_or_insert(status);
                slot.wake_all(&mut inner.wakes);
            }
            Ok(None)
        }
        Frame::Settings { entries, .. } => {
            handle_settings(shared, entries);
            Ok(None)
        }
        Frame::WindowUpdate { stream_id, delta } => {
            handle_window_update(shared, stream_id, delta)?;
            Ok(None)
        }
        Frame::Ping { id } => {
            handle_ping(shared, id);
            Ok(None)
        }
        Frame::GoAway {
            last_good_stream_id,
            ..
        } => {
            handle_goaway(shared, last_good_stream_id);
            Ok(None)
        }
        Frame::Unknown { .. } => Ok(None),
    }
}

fn handle_data_frame(
    shared: &Shared,
    flags: u8,
    stream_id: u32,
    data: Bytes,
) -> Result<Option<PendingData>> {
    let mut guard = shared.lock();
    let inner = &mut *guard;
    let len = data.len();
    let strict = inner.cfg.strict_recv_window;
    let window = inner.cfg.initial_window_size as usize;
    inner.session_recv_outstanding += len as u64;
    if strict && inner.session_recv_outstanding > u64::from(inner.cfg.session_window_size) {
        return Err(Error::Protocol("peer overran the session receive window"));
    }
    let Some(slot) = inner.streams.get_mut(&stream_id) else {
        let never_opened = if inner.is_peer_id(stream_id) {
            stream_id > inner.last_peer_stream_id
        } else {
            stream_id >= inner.next_stream_id
        };
        if never_opened {
            inner.send_rst(stream_id, rst::INVALID_STREAM);
        }
        inner.credit_session(len);
        return Ok(None);
    };
    if slot.reset.is_some() || slot.recv_fin {
        inner.credit_session(len);
        return Ok(None);
    }
    // SPDY/3.1 §2.6.8: what the peer may have in flight is our window minus the
    // bytes it sent that we have not granted back yet — buffered *and* consumed
    // but still unacknowledged. No exemption for an empty buffer.
    if strict && slot.recv_bytes + slot.recv_unacked as usize + len > window {
        inner.reset_stream(stream_id, rst::FLOW_CONTROL_ERROR);
        inner.credit_session(len);
        return Ok(None);
    }
    let mut pending = PendingData {
        stream_id,
        data,
        fin: flags & FLAG_FIN != 0,
    };
    if try_buffer(inner, &mut pending) {
        Ok(None)
    } else {
        Ok(Some(pending))
    }
}

fn handle_syn_stream(
    shared: &Shared,
    flags: u8,
    stream_id: u32,
    header_block: &[u8],
    decoder: &mut HeaderDecoder,
) -> Result<()> {
    // Always inflate: the zlib context spans every header block on the connection.
    let headers = decoder.decode(header_block)?;
    let mut guard = shared.lock();
    let inner = &mut *guard;
    if !inner.is_peer_id(stream_id) || stream_id <= inner.last_peer_stream_id {
        inner.send_rst(stream_id, rst::PROTOCOL_ERROR);
        return Ok(());
    }
    inner.last_peer_stream_id = stream_id;
    if inner.goaway_sent || inner.streams.len() >= inner.cfg.max_concurrent_streams {
        inner.send_rst(stream_id, rst::REFUSED_STREAM);
        return Ok(());
    }
    let mut slot = Slot::new(Reply::Pending, inner.peer_initial_window);
    slot.syn_headers = Some(headers);
    slot.recv_fin = flags & FLAG_FIN != 0;
    slot.local_fin = flags & FLAG_UNIDIRECTIONAL != 0;
    inner.streams.insert(stream_id, slot);
    inner.accept_queue.push_back(stream_id);
    inner.wakes.extend(inner.accept_waker.take());
    Ok(())
}

fn handle_syn_reply(
    shared: &Shared,
    flags: u8,
    stream_id: u32,
    header_block: &[u8],
    decoder: &mut HeaderDecoder,
) -> Result<()> {
    let headers = decoder.decode(header_block)?;
    let mut guard = shared.lock();
    let inner = &mut *guard;
    let Some(slot) = inner.streams.get_mut(&stream_id) else {
        return Ok(());
    };
    if let Reply::Awaiting(waker) = &mut slot.reply {
        inner.wakes.extend(waker.take());
        slot.reply = Reply::Received(headers);
        if flags & FLAG_FIN != 0 {
            slot.recv_fin = true;
            slot.wake_all(&mut inner.wakes);
        }
    }
    Ok(())
}

fn handle_headers_frame(
    shared: &Shared,
    flags: u8,
    stream_id: u32,
    header_block: &[u8],
    decoder: &mut HeaderDecoder,
) -> Result<()> {
    // Inflate before any cap check so the connection's zlib context stays in sync.
    let headers = decoder.decode(header_block)?;
    let mut guard = shared.lock();
    let inner = &mut *guard;
    let Some(slot) = inner.streams.get_mut(&stream_id) else {
        return Ok(());
    };
    if slot.reset.is_some() {
        return Ok(());
    }
    slot.extra_header_frames = slot.extra_header_frames.saturating_add(1);
    slot.extra_headers_bytes = slot
        .extra_headers_bytes
        .saturating_add(headers.encoded_len());
    let merged = slot.extra_header_frames <= MAX_TRAILING_HEADER_FRAMES
        && slot.extra_headers_bytes <= MAX_TRAILING_HEADER_BYTES
        && slot.extra_headers.merge(headers).is_ok();
    if !merged {
        inner.reset_stream(stream_id, rst::FRAME_TOO_LARGE);
        return Ok(());
    }
    if flags & FLAG_FIN != 0 {
        slot.recv_fin = true;
        slot.wake_all(&mut inner.wakes);
    }
    Ok(())
}

fn handle_settings(shared: &Shared, entries: Vec<frame::Setting>) {
    let mut guard = shared.lock();
    let inner = &mut *guard;
    inner.peer_flow_control = true;
    for entry in entries {
        if entry.id != frame::SETTINGS_INITIAL_WINDOW_SIZE {
            continue;
        }
        let value = i64::from(entry.value).min(MAX_WINDOW);
        let delta = value - inner.peer_initial_window;
        inner.peer_initial_window = value;
        let mut overflowed = Vec::new();
        for (&id, slot) in &mut inner.streams {
            let next = slot.send_window + delta;
            if next > MAX_WINDOW {
                overflowed.push(id);
                continue;
            }
            slot.send_window = next;
            if delta > 0 {
                inner.wakes.extend(slot.send_waker.take());
            }
        }
        for id in overflowed {
            inner.reset_stream(id, rst::FLOW_CONTROL_ERROR);
        }
    }
}

fn handle_window_update(shared: &Shared, stream_id: u32, delta: u32) -> Result<()> {
    let mut guard = shared.lock();
    let inner = &mut *guard;
    inner.peer_flow_control = true;
    let delta = i64::from(delta);
    if stream_id == 0 {
        let next = inner.session_send_window + delta;
        if next > MAX_WINDOW {
            return Err(Error::Protocol("session send window overflow"));
        }
        inner.session_send_window = next;
        for slot in inner.streams.values_mut() {
            inner.wakes.extend(slot.send_waker.take());
        }
    } else if let Some(slot) = inner.streams.get_mut(&stream_id) {
        if slot.reset.is_some() {
            return Ok(());
        }
        let next = slot.send_window + delta;
        if next > MAX_WINDOW {
            inner.reset_stream(stream_id, rst::FLOW_CONTROL_ERROR);
        } else {
            slot.send_window = next;
            inner.wakes.extend(slot.send_waker.take());
        }
    }
    Ok(())
}

fn handle_ping(shared: &Shared, id: u32) {
    let mut guard = shared.lock();
    let inner = &mut *guard;
    if id & 1 == inner.role.parity() {
        if let Some(ping) = inner.pings.get_mut(&id) {
            if let Ping::Waiting(waker) = ping {
                inner.wakes.extend(waker.take());
            }
            *ping = Ping::Answered;
        }
    } else if inner.can_emit() {
        frame::encode_ping(&mut inner.out, id);
        inner.wake_writer();
    }
}

fn handle_goaway(shared: &Shared, last_good_stream_id: u32) {
    let mut guard = shared.lock();
    let inner = &mut *guard;
    inner.goaway_received = true;
    // Streams we opened above `last_good_stream_id` were never processed by the
    // peer and never will be: fail them now (pending `open_stream` calls resolve
    // with `GoneAway`). Streams at or below it keep draining normally.
    let parity = inner.role.parity();
    for (&id, slot) in &mut inner.streams {
        if id & 1 == parity && id > last_good_stream_id && slot.reset.is_none() {
            slot.refused_by_goaway = true;
            slot.reset = Some(rst::REFUSED_STREAM);
            slot.wake_all(&mut inner.wakes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A drained write buffer is recycled when no producer wrote meanwhile, so the next
    /// write reuses its capacity; a buffer with pending bytes is left untouched.
    #[test]
    fn drained_write_buffer_capacity_is_recycled() {
        let mut out = BytesMut::new();
        let mut drained = BytesMut::with_capacity(4096);
        drained.extend_from_slice(b"sent");
        recycle_out(&mut out, drained);
        assert!(out.is_empty());
        assert!(out.capacity() >= 4096);

        let mut busy = BytesMut::from(&b"pending"[..]);
        let cap = busy.capacity();
        recycle_out(&mut busy, BytesMut::with_capacity(8192));
        assert_eq!(&busy[..], b"pending");
        assert_eq!(busy.capacity(), cap);

        // Oversized drained buffers are dropped, not pinned for the session's life.
        let mut out = BytesMut::new();
        recycle_out(&mut out, BytesMut::with_capacity(MAX_RETAINED + 1));
        assert!(out.is_empty());
        assert_eq!(out.capacity(), 0);
    }

    #[test]
    fn oversized_reused_buffers_are_dropped() {
        let mut large = BytesMut::with_capacity(MAX_RETAINED + 1);
        drop_reused_if_large(&mut large);
        assert_eq!(large.capacity(), 0);

        let mut small = BytesMut::with_capacity(1024);
        drop_reused_if_large(&mut small);
        assert!(small.capacity() >= 1024);
    }
}
