//! Genuine gRPC-over-HTTP/2 KMS v2 transport on a Unix socket (the transport
//! kube-apiserver uses for `unix://` KMS v2 plugins), with zero async runtime.
//!
//! Persistent prior-knowledge cleartext HTTP/2 (`h2c`): one client preface,
//! `SETTINGS`, then one odd-numbered `POST /v2.KeyManagementService/{Status,Encrypt,Decrypt}` stream
//! (`content-type: application/grpc`, `te: trailers`, `grpc-timeout`) carrying one
//! length-prefixed protobuf message, then response headers, one message and the
//! `grpc-status` trailers (or a trailers-only response). HPACK is decoded in full
//! (Huffman, dynamic table), `SETTINGS`, `PING`, `WINDOW_UPDATE`, `GOAWAY`,
//! `RST_STREAM`, padding and `CONTINUATION` are handled, and send-side flow control
//! is honoured, so any conforming server (grpc-go, tonic, ...) interoperates.
//!
//! **One absolute deadline** (`timeout` from the start of the call) bounds everything:
//! `connect(2)` (`SO_SNDTIMEO` is set *before* connecting, which bounds a Linux
//! `AF_UNIX` connect to a listener with a full / never-accepted backlog), and each
//! `write(2)` / `read(2)` checks the remaining time (at millisecond resolution), so
//! neither a stalled connect, a partial write nor a slow-dripping plugin can stretch a
//! call past it.
//!
//! Failures map to static, locally defined descriptions: no `grpc-message`, HTTP
//! reason or other text received from the plugin ever reaches a [`KmsError`]. Every
//! buffer that can hold an unwrapped DEK seed (frame payloads, the response body) is
//! a [`Zeroizing`] buffer allocated at its final capacity (never reallocated with the
//! secret inside), and the request body is written straight from the caller's
//! zeroizing buffer without an intermediate copy.

#[cfg(test)]
mod reuse;
mod socket;

use std::io::{self, IoSlice};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use socket2::{Domain, SockAddr, Socket, Type};
use zeroize::Zeroizing;

use crate::error::{KmsError, KmsErrorKind, err};
use crate::hpack;
use crate::kmsv2::{KmsMethod, KmsTransport, KmsV2Client};

/// Default cap on one gRPC response (or request) message.
pub const DEFAULT_MAX_KMS_MESSAGE: usize = 128 * 1024;
/// Hard cap on [`UnixSocketTransport::with_max_message`] (our advertised receive window).
pub const MAX_KMS_MESSAGE_LIMIT: usize = RECV_WINDOW as usize - GRPC_PREFIX_LEN;

const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_HEADER_LEN: usize = 9;
/// Our `SETTINGS_MAX_FRAME_SIZE` (the HTTP/2 default).
const MAX_FRAME: usize = 16_384;
/// Our stream and connection receive windows.
const RECV_WINDOW: u32 = 1 << 20;
const DEFAULT_WINDOW: i64 = 65_535;
const MAX_HEADER_LIST: usize = 16 * 1024;
const GRPC_PREFIX_LEN: usize = 5;
const IDLE_TTL: Duration = Duration::from_secs(30);
const LAST_STREAM: u32 = 0x7fff_ffff;

/// HTTP/2 `CANCEL` error code (RFC 9113 §7).
const RST_REFUSED_STREAM: u32 = 0x7;
const RST_CANCEL: u32 = 0x8;
/// How close to our deadline a server-side `CANCEL` still counts as the propagated
/// `grpc-timeout` expiring (the plugin's timer starts after ours and the kernel's
/// `SO_RCVTIMEO` wakeup is jiffy-granular).
const DEADLINE_RACE_SLACK: Duration = Duration::from_millis(20);
/// F-193: how long a call whose write found the plugin gone keeps reading what the
/// plugin sent before it closed (bounded further by the call deadline).
const EARLY_CLOSE_DRAIN: Duration = Duration::from_millis(250);
const T_DATA: u8 = 0x0;
const T_HEADERS: u8 = 0x1;
const T_RST_STREAM: u8 = 0x3;
const T_SETTINGS: u8 = 0x4;
const T_PUSH_PROMISE: u8 = 0x5;
const T_PING: u8 = 0x6;
const T_GOAWAY: u8 = 0x7;
const T_WINDOW_UPDATE: u8 = 0x8;
const T_CONTINUATION: u8 = 0x9;

const F_END_STREAM: u8 = 0x1;
const F_ACK: u8 = 0x1;
const F_END_HEADERS: u8 = 0x4;
const F_PADDED: u8 = 0x8;
const F_PRIORITY: u8 = 0x20;

/// The KMS v2 provider over a gRPC Unix socket.
pub type KmsV2UnixSocketProvider = KmsV2Client<UnixSocketTransport>;

impl KmsV2UnixSocketProvider {
    /// Client for the upstream KMS v2 gRPC plugin listening on `path` with a per-call
    /// absolute `timeout`.
    pub fn unix(path: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self::new(UnixSocketTransport::new(path), timeout)
    }
}

/// gRPC-over-HTTP/2 client transport for a KMS v2 plugin's Unix socket.
#[derive(Clone)]
pub struct UnixSocketTransport {
    path: PathBuf,
    max_message: usize,
    authority: String,
    idle: Arc<Mutex<Option<CachedConn>>>,
}

struct CachedConn {
    conn: Conn,
    since: Instant,
}

fn cached_is_fresh(age: Duration, stream: u32) -> bool {
    age < IDLE_TTL && stream < LAST_STREAM
}

impl std::fmt::Debug for UnixSocketTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnixSocketTransport")
            .field("path", &self.path)
            .field("max_message", &self.max_message)
            .field("authority", &self.authority)
            .finish_non_exhaustive()
    }
}

impl UnixSocketTransport {
    /// Transport for the socket at `path` (`:authority` = `localhost`, as grpc-go uses
    /// for `unix://` targets).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            max_message: DEFAULT_MAX_KMS_MESSAGE,
            authority: "localhost".to_owned(),
            idle: Arc::default(),
        }
    }

    /// Overrides the largest accepted message (capped at [`MAX_KMS_MESSAGE_LIMIT`]).
    #[must_use]
    pub fn with_max_message(mut self, max_message: usize) -> Self {
        self.max_message = max_message.min(MAX_KMS_MESSAGE_LIMIT);
        self
    }

    /// The socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl KmsTransport for UnixSocketTransport {
    fn call(
        &self,
        method: KmsMethod,
        request: &[u8],
        timeout: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        let start = Instant::now();
        let deadline = start
            .checked_add(timeout)
            .unwrap_or(start + Duration::from_secs(3600));
        if request.len() > self.max_message {
            return Err(err(
                KmsErrorKind::ProtocolError,
                "kms request exceeds the message cap",
            ));
        }
        // Take exclusive ownership, never hold the cache lock over I/O or
        // allocation. Concurrent callers may dial independently.
        let cached = self
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let mut cached = cached.filter(|c| cached_is_fresh(c.since.elapsed(), c.conn.stream));
        loop {
            let reused = cached.is_some();
            let mut conn = if let Some(mut entry) = cached.take() {
                entry.conn.stream += 2;
                entry.conn.stream_consumed = 0;
                entry.conn.stream_window = entry.conn.peer_initial_window;
                entry.conn.stale = false;
                entry.conn.refused = false;
                entry.conn.request_sent = false;
                entry.conn.deadline = deadline;
                entry.conn.max_message = self.max_message;
                entry.conn
            } else {
                Conn::new(connect(&self.path, deadline)?, deadline, self.max_message)
            };
            match conn.rpc(method, &self.authority, request) {
                Ok(message) => {
                    if !conn.goaway {
                        conn.resp = Response::default();
                        let entry = CachedConn {
                            conn,
                            since: Instant::now(),
                        };
                        let old = self
                            .idle
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .replace(entry);
                        drop(old);
                    }
                    return Ok(message);
                }
                Err(e)
                    if reused
                        && conn.stale
                        && !conn.resp.got_headers
                        && e.kind() == KmsErrorKind::ProviderUnavailable
                        && (method != KmsMethod::Encrypt || !conn.request_sent || conn.refused) =>
                {
                    remaining(deadline)?;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

// ---------------------------------------------------------------------------------
// errors and deadline-bound socket I/O

#[cold]
#[inline(never)]
fn proto_err(detail: &'static str) -> KmsError {
    err(KmsErrorKind::ProtocolError, detail)
}

#[cold]
#[inline(never)]
fn io_err(e: &io::Error) -> KmsError {
    use io::ErrorKind as K;
    let (kind, detail) = match e.kind() {
        K::WouldBlock | K::TimedOut => (KmsErrorKind::Timeout, "kms plugin deadline exceeded"),
        K::NotFound => (
            KmsErrorKind::ProviderUnavailable,
            "kms plugin socket not found",
        ),
        K::ConnectionRefused => (
            KmsErrorKind::ProviderUnavailable,
            "kms plugin refused the connection",
        ),
        K::PermissionDenied => (
            KmsErrorKind::ProviderUnavailable,
            "kms plugin socket permission denied",
        ),
        K::ConnectionReset | K::ConnectionAborted | K::BrokenPipe | K::UnexpectedEof => (
            KmsErrorKind::ProviderUnavailable,
            "kms plugin closed the connection",
        ),
        _ => (KmsErrorKind::ProviderUnavailable, "kms plugin i/o error"),
    };
    err(kind, detail)
}

/// Maps a non-zero `grpc-status` onto a static description (the plugin's
/// `grpc-message` is never surfaced: it could echo secret material).
#[cold]
#[inline(never)]
fn grpc_error(code: u32) -> KmsError {
    match code {
        4 => err(KmsErrorKind::Timeout, "kms plugin: grpc DEADLINE_EXCEEDED"),
        5 => err(KmsErrorKind::UnknownKeyId, "kms plugin: grpc NOT_FOUND"),
        7 | 16 => err(
            KmsErrorKind::ProviderUnavailable,
            "kms plugin: grpc PERMISSION_DENIED / UNAUTHENTICATED",
        ),
        12 => err(
            KmsErrorKind::ProviderUnavailable,
            "kms plugin: grpc UNIMPLEMENTED",
        ),
        14 => err(
            KmsErrorKind::ProviderUnavailable,
            "kms plugin: grpc UNAVAILABLE",
        ),
        _ => err(
            KmsErrorKind::ProviderUnavailable,
            "kms plugin: grpc error status",
        ),
    }
}

fn remaining(deadline: Instant) -> Result<Duration, KmsError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(err(KmsErrorKind::Timeout, "kms plugin deadline exceeded"))
    } else {
        Ok(left)
    }
}

/// Connects with the deadline already armed: on Linux `SO_SNDTIMEO` bounds a blocking
/// `AF_UNIX` `connect(2)` that waits for room in a full accept backlog (it then fails
/// with `EAGAIN`, mapped to [`KmsErrorKind::Timeout`]).
fn connect(path: &Path, deadline: Instant) -> Result<UnixStream, KmsError> {
    let addr = SockAddr::unix(path)
        .map_err(|_err| err(KmsErrorKind::InvalidConfig, "invalid kms socket path"))?;
    let sock = Socket::new(Domain::UNIX, Type::STREAM, None).map_err(|e| io_err(&e))?;
    sock.set_write_timeout(Some(remaining(deadline)?))
        .map_err(|e| io_err(&e))?;
    sock.connect(&addr).map_err(|e| io_err(&e))?;
    Ok(UnixStream::from(sock))
}

/// Grows a zeroizing buffer by moving its contents into a fresh exact-capacity
/// allocation (the old allocation is wiped on drop, never freed with secrets in it).
fn reserve_zeroizing(buf: &mut Zeroizing<Vec<u8>>, needed: usize) {
    if needed > buf.capacity() {
        let mut bigger = Zeroizing::new(Vec::with_capacity(needed));
        bigger.extend_from_slice(buf);
        *buf = bigger;
    }
}

fn frame_header(len: usize, ty: u8, flags: u8, stream: u32) -> [u8; FRAME_HEADER_LEN] {
    let [_, l0, l1, l2] = u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes();
    let [s0, s1, s2, s3] = stream.to_be_bytes();
    [l0, l1, l2, ty, flags, s0, s1, s2, s3]
}

fn push_frame(out: &mut Vec<u8>, ty: u8, flags: u8, stream: u32, payload: &[u8]) {
    out.extend_from_slice(&frame_header(payload.len(), ty, flags, stream));
    out.extend_from_slice(payload);
}

fn request_headers(path: &str, authority: &str, timeout: Duration) -> Vec<u8> {
    let mut b = Vec::with_capacity(192);
    hpack::put_indexed(&mut b, 3); // :method: POST
    hpack::put_indexed(&mut b, 6); // :scheme: http
    hpack::put_literal(&mut b, 4, b"", path.as_bytes()); // :path
    hpack::put_literal(&mut b, 1, b"", authority.as_bytes()); // :authority
    hpack::put_literal(&mut b, 31, b"", b"application/grpc"); // content-type
    hpack::put_literal(&mut b, 0, b"te", b"trailers");
    let ms = timeout.as_millis().clamp(1, 99_999_999);
    hpack::put_literal(&mut b, 0, b"grpc-timeout", format!("{ms}m").as_bytes());
    hpack::put_literal(&mut b, 58, b"", b"rk-crypto-kms"); // user-agent
    b
}

/// Strips HTTP/2 padding (`PADDED` flag) from a DATA / HEADERS payload.
fn unpad(flags: u8, payload: &[u8]) -> Result<&[u8], KmsError> {
    if flags & F_PADDED == 0 {
        return Ok(payload);
    }
    let (&pad, rest) = payload
        .split_first()
        .ok_or_else(|| proto_err("padded frame without pad length"))?;
    rest.len()
        .checked_sub(usize::from(pad))
        .and_then(|end| rest.get(..end))
        .ok_or_else(|| proto_err("padding exceeds frame payload"))
}

fn be_u32(b: &[u8]) -> Result<u32, KmsError> {
    match b {
        [a, b, c, d] => Ok(u32::from_be_bytes([*a, *b, *c, *d])),
        _ => Err(proto_err("bad u32 field")),
    }
}

/// One received HTTP/2 frame (payload zeroized on drop: DATA may carry a DEK seed).
struct Frame {
    ty: u8,
    flags: u8,
    stream: u32,
    payload: Zeroizing<Vec<u8>>,
}

#[derive(Default)]
struct Response {
    got_headers: bool,
    grpc_status: Option<u32>,
    body: Zeroizing<Vec<u8>>,
    done: bool,
    in_block: bool,
    block_end_stream: bool,
    block: Vec<u8>,
}

/// One HTTP/2 session. HPACK, peer settings and connection windows span calls.
struct Conn {
    s: socket::BufferedSocket,
    stream: u32,
    consumed: u32,
    goaway: bool,
    stale: bool,
    refused: bool,
    request_sent: bool,
    stream_consumed: u32,
    deadline: Instant,
    max_message: usize,
    hpack: hpack::Decoder,
    peer_max_frame: usize,
    peer_initial_window: i64,
    conn_window: i64,
    stream_window: i64,
    resp: Response,
    /// Set once a write found the plugin gone: later writes (a SETTINGS / PING ack
    /// while reading the plugin's last bytes) are skipped.
    draining: bool,
}

impl Conn {
    fn new(s: UnixStream, deadline: Instant, max_message: usize) -> Self {
        Self {
            s: socket::BufferedSocket::new(s),
            stream: 1,
            consumed: 0,
            goaway: false,
            stale: false,
            refused: false,
            request_sent: false,
            stream_consumed: 0,
            deadline,
            max_message,
            hpack: hpack::Decoder::new(),
            peer_max_frame: MAX_FRAME,
            peer_initial_window: DEFAULT_WINDOW,
            conn_window: DEFAULT_WINDOW,
            stream_window: DEFAULT_WINDOW,
            resp: Response::default(),
            draining: false,
        }
    }

    fn rpc(
        &mut self,
        method: KmsMethod,
        authority: &str,
        request: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        self.start(method, authority)?;
        self.send_body(request)?;
        self.request_sent = true;
        while !self.resp.done {
            self.process_one()?;
        }
        self.message()
    }

    fn write_parts(&mut self, parts: &mut [IoSlice<'_>]) -> Result<(), KmsError> {
        if self.draining {
            return Ok(());
        }
        match self.s.write(parts, self.deadline) {
            Err(e) if e.kind() == KmsErrorKind::ProviderUnavailable => {
                self.stale = true;
                Err(self.classify_early_close(e))
            }
            result => result,
        }
    }

    /// F-193: a write found the plugin gone (`EPIPE` / `ECONNRESET`). What the
    /// plugin sent before it closed is already in our receive buffer, so the call is
    /// classified by that reply, not by which side noticed the close first: a peer
    /// that is not an HTTP/2 gRPC server (an HTTP/1.1 `400`, garbage) is a
    /// [`KmsErrorKind::ProtocolError`] whether it closed before or after our next
    /// write. Anything else (a clean EOF, a GOAWAY, a timeout) keeps the write's
    /// error. Reading stops after [`EARLY_CLOSE_DRAIN`] or the call deadline,
    /// whichever comes first. Every outcome is an error: the plugin never received
    /// the whole request, so no response from it is accepted.
    #[cold]
    #[inline(never)]
    fn classify_early_close(&mut self, write_err: KmsError) -> KmsError {
        self.draining = true;
        if let Some(cap) = Instant::now().checked_add(EARLY_CLOSE_DRAIN) {
            self.deadline = self.deadline.min(cap);
        }
        while !self.resp.done {
            match self.process_one() {
                Ok(()) => {}
                Err(e) if e.kind() == KmsErrorKind::ProtocolError => return e,
                Err(_) => break,
            }
        }
        write_err
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), KmsError> {
        let result = self.s.read_exact(buf, self.deadline);
        if result
            .as_ref()
            .is_err_and(|e| e.kind() == KmsErrorKind::ProviderUnavailable)
        {
            self.stale = true;
        }
        result
    }

    fn write_frame(
        &mut self,
        ty: u8,
        flags: u8,
        stream: u32,
        payload: &[u8],
    ) -> Result<(), KmsError> {
        let header = frame_header(payload.len(), ty, flags, stream);
        self.write_parts(&mut [IoSlice::new(&header), IoSlice::new(payload)])
    }

    /// Preface, our SETTINGS, a connection WINDOW_UPDATE and the request HEADERS.
    fn start(&mut self, method: KmsMethod, authority: &str) -> Result<(), KmsError> {
        let mut out = Vec::with_capacity(320);
        if self.stream == 1 {
            out.extend_from_slice(PREFACE);
            let mut settings = Vec::with_capacity(18);
            for (id, value) in [
                (0x2u16, 0u32),                                            // ENABLE_PUSH
                (0x4, RECV_WINDOW),                                        // INITIAL_WINDOW_SIZE
                (0x6, u32::try_from(MAX_HEADER_LIST).unwrap_or(u32::MAX)), // MAX_HEADER_LIST_SIZE
            ] {
                settings.extend_from_slice(&id.to_be_bytes());
                settings.extend_from_slice(&value.to_be_bytes());
            }
            push_frame(&mut out, T_SETTINGS, 0, 0, &settings);
            let increment = RECV_WINDOW.saturating_sub(u32::try_from(DEFAULT_WINDOW).unwrap_or(0));
            push_frame(&mut out, T_WINDOW_UPDATE, 0, 0, &increment.to_be_bytes());
        }
        // Replenish all connection-level credit (including DATA padding)
        // with the next request so even a maximum-size reply always fits.
        if self.consumed != 0 {
            push_frame(
                &mut out,
                T_WINDOW_UPDATE,
                0,
                0,
                &self.consumed.to_be_bytes(),
            );
            self.consumed = 0;
        }
        let block = request_headers(method.grpc_path(), authority, remaining(self.deadline)?);
        push_frame(&mut out, T_HEADERS, F_END_HEADERS, self.stream, &block);
        self.write_parts(&mut [IoSlice::new(&out)])
    }

    /// Sends `prefix(5) || request` as DATA frames within the peer's flow-control
    /// windows, straight from the caller's buffer.
    fn send_body(&mut self, request: &[u8]) -> Result<(), KmsError> {
        let len = u32::try_from(request.len()).map_err(|_err| proto_err("request too large"))?;
        let [l0, l1, l2, l3] = len.to_be_bytes();
        let prefix = [0u8, l0, l1, l2, l3];
        let total = GRPC_PREFIX_LEN + request.len();
        let mut sent = 0usize;
        while sent < total && !self.resp.done {
            let window = self
                .conn_window
                .min(self.stream_window)
                .min(i64::try_from(self.peer_max_frame).unwrap_or(i64::MAX));
            let Some(window) = usize::try_from(window).ok().filter(|&w| w > 0) else {
                self.process_one()?;
                continue;
            };
            let n = window.min(total - sent);
            let flags = if sent + n == total { F_END_STREAM } else { 0 };
            let header = frame_header(n, T_DATA, flags, self.stream);
            let to = sent + n;
            let p = prefix
                .get(sent..to.min(GRPC_PREFIX_LEN))
                .unwrap_or_default();
            let r = request
                .get(sent.saturating_sub(GRPC_PREFIX_LEN)..to.saturating_sub(GRPC_PREFIX_LEN))
                .unwrap_or_default();
            self.write_parts(&mut [IoSlice::new(&header), IoSlice::new(p), IoSlice::new(r)])?;
            let n64 = i64::try_from(n).unwrap_or(i64::MAX);
            self.conn_window -= n64;
            self.stream_window -= n64;
            sent = to;
        }
        Ok(())
    }

    fn read_frame(&mut self) -> Result<Frame, KmsError> {
        let mut h = [0u8; FRAME_HEADER_LEN];
        self.read_exact(&mut h)?;
        let [l0, l1, l2, ty, flags, s0, s1, s2, s3] = h;
        let len = usize::try_from(u32::from_be_bytes([0, l0, l1, l2]))
            .map_err(|_err| proto_err("frame length overflow"))?;
        if len > MAX_FRAME {
            return Err(proto_err("http/2 frame exceeds max frame size"));
        }
        let stream = u32::from_be_bytes([s0, s1, s2, s3]) & 0x7fff_ffff;
        let mut payload = Zeroizing::new(vec![0u8; len]);
        self.read_exact(&mut payload)?;
        Ok(Frame {
            ty,
            flags,
            stream,
            payload,
        })
    }

    fn process_one(&mut self) -> Result<(), KmsError> {
        let Frame {
            ty,
            flags,
            stream,
            payload,
        } = self.read_frame()?;
        if self.resp.in_block && ty != T_CONTINUATION {
            return Err(proto_err("expected CONTINUATION"));
        }
        match ty {
            T_DATA => self.on_data(flags, stream, &payload),
            T_HEADERS => self.on_headers(flags, stream, &payload),
            T_CONTINUATION => self.on_continuation(flags, stream, &payload),
            T_SETTINGS => self.on_settings(flags, stream, &payload),
            T_PING => self.on_ping(flags, &payload),
            T_WINDOW_UPDATE => self.on_window_update(stream, &payload),
            T_RST_STREAM if stream == self.stream => Err(self.on_rst_stream(&payload)),
            T_GOAWAY => self.on_goaway(&payload),
            T_PUSH_PROMISE => Err(proto_err("unexpected PUSH_PROMISE")),
            // PRIORITY, RST_STREAM of other streams and unknown extension frames.
            _ => Ok(()),
        }
    }

    /// A reset of our stream. gRPC servers enforce the `grpc-timeout` we send by
    /// resetting with `CANCEL` when it expires, racing our own timer; like grpc-go's
    /// client, a `CANCEL` at or past our deadline is reported as a timeout.
    #[cold]
    #[inline(never)]
    fn on_rst_stream(&mut self, payload: &[u8]) -> KmsError {
        let code = be_u32(payload).ok();
        if code == Some(RST_REFUSED_STREAM) {
            self.stale = true;
            self.refused = true;
        }
        let cancelled = code == Some(RST_CANCEL);
        let near_deadline =
            self.deadline.saturating_duration_since(Instant::now()) <= DEADLINE_RACE_SLACK;
        if cancelled && near_deadline {
            err(KmsErrorKind::Timeout, "kms plugin deadline exceeded")
        } else {
            err(
                KmsErrorKind::ProviderUnavailable,
                "kms plugin reset the stream",
            )
        }
    }

    fn on_data(&mut self, flags: u8, stream: u32, payload: &[u8]) -> Result<(), KmsError> {
        if stream != self.stream || !self.resp.got_headers || self.resp.done {
            return Err(proto_err("unexpected DATA frame"));
        }
        let frame_len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        self.consumed = self
            .consumed
            .checked_add(frame_len)
            .filter(|&n| n <= RECV_WINDOW)
            .ok_or_else(|| proto_err("kms plugin exceeded receive window"))?;
        self.stream_consumed = self
            .stream_consumed
            .checked_add(frame_len)
            .filter(|&n| n <= RECV_WINDOW)
            .ok_or_else(|| proto_err("kms plugin exceeded stream receive window"))?;
        let data = unpad(flags, payload)?;
        let needed = self.resp.body.len() + data.len();
        if needed > self.max_message + GRPC_PREFIX_LEN {
            return Err(proto_err("kms response exceeds the message cap"));
        }
        reserve_zeroizing(&mut self.resp.body, needed);
        self.resp.body.extend_from_slice(data);
        if flags & F_END_STREAM != 0 {
            self.resp.done = true;
        } else {
            // Replenish connection and stream windows incrementally so padded
            // maximum-size responses never stall waiting for the next RPC.
            if self.consumed >= RECV_WINDOW / 2 {
                let inc = core::mem::take(&mut self.consumed);
                self.write_frame(T_WINDOW_UPDATE, 0, 0, &inc.to_be_bytes())?;
            }
            if self.stream_consumed >= RECV_WINDOW / 2 {
                let inc = core::mem::take(&mut self.stream_consumed);
                self.write_frame(T_WINDOW_UPDATE, 0, self.stream, &inc.to_be_bytes())?;
            }
        }
        Ok(())
    }

    fn on_headers(&mut self, flags: u8, stream: u32, payload: &[u8]) -> Result<(), KmsError> {
        if stream != self.stream || self.resp.done {
            return Err(proto_err("unexpected HEADERS frame"));
        }
        let mut frag = unpad(flags, payload)?;
        if flags & F_PRIORITY != 0 {
            frag = frag
                .get(5..)
                .ok_or_else(|| proto_err("truncated HEADERS priority"))?;
        }
        self.resp.block.clear();
        self.resp.block.extend_from_slice(frag);
        self.resp.block_end_stream = flags & F_END_STREAM != 0;
        if flags & F_END_HEADERS != 0 {
            self.end_block()
        } else {
            self.resp.in_block = true;
            Ok(())
        }
    }

    fn on_continuation(&mut self, flags: u8, stream: u32, payload: &[u8]) -> Result<(), KmsError> {
        if !self.resp.in_block || stream != self.stream {
            return Err(proto_err("unexpected CONTINUATION frame"));
        }
        if self.resp.block.len() + payload.len() > 2 * MAX_HEADER_LIST {
            return Err(proto_err("response header block too large"));
        }
        self.resp.block.extend_from_slice(payload);
        if flags & F_END_HEADERS != 0 {
            self.resp.in_block = false;
            self.end_block()
        } else {
            Ok(())
        }
    }

    fn end_block(&mut self) -> Result<(), KmsError> {
        let block = core::mem::take(&mut self.resp.block);
        let mut status_ok = false;
        let mut grpc_ct = false;
        let mut grpc_status = None;
        self.hpack.decode(&block, MAX_HEADER_LIST, |name, value| {
            match name {
                b":status" => status_ok = value == b"200",
                b"content-type" => grpc_ct = value.starts_with(b"application/grpc"),
                b"grpc-status" => {
                    let s = core::str::from_utf8(value)
                        .ok()
                        .and_then(|s| s.parse::<u32>().ok())
                        .ok_or_else(|| proto_err("malformed grpc-status"))?;
                    grpc_status = Some(s);
                }
                _ => {}
            }
            Ok(())
        })?;
        if !self.resp.got_headers {
            if !status_ok {
                return Err(err(
                    KmsErrorKind::ProviderUnavailable,
                    "kms plugin answered with a non-200 HTTP status",
                ));
            }
            if !grpc_ct && grpc_status.is_none() {
                return Err(proto_err("kms plugin response is not application/grpc"));
            }
            self.resp.got_headers = true;
        } else if !self.resp.block_end_stream {
            return Err(proto_err("trailers without END_STREAM"));
        }
        if grpc_status.is_some() {
            self.resp.grpc_status = grpc_status;
        }
        if self.resp.block_end_stream {
            self.resp.done = true;
        }
        Ok(())
    }

    fn on_settings(&mut self, flags: u8, stream: u32, payload: &[u8]) -> Result<(), KmsError> {
        if stream != 0 || !payload.len().is_multiple_of(6) {
            return Err(proto_err("malformed SETTINGS frame"));
        }
        if flags & F_ACK != 0 {
            return Ok(());
        }
        for s in payload.chunks_exact(6) {
            let (id, value) = match s {
                [a, b, rest @ ..] => (u16::from_be_bytes([*a, *b]), be_u32(rest)?),
                _ => return Err(proto_err("malformed SETTINGS entry")),
            };
            match id {
                0x4 => {
                    if value > 0x7fff_ffff {
                        return Err(proto_err("SETTINGS_INITIAL_WINDOW_SIZE too large"));
                    }
                    let value = i64::from(value);
                    self.stream_window += value - self.peer_initial_window;
                    self.peer_initial_window = value;
                }
                0x5 => {
                    if !(16_384..=16_777_215).contains(&value) {
                        return Err(proto_err("bad SETTINGS_MAX_FRAME_SIZE"));
                    }
                    self.peer_max_frame = usize::try_from(value).unwrap_or(MAX_FRAME);
                }
                _ => {}
            }
        }
        self.write_frame(T_SETTINGS, F_ACK, 0, &[])
    }

    fn on_ping(&mut self, flags: u8, payload: &[u8]) -> Result<(), KmsError> {
        if payload.len() != 8 {
            return Err(proto_err("malformed PING frame"));
        }
        if flags & F_ACK != 0 {
            return Ok(());
        }
        self.write_frame(T_PING, F_ACK, 0, payload)
    }

    fn on_window_update(&mut self, stream: u32, payload: &[u8]) -> Result<(), KmsError> {
        let inc = i64::from(be_u32(payload)? & 0x7fff_ffff);
        if inc == 0 {
            return Err(proto_err("zero WINDOW_UPDATE"));
        }
        let window = if stream == 0 {
            &mut self.conn_window
        } else if stream == self.stream {
            &mut self.stream_window
        } else {
            return Ok(());
        };
        if *window > i64::from(0x7fff_ffff_u32) - inc {
            return Err(proto_err("http/2 send window overflow"));
        }
        *window += inc;
        Ok(())
    }

    fn on_goaway(&mut self, payload: &[u8]) -> Result<(), KmsError> {
        if payload.len() < 8 {
            return Err(proto_err("malformed GOAWAY"));
        }
        let last = be_u32(
            payload
                .get(..4)
                .ok_or_else(|| proto_err("malformed GOAWAY"))?,
        )?;
        self.goaway = true;
        if last & LAST_STREAM < self.stream && !self.resp.done {
            self.stale = true;
            self.refused = true;
            return Err(err(
                KmsErrorKind::ProviderUnavailable,
                "kms plugin refused the stream (GOAWAY)",
            ));
        }
        Ok(())
    }

    /// Interprets the finished call: `grpc-status`, then exactly one uncompressed
    /// message.
    fn message(&self) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        let status = self
            .resp
            .grpc_status
            .ok_or_else(|| proto_err("kms plugin response has no grpc-status"))?;
        if status != 0 {
            return Err(grpc_error(status));
        }
        let body = &self.resp.body;
        let (hdr, msg) = body
            .split_first_chunk::<GRPC_PREFIX_LEN>()
            .ok_or_else(|| proto_err("kms response carries no grpc message"))?;
        let [compressed, l0, l1, l2, l3] = *hdr;
        if compressed != 0 {
            return Err(proto_err("compressed grpc message"));
        }
        let len = usize::try_from(u32::from_be_bytes([l0, l1, l2, l3]))
            .map_err(|_err| proto_err("grpc length overflow"))?;
        if len != msg.len() {
            return Err(proto_err(
                "kms response must carry exactly one grpc message",
            ));
        }
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        out.extend_from_slice(msg);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn grpc_errors_never_carry_remote_text_and_padding_is_checked() {
        for code in [1, 2, 3, 4, 5, 7, 12, 13, 14, 16, 99] {
            let e = grpc_error(code);
            assert!(e.detail().starts_with("kms plugin"), "{e}");
        }
        assert_eq!(grpc_error(4).kind(), KmsErrorKind::Timeout);
        assert_eq!(grpc_error(5).kind(), KmsErrorKind::UnknownKeyId);
        assert_eq!(unpad(F_PADDED, &[2, 9, 0, 0]).unwrap(), &[9]);
        assert!(unpad(F_PADDED, &[4, 9, 0, 0]).is_err());
        assert!(unpad(F_PADDED, &[]).is_err());
        assert_eq!(unpad(0, &[1, 2]).unwrap(), &[1, 2]);
        let h = frame_header(16_384, T_DATA, F_END_STREAM, 1);
        assert_eq!(h, [0, 0x40, 0, 0, 1, 0, 0, 0, 1]);
    }

    /// P2.10: secret-bearing buffers grow by moving into a fresh exact-capacity
    /// zeroizing allocation, never by an in-place `Vec` reallocation.
    #[test]
    fn zeroizing_buffers_grow_to_exact_capacity() {
        let mut buf = Zeroizing::new(Vec::with_capacity(4));
        buf.extend_from_slice(&[1, 2, 3, 4]);
        reserve_zeroizing(&mut buf, 4);
        assert_eq!(buf.capacity(), 4, "no growth when it already fits");
        reserve_zeroizing(&mut buf, 37);
        assert_eq!(buf.capacity(), 37);
        assert_eq!(buf.as_slice(), &[1, 2, 3, 4]);
    }

    #[test]
    fn request_header_block_decodes() {
        let block = request_headers(
            KmsMethod::Encrypt.grpc_path(),
            "localhost",
            Duration::from_millis(2500),
        );
        let mut fields = Vec::new();
        hpack::Decoder::new()
            .decode(&block, MAX_HEADER_LIST, |n, v| {
                fields.push((n.to_vec(), v.to_vec()));
                Ok(())
            })
            .unwrap();
        let get = |n: &[u8]| {
            fields
                .iter()
                .find(|(k, _)| k == n)
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        assert_eq!(get(b":method"), b"POST");
        assert_eq!(get(b":path"), b"/v2.KeyManagementService/Encrypt");
        assert_eq!(get(b"content-type"), b"application/grpc");
        assert_eq!(get(b"te"), b"trailers");
        assert_eq!(get(b"grpc-timeout"), b"2500m");
    }

    /// Starts a call on our end of a socket pair whose plugin end already wrote
    /// `reply` and closed, so our first write deterministically gets `EPIPE`.
    fn start_against_closed_peer(reply: &[u8]) -> KmsError {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        theirs.write_all(reply).unwrap();
        drop(theirs);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut conn = Conn::new(ours, deadline, 4096);
        let started = Instant::now();
        let e = conn.start(KmsMethod::Encrypt, "localhost").unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(2), "bounded drain");
        e
    }

    /// F-193: an HTTP/1.1 peer that answers and closes before our write is a protocol
    /// error, exactly as when our write lands first and we parse its reply.
    #[test]
    fn a_reply_received_before_the_close_classifies_a_failed_write() {
        let e = start_against_closed_peer(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n");
        assert_eq!(e.kind(), KmsErrorKind::ProtocolError, "{e}");

        // Nothing received: the plugin just went away.
        let e = start_against_closed_peer(b"");
        assert_eq!(e.kind(), KmsErrorKind::ProviderUnavailable, "{e}");

        // A real HTTP/2 peer that sent SETTINGS (acks are skipped, no recursion) and
        // GOAWAY before closing stays unavailable, never a protocol error.
        let mut h2 = Vec::new();
        push_frame(&mut h2, T_SETTINGS, 0, 0, &[]);
        push_frame(&mut h2, T_GOAWAY, 0, 0, &[0; 8]);
        let e = start_against_closed_peer(&h2);
        assert_eq!(e.kind(), KmsErrorKind::ProviderUnavailable, "{e}");
    }
}
