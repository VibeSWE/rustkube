//! Unary and server-streaming gRPC over HTTP/2 on a Unix domain socket, on
//! bare `hyper` 1.x.
//!
//! * One lazily-dialled, multiplexed HTTP/2 connection per [`UdsChannel`];
//!   it is re-dialled transparently after the peer closes it (driver restart).
//! * Length-prefixed message framing (`flag:u8 | len:u32be | message`),
//!   `te: trailers`, `grpc-timeout`, and both trailers-only and
//!   headers/data/trailers responses.
//! * Per-call deadline: the whole exchange (dial, handshake, request,
//!   response body) is bounded by `timeout`, surfacing `DEADLINE_EXCEEDED`.
//! * Cancellation releases the async dial lock or resets only the call's
//!   HTTP/2 stream. Established calls never hold the cache lock across awaits.
//! * Server streaming ([`UdsChannel::server_streaming`], e.g. the device
//!   plugin `ListAndWatch`): only opening the stream is bounded; messages
//!   are decoded as their frames arrive (a message may span several DATA
//!   frames and one DATA frame may carry several messages) and the final
//!   status comes from the trailers. Dropping the [`Streaming`] resets the
//!   HTTP/2 stream, which the server sees as a cancelled call.

use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderMap, HeaderValue, Method, Request};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::UnixStream;

use crate::proto::Message;
use crate::status::{Code, Status, decode_grpc_message};

/// Largest response message accepted (gRPC default receive limit, 4 MiB).
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Largest message a gRPC frame can describe (`len` is a `u32`).
pub const MAX_MESSAGE_SIZE: u32 = u32::MAX;

#[cold]
#[inline(never)]
fn too_large_to_send(len: usize, max: usize) -> Status {
    Status::new(
        Code::ResourceExhausted,
        format!("trying to send message larger than max ({len} vs. {max})"),
    )
}

#[cold]
#[inline(never)]
fn too_large_to_receive(len: usize) -> Status {
    Status::new(
        Code::ResourceExhausted,
        format!("received message larger than max ({len} vs. {MAX_RESPONSE_BYTES})"),
    )
}

/// Encodes a gRPC length-prefixed (uncompressed) message frame.
///
/// # Errors
/// `RESOURCE_EXHAUSTED` when `message` exceeds [`MAX_MESSAGE_SIZE`] (the
/// length is checked *before* framing, never silently truncated).
pub fn encode_frame(message: &[u8]) -> Result<Bytes, Status> {
    let len = u32::try_from(message.len()).map_err(|_overflow| {
        too_large_to_send(
            message.len(),
            usize::try_from(MAX_MESSAGE_SIZE).unwrap_or(usize::MAX),
        )
    })?;
    let mut out = Vec::with_capacity(5 + message.len());
    out.push(0);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(message);
    Ok(Bytes::from(out))
}

/// [`encode_frame`] with a tighter send limit (`max_send_message_size`).
///
/// # Errors
/// `RESOURCE_EXHAUSTED` when `message` is longer than `max`.
pub fn encode_frame_with_limit(message: &[u8], max: usize) -> Result<Bytes, Status> {
    if message.len() > max {
        return Err(too_large_to_send(message.len(), max));
    }
    encode_frame(message)
}

/// Decodes exactly one uncompressed message frame from a unary body.
///
/// # Errors
/// `INTERNAL` for truncated/compressed frames, `UNIMPLEMENTED`-style trailing
/// data is rejected as `INTERNAL` too (unary calls carry exactly one message);
/// `RESOURCE_EXHAUSTED` for a frame longer than [`MAX_RESPONSE_BYTES`].
pub fn decode_unary_frame(mut body: Bytes) -> Result<Bytes, Status> {
    if body.len() < 5 {
        return Err(Status::new(Code::Internal, "truncated gRPC message frame"));
    }
    let flag = body.get_u8();
    if flag != 0 {
        return Err(Status::new(
            Code::Internal,
            "compressed gRPC message received without negotiated grpc-encoding",
        ));
    }
    let len = usize::try_from(body.get_u32()).unwrap_or(usize::MAX);
    if len > MAX_RESPONSE_BYTES {
        return Err(too_large_to_receive(len));
    }
    if body.len() < len {
        return Err(Status::new(
            Code::Internal,
            "truncated gRPC message payload",
        ));
    }
    let msg = body.split_to(len);
    if !body.is_empty() {
        return Err(Status::new(
            Code::Internal,
            "unary response carried more than one message",
        ));
    }
    Ok(msg)
}

/// Formats a `grpc-timeout` header value (at most 8 digits).
#[must_use]
pub fn grpc_timeout_header(timeout: Duration) -> String {
    let ms = timeout.as_millis().max(1);
    if ms <= 99_999_999 {
        format!("{ms}m")
    } else {
        format!("{}S", timeout.as_secs().min(99_999_999))
    }
}

/// Parses a `grpc-timeout` header value.
#[must_use]
pub fn parse_grpc_timeout(v: &str) -> Option<Duration> {
    let (digits, unit) = v.split_at_checked(v.len().checked_sub(1)?)?;
    if digits.is_empty() || digits.len() > 8 {
        return None;
    }
    let n: u64 = digits.parse().ok()?;
    Some(match unit {
        "H" => Duration::from_secs(n.checked_mul(3600)?),
        "M" => Duration::from_secs(n.checked_mul(60)?),
        "S" => Duration::from_secs(n),
        "m" => Duration::from_millis(n),
        "u" => Duration::from_micros(n),
        "n" => Duration::from_nanos(n),
        _ => return None,
    })
}

/// Extracts a non-`OK` status from a header block, `Ok(true)` for `OK`,
/// `Ok(false)` when `grpc-status` is absent.
fn status_from_headers(headers: &HeaderMap) -> Result<bool, Status> {
    let Some(raw) = headers.get("grpc-status") else {
        return Ok(false);
    };
    let code = Code::from_header(raw.as_bytes());
    if code == Code::Ok {
        return Ok(true);
    }
    let message = headers
        .get("grpc-message")
        .map(|m| decode_grpc_message(m.as_bytes()))
        .unwrap_or_default();
    Err(Status::new(code, message))
}

/// Maximum Unix domain socket pathname length accepted by `std`/`mio`'s
/// `sockaddr_un.sun_path` (`UNIX_PATH_MAX - 1`, leaving one byte for the
/// trailing NUL). Longer host paths (common when a CSI pod binds a short
/// container mount such as `/registration/<driver>-reg.sock` backed by a deep
/// host `--data-dir`) fail `UnixStream::connect` with `EINVAL`.
#[cfg(target_os = "linux")]
const MAX_DIRECT_SUN_PATH_BYTES: usize = 107;

/// Connects to a Unix domain socket at `path`.
///
/// On Linux, when `path` exceeds `sockaddr_un`'s `sun_path` limit, pins the
/// target inode with `O_PATH | O_CLOEXEC` (following symlinks like `connect(2)`)
/// and connects through `/proc/self/fd/<fd>`.
async fn connect_uds(path: &Path) -> std::io::Result<UnixStream> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt as _;
        if path.as_os_str().as_bytes().len() > MAX_DIRECT_SUN_PATH_BYTES {
            return connect_uds_via_proc_fd(path).await;
        }
    }
    UnixStream::connect(path).await
}

#[cfg(target_os = "linux")]
async fn connect_uds_via_proc_fd(path: &Path) -> std::io::Result<UnixStream> {
    use std::os::fd::AsRawFd as _;

    use rustix::fs::{Mode, OFlags};

    let open_path = path.to_path_buf();
    let pinned = tokio::task::spawn_blocking(move || {
        rustix::fs::open(&open_path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())
            .map_err(std::io::Error::from)
    })
    .await
    .map_err(std::io::Error::other)??;
    let proc_path = format!("/proc/self/fd/{}", pinned.as_raw_fd());
    let stream = UnixStream::connect(&proc_path).await;
    // Keep `pinned` open until `connect(2)` has resolved `/proc/self/fd/<fd>`.
    drop(pinned);
    stream
}

type Sender = SendRequest<Full<Bytes>>;

/// A lazily connected HTTP/2 gRPC channel to one Unix domain socket.
#[derive(Debug)]
pub struct UdsChannel {
    path: PathBuf,
    sender: Mutex<Option<Arc<Sender>>>,
    dial: tokio::sync::Semaphore,
}

impl UdsChannel {
    /// A channel to `path`; nothing is dialled until the first call.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Arc<Self> {
        Arc::new(Self {
            path: path.into(),
            sender: Mutex::new(None),
            dial: tokio::sync::Semaphore::new(1),
        })
    }

    /// Socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn cached(&self) -> Option<Arc<Sender>> {
        let guard = self.sender.lock().unwrap_or_else(PoisonError::into_inner);
        guard.as_ref().filter(|s| !s.is_closed()).cloned()
    }

    fn invalidate(&self, failed: &Arc<Sender>) {
        // A late error on an old connection must not evict its replacement.
        let mut guard = self.sender.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.as_ref().is_some_and(|s| Arc::ptr_eq(s, failed)) {
            *guard = None;
        }
    }

    async fn sender(&self) -> Result<Arc<Sender>, Status> {
        if let Some(s) = self.cached() {
            return Ok(s);
        }
        // Serialize only cold dials. Cancellation releases the permit for the next waiter.
        let Ok(permit) = self.dial.acquire().await else {
            return Err(Status::new(Code::Unavailable, "UDS channel closed"));
        };
        if let Some(s) = self.cached() {
            return Ok(s);
        }
        let stream = match connect_uds(&self.path).await {
            Ok(stream) => stream,
            Err(e) => {
                drop(permit);
                return Err(Status::new(
                    Code::Unavailable,
                    format!("dial unix {}: {e}", self.path.display()),
                ));
            }
        };
        let (sender, conn) = match hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .initial_stream_window_size(1024 * 1024)
            .initial_connection_window_size(2 * 1024 * 1024)
            .handshake(TokioIo::new(stream))
            .await
        {
            Ok(pair) => pair,
            Err(e) => {
                drop(permit);
                return Err(Status::new(
                    Code::Unavailable,
                    format!("HTTP/2 handshake with {}: {e}", self.path.display()),
                ));
            }
        };
        // The connection task ends when the peer goes away; `is_closed()`
        // then forces a re-dial on the next call.
        // Connection-level errors surface to the in-flight calls themselves.
        drop(tokio::spawn(async move {
            let _outcome = conn.await;
        }));
        let sender = Arc::new(sender);
        *self.sender.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&sender));
        drop(permit);
        Ok(sender)
    }

    /// Performs one unary call of `method` (`/pkg.Service/Method`) bounded by
    /// `timeout`.
    ///
    /// # Errors
    /// The server's non-`OK` status, `DEADLINE_EXCEEDED` on timeout,
    /// `UNAVAILABLE` on dial/transport failures, `INTERNAL` on protocol
    /// violations or undecodable responses.
    pub async fn unary<Req: Message, Resp: Message>(
        &self,
        method: &str,
        request: &Req,
        timeout: Duration,
    ) -> Result<Resp, Status> {
        let body = encode_frame(&request.encode_to_vec())?;
        match tokio::time::timeout(timeout, self.unary_raw(method, body, timeout)).await {
            Ok(Ok(bytes)) => Resp::decode(&bytes)
                .map_err(|e| Status::new(Code::Internal, format!("decode {method} response: {e}"))),
            Ok(Err(status)) => Err(status),
            Err(_elapsed) => Err(Status::new(
                Code::DeadlineExceeded,
                format!("{method}: context deadline exceeded after {timeout:?}"),
            )),
        }
    }

    /// Opens a server-streaming call of `method`: the request is sent and
    /// the response headers are awaited within `open_timeout`; the stream
    /// itself has no deadline (no `grpc-timeout` is sent).
    ///
    /// # Errors
    /// As [`unary`](Self::unary) for the opening exchange: a trailers-only
    /// error response is the server's status.
    pub async fn server_streaming<Req: Message, Resp: Message>(
        &self,
        method: &str,
        request: &Req,
        open_timeout: Duration,
    ) -> Result<Streaming<Resp>, Status> {
        let body = encode_frame(&request.encode_to_vec())?;
        match tokio::time::timeout(open_timeout, self.send(method, body, None)).await {
            Ok(Ok((headers_ok, incoming))) => Ok(Streaming {
                method: method.to_owned(),
                body: incoming,
                frames: FrameDecoder::default(),
                // A trailers-only `OK` is an empty stream.
                outcome: headers_ok.then_some(Ok(())),
                _message: PhantomData,
            }),
            Ok(Err(status)) => Err(status),
            Err(_elapsed) => Err(Status::new(
                Code::DeadlineExceeded,
                format!("{method}: opening the stream exceeded {open_timeout:?}"),
            )),
        }
    }

    async fn unary_raw(
        &self,
        method: &str,
        body: Bytes,
        timeout: Duration,
    ) -> Result<Bytes, Status> {
        let (headers_ok, incoming) = self.send(method, body, Some(timeout)).await?;
        let collected = Limited::new(incoming, MAX_RESPONSE_BYTES + 5)
            .collect()
            .await
            .map_err(|e| {
                // A body over the receive limit is the peer's fault, not a
                // transport failure: surface it like grpc-go does.
                if e.downcast_ref::<http_body_util::LengthLimitError>()
                    .is_some()
                {
                    too_large_to_receive(MAX_RESPONSE_BYTES + 1)
                } else {
                    Status::new(Code::Unavailable, format!("{method}: read response: {e}"))
                }
            })?;
        let trailers_ok = match collected.trailers() {
            Some(t) => status_from_headers(t)?,
            None => false,
        };
        if !headers_ok && !trailers_ok {
            return Err(Status::new(
                Code::Internal,
                format!("{method}: server closed the stream without sending trailers"),
            ));
        }
        decode_unary_frame(collected.to_bytes())
    }

    /// Sends one request and checks the response headers: `Ok(true)` when
    /// they already carry `grpc-status: 0` (trailers-only), plus the body.
    async fn send(
        &self,
        method: &str,
        body: Bytes,
        timeout: Option<Duration>,
    ) -> Result<(bool, Incoming), Status> {
        let mut connection = self.sender().await?;
        let mut sender = connection.as_ref().clone();
        if sender.ready().await.is_err() {
            // Stale connection (peer restarted between calls): re-dial once.
            self.invalidate(&connection);
            connection = self.sender().await?;
            sender = connection.as_ref().clone();
            sender.ready().await.map_err(|e| {
                self.invalidate(&connection);
                Status::new(Code::Unavailable, format!("connection not ready: {e}"))
            })?;
        }
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(format!("http://localhost{method}"))
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .header(http::header::TE, "trailers")
            .header(
                http::header::USER_AGENT,
                "rk-csi-node/0.0.1 grpc-rust-hyper",
            );
        if let Some(timeout) = timeout {
            request = request.header(
                "grpc-timeout",
                HeaderValue::from_str(&grpc_timeout_header(timeout))
                    .unwrap_or_else(|_| HeaderValue::from_static("1S")),
            );
        }
        let request = request
            .body(Full::new(body))
            .map_err(|e| Status::new(Code::Internal, format!("build request: {e}")))?;
        let response = sender.send_request(request).await.map_err(|e| {
            self.invalidate(&connection);
            Status::new(Code::Unavailable, format!("{method}: transport error: {e}"))
        })?;
        let (parts, incoming) = response.into_parts();
        // Trailers-only responses (errors) put grpc-status in the headers.
        let headers_ok = status_from_headers(&parts.headers)?;
        if parts.status != http::StatusCode::OK {
            return Err(Status::new(
                Code::from_http_status(parts.status.as_u16()),
                format!("{method}: unexpected HTTP status {}", parts.status),
            ));
        }
        Ok((headers_ok, incoming))
    }
}

/// Incremental decoder of length-prefixed message frames for a streamed
/// body.
#[derive(Debug, Default)]
pub(crate) struct FrameDecoder {
    buf: BytesMut,
}

impl FrameDecoder {
    /// Appends received body bytes.
    pub(crate) fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Bytes of an incomplete frame still buffered.
    pub(crate) fn pending(&self) -> usize {
        self.buf.len()
    }

    /// The next complete message, `None` until one is fully buffered.
    ///
    /// # Errors
    /// `INTERNAL` for a compressed frame, `RESOURCE_EXHAUSTED` for one
    /// longer than [`MAX_RESPONSE_BYTES`] (checked from the header, before
    /// buffering the payload).
    pub(crate) fn next_message(&mut self) -> Result<Option<Bytes>, Status> {
        let (Some(&flag), Some(len)) = (self.buf.first(), self.buf.get(1..5)) else {
            return Ok(None);
        };
        if flag != 0 {
            return Err(Status::new(
                Code::Internal,
                "compressed gRPC message received without negotiated grpc-encoding",
            ));
        }
        let mut be = [0_u8; 4];
        be.copy_from_slice(len);
        let len = usize::try_from(u32::from_be_bytes(be)).unwrap_or(usize::MAX);
        if len > MAX_RESPONSE_BYTES {
            return Err(too_large_to_receive(len));
        }
        if self.buf.len() < len.saturating_add(5) {
            return Ok(None);
        }
        self.buf.advance(5);
        Ok(Some(self.buf.split_to(len).freeze()))
    }
}

/// An open server-streaming call ([`UdsChannel::server_streaming`]).
#[derive(Debug)]
pub struct Streaming<M> {
    method: String,
    body: Incoming,
    frames: FrameDecoder,
    /// The final status once the stream ended (repeated by later calls).
    outcome: Option<Result<(), Status>>,
    _message: PhantomData<fn() -> M>,
}

impl<M: Message> Streaming<M> {
    /// The next message; `Ok(None)` once the server ended the stream with
    /// `OK`.
    ///
    /// # Errors
    /// The server's final non-`OK` status, `UNAVAILABLE` when the
    /// connection broke (e.g. the plugin process died), `INTERNAL` for
    /// undecodable messages or a stream closed without trailers or inside
    /// a message. Every call after the end repeats the final outcome.
    pub async fn message(&mut self) -> Result<Option<M>, Status> {
        loop {
            if let Some(outcome) = &self.outcome {
                return outcome.clone().map(|()| None);
            }
            match self.frames.next_message() {
                Ok(Some(msg)) => match M::decode(&msg) {
                    Ok(m) => return Ok(Some(m)),
                    Err(e) => {
                        let status = Status::new(
                            Code::Internal,
                            format!("decode {} message: {e}", self.method),
                        );
                        return Err(self.end(status));
                    }
                },
                Ok(None) => {}
                Err(status) => return Err(self.end(status)),
            }
            let ended = match self.body.frame().await {
                None => Err(Status::new(
                    Code::Internal,
                    format!(
                        "{}: server closed the stream without sending trailers",
                        self.method
                    ),
                )),
                Some(Err(e)) => Err(Status::new(
                    Code::Unavailable,
                    format!("{}: stream broken: {e}", self.method),
                )),
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => {
                        self.frames.push(&data);
                        continue;
                    }
                    Err(frame) => match frame.into_trailers() {
                        Ok(trailers) => self.finish(&trailers),
                        // Unknown frame kinds carry nothing for gRPC.
                        Err(_other) => continue,
                    },
                },
            };
            match ended {
                Ok(()) => self.outcome = Some(Ok(())),
                Err(status) => return Err(self.end(status)),
            }
        }
    }

    /// The final status from the trailers.
    fn finish(&self, trailers: &HeaderMap) -> Result<(), Status> {
        if status_from_headers(trailers)? {
            if self.frames.pending() != 0 {
                return Err(Status::new(
                    Code::Internal,
                    format!("{}: stream ended inside a message", self.method),
                ));
            }
            Ok(())
        } else {
            Err(Status::new(
                Code::Internal,
                format!("{}: trailers without grpc-status", self.method),
            ))
        }
    }

    fn end(&mut self, status: Status) -> Status {
        self.outcome = Some(Err(status.clone()));
        status
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn concurrent_senders_share_one_dial_and_reconnect() {
        let dir = tempfile::tempdir().unwrap();
        let channel = UdsChannel::new(dir.path().join("csi.sock"));
        let listener = std::os::unix::net::UnixListener::bind(channel.path()).unwrap();
        listener.set_nonblocking(true).unwrap();
        let connect = || async {
            // The client writes the HTTP/2 preface without waiting for peer SETTINGS.
            let (a, b, c) = tokio::try_join!(
                Box::pin(channel.sender()),
                Box::pin(channel.sender()),
                Box::pin(channel.sender()),
            )
            .unwrap();
            assert!(Arc::ptr_eq(&a, &b) && Arc::ptr_eq(&a, &c));
            let (peer, _) = listener.accept().unwrap();
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            (a, peer)
        };
        let (old, _first_peer) = connect().await;
        channel.invalidate(&old);
        let (new, _second_peer) = connect().await;
        channel.invalidate(&old);
        assert!(Arc::ptr_eq(&new, &channel.sender().await.unwrap()));
    }

    #[test]
    fn frame_roundtrip_and_rejections() {
        let f = encode_frame(b"abc").unwrap();
        assert_eq!(&f[..], &[0, 0, 0, 0, 3, b'a', b'b', b'c']);
        assert_eq!(&decode_unary_frame(f).unwrap()[..], b"abc");
        assert_eq!(
            decode_unary_frame(Bytes::from_static(&[0, 0, 0]))
                .unwrap_err()
                .code(),
            Code::Internal
        );
        assert!(decode_unary_frame(Bytes::from_static(&[1, 0, 0, 0, 0])).is_err());
        assert!(decode_unary_frame(Bytes::from_static(&[0, 0, 0, 0, 2, 1])).is_err());
        assert!(decode_unary_frame(Bytes::from_static(&[0, 0, 0, 0, 0, 9])).is_err());
    }

    #[test]
    fn oversize_frames_are_resource_exhausted() {
        // Outbound: checked before framing, never truncated.
        assert_eq!(
            encode_frame_with_limit(b"abcd", 3).unwrap_err().code(),
            Code::ResourceExhausted
        );
        assert_eq!(
            &encode_frame_with_limit(b"abc", 3).unwrap()[..],
            &[0, 0, 0, 0, 3, b'a', b'b', b'c']
        );
        // Inbound: a frame declaring more than the receive limit.
        let too_big = u32::try_from(MAX_RESPONSE_BYTES + 1).unwrap().to_be_bytes();
        let frame = Bytes::from(vec![0, too_big[0], too_big[1], too_big[2], too_big[3]]);
        assert_eq!(
            decode_unary_frame(frame).unwrap_err().code(),
            Code::ResourceExhausted
        );
    }

    #[test]
    fn frame_decoder_handles_split_and_coalesced_frames() {
        let a = encode_frame(b"first").unwrap();
        let b = encode_frame(b"").unwrap();
        let c = encode_frame(b"third!").unwrap();
        let mut all = Vec::new();
        for f in [&a, &b, &c] {
            all.extend_from_slice(f);
        }
        // Every split point, including inside the 5-byte header.
        for cut in 0..=all.len() {
            let (x, y) = all.split_at(cut);
            let mut d = FrameDecoder::default();
            let mut got: Vec<Bytes> = Vec::new();
            for part in [x, y] {
                d.push(part);
                while let Some(m) = d.next_message().unwrap() {
                    got.push(m);
                }
            }
            assert_eq!(got, vec![&b"first"[..], b"", b"third!"], "cut {cut}");
            assert_eq!(d.pending(), 0);
        }
        // Compressed and oversized frames fail from the header alone.
        let mut d = FrameDecoder::default();
        d.push(&[1, 0, 0, 0, 1]);
        assert_eq!(d.next_message().unwrap_err().code(), Code::Internal);
        let mut d = FrameDecoder::default();
        let too_big = u32::try_from(MAX_RESPONSE_BYTES + 1).unwrap().to_be_bytes();
        d.push(&[0]);
        d.push(&too_big);
        assert_eq!(
            d.next_message().unwrap_err().code(),
            Code::ResourceExhausted
        );
    }

    #[test]
    fn timeout_header_roundtrip() {
        for d in [
            Duration::from_millis(1),
            Duration::from_secs(30),
            Duration::from_secs(10 * 86_400 * 365),
        ] {
            let h = grpc_timeout_header(d);
            assert!(h.len() <= 9, "{h}");
            let back = parse_grpc_timeout(&h).unwrap();
            assert!(back <= d.max(Duration::from_millis(1)));
        }
        assert_eq!(parse_grpc_timeout("2H"), Some(Duration::from_secs(7200)));
        assert_eq!(parse_grpc_timeout("123456789m"), None);
        assert_eq!(parse_grpc_timeout("m"), None);
        assert_eq!(parse_grpc_timeout(""), None);
    }

    #[test]
    fn header_status_extraction() {
        let mut h = HeaderMap::new();
        assert_eq!(status_from_headers(&h), Ok(false));
        h.insert("grpc-status", HeaderValue::from_static("0"));
        assert_eq!(status_from_headers(&h), Ok(true));
        h.insert("grpc-status", HeaderValue::from_static("9"));
        h.insert("grpc-message", HeaderValue::from_static("not%20staged"));
        let err = status_from_headers(&h).unwrap_err();
        assert_eq!(err.code(), Code::FailedPrecondition);
        assert_eq!(err.message(), "not staged");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn long_uds_path_connects_and_completes_csi_registration_handshake() {
        use crate::client::CsiNodeClient;
        use crate::mock::{MockCsiConfig, MockCsiDriver, MockRegistrar};
        use crate::{CsiPluginRegistry, PluginWatcher, PluginWatcherConfig};

        const T: Duration = Duration::from_secs(3);
        let tmp = tempfile::tempdir().unwrap();
        let deep = tmp
            .path()
            .join("var-lib-cluster-data-dir-segment-alpha")
            .join("server-data-kubelet-runtime-segment-beta");
        let reg_dir = deep.join("plugins_registry");
        let drv_dir = deep.join("plugins").join("csi-mock.example.com");
        std::fs::create_dir_all(&reg_dir).unwrap();
        std::fs::create_dir_all(&drv_dir).unwrap();

        // Bind via short symlinks (mirroring a CSI pod binding `/registration`
        // and `/csi` inside its mount namespace while kubelet dials the full
        // host path exceeding Linux's 108-byte `sun_path` limit).
        let short_reg = tmp.path().join("r");
        let short_drv = tmp.path().join("p");
        std::os::unix::fs::symlink(&reg_dir, &short_reg).unwrap();
        std::os::unix::fs::symlink(&drv_dir, &short_drv).unwrap();

        let csi_name = "csi-mock.example.com";
        let reg_file = "csi-mock-volume-e2e-driver-reg.sock";
        let long_csi_sock = drv_dir.join("csi.sock");
        let long_reg_sock = reg_dir.join(reg_file);
        assert!(
            long_csi_sock.as_os_str().len() > 120,
            "test setup needs >108B CSI socket path, got {} ({})",
            long_csi_sock.as_os_str().len(),
            long_csi_sock.display()
        );
        assert!(
            long_reg_sock.as_os_str().len() > 130,
            "test setup needs >108B reg socket path, got {} ({})",
            long_reg_sock.as_os_str().len(),
            long_reg_sock.display()
        );

        let mut cfg = MockCsiConfig::new(csi_name);
        cfg.node_id = "node-long-uds".into();
        let driver = MockCsiDriver::new(cfg);
        let _csi_srv = driver.serve(&short_drv.join("csi.sock")).unwrap();

        // Direct UDS gRPC dial on a >108-byte socket path.
        let info = CsiNodeClient::new(&long_csi_sock, T)
            .get_plugin_info()
            .await
            .unwrap_or_else(|e| panic!("direct long-UDS GetPluginInfo failed: {e}"));
        assert_eq!(info.name, csi_name);

        // Symlink at a >108-byte path pointing to the long CSI socket must
        // follow symlinks just like `connect(2)`.
        let long_sym = reg_dir.join("symlink-to-csi-endpoint.sock");
        std::os::unix::fs::symlink(&long_csi_sock, &long_sym).unwrap();
        assert!(long_sym.as_os_str().len() > 130);
        let sym_info = CsiNodeClient::new(&long_sym, T)
            .get_plugin_info()
            .await
            .unwrap_or_else(|e| panic!("long symlink UDS GetPluginInfo failed: {e}"));
        assert_eq!(sym_info.name, csi_name);
        std::fs::remove_file(&long_sym).unwrap();

        // Full PluginWatcher handshake when both `plugins_registry/<reg>.sock`
        // and the announced CSI endpoint exceed 108 bytes.
        let registrar = MockRegistrar::csi(csi_name, &long_csi_sock);
        let _reg_srv = registrar.serve(&short_reg.join(reg_file)).unwrap();

        let registry = CsiPluginRegistry::new();
        let mut wcfg = PluginWatcherConfig::new(&reg_dir);
        wcfg.rpc_timeout = Duration::from_secs(2);
        wcfg.dial_attempts = 2;
        wcfg.retry_initial_backoff = Duration::from_millis(20);
        wcfg.retry_max_backoff = Duration::from_millis(50);
        let watcher = PluginWatcher::new(wcfg, registry.clone());
        let mut events = watcher.subscribe();
        let handle = watcher.spawn();

        let status = registrar.wait_for_status(T).await;
        handle.shutdown().await;
        let status = status.unwrap_or_else(|| {
            let mut seen = Vec::new();
            while let Ok(ev) = events.try_recv() {
                seen.push(ev);
            }
            panic!("PluginWatcher never completed long-UDS handshake; events={seen:?}");
        });
        assert!(
            status.plugin_registered,
            "registration rejected: {}",
            status.error
        );
        let reg = registry
            .get(csi_name)
            .expect("driver registered in CsiPluginRegistry");
        assert_eq!(reg.endpoint, long_csi_sock);
        assert_eq!(reg.node_id, "node-long-uds");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn long_uds_path_exact_sun_len_boundary_and_errors() {
        use crate::client::CsiNodeClient;
        use crate::mock::{MockCsiConfig, MockCsiDriver};

        const T: Duration = Duration::from_secs(3);
        let tmp = tempfile::tempdir().unwrap();
        let base_overhead = tmp.path().as_os_str().len() + 1 + 1 + "s.sock".len();

        // Exercise exact lengths around Linux's 108-byte `sun_path` boundary:
        // 107 (direct connect), 108 (first length rejected by std/mio SUN_LEN),
        // 109, and 150.
        for target_len in [107_usize, 108, 109, 150] {
            let pad = target_len
                .checked_sub(base_overhead)
                .expect("tempdir path short enough for boundary length");
            let dir = tmp.path().join("d".repeat(pad));
            std::fs::create_dir_all(&dir).unwrap();
            let sock = dir.join("s.sock");
            assert_eq!(sock.as_os_str().len(), target_len);

            let short = tmp.path().join(format!("l{target_len}"));
            std::os::unix::fs::symlink(&dir, &short).unwrap();
            let driver = MockCsiDriver::new(MockCsiConfig::new("boundary.csi.test"));
            let _srv = driver.serve(&short.join("s.sock")).unwrap();

            let info = CsiNodeClient::new(&sock, T)
                .get_plugin_info()
                .await
                .unwrap_or_else(|e| panic!("len={target_len} dial failed: {e}"));
            assert_eq!(info.name, "boundary.csi.test");
        }

        // Missing path and non-socket regular file beyond 108 bytes must fail
        // cleanly with `UNAVAILABLE` and preserve the caller's socket path.
        let deep = tmp.path().join("x".repeat(60)).join("y".repeat(60));
        std::fs::create_dir_all(&deep).unwrap();
        let missing = deep.join("missing.sock");
        assert!(missing.as_os_str().len() > 130);
        let err = CsiNodeClient::new(&missing, T)
            .get_plugin_info()
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::Unavailable, "{err}");
        assert!(
            err.message().contains(&missing.display().to_string()),
            "error should report original path: {err}"
        );

        let regular = deep.join("not-a-socket.sock");
        std::fs::write(&regular, b"plain file").unwrap();
        let err = CsiNodeClient::new(&regular, T)
            .get_plugin_info()
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::Unavailable, "{err}");
    }
}
