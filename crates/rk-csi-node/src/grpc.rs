//! Unary gRPC over HTTP/2 on a Unix domain socket, on bare `hyper` 1.x.
//!
//! * One lazily-dialled, multiplexed HTTP/2 connection per [`UdsChannel`];
//!   it is re-dialled transparently after the peer closes it (driver restart).
//! * Length-prefixed message framing (`flag:u8 | len:u32be | message`),
//!   `te: trailers`, `grpc-timeout`, and both trailers-only and
//!   headers/data/trailers responses.
//! * Per-call deadline: the whole exchange (dial, handshake, request,
//!   response body) is bounded by `timeout`, surfacing `DEADLINE_EXCEEDED`.
//! * Cancellation safety: dropping a call future at any `.await` only resets
//!   its HTTP/2 stream; no lock is held across awaits, so the shared
//!   connection stays usable for concurrent and later calls.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::{Buf, Bytes};
use http::{HeaderMap, HeaderValue, Method, Request};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::UnixStream;

use crate::proto::Message;
use crate::status::{Code, Status, decode_grpc_message};

/// Largest response message accepted (gRPC default receive limit, 4 MiB).
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Encodes a gRPC length-prefixed (uncompressed) message frame.
#[must_use]
pub fn encode_frame(message: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(5 + message.len());
    out.push(0);
    // gRPC frames carry a u32 length; CSI messages are far below 4 GiB and
    // oversize ones are rejected by the peer's receive limit anyway.
    let len = u32::try_from(message.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(message);
    Bytes::from(out)
}

/// Decodes exactly one uncompressed message frame from a unary body.
///
/// # Errors
/// `INTERNAL` for truncated/compressed frames, `UNIMPLEMENTED`-style trailing
/// data is rejected as `INTERNAL` too (unary calls carry exactly one message).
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

type Sender = SendRequest<Full<Bytes>>;

/// A lazily connected HTTP/2 gRPC channel to one Unix domain socket.
#[derive(Debug)]
pub struct UdsChannel {
    path: PathBuf,
    sender: Mutex<Option<Sender>>,
}

impl UdsChannel {
    /// A channel to `path`; nothing is dialled until the first call.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Arc<Self> {
        Arc::new(Self {
            path: path.into(),
            sender: Mutex::new(None),
        })
    }

    /// Socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn cached(&self) -> Option<Sender> {
        let guard = self.sender.lock().unwrap_or_else(PoisonError::into_inner);
        guard.as_ref().filter(|s| !s.is_closed()).cloned()
    }

    fn invalidate(&self) {
        *self.sender.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    async fn sender(&self) -> Result<Sender, Status> {
        if let Some(s) = self.cached() {
            return Ok(s);
        }
        let stream = UnixStream::connect(&self.path).await.map_err(|e| {
            Status::new(
                Code::Unavailable,
                format!("dial unix {}: {e}", self.path.display()),
            )
        })?;
        let (sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .map_err(|e| {
                    Status::new(
                        Code::Unavailable,
                        format!("HTTP/2 handshake with {}: {e}", self.path.display()),
                    )
                })?;
        // The connection task ends when the peer goes away; `is_closed()`
        // then forces a re-dial on the next call.
        // Connection-level errors surface to the in-flight calls themselves.
        drop(tokio::spawn(async move {
            let _outcome = conn.await;
        }));
        *self.sender.lock().unwrap_or_else(PoisonError::into_inner) = Some(sender.clone());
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
        let body = encode_frame(&request.encode_to_vec());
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

    async fn unary_raw(
        &self,
        method: &str,
        body: Bytes,
        timeout: Duration,
    ) -> Result<Bytes, Status> {
        let mut sender = self.sender().await?;
        if sender.ready().await.is_err() {
            // Stale connection (peer restarted between calls): re-dial once.
            self.invalidate();
            sender = self.sender().await?;
            sender.ready().await.map_err(|e| {
                self.invalidate();
                Status::new(Code::Unavailable, format!("connection not ready: {e}"))
            })?;
        }
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("http://localhost{method}"))
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .header(http::header::TE, "trailers")
            .header(
                http::header::USER_AGENT,
                "rk-csi-node/0.0.1 grpc-rust-hyper",
            )
            .header(
                "grpc-timeout",
                HeaderValue::from_str(&grpc_timeout_header(timeout))
                    .unwrap_or_else(|_| HeaderValue::from_static("1S")),
            )
            .body(Full::new(body))
            .map_err(|e| Status::new(Code::Internal, format!("build request: {e}")))?;
        let response = sender.send_request(request).await.map_err(|e| {
            self.invalidate();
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
        let collected = Limited::new(incoming, MAX_RESPONSE_BYTES + 5)
            .collect()
            .await
            .map_err(|e| Status::new(Code::Unavailable, format!("{method}: read response: {e}")))?;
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_and_rejections() {
        let f = encode_frame(b"abc");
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
}
