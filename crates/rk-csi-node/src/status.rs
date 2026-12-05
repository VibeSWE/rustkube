//! gRPC status codes and the boxed [`Status`] error.

use std::fmt;

/// Canonical gRPC status code (`google.rpc.Code`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Code {
    /// `0`.
    Ok,
    /// `1`.
    Cancelled,
    /// `2`.
    Unknown,
    /// `3`.
    InvalidArgument,
    /// `4`.
    DeadlineExceeded,
    /// `5`.
    NotFound,
    /// `6`.
    AlreadyExists,
    /// `7`.
    PermissionDenied,
    /// `8`.
    ResourceExhausted,
    /// `9`.
    FailedPrecondition,
    /// `10`.
    Aborted,
    /// `11`.
    OutOfRange,
    /// `12`.
    Unimplemented,
    /// `13`.
    Internal,
    /// `14`.
    Unavailable,
    /// `15`.
    DataLoss,
    /// `16`.
    Unauthenticated,
}

impl Code {
    /// Every code in wire order.
    pub const ALL: [Self; 17] = [
        Self::Ok,
        Self::Cancelled,
        Self::Unknown,
        Self::InvalidArgument,
        Self::DeadlineExceeded,
        Self::NotFound,
        Self::AlreadyExists,
        Self::PermissionDenied,
        Self::ResourceExhausted,
        Self::FailedPrecondition,
        Self::Aborted,
        Self::OutOfRange,
        Self::Unimplemented,
        Self::Internal,
        Self::Unavailable,
        Self::DataLoss,
        Self::Unauthenticated,
    ];

    /// Wire value.
    #[must_use]
    pub fn as_i32(self) -> i32 {
        match self {
            Self::Ok => 0,
            Self::Cancelled => 1,
            Self::Unknown => 2,
            Self::InvalidArgument => 3,
            Self::DeadlineExceeded => 4,
            Self::NotFound => 5,
            Self::AlreadyExists => 6,
            Self::PermissionDenied => 7,
            Self::ResourceExhausted => 8,
            Self::FailedPrecondition => 9,
            Self::Aborted => 10,
            Self::OutOfRange => 11,
            Self::Unimplemented => 12,
            Self::Internal => 13,
            Self::Unavailable => 14,
            Self::DataLoss => 15,
            Self::Unauthenticated => 16,
        }
    }

    /// Decodes a wire value; out-of-range values map to `Unknown` per the
    /// gRPC spec.
    #[must_use]
    pub fn from_i32(v: i32) -> Self {
        usize::try_from(v)
            .ok()
            .and_then(|i| Self::ALL.get(i).copied())
            .unwrap_or(Self::Unknown)
    }

    /// Parses a `grpc-status` header value.
    #[must_use]
    pub fn from_header(v: &[u8]) -> Self {
        std::str::from_utf8(v)
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .map_or(Self::Unknown, Self::from_i32)
    }

    /// Upstream constant name (`FAILED_PRECONDITION`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Cancelled => "CANCELLED",
            Self::Unknown => "UNKNOWN",
            Self::InvalidArgument => "INVALID_ARGUMENT",
            Self::DeadlineExceeded => "DEADLINE_EXCEEDED",
            Self::NotFound => "NOT_FOUND",
            Self::AlreadyExists => "ALREADY_EXISTS",
            Self::PermissionDenied => "PERMISSION_DENIED",
            Self::ResourceExhausted => "RESOURCE_EXHAUSTED",
            Self::FailedPrecondition => "FAILED_PRECONDITION",
            Self::Aborted => "ABORTED",
            Self::OutOfRange => "OUT_OF_RANGE",
            Self::Unimplemented => "UNIMPLEMENTED",
            Self::Internal => "INTERNAL",
            Self::Unavailable => "UNAVAILABLE",
            Self::DataLoss => "DATA_LOSS",
            Self::Unauthenticated => "UNAUTHENTICATED",
        }
    }

    /// gRPC HTTP/2 mapping for responses that never produced a `grpc-status`
    /// (`doc/http-grpc-status-mapping.md`).
    #[must_use]
    pub fn from_http_status(status: u16) -> Self {
        match status {
            400 => Self::Internal,
            401 => Self::Unauthenticated,
            403 => Self::PermissionDenied,
            404 => Self::Unimplemented,
            429 | 502 | 503 | 504 => Self::Unavailable,
            _ => Self::Unknown,
        }
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StatusInner {
    code: Code,
    message: String,
}

/// A non-`OK` gRPC result. Boxed so `Result<T, Status>` stays one pointer
/// wide on the error path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status(Box<StatusInner>);

const _: () = assert!(core::mem::size_of::<Status>() <= 24);

impl Status {
    /// A status with `code` and `message`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        Self(Box::new(StatusInner {
            code,
            message: message.into(),
        }))
    }

    /// Code.
    #[must_use]
    pub fn code(&self) -> Code {
        self.0.code
    }

    /// Human-readable message (`grpc-message`, percent-decoded).
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.message
    }

    /// Whether retrying the same idempotent CSI call may succeed and the
    /// outcome of the failed call is *uncertain* (the operation may have been
    /// applied): `DEADLINE_EXCEEDED`, `UNAVAILABLE`, `ABORTED`,
    /// `RESOURCE_EXHAUSTED`, `CANCELLED`, `UNKNOWN`, `INTERNAL`.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        matches!(
            self.code(),
            Code::DeadlineExceeded
                | Code::Unavailable
                | Code::Aborted
                | Code::ResourceExhausted
                | Code::Cancelled
                | Code::Unknown
                | Code::Internal
        )
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "rpc error: code = {} desc = {}",
            self.code(),
            self.message()
        )
    }
}

impl std::error::Error for Status {}

/// Percent-encodes a `grpc-message` value (gRPC spec: printable ASCII except
/// `%` passes through).
#[must_use]
pub fn encode_grpc_message(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    for &b in msg.as_bytes() {
        if (0x20..=0x7e).contains(&b) && b != b'%' {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(hex_digit(b >> 4));
            out.push(hex_digit(b & 0xf));
        }
    }
    out
}

fn hex_digit(n: u8) -> char {
    char::from(if n < 10 { b'0' + n } else { b'A' + n - 10 })
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decodes a `grpc-message` header (invalid escapes pass through
/// verbatim; invalid UTF-8 is replaced).
#[must_use]
pub fn decode_grpc_message(raw: &[u8]) -> String {
    let mut out = Vec::with_capacity(raw.len());
    let mut it = raw.iter().copied();
    while let Some(b) = it.next() {
        if b == b'%' {
            let mut ahead = it.clone();
            if let (Some(h), Some(l)) = (
                ahead.next().and_then(hex_val),
                ahead.next().and_then(hex_val),
            ) {
                out.push((h << 4) | l);
                it = ahead;
                continue;
            }
        }
        out.push(b);
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_roundtrip() {
        for c in Code::ALL {
            assert_eq!(Code::from_i32(c.as_i32()), c);
            assert_eq!(Code::from_header(c.as_i32().to_string().as_bytes()), c);
        }
        assert_eq!(Code::from_i32(99), Code::Unknown);
        assert_eq!(Code::from_header(b"x"), Code::Unknown);
        assert_eq!(Code::from_http_status(404), Code::Unimplemented);
        assert_eq!(Code::from_http_status(503), Code::Unavailable);
    }

    #[test]
    fn message_percent_codec() {
        let m = "volume 50% full: ✓\n";
        assert_eq!(decode_grpc_message(encode_grpc_message(m).as_bytes()), m);
        assert_eq!(decode_grpc_message(b"bad %zz escape %"), "bad %zz escape %");
    }

    #[test]
    fn transient_classification() {
        assert!(Status::new(Code::DeadlineExceeded, "").is_transient());
        assert!(!Status::new(Code::FailedPrecondition, "").is_transient());
        assert!(!Status::new(Code::NotFound, "").is_transient());
        assert_eq!(
            Status::new(Code::Aborted, "busy").to_string(),
            "rpc error: code = ABORTED desc = busy"
        );
    }
}
