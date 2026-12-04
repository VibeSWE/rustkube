//! Compact, cold-path [`ClientError`] wrapping [`rk_api_meta::Status`] and
//! transport/codec failure modes.
//!
//! [`ClientError`] is an 8-byte boxed pointer (`size_of::<ClientError>() <= 24`)
//! and every error constructor is `#[cold] #[inline(never)]` so happy paths stay
//! small and inlinable (ADR-016 / `AGENTS.md` §3).

use core::fmt;

use rk_api_meta::Status;
use rk_api_meta::status::reason;

/// Coarse failure classification for [`ClientError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum ClientErrorKind {
    /// Server returned a Kubernetes `meta/v1.Status` error.
    ApiStatus,
    /// Underlying transport error (HTTP/2, TLS, connection reset, loopback failure).
    Transport,
    /// Wire encoding/decoding failure or unsupported media type.
    Codec,
    /// Caller supplied an invalid argument (e.g. malformed path segment or options).
    InvalidArgument,
    /// Request timed out before completion.
    Timeout,
    /// Request was cancelled by the caller or runtime shutdown.
    Cancelled,
    /// Watch stream closed unexpectedly without an explicit API status.
    StreamClosed,
}

impl fmt::Display for ClientErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::ApiStatus => "api status",
            Self::Transport => "transport",
            Self::Codec => "codec",
            Self::InvalidArgument => "invalid argument",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::StreamClosed => "stream closed",
        };
        f.write_str(label)
    }
}

#[derive(Clone, Debug, PartialEq)]
struct ClientErrorInner {
    kind: ClientErrorKind,
    status: Option<Status>,
    message: String,
    retry_after_seconds: Option<u32>,
}

/// Compact client error (`<= 24 B`, single pointer on the stack).
///
/// Wraps either a server-returned [`rk_api_meta::Status`] or a local
/// transport/codec/validation failure.
#[derive(Clone, Debug, PartialEq)]
pub struct ClientError(Box<ClientErrorInner>);

const _: () = assert!(core::mem::size_of::<ClientError>() <= 24);
const _: () = assert!(core::mem::size_of::<ClientErrorKind>() == 1);

impl ClientError {
    /// Constructs a [`ClientError`] from a Kubernetes [`Status`] payload.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn from_status(status: Status) -> Self {
        let message = if !status.message.is_empty() {
            status.message.clone()
        } else if !status.reason.is_empty() {
            status.reason.clone()
        } else {
            format!("api error (HTTP {})", status.code)
        };
        Self(Box::new(ClientErrorInner {
            kind: ClientErrorKind::ApiStatus,
            status: Some(status),
            message,
            retry_after_seconds: None,
        }))
    }

    #[cold]
    #[inline(never)]
    fn build(kind: ClientErrorKind, message: String) -> Self {
        Self(Box::new(ClientErrorInner {
            kind,
            status: None,
            message,
            retry_after_seconds: None,
        }))
    }

    /// Transport failure (connection, HTTP/2 stream, TLS, or loopback dispatch error).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn transport(message: impl Into<String>) -> Self {
        Self::build(ClientErrorKind::Transport, message.into())
    }

    /// Wire serialization/deserialization or unsupported format error.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn codec(message: impl Into<String>) -> Self {
        Self::build(ClientErrorKind::Codec, message.into())
    }

    /// Invalid caller input (path traversal, empty name, malformed options, etc.).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::build(ClientErrorKind::InvalidArgument, message.into())
    }

    /// Request deadline exceeded.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn timeout(message: impl Into<String>) -> Self {
        Self::build(ClientErrorKind::Timeout, message.into())
    }

    /// Request cancelled by caller or shutdown.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn cancelled(message: impl Into<String>) -> Self {
        Self::build(ClientErrorKind::Cancelled, message.into())
    }

    /// Watch stream terminated unexpectedly.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn stream_closed(message: impl Into<String>) -> Self {
        Self::build(ClientErrorKind::StreamClosed, message.into())
    }

    /// Coarse error category.
    #[inline]
    #[must_use]
    pub fn kind(&self) -> ClientErrorKind {
        self.0.kind
    }

    /// Underlying Kubernetes [`Status`], when [`Self::kind`] is [`ClientErrorKind::ApiStatus`].
    #[inline]
    #[must_use]
    pub fn status(&self) -> Option<&Status> {
        self.0.status.as_ref()
    }

    /// Consumes this error and extracts the Kubernetes [`Status`], if present.
    #[inline]
    #[must_use]
    pub fn into_status(self) -> Option<Status> {
        self.0.status
    }

    /// HTTP status code carried by an API status error, if any.
    #[inline]
    #[must_use]
    pub fn status_code(&self) -> Option<i32> {
        self.0.status.as_ref().map(|s| s.code)
    }

    /// `metav1.StatusReason` string carried by an API status error, if non-empty.
    #[inline]
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.0
            .status
            .as_ref()
            .map(|s| s.reason.as_str())
            .filter(|r| !r.is_empty())
    }

    /// Human-readable error message.
    #[inline]
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.message
    }

    /// Attaches an out-of-band retry delay (for example from an HTTP
    /// `Retry-After` response header) without mutating any stored [`Status`].
    ///
    /// Preserves explicit `0` (such as `Retry-After: 0` or a past RFC 7231
    /// HTTP-date) as `Some(0)` so callers can distinguish an immediate-retry
    /// directive from an absent header (`None`) and avoid falling back to a
    /// larger `StatusDetails.retryAfterSeconds` body value.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn with_retry_after_seconds(mut self, seconds: u32) -> Self {
        self.0.retry_after_seconds = Some(seconds);
        self
    }

    /// `true` for `404 NotFound`.
    #[inline]
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        self.matches_status(404, reason::NOT_FOUND)
    }

    /// `true` for `409 Conflict` (excluding `409 AlreadyExists`).
    #[inline]
    #[must_use]
    pub fn is_conflict(&self) -> bool {
        self.matches_status(409, reason::CONFLICT)
    }

    /// `true` for `409 AlreadyExists`.
    #[inline]
    #[must_use]
    pub fn is_already_exists(&self) -> bool {
        self.status()
            .is_some_and(|s| s.reason == reason::ALREADY_EXISTS)
    }

    /// `true` for `410 Gone` or `410 Expired` (e.g. compacted watch `resourceVersion`).
    ///
    /// Matches upstream `k8s.io/apimachinery/pkg/api/errors`: when `Status.reason`
    /// is in the known upstream `StatusReason` set, classification is driven
    /// strictly by `reason`; HTTP `410` is only consulted as a fallback for empty,
    /// `"Unknown"`, or unrecognized/vendor-defined reasons.
    #[inline]
    #[must_use]
    pub fn is_gone(&self) -> bool {
        self.status().is_some_and(|s| {
            if is_known_status_reason(&s.reason) {
                s.reason == reason::GONE || s.reason == reason::EXPIRED
            } else {
                s.code == 410
            }
        })
    }

    /// `true` specifically for `410 Expired` (`StatusReasonExpired`).
    #[inline]
    #[must_use]
    pub fn is_resource_expired(&self) -> bool {
        self.status().is_some_and(|s| s.reason == reason::EXPIRED)
    }

    /// `true` for `401 Unauthorized`.
    #[inline]
    #[must_use]
    pub fn is_unauthorized(&self) -> bool {
        self.matches_status(401, reason::UNAUTHORIZED)
    }

    /// `true` for `403 Forbidden`.
    #[inline]
    #[must_use]
    pub fn is_forbidden(&self) -> bool {
        self.matches_status(403, reason::FORBIDDEN)
    }

    /// `true` for `400 BadRequest`.
    #[inline]
    #[must_use]
    pub fn is_bad_request(&self) -> bool {
        self.matches_status(400, reason::BAD_REQUEST)
    }

    /// `true` for `405 MethodNotAllowed`.
    #[inline]
    #[must_use]
    pub fn is_method_not_allowed(&self) -> bool {
        self.matches_status(405, reason::METHOD_NOT_ALLOWED)
    }

    /// `true` for `422 Invalid`.
    #[inline]
    #[must_use]
    pub fn is_invalid(&self) -> bool {
        self.matches_status(422, reason::INVALID)
    }

    /// `true` for `429 TooManyRequests`.
    ///
    /// Follows upstream `k8s.io/apimachinery/pkg/api/errors::IsTooManyRequests`,
    /// which treats HTTP `429` as `TooManyRequests` even when a proxy or server
    /// reports a different reason string.
    #[inline]
    #[must_use]
    pub fn is_too_many_requests(&self) -> bool {
        self.status()
            .is_some_and(|s| s.reason == reason::TOO_MANY_REQUESTS || s.code == 429)
    }

    /// `true` for `503 ServiceUnavailable`.
    #[inline]
    #[must_use]
    pub fn is_service_unavailable(&self) -> bool {
        self.matches_status(503, reason::SERVICE_UNAVAILABLE)
    }

    /// `true` for `500 InternalError`.
    #[inline]
    #[must_use]
    pub fn is_internal_error(&self) -> bool {
        self.matches_status(500, reason::INTERNAL_ERROR)
    }

    /// `true` specifically for `ServerTimeout` (`StatusReasonServerTimeout`).
    #[inline]
    #[must_use]
    pub fn is_server_timeout(&self) -> bool {
        self.status().is_some_and(|s| s.reason == "ServerTimeout")
    }

    /// `true` for client-side timeout or HTTP `504` / `Timeout` / `ServerTimeout`.
    #[inline]
    #[must_use]
    pub fn is_timeout(&self) -> bool {
        if self.0.kind == ClientErrorKind::Timeout {
            return true;
        }
        self.status().is_some_and(|s| {
            if is_known_status_reason(&s.reason) {
                s.reason == "Timeout" || s.reason == "ServerTimeout"
            } else {
                s.code == 504
            }
        })
    }

    /// `true` when retrying after backoff is generally appropriate:
    /// * transient transport, timeout, or unexpected watch-stream closure errors
    ///   ([`ClientErrorKind::Transport`], [`ClientErrorKind::Timeout`],
    ///   [`ClientErrorKind::StreamClosed`]);
    /// * `429 TooManyRequests`, `500 InternalError`, `503 ServiceUnavailable`,
    ///   and `504 Timeout` / `ServerTimeout`.
    ///
    /// `410 Expired` ([`Self::is_resource_expired`]) is intentionally **not**
    /// classified as retryable: replaying the same compacted `resourceVersion`
    /// cannot succeed, so callers must instead re-list / restart WatchList.
    #[inline]
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        matches!(
            self.0.kind,
            ClientErrorKind::Transport | ClientErrorKind::Timeout | ClientErrorKind::StreamClosed
        ) || self.is_too_many_requests()
            || self.is_internal_error()
            || self.is_service_unavailable()
            || self.is_timeout()
    }

    /// Server-suggested retry delay in seconds, if specified.
    ///
    /// Checks any transport-supplied header override (attached via
    /// [`Self::with_retry_after_seconds`], including explicit `Some(0)`) first,
    /// then falls back to positive `StatusDetails.retryAfterSeconds`.
    #[inline]
    #[must_use]
    pub fn retry_after_seconds(&self) -> Option<u32> {
        if let Some(secs) = self.0.retry_after_seconds {
            return Some(secs);
        }
        let secs = self.status()?.details.as_deref()?.retry_after_seconds;
        if secs > 0 {
            u32::try_from(secs).ok()
        } else {
            None
        }
    }

    #[inline]
    fn matches_status(&self, fallback_code: i32, expected_reason: &str) -> bool {
        self.status().is_some_and(|s| {
            if is_known_status_reason(&s.reason) {
                s.reason == expected_reason
            } else {
                s.code == fallback_code
            }
        })
    }
}

/// Returns `true` when `reason` is one of the canonical upstream Kubernetes
/// `metav1.StatusReason` values (`k8s.io/apimachinery/pkg/api/errors/errors.go`).
///
/// Unrecognized or vendor-defined reasons (as well as `""` and `"Unknown"`)
/// return `false` so [`ClientError`] falls back to the HTTP status code.
#[inline]
#[must_use]
pub fn is_known_status_reason(r: &str) -> bool {
    matches!(
        r,
        reason::UNAUTHORIZED
            | reason::FORBIDDEN
            | reason::NOT_FOUND
            | reason::ALREADY_EXISTS
            | reason::CONFLICT
            | reason::GONE
            | reason::INVALID
            | "ServerTimeout"
            | "StorageReadError"
            | "Timeout"
            | reason::TOO_MANY_REQUESTS
            | reason::BAD_REQUEST
            | reason::METHOD_NOT_ALLOWED
            | "NotAcceptable"
            | "RequestEntityTooLarge"
            | "UnsupportedMediaType"
            | reason::INTERNAL_ERROR
            | reason::EXPIRED
            | reason::SERVICE_UNAVAILABLE
    )
}

impl From<Status> for ClientError {
    #[cold]
    #[inline(never)]
    fn from(status: Status) -> Self {
        Self::from_status(status)
    }
}

impl From<rk_api_meta::Error> for ClientError {
    #[cold]
    #[inline(never)]
    fn from(err: rk_api_meta::Error) -> Self {
        Self::codec(err.to_string())
    }
}

impl From<rk_api_meta::SelectorError> for ClientError {
    #[cold]
    #[inline(never)]
    fn from(err: rk_api_meta::SelectorError) -> Self {
        Self::invalid_argument(err.to_string())
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(status) = self.status() {
            if status.reason.is_empty() {
                write!(f, "HTTP {}: {}", status.code, self.0.message)
            } else {
                write!(
                    f,
                    "HTTP {} ({}): {}",
                    status.code, status.reason, self.0.message
                )
            }
        } else {
            write!(f, "{}: {}", self.0.kind, self.0.message)
        }
    }
}

impl std::error::Error for ClientError {}
