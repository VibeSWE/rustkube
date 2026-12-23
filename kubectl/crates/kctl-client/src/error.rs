//! Cold boxed client error representation for `kctl-client`.
//!
//! Errors never embed bearer tokens, passwords, proxy credentials, or private key material.

use std::fmt;

use kctl_dyndoc::Error as DocError;
use kctl_kubeconfig::KubeconfigError;
use kctl_wire::{Status, WireError};

/// Broad category of a [`ClientError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum ClientErrorKind {
    /// Invalid client configuration (server URL, TLS material, exec auth, options).
    InvalidConfig,
    /// Malformed URL or path.
    InvalidUrl,
    /// A namespace or object name that cannot be one segment of a request path.
    InvalidPathSegment,
    /// TLS setup or handshake failure.
    Tls,
    /// TCP or proxy connection failure.
    Connect,
    /// Unsupported proxy scheme or proxy protocol response.
    UnsupportedProxy,
    /// Request or response operation timed out.
    Timeout,
    /// Response body exceeded the configured maximum byte cap.
    BodyTooLarge,
    /// Gzip response decompression failed.
    Gzip,
    /// Response decoding or wire format error.
    Decode,
    /// A `kctl-wire` codec failed.
    Wire,
    /// Kubeconfig resolution, proxy resolution, or exec plugin failure.
    Kubeconfig,
    /// HTTP transport failure from the hyper client.
    Http,
    /// HTTP 400 Bad Request.
    BadRequest,
    /// HTTP 401 Unauthorized.
    Unauthorized,
    /// HTTP 403 Forbidden.
    Forbidden,
    /// HTTP 404 Not Found.
    NotFound,
    /// HTTP 405 Method Not Allowed.
    MethodNotAllowed,
    /// HTTP 406 Not Acceptable.
    NotAcceptable,
    /// HTTP 409 Conflict.
    Conflict,
    /// HTTP 410 Gone (watch expired or resource removed).
    Gone,
    /// HTTP 412 Precondition Failed.
    PreconditionFailed,
    /// HTTP 422 Unprocessable Entity.
    Invalid,
    /// HTTP 429 Too Many Requests.
    TooManyRequests,
    /// HTTP 5xx server error.
    Server,
    /// Any other non-2xx HTTP status.
    HttpStatus,
    /// Streaming watch body ended with an incomplete frame.
    Truncated,
    /// Watch stream exceeded a frame size limit.
    FrameTooLarge,
    /// Blocking task join failure in bounded batch execution.
    Join,
}

impl ClientErrorKind {
    /// Returns the broad error category.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidConfig => "invalid client configuration",
            Self::InvalidUrl => "invalid URL",
            Self::InvalidPathSegment => "invalid path segment",
            Self::Tls => "TLS error",
            Self::Connect => "connection error",
            Self::UnsupportedProxy => "unsupported proxy",
            Self::Timeout => "timeout",
            Self::BodyTooLarge => "response body too large",
            Self::Gzip => "gzip decompression failed",
            Self::Decode => "decode error",
            Self::Wire => "wire codec error",
            Self::Kubeconfig => "kubeconfig error",
            Self::Http => "HTTP transport error",
            Self::BadRequest => "bad request",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not found",
            Self::MethodNotAllowed => "method not allowed",
            Self::NotAcceptable => "not acceptable",
            Self::Conflict => "conflict",
            Self::Gone => "gone",
            Self::PreconditionFailed => "precondition failed",
            Self::Invalid => "unprocessable entity",
            Self::TooManyRequests => "too many requests",
            Self::Server => "server error",
            Self::HttpStatus => "HTTP status error",
            Self::Truncated => "truncated stream",
            Self::FrameTooLarge => "frame too large",
            Self::Join => "task join error",
        }
    }
}

impl fmt::Display for ClientErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug)]
struct ClientErrorInner {
    kind: ClientErrorKind,
    detail: String,
    status_code: Option<u16>,
    reason: Option<String>,
    status: Option<Status>,
    retry_after_secs: Option<u64>,
}

/// Compact boxed client error (`<= 24 B`) preserving Kubernetes `Status` details.
///
/// For non-2xx API responses the error carries the HTTP status code, the parsed Kubernetes
/// [`Status`] object when present, and `Retry-After` / `retryAfterSeconds` advice.
#[derive(Debug)]
pub struct ClientError(Box<ClientErrorInner>);

const _: () = assert!(core::mem::size_of::<ClientError>() <= 24);

impl ClientError {
    /// Returns the broad error category.
    #[must_use]
    pub fn kind(&self) -> ClientErrorKind {
        self.0.kind
    }

    /// Returns a human-readable detail message without secret material.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }

    /// Returns the HTTP status code for API server error responses.
    #[must_use]
    pub fn status_code(&self) -> Option<u16> {
        self.0.status_code
    }

    /// Returns the parsed Kubernetes `Status` object for API server error responses.
    #[must_use]
    pub fn status(&self) -> Option<&Status> {
        self.0.status.as_ref()
    }

    /// Returns the Kubernetes `Status.reason` string when available.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.0.reason.as_deref()
    }

    /// Returns the retry delay advice in whole seconds when provided by the server.
    #[must_use]
    pub fn retry_after_secs(&self) -> Option<u64> {
        self.0.retry_after_secs
    }

    /// Returns `true` when this error represents HTTP 410 Gone or a `Status` with code 410.
    #[must_use]
    pub fn is_gone(&self) -> bool {
        self.0.kind == ClientErrorKind::Gone
            || self.0.status_code == Some(410)
            || self
                .0
                .status
                .as_ref()
                .is_some_and(|status| status.code == 410)
    }

    pub(crate) fn invalid_config(detail: impl Into<String>) -> Self {
        err_cold(ClientErrorKind::InvalidConfig, detail)
    }

    pub(crate) fn invalid_url(detail: impl Into<String>) -> Self {
        err_cold(ClientErrorKind::InvalidUrl, detail)
    }

    pub(crate) fn tls(detail: impl Into<String>) -> Self {
        err_cold(ClientErrorKind::Tls, detail)
    }

    pub(crate) fn connect(detail: impl Into<String>) -> Self {
        err_cold(ClientErrorKind::Connect, detail)
    }

    pub(crate) fn timeout(detail: impl Into<String>) -> Self {
        err_cold(ClientErrorKind::Timeout, detail)
    }

    pub(crate) fn decode(detail: impl Into<String>) -> Self {
        err_cold(ClientErrorKind::Decode, detail)
    }

    pub(crate) fn gzip(detail: impl Into<String>) -> Self {
        err_cold(ClientErrorKind::Gzip, detail)
    }

    pub(crate) fn body_too_large(limit: usize) -> Self {
        err_cold(
            ClientErrorKind::BodyTooLarge,
            format!("response body exceeds configured limit of {limit} bytes"),
        )
    }

    pub(crate) fn http_status(
        kind: ClientErrorKind,
        status_code: u16,
        status: Option<Status>,
        retry_after_secs: Option<u64>,
        detail: String,
    ) -> Self {
        let reason = status
            .as_ref()
            .map(|value| value.reason.clone())
            .filter(|value| !value.is_empty());
        ClientError(Box::new(ClientErrorInner {
            kind,
            detail,
            status_code: Some(status_code),
            reason,
            status,
            retry_after_secs,
        }))
    }

    pub(crate) fn redact(mut self, secrets: &[String]) -> Self {
        if !secrets.is_empty() {
            self.0.detail = redact_text(&self.0.detail, secrets);
            if let Some(status) = self.0.status.as_mut() {
                status.message = redact_text(&status.message, secrets);
                status.reason = redact_text(&status.reason, secrets);
            }
            if let Some(reason) = self.0.reason.as_mut() {
                *reason = redact_text(reason, secrets);
            }
        }
        self
    }
}

fn redact_text(input: &str, secrets: &[String]) -> String {
    let mut out = input.to_owned();
    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        if out.contains(secret.as_str()) {
            out = out.replace(secret.as_str(), "[REDACTED]");
        }
    }
    out
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.kind, self.0.detail)?;
        if let Some(status) = self.0.status_code {
            write!(f, " (HTTP {status})")?;
        }
        if let Some(retry_after) = self.0.retry_after_secs {
            write!(f, " [retry after {retry_after}s]")?;
        }
        Ok(())
    }
}

impl std::error::Error for ClientError {}

impl From<KubeconfigError> for ClientError {
    fn from(err: KubeconfigError) -> Self {
        err_cold(ClientErrorKind::Kubeconfig, err.detail().to_owned())
    }
}

impl From<WireError> for ClientError {
    fn from(err: WireError) -> Self {
        err_cold(ClientErrorKind::Wire, err.to_string())
    }
}

impl From<DocError> for ClientError {
    fn from(err: DocError) -> Self {
        err_cold(ClientErrorKind::Decode, err.to_string())
    }
}

#[cold]
#[inline(never)]
pub(crate) fn err_cold(kind: ClientErrorKind, detail: impl Into<String>) -> ClientError {
    ClientError(Box::new(ClientErrorInner {
        kind,
        detail: detail.into(),
        status_code: None,
        reason: None,
        status: None,
        retry_after_secs: None,
    }))
}
