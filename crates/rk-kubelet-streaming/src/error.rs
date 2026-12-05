//! Compact (8-byte) boxed error shared by the backend seam and the request handlers.

use core::fmt;
use std::io;

/// Coarse classification of a [`BackendError`], mapped to an HTTP status by the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Pod, container or log file does not exist (`404`).
    NotFound,
    /// The request is malformed or names an invalid option (`400`).
    BadRequest,
    /// The target refused the operation (e.g. TCP connection refused).
    Refused,
    /// The runtime or helper is not reachable (`503`).
    Unavailable,
    /// Anything else (`500`).
    Internal,
}

impl ErrorKind {
    /// HTTP status code for this kind.
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::NotFound => 404,
            Self::BadRequest => 400,
            Self::Unavailable => 503,
            Self::Refused | Self::Internal => 500,
        }
    }

    /// Stable wire code used by the [`crate::scm`] helper protocol.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::NotFound => 1,
            Self::BadRequest => 2,
            Self::Refused => 3,
            Self::Unavailable => 4,
            Self::Internal => 5,
        }
    }

    /// Inverse of [`ErrorKind::code`] (unknown codes are `Internal`).
    #[must_use]
    pub const fn from_code(code: u8) -> Self {
        match code {
            1 => Self::NotFound,
            2 => Self::BadRequest,
            3 => Self::Refused,
            4 => Self::Unavailable,
            _ => Self::Internal,
        }
    }
}

/// Error returned by a [`crate::StreamingBackend`] or produced while serving a request.
///
/// One pointer wide (`Box`), so `Result<T, BackendError>` stays small on hot paths.
pub struct BackendError(Box<Inner>);

#[derive(Debug)]
struct Inner {
    kind: ErrorKind,
    message: String,
    missing_log_file_only: bool,
}

const _: () = assert!(core::mem::size_of::<BackendError>() <= 24);

impl BackendError {
    /// New error of `kind` with a human-readable `message`.
    #[cold]
    #[inline(never)]
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self(Box::new(Inner {
            kind,
            message: message.into(),
            missing_log_file_only: false,
        }))
    }

    /// `NotFound` specifically indicating that the container log directory still exists
    /// on disk and only the current attempt's `<attempt>.log` file is absent right now
    /// (a rotation renamed it away and the runtime has not reopened it yet, or a
    /// restarted container has not created it yet). Opening a stream retries it for a
    /// bounded time and then answers HTTP `404`;
    /// [`crate::StreamingBackend::log_status`] treats it as [`crate::ContainerLogStatus::Rotating`].
    #[cold]
    #[inline(never)]
    pub fn missing_log_file(message: impl Into<String>) -> Self {
        Self(Box::new(Inner {
            kind: ErrorKind::NotFound,
            message: message.into(),
            missing_log_file_only: true,
        }))
    }

    /// True when this `NotFound` came from an existing container log directory that
    /// temporarily lacks the current attempt's `<attempt>.log` file
    /// ([`Self::missing_log_file`]).
    #[must_use]
    pub fn is_missing_log_file_only(&self) -> bool {
        self.0.missing_log_file_only
    }

    /// `NotFound` shorthand.
    #[cold]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotFound, message)
    }

    /// `BadRequest` shorthand.
    #[cold]
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::BadRequest, message)
    }

    /// `Internal` shorthand.
    #[cold]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Internal, message)
    }

    /// Error kind.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.0.kind
    }

    /// Message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.message
    }
}

impl fmt::Debug for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendError")
            .field("kind", &self.0.kind)
            .field("message", &self.0.message)
            .finish()
    }
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.message)
    }
}

impl std::error::Error for BackendError {}

impl From<io::Error> for BackendError {
    #[cold]
    fn from(err: io::Error) -> Self {
        let kind = match err.kind() {
            io::ErrorKind::NotFound => ErrorKind::NotFound,
            io::ErrorKind::ConnectionRefused => ErrorKind::Refused,
            io::ErrorKind::InvalidInput => ErrorKind::BadRequest,
            io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
            | io::ErrorKind::ConnectionAborted => ErrorKind::Unavailable,
            _ => ErrorKind::Internal,
        };
        Self::new(kind, err.to_string())
    }
}

impl From<rustix::io::Errno> for BackendError {
    #[cold]
    fn from(err: rustix::io::Errno) -> Self {
        Self::from(io::Error::from(err))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_round_trip_and_map_to_http() {
        for kind in [
            ErrorKind::NotFound,
            ErrorKind::BadRequest,
            ErrorKind::Refused,
            ErrorKind::Unavailable,
            ErrorKind::Internal,
        ] {
            assert_eq!(ErrorKind::from_code(kind.code()), kind);
        }
        assert_eq!(ErrorKind::from_code(200), ErrorKind::Internal);
        assert_eq!(ErrorKind::NotFound.http_status(), 404);
        let err = BackendError::from(io::Error::from(io::ErrorKind::ConnectionRefused));
        assert_eq!(err.kind(), ErrorKind::Refused);
        assert_eq!(BackendError::not_found("x").to_string(), "x");
    }
}
