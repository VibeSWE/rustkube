//! Boxed volume-manager error.

use std::fmt;

use rk_csi_node::Status;

/// Error category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// Invalid pod / volume input (never retried until the spec changes).
    InvalidSpec,
    /// Volume type the kubelet does not support.
    Unsupported,
    /// A CSI RPC failed (see [`Error::grpc_status`]).
    Csi,
    /// Filesystem / mount syscall failure.
    Io,
    /// Refused to remove a directory that is still a mount point.
    StillMounted,
    /// No Tokio runtime or the manager was shut down.
    Runtime,
    /// Timed out waiting for a condition.
    Timeout,
    /// The pod's volume is not (yet) published, so an operation that needs
    /// a live publication (`NodeExpandVolume`) cannot run; retried.
    NotPublished,
}

#[derive(Debug, Clone)]
struct Inner {
    kind: ErrorKind,
    detail: String,
    status: Option<Status>,
}

/// Volume-manager error (8 bytes; details boxed on the cold path).
#[derive(Debug, Clone)]
pub struct Error(Box<Inner>);

const _: () = assert!(core::mem::size_of::<Error>() <= 24);

/// Result alias.
pub type Result<T, E = Error> = core::result::Result<T, E>;

impl Error {
    /// New error.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn new(kind: ErrorKind, detail: impl Into<String>) -> Self {
        Self(Box::new(Inner {
            kind,
            detail: detail.into(),
            status: None,
        }))
    }

    /// A CSI RPC failure.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn csi(op: &str, status: Status) -> Self {
        Self(Box::new(Inner {
            kind: ErrorKind::Csi,
            detail: format!("{op}: {status}"),
            status: Some(status),
        }))
    }

    /// A failed CSI RPC whose request carried node secrets: only `op` and
    /// the gRPC code are kept. A driver may echo a rejected credential in
    /// its status message, and this error reaches `last_error`, mount
    /// timeouts and `FailedMount` events, so the message is withheld (the
    /// code still drives retries, e.g. re-staging on `FAILED_PRECONDITION`).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn csi_redacted(op: &str, status: &Status) -> Self {
        Self::csi(op, redacted_status(op, status))
    }

    /// Category.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.0.kind
    }

    /// Message.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }

    /// The gRPC status of a [`ErrorKind::Csi`] error.
    #[must_use]
    pub fn grpc_status(&self) -> Option<&Status> {
        self.0.status.as_ref()
    }
}

/// `status` with its message replaced by a fixed, secret-free text (the
/// gRPC code is kept).
#[cold]
#[inline(never)]
#[must_use]
pub fn redacted_status(op: &str, status: &Status) -> Status {
    let code = status.code();
    Status::new(
        code,
        format!(
            "{op} failed with code {code:?}; the driver's message is withheld because the \
             request carried node secrets"
        ),
    )
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.detail)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0
            .status
            .as_ref()
            .map(|s| s as &(dyn std::error::Error + 'static))
    }
}

impl From<rk_mount::Error> for Error {
    #[cold]
    fn from(e: rk_mount::Error) -> Self {
        Self::new(ErrorKind::Io, e.to_string())
    }
}

impl From<rk_projected::Error> for Error {
    #[cold]
    fn from(e: rk_projected::Error) -> Self {
        Self::new(ErrorKind::Io, e.to_string())
    }
}

impl From<std::io::Error> for Error {
    #[cold]
    fn from(e: std::io::Error) -> Self {
        Self::new(ErrorKind::Io, e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_csi_node::Code;

    #[test]
    fn redacted_csi_error_keeps_the_code_and_drops_the_message() {
        let e = Error::csi_redacted(
            "NodeStageVolume",
            &Status::new(Code::PermissionDenied, "bad password hunter2"),
        );
        assert_eq!(e.kind(), ErrorKind::Csi);
        assert_eq!(
            e.grpc_status().map(Status::code),
            Some(Code::PermissionDenied)
        );
        let shown = format!("{e} {e:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("NodeStageVolume"), "{shown}");
    }
}
