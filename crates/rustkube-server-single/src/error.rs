//! Compact boxed error type (`<= 24 B`) for `rustkube-server-single`.

use core::fmt;

pub use crate::diagnose::ErrorCode;

/// Category of a [`ServerError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum ErrorKind {
    /// Invalid CLI flag or [`crate::ServerConfig`].
    Config = 0,
    /// Filesystem or network I/O failure.
    Io = 1,
    /// PKI / TLS / admin kubeconfig error.
    Pki = 2,
    /// Storage engine (`rk-raft-store` / `rk-wal`) error.
    Storage = 3,
    /// Authorization / RBAC setup error.
    Auth = 4,
    /// Cluster object bootstrap error.
    Bootstrap = 5,
    /// Kubelet startup or runtime wiring error.
    Kubelet = 6,
    /// Scheduler startup or runtime error.
    Scheduler = 7,
    /// HTTPS listener / server error.
    Server = 8,
    /// Startup was cancelled by shutdown signal before becoming ready.
    Cancelled = 9,
}

const _: () = assert!(core::mem::size_of::<ErrorKind>() == 1);

#[derive(Debug)]
struct ErrorInner {
    kind: ErrorKind,
    code: ErrorCode,
    detail: String,
}

/// Boxed error returned by `rustkube-server-single` APIs (`8 B` on the stack).
#[derive(Debug)]
pub struct ServerError(Box<ErrorInner>);

const _: () = assert!(core::mem::size_of::<ServerError>() <= 24);

impl ServerError {
    /// Constructs a new [`ServerError`] with the given category and message.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn new(kind: ErrorKind, detail: impl Into<String>) -> Self {
        make_err(kind, detail.into())
    }

    /// Error category.
    #[inline]
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.0.kind
    }

    /// Human-readable error message.
    #[inline]
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.detail
    }

    /// Stable diagnosis code ([`ErrorCode::Unclassified`] unless the failing
    /// site tagged it with [`Self::with_code`]); see [`crate::diagnose`].
    #[inline]
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        self.0.code
    }

    /// Tags this error with a stable diagnosis code, so
    /// [`crate::diagnose::diagnose`] can attach a cause and a fix.
    #[must_use]
    pub fn with_code(mut self, code: ErrorCode) -> Self {
        self.0.code = code;
        self
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.0.kind, self.0.detail)
    }
}

impl std::error::Error for ServerError {}

#[cold]
#[inline(never)]
fn make_err(kind: ErrorKind, detail: String) -> ServerError {
    ServerError(Box::new(ErrorInner {
        kind,
        code: ErrorCode::Unclassified,
        detail,
    }))
}

/// Configuration error.
#[cold]
#[inline(never)]
pub(crate) fn err_config(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Config, msg.into())
}

/// I/O error.
#[cold]
#[inline(never)]
pub(crate) fn err_io(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Io, msg.into())
}

/// PKI / TLS error.
#[cold]
#[inline(never)]
pub(crate) fn err_pki(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Pki, msg.into())
}

/// Storage error.
#[cold]
#[inline(never)]
pub(crate) fn err_storage(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Storage, msg.into())
}

/// Authorization / RBAC error.
#[cold]
#[inline(never)]
pub(crate) fn err_auth(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Auth, msg.into())
}

/// Bootstrap error.
#[cold]
#[inline(never)]
pub(crate) fn err_bootstrap(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Bootstrap, msg.into())
}

/// Kubelet error.
#[cold]
#[inline(never)]
pub(crate) fn err_kubelet(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Kubelet, msg.into())
}

/// Scheduler error.
#[cold]
#[inline(never)]
pub(crate) fn err_scheduler(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Scheduler, msg.into())
}

/// Server / HTTP error.
#[cold]
#[inline(never)]
pub(crate) fn err_server(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Server, msg.into())
}

/// Startup cancelled error.
#[cold]
#[inline(never)]
pub(crate) fn err_cancelled(msg: impl Into<String>) -> ServerError {
    make_err(ErrorKind::Cancelled, msg.into())
}
