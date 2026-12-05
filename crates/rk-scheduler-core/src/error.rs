//! Boxed cold error (`<= 24 B`, AGENTS.md template 2).

use core::fmt;

/// Machine-readable error class.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    /// Referenced node does not exist (or has no `Node` object).
    NodeNotFound,
    /// Referenced pod does not exist in the snapshot.
    PodNotFound,
    /// Pod already present (cannot assume twice).
    PodExists,
    /// Pod is not assumed (cannot forget a confirmed pod).
    NotAssumed,
    /// Input is malformed (e.g. a bound pod without `spec.nodeName`).
    InvalidInput,
    /// Incremental index state diverged from the full-scan oracle.
    IndexDrift,
}

/// Kernel error (8-byte pointer to a cold boxed payload).
#[derive(Debug)]
pub struct Error(Box<ErrorInner>);

#[derive(Debug)]
struct ErrorInner {
    kind: ErrorKind,
    detail: String,
}

const _: () = assert!(core::mem::size_of::<Error>() <= 24);

impl Error {
    /// Creates a typed kernel error (cold path).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn new(kind: ErrorKind, detail: impl Into<String>) -> Self {
        err_cold(kind, detail)
    }

    /// Error class.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.0.kind
    }

    /// Human-readable detail.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.0.kind, self.0.detail)
    }
}

impl std::error::Error for Error {}

/// Cold error constructor.
#[cold]
#[inline(never)]
pub(crate) fn err_cold(kind: ErrorKind, detail: impl Into<String>) -> Error {
    Error(Box::new(ErrorInner {
        kind,
        detail: detail.into(),
    }))
}

/// Cold `"{op}: pod {key}"` error (keeps formatting out of hot callers).
#[cold]
#[inline(never)]
pub(crate) fn err_pod(kind: ErrorKind, op: &'static str, key: &str) -> Error {
    err_cold(kind, format!("{op}: pod {key}"))
}

/// Cold index-drift error carrying both digests.
#[cold]
#[inline(never)]
pub(crate) fn err_drift<T: core::fmt::Debug>(incremental: &T, full: &T) -> Error {
    err_cold(
        ErrorKind::IndexDrift,
        format!("incremental {incremental:?} != full scan {full:?}"),
    )
}
