//! The crate error: one boxed pointer (AGENTS.md template 2).

/// What went wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// A malformed or oversized `/metrics/resource` exposition.
    Parse,
    /// A scrape transport failure (dial, TLS, HTTP status, timeout).
    Scrape,
    /// A malformed `labelSelector` / `fieldSelector` (`400`).
    BadRequest,
}

/// A boxed error (8 bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(Box<ErrorInner>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct ErrorInner {
    kind: ErrorKind,
    detail: String,
}

const _: () = assert!(core::mem::size_of::<Error>() <= 24);

impl Error {
    /// The error class.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.0.kind
    }

    /// The human-readable detail.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.detail
    }

    /// Constructs a [`ErrorKind::Scrape`] error.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn scrape(msg: impl Into<String>) -> Self {
        err_cold(ErrorKind::Scrape, msg)
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0.detail)
    }
}

impl std::error::Error for Error {}

/// Builds an [`Error`] off the hot path.
#[cold]
#[inline(never)]
pub(crate) fn err_cold(kind: ErrorKind, msg: impl Into<String>) -> Error {
    Error(Box::new(ErrorInner {
        kind,
        detail: msg.into(),
    }))
}

/// `Result` alias.
pub type Result<T> = core::result::Result<T, Error>;
