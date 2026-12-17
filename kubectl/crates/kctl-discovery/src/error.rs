//! Cold boxed error representation for `kctl-discovery`.

use std::fmt;

/// Broad category of a [`DiscoveryError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum DiscoveryErrorKind {
    /// A discovery HTTP request failed or the API server returned an error status.
    Http,
    /// Discovery JSON was malformed or had an unexpected shape.
    Decode,
    /// A binary discovery cache was corrupt, truncated, or unsupported.
    InvalidCache,
    /// Local filesystem I/O failed.
    Io,
    /// The requested resource token did not resolve to a known resource.
    UnknownResource,
    /// The requested group/version/kind did not resolve to a known resource.
    UnknownGvk,
}

impl DiscoveryErrorKind {
    const fn message(self) -> &'static str {
        match self {
            Self::Http => "discovery HTTP request failed",
            Self::Decode => "invalid discovery document",
            Self::InvalidCache => "invalid discovery cache",
            Self::Io => "discovery cache I/O failed",
            Self::UnknownResource => "unknown resource",
            Self::UnknownGvk => "unknown group/version/kind",
        }
    }
}

impl fmt::Display for DiscoveryErrorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message())
    }
}

#[derive(Debug)]
struct DiscoveryErrorInner {
    kind: DiscoveryErrorKind,
    detail: String,
}

/// Compact boxed error (`<= 24 B`) keeping hot `Result` paths small.
#[derive(Debug)]
pub struct DiscoveryError(Box<DiscoveryErrorInner>);

const _: () = assert!(core::mem::size_of::<DiscoveryError>() <= 24);

impl DiscoveryError {
    /// Returns the broad error category.
    #[must_use]
    pub fn kind(&self) -> DiscoveryErrorKind {
        self.0.kind
    }

    /// Returns a human-readable detail message.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.0.kind, self.0.detail)
    }
}

impl std::error::Error for DiscoveryError {}

#[cold]
#[inline(never)]
pub(crate) fn err_cold(kind: DiscoveryErrorKind, detail: impl Into<String>) -> DiscoveryError {
    DiscoveryError(Box::new(DiscoveryErrorInner {
        kind,
        detail: detail.into(),
    }))
}
