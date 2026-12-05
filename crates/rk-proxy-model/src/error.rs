//! Compact boxed error type for `rk-proxy-model`.

use core::fmt;

/// Category of a [`ModelError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum ModelErrorKind {
    /// Invalid port number (must be `1..=65535`).
    InvalidPort,
    /// Invalid NodePort (outside configured NodePort range).
    InvalidNodePort,
    /// Invalid CIDR prefix length or syntax.
    InvalidCidr,
    /// Invalid Tailscale coexistence configuration (e.g. overlapping fwmark bits).
    InvalidTailscaleConfig,
    /// Invalid proxy configuration.
    InvalidConfig,
}

#[derive(Debug)]
struct ModelErrorInner {
    kind: ModelErrorKind,
    detail: String,
}

/// Boxed cold-path error returned by `rk-proxy-model` validation routines (`8 B <= 24 B`).
#[derive(Debug)]
pub struct ModelError(Box<ModelErrorInner>);

const _: () = assert!(core::mem::size_of::<ModelError>() <= 24);

impl ModelError {
    /// Constructs a [`ModelError`] on the cold path.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn new(kind: ModelErrorKind, detail: impl Into<String>) -> Self {
        Self(Box::new(ModelErrorInner {
            kind,
            detail: detail.into(),
        }))
    }

    /// Returns the structured [`ModelErrorKind`].
    #[inline]
    #[must_use]
    pub fn kind(&self) -> ModelErrorKind {
        self.0.kind
    }

    /// Returns the human-readable error detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }
}

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.0.kind, self.0.detail)
    }
}

impl std::error::Error for ModelError {}
