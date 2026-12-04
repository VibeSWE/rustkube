//! Compact boxed error type for `rk-proxy` (`<= 24 B`).

use core::fmt;

use rk_informer::InformerError;
use rk_proxy_model::ModelError;
use rk_proxy_nft::NftError;

/// Category of a [`ProxyError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum ProxyErrorKind {
    /// Invalid controller or proxy configuration.
    InvalidConfig,
    /// Error returned by `rk-informer`.
    Informer,
    /// Error returned by `rk-proxy-nft`.
    Dataplane,
    /// Controller shut down before completing initial sync.
    Cancelled,
}

#[derive(Debug)]
struct ProxyErrorInner {
    kind: ProxyErrorKind,
    detail: String,
}

/// Boxed cold-path error returned by `rk-proxy` (`8 B <= 24 B`).
#[derive(Debug)]
pub struct ProxyError(Box<ProxyErrorInner>);

const _: () = assert!(core::mem::size_of::<ProxyError>() <= 24);

impl ProxyError {
    /// Constructs a [`ProxyError`] on the cold path.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn new(kind: ProxyErrorKind, detail: impl Into<String>) -> Self {
        Self(Box::new(ProxyErrorInner {
            kind,
            detail: detail.into(),
        }))
    }

    /// Returns the structured [`ProxyErrorKind`].
    #[inline]
    #[must_use]
    pub fn kind(&self) -> ProxyErrorKind {
        self.0.kind
    }

    /// Returns the human-readable error detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.0.kind, self.0.detail)
    }
}

impl std::error::Error for ProxyError {}

impl From<ModelError> for ProxyError {
    #[cold]
    #[inline(never)]
    fn from(err: ModelError) -> Self {
        Self::new(ProxyErrorKind::InvalidConfig, err.to_string())
    }
}

impl From<InformerError> for ProxyError {
    #[cold]
    #[inline(never)]
    fn from(err: InformerError) -> Self {
        Self::new(ProxyErrorKind::Informer, err.to_string())
    }
}

impl From<NftError> for ProxyError {
    #[cold]
    #[inline(never)]
    fn from(err: NftError) -> Self {
        Self::new(ProxyErrorKind::Dataplane, err.to_string())
    }
}
