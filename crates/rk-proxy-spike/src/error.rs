//! Error types for `rk-proxy-spike`.

use std::fmt;

#[derive(Debug)]
struct SpikeErrorInner {
    context: String,
    detail: String,
}

/// Error returned by pure-Rust netlink, netns, nftables, or BPF probe operations.
///
/// Boxed inner payload keeps `size_of::<SpikeError>() == 8` (`<= 24 B` workspace rule).
#[derive(Debug)]
pub struct SpikeError(Box<SpikeErrorInner>);

const _: () = assert!(core::mem::size_of::<SpikeError>() <= 24);

impl SpikeError {
    /// Construct a new error with operation context and detail message.
    #[cold]
    #[inline(never)]
    pub fn new(context: impl Into<String>, detail: impl Into<String>) -> Self {
        Self(Box::new(SpikeErrorInner {
            context: context.into(),
            detail: detail.into(),
        }))
    }

    /// Construct an error from an `std::io::Error`.
    #[cold]
    #[inline(never)]
    pub fn io(context: impl Into<String>, err: &std::io::Error) -> Self {
        Self(Box::new(SpikeErrorInner {
            context: context.into(),
            detail: err.to_string(),
        }))
    }

    /// Operation context string.
    #[must_use]
    pub fn context(&self) -> &str {
        &self.0.context
    }

    /// Detail message.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }
}

impl fmt::Display for SpikeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.context, self.0.detail)
    }
}

impl std::error::Error for SpikeError {}

impl From<rk_cni::CniError> for SpikeError {
    fn from(err: rk_cni::CniError) -> Self {
        Self::new("rk-cni", err.to_string())
    }
}
