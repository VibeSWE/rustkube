//! Compact cold-path [`WorkqueueError`] for `rk-workqueue`.
//!
//! Keeps [`WorkqueueError`] as an 8-byte boxed pointer (`<= 24 B`) with
//! `#[cold] #[inline(never)]` constructors so hot enqueue/dequeue paths stay
//! small and inlinable.

use core::fmt;

/// Coarse failure classification for [`WorkqueueError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum WorkqueueErrorKind {
    /// Invalid queue, delaying-heap, or rate-limiter configuration.
    InvalidConfig,
    /// Bounded delayed-item heap reached its configured capacity.
    CapacityExceeded,
    /// Queue has already begun shutting down and rejected the operation.
    ShuttingDown,
}

const _: () = assert!(core::mem::size_of::<WorkqueueErrorKind>() == 1);

impl fmt::Display for WorkqueueErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::InvalidConfig => "invalid config",
            Self::CapacityExceeded => "capacity exceeded",
            Self::ShuttingDown => "shutting down",
        };
        f.write_str(label)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct WorkqueueErrorInner {
    kind: WorkqueueErrorKind,
    message: String,
}

/// Compact workqueue error (`<= 24 B`, single boxed pointer on the stack).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkqueueError(Box<WorkqueueErrorInner>);

const _: () = assert!(core::mem::size_of::<WorkqueueError>() <= 24);

impl WorkqueueError {
    #[cold]
    #[inline(never)]
    fn build(kind: WorkqueueErrorKind, message: String) -> Self {
        Self(Box::new(WorkqueueErrorInner { kind, message }))
    }

    /// Invalid configuration parameter.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn invalid_config(message: impl Into<String>) -> Self {
        Self::build(WorkqueueErrorKind::InvalidConfig, message.into())
    }

    /// Bounded delayed queue capacity reached.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn capacity_exceeded(max_delayed: usize) -> Self {
        Self::build(
            WorkqueueErrorKind::CapacityExceeded,
            format!("delaying workqueue capacity exceeded (max_delayed={max_delayed})"),
        )
    }

    /// Queue is already shutting down.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn shutting_down() -> Self {
        Self::build(
            WorkqueueErrorKind::ShuttingDown,
            "workqueue is shutting down".to_owned(),
        )
    }

    /// Coarse error category.
    #[inline]
    #[must_use]
    pub fn kind(&self) -> WorkqueueErrorKind {
        self.0.kind
    }

    /// Human-readable error detail.
    #[inline]
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.message
    }
}

impl fmt::Display for WorkqueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.kind, self.0.message)
    }
}

impl std::error::Error for WorkqueueError {}
