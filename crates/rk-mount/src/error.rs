//! Error type shared by every `rk-mount` operation.

#![forbid(unsafe_code)]

use core::fmt;

#[cfg(target_os = "linux")]
pub use rustix::io::Errno;

/// Portable errno placeholder on non-Linux targets (Linux uses `rustix::io::Errno`).
#[cfg(not(target_os = "linux"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Errno(i32);

#[cfg(not(target_os = "linux"))]
impl Errno {
    /// Cross-device link / escape sentinel (`EXDEV`).
    pub const XDEV: Self = Self(18);
    /// Function not implemented (`ENOSYS`).
    pub const NOSYS: Self = Self(38);

    /// Returns the raw integer errno value.
    #[must_use]
    pub const fn raw_os_error(self) -> i32 {
        self.0
    }
}

#[cfg(not(target_os = "linux"))]
impl fmt::Display for Errno {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "errno({})", self.0)
    }
}

/// Result alias used throughout `rk-mount`.
pub type Result<T, E = Error> = core::result::Result<T, E>;

/// Every failure mode of the fd-only mount boundary.
///
/// All variants are *fail closed*: no operation ever falls back to a
/// string-path syscall when the kernel refuses an fd-relative one.
#[derive(Debug)]
pub enum Error {
    /// A user-supplied relative path failed lexical validation (absolute,
    /// contains `..`, NUL, over-long component, ...).
    InvalidPath {
        /// The offending path, as supplied.
        path: String,
        /// Human-readable reason.
        reason: &'static str,
    },
    /// The kernel refused to resolve `path` because it escapes the volume
    /// root (`openat2(RESOLVE_BENEATH)` returned `EXDEV`).
    Escape {
        /// The offending path, as supplied.
        path: String,
    },
    /// A syscall failed.
    Sys {
        /// Name of the syscall (or high-level step) that failed.
        op: &'static str,
        /// The kernel error.
        errno: Errno,
    },
    /// The running kernel (or the requested combination of options) cannot
    /// provide the required guarantee. Nothing was changed.
    Unsupported {
        /// What is unsupported.
        what: &'static str,
        /// Underlying kernel error, if any (`ENOSYS`, `EINVAL`, ...).
        errno: Errno,
    },
    /// A directory walk exceeded its depth limit (fd-exhaustion guard).
    TooDeep {
        /// The configured limit.
        limit: usize,
    },
    /// The resolved inode has the wrong file type for the operation.
    WrongType {
        /// The path, as supplied.
        path: String,
        /// The expected file type.
        expected: &'static str,
    },
    /// An already-attached mount was found where one was about to be
    /// created, but it is weaker than requested (missing `nosuid` / `nodev`
    /// / `noexec` / `ro`, or larger than the size cap). Nothing was changed.
    AdoptMismatch {
        /// Which requirement the existing mount fails.
        reason: &'static str,
    },
    /// An operation failed *and* undoing its partial effect (e.g. detaching
    /// a just-attached mount) failed too. Both errors are kept; the caller
    /// must treat the target as possibly still mounted.
    RollbackFailed {
        /// The original failure.
        cause: Box<Error>,
        /// The failure of the rollback step.
        rollback: Box<Error>,
    },
}

impl Error {
    /// Constructs a [`Error::Sys`] mapping closure for `map_err`.
    pub fn sys(op: &'static str) -> impl FnOnce(Errno) -> Self {
        move |errno| Self::Sys { op, errno }
    }

    /// The kernel errno behind this error, if any. [`Error::Escape`] reports
    /// `EXDEV`, exactly what `RESOLVE_BENEATH` returned.
    #[must_use]
    pub fn errno(&self) -> Option<Errno> {
        match self {
            Self::Escape { .. } => Some(Errno::XDEV),
            Self::Sys { errno, .. } | Self::Unsupported { errno, .. } => Some(*errno),
            Self::RollbackFailed { cause, .. } => cause.errno(),
            Self::InvalidPath { .. }
            | Self::TooDeep { .. }
            | Self::WrongType { .. }
            | Self::AdoptMismatch { .. } => None,
        }
    }

    /// `true` if this error means "path escapes the root" (`EXDEV`).
    #[must_use]
    pub fn is_escape(&self) -> bool {
        matches!(self, Self::Escape { .. })
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath { path, reason } => write!(f, "invalid path {path:?}: {reason}"),
            Self::Escape { path } => {
                write!(f, "path {path:?} escapes the volume root (EXDEV)")
            }
            Self::Sys { op, errno } => write!(f, "{op}: {errno}"),
            Self::Unsupported { what, errno } => write!(f, "unsupported: {what} ({errno})"),
            Self::TooDeep { limit } => write!(f, "directory tree deeper than {limit} levels"),
            Self::WrongType { path, expected } => write!(f, "{path:?} is not a {expected}"),
            Self::AdoptMismatch { reason } => {
                write!(f, "refusing to adopt existing mount: {reason}")
            }
            Self::RollbackFailed { cause, rollback } => {
                write!(f, "{cause}; rollback also failed: {rollback}")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::RollbackFailed { cause, .. } => Some(cause.as_ref()),
            _ => None,
        }
    }
}
