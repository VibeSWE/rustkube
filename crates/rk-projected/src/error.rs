//! Error type for projected / ephemeral volume setup.

use core::fmt;

use crate::hostpath::HostPathType;

/// Result alias used throughout `rk-projected`.
pub type Result<T, E = Error> = core::result::Result<T, E>;

/// Every failure mode of `rk-projected`.
#[derive(Debug)]
pub enum Error {
    /// An fd-only filesystem / mount operation failed.
    Mount(rk_mount::Error),
    /// A payload item `path` is invalid (absolute, `..`, starts with `..`,
    /// too long, empty).
    InvalidItemPath {
        /// The offending path.
        path: String,
        /// Why it was rejected.
        reason: &'static str,
    },
    /// A file mode is outside `0..=0o777`.
    InvalidMode {
        /// The item path.
        path: String,
        /// The rejected mode.
        mode: u32,
    },
    /// A referenced object (ConfigMap / Secret) is missing and not optional.
    MissingObject {
        /// Object kind.
        kind: &'static str,
        /// Object name.
        name: String,
    },
    /// An `items[].key` does not exist in the referenced object.
    MissingKey {
        /// Object kind.
        kind: &'static str,
        /// Object name.
        name: String,
        /// Missing key.
        key: String,
    },
    /// Service account token `expirationSeconds` outside `[600, 2^32]`.
    InvalidTokenExpiration(i64),
    /// A volume name is not a single valid path component.
    InvalidVolumeName(String),
    /// `hostPath` validation failed.
    HostPath {
        /// The host path.
        path: String,
        /// The requested type.
        expected: HostPathType,
        /// What was found.
        reason: &'static str,
    },
    /// The on-disk `..data` layout is not one this writer produced.
    InvalidState(String),
}

impl From<rk_mount::Error> for Error {
    fn from(e: rk_mount::Error) -> Self {
        Self::Mount(e)
    }
}

impl Error {
    #[cfg(target_os = "linux")]
    pub(crate) fn sys(op: &'static str) -> impl FnOnce(rk_mount::Errno) -> Self {
        move |errno| Self::Mount(rk_mount::Error::Sys { op, errno })
    }

    /// Underlying kernel errno, if any.
    #[must_use]
    pub fn errno(&self) -> Option<rk_mount::Errno> {
        match self {
            Self::Mount(e) => e.errno(),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mount(e) => write!(f, "{e}"),
            Self::InvalidItemPath { path, reason } => {
                write!(f, "invalid item path {path:?}: {reason}")
            }
            Self::InvalidMode { path, mode } => write!(f, "invalid mode {mode:#o} for {path:?}"),
            Self::MissingObject { kind, name } => write!(f, "{kind} {name:?} not found"),
            Self::MissingKey { kind, name, key } => {
                write!(f, "{kind} {name:?} references non-existent key {key:?}")
            }
            Self::InvalidTokenExpiration(s) => {
                write!(f, "expirationSeconds {s} outside [600, 4294967296]")
            }
            Self::InvalidVolumeName(n) => write!(f, "invalid volume name {n:?}"),
            Self::HostPath {
                path,
                expected,
                reason,
            } => {
                if *expected == HostPathType::Unset {
                    write!(f, "hostPath {path:?} (type {expected:?}): {reason}")
                } else {
                    write!(
                        f,
                        "hostPath type check failed: {path:?} (type {expected:?}): {reason}"
                    )
                }
            }
            Self::InvalidState(s) => write!(f, "invalid volume state: {s}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Mount(e) => Some(e),
            _ => None,
        }
    }
}
