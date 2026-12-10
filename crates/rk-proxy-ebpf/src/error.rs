//! Compact boxed error type for `rk-proxy-ebpf` (`<= 24 B`).

#![forbid(unsafe_code)]

use core::fmt;

/// Category of an [`EbpfError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum EbpfErrorKind {
    /// The kernel (or this build target) cannot provide the socket-LB fast
    /// path: missing `CAP_BPF` / `CAP_NET_ADMIN` (`EPERM` / `EACCES`), no
    /// `bpf(2)` (`ENOSYS`), unsupported map/program/attach type
    /// (`EOPNOTSUPP` / `EINVAL`), or a non-Linux target.
    Unsupported,
    /// The in-kernel verifier rejected a program (`BPF_PROG_LOAD` `EINVAL` /
    /// `EACCES` with a verifier log).
    VerifierRejected,
    /// A map operation failed at runtime (`BPF_MAP_*_ELEM`).
    MapOp,
    /// The desired state does not fit the fixed BPF map budget.
    Budget,
    /// Invalid configuration (e.g. unreadable cgroup v2 path).
    InvalidConfig,
    /// Malformed map key/value bytes or assembler misuse (internal bug).
    Encoding,
}

#[derive(Debug)]
struct EbpfErrorInner {
    kind: EbpfErrorKind,
    errno: i32,
    detail: String,
}

/// Boxed cold-path error returned by `rk-proxy-ebpf` (`8 B <= 24 B`).
#[derive(Debug)]
pub struct EbpfError(Box<EbpfErrorInner>);

const _: () = assert!(core::mem::size_of::<EbpfError>() <= 24);

/// `EPERM` (`asm-generic/errno-base.h`).
pub const EPERM: i32 = 1;
/// `ENOENT`.
pub const ENOENT: i32 = 2;
/// `EBADF`.
pub const EBADF: i32 = 9;
/// `ENOMEM`.
pub const ENOMEM: i32 = 12;
/// `EACCES`.
pub const EACCES: i32 = 13;
/// `EINVAL`.
pub const EINVAL: i32 = 22;
/// `E2BIG` (also returned by a full `BPF_MAP_TYPE_HASH`).
pub const E2BIG: i32 = 7;
/// `ENOSYS`.
pub const ENOSYS: i32 = 38;
/// `EOPNOTSUPP`.
pub const EOPNOTSUPP: i32 = 95;

impl EbpfError {
    /// Constructs an [`EbpfError`] on the cold path (`errno = 0` when not a syscall error).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn new(kind: EbpfErrorKind, errno: i32, detail: impl Into<String>) -> Self {
        Self(Box::new(EbpfErrorInner {
            kind,
            errno,
            detail: detail.into(),
        }))
    }

    /// Classifies a failed `bpf(2)` setup syscall (`MAP_CREATE`, `PROG_LOAD`,
    /// `LINK_CREATE`) by `errno`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn from_setup_errno(errno: i32, detail: impl Into<String>) -> Self {
        Self::new(EbpfErrorKind::Unsupported, errno, detail)
    }

    /// Returns the structured [`EbpfErrorKind`].
    #[inline]
    #[must_use]
    pub fn kind(&self) -> EbpfErrorKind {
        self.0.kind
    }

    /// Returns the raw `errno` (`0` when the error did not come from a syscall).
    #[inline]
    #[must_use]
    pub fn errno(&self) -> i32 {
        self.0.errno
    }

    /// Returns the human-readable error detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }

    /// `true` when the failure means "this node lacks the privilege or kernel
    /// support for socket LB" (`EPERM`, `EACCES`, `ENOSYS`, `EOPNOTSUPP`), the
    /// expected reason `hybrid` mode degrades to nftables-only.
    #[must_use]
    pub fn is_capability_error(&self) -> bool {
        match self.0.kind {
            EbpfErrorKind::Unsupported => {
                self.0.errno == 0 || matches!(self.0.errno, EPERM | EACCES | ENOSYS | EOPNOTSUPP)
            }
            EbpfErrorKind::InvalidConfig | EbpfErrorKind::MapOp => {
                matches!(self.0.errno, EPERM | EACCES)
            }
            EbpfErrorKind::VerifierRejected | EbpfErrorKind::Budget | EbpfErrorKind::Encoding => {
                false
            }
        }
    }
}

impl fmt::Display for EbpfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.errno == 0 {
            write!(f, "{:?}: {}", self.0.kind, self.0.detail)
        } else {
            write!(
                f,
                "{:?} (errno {}): {}",
                self.0.kind, self.0.errno, self.0.detail
            )
        }
    }
}

impl std::error::Error for EbpfError {}
