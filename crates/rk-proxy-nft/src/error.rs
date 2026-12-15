//! Compact boxed error type for `rk-proxy-nft` (`<= 24 B`).

use core::fmt;

/// Linux `EPERM` (`1`, operation not permitted — permanent capability failure).
pub const ERRNO_EPERM: i32 = 1;
/// Linux `ENOENT` (`2`, returned as `-2` in `NLMSG_ERROR`).
pub const ERRNO_ENOENT: i32 = 2;
/// Linux `EAGAIN` (`11`, transient retryable).
pub const ERRNO_EAGAIN: i32 = 11;
/// Linux `EACCES` (`13`, permission denied — permanent capability/policy failure).
pub const ERRNO_EACCES: i32 = 13;
/// Linux `EBUSY` (`16`, ruleset busy / concurrent modification).
pub const ERRNO_EBUSY: i32 = 16;
/// Linux `EEXIST` (`17`, returned as `-17` in `NLMSG_ERROR`).
pub const ERRNO_EEXIST: i32 = 17;
/// Linux `EINVAL` (`22`, invalid argument — also returned by `nfnetlink.c` when `nf_tables` subsystem is absent).
pub const ERRNO_EINVAL: i32 = 22;
/// Linux `ERESTART` (`85`, netfilter generation-ID mismatch / retryable).
pub const ERRNO_ERESTART: i32 = 85;
/// Linux `EPROTONOSUPPORT` (`93`, protocol not supported — permanent).
pub const ERRNO_EPROTONOSUPPORT: i32 = 93;
/// Linux `EOPNOTSUPP` (`95`, operation not supported — permanent).
pub const ERRNO_EOPNOTSUPP: i32 = 95;
/// Linux `EAFNOSUPPORT` (`97`, address family not supported — permanent).
pub const ERRNO_EAFNOSUPPORT: i32 = 97;

/// Summary metrics returned by [`crate::NftBackend::apply_transaction`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct CommitStats {
    /// Number of netlink operations in the committed transaction.
    pub ops: usize,
    /// Total set/map elements added.
    pub elements_added: usize,
    /// Total set/map elements removed.
    pub elements_removed: usize,
    /// Total wire bytes transmitted (or encoded).
    pub wire_bytes: usize,
    /// Number of generation-ID conflict retries performed before succeeding.
    pub retries: usize,
}

/// Kind of sync executed by [`crate::ProxyNftApplier`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ApplyKind {
    /// No-op (zero diff).
    NoOp,
    /// Full atomic generation cutover + complete programming.
    FullSync,
    /// Minimal incremental delta transaction.
    Incremental,
    /// Incremental apply hit kernel desync (`ENOENT`/`EEXIST`) or ambiguous commit
    /// and recovered via full resync.
    FullResyncFallback,
}

/// Summary returned by [`crate::ProxyNftApplier::sync_full`] and [`crate::ProxyNftApplier::apply_diff`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ApplyReport {
    /// Execution mode.
    pub kind: ApplyKind,
    /// Underlying batch commit stats.
    pub commit: CommitStats,
}

/// Structured classification of an [`NftError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum NftErrorKind {
    /// Invalid table, chain, set, or interface identifier or out-of-range field.
    InvalidInput,
    /// Missing kernel capability or permission (`EPERM` / `EACCES`).
    PermissionDenied,
    /// Kernel lacks required netlink/netfilter support (`EAFNOSUPPORT` / `EPROTONOSUPPORT` / `EOPNOTSUPP`
    /// or `EINVAL` on the fixed `NFT_MSG_GETGEN` capability probe).
    Unsupported,
    /// Underlying socket / OS I/O error before batch transmission.
    Io,
    /// Post-`send` receive or framing failure where the kernel may already have
    /// committed the batch, requiring a full resync on the next attempt.
    AmbiguousCommit,
    /// Malformed or truncated netlink wire message.
    Protocol,
    /// Kernel rejected an `nf_tables` operation with a negative Linux `errno`.
    Kernel {
        /// Positive Linux errno (e.g. `2` for `ENOENT`, `17` for `EEXIST`).
        errno: i32,
    },
    /// Applier method called before `bootstrap` / `sync_full`.
    NotBootstrapped,
    /// R5 P1-2: a same-named `inet` table exists that this applier did not
    /// create (foreign or missing owner marker); it is refused, never
    /// programmed. Permanent: an operator must remove the stale table.
    ForeignTable,
    /// RC16FC-07-R10 (R9-4, R9-6): a conntrack cleanup pass did not judge the
    /// whole table: its dump stayed interrupted (`NLM_F_DUMP_INTR`) for every
    /// attempt, or the pass reached its deadline. The rows it read were
    /// processed best-effort; the work stays due and is retried later.
    Incomplete,
}

#[derive(Debug)]
struct NftErrorInner {
    kind: NftErrorKind,
    context: String,
    detail: String,
    committed_report: Option<ApplyReport>,
}

/// Boxed cold-path error returned by `rk-proxy-nft` (`8 B <= 24 B`).
#[derive(Debug)]
pub struct NftError(Box<NftErrorInner>);

const _: () = assert!(core::mem::size_of::<NftError>() <= 24);

impl NftError {
    /// Constructs an [`NftError`] on the cold path.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn new(kind: NftErrorKind, context: impl Into<String>, detail: impl Into<String>) -> Self {
        Self(Box::new(NftErrorInner {
            kind,
            context: context.into(),
            detail: detail.into(),
            committed_report: None,
        }))
    }

    /// Constructs a kernel-errno [`NftError`].
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn kernel(errno: i32, context: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(
            NftErrorKind::Kernel {
                errno: errno.saturating_abs(),
            },
            context,
            detail,
        )
    }

    /// Classifies a `rustix::io::Errno` from socket creation/bind/send/recv, preserving
    /// permanent OS errors (`EPERM`, `EACCES`, `EAFNOSUPPORT`, `EPROTONOSUPPORT`, `EOPNOTSUPP`)
    /// as kernel errnos while mapping transient OS errors to `fallback_kind`.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn from_os_errno(
        err: rustix::io::Errno,
        fallback_kind: NftErrorKind,
        context: impl Into<String>,
    ) -> Self {
        let raw = err.raw_os_error();
        match raw {
            ERRNO_EPERM
            | ERRNO_EACCES
            | ERRNO_EPROTONOSUPPORT
            | ERRNO_EOPNOTSUPP
            | ERRNO_EAFNOSUPPORT => Self::kernel(raw, context, err.to_string()),
            _ => Self::new(fallback_kind, context, err.to_string()),
        }
    }

    /// Marks this error as a post-commit cleanup failure (e.g., UDP conntrack eviction or
    /// `RTM_GETADDR` NodePort discovery) where the preceding `nf_tables` transaction
    /// ALREADY committed `report`, so callers MUST advance their committed nftables
    /// baseline while still scheduling retry backoff for pending cleanup.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn with_committed_report(mut self, report: ApplyReport) -> Self {
        self.0.committed_report = Some(report);
        self
    }

    /// Structured error kind.
    #[inline]
    #[must_use]
    pub fn kind(&self) -> NftErrorKind {
        self.0.kind
    }

    /// Operation context.
    #[inline]
    #[must_use]
    pub fn context(&self) -> &str {
        &self.0.context
    }

    /// Human-readable error detail.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }

    /// Returns `true` when the `nf_tables` transaction itself committed successfully and
    /// ONLY post-commit cleanup (such as UDP conntrack eviction) failed.
    #[inline]
    #[must_use]
    pub fn nft_committed(&self) -> bool {
        self.0.committed_report.is_some()
    }

    /// Returns the committed [`ApplyReport`] when [`Self::nft_committed`] is `true`.
    #[inline]
    #[must_use]
    pub fn committed_report(&self) -> Option<ApplyReport> {
        self.0.committed_report
    }

    /// Returns `true` when this error is permanent and cannot succeed on retry
    /// (`PermissionDenied`, `Unsupported`, `InvalidInput`, `ForeignTable`, or kernel `EPERM` / `EACCES` /
    /// `EAFNOSUPPORT` / `EPROTONOSUPPORT` / `EOPNOTSUPP`).
    #[inline]
    #[must_use]
    pub fn is_permanent(&self) -> bool {
        matches!(
            self.0.kind,
            NftErrorKind::InvalidInput
                | NftErrorKind::PermissionDenied
                | NftErrorKind::Unsupported
                | NftErrorKind::ForeignTable
                | NftErrorKind::Kernel {
                    errno: ERRNO_EPERM
                        | ERRNO_EACCES
                        | ERRNO_EPROTONOSUPPORT
                        | ERRNO_EOPNOTSUPP
                        | ERRNO_EAFNOSUPPORT
                }
        )
    }

    /// Returns `true` when this error indicates local-vs-kernel state desynchronization
    /// (`ENOENT` or `EEXIST`), signalling that the caller should recover via `resync_full`.
    #[inline]
    #[must_use]
    pub fn is_desync(&self) -> bool {
        matches!(
            self.0.kind,
            NftErrorKind::Kernel {
                errno: ERRNO_ENOENT | ERRNO_EEXIST
            }
        )
    }

    /// RC16FC-07-R10: `true` for an [`NftErrorKind::Incomplete`] cleanup pass
    /// (retry later; never report it as a clean success).
    #[inline]
    #[must_use]
    pub fn is_incomplete(&self) -> bool {
        matches!(self.0.kind, NftErrorKind::Incomplete)
    }

    /// Returns `true` when this error represents an ambiguous post-`send` failure
    /// where the kernel may already have committed the batch (requiring full resync).
    #[inline]
    #[must_use]
    pub fn is_ambiguous_commit(&self) -> bool {
        matches!(self.0.kind, NftErrorKind::AmbiguousCommit)
    }

    /// Returns `true` when this error indicates a transient kernel ruleset generation-ID
    /// conflict (`EBUSY`, `ERESTART`, or `EAGAIN`) that can be retried cleanly.
    #[inline]
    #[must_use]
    pub fn is_genid_conflict(&self) -> bool {
        matches!(
            self.0.kind,
            NftErrorKind::Kernel {
                errno: ERRNO_EBUSY | ERRNO_ERESTART | ERRNO_EAGAIN
            }
        )
    }
}

impl fmt::Display for NftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.context, self.0.detail)
    }
}

impl std::error::Error for NftError {}
