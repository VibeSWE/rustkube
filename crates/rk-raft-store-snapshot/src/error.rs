//! [`Error`]: one boxed pointer (`<= 24 B`), built only on `#[cold]` paths.

use core::fmt;
use std::io;
use std::path::Path;

/// What went wrong, mapped one-to-one onto the CLI exit codes ([`ErrorKind::exit_code`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// Bad caller input: malformed `--initial-cluster`, unsafe node name, bad cluster ID.
    InvalidArgument,
    /// A filesystem operation failed.
    Io,
    /// The archive (or a manifest) failed verification: bad magic, CRC32C or SHA-256
    /// mismatch, truncation, trailing bytes, duplicate / out-of-order keys, impossible
    /// revisions.
    Corrupt,
    /// A well-formed archive this build cannot honour: a future format version, unknown
    /// flag bits, or a record carrying a TTL the store cannot persist.
    Unsupported,
    /// Refused for safety: non-empty restore target without `force`, existing output
    /// file, symlink or `..` path component, store locked by a running process, a restore
    /// cluster ID equal to the source cluster's, an archive path inside the source data
    /// dir, a checkpoint over the destination's size limit, or a multi-voter restored
    /// data dir opened as a single-voter store.
    Refused,
    /// The source `rk-raft-store` failed to open, recover or serve its snapshot.
    Store,
}

impl ErrorKind {
    /// Stable short name (JSON `error.kind`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidArgument => "invalid-argument",
            Self::Io => "io",
            Self::Corrupt => "corrupt",
            Self::Unsupported => "unsupported",
            Self::Refused => "refused",
            Self::Store => "store",
        }
    }

    /// Process exit code of `rustkube ctl snapshot …` for this failure:
    /// `1` I/O / store, `2` usage, `3` corrupt, `4` refused, `5` unsupported.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Io | Self::Store => 1,
            Self::InvalidArgument => 2,
            Self::Corrupt => 3,
            Self::Refused => 4,
            Self::Unsupported => 5,
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug)]
struct Inner {
    kind: ErrorKind,
    detail: String,
    io: Option<io::Error>,
    /// See [`Error::is_lock_busy`].
    busy: bool,
}

/// `rk-raft-store-snapshot` error (8-byte boxed pointer).
#[derive(Debug)]
pub struct Error(Box<Inner>);

const _: () = assert!(core::mem::size_of::<Error>() <= 24);
const _: () = assert!(core::mem::size_of::<ErrorKind>() == 1);

/// `Result` alias.
pub type Result<T> = core::result::Result<T, Error>;

#[cold]
#[inline(never)]
pub(crate) fn err(kind: ErrorKind, detail: impl Into<String>) -> Error {
    Error(Box::new(Inner {
        kind,
        detail: detail.into(),
        io: None,
        busy: false,
    }))
}

/// [`ErrorKind::Refused`] only because a concurrent snapshot operation holds one of the
/// non-blocking data-dir locks ([`Error::is_lock_busy`]).
#[cold]
#[inline(never)]
pub(crate) fn lock_busy(detail: String) -> Error {
    Error(Box::new(Inner {
        kind: ErrorKind::Refused,
        detail,
        io: None,
        busy: true,
    }))
}

/// Archive corruption at byte `offset`.
#[cold]
#[inline(never)]
pub(crate) fn corrupt(offset: u64, what: &str) -> Error {
    err(
        ErrorKind::Corrupt,
        format!("{what} (at byte offset {offset})"),
    )
}

/// The archive ends inside `what` at byte `offset`.
#[cold]
#[inline(never)]
pub(crate) fn truncated(offset: u64, what: &str) -> Error {
    err(
        ErrorKind::Corrupt,
        format!("truncated archive: {what} cut short (at byte offset {offset})"),
    )
}

/// An I/O failure of operation `what` (no path at hand).
#[cold]
#[inline(never)]
pub(crate) fn io_op(what: &str, e: io::Error) -> Error {
    Error(Box::new(Inner {
        kind: ErrorKind::Io,
        detail: what.to_owned(),
        io: Some(e),
        busy: false,
    }))
}

/// An I/O failure while doing `what` on `path`.
#[cold]
#[inline(never)]
pub(crate) fn io_err(what: &str, path: &Path, e: io::Error) -> Error {
    Error(Box::new(Inner {
        kind: ErrorKind::Io,
        detail: format!("{what} `{}`", path.display()),
        io: Some(e),
        busy: false,
    }))
}

/// A failure of the source / restored `rk-raft-store`.
#[cold]
#[inline(never)]
pub(crate) fn store_err(what: &str, e: &rk_raft_store::Error) -> Error {
    let locked = e
        .wal()
        .is_some_and(|w| w.kind() == rk_wal::WalErrorKind::Locked);
    if locked {
        return err(
            ErrorKind::Refused,
            format!(
                "{what}: the data dir is locked by a running store (stop it, or save read-only with --from-checkpoint): {e}"
            ),
        );
    }
    err(ErrorKind::Store, format!("{what}: {e}"))
}

/// A failure of the `rk-wal` store under a restored / source data dir (a held WAL lock:
/// [`ErrorKind::Refused`], like [`store_err`]).
#[cold]
#[inline(never)]
pub(crate) fn wal_store_err(what: &str, e: &rk_wal::WalError) -> Error {
    if e.kind() == rk_wal::WalErrorKind::Locked {
        return err(
            ErrorKind::Refused,
            format!(
                "{what}: the data dir is locked by a running store (stop it, or save read-only with --from-checkpoint): {e}"
            ),
        );
    }
    err(ErrorKind::Store, format!("{what}: {e}"))
}

impl Error {
    /// An error of `kind` built by a caller that layers its own refusals on the
    /// library's (e.g. the CLI's encryption precheck before `seed_ha`), so they share
    /// the exit codes and JSON shape.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn new(kind: ErrorKind, detail: impl Into<String>) -> Self {
        err(kind, detail)
    }

    /// The category.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.0.kind
    }

    /// Human-readable detail (never contains key material or value bytes).
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }

    /// The underlying I/O error, if any.
    #[must_use]
    pub fn io(&self) -> Option<&io::Error> {
        self.0.io.as_ref()
    }

    /// `true` for an [`ErrorKind::Refused`] that only means a concurrent restore, cold
    /// save or restored-store open (of this data dir, or of a sibling under the same
    /// parent) holds the non-blocking `flock` the operation needs: nothing was touched,
    /// and retrying once that operation finished can succeed (F-061). A store holding
    /// the WAL lock (a running server) is **not** busy in this sense.
    #[must_use]
    pub fn is_lock_busy(&self) -> bool {
        self.0.busy
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.kind, self.0.detail)?;
        if let Some(e) = &self.0.io {
            write!(f, ": {e}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0
            .io
            .as_ref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}
