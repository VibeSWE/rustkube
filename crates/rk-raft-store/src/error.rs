//! [`Error`]: one boxed pointer (template 2), built only on cold paths.

use core::fmt;
use std::io;

use rk_store_api::StoreError;
use rk_wal::{WalError, WalErrorKind};

use crate::codec::CodecError;

/// Error category (`Copy`, one byte).
///
/// `#[non_exhaustive]`: new categories (such as [`ErrorKind::Transport`] for the HA
/// peer transport) are added without breaking downstream matches, which must keep a
/// wildcard arm (no crate in the workspace matches it exhaustively):
///
/// ```
/// use rk_raft_store::ErrorKind;
/// fn retryable(k: ErrorKind) -> bool {
///     matches!(k, ErrorKind::CheckpointIo | ErrorKind::Transport)
/// }
/// assert!(retryable(ErrorKind::Transport) && !retryable(ErrorKind::Diverged));
/// ```
///
/// An exhaustive match without a wildcard does not compile outside this crate:
///
/// ```compile_fail,E0004
/// use rk_raft_store::ErrorKind as K;
/// fn code(k: K) -> u8 {
///     match k {
///         K::Wal | K::CheckpointIo | K::CheckpointCorrupt | K::EntryCorrupt => 0,
///         K::Replay | K::Diverged | K::InvalidConfig | K::Closed => 1,
///         K::VolatileFs | K::ForeignCheckpoint | K::Transport => 2,
///     }
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The WAL refused or failed (see [`Error::wal`]).
    Wal,
    /// The checkpoint store failed an I/O operation (see [`Error::io`]).
    CheckpointIo,
    /// A checkpoint failed decoding / CRC verification.
    CheckpointCorrupt,
    /// A WAL record failed decoding / CRC verification.
    EntryCorrupt,
    /// Replay found a non-contiguous index, a regressing term or an unknown record kind.
    Replay,
    /// Applying a durable entry produced a different revision / version than the entry
    /// records: the state machine diverged from the log (a bug, never silently ignored).
    Diverged,
    /// Invalid configuration.
    InvalidConfig,
    /// The writer thread is gone (store shut down).
    Closed,
    /// The WAL **or** checkpoint directory is on a volatile filesystem (`tmpfs` /
    /// `ramfs`) without `allow_volatile`. Both surface identically: a WAL refusal
    /// ([`rk_wal::WalErrorKind::VolatileFs`]) is mapped here too, keeping its
    /// [`Error::wal`] source.
    VolatileFs,
    /// A [`crate::CheckpointDone`] token minted by a different store instance, or a
    /// [`crate::CheckpointJob`] run against a checkpoint store its core is not bound to.
    ForeignCheckpoint,
    /// The HA peer transport (TLS identity, listener, connection) failed.
    Transport,
    /// A WAL segment, checkpoint or log entry was written in another on-disk format
    /// version (a newer RustKube before a rollback). Refused at open before anything is
    /// pruned, scrubbed or written; the WAL refusal keeps its [`Error::wal`] source
    /// ([`rk_wal::WalErrorKind::UnsupportedFormat`]).
    UnsupportedFormat,
}

impl ErrorKind {
    /// Stable short name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wal => "wal",
            Self::CheckpointIo => "checkpoint-io",
            Self::CheckpointCorrupt => "checkpoint-corrupt",
            Self::EntryCorrupt => "entry-corrupt",
            Self::Replay => "replay",
            Self::Diverged => "diverged",
            Self::InvalidConfig => "invalid-config",
            Self::Closed => "closed",
            Self::VolatileFs => "volatile-fs",
            Self::ForeignCheckpoint => "foreign-checkpoint",
            Self::Transport => "transport",
            Self::UnsupportedFormat => "unsupported-format",
        }
    }
}

#[derive(Debug)]
struct Inner {
    kind: ErrorKind,
    detail: &'static str,
    wal: Option<WalError>,
    io: Option<io::Error>,
    codec: Option<CodecError>,
}

/// `rk-raft-store` error: one boxed pointer (8 bytes).
#[derive(Debug)]
pub struct Error(Box<Inner>);

const _: () = assert!(core::mem::size_of::<Error>() <= 24);
const _: () = assert!(core::mem::size_of::<Error>() == core::mem::size_of::<usize>());
const _: () = assert!(core::mem::size_of::<ErrorKind>() == 1);

#[cold]
#[inline(never)]
pub(crate) fn err(kind: ErrorKind, detail: &'static str) -> Error {
    Error(Box::new(Inner {
        kind,
        detail,
        wal: None,
        io: None,
        codec: None,
    }))
}

/// Wraps a WAL error: [`ErrorKind::Wal`], except a volatile-filesystem refusal, which is
/// [`ErrorKind::VolatileFs`] (the same kind a volatile checkpoint directory gets), and an
/// unsupported on-disk format, which is [`ErrorKind::UnsupportedFormat`].
#[cold]
#[inline(never)]
pub(crate) fn wal_err(detail: &'static str, e: WalError) -> Error {
    let kind = match e.kind() {
        WalErrorKind::VolatileFs => ErrorKind::VolatileFs,
        WalErrorKind::UnsupportedFormat => ErrorKind::UnsupportedFormat,
        _ => ErrorKind::Wal,
    };
    Error(Box::new(Inner {
        kind,
        detail,
        wal: Some(e),
        io: None,
        codec: None,
    }))
}

#[cold]
#[inline(never)]
pub(crate) fn io_err(detail: &'static str, e: io::Error) -> Error {
    Error(Box::new(Inner {
        kind: ErrorKind::CheckpointIo,
        detail,
        wal: None,
        io: Some(e),
        codec: None,
    }))
}

#[cold]
#[inline(never)]
pub(crate) fn codec_err(kind: ErrorKind, detail: &'static str, e: CodecError) -> Error {
    Error(Box::new(Inner {
        kind,
        detail,
        wal: None,
        io: None,
        codec: Some(e),
    }))
}

impl Error {
    /// The category.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.0.kind
    }

    /// Static human-readable detail.
    #[must_use]
    pub fn detail(&self) -> &'static str {
        self.0.detail
    }

    /// The underlying WAL error, if any.
    #[must_use]
    pub fn wal(&self) -> Option<&WalError> {
        self.0.wal.as_ref()
    }

    /// The underlying checkpoint I/O error, if any.
    #[must_use]
    pub fn io(&self) -> Option<&io::Error> {
        self.0.io.as_ref()
    }

    /// The underlying codec error, if any.
    #[must_use]
    pub fn codec(&self) -> Option<CodecError> {
        self.0.codec
    }

    /// Maps onto the `rk-store-api` contract: WAL errors keep their own mapping
    /// (`UncertainWrite` once bytes may be on media); everything else wrote nothing the
    /// caller could observe and is a retryable `Transient` (`503`).
    #[must_use]
    pub fn to_store_error(&self) -> StoreError {
        match &self.0.wal {
            Some(w) => w.to_store_error(),
            None if self.0.kind == ErrorKind::Diverged => StoreError::UncertainWrite,
            None => StoreError::Transient(self.0.kind.as_str()),
        }
    }
}

impl From<WalError> for Error {
    /// Same mapping as every internal WAL failure (`VolatileFs` stays `VolatileFs`).
    fn from(e: WalError) -> Self {
        wal_err("rk-wal", e)
    }
}

impl From<Error> for StoreError {
    fn from(e: Error) -> Self {
        e.to_store_error()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "rk-raft-store {}: {}",
            self.0.kind.as_str(),
            self.0.detail
        )?;
        if let Some(w) = &self.0.wal {
            write!(f, " ({w})")?;
        }
        if let Some(e) = &self.0.io {
            write!(f, " ({e})")?;
        }
        if let Some(c) = self.0.codec {
            write!(f, " ({c})")?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        if let Some(w) = &self.0.wal {
            return Some(w);
        }
        self.0
            .io
            .as_ref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

/// `Result` alias.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn volatile_wal_maps_to_volatile_fs() {
        let e = Error::from(rk_wal::error::err(WalErrorKind::VolatileFs, "tmpfs"));
        assert_eq!(e.kind(), ErrorKind::VolatileFs);
        assert_eq!(e.wal().unwrap().kind(), WalErrorKind::VolatileFs);
        let e = wal_err("open", rk_wal::error::err(WalErrorKind::Io, "eio"));
        assert_eq!(e.kind(), ErrorKind::Wal);
    }
}
