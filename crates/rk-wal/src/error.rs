//! Boxed, pointer-sized WAL error (`AGENTS.md` template 2).
//!
//! [`WalError`] is one 8-byte `Box` so every `Result<_, WalError>` on the commit path stays two
//! words; all constructors are `#[cold] #[inline(never)]` and take a `&'static str`, so the hot
//! path never formats.
//!
//! **Stickiness contract** (what `rk-raft-store-*` relies on):
//!
//! | kind | sticky? | on-disk effect of the failed call |
//! |---|---|---|
//! | [`WalErrorKind::RecordTooLarge`] | no | none, no index consumed |
//! | [`WalErrorKind::RingFull`] | no | none; retry after [`crate::Wal::advance_compacted_index`] |
//! | [`WalErrorKind::Io`] | **yes** (writer poisoned) | the frame may or may not be durable |
//! | [`WalErrorKind::PartialWrite`] | **yes** (writer poisoned) | a prefix of the batch's frames is durable |
//! | [`WalErrorKind::Poisoned`] | yes | none (an earlier `Io` / `PartialWrite` failure) |
//! | open-time kinds (`Locked`, `Layout`, `Corrupt`, `UnsupportedFormat`, `MissingPrefix`, `IndexRegression`, `VolatileFs`, `NoDurableMode`, `InvalidConfig`) | — | refused before any byte is written |
//!
//! [`crate::WalEngine::commit`] guarantees: an `Err` with [`crate::WalEngine::is_poisoned`]
//! still `false` wrote **no frame and no segment header** (the batch's indexes may be reused;
//! only next-slot preparation, which clears unused space, may have run); every failure after
//! the first frame or header byte reached the store poisons the engine.

use core::fmt;
use std::io;

use rk_store_api::StoreError;

/// Error category. `Copy`, one byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WalErrorKind {
    /// Invalid configuration or API misuse (geometry, compaction beyond the durable index, ...).
    InvalidConfig,
    /// A record exceeds [`crate::frame::max_single_record_len`]. Non-sticky, no index consumed.
    RecordTooLarge,
    /// Activating the next ring slot would overwrite records above the compacted index.
    /// Non-sticky backpressure: nothing was written, the batch's indexes were released.
    RingFull,
    /// Another writer holds the exclusive WAL directory lock.
    Locked,
    /// The on-disk ring does not match the configuration or is unsafe to use (segment length
    /// mismatch, shrinking ring, non-canonical / non-UTF-8 `seg-*.wal`, symlink, non-regular
    /// file, two slots sharing one `(dev, ino)`).
    Layout,
    /// Recovery found a chain break, a corrupt (non-zero, invalid) segment header, or a damaged
    /// frame followed by later valid frames of the newest segment
    /// ([`WalError::damaged_frame_location`] names it). The WAL
    /// refuses to start and leaves every byte untouched (unless the caller opted into
    /// [`crate::ChainBreakPolicy::TruncateToPrefix`]).
    Corrupt,
    /// A segment was written in another on-disk format version (a newer RustKube, before a
    /// rollback) or carries a CRC-valid record kind this build does not know. Refused before
    /// any byte is written under **every** [`crate::ChainBreakPolicy`]: the segment is never
    /// scrubbed. [`WalError::found_format_version`] names the version found on disk.
    UnsupportedFormat,
    /// The recovered log starts above `compacted_index + 1`: uncompacted history
    /// `compacted_index + 1 .. first_index` is missing (the oldest segment header was damaged or
    /// zeroed). Refused before any byte is written under **every** [`crate::ChainBreakPolicy`].
    MissingPrefix,
    /// `compacted_index` is above the recovered durable index although the recovered chain is
    /// intact and holds records: the checkpoint claims history the WAL never made durable (or a
    /// torn tail cut below it). Refused before any byte is written.
    IndexRegression,
    /// Replay asked for an index below the oldest retained record or above the durable index.
    IndexUnavailable,
    /// `u64` record index / frame sequence / epoch exhausted.
    IndexExhausted,
    /// The WAL directory lives on a volatile filesystem (`tmpfs` / `ramfs`).
    VolatileFs,
    /// The start-up probe found no durable sync mode.
    NoDurableMode,
    /// The block device failed a read, write or durability barrier. Sticky for the writer.
    Io,
    /// A commit failed after some of its frames were already durable (never `RingFull`
    /// routing: those indexes are taken). Sticky for the writer.
    PartialWrite,
    /// The writer failed earlier with [`WalErrorKind::Io`] / [`WalErrorKind::PartialWrite`];
    /// reopen to recover.
    Poisoned,
}

impl WalErrorKind {
    /// Stable short name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidConfig => "invalid-config",
            Self::RecordTooLarge => "record-too-large",
            Self::RingFull => "ring-full",
            Self::Locked => "locked",
            Self::Layout => "layout",
            Self::Corrupt => "corrupt",
            Self::UnsupportedFormat => "unsupported-format",
            Self::MissingPrefix => "missing-prefix",
            Self::IndexRegression => "index-regression",
            Self::IndexUnavailable => "index-unavailable",
            Self::IndexExhausted => "index-exhausted",
            Self::VolatileFs => "volatile-fs",
            Self::NoDurableMode => "no-durable-mode",
            Self::Io => "io",
            Self::PartialWrite => "partial-write",
            Self::Poisoned => "poisoned",
        }
    }

    /// `true` when the writer must be reopened after this error.
    #[must_use]
    pub const fn is_sticky(self) -> bool {
        matches!(self, Self::Io | Self::PartialWrite | Self::Poisoned)
    }
}

#[derive(Debug)]
struct ErrorInner {
    kind: WalErrorKind,
    detail: &'static str,
    source: Option<io::Error>,
    found_version: Option<u8>,
    /// `(slot, byte offset)` of the damaged frame for [`interior_damage`].
    location: Option<(u32, u64)>,
}

/// WAL error: one boxed pointer (8 bytes).
#[derive(Debug)]
pub struct WalError(Box<ErrorInner>);

const _: () = assert!(core::mem::size_of::<WalError>() <= 24);
const _: () = assert!(core::mem::size_of::<WalError>() == core::mem::size_of::<usize>());
const _: () = assert!(core::mem::size_of::<WalErrorKind>() == 1);
const _: () = assert!(core::mem::size_of::<core::result::Result<u64, WalError>>() <= 16);

/// Builds a [`WalError`] off the hot path.
#[cold]
#[inline(never)]
#[must_use]
pub fn err(kind: WalErrorKind, detail: &'static str) -> WalError {
    WalError(Box::new(ErrorInner {
        kind,
        detail,
        source: None,
        found_version: None,
        location: None,
    }))
}

/// Builds a [`WalError`] carrying an OS error.
#[cold]
#[inline(never)]
#[must_use]
pub fn io_err(kind: WalErrorKind, detail: &'static str, source: io::Error) -> WalError {
    WalError(Box::new(ErrorInner {
        kind,
        detail,
        source: Some(source),
        found_version: None,
        location: None,
    }))
}

/// Builds the [`WalErrorKind::UnsupportedFormat`] refusal for a segment whose header carries
/// format version `found` (`None`: a CRC-valid frame with an unknown record kind).
#[cold]
#[inline(never)]
#[must_use]
pub fn unsupported_format(found: Option<u8>) -> WalError {
    let detail = match found {
        Some(v) if v > crate::frame::FORMAT_VERSION_LARGE => {
            "WAL segment was written by a newer RustKube on-disk format; refusing to start \
             (nothing modified): run the newer binary again, or restore a snapshot taken with \
             this version"
        }
        Some(_) => {
            "WAL segment uses an older, unsupported on-disk format; refusing to start \
             (nothing modified): restore a snapshot taken with a supported version"
        }
        None => {
            "WAL frame carries a record kind unknown to this build (written by a newer \
             RustKube); refusing to start (nothing modified): run the newer binary again"
        }
    };
    WalError(Box::new(ErrorInner {
        kind: WalErrorKind::UnsupportedFormat,
        detail,
        source: None,
        found_version: found,
        location: None,
    }))
}

/// Builds the [`WalErrorKind::Corrupt`] refusal for tail damage: the frame at `offset` of ring
/// slot `slot` (file `seg-NNNN.wal`) is invalid and a torn final append cannot explain it (a
/// later write follows it, or it is damaged with every sector written), so truncating there
/// could hide acknowledged records (see [`crate::recovery`], step 3a, and
/// [`crate::InteriorDamage`] for the false-alarm cases). Only raised under
/// [`crate::ChainBreakPolicy::Refuse`].
#[cold]
#[inline(never)]
#[must_use]
pub fn interior_damage(slot: u32, offset: u64) -> WalError {
    WalError(Box::new(ErrorInner {
        kind: WalErrorKind::Corrupt,
        detail: "newest WAL segment ends in a damaged frame that a torn final write cannot \
                 explain (data written after it, or every sector of it written): acknowledged \
                 records may be lost; refusing to start (nothing modified): check the device \
                 (a write cut by a device that garbles sectors also lands here), then keep or \
                 restore the WAL from a snapshot or a healthy peer",
        source: None,
        found_version: None,
        location: Some((slot, offset)),
    }))
}

impl WalError {
    /// For interior damage ([`WalErrorKind::Corrupt`]): the ring slot and byte offset of the
    /// first damaged frame.
    #[must_use]
    pub fn damaged_frame_location(&self) -> Option<(u32, u64)> {
        self.0.location
    }

    /// The category.
    #[must_use]
    pub fn kind(&self) -> WalErrorKind {
        self.0.kind
    }

    /// Static human-readable detail.
    #[must_use]
    pub fn detail(&self) -> &'static str {
        self.0.detail
    }

    /// For [`WalErrorKind::UnsupportedFormat`]: the on-disk format version found.
    #[must_use]
    pub fn found_format_version(&self) -> Option<u8> {
        self.0.found_version
    }

    /// Raw OS errno, when the error came from a syscall.
    #[must_use]
    pub fn raw_os_error(&self) -> Option<i32> {
        self.0.source.as_ref().and_then(io::Error::raw_os_error)
    }

    /// Maps the error onto the `rk-store-api` contract used by `rk-raft-store-*`:
    /// failures that provably wrote nothing are `Transient` (`503`, safe to retry);
    /// a device failure after submission is `UncertainWrite` (`504`, never an ack); a
    /// record over the frame cap is `EntityTooLarge` (`413`: nothing written, and a retry
    /// can never succeed).
    #[must_use]
    pub fn to_store_error(&self) -> StoreError {
        match self.kind() {
            WalErrorKind::Io | WalErrorKind::PartialWrite | WalErrorKind::Poisoned => {
                StoreError::UncertainWrite
            }
            WalErrorKind::RecordTooLarge => StoreError::EntityTooLarge,
            _ => StoreError::Transient(self.kind().as_str()),
        }
    }
}

impl From<io::Error> for WalError {
    #[cold]
    #[inline(never)]
    fn from(e: io::Error) -> Self {
        io_err(WalErrorKind::Io, "I/O error", e)
    }
}

impl From<rustix::io::Errno> for WalError {
    #[cold]
    #[inline(never)]
    fn from(e: rustix::io::Errno) -> Self {
        io_err(WalErrorKind::Io, "I/O error", io::Error::from(e))
    }
}

impl From<WalError> for StoreError {
    fn from(e: WalError) -> Self {
        e.to_store_error()
    }
}

impl fmt::Display for WalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rk-wal {}: {}", self.0.kind.as_str(), self.0.detail)?;
        if let Some(v) = self.0.found_version {
            write!(
                f,
                " [on-disk WAL format v{v}, this build reads v{}..=v{}]",
                crate::frame::FORMAT_VERSION,
                crate::frame::FORMAT_VERSION_LARGE
            )?;
        }
        if let Some((slot, off)) = self.0.location {
            write!(
                f,
                " [segment {}{slot:04}{} (slot {slot}), frame offset {off}]",
                crate::device::SEGMENT_PREFIX,
                crate::device::SEGMENT_SUFFIX
            )?;
        }
        if let Some(src) = &self.0.source {
            write!(f, " ({src})")?;
        }
        Ok(())
    }
}

impl std::error::Error for WalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0
            .source
            .as_ref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

/// `Result` alias.
pub type Result<T> = core::result::Result<T, WalError>;
