//! [`LinuxDirectStore`]: the production [`BlockStore`] — a directory of preallocated
//! `seg-NNNN.wal` files (reading as zeros when new) written with `O_DIRECT` and a
//! probe-selected durability strategy. Every syscall goes through `rustix`, so the crate stays
//! `forbid(unsafe_code)`.
//!
//! **Open (read-only until [`BlockStore::prepare_for_writes`]):**
//! 1. Create the directory and any missing ancestors durably (`fsync` each new entry's parent).
//! 2. Take a **non-blocking exclusive `flock`** on the directory (held for the store's
//!    lifetime; a second writer fails with [`WalErrorKind::Locked`] before reading anything).
//! 3. Refuse a volatile filesystem (`tmpfs` / `ramfs`) unless
//!    [`LinuxStoreConfig::allow_volatile`] ([`WalErrorKind::VolatileFs`]).
//! 4. Validate every existing `seg-*.wal` entry of the **locked directory fd** (`getdents`
//!    on that fd, `fstatat(AT_SYMLINK_NOFOLLOW)` relative to it), matching the name on **raw
//!    bytes** (so a non-UTF-8 name is refused, never ignored): canonical `seg-NNNN.wal`, slot
//!    inside the ring (a shrinking ring is refused), regular file, not a symlink, exact
//!    `segment_len`, and one distinct `(st_dev, st_ino)` per slot (hard links refused) — all
//!    [`WalErrorKind::Layout`]. The `(st_dev, st_ino)` of every slot is recorded.
//! 5. Open existing slots read-only for recovery with `openat(dir_fd, O_NOFOLLOW)`; each fd's
//!    `fstat` identity must equal the recorded one. Missing slots read as zeros.
//!
//! **Every** segment open / create / rename / reopen is relative to the locked `dir_fd` —
//! never via the configured pathname — so swapping the directory (or a path component above
//! it) after the lock was taken cannot redirect the WAL.
//!
//! **Prepare (after recovery accepted the ring):** set `FS_NOCOW_FL` on the directory and
//! re-read it ([`NocowStatus`]); unlink stale `.rk-wal-probe-*` files left by a crashed
//! probe (safe: the probe always runs under the directory `flock`); unless the mode is fixed,
//! either reuse the pick persisted for this exact storage identity after it passes this
//! start's coherency check ([`crate::probe_cache`]: durable writes with that mode, every frame
//! read back intact) or run the full start-up sync-mode probe ([`crate::probe`]) and persist
//! its pick; create *missing* slots atomically
//! ([`create_segments_atomically`]: `.tmp`, metadata-only [`preallocate_new`], `fsync`,
//! `RENAME_NOREPLACE`; all `*at(dir_fd)`); **always** `fsync`
//! the directory (even when nothing was created: a previous run may have crashed between its
//! final rename and its directory `fsync`); reopen every slot with the mode's flags via
//! `openat(dir_fd, O_NOFOLLOW)` and require the `(st_dev, st_ino)` recorded at validation (or
//! at creation); read back the **effective** `+C` of every segment inode ([`EffectiveNocow`]).
//! Existing segments are never deleted, truncated or recreated.
//!
//! **Bounded start-up I/O:** creating the ring writes **no data blocks**. Each new segment is
//! sized with `fallocate(mode 0)` (reserved, unwritten extents: `st_size == segment_len`,
//! reads return zeros, `ENOSPC` surfaces at start-up, `O_DIRECT` writes work immediately), or
//! `ftruncate` (holes, also reading as zeros) where `fallocate` is unsupported. All missing
//! slots are allocated before the first `fsync`, so on a journaling filesystem the whole ring
//! costs about one metadata commit instead of `slots × segment_len` bytes of zeros plus one
//! data-flushing `fsync` per segment (8 × 64 MiB = 512 MiB per HA voter before this). The
//! trade-off: the first write into each block of a new segment converts an unwritten extent,
//! which the durable write also commits; once the ring has wrapped, every write is a plain
//! overwrite again.
//!
//! **`O_DIRECT` transfers:** every offset, length and buffer is [`BLOCK`]-aligned
//! (`debug_assert!`ed); a short `pwrite` / `pread` that is not a whole number of blocks is
//! reported as [`WalErrorKind::Io`] immediately instead of being retried from a misaligned
//! position (which would only fail with `EINVAL`).

use core::ffi::CStr;
use std::fs::{self, File};
use std::io::{self, Write as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FallocateFlags, FileType, FlockOperation, IFlags, Mode, OFlags, Stat};
use rustix::io::{Errno, ReadWriteFlags};

use crate::error::{Result, WalErrorKind, err};
use crate::frame::BLOCK;
use crate::io::{BlockStore, Geometry};
use crate::probe::{
    PROBE_FILE_PREFIX, ProbeConfig, ProbeOutcome, ProbeReport, check_mode, probe_in_dir,
};
use crate::probe_cache::{self, CacheMiss, CacheOutcome, CacheWrite, ProbeCache, StorageIdentity};

// ---------------------------------------------------------------------------------------------
// Filesystem detection & FS_NOCOW_FL.
// ---------------------------------------------------------------------------------------------

/// Filesystem under the WAL directory (`fstatfs(2)` `f_type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsKind {
    /// `BTRFS_SUPER_MAGIC`.
    Btrfs,
    /// `EXT4_SUPER_MAGIC` (also ext2/ext3).
    Ext4,
    /// `XFS_SUPER_MAGIC`.
    Xfs,
    /// `TMPFS_MAGIC` (volatile).
    Tmpfs,
    /// `RAMFS_MAGIC` (volatile).
    Ramfs,
    /// Anything else, with its magic.
    Other(u32),
}

impl FsKind {
    /// Short label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Btrfs => "btrfs",
            Self::Ext4 => "ext4",
            Self::Xfs => "xfs",
            Self::Tmpfs => "tmpfs",
            Self::Ramfs => "ramfs",
            Self::Other(_) => "other",
        }
    }

    /// `true` for memory-backed filesystems whose contents never survive power loss.
    #[must_use]
    pub fn is_volatile(self) -> bool {
        matches!(self, Self::Tmpfs | Self::Ramfs)
    }
}

/// Detects the filesystem of an open file or directory.
pub fn fs_kind<Fd: AsFd>(fd: Fd) -> Result<FsKind> {
    let st = rustix::fs::fstatfs(fd)?;
    // `f_type` is `__fsword_t` (`i64` on x86_64 / aarch64, other widths elsewhere) but every
    // filesystem magic is a 32-bit constant (statfs(2)): keep the low 32 bits deliberately.
    #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
    let magic = st.f_type as u32;
    Ok(match magic {
        0x9123_683E => FsKind::Btrfs,
        0xEF53 => FsKind::Ext4,
        0x5846_5342 => FsKind::Xfs,
        0x0102_1994 => FsKind::Tmpfs,
        0x8584_58F6 => FsKind::Ramfs,
        m => FsKind::Other(m),
    })
}

/// Outcome of requesting `FS_NOCOW_FL` (`chattr +C`) on the WAL directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NocowStatus {
    /// Absent before, set now (verified by re-reading `FS_IOC_GETFLAGS`).
    Set,
    /// Already present.
    AlreadySet,
    /// Not requested (CoW control arm); flags untouched.
    NotRequested,
    /// `FS_IOC_SETFLAGS` succeeded but the flag did not stick.
    Ignored,
    /// `FS_IOC_{GET,SET}FLAGS` rejected (ext4/xfs/tmpfs): graceful fallback, those filesystems
    /// overwrite in place anyway.
    Unsupported(i32),
}

impl NocowStatus {
    /// Short label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Set => "set",
            Self::AlreadySet => "already",
            Self::NotRequested => "off",
            Self::Ignored => "ignored",
            Self::Unsupported(_) => "unsupported",
        }
    }
}

/// Sets `FS_NOCOW_FL` on `fd` (a directory or an **empty** file) and verifies it stuck.
pub fn set_nocow<Fd: AsFd>(fd: Fd) -> NocowStatus {
    let fd = fd.as_fd();
    let flags = match rustix::fs::ioctl_getflags(fd) {
        Ok(f) => f,
        Err(e) => return NocowStatus::Unsupported(e.raw_os_error()),
    };
    if flags.contains(IFlags::NOCOW) {
        return NocowStatus::AlreadySet;
    }
    if let Err(e) = rustix::fs::ioctl_setflags(fd, flags | IFlags::NOCOW) {
        return NocowStatus::Unsupported(e.raw_os_error());
    }
    match rustix::fs::ioctl_getflags(fd) {
        Ok(f) if f.contains(IFlags::NOCOW) => NocowStatus::Set,
        Ok(_) => NocowStatus::Ignored,
        Err(e) => NocowStatus::Unsupported(e.raw_os_error()),
    }
}

/// Clears an inherited `FS_NOCOW_FL` on an **empty** file; returns the effective flag.
pub fn clear_nocow<Fd: AsFd>(fd: Fd) -> Option<bool> {
    let fd = fd.as_fd();
    let flags = rustix::fs::ioctl_getflags(fd).ok()?;
    if flags.contains(IFlags::NOCOW) {
        let _ignored = rustix::fs::ioctl_setflags(fd, flags & !IFlags::NOCOW);
    }
    has_nocow(fd)
}

/// `Some(true)` when `FS_NOCOW_FL` is present, `None` when flags are unreadable.
#[must_use]
pub fn has_nocow<Fd: AsFd>(fd: Fd) -> Option<bool> {
    rustix::fs::ioctl_getflags(fd)
        .ok()
        .map(|f| f.contains(IFlags::NOCOW))
}

/// Effective `FS_NOCOW_FL` across the segment **inodes**, read back after create / reuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectiveNocow {
    /// Every segment carries `+C`.
    On,
    /// No segment carries `+C`.
    Off,
    /// Some do, some do not (reused CoW segments in a now-`+C` directory).
    Mixed,
    /// Flags unreadable or nothing inspected yet.
    Unknown,
}

impl EffectiveNocow {
    /// Folds one inode's flag into the aggregate.
    #[must_use]
    pub fn merge(self, inode: Option<bool>, first: bool) -> Self {
        let this = match inode {
            Some(true) => Self::On,
            Some(false) => Self::Off,
            None => Self::Unknown,
        };
        match (first, self, this) {
            (true, _, t) => t,
            (false, Self::Unknown, _) | (false, _, Self::Unknown) => Self::Unknown,
            (false, a, b) if a == b => a,
            _ => Self::Mixed,
        }
    }

    /// Short label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
            Self::Mixed => "mixed",
            Self::Unknown => "unknown",
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Directory & segment files.
// ---------------------------------------------------------------------------------------------

/// Creates `dir` and missing ancestors so the new entries are durable (each directory's
/// parent is `fsync`ed, top down). Returns `true` when this call created anything.
///
/// **Single-level leaf creation & mandatory parent `fsync` policy** (spike contract 12) —
/// only the final directory `dir` is created (`parent_dir(dir)` must already exist, avoiding
/// multi-level `mkdir -p` where an intermediate ancestor could survive a crash unsynced), and
/// *every* parent `fsync` failure, `EACCES` / `EPERM` included, is returned:
/// * **Entry created here** → `parent_dir(dir)` is `fsync`ed; on failure the newly created
///   empty directory is removed again (best effort) before the error is returned.
/// * **`dir` already exists (non-symlink directory)** → its parent is still re-`fsync`ed: the
///   entry may come from an earlier call that `mkdir`ed it and then crashed before the parent
///   `fsync`, so existence alone never proves the entry is durable.
///
/// Deployments that pre-provision the WAL directory must therefore ensure its immediate parent
/// exists and grant the WAL process read (`r`) and search (`x`) on that parent.
pub fn create_dir_durable(dir: &Path) -> Result<bool> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    let created = match builder.create(dir) {
        Ok(()) => true,
        Err(e)
            if e.kind() == io::ErrorKind::AlreadyExists
                && fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) =>
        {
            false
        }
        Err(e) => return Err(e.into()),
    };
    if let Err(e) = sync_dir(parent_dir(dir)) {
        if created {
            drop(fs::remove_dir(dir));
        }
        return Err(e);
    }
    Ok(created)
}

/// The directory whose entry names `p` (`.` for a bare relative name, `/` for root).
fn parent_dir(p: &Path) -> &Path {
    p.parent()
        .filter(|q| !q.as_os_str().is_empty())
        .unwrap_or_else(|| {
            if p.is_absolute() {
                Path::new("/")
            } else {
                Path::new(".")
            }
        })
}

/// Opens `dir` as a directory fd without following a final symlink.
pub fn open_dir(dir: &Path) -> Result<OwnedFd> {
    Ok(rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

/// Non-blocking exclusive `flock(2)` on `fd`; released when the open file description closes.
pub fn lock_exclusive(fd: &OwnedFd) -> Result<()> {
    match rustix::fs::flock(fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(()),
        Err(Errno::WOULDBLOCK) => Err(err(
            WalErrorKind::Locked,
            "WAL directory is locked by another writer",
        )),
        Err(e) => Err(e.into()),
    }
}

/// `fsync(2)` a directory so new / renamed entries are durable.
pub fn sync_dir(dir: &Path) -> Result<()> {
    Ok(File::open(dir)?.sync_all()?)
}

/// File-name prefix of ring slots (`seg-0000.wal`).
pub const SEGMENT_PREFIX: &str = "seg-";
/// File-name suffix of ring slots.
pub const SEGMENT_SUFFIX: &str = ".wal";

/// Path of ring slot `slot` inside `dir` (diagnostics / tests; the store itself only ever
/// opens segments relative to its locked directory fd).
#[must_use]
pub fn segment_path(dir: &Path, slot: u32) -> PathBuf {
    dir.join(format!("{SEGMENT_PREFIX}{slot:04}{SEGMENT_SUFFIX}"))
}

/// A NUL-terminated `seg-NNNN.wal[.tmp]` entry name built on the stack (no allocation).
#[derive(Clone, Copy, Debug)]
pub struct SegmentFileName {
    buf: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SegmentFileName>() <= 32);

impl SegmentFileName {
    /// `seg-NNNN.wal`, or `seg-NNNN.wal.tmp` when `tmp`.
    #[must_use]
    pub fn new(slot: u32, tmp: bool) -> Self {
        let mut buf = [0u8; 32];
        let suffix = if tmp { ".tmp" } else { "" };
        // At most 4 + 10 + 4 + 4 bytes: always fits with room for the NUL terminator.
        let mut w = buf.get_mut(..31).unwrap_or_default();
        let _ignored = write!(w, "{SEGMENT_PREFIX}{slot:04}{SEGMENT_SUFFIX}{suffix}");
        Self { buf }
    }

    /// The name as a C string.
    #[must_use]
    pub fn as_cstr(&self) -> &CStr {
        CStr::from_bytes_until_nul(&self.buf).unwrap_or_default()
    }
}

/// `(st_dev, st_ino)` of a stat result.
#[must_use]
#[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
pub fn inode_id(st: &Stat) -> (u64, u64) {
    (st.st_dev as u64, st.st_ino as u64)
}

fn is_regular(st: &Stat) -> bool {
    FileType::from_raw_mode(st.st_mode).is_file()
}

fn stat_len(st: &Stat) -> u64 {
    u64::try_from(st.st_size).unwrap_or(0)
}

/// A `seg-*.wal` directory entry name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentName {
    /// Canonical `seg-NNNN.wal`.
    Slot(u32),
    /// Matches `seg-*.wal` on raw bytes but is not canonical (non-UTF-8, non-digit, wrong
    /// zero padding): refused at open.
    NonCanonical,
}

/// Stack-only `fmt::Write` sink: the canonical-name check formats `slot` without the heap
/// allocation `format!` would do for every directory entry at open.
struct NameBuf<'a> {
    buf: &'a mut [u8],
    at: usize,
}

impl core::fmt::Write for NameBuf<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.at.checked_add(s.len()).ok_or(core::fmt::Error)?;
        let dst = self.buf.get_mut(self.at..end).ok_or(core::fmt::Error)?;
        dst.copy_from_slice(s.as_bytes());
        self.at = end;
        Ok(())
    }
}

/// `d == format!("{slot:04}")` without allocating (`d` holds only ASCII digits).
fn canonical_segment_digits(d: &str, slot: u32) -> bool {
    let mut tmp = [0u8; 10];
    let mut w = NameBuf {
        buf: &mut tmp,
        at: 0,
    };
    if core::fmt::write(&mut w, format_args!("{slot:04}")).is_err() {
        return false;
    }
    let at = w.at;
    tmp.get(..at) == Some(d.as_bytes())
}

/// Parses a directory entry name on **raw bytes**; `None` for files unrelated to the ring.
#[must_use]
pub fn parse_segment_name(raw: &[u8]) -> Option<SegmentName> {
    let digits = raw
        .strip_prefix(SEGMENT_PREFIX.as_bytes())?
        .strip_suffix(SEGMENT_SUFFIX.as_bytes())?;
    let slot = core::str::from_utf8(digits)
        .ok()
        .filter(|d| d.len() >= 4 && d.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|d| {
            d.parse::<u32>()
                .ok()
                .filter(|&s| canonical_segment_digits(d, s))
        });
    Some(slot.map_or(SegmentName::NonCanonical, SegmentName::Slot))
}

/// Creates a **new** private file (`0o600`, `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`).
pub fn create_private_file(path: &Path) -> Result<File> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?;
    Ok(File::from(fd))
}

/// Opens ring slot `slot` relative to `dir` with `flags | O_NOFOLLOW | O_CLOEXEC` and checks
/// that the opened inode is a regular file of `len` bytes whose `(st_dev, st_ino)` equals
/// `expect` (the identity recorded when the slot was validated or created).
pub fn open_segment_at(
    dir: BorrowedFd<'_>,
    slot: u32,
    flags: OFlags,
    len: u64,
    expect: (u64, u64),
) -> Result<OwnedFd> {
    let name = SegmentFileName::new(slot, false);
    let fd = rustix::fs::openat(
        dir,
        name.as_cstr(),
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        if e == Errno::LOOP {
            err(WalErrorKind::Layout, "segment entry is a symlink")
        } else {
            e.into()
        }
    })?;
    let st = rustix::fs::fstat(&fd)?;
    if !is_regular(&st) || stat_len(&st) != len {
        return Err(err(
            WalErrorKind::Layout,
            "segment is not a regular file of segment_len bytes",
        ));
    }
    if inode_id(&st) != expect {
        return Err(err(
            WalErrorKind::Layout,
            "segment inode changed since recovery validation (entry swapped)",
        ));
    }
    Ok(fd)
}

/// Applies (`want_nocow`) or clears `FS_NOCOW_FL` on a freshly created, **empty** file (the
/// flag only takes effect while the file has no extents). Returns the effective `+C`.
fn apply_nocow_empty(f: &File, want_nocow: bool) -> Option<bool> {
    if want_nocow {
        let _ = set_nocow(f);
        has_nocow(f)
    } else {
        clear_nocow(f)
    }
}

/// How [`preallocate_new`] sized a new file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prealloc {
    /// `fallocate(mode 0)`: blocks reserved as unwritten extents (no data written).
    Fallocate,
    /// `ftruncate`: sparse file (the filesystem rejected `fallocate` with `EOPNOTSUPP` /
    /// `ENOSYS`); blocks are allocated by the first durable write into them.
    Truncate,
}

/// Sizes a freshly created, **empty** file to `len` bytes **without writing any data**: NOCOW
/// is applied / cleared first (while the file is empty), then `fallocate(fd, 0, 0, len)`
/// reserves the extents — `st_size == len`, every byte reads as zero, `ENOSPC` is reported now
/// rather than mid-run — falling back to `ftruncate(len)` when the filesystem does not support
/// `fallocate`. Does **not** `fsync`: [`create_segments_atomically`] syncs a whole batch so a
/// journaling filesystem commits every new segment's metadata together. Returns the effective
/// `+C` read back from the inode and how the file was sized.
pub fn preallocate_new(f: &File, len: u64, want_nocow: bool) -> Result<(Option<bool>, Prealloc)> {
    let nocow = apply_nocow_empty(f, want_nocow);
    let how = loop {
        match rustix::fs::fallocate(f, FallocateFlags::empty(), 0, len) {
            Ok(()) => break Prealloc::Fallocate,
            Err(Errno::INTR) => {}
            Err(Errno::OPNOTSUPP | Errno::NOSYS) => {
                retry_intr(|| rustix::fs::ftruncate(f, len))?;
                break Prealloc::Truncate;
            }
            Err(e) => return Err(e.into()),
        }
    };
    Ok((nocow, how))
}

/// Fills a freshly created, **empty** file with `len` zero bytes (real data extents, not
/// `fallocate` unwritten extents) and `fsync`s it. NOCOW is applied / cleared first, while the
/// file is empty. Returns the effective `+C` read back from the inode.
///
/// Used only for the small start-up **probe** file (`(warmup + iterations) × 4 KiB`), so every
/// sync mode is timed against the same, already-written extent state; ring segments use the
/// metadata-only [`preallocate_new`].
pub fn zero_fill_new(f: &mut File, len: u64, want_nocow: bool) -> Result<Option<bool>> {
    let nocow = apply_nocow_empty(f, want_nocow);
    // One shared read-only zero chunk (16 KiB keeps `.rodata` compact; an immutable
    // `static` goes into `.rodata`, not `.bss`, and the startup probe file is small).
    static ZEROS: [u8; 16 * 1024] = [0u8; 16 * 1024];
    let chunk = &ZEROS;
    let mut left = len;
    while left > 0 {
        let n = usize::try_from(left.min(chunk.len() as u64)).unwrap_or(chunk.len());
        f.write_all(chunk.get(..n).unwrap_or_default())?;
        left -= n as u64;
    }
    f.sync_all()?;
    Ok(nocow)
}

/// Creates a **new** private file named `name` relative to `dir`
/// (`0o600`, `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`).
pub fn create_private_file_at(dir: BorrowedFd<'_>, name: &CStr) -> Result<File> {
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?;
    Ok(File::from(fd))
}

/// `unlinkat(dir, name)`, treating an already missing entry as success.
pub fn unlink_at(dir: BorrowedFd<'_>, name: &CStr) -> Result<()> {
    match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Creates slot `slot` atomically: [`create_segments_atomically`] for one slot.
pub fn create_segment_atomically(
    dir: BorrowedFd<'_>,
    slot: u32,
    len: u64,
    nocow: bool,
) -> Result<(u64, u64)> {
    create_segments_atomically(dir, &[slot], len, nocow)?
        .into_iter()
        .next()
        .ok_or_else(|| err(WalErrorKind::Io, "segment creation returned no inode"))
}

/// Creates every slot of `slots` as `seg-NNNN.wal.tmp` ([`preallocate_new`]: metadata only,
/// no data blocks written), `fsync`s each, and renames it into place with `RENAME_NOREPLACE` —
/// every step relative to the locked directory fd `dir` — so a crash mid-creation never leaves
/// a short segment under a recognised name. Leftover `.tmp` entries (never segment names) are
/// removed first. All files are sized **before** the first `fsync`, so on ext4 / xfs the first
/// `fsync` commits the whole batch's metadata and the rest find it already durable. On error
/// every `.tmp` of the batch is removed again (best effort); renamed slots stay (the caller
/// re-validates on the next open). Returns each new segment's `(st_dev, st_ino)` in `slots`
/// order; the caller `fsync`s the directory.
pub fn create_segments_atomically(
    dir: BorrowedFd<'_>,
    slots: &[u32],
    len: u64,
    nocow: bool,
) -> Result<Vec<(u64, u64)>> {
    let res = create_batch(dir, slots, len, nocow);
    if res.is_err() {
        for &slot in slots {
            drop(unlink_at(dir, SegmentFileName::new(slot, true).as_cstr()));
        }
    }
    res
}

fn create_batch(
    dir: BorrowedFd<'_>,
    slots: &[u32],
    len: u64,
    nocow: bool,
) -> Result<Vec<(u64, u64)>> {
    let mut files = Vec::with_capacity(slots.len());
    for &slot in slots {
        let tmp = SegmentFileName::new(slot, true);
        unlink_at(dir, tmp.as_cstr())?;
        let f = create_private_file_at(dir, tmp.as_cstr())?;
        preallocate_new(&f, len, nocow)?;
        files.push(f);
    }
    let mut ids = Vec::with_capacity(files.len());
    // PERF-ALLOW(durable-write-in-loop): one-time ring bootstrap; each distinct new segment file must be fsynced before atomic rename into place.
    for f in &files {
        f.sync_all()?;
        ids.push(inode_id(&rustix::fs::fstat(f)?));
    }
    drop(files);
    for &slot in slots {
        rename_noreplace(dir, slot)?;
    }
    Ok(ids)
}

/// Renames `seg-NNNN.wal.tmp` to `seg-NNNN.wal` without replacing an existing entry.
fn rename_noreplace(dir: BorrowedFd<'_>, slot: u32) -> Result<()> {
    let name = SegmentFileName::new(slot, false);
    let tmp = SegmentFileName::new(slot, true);
    match rustix::fs::renameat_with(
        dir,
        tmp.as_cstr(),
        dir,
        name.as_cstr(),
        rustix::fs::RenameFlags::NOREPLACE,
    ) {
        Ok(()) => Ok(()),
        // No RENAME_NOREPLACE support: we hold the directory lock and validated the slot as
        // missing, so a plain rename after a final existence check is equivalent.
        Err(Errno::INVAL)
            if matches!(
                rustix::fs::statat(dir, name.as_cstr(), AtFlags::SYMLINK_NOFOLLOW),
                Err(Errno::NOENT)
            ) =>
        {
            // PERF-ALLOW(unfsynced-dir-rename): create_segments_atomically batches renames; the caller fsyncs the directory once after the batch.
            rustix::fs::renameat(dir, tmp.as_cstr(), dir, name.as_cstr())?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Unlinks every `.rk-wal-probe-*` entry of `dir` (leftovers of a probe that crashed before
/// its RAII guard ran). Callers hold the directory `flock`, which every probe also holds, so
/// no live probe file can be removed. Returns how many entries were removed.
pub fn sweep_stale_probes(dir: BorrowedFd<'_>) -> Result<u32> {
    let mut removed = 0u32;
    for entry in rustix::fs::Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if !name.to_bytes().starts_with(PROBE_FILE_PREFIX.as_bytes()) {
            continue;
        }
        match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
            Ok(()) => removed = removed.saturating_add(1),
            // A directory squatting on the prefix is left alone; a vanished entry is fine.
            Err(Errno::NOENT | Errno::ISDIR | Errno::PERM) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(removed)
}

/// Validates every existing `seg-*.wal` entry of the directory fd `dir` against `geo`
/// (read-only) and returns, per slot, the `(st_dev, st_ino)` of the existing segment
/// (module docs, step 4).
pub fn existing_slots(dir: BorrowedFd<'_>, geo: Geometry) -> Result<Vec<Option<(u64, u64)>>> {
    let slots = usize::try_from(geo.slots).unwrap_or(0);
    let mut present: Vec<Option<(u64, u64)>> = vec![None; slots];
    let mut inodes: Vec<(u64, u64)> = Vec::with_capacity(slots);
    for entry in rustix::fs::Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(parsed) = parse_segment_name(name.to_bytes()) else {
            continue;
        };
        let SegmentName::Slot(slot) = parsed else {
            return Err(err(
                WalErrorKind::Layout,
                "non-canonical (or non-UTF-8) seg-*.wal name in WAL directory",
            ));
        };
        let Some(seen) = usize::try_from(slot).ok().and_then(|s| present.get_mut(s)) else {
            return Err(err(
                WalErrorKind::Layout,
                "existing segment beyond the configured ring (shrinking `slots` is refused)",
            ));
        };
        let st = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if !is_regular(&st) {
            return Err(err(
                WalErrorKind::Layout,
                "segment is not a regular file (symlink/dir/device refused)",
            ));
        }
        if stat_len(&st) != geo.segment_len {
            return Err(err(
                WalErrorKind::Layout,
                "existing segment length differs from segment_len",
            ));
        }
        let id = inode_id(&st);
        if inodes.contains(&id) {
            return Err(err(
                WalErrorKind::Layout,
                "two ring slots share one inode (hard-linked segments refused)",
            ));
        }
        inodes.push(id);
        *seen = Some(id);
    }
    Ok(present)
}

// ---------------------------------------------------------------------------------------------
// Sync modes.
// ---------------------------------------------------------------------------------------------

/// The true Linux `O_DSYNC` bit.
///
/// **Pitfall:** rustix 1.1.x's `linux_raw` backend defines `OFlags::DSYNC = O_SYNC`
/// (`0o4010000`, full file-integrity sync). The raw `0o10000` bit is identical on x86_64 /
/// aarch64 / riscv64; `F_GETFL` read-back is pinned by a unit test.
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
))]
pub const O_DSYNC_ONLY: OFlags = OFlags::from_bits_retain(0o10000);
/// Fallback for other architectures (rustix's `DSYNC`, possibly `O_SYNC`).
#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
)))]
pub const O_DSYNC_ONLY: OFlags = OFlags::DSYNC;

/// Durable-write strategies, in **preference order** (ties in the probe go to the earlier one).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SyncMode {
    /// `O_DIRECT` + `pwritev2(RWF_DSYNC)`: per-write FUA (ADR-023 preferred).
    DirectRwfDsync,
    /// `O_DIRECT | O_DSYNC` + `pwrite`.
    DirectODsync,
    /// `O_DIRECT` + `pwrite` + `fdatasync`.
    DirectFdatasync,
    /// Buffered `pwrite` + `fdatasync` (last-resort fallback).
    BufferedFdatasync,
}

impl SyncMode {
    /// All modes in preference order.
    pub const ALL: [Self; 4] = [
        Self::DirectRwfDsync,
        Self::DirectODsync,
        Self::DirectFdatasync,
        Self::BufferedFdatasync,
    ];

    /// Stable short name.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::DirectRwfDsync => "direct+rwf_dsync",
            Self::DirectODsync => "direct+o_dsync",
            Self::DirectFdatasync => "direct+fdatasync",
            Self::BufferedFdatasync => "buffered+fdatasync",
        }
    }

    /// Inverse of [`Self::label`].
    #[must_use]
    pub fn from_label(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.label() == s)
    }

    /// `true` when the mode bypasses the page cache (aligned I/O required).
    #[must_use]
    pub fn is_direct(self) -> bool {
        !matches!(self, Self::BufferedFdatasync)
    }

    /// `open(2)` flags of the mode.
    #[must_use]
    pub fn oflags(self) -> OFlags {
        let base = OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        match self {
            Self::DirectRwfDsync | Self::DirectFdatasync => base | OFlags::DIRECT,
            Self::DirectODsync => base | OFlags::DIRECT | O_DSYNC_ONLY,
            Self::BufferedFdatasync => base,
        }
    }
}

/// A segment file bound to one [`SyncMode`].
#[derive(Debug)]
pub struct DurableFile {
    fd: OwnedFd,
    mode: SyncMode,
}

const _: () = assert!(core::mem::size_of::<DurableFile>() <= 16);

impl DurableFile {
    /// Opens an existing file with the mode's flags (`O_DIRECT` rejection surfaces here).
    pub fn open(path: &Path, mode: SyncMode) -> Result<Self> {
        let fd = rustix::fs::open(path, mode.oflags(), Mode::empty())?;
        Ok(Self { fd, mode })
    }

    /// Opens `name` relative to the directory fd `dir` with the mode's flags.
    pub fn open_at(dir: BorrowedFd<'_>, name: &CStr, mode: SyncMode) -> Result<Self> {
        let fd = rustix::fs::openat(dir, name, mode.oflags(), Mode::empty())?;
        Ok(Self { fd, mode })
    }

    /// Wraps an fd already opened with `mode.oflags()`.
    #[must_use]
    pub fn from_fd(fd: OwnedFd, mode: SyncMode) -> Self {
        Self { fd, mode }
    }

    /// `O_DIRECT` alignment contract (module docs).
    fn debug_assert_aligned(&self, buf: &[u8], offset: u64) {
        debug_assert!(
            !self.mode.is_direct()
                || (offset.is_multiple_of(BLOCK as u64)
                    && buf.len().is_multiple_of(BLOCK)
                    && buf.as_ptr().align_offset(BLOCK) == 0),
            "O_DIRECT transfer must be BLOCK-aligned (offset, length and buffer)"
        );
    }

    /// `true` when a partial transfer of `n` bytes leaves the next position misaligned.
    fn misaligned_short(&self, n: usize) -> bool {
        self.mode.is_direct() && !n.is_multiple_of(BLOCK)
    }

    /// The bound mode.
    #[must_use]
    pub fn mode(&self) -> SyncMode {
        self.mode
    }

    /// The raw fd (`F_GETFL` checks).
    #[must_use]
    pub fn fd(&self) -> &OwnedFd {
        &self.fd
    }

    /// Writes `buf` at `offset` and returns only once it is durable under the bound mode.
    pub fn write_durable(&self, buf: &[u8], offset: u64) -> Result<()> {
        match self.mode {
            SyncMode::DirectRwfDsync => self.pwrite_all(buf, offset, ReadWriteFlags::DSYNC),
            SyncMode::DirectODsync => self.pwrite_all(buf, offset, ReadWriteFlags::empty()),
            SyncMode::DirectFdatasync | SyncMode::BufferedFdatasync => {
                self.pwrite_all(buf, offset, ReadWriteFlags::empty())?;
                retry_intr(|| rustix::fs::fdatasync(&self.fd))
            }
        }
    }

    /// Writes `buf` at `offset` without issuing an immediate per-frame barrier
    /// (for multi-frame commits flushed once by [`Self::sync_data`]). Under
    /// [`SyncMode::DirectODsync`] the fd itself carries `O_DSYNC`, so each write
    /// is already synchronous.
    pub fn write_staged(&self, buf: &[u8], offset: u64) -> Result<()> {
        self.pwrite_all(buf, offset, ReadWriteFlags::empty())
    }

    /// Flushes prior [`Self::write_staged`] writes on this segment file.
    pub fn sync_data(&self) -> Result<()> {
        match self.mode {
            SyncMode::DirectODsync => Ok(()),
            SyncMode::DirectRwfDsync | SyncMode::DirectFdatasync | SyncMode::BufferedFdatasync => {
                retry_intr(|| rustix::fs::fdatasync(&self.fd))
            }
        }
    }

    fn pwrite_all(&self, mut buf: &[u8], mut offset: u64, flags: ReadWriteFlags) -> Result<()> {
        self.debug_assert_aligned(buf, offset);
        while !buf.is_empty() {
            let n = retry_intr(|| {
                if flags.is_empty() {
                    rustix::io::pwrite(&self.fd, buf, offset)
                } else {
                    rustix::io::pwritev2(&self.fd, &[io::IoSlice::new(buf)], offset, flags)
                }
            })?;
            if n == 0 {
                return Err(err(WalErrorKind::Io, "pwrite wrote zero bytes"));
            }
            if n < buf.len() && self.misaligned_short(n) {
                return Err(err(
                    WalErrorKind::Io,
                    "short O_DIRECT pwrite is not a whole number of blocks",
                ));
            }
            buf = buf.get(n..).unwrap_or_default();
            offset = offset
                .checked_add(n as u64)
                .ok_or_else(|| err(WalErrorKind::Io, "write offset overflow"))?;
        }
        Ok(())
    }

    /// Reads exactly `buf.len()` bytes at `offset`.
    pub fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<()> {
        self.debug_assert_aligned(buf, offset);
        let mut done = 0;
        while done < buf.len() {
            let at = offset
                .checked_add(done as u64)
                .ok_or_else(|| err(WalErrorKind::Io, "read offset overflow"))?;
            let rest = buf.get_mut(done..).unwrap_or_default();
            let n = retry_intr(|| rustix::io::pread(&self.fd, &mut *rest, at))?;
            if n == 0 {
                return Err(err(WalErrorKind::Io, "short read (unexpected EOF)"));
            }
            if n < rest.len() && self.misaligned_short(n) {
                return Err(err(
                    WalErrorKind::Io,
                    "short O_DIRECT pread is not a whole number of blocks",
                ));
            }
            done += n;
        }
        Ok(())
    }
}

fn retry_intr<T>(mut f: impl FnMut() -> rustix::io::Result<T>) -> Result<T> {
    loop {
        match f() {
            Err(Errno::INTR) => {}
            r => return Ok(r?),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// LinuxDirectStore.
// ---------------------------------------------------------------------------------------------

/// How the durable-write strategy is chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncChoice {
    /// Run the start-up probe in the WAL directory and use its pick (production default).
    Probe(ProbeConfig),
    /// Use this mode (tests, or an operator override).
    Fixed(SyncMode),
}

/// [`LinuxDirectStore`] configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxStoreConfig {
    /// WAL directory (created durably; marked `FS_NOCOW_FL` when `nocow`).
    pub dir: PathBuf,
    /// Ring geometry; must match existing segments (the ring may grow, never shrink).
    pub geometry: Geometry,
    /// Sync-mode selection.
    pub sync: SyncChoice,
    /// Request `FS_NOCOW_FL` on the directory and new segments.
    pub nocow: bool,
    /// Permit a volatile filesystem (in-memory tests only; never in production).
    pub allow_volatile: bool,
}

/// ADR-023 segment size.
pub const DEFAULT_SEGMENT_LEN: u64 = 64 << 20;

impl LinuxStoreConfig {
    /// Production defaults: 4 × 64 MiB NOCOW segments, probe-selected mode, no volatile fs.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            geometry: Geometry {
                segment_len: DEFAULT_SEGMENT_LEN,
                slots: 4,
            },
            sync: SyncChoice::Probe(ProbeConfig::default()),
            nocow: true,
            allow_volatile: false,
        }
    }
}

/// What the store found / chose.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreReport {
    /// Filesystem of the WAL directory.
    pub fs: FsKind,
    /// Outcome of the directory `FS_NOCOW_FL` request (`NotRequested` until prepared).
    pub nocow: NocowStatus,
    /// Effective `+C` on the directory, read back.
    pub dir_nocow: Option<bool>,
    /// Effective `+C` across the segment inodes.
    pub segments_nocow: EffectiveNocow,
    /// Selected mode (`None` until prepared).
    pub mode: Option<SyncMode>,
    /// Full probe report when the mode was probed (absent on a cache hit).
    pub probe: Option<ProbeReport>,
    /// Whether the persisted pick was reused ([`crate::probe_cache`]).
    pub cache: CacheOutcome,
    /// Whether a full probe's pick was persisted.
    pub cache_write: CacheWrite,
    /// Slots created by this open.
    pub created_slots: u32,
    /// Stale `.rk-wal-probe-*` files removed by this open.
    pub stale_probes_removed: u32,
}

/// The production Linux block store (see the module docs).
#[derive(Debug)]
pub struct LinuxDirectStore {
    cfg: LinuxStoreConfig,
    dir_fd: OwnedFd,
    /// `(st_dev, st_ino)` per slot: recorded at validation, or at creation.
    inodes: Vec<Option<(u64, u64)>>,
    read_fds: Vec<Option<File>>,
    files: Vec<DurableFile>,
    /// Slots freshly created (preallocated all-zero) by this open and never written since.
    fresh_zero: Vec<bool>,
    report: StoreReport,
}

const _: () = assert!(core::mem::size_of::<LinuxDirectStore>() <= 512);
const _: () = assert!(core::mem::size_of::<StoreReport>() <= 128);
const _: () = assert!(core::mem::size_of::<LinuxStoreConfig>() <= 128);

impl LinuxDirectStore {
    /// Opens the store read-only for recovery (module docs, steps 1–5).
    pub fn open(cfg: LinuxStoreConfig) -> Result<Self> {
        cfg.geometry.validate()?;
        create_dir_durable(&cfg.dir)?;
        let dir_fd = open_dir(&cfg.dir)?;
        Self::open_pinned(dir_fd, cfg)
    }

    /// [`Self::open`] on an **already opened** WAL directory fd: `cfg.dir` only names it
    /// in diagnostics and is never resolved again, so a caller that pinned (and
    /// identity-checked) the directory — e.g. relative to a locked data-dir fd — can never
    /// be redirected by a path component (an ancestor symlink alias) re-pointed meanwhile.
    /// The caller is responsible for the leaf's durable creation (its parent `fsync`);
    /// this takes the directory's exclusive `flock` exactly like [`Self::open`].
    pub fn open_pinned(dir_fd: OwnedFd, cfg: LinuxStoreConfig) -> Result<Self> {
        let geo = cfg.geometry.validate()?;
        lock_exclusive(&dir_fd)?;
        let fs = fs_kind(&dir_fd)?;
        if fs.is_volatile() && !cfg.allow_volatile {
            return Err(err(
                WalErrorKind::VolatileFs,
                "volatile filesystem (tmpfs/ramfs) cannot host a durable WAL",
            ));
        }
        let inodes = existing_slots(dir_fd.as_fd(), geo)?;
        let mut read_fds = Vec::with_capacity(inodes.len());
        for (slot, &id) in (0..geo.slots).zip(&inodes) {
            read_fds.push(match id {
                Some(id) => Some(File::from(open_segment_at(
                    dir_fd.as_fd(),
                    slot,
                    OFlags::RDONLY,
                    geo.segment_len,
                    id,
                )?)),
                None => None,
            });
        }
        Ok(Self {
            report: StoreReport {
                fs,
                nocow: NocowStatus::NotRequested,
                dir_nocow: has_nocow(&dir_fd),
                segments_nocow: EffectiveNocow::Unknown,
                mode: None,
                probe: None,
                cache: CacheOutcome::NotUsed,
                cache_write: CacheWrite::NotAttempted,
                created_slots: 0,
                stale_probes_removed: 0,
            },
            cfg,
            dir_fd,
            inodes,
            read_fds,
            files: Vec::new(),
            fresh_zero: Vec::new(),
        })
    }

    /// What the store found / chose.
    #[must_use]
    pub fn report(&self) -> &StoreReport {
        &self.report
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &LinuxStoreConfig {
        &self.cfg
    }

    /// [`SyncChoice::Probe`]: reuse the persisted pick when its storage identity still
    /// matches **and** it passes this start's coherency check; otherwise run the full probe
    /// and persist its pick. Caller holds the directory `flock` and has swept stale probe
    /// files; the unconditional directory `fsync` after segment creation persists the
    /// cache file's rename.
    fn select_by_probe(
        dir: BorrowedFd<'_>,
        report: &mut StoreReport,
        nocow: bool,
        pcfg: &ProbeConfig,
    ) -> Result<SyncMode> {
        let fs = report.fs;
        let id = (pcfg.cache != ProbeCache::Off)
            .then(|| StorageIdentity::capture(dir, fs, nocow, report.dir_nocow, pcfg));
        let miss = match (pcfg.cache, &id) {
            (ProbeCache::Use, Some(id)) => match probe_cache::load(dir, id) {
                Ok(pick) => {
                    let outcome = check_mode(dir, fs, nocow, pick.mode, pcfg.allow_volatile)?;
                    #[cfg(test)]
                    let outcome = probe_cache::test_hook::FORCE_CHECK
                        .with(core::cell::Cell::get)
                        .unwrap_or(outcome);
                    match outcome {
                        ProbeOutcome::Durable(check) => {
                            report.cache = CacheOutcome::Hit {
                                cached_p50: pick.p50,
                                check_p50: check.p50,
                            };
                            return Ok(pick.mode);
                        }
                        other => probe_cache::check_failure(&other)
                            .map_or(CacheMiss::Corrupt, CacheMiss::CheckFailed),
                    }
                }
                Err(miss) => miss,
            },
            _ => CacheMiss::Refresh,
        };
        let rep = probe_in_dir(dir, fs, nocow, pcfg)?;
        let mode = rep.selected;
        if let Some(id) = &id {
            report.cache = CacheOutcome::Miss(miss);
            report.cache_write = probe_cache::pick_of(&rep)
                .map_or(CacheWrite::NotAttempted, |pick| {
                    probe_cache::store(dir, id, &pick)
                });
        }
        report.probe = Some(rep);
        Ok(mode)
    }

    fn slot_index(slot: u32) -> Result<usize> {
        usize::try_from(slot).map_err(|_e| err(WalErrorKind::Io, "slot out of range"))
    }
}

impl BlockStore for LinuxDirectStore {
    fn geometry(&self) -> Geometry {
        self.cfg.geometry
    }

    fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> Result<()> {
        let s = Self::slot_index(slot)?;
        if let Some(f) = self.files.get(s) {
            return f.read_exact_at(buf, offset);
        }
        match self.read_fds.get(s) {
            Some(Some(f)) => Ok(f.read_exact_at(buf, offset)?),
            Some(None) => {
                buf.fill(0);
                Ok(())
            }
            None => Err(err(WalErrorKind::Io, "slot out of range")),
        }
    }

    fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> Result<()> {
        let s = Self::slot_index(slot)?;
        if let Some(f) = self.fresh_zero.get_mut(s) {
            *f = false;
        }
        self.files
            .get(s)
            .ok_or_else(|| {
                err(
                    WalErrorKind::InvalidConfig,
                    "write before prepare_for_writes",
                )
            })?
            .write_durable(data, offset)
    }

    fn write_staged(&mut self, slot: u32, offset: u64, data: &[u8]) -> Result<()> {
        let s = Self::slot_index(slot)?;
        if let Some(f) = self.fresh_zero.get_mut(s) {
            *f = false;
        }
        self.files
            .get(s)
            .ok_or_else(|| {
                err(
                    WalErrorKind::InvalidConfig,
                    "write before prepare_for_writes",
                )
            })?
            .write_staged(data, offset)
    }

    fn is_slot_freshly_zero(&self, slot: u32) -> bool {
        usize::try_from(slot)
            .ok()
            .and_then(|s| self.fresh_zero.get(s))
            .copied()
            .unwrap_or(false)
    }

    fn sync_slot(&mut self, slot: u32) -> Result<()> {
        let s = Self::slot_index(slot)?;
        self.files
            .get(s)
            .ok_or_else(|| {
                err(
                    WalErrorKind::InvalidConfig,
                    "sync before prepare_for_writes",
                )
            })?
            .sync_data()
    }

    fn prepare_for_writes(&mut self) -> Result<()> {
        if !self.files.is_empty() {
            return Ok(());
        }
        let geo = self.cfg.geometry;
        let dir = self.dir_fd.as_fd();
        self.report.nocow = if self.cfg.nocow {
            set_nocow(dir)
        } else {
            NocowStatus::NotRequested
        };
        self.report.dir_nocow = has_nocow(dir);
        self.report.stale_probes_removed = sweep_stale_probes(dir)?;
        let mode = match self.cfg.sync {
            SyncChoice::Fixed(m) => m,
            SyncChoice::Probe(pcfg) => {
                let pcfg = ProbeConfig {
                    allow_volatile: pcfg.allow_volatile || self.cfg.allow_volatile,
                    ..pcfg
                };
                Self::select_by_probe(dir, &mut self.report, self.cfg.nocow, &pcfg)?
            }
        };
        let missing: Vec<u32> = (0..geo.slots)
            .zip(&self.inodes)
            .filter_map(|(slot, id)| id.is_none().then_some(slot))
            .collect();
        let (len, nocow) = (geo.segment_len, self.cfg.nocow);
        let mut new_ids = create_segments_atomically(dir, &missing, len, nocow)?.into_iter();
        let mut ids = Vec::with_capacity(self.inodes.len());
        let mut fresh_zero = Vec::with_capacity(self.inodes.len());
        for &id in &self.inodes {
            match id {
                Some(id) => {
                    ids.push(id);
                    fresh_zero.push(false);
                }
                None => {
                    ids.push(new_ids.next().ok_or_else(|| {
                        err(WalErrorKind::Io, "segment creation returned no inode")
                    })?);
                    fresh_zero.push(true);
                }
            }
        }
        let created = u32::try_from(missing.len()).unwrap_or(u32::MAX);
        // Unconditional: closes the crash-after-rename-before-dir-fsync window of earlier runs.
        rustix::fs::fsync(dir)?;
        let mut files = Vec::with_capacity(ids.len());
        let mut agg = EffectiveNocow::Unknown;
        for (slot, &id) in (0..geo.slots).zip(&ids) {
            let fd = open_segment_at(dir, slot, mode.oflags(), geo.segment_len, id)?;
            let f = DurableFile::from_fd(fd, mode);
            agg = agg.merge(has_nocow(f.fd()), slot == 0);
            files.push(f);
        }
        self.files = files;
        self.read_fds.clear();
        self.inodes = ids.into_iter().map(Some).collect();
        self.fresh_zero = fresh_zero;
        self.report.segments_nocow = agg;
        self.report.mode = Some(mode);
        self.report.created_slots = created;
        Ok(())
    }
}
