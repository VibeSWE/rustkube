//! Linux I/O physics: aligned buffers, filesystem detection, `FS_NOCOW_FL`, segment
//! preallocation and the four durable-write [`SyncMode`]s. All syscalls go through `rustix`;
//! the crate stays `forbid(unsafe_code)`.

use std::fs::{self, File};
use std::io::{self, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{FlockOperation, IFlags, Mode, OFlags};
use rustix::io::{Errno, ReadWriteFlags};

use crate::frame::{BLOCK, MAX_SEGMENT_LEN};

// ---------------------------------------------------------------------------------------------
// Aligned buffer (safe: over-allocate and slice at the 4 KiB-aligned offset).
// ---------------------------------------------------------------------------------------------

/// A zeroed, [`BLOCK`]-aligned byte buffer usable for `O_DIRECT` I/O without `unsafe`.
///
/// The backing `Vec` is over-allocated by one block and never reallocated in place, so the
/// aligned window stays aligned when the struct is moved.
#[derive(Debug)]
pub struct AlignedBuf {
    raw: Vec<u8>,
    off: usize,
    len: usize,
}

/// Largest [`AlignedBuf`] (one maximal segment); requests are clamped to it so length
/// arithmetic can never overflow, even on 32-bit `usize`.
#[allow(clippy::cast_possible_truncation)]
pub const MAX_ALIGNED_BUF: usize = MAX_SEGMENT_LEN as usize;

/// Capacity an idle scratch buffer may keep (`AGENTS.md` template 4): above this it is dropped
/// back to this size once the group-commit queue drains.
pub const SCRATCH_KEEP: usize = 64 << 10;

impl AlignedBuf {
    /// Allocates `len` zeroed bytes (rounded up to [`BLOCK`], clamped to
    /// `[BLOCK, MAX_ALIGNED_BUF]`) at a [`BLOCK`]-aligned address.
    #[must_use]
    pub fn zeroed(len: usize) -> Self {
        // `MAX_ALIGNED_BUF` is a multiple of BLOCK, so `align_up` cannot fail; the fallback is
        // only there to stay panic-free.
        let len = crate::frame::align_up(len.clamp(BLOCK, MAX_ALIGNED_BUF)).unwrap_or(BLOCK);
        let raw = vec![0u8; len + BLOCK];
        let off = raw.as_ptr().align_offset(BLOCK);
        // `align_offset` on a `u8` pointer is always computable at run time; `usize::MAX`
        // ("impossible") would silently break O_DIRECT alignment, so refuse it loudly.
        assert!(
            off != usize::MAX && off < BLOCK,
            "align_offset({BLOCK}) unavailable"
        );
        Self { raw, off, len }
    }

    /// Usable length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Always `false` (minimum one block); provided for API symmetry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Grows (re-allocating) so at least `len` bytes are available. `InvalidInput` when `len`
    /// exceeds [`MAX_ALIGNED_BUF`].
    pub fn ensure(&mut self, len: usize) -> io::Result<()> {
        if len > MAX_ALIGNED_BUF {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        if len > self.len {
            let want = len.checked_next_power_of_two().unwrap_or(MAX_ALIGNED_BUF);
            *self = Self::zeroed(want.min(MAX_ALIGNED_BUF));
        }
        Ok(())
    }

    /// Drops a grown buffer back to [`SCRATCH_KEEP`] (call when idle).
    pub fn shrink_idle(&mut self) {
        if self.len > SCRATCH_KEEP {
            *self = Self::zeroed(SCRATCH_KEEP);
        }
    }

    /// The aligned bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.raw
            .get(self.off..self.off + self.len)
            .unwrap_or_default()
    }

    /// The aligned bytes, mutably.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.raw
            .get_mut(self.off..self.off + self.len)
            .unwrap_or_default()
    }
}

/// Clears `v` and, when it grew past [`SCRATCH_KEEP`], releases the excess (`AGENTS.md`
/// template 4) so one burst never pins its peak capacity for the writer's lifetime.
pub fn reset_scratch(v: &mut Vec<u8>) {
    v.clear();
    if v.capacity() > SCRATCH_KEEP {
        *v = Vec::new();
    }
}

// ---------------------------------------------------------------------------------------------
// Filesystem detection & FS_NOCOW_FL.
// ---------------------------------------------------------------------------------------------

/// Filesystem under the WAL directory (from `fstatfs(2)` `f_type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsKind {
    /// `BTRFS_SUPER_MAGIC`.
    Btrfs,
    /// `EXT4_SUPER_MAGIC` (also ext2/ext3).
    Ext4,
    /// `XFS_SUPER_MAGIC`.
    Xfs,
    /// `TMPFS_MAGIC` (volatile; rejected by the durable probe unless explicitly allowed).
    Tmpfs,
    /// `RAMFS_MAGIC` (volatile; rejected by the durable probe unless explicitly allowed).
    Ramfs,
    /// Anything else, with its magic.
    Other(u32),
}

impl FsKind {
    /// Short label for reports.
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
pub fn fs_kind<Fd: AsFd>(fd: Fd) -> io::Result<FsKind> {
    let st = rustix::fs::fstatfs(fd)?;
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

/// Outcome of trying to put `FS_NOCOW_FL` (`chattr +C`) on the WAL directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NocowStatus {
    /// Flag was absent and is now set (verified by re-reading `FS_IOC_GETFLAGS`).
    Set,
    /// Flag was already present.
    AlreadySet,
    /// Caller asked for a CoW WAL (benchmark control arm); flags untouched.
    NotRequested,
    /// `FS_IOC_SETFLAGS` succeeded but the flag did not stick (fs ignores it).
    Ignored,
    /// `FS_IOC_{GET,SET}FLAGS` rejected (`ENOTTY`/`EOPNOTSUPP`/`EINVAL` on ext4/xfs/tmpfs) —
    /// graceful fallback: those filesystems overwrite in place anyway.
    Unsupported(i32),
}

impl NocowStatus {
    /// `true` when files created in the directory will inherit `FS_NOCOW_FL`.
    #[must_use]
    pub fn effective(self) -> bool {
        matches!(self, Self::Set | Self::AlreadySet)
    }

    /// Short label for reports.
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

/// Sets `FS_NOCOW_FL` on `fd` (must be a directory or an **empty** file — btrfs refuses to
/// flip it on a file with data extents) and verifies it stuck.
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

/// Clears `FS_NOCOW_FL` on an **empty** file (CoW control arm inside a `+C` directory).
/// Best effort: returns the effective flag afterwards (`None` when flags are unreadable).
pub fn clear_nocow<Fd: AsFd>(fd: Fd) -> Option<bool> {
    let fd = fd.as_fd();
    let flags = rustix::fs::ioctl_getflags(fd).ok()?;
    if flags.contains(IFlags::NOCOW) {
        // Best effort: effective state is read back via `has_nocow` below.
        #[allow(clippy::let_underscore_must_use)]
        let _ = rustix::fs::ioctl_setflags(fd, flags & !IFlags::NOCOW);
    }
    has_nocow(fd)
}

/// `Some(true)` when `FS_NOCOW_FL` is present on `fd`, `None` when flags are unreadable.
#[must_use]
pub fn has_nocow<Fd: AsFd>(fd: Fd) -> Option<bool> {
    rustix::fs::ioctl_getflags(fd)
        .ok()
        .map(|f| f.contains(IFlags::NOCOW))
}

/// Effective `FS_NOCOW_FL` state of the segment **inodes** (read back with `FS_IOC_GETFLAGS`
/// after creation or reuse — never inferred from what was requested).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectiveNocow {
    /// Every segment file carries `+C`.
    On,
    /// No segment file carries `+C`.
    Off,
    /// Some do, some do not (e.g. reused CoW segments in a now-`+C` directory).
    Mixed,
    /// Flags unreadable (ext4 without the ioctl, tmpfs, …) or no segment inspected yet.
    Unknown,
}

impl EffectiveNocow {
    /// Folds one inode's read-back flag into the aggregate.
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

    /// Short label for reports.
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

/// What [`prepare_wal_dir`] (and, for `segments_nocow`, [`crate::wal::Wal::open`]) found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirInfo {
    /// Filesystem kind.
    pub fs: FsKind,
    /// Outcome of the `FS_NOCOW_FL` **request** on the directory.
    pub nocow: NocowStatus,
    /// Effective `+C` on the directory itself, read back (`None` when unreadable). Reported
    /// even when NOCOW was not requested, so an inherited `+C` is never shown as "off".
    pub dir_nocow: Option<bool>,
    /// Effective `+C` across the segment inodes (`Unknown` until segments are inspected).
    pub segments_nocow: EffectiveNocow,
}

/// Creates `dir` (and any missing ancestors) so that the new directory entries are durable:
/// after `create_dir_all`, the **parent** of every newly created directory is `fsync`ed, top
/// down. Returns `true` when anything was created.
pub fn create_dir_durable(dir: &Path) -> io::Result<bool> {
    let mut missing = Vec::new();
    let mut cur = Some(dir);
    while let Some(p) = cur {
        if p.as_os_str().is_empty() || fs::symlink_metadata(p).is_ok() {
            break;
        }
        missing.push(p);
        cur = p.parent();
    }
    if missing.is_empty() {
        return Ok(false);
    }
    fs::create_dir_all(dir)?;
    for created in missing.iter().rev() {
        let parent = created
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        sync_dir(parent)?;
    }
    Ok(true)
}

/// Opens `dir` as a directory fd without following a final symlink.
pub fn open_dir(dir: &Path) -> io::Result<OwnedFd> {
    rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)
}

/// Takes a **non-blocking exclusive** `flock(2)` on `fd` (the WAL directory). The lock lives
/// as long as the returned fd's open file description, so it is released on drop/exit/crash.
/// A second writer gets `ErrorKind::WouldBlock` immediately.
pub fn lock_exclusive(fd: &OwnedFd) -> io::Result<()> {
    match rustix::fs::flock(fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(()),
        Err(Errno::WOULDBLOCK) => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "WAL directory is locked by another writer",
        )),
        Err(e) => Err(io::Error::from(e)),
    }
}

/// Creates the WAL directory durably and, when `want_nocow`, marks it `FS_NOCOW_FL` **before**
/// any segment exists so every segment inherits it.
pub fn prepare_wal_dir(dir: &Path, want_nocow: bool) -> io::Result<DirInfo> {
    create_dir_durable(dir)?;
    let d = open_dir(dir)?;
    dir_info_for(&d, want_nocow)
}

/// [`prepare_wal_dir`] on an already opened (and locked) directory fd.
pub fn dir_info_for(d: &OwnedFd, want_nocow: bool) -> io::Result<DirInfo> {
    let fs = fs_kind(d)?;
    let nocow = if want_nocow {
        set_nocow(d)
    } else {
        NocowStatus::NotRequested
    };
    Ok(DirInfo {
        fs,
        nocow,
        dir_nocow: has_nocow(d),
        segments_nocow: EffectiveNocow::Unknown,
    })
}

/// `fsync(2)` a directory so new/renamed entries are durable.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// File-name prefix / suffix of ring slots (`seg-0000.wal`).
pub const SEGMENT_PREFIX: &str = "seg-";
/// See [`SEGMENT_PREFIX`].
pub const SEGMENT_SUFFIX: &str = ".wal";

/// Path of ring slot `slot` inside `dir`.
#[must_use]
pub fn segment_path(dir: &Path, slot: u32) -> PathBuf {
    dir.join(format!("{SEGMENT_PREFIX}{slot:04}{SEGMENT_SUFFIX}"))
}

/// A `seg-*.wal` directory entry name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentName {
    /// Canonical `seg-NNNN.wal` for this slot.
    Slot(u32),
    /// Matches `seg-*.wal` but is not a canonical slot name (refused by `Wal::open`).
    NonCanonical,
}

/// Parses a directory entry name; `None` for files unrelated to the segment ring.
#[must_use]
pub fn parse_segment_name(name: &str) -> Option<SegmentName> {
    let digits = name
        .strip_prefix(SEGMENT_PREFIX)?
        .strip_suffix(SEGMENT_SUFFIX)?;
    let slot = digits
        .parse::<u32>()
        .ok()
        .filter(|s| format!("{s:04}") == digits);
    Some(slot.map_or(SegmentName::NonCanonical, SegmentName::Slot))
}

/// Creates a **new** private file (`0o600`, `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`) — it
/// never follows a symlink and never truncates or reuses an existing inode.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?;
    Ok(File::from(fd))
}

/// Opens an existing regular file read-only without following symlinks; `InvalidInput` when
/// the path is not a regular file.
pub fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        if e == Errno::LOOP {
            io::Error::new(io::ErrorKind::InvalidInput, "segment path is a symlink")
        } else {
            io::Error::from(e)
        }
    })?;
    let f = File::from(fd);
    if !f.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "segment path is not a regular file",
        ));
    }
    Ok(f)
}

/// NOCOW intent for a newly created file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NocowIntent {
    /// Set `FS_NOCOW_FL` while the file is empty.
    Set,
    /// Clear an inherited `FS_NOCOW_FL` while the file is empty (CoW control arm).
    Clear,
}

/// Fills a freshly created, empty file with `len` zero bytes (real data extents) and `fsync`s
/// it. NOCOW is applied/cleared first, while the file is still empty (btrfs refuses to flip it
/// on a file with data). Returns the **effective** `+C` read back from the inode.
pub fn zero_fill_new(f: &mut File, len: u64, intent: NocowIntent) -> io::Result<Option<bool>> {
    let nocow = match intent {
        NocowIntent::Set => {
            let _ = set_nocow(&*f);
            has_nocow(&*f)
        }
        NocowIntent::Clear => clear_nocow(&*f),
    };
    let chunk = vec![0u8; 1 << 20];
    let mut left = len;
    while left > 0 {
        let n = usize::try_from(left.min(chunk.len() as u64)).unwrap_or(chunk.len());
        f.write_all(chunk.get(..n).unwrap_or_default())?;
        left -= n as u64;
    }
    f.sync_all()?;
    Ok(nocow)
}

/// Creates a new preallocated, **zero-filled** segment of exactly `len` bytes at `path`
/// (`O_EXCL`: an existing file is an error, never deleted or recreated).
///
/// Zero-filling (real data extents, not `fallocate` unwritten extents) is what lets later
/// `O_DIRECT` overwrites on a NOCOW/ext4/xfs file complete without any extent-conversion
/// metadata, so `RWF_DSYNC`/`fdatasync` reduce to a pure data FUA/flush. Returns the effective
/// `+C` of the new inode.
pub fn create_segment_file(path: &Path, len: u64, want_nocow: bool) -> io::Result<Option<bool>> {
    let mut f = create_private_file(path)?;
    let intent = if want_nocow {
        NocowIntent::Set
    } else {
        NocowIntent::Clear
    };
    match zero_fill_new(&mut f, len, intent) {
        Ok(n) => Ok(n),
        Err(e) => {
            // Never leave a short segment behind (e.g. ENOSPC): it would fail validation on
            // the next open. The file is ours (O_EXCL), so removing it is safe.
            drop(f);
            // Best-effort unlink of incomplete segment while propagating write error `e`.
            drop(fs::remove_file(path));
            Err(e)
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Sync modes.
// ---------------------------------------------------------------------------------------------

/// The true Linux `O_DSYNC` bit.
///
/// **Gotcha recorded for `rk-wal`:** rustix 1.1.6's `linux_raw` backend defines
/// `OFlags::DSYNC = O_SYNC` (`0o4010000` = `__O_SYNC | O_DSYNC`), i.e. *full* file-integrity
/// sync including inode metadata. Using it silently turns mode (b) into `O_SYNC`. We set the raw
/// `0o10000` bit instead (identical on x86_64 / aarch64 / riscv64), verified via `F_GETFL` in the
/// unit tests.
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

/// The four durable-write strategies compared by the probe, in **preference order** (used to
/// break ties inside the probe's tolerance band).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SyncMode {
    /// (a) `O_DIRECT` + `pwritev2(.., RWF_DSYNC)`: per-write FUA (or write + `PREFLUSH` when the
    /// device has no FUA), no separate flush syscall. ADR-023 preferred mode.
    DirectRwfDsync,
    /// (b) `O_DIRECT | O_DSYNC` file + plain `pwrite`: same block-layer semantics as (a), set
    /// per-fd instead of per-call.
    DirectODsync,
    /// (d) `O_DIRECT` + `pwrite` + `fdatasync`: data bypasses the page cache, then a full
    /// device cache flush.
    DirectFdatasync,
    /// (c) buffered `pwrite` + `fdatasync`: universal fallback (tmpfs/overlay/FUSE or any stack
    /// that rejects `O_DIRECT`).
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

    /// Parses [`Self::label`].
    #[must_use]
    pub fn from_label(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.label() == s)
    }

    /// Whether the mode needs [`BLOCK`]-aligned buffers, offsets and lengths.
    #[must_use]
    pub fn is_direct(self) -> bool {
        !matches!(self, Self::BufferedFdatasync)
    }

    fn oflags(self) -> OFlags {
        let base = OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        match self {
            Self::DirectRwfDsync | Self::DirectFdatasync => base | OFlags::DIRECT,
            Self::DirectODsync => base | OFlags::DIRECT | O_DSYNC_ONLY,
            Self::BufferedFdatasync => base,
        }
    }
}

/// An open segment file bound to one [`SyncMode`].
#[derive(Debug)]
pub struct DurableFile {
    fd: OwnedFd,
    mode: SyncMode,
}

impl DurableFile {
    /// Opens an existing file with the mode's flags. `O_DIRECT` rejection surfaces here as
    /// `EINVAL` (tmpfs < 6.6, overlayfs, some FUSE) — the probe treats that as "unsupported".
    pub fn open(path: &Path, mode: SyncMode) -> io::Result<Self> {
        let fd = rustix::fs::open(path, mode.oflags(), Mode::empty())?;
        Ok(Self { fd, mode })
    }

    /// The bound mode.
    #[must_use]
    pub fn mode(&self) -> SyncMode {
        self.mode
    }

    /// The raw fd (for `F_GETFL` checks).
    #[must_use]
    pub fn fd(&self) -> &OwnedFd {
        &self.fd
    }

    /// Writes `buf` at `offset` and returns only once it is durable under the bound mode.
    pub fn write_durable(&self, buf: &[u8], offset: u64) -> io::Result<()> {
        match self.mode {
            SyncMode::DirectRwfDsync => self.pwrite_all(buf, offset, ReadWriteFlags::DSYNC),
            SyncMode::DirectODsync => self.pwrite_all(buf, offset, ReadWriteFlags::empty()),
            SyncMode::DirectFdatasync | SyncMode::BufferedFdatasync => {
                self.pwrite_all(buf, offset, ReadWriteFlags::empty())?;
                retry_intr(|| rustix::fs::fdatasync(&self.fd))
            }
        }
    }

    fn pwrite_all(&self, mut buf: &[u8], mut offset: u64, flags: ReadWriteFlags) -> io::Result<()> {
        while !buf.is_empty() {
            let n = retry_intr(|| {
                if flags.is_empty() {
                    rustix::io::pwrite(&self.fd, buf, offset)
                } else {
                    rustix::io::pwritev2(&self.fd, &[io::IoSlice::new(buf)], offset, flags)
                }
            })?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            buf = buf.get(n..).unwrap_or_default();
            offset = offset
                .checked_add(n as u64)
                .ok_or(io::ErrorKind::InvalidInput)?;
        }
        Ok(())
    }

    /// Reads exactly `buf.len()` bytes at `offset` (used for probe verification).
    pub fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        let mut done = 0;
        while done < buf.len() {
            let at = offset
                .checked_add(done as u64)
                .ok_or(io::ErrorKind::InvalidInput)?;
            let rest = buf.get_mut(done..).unwrap_or_default();
            let n = retry_intr(|| rustix::io::pread(&self.fd, &mut *rest, at))?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            done += n;
        }
        Ok(())
    }
}

fn retry_intr<T>(mut f: impl FnMut() -> rustix::io::Result<T>) -> io::Result<T> {
    loop {
        match f() {
            Err(Errno::INTR) => {}
            r => return r.map_err(io::Error::from),
        }
    }
}
