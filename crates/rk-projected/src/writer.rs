//! The atomic `..data` writer (upstream `AtomicWriter`, fd-only).
//!
//! On-disk layout, identical to upstream Kubernetes:
//! ```text
//! <volume>/..2026_12_03_10_00_00.1234567890/   ← generation (0755)
//! <volume>/..data -> ..2026_12_03_10_00_00.1234567890
//! <volume>/token  -> ..data/token               ← user-visible
//! <volume>/dir    -> ..data/dir
//! ```
//! An update writes a complete new generation, points `..data_tmp` at it and
//! `renameat("..data_tmp", "..data")`s it into place — a single atomic
//! `rename(2)`, so readers see either the old or the new payload, never a
//! mix. Old and crash-orphaned generations are then swept fd-only. A
//! `subPath` bind mount (or any open fd) into an old generation keeps its
//! pinned inode: sweeping only unlinks names.
//!
//! Failure handling and quota:
//! * Orphaned generations (crash leftovers, failed writes) are swept
//!   **before** a new generation is allocated, so a leftover from an
//!   oversized write can never exhaust a size-capped tmpfs and block the
//!   next (smaller) rotation. Only generations **provably not live** are
//!   swept then: `..data` must be absent, name a generation directly, or
//!   alias one as `./<generation>`. When `..data` points anywhere else
//!   (healing), nothing is pruned until the new generation was swapped in,
//!   so even a `..data -> ./<current-generation>` stays intact if staging
//!   fails.
//! * After a swap that healed an unknown / retargeted `..data` (the old
//!   payload's key set is unknown), every top-level `<k> -> ..data/<k>`
//!   link (exactly the form this writer creates) whose key left the
//!   payload is retired, so dropped keys never linger as dangling links.
//!   Any other symlink — e.g. a user alias `current-token -> ..data/token`
//!   — is never touched.
//! * If staging a generation fails (e.g. `ENOSPC`), the partial generation
//!   is removed immediately and `..data` keeps pointing at the previous one.
//!
//! Ownership: an optional `fsGroup` ([`AtomicWriter::with_fs_group`]) and an
//! optional caller hook ([`AtomicWriter::write_at_with`]) run on the fully
//! staged generation **before** the `..data` swap, so readers never observe
//! a generation without its final ownership and permissions.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use rk_mount::rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rk_mount::rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags, Uid};
use rk_mount::rustix::rand::{GetRandomFlags, getrandom};
use rk_mount::{
    Errno, FsGroupChangePolicy, FsGroupOptions, apply_fs_group, open_beneath, remove_tree_at,
};

use crate::error::{Error, Result};
use crate::payload::{FileProjection, Payload, top_level, validate_payload_cow};

/// The `..data` symlink name.
pub const DATA_DIR_NAME: &str = "..data";
/// The temporary symlink renamed over [`DATA_DIR_NAME`].
pub const NEW_DATA_DIR_NAME: &str = "..data_tmp";

const GENERATION_DIR_MODE: u32 = 0o755;
const MAX_NAME_ATTEMPTS: u32 = 16;

/// Generations and stale temp links removed (or not) by a sweep.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// Names removed.
    pub removed: Vec<String>,
    /// Names that could not be removed (retried on the next sweep).
    pub failed: Vec<(String, Errno)>,
}

/// Result of one [`AtomicWriter::write`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WriteOutcome {
    /// A new generation was written and swapped in (`false`: payload was
    /// already current).
    pub written: bool,
    /// The generation `..data` now points to.
    pub generation: String,
    /// The generation `..data` pointed to before, if any.
    pub previous: Option<String>,
    /// User-visible top-level names removed because they left the payload.
    pub removed_visible: Vec<String>,
    /// Orphan sweep result.
    pub sweep: SweepReport,
}

/// What `..data` currently is.
enum DataLink {
    /// No `..data` at all (first write).
    Absent,
    /// A symlink to a recognised generation name.
    Generation(String),
    /// A symlink to anything else (healed by the next swap). `aliased`: the
    /// generation it still designates when written as `./<generation>`.
    Foreign { aliased: Option<String> },
}

/// `statfs(2)` `f_type` of `tmpfs`.
const TMPFS_MAGIC: i64 = 0x0102_1994;
/// `statfs(2)` `f_type` of `ramfs`.
const RAMFS_MAGIC: i64 = 0x8584_58f6;

/// Returns `true` when `dir` is backed by persistent storage (not `tmpfs` /
/// `ramfs`), or conservatively when `fstatfs` fails.
fn is_disk_backed(dir: BorrowedFd<'_>) -> bool {
    match fs::fstatfs(dir) {
        Ok(st) => {
            #[allow(clippy::unnecessary_cast)]
            let magic = st.f_type as i64;
            magic != TMPFS_MAGIC && magic != RAMFS_MAGIC
        }
        Err(_) => true,
    }
}

/// Atomic, fd-only writer for one projected/secret/configMap volume
/// directory. Single owner (`&mut self`): the per-volume actor serializes
/// writes.
#[derive(Debug)]
pub struct AtomicWriter {
    dir: OwnedFd,
    fs_group: Option<FsGroupOptions>,
    /// `true` for disk-backed volumes (issues `sync_all()` on payload files
    /// and directory `fsync` after atomic symlink swaps / directory updates).
    durable: bool,
}

/// `fsGroup` permission bits added to regular files (upstream
/// `SetVolumeOwnership` `rwMask` / `roMask`).
const fn fs_group_file_mask(opts: &FsGroupOptions) -> u32 {
    if opts.read_only { 0o440 } else { 0o660 }
}

/// `true` for names of the exact form `..YYYY_MM_DD_HH_MM_SS.<digits>`.
#[must_use]
pub fn is_generation_name(name: &str) -> bool {
    let b = name.as_bytes();
    if b.len() < 23 || b.len() > 32 || !b.starts_with(b"..") || b.get(21) != Some(&b'.') {
        return false;
    }
    let digits =
        |r: core::ops::Range<usize>| b.get(r).is_some_and(|s| s.iter().all(u8::is_ascii_digit));
    let is_sep = |i: usize| b.get(i) == Some(&b'_');
    digits(2..6)
        && is_sep(6)
        && digits(7..9)
        && is_sep(9)
        && digits(10..12)
        && is_sep(12)
        && digits(13..15)
        && is_sep(15)
        && digits(16..18)
        && is_sep(18)
        && digits(19..21)
        && digits(22..b.len())
}

/// Formats `now` as upstream's `..2006_01_02_15_04_05.` prefix body (UTC).
#[must_use]
pub fn utc_timestamp(now: SystemTime) -> String {
    let secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}_{m:02}_{d:02}_{:02}_{:02}_{:02}",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Howard Hinnant's `civil_from_days` for non-negative day counts.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

fn random_suffix() -> Result<u32> {
    let mut buf = [0_u8; 4];
    getrandom(&mut buf[..], GetRandomFlags::empty()).map_err(Error::sys("getrandom"))?;
    Ok(u32::from_le_bytes(buf))
}

fn open_dir_nofollow<P: rk_mount::rustix::path::Arg>(
    parent: BorrowedFd<'_>,
    name: P,
) -> core::result::Result<OwnedFd, Errno> {
    fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// Lists regular files (and any non-directory entry) beneath `dir`,
/// fd-only, never following symlinks. Names are raw bytes: a non-UTF-8
/// dirent is listed (and so never matches a payload key) instead of being
/// lossily rewritten into a different, non-existent name.
fn list_files(dir: OwnedFd) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut stack: Vec<(Dir, Vec<u8>)> =
        vec![(Dir::new(dir).map_err(Error::sys("fdopendir"))?, Vec::new())];
    while let Some((d, prefix)) = stack.last_mut() {
        let Some(entry) = d.read() else {
            stack.pop();
            continue;
        };
        let entry = entry.map_err(Error::sys("getdents64"))?;
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        let mut rel = prefix.clone();
        if !rel.is_empty() {
            rel.push(b'/');
        }
        rel.extend_from_slice(name.to_bytes());
        let parent = d.fd().map_err(Error::sys("dirfd"))?;
        let st =
            fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).map_err(Error::sys("fstatat"))?;
        if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
            let sub = open_dir_nofollow(parent, name).map_err(Error::sys("openat(dir)"))?;
            if stack.len() >= rk_mount::DEFAULT_MAX_DEPTH {
                return Err(rk_mount::Error::TooDeep {
                    limit: rk_mount::DEFAULT_MAX_DEPTH,
                }
                .into());
            }
            stack.push((Dir::new(sub).map_err(Error::sys("fdopendir"))?, rel));
        } else {
            out.push(rel);
        }
    }
    Ok(out)
}

impl AtomicWriter {
    /// Wraps the volume directory (any fd on it, including `O_PATH`).
    ///
    /// # Errors
    /// [`Error::Mount`] if it is not a directory.
    pub fn new(target_dir: impl AsFd) -> Result<Self> {
        let dir = fs::openat(
            target_dir,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(Error::sys("openat(volume dir)"))?;
        let durable = is_disk_backed(dir.as_fd());
        Ok(Self {
            dir,
            fs_group: None,
            durable,
        })
    }

    /// `true` when the volume directory is disk-backed (not `tmpfs`/`ramfs`)
    /// and writes are `fsync`ed before and after atomic symlink swaps.
    #[must_use]
    pub const fn is_durable(&self) -> bool {
        self.durable
    }

    /// Applies `fsGroup` ownership/permissions (via [`rk_mount::apply_fs_group`],
    /// policy forced to `Always`) to every newly staged generation **before**
    /// it is swapped in. Projected volumes are read-only, so callers normally
    /// pass `read_only: true` (upstream `roMask`, `0440`).
    #[must_use]
    pub fn with_fs_group(mut self, opts: FsGroupOptions) -> Self {
        self.set_fs_group(Some(opts));
        self
    }

    /// Sets or clears the `fsGroup` applied to new generations.
    pub fn set_fs_group(&mut self, opts: Option<FsGroupOptions>) {
        self.fs_group = opts.map(|o| o.with_policy(FsGroupChangePolicy::Always));
    }

    /// The configured `fsGroup`, if any.
    #[must_use]
    pub fn fs_group(&self) -> Option<&FsGroupOptions> {
        self.fs_group.as_ref()
    }

    /// The volume directory fd.
    #[must_use]
    pub fn dir(&self) -> BorrowedFd<'_> {
        self.dir.as_fd()
    }

    /// The generation `..data` currently points to.
    ///
    /// # Errors
    /// [`Error::InvalidState`] if `..data` is not a symlink to a generation.
    pub fn current_generation(&self) -> Result<Option<String>> {
        match fs::readlinkat(&self.dir, DATA_DIR_NAME, Vec::new()) {
            Ok(target) => {
                let target = target
                    .to_str()
                    .map_err(|e| Error::InvalidState(format!("..data target is not UTF-8: {e}")))?;
                if !is_generation_name(target) {
                    return Err(Error::InvalidState(format!("..data points to {target:?}")));
                }
                Ok(Some(target.to_owned()))
            }
            Err(Errno::NOENT) => Ok(None),
            Err(Errno::INVAL) => Err(Error::InvalidState("..data is not a symlink".into())),
            Err(errno) => Err(Error::sys("readlinkat(..data)")(errno)),
        }
    }

    /// Like [`Self::current_generation`], but a `..data` **symlink** whose
    /// target is not a generation name is [`DataLink::Foreign`] (to be
    /// healed by the next swap) instead of an error. A `..data` that is not
    /// a symlink at all is still [`Error::InvalidState`]: a rename cannot
    /// replace it.
    fn data_link(&self) -> Result<DataLink> {
        match fs::readlinkat(&self.dir, DATA_DIR_NAME, Vec::new()) {
            Ok(target) => {
                let bytes = target.as_bytes();
                if let Some(t) = core::str::from_utf8(bytes)
                    .ok()
                    .filter(|t| is_generation_name(t))
                {
                    return Ok(DataLink::Generation(t.to_owned()));
                }
                // `./<generation>` (any number of `./`, optional trailing
                // `/`) designates that generation of this directory: it is
                // live and must survive until the swap.
                let mut rest = bytes;
                while let Some(r) = rest.strip_prefix(b"./") {
                    rest = r;
                }
                let rest = rest.strip_suffix(b"/").unwrap_or(rest);
                let aliased = core::str::from_utf8(rest)
                    .ok()
                    .filter(|t| is_generation_name(t))
                    .map(str::to_owned);
                Ok(DataLink::Foreign { aliased })
            }
            Err(Errno::NOENT) => Ok(DataLink::Absent),
            Err(Errno::INVAL) => Err(Error::InvalidState("..data is not a symlink".into())),
            Err(errno) => Err(Error::sys("readlinkat(..data)")(errno)),
        }
    }

    /// A `..data` naming generation `G` (directly or as `./G`) only
    /// designates a live generation when `G` itself is a **real directory**
    /// (`lstat`, never followed). A `G` that is a symlink (e.g. to another
    /// generation `G2`), file, or anything else means `..data` may resolve
    /// into any generation, so it is treated as unrecognised
    /// ([`DataLink::Foreign`] with no alias): nothing is pruned before the
    /// swap, and the old key set is not trusted. A vanished `G` is left as
    /// is (nothing can alias through it).
    fn vet_data_link(&self, link: DataLink) -> Result<DataLink> {
        let named = match &link {
            DataLink::Generation(g) | DataLink::Foreign { aliased: Some(g) } => g,
            DataLink::Absent | DataLink::Foreign { aliased: None } => return Ok(link),
        };
        match fs::statat(&self.dir, named.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Directory => Ok(link),
            Ok(_) => Ok(DataLink::Foreign { aliased: None }),
            Err(Errno::NOENT) => Ok(link),
            Err(errno) => Err(Error::sys("fstatat(generation)")(errno)),
        }
    }

    /// Writes `payload` atomically (see module docs), using the wall clock
    /// for the generation name.
    ///
    /// # Errors
    /// Validation errors, or [`Error::Mount`] for syscall failures (the
    /// previous generation stays live on any failure before the swap).
    pub fn write(&mut self, payload: &Payload) -> Result<WriteOutcome> {
        self.write_at(payload, SystemTime::now())
    }

    /// [`AtomicWriter::write`] with an explicit clock.
    ///
    /// # Errors
    /// As [`AtomicWriter::write`].
    pub fn write_at(&mut self, payload: &Payload, now: SystemTime) -> Result<WriteOutcome> {
        self.write_at_with(payload, now, |_| Ok(()))
    }

    /// [`AtomicWriter::write_at`] with a pre-swap hook: `on_staged` is called
    /// with an `O_DIRECTORY` fd on the fully written (and, if configured,
    /// `fsGroup`-adjusted) new generation, **before** `..data` is swapped to
    /// it. An error from the hook aborts the write: the staged generation is
    /// removed and the previous payload stays live. The hook is not called
    /// when the payload is already current, so it must not change file modes
    /// (use [`AtomicWriter::with_fs_group`] for group permissions).
    ///
    /// # Errors
    /// As [`AtomicWriter::write`], plus any error from `on_staged`.
    pub fn write_at_with(
        &mut self,
        payload: &Payload,
        now: SystemTime,
        mut on_staged: impl FnMut(BorrowedFd<'_>) -> Result<()>,
    ) -> Result<WriteOutcome> {
        // Borrowed (no copy of every file's bytes) when the keys are already
        // clean, e.g. a payload the kubelet validated before handing it over.
        let payload = validate_payload_cow(payload)?;
        // A `..data` symlink retargeted out of band to something that is not
        // a generation (e.g. an ordinary directory `oops`, a non-UTF-8 name)
        // is healed, not fatal: a fresh generation is staged and `..data` is
        // atomically swapped to it. The foreign target is never trusted (its
        // files are not compared or used to retire visible links) and never
        // deleted — only recognised `..YYYY_MM_DD_...` generations are pruned.
        let link = self.vet_data_link(self.data_link()?)?;
        let previous = match &link {
            DataLink::Generation(g) => Some(g.clone()),
            DataLink::Absent | DataLink::Foreign { .. } => None,
        };
        let old_files = match &previous {
            Some(gen_name) => match open_dir_nofollow(self.dir.as_fd(), gen_name) {
                Ok(fd) => Some(list_files(fd)?),
                Err(Errno::NOENT) => None,
                Err(errno) => return Err(Error::sys("openat(generation)")(errno)),
            },
            None => None,
        };
        let should_write = match (&previous, &old_files) {
            (Some(gen_name), Some(files)) => !self.generation_matches(gen_name, files, &payload)?,
            _ => true,
        };

        let mut sweep = SweepReport::default();
        let generation = if should_write {
            // Reclaim crash leftovers / failed generations *before* allocating
            // a new one, so they cannot hold tmpfs quota hostage — but only
            // generations provably not live. A `..data` pointing anywhere
            // unrecognised may still resolve into one of them, so then
            // nothing is pruned before the swap.
            match &link {
                DataLink::Absent => sweep = self.sweep_except(None)?,
                DataLink::Generation(live)
                | DataLink::Foreign {
                    aliased: Some(live),
                } => sweep = self.sweep_except(Some(live))?,
                DataLink::Foreign { aliased: None } => {}
            }
            let gen_name = self.create_generation(now)?;
            if let Err(e) = self.stage_and_swap(&gen_name, &payload, &mut on_staged) {
                self.discard_generation(&gen_name);
                return Err(e);
            }
            gen_name
        } else {
            previous.clone().unwrap_or_default()
        };

        let new_tops: BTreeSet<&str> = payload.keys().map(|p| top_level(p)).collect();
        for top in &new_tops {
            self.ensure_visible_link(top)?;
        }
        let mut removed_visible = Vec::new();
        if let Some(files) = &old_files {
            // Only UTF-8 names can be user-visible links this writer created.
            let old_tops: BTreeSet<&str> = files
                .iter()
                .filter_map(|p| core::str::from_utf8(p).ok())
                .map(top_level)
                .collect();
            for top in old_tops.difference(&new_tops) {
                if self.remove_visible_link(top)? {
                    removed_visible.push((*top).to_owned());
                }
            }
        }
        // Unconditional reconciliation once `..data` points to the desired
        // generation — including the no-op path. The previous generation's
        // key set is not a complete record of the visible links: after a
        // heal from an unknown / retargeted / vanished `..data`, or a crash
        // right after a swap but before stale links were retired, a
        // top-level `<k> -> ..data/<k>` for a dropped key may still exist
        // (dangling) and the retry would otherwise see a matching payload
        // and skip it forever.
        for name in self.retire_stale_visible_links(&new_tops)? {
            if !removed_visible.contains(&name) {
                removed_visible.push(name);
            }
        }
        let post = self.sweep_except(Some(&generation))?;
        sweep.removed.extend(post.removed);
        // Earlier failures were retried by the post-swap sweep.
        sweep.failed = post.failed;
        Ok(WriteOutcome {
            written: should_write,
            generation,
            previous,
            removed_visible,
            sweep,
        })
    }

    /// Removes every generation directory that `..data` does not point to,
    /// plus a stale `..data_tmp` (crash recovery). Failures (e.g. `EBUSY`)
    /// are reported, not fatal.
    ///
    /// Uses the same live-generation verification as [`Self::write`]: only
    /// a `..data` that is absent, or names (directly or as `./<generation>`)
    /// a generation that is a **real directory** (`lstat`, never followed),
    /// designates what is live. When `..data` is unrecognised — including a
    /// generation name that is itself a symlink (`..data -> G1 -> G2`, where
    /// keeping `G1` would delete the live `G2`) — nothing is pruned.
    ///
    /// # Errors
    /// [`Error::InvalidState`] when `..data` is not a symlink, or a
    /// listing failure.
    pub fn sweep_orphans(&self) -> Result<SweepReport> {
        match self.vet_data_link(self.data_link()?)? {
            DataLink::Absent => self.sweep_except(None),
            DataLink::Generation(live)
            | DataLink::Foreign {
                aliased: Some(live),
            } => self.sweep_except(Some(&live)),
            // `..data` may resolve into any generation: prune nothing.
            DataLink::Foreign { aliased: None } => Ok(SweepReport::default()),
        }
    }

    fn sweep_except(&self, keep: Option<&str>) -> Result<SweepReport> {
        let mut report = SweepReport::default();
        let listing = fs::openat(
            &self.dir,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(Error::sys("openat(.)"))?;
        let mut names = Vec::new();
        let mut dir = Dir::new(listing).map_err(Error::sys("fdopendir"))?;
        while let Some(entry) = dir.read() {
            let entry = entry.map_err(Error::sys("getdents64"))?;
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if name == NEW_DATA_DIR_NAME || (is_generation_name(name) && Some(name) != keep) {
                names.push(name.to_owned());
            }
        }
        for name in names {
            match remove_tree_at(&self.dir, &name) {
                Ok(()) => report.removed.push(name),
                Err(e) => report.failed.push((name, e.errno().unwrap_or(Errno::IO))),
            }
        }
        Ok(report)
    }

    /// Writes every payload file into the fresh generation `gen_name`,
    /// applies `fsGroup` and the caller hook, then swaps `..data`.
    fn stage_and_swap(
        &self,
        gen_name: &str,
        payload: &Payload,
        on_staged: &mut impl FnMut(BorrowedFd<'_>) -> Result<()>,
    ) -> Result<()> {
        let gen_fd = open_dir_nofollow(self.dir.as_fd(), gen_name)
            .map_err(Error::sys("openat(generation)"))?;
        for (path, file) in payload {
            write_file(gen_fd.as_fd(), path, file, self.durable)?;
        }
        if let Some(opts) = &self.fs_group {
            apply_fs_group(&gen_fd, opts)?;
        }
        on_staged(gen_fd.as_fd())?;
        if self.durable {
            fs::fsync(&gen_fd).map_err(Error::sys("fsync(generation)"))?;
        }
        self.swap_data_link(gen_name)
    }

    /// Best-effort removal of a generation that never became live (and of a
    /// `..data_tmp` that may point at it). Anything left behind is reclaimed
    /// by the pre-allocation sweep of the next write.
    fn discard_generation(&self, gen_name: &str) {
        if fs::readlinkat(&self.dir, NEW_DATA_DIR_NAME, Vec::new())
            .is_ok_and(|t| t.as_bytes() == gen_name.as_bytes())
        {
            let _unlinked = fs::unlinkat(&self.dir, NEW_DATA_DIR_NAME, AtFlags::empty());
        }
        let _removed = remove_tree_at(&self.dir, gen_name);
    }

    /// The on-disk mode a payload file must have (payload mode plus the
    /// `fsGroup` mask, if configured).
    fn expected_mode(&self, mode: u32) -> u32 {
        self.fs_group
            .as_ref()
            .map_or(mode, |g| mode | fs_group_file_mask(g))
    }

    fn generation_matches(
        &self,
        gen_name: &str,
        files: &[Vec<u8>],
        payload: &Payload,
    ) -> Result<bool> {
        if files.len() != payload.len()
            || !files
                .iter()
                .all(|f| core::str::from_utf8(f).is_ok_and(|f| payload.contains_key(f)))
        {
            return Ok(false);
        }
        let gen_fd = open_dir_nofollow(self.dir.as_fd(), gen_name)
            .map_err(Error::sys("openat(generation)"))?;
        // One read buffer for every file (cleared per file), instead of a
        // fresh allocation per file.
        let mut have = Vec::new();
        for (path, want) in payload {
            let Ok(fd) = open_beneath(&gen_fd, path, OFlags::RDONLY | OFlags::NOFOLLOW) else {
                return Ok(false);
            };
            let st = fs::fstat(&fd).map_err(Error::sys("fstat"))?;
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
                || st.st_mode & 0o7777 != self.expected_mode(want.mode)
                || want.fs_user.is_some_and(|uid| st.st_uid != uid)
                || self.fs_group.is_some_and(|g| st.st_gid != g.gid)
            {
                return Ok(false);
            }
            have.clear();
            have.reserve(want.data.len());
            std::fs::File::from(fd)
                .read_to_end(&mut have)
                .map_err(|e| io_err("read", &e))?;
            if have != want.data {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn create_generation(&self, now: SystemTime) -> Result<String> {
        let stamp = utc_timestamp(now);
        for _ in 0..MAX_NAME_ATTEMPTS {
            let name = format!("..{stamp}.{}", random_suffix()?);
            match fs::mkdirat(&self.dir, name.as_str(), Mode::from_raw_mode(0o700)) {
                Ok(()) => {
                    let fd = open_dir_nofollow(self.dir.as_fd(), &name)
                        .map_err(Error::sys("openat(generation)"))?;
                    fs::fchmod(&fd, Mode::from_raw_mode(GENERATION_DIR_MODE))
                        .map_err(Error::sys("fchmod"))?;
                    return Ok(name);
                }
                Err(Errno::EXIST) => {}
                Err(errno) => return Err(Error::sys("mkdirat(generation)")(errno)),
            }
        }
        Err(Error::sys("mkdirat(generation)")(Errno::EXIST))
    }

    /// `symlinkat(gen, dir, "..data_tmp")` + `renameat("..data_tmp", "..data")`,
    /// followed by a parent directory `fsync` on disk-backed volumes.
    fn swap_data_link(&self, gen_name: &str) -> Result<()> {
        match fs::unlinkat(&self.dir, NEW_DATA_DIR_NAME, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(errno) => return Err(Error::sys("unlinkat(..data_tmp)")(errno)),
        }
        fs::symlinkat(gen_name, &self.dir, NEW_DATA_DIR_NAME)
            .map_err(Error::sys("symlinkat(..data_tmp)"))?;
        fs::renameat(&self.dir, NEW_DATA_DIR_NAME, &self.dir, DATA_DIR_NAME)
            .map_err(Error::sys("renameat(..data_tmp, ..data)"))?;
        if self.durable {
            fs::fsync(&self.dir).map_err(Error::sys("fsync(..data)"))?;
        }
        Ok(())
    }

    fn ensure_visible_link(&self, top: &str) -> Result<()> {
        let want = format!("{DATA_DIR_NAME}/{top}");
        match fs::readlinkat(&self.dir, top, Vec::new()) {
            Ok(have) if have.as_bytes() == want.as_bytes() => Ok(()),
            Ok(_) => {
                // Repoint atomically; remove any stale temp symlink first.
                let tmp = format!("{NEW_DATA_DIR_NAME}.{top}");
                match fs::unlinkat(&self.dir, tmp.as_str(), AtFlags::empty()) {
                    Ok(()) | Err(Errno::NOENT) => {}
                    Err(errno) => return Err(Error::sys("unlinkat(visible_link_tmp)")(errno)),
                }
                fs::symlinkat(want.as_str(), &self.dir, tmp.as_str())
                    .map_err(Error::sys("symlinkat"))?;
                fs::renameat(&self.dir, tmp.as_str(), &self.dir, top)
                    .map_err(Error::sys("renameat"))?;
                if self.durable {
                    fs::fsync(&self.dir).map_err(Error::sys("fsync(visible_link)"))?;
                }
                Ok(())
            }
            Err(Errno::NOENT) => {
                fs::symlinkat(want.as_str(), &self.dir, top).map_err(Error::sys("symlinkat"))?;
                if self.durable {
                    fs::fsync(&self.dir).map_err(Error::sys("fsync(visible_link)"))?;
                }
                Ok(())
            }
            Err(Errno::INVAL) => Err(Error::InvalidState(format!(
                "user-visible path {top:?} exists and is not a symlink"
            ))),
            Err(errno) => Err(Error::sys("readlinkat")(errno)),
        }
    }

    /// Unlinks every top-level symlink `<name>` whose target is **exactly**
    /// `..data/<name>` (the canonical form [`Self::ensure_visible_link`]
    /// creates) and whose name is not in `keep`. A symlink with any other
    /// target — e.g. a user alias `current-token -> ..data/token` — is
    /// never touched, nor are reserved `..` names or non-symlinks. Returns
    /// the names removed.
    fn retire_stale_visible_links(&self, keep: &BTreeSet<&str>) -> Result<Vec<String>> {
        let listing = fs::openat(
            &self.dir,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(Error::sys("openat(.)"))?;
        let mut stale = Vec::new();
        let mut dir = Dir::new(listing).map_err(Error::sys("fdopendir"))?;
        let mut want = Vec::new();
        while let Some(entry) = dir.read() {
            let entry = entry.map_err(Error::sys("getdents64"))?;
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if name.starts_with("..") || name == "." || keep.contains(name) {
                continue;
            }
            want.clear();
            want.extend_from_slice(DATA_DIR_NAME.as_bytes());
            want.push(b'/');
            want.extend_from_slice(name.as_bytes());
            match fs::readlinkat(&self.dir, name, Vec::new()) {
                Ok(target) if target.as_bytes() == want.as_slice() => {
                    stale.push(name.to_owned());
                }
                Ok(_) | Err(Errno::NOENT | Errno::INVAL) => {}
                Err(errno) => return Err(Error::sys("readlinkat")(errno)),
            }
        }
        let mut removed = Vec::new();
        for name in stale {
            match fs::unlinkat(&self.dir, name.as_str(), AtFlags::empty()) {
                Ok(()) => removed.push(name),
                Err(Errno::NOENT) => {}
                Err(errno) => return Err(Error::sys("unlinkat")(errno)),
            }
        }
        if self.durable && !removed.is_empty() {
            fs::fsync(&self.dir).map_err(Error::sys("fsync(retire_visible)"))?;
        }
        Ok(removed)
    }

    fn remove_visible_link(&self, top: &str) -> Result<bool> {
        let want = format!("{DATA_DIR_NAME}/{top}");
        match fs::readlinkat(&self.dir, top, Vec::new()) {
            Ok(have) if have.as_bytes() == want.as_bytes() => {
                fs::unlinkat(&self.dir, top, AtFlags::empty()).map_err(Error::sys("unlinkat"))?;
                if self.durable {
                    fs::fsync(&self.dir).map_err(Error::sys("fsync(remove_visible)"))?;
                }
                Ok(true)
            }
            Ok(_) | Err(Errno::NOENT | Errno::INVAL) => Ok(false),
            Err(errno) => Err(Error::sys("readlinkat")(errno)),
        }
    }
}

fn io_err(op: &'static str, e: &std::io::Error) -> Error {
    Error::sys(op)(e.raw_os_error().map_or(Errno::IO, Errno::from_raw_os_error))
}

/// Writes one payload file beneath a fresh generation dir: parents created
/// with `mkdirat` + `O_NOFOLLOW` opens, the file with `O_CREAT | O_EXCL |
/// O_NOFOLLOW`, then `fchmod` (umask-proof) and optional `fchown`. On
/// disk-backed volumes (`durable == true`), syncs the file and any parent
/// directory created beneath `gen_fd`.
fn write_file(
    gen_fd: BorrowedFd<'_>,
    path: &str,
    file: &FileProjection,
    durable: bool,
) -> Result<()> {
    let (parents, base) = path.rsplit_once('/').map_or(("", path), |(p, b)| (p, b));
    let mut cur = fs::openat(
        gen_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(Error::sys("openat(.)"))?;
    let mut created_parent = false;
    for comp in parents.split('/').filter(|c| !c.is_empty()) {
        let created = match fs::mkdirat(&cur, comp, Mode::from_raw_mode(0o755)) {
            Ok(()) => true,
            Err(Errno::EXIST) => false,
            Err(errno) => return Err(Error::sys("mkdirat")(errno)),
        };
        let next = open_dir_nofollow(cur.as_fd(), comp).map_err(Error::sys("openat(dir)"))?;
        if created {
            fs::fchmod(&next, Mode::from_raw_mode(0o755)).map_err(Error::sys("fchmod"))?;
            if durable {
                fs::fsync(&cur).map_err(Error::sys("fsync(parent)"))?;
            }
            created_parent = true;
        }
        cur = next;
    }
    let fd = fs::openat(
        &cur,
        base,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(file.mode),
    )
    .map_err(Error::sys("openat(O_CREAT|O_EXCL)"))?;
    fs::fchmod(&fd, Mode::from_raw_mode(file.mode)).map_err(Error::sys("fchmod"))?;
    if let Some(uid) = file.fs_user {
        fs::fchown(&fd, Some(Uid::from_raw(uid)), None).map_err(Error::sys("fchown"))?;
    }
    let mut f = std::fs::File::from(fd);
    f.write_all(&file.data).map_err(|e| io_err("write", &e))?;
    if durable {
        f.sync_all().map_err(|e| io_err("fsync", &e))?;
        if created_parent || !parents.is_empty() {
            fs::fsync(&cur).map_err(Error::sys("fsync(dir)"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod durability_tests {
    use super::*;
    use crate::payload::{FileProjection, Payload};

    #[test]
    fn disk_backed_writer_syncs_and_swaps_atomically() {
        let base = if std::path::Path::new("/var/tmp").is_dir() {
            std::path::PathBuf::from("/var/tmp")
        } else {
            std::env::temp_dir()
        };
        let dir = base.join(format!("rk-projected-durable-test-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();
        let fd = std::fs::File::open(&dir).unwrap();
        let mut writer = AtomicWriter::new(&fd).unwrap();

        let mut payload = Payload::new();
        payload.insert(
            "nested/token".to_owned(),
            FileProjection {
                data: b"secret-token-v1".to_vec(),
                mode: 0o600,
                fs_user: None,
            },
        );
        let out = writer.write(&payload).unwrap();
        assert!(out.written);
        assert!(
            !dir.join(NEW_DATA_DIR_NAME).exists(),
            "..data_tmp must not remain after durable swap"
        );
        assert_eq!(
            std::fs::read(dir.join("nested/token")).unwrap(),
            b"secret-token-v1"
        );

        // If /var/tmp is on persistent storage (non-tmpfs), durable mode must be active.
        if let Ok(st) = fs::fstatfs(&fd) {
            #[allow(clippy::unnecessary_cast)]
            let magic = st.f_type as i64;
            let expect_durable = magic != TMPFS_MAGIC && magic != RAMFS_MAGIC;
            assert_eq!(writer.is_durable(), expect_durable);
        }

        drop(writer);
        drop(fd);
        drop(std::fs::remove_dir_all(&dir));
    }
}
