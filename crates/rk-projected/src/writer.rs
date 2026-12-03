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

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use rk_mount::rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rk_mount::rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags, Uid};
use rk_mount::rustix::rand::{GetRandomFlags, getrandom};
use rk_mount::{Errno, open_beneath, remove_tree_at};

use crate::error::{Error, Result};
use crate::payload::{FileProjection, Payload, top_level, validate_payload};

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

/// Atomic, fd-only writer for one projected/secret/configMap volume
/// directory. Single owner (`&mut self`): the per-volume actor serializes
/// writes.
#[derive(Debug)]
pub struct AtomicWriter {
    dir: OwnedFd,
}

/// `true` for names of the exact form `..YYYY_MM_DD_HH_MM_SS.<digits>`.
#[must_use]
pub fn is_generation_name(name: &str) -> bool {
    let b = name.as_bytes();
    if b.len() < 23 || b.len() > 32 || !b.starts_with(b"..") || b[21] != b'.' {
        return false;
    }
    let digits = |r: core::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    digits(2..6)
        && b[6] == b'_'
        && digits(7..9)
        && b[9] == b'_'
        && digits(10..12)
        && b[12] == b'_'
        && digits(13..15)
        && b[15] == b'_'
        && digits(16..18)
        && b[18] == b'_'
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

fn open_dir_nofollow(parent: BorrowedFd<'_>, name: &str) -> core::result::Result<OwnedFd, Errno> {
    fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// Lists regular files (and any non-directory entry) beneath `dir`,
/// fd-only, never following symlinks.
fn list_files(dir: OwnedFd) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut stack: Vec<(Dir, String)> = vec![(
        Dir::new(dir).map_err(Error::sys("fdopendir"))?,
        String::new(),
    )];
    while let Some((d, prefix)) = stack.last_mut() {
        let Some(entry) = d.read() else {
            stack.pop();
            continue;
        };
        let entry = entry.map_err(Error::sys("getdents64"))?;
        let name = String::from_utf8_lossy(entry.file_name().to_bytes()).into_owned();
        if name == "." || name == ".." {
            continue;
        }
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let parent = d.fd().map_err(Error::sys("dirfd"))?;
        let st = fs::statat(parent, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(Error::sys("fstatat"))?;
        if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
            let sub = open_dir_nofollow(parent, &name).map_err(Error::sys("openat(dir)"))?;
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
        Ok(Self { dir })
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
                    .map_err(|_| Error::InvalidState("..data target is not UTF-8".into()))?;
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
        let payload = validate_payload(payload)?;
        let previous = self.current_generation()?;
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

        let generation = if should_write {
            let gen_name = self.create_generation(now)?;
            let gen_fd = open_dir_nofollow(self.dir.as_fd(), &gen_name)
                .map_err(Error::sys("openat(generation)"))?;
            for (path, file) in &payload {
                write_file(gen_fd.as_fd(), path, file)?;
            }
            self.swap_data_link(&gen_name)?;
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
            let old_tops: BTreeSet<&str> = files.iter().map(|p| top_level(p)).collect();
            for top in old_tops.difference(&new_tops) {
                if self.remove_visible_link(top)? {
                    removed_visible.push((*top).to_owned());
                }
            }
        }
        let sweep = self.sweep_except(Some(&generation))?;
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
    /// # Errors
    /// [`Error::InvalidState`] for a corrupt `..data`, or a listing failure.
    pub fn sweep_orphans(&self) -> Result<SweepReport> {
        let current = self.current_generation()?;
        self.sweep_except(current.as_deref())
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

    fn generation_matches(
        &self,
        gen_name: &str,
        files: &[String],
        payload: &Payload,
    ) -> Result<bool> {
        if files.len() != payload.len() || !files.iter().all(|f| payload.contains_key(f)) {
            return Ok(false);
        }
        let gen_fd = open_dir_nofollow(self.dir.as_fd(), gen_name)
            .map_err(Error::sys("openat(generation)"))?;
        for (path, want) in payload {
            let fd = match open_beneath(&gen_fd, path, OFlags::RDONLY | OFlags::NOFOLLOW) {
                Ok(fd) => fd,
                Err(_) => return Ok(false),
            };
            let st = fs::fstat(&fd).map_err(Error::sys("fstat"))?;
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
                || st.st_mode & 0o7777 != want.mode
                || want.fs_user.is_some_and(|uid| st.st_uid != uid)
            {
                return Ok(false);
            }
            let mut have = Vec::with_capacity(want.data.len());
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

    /// `symlinkat(gen, dir, "..data_tmp")` + `renameat("..data_tmp", "..data")`.
    fn swap_data_link(&self, gen_name: &str) -> Result<()> {
        match fs::unlinkat(&self.dir, NEW_DATA_DIR_NAME, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(errno) => return Err(Error::sys("unlinkat(..data_tmp)")(errno)),
        }
        fs::symlinkat(gen_name, &self.dir, NEW_DATA_DIR_NAME)
            .map_err(Error::sys("symlinkat(..data_tmp)"))?;
        fs::renameat(&self.dir, NEW_DATA_DIR_NAME, &self.dir, DATA_DIR_NAME)
            .map_err(Error::sys("renameat(..data_tmp, ..data)"))
    }

    fn ensure_visible_link(&self, top: &str) -> Result<()> {
        let want = format!("{DATA_DIR_NAME}/{top}");
        match fs::readlinkat(&self.dir, top, Vec::new()) {
            Ok(have) if have.as_bytes() == want.as_bytes() => Ok(()),
            Ok(_) => {
                // Repoint atomically.
                let tmp = format!("{NEW_DATA_DIR_NAME}.{top}");
                let _ = fs::unlinkat(&self.dir, tmp.as_str(), AtFlags::empty());
                fs::symlinkat(want.as_str(), &self.dir, tmp.as_str())
                    .map_err(Error::sys("symlinkat"))?;
                fs::renameat(&self.dir, tmp.as_str(), &self.dir, top)
                    .map_err(Error::sys("renameat"))
            }
            Err(Errno::NOENT) => {
                fs::symlinkat(want.as_str(), &self.dir, top).map_err(Error::sys("symlinkat"))
            }
            Err(Errno::INVAL) => Err(Error::InvalidState(format!(
                "user-visible path {top:?} exists and is not a symlink"
            ))),
            Err(errno) => Err(Error::sys("readlinkat")(errno)),
        }
    }

    fn remove_visible_link(&self, top: &str) -> Result<bool> {
        let want = format!("{DATA_DIR_NAME}/{top}");
        match fs::readlinkat(&self.dir, top, Vec::new()) {
            Ok(have) if have.as_bytes() == want.as_bytes() => {
                fs::unlinkat(&self.dir, top, AtFlags::empty()).map_err(Error::sys("unlinkat"))?;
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
/// O_NOFOLLOW`, then `fchmod` (umask-proof) and optional `fchown`.
fn write_file(gen_fd: BorrowedFd<'_>, path: &str, file: &FileProjection) -> Result<()> {
    let (parents, base) = path.rsplit_once('/').map_or(("", path), |(p, b)| (p, b));
    let mut cur = fs::openat(
        gen_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(Error::sys("openat(.)"))?;
    for comp in parents.split('/').filter(|c| !c.is_empty()) {
        let created = match fs::mkdirat(&cur, comp, Mode::from_raw_mode(0o755)) {
            Ok(()) => true,
            Err(Errno::EXIST) => false,
            Err(errno) => return Err(Error::sys("mkdirat")(errno)),
        };
        let next = open_dir_nofollow(cur.as_fd(), comp).map_err(Error::sys("openat(dir)"))?;
        if created {
            fs::fchmod(&next, Mode::from_raw_mode(0o755)).map_err(Error::sys("fchmod"))?;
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
    Ok(())
}
