//! Durable, refusal-first, **descriptor-pinned** filesystem helpers (blocking `std::fs` +
//! safe `rustix`; never call from an executor).
//!
//! * [`OutputFile`]: the archive's parent directory is opened **once** into an fd; every
//!   later step — the destination checks, the source-data-dir containment walk (`..`
//!   chain by `(dev, ino)`), the `0600` `O_EXCL` temp file (`openat`), the publish
//!   (`linkat` no-replace, or `renameat` with `overwrite`) and the final `fsync` — is
//!   relative to that fd, so re-pointing a parent symlink mid-save can never redirect the
//!   publication. A crash leaves either the old state or the complete new file.
//! * [`SourceDir`]: a source data dir pinned as one fd; its manifest and checkpoints
//!   are read with `openat(O_NOFOLLOW | O_NONBLOCK)` relative to it, so a concurrent
//!   `restore --force` exchanging the path can never mix two clusters' files, and a FIFO
//!   named like a checkpoint can never block a read.
//! * [`DataDirLock`] / [`TargetLock`]: non-blocking exclusive `flock(2)`s on a data dir
//!   inode **and** its `rk-wal` directory (the lock `rk-wal`'s
//!   `LinuxDirectStore::open` takes). `restore --force` and
//!   [`crate::open_restored_single_voter`] both take the data-dir lock, so they are
//!   mutually exclusive across their whole check → swap / check → open sequences.
//! * [`exchange`]: Linux `renameat2(RENAME_EXCHANGE)` — two paths swap in one syscall,
//!   so a forced restore never has a window in which the data dir path is missing.

use std::collections::HashSet;
use std::ffi::CStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{AtFlags, CWD, Dir, FileType, FlockOperation, Mode, OFlags, RenameFlags, Stat};
use rustix::io::Errno;

use crate::error::{ErrorKind, Result, err, io_err};
use crate::save::WAL_SUBDIR;

static NONCE: AtomicU64 = AtomicU64::new(0);

/// A name suffix unique within this host for the life of the process:
/// `<pid>-<nanos>-<counter>`.
pub(crate) fn unique_suffix() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let n = NONCE.fetch_add(1, Ordering::Relaxed);
    format!("{}-{nanos:09}-{n}", std::process::id())
}

/// Seconds since the Unix epoch (`0` if the clock is before it).
pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Test-only fault injection and `fsync` recording (no-ops in normal builds).
#[cfg(test)]
pub(crate) mod fault {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    use crate::error::{Result, io_err};

    type Hook = Box<dyn FnMut(&'static str)>;

    thread_local! {
        static ARMED: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
        static SYNCED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Runs `f(point)` at every [`hit`] on this thread until [`clear_hook`].
    pub(crate) fn set_hook(f: impl FnMut(&'static str) + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    pub(crate) fn clear_hook() {
        HOOK.with(|h| drop(h.borrow_mut().take()));
    }

    /// The next [`hit`] of `point` on this thread fails once.
    pub(crate) fn arm(point: &'static str) {
        ARMED.with(|a| a.borrow_mut().push(point));
    }

    pub(crate) fn hit(point: &'static str, path: &Path) -> Result<()> {
        // Taken out while it runs: the hook may itself reach `hit`.
        if let Some(mut f) = HOOK.with(|h| h.borrow_mut().take()) {
            f(point);
            HOOK.with(|h| {
                let mut h = h.borrow_mut();
                if h.is_none() {
                    *h = Some(f);
                }
            });
        }
        let fire = ARMED.with(|a| {
            let mut a = a.borrow_mut();
            a.iter().position(|p| *p == point).map(|i| a.remove(i))
        });
        match fire {
            Some(_) => Err(io_err(
                "fsync directory",
                path,
                std::io::Error::other(format!("injected fault `{point}`")),
            )),
            None => Ok(()),
        }
    }

    pub(crate) fn note_sync(dir: &Path) {
        SYNCED.with(|s| s.borrow_mut().push(dir.to_path_buf()));
    }

    /// Every directory `fsync`ed on this thread since the last call.
    pub(crate) fn take_synced() -> Vec<PathBuf> {
        SYNCED.with(|s| core::mem::take(&mut *s.borrow_mut()))
    }
}

#[cfg(not(test))]
pub(crate) mod fault {
    use std::path::Path;

    use crate::error::Result;

    #[inline(always)]
    pub(crate) fn hit(_point: &'static str, _path: &Path) -> Result<()> {
        Ok(())
    }

    #[inline(always)]
    pub(crate) fn note_sync(_dir: &Path) {}
}

/// `fsync(2)` a directory so created / renamed entries are durable.
pub(crate) fn sync_dir(dir: &Path) -> Result<()> {
    fault::note_sync(dir);
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|e| io_err("fsync directory", dir, e))
}

/// `fsync(2)` an already open directory fd (`display` names it in errors).
pub(crate) fn sync_fd(fd: BorrowedFd<'_>, display: &Path) -> Result<()> {
    fault::note_sync(display);
    rustix::fs::fsync(fd).map_err(|e| io_err("fsync directory", display, e.into()))
}

/// The directory holding `path` (`.` for a bare file name).
pub(crate) fn parent_of(path: &Path) -> PathBuf {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// The final component of `path` as UTF-8 (refused otherwise).
pub(crate) fn leaf_name(path: &Path) -> Result<String> {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .ok_or_else(|| {
            err(
                ErrorKind::InvalidArgument,
                format!("`{}` has no UTF-8 final component", path.display()),
            )
        })
}

// ------------------------------------------------------------------ identities

/// A file's identity: `(st_dev, st_ino)`.
pub(crate) type FileId = (u64, u64);

#[allow(clippy::useless_conversion)] // `st_dev` / `st_ino` widths differ per target.
pub(crate) fn file_id(st: &Stat) -> FileId {
    (u64::from(st.st_dev), u64::from(st.st_ino))
}

#[allow(clippy::useless_conversion)]
fn nlink(st: &Stat) -> u64 {
    u64::from(st.st_nlink)
}

pub(crate) fn is_dir(st: &Stat) -> bool {
    FileType::from_raw_mode(st.st_mode) == FileType::Directory
}

/// `fstat` → identity.
pub(crate) fn fd_id(fd: BorrowedFd<'_>, display: &Path) -> Result<FileId> {
    rustix::fs::fstat(fd)
        .map(|st| file_id(&st))
        .map_err(|e| io_err("stat", display, e.into()))
}

/// `fstatat(dir, name, AT_SYMLINK_NOFOLLOW)`; `Ok(None)` when absent.
pub(crate) fn stat_at(dir: BorrowedFd<'_>, name: &str, display: &Path) -> Result<Option<Stat>> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(Some(st)),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(io_err("stat", display, e.into())),
    }
}

/// `(dev, ino)` of `path` (following symlinks); `Ok(None)` when absent.
pub(crate) fn path_id(path: &Path) -> Result<Option<FileId>> {
    match rustix::fs::stat(path) {
        Ok(st) => Ok(Some(file_id(&st))),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(io_err("stat", path, e.into())),
    }
}

/// Identities of `dir` and every ancestor up to `/`, walking `..` by descriptor (never
/// by name), so the chain is the one of the pinned directory even if paths move.
pub(crate) fn ancestor_ids(dir: BorrowedFd<'_>, display: &Path) -> Result<Vec<FileId>> {
    let mut chain = vec![fd_id(dir, display)?];
    let mut cur = open_dir_at(dir, "..", display)?;
    loop {
        let id = fd_id(cur.as_fd(), display)?;
        // `/..` is `/`: the walk ends at the (namespace) root.
        if chain.last() == Some(&id) {
            return Ok(chain);
        }
        if chain.contains(&id) {
            return Err(err(
                ErrorKind::Refused,
                format!("cycle in the `..` chain above `{}`", display.display()),
            ));
        }
        chain.push(id);
        cur = open_dir_at(cur.as_fd(), "..", display)?;
    }
}

// ------------------------------------------------------------------ open helpers

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

/// Opens directory `path`; a final symlink is followed unless `nofollow`.
pub(crate) fn open_dir_path(path: &Path, nofollow: bool) -> rustix::io::Result<OwnedFd> {
    let flags = if nofollow {
        DIR_FLAGS | OFlags::NOFOLLOW
    } else {
        DIR_FLAGS
    };
    rustix::fs::open(path, flags, Mode::empty())
}

/// `openat(dir, name, O_DIRECTORY)` (`..` included); `display` names it in errors.
fn open_dir_at(dir: BorrowedFd<'_>, name: &str, display: &Path) -> Result<OwnedFd> {
    rustix::fs::openat(dir, name, DIR_FLAGS, Mode::empty())
        .map_err(|e| io_err("open directory", display, e.into()))
}

/// `openat(dir, name, O_DIRECTORY | O_NOFOLLOW)` — the raw errno for callers to map.
pub(crate) fn open_subdir_at<P: rustix::path::Arg>(
    dir: BorrowedFd<'_>,
    name: P,
) -> rustix::io::Result<OwnedFd> {
    rustix::fs::openat(dir, name, DIR_FLAGS | OFlags::NOFOLLOW, Mode::empty())
}

/// `openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)`: a symlink fails (`ELOOP`) and
/// a FIFO / device never blocks the open. Callers check [`File::metadata`] for a regular
/// file before reading.
pub(crate) fn open_file_at<P: rustix::path::Arg>(
    dir: BorrowedFd<'_>,
    name: P,
) -> rustix::io::Result<File> {
    rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
}

/// Opens `path` read-only with `O_NOFOLLOW | O_NONBLOCK` (a symlink at `path` fails with
/// `ELOOP`; a FIFO never blocks).
pub(crate) fn open_nofollow(path: &Path) -> Result<File> {
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|e| io_err("open", path, e.into()))
}

/// Reads at most `max_bytes` from the already open `f`: `None` unless it is a regular
/// file of at most `max_bytes` — even if it grows between the size check and the read.
pub(crate) fn read_bounded(f: File, max_bytes: u64) -> Option<Vec<u8>> {
    let m = f.metadata().ok()?;
    if !m.is_file() || m.len() > max_bytes {
        return None;
    }
    let cap = usize::try_from(m.len()).ok()?;
    let mut raw = Vec::with_capacity(cap);
    f.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .ok()?;
    (u64::try_from(raw.len()).ok()? <= max_bytes).then_some(raw)
}

// ------------------------------------------------------------------ path refusals

/// Refuses `..` components and a symlink **at** `path` (ancestors are the operator's
/// layout and are trusted; descriptor pinning covers them changing mid-operation).
pub(crate) fn check_target(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Err(err(ErrorKind::InvalidArgument, "empty path"));
    }
    if path.components().any(|c| c == Component::ParentDir) {
        return Err(err(
            ErrorKind::Refused,
            format!(
                "`{}` contains a `..` component (path traversal refused)",
                path.display()
            ),
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(err(
            ErrorKind::Refused,
            format!("`{}` is a symlink (refused)", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err("stat", path, e)),
    }
}

/// `true` when `dir` is absent or an empty directory.
pub(crate) fn is_absent_or_empty_dir(dir: &Path) -> Result<bool> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(io_err("stat", dir, e)),
        Ok(m) if m.is_dir() => {
            let mut it = fs::read_dir(dir).map_err(|e| io_err("read directory", dir, e))?;
            Ok(it.next().is_none())
        }
        Ok(_) => Ok(false),
    }
}

// ------------------------------------------------------------------ directory creation

/// Creates directory `dir` (mode `0700`, parent must exist).
pub(crate) fn create_private_dir(dir: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(|e| io_err("create directory", dir, e))
}

/// Creates every missing component of `dir` (mode `0700`), `fsync`ing each newly created
/// directory **and** its parent — and, **always** (also when `dir` already existed, e.g.
/// on the retry of an attempt that crashed between `mkdir` and its parent `fsync`), `dir`
/// itself and its parent. Returns the components it created (outermost first).
pub(crate) fn create_dir_all_durable(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut missing = Vec::new();
    let mut cur = dir.to_path_buf();
    loop {
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.is_dir() => break,
            Ok(_) => {
                return Err(err(
                    ErrorKind::Refused,
                    format!("`{}` exists and is not a directory", cur.display()),
                ));
            }
            // `ENOTDIR`: an ancestor is a file — found (and refused) further up.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                missing.push(cur.clone());
                match cur.parent() {
                    Some(p) if !p.as_os_str().is_empty() => cur = p.to_path_buf(),
                    _ => break,
                }
            }
            Err(e) => return Err(io_err("stat", &cur, e)),
        }
    }
    missing.reverse();
    for d in &missing {
        create_private_dir(d)?;
        sync_dir(d)?;
        sync_dir(&parent_of(d))?;
    }
    if missing.is_empty() {
        sync_dir(dir)?;
        sync_dir(&parent_of(dir))?;
    }
    Ok(missing)
}

/// Creates the empty, private (`0700`), `fsync`ed `<dir>/rk-wal` (and `fsync`s `dir`).
pub(crate) fn create_wal_dir(dir: &Path) -> Result<()> {
    let wal = dir.join(WAL_SUBDIR);
    create_private_dir(&wal)?;
    sync_dir(&wal)?;
    sync_dir(dir)
}

// ------------------------------------------------------------------ file creation

/// Creates a **new** private file (`0600`, `O_EXCL`), writes `bytes`, `fsync`s it.
pub(crate) fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = create_new_file(path)?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| io_err("write file", path, e))
}

/// Opens a **new** private file (`0600`, `O_EXCL`) for writing.
pub(crate) fn create_new_file(path: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| io_err("create file", path, e))
}

/// Copies the regular file `from` into a **new** private file `to` (`O_EXCL`, kernel
/// `copy_file_range` where available: never buffers the whole file) and `fsync`s it.
pub(crate) fn copy_new_file(from: &Path, to: &Path) -> Result<u64> {
    let mut src = open_nofollow(from)?;
    let mut dst = create_new_file(to)?;
    let n = io::copy(&mut src, &mut dst).map_err(|e| io_err("copy file", to, e))?;
    dst.sync_all().map_err(|e| io_err("fsync", to, e))?;
    Ok(n)
}

#[cold]
#[inline(never)]
fn exists_refusal(dest: &Path) -> crate::Error {
    err(
        ErrorKind::Refused,
        format!(
            "`{}` already exists (pass --force to replace it)",
            dest.display()
        ),
    )
}

// ------------------------------------------------------------------ source data dir

/// A source data dir pinned as one directory fd.
#[derive(Debug)]
pub(crate) struct SourceDir {
    pub(crate) fd: OwnedFd,
    pub(crate) id: FileId,
    pub(crate) path: PathBuf,
}

impl SourceDir {
    /// Opens `path` (`O_DIRECTORY | O_NOFOLLOW`): [`ErrorKind::Refused`] when it is
    /// missing, a symlink or not a directory.
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let fd = match open_dir_path(path, true) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => {
                return Err(err(
                    ErrorKind::Refused,
                    format!(
                        "`{}` is missing: not an rk-raft-store data dir (data dir)",
                        path.display()
                    ),
                ));
            }
            Err(Errno::NOTDIR | Errno::LOOP) => {
                return Err(err(
                    ErrorKind::Refused,
                    format!("`{}` is not a directory (data dir)", path.display()),
                ));
            }
            Err(e) => return Err(io_err("open data dir", path, e.into())),
        };
        let id = fd_id(fd.as_fd(), path)?;
        Ok(SourceDir {
            fd,
            id,
            path: path.to_path_buf(),
        })
    }

    /// Opens the sub-directory `name` (`O_NOFOLLOW`): [`ErrorKind::Refused`] when it is
    /// missing or not a directory.
    pub(crate) fn subdir(&self, name: &str, what: &str) -> Result<OwnedFd> {
        let p = self.path.join(name);
        match open_subdir_at(self.fd.as_fd(), name) {
            Ok(fd) => Ok(fd),
            Err(Errno::NOENT) => Err(err(
                ErrorKind::Refused,
                format!(
                    "`{}` is missing: not an rk-raft-store data dir ({what})",
                    p.display()
                ),
            )),
            Err(Errno::NOTDIR | Errno::LOOP) => Err(err(
                ErrorKind::Refused,
                format!("`{}` is not a directory ({what})", p.display()),
            )),
            Err(e) => Err(io_err("open", &p, e.into())),
        }
    }
}

/// `true` when a non-directory with identity `target` is anywhere below `root`: an
/// unbounded-depth, descriptor-relative walk that never follows symlinks and visits
/// every directory once (`(dev, ino)` set, so a bind-mount loop terminates).
fn tree_contains(root: BorrowedFd<'_>, display: &Path, target: FileId) -> Result<bool> {
    let walk = |e: Errno| io_err("walk data dir", display, e.into());
    let mut visited: HashSet<FileId> = HashSet::new();
    visited.insert(fd_id(root, display)?);
    let mut stack: Vec<Dir> = vec![Dir::read_from(root).map_err(walk)?];
    while let Some(top) = stack.last_mut() {
        let Some(entry) = top.next() else {
            stack.pop();
            continue;
        };
        let entry = entry.map_err(walk)?;
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        let dfd = top.fd().map_err(walk)?;
        // A running store may prune a file between listing and stat.
        let st = match rustix::fs::statat(dfd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(Errno::NOENT) => continue,
            Err(e) => return Err(walk(e)),
        };
        let id = file_id(&st);
        if !is_dir(&st) {
            if id == target {
                return Ok(true);
            }
            continue;
        }
        if !visited.insert(id) {
            continue;
        }
        match open_subdir_at(dfd, name) {
            Ok(fd) => stack.push(Dir::new(fd).map_err(walk)?),
            Err(Errno::NOENT) => {}
            Err(e) => return Err(walk(e)),
        }
    }
    Ok(false)
}

// ------------------------------------------------------------------ output file

/// An archive destination whose parent directory is pinned as one fd for the whole save.
#[derive(Debug)]
pub(crate) struct OutputFile {
    dir: OwnedFd,
    dir_path: PathBuf,
    name: String,
    dest: PathBuf,
    overwrite: bool,
}

impl OutputFile {
    /// Pins `dest`'s parent directory and runs the up-front refusals against it: a
    /// symlink or `..` at `dest`, a directory at `dest`, an existing `dest` without
    /// `overwrite`, a missing parent directory.
    pub(crate) fn open(dest: &Path, overwrite: bool) -> Result<Self> {
        check_target(dest)?;
        let name = leaf_name(dest)?;
        let dir_path = parent_of(dest);
        let dir = match open_dir_path(&dir_path, false) {
            Ok(fd) => fd,
            Err(Errno::NOENT | Errno::NOTDIR) => {
                return Err(err(
                    ErrorKind::InvalidArgument,
                    format!("output directory `{}` does not exist", dir_path.display()),
                ));
            }
            Err(e) => return Err(io_err("open output directory", &dir_path, e.into())),
        };
        let out = OutputFile {
            dir,
            dir_path,
            name,
            dest: dest.to_path_buf(),
            overwrite,
        };
        out.check_dest()?;
        Ok(out)
    }

    /// The destination entry inside the pinned directory (never followed).
    fn check_dest(&self) -> Result<Option<Stat>> {
        let st = stat_at(self.dir.as_fd(), &self.name, &self.dest)?;
        match &st {
            Some(st) if FileType::from_raw_mode(st.st_mode) == FileType::Symlink => Err(err(
                ErrorKind::Refused,
                format!("`{}` is a symlink (refused)", self.dest.display()),
            )),
            Some(st) if is_dir(st) => Err(err(
                ErrorKind::Refused,
                format!("`{}` is a directory", self.dest.display()),
            )),
            Some(_) if !self.overwrite => Err(exists_refusal(&self.dest)),
            _ => Ok(st),
        }
    }

    /// Refuses (even with `overwrite`) a destination whose pinned parent directory is
    /// the source data dir or lies anywhere below it (the `..` chain of the pinned fd,
    /// compared by `(dev, ino)`, so symlinked or bind-mounted aliases are caught), and an
    /// existing destination that is a hard link to any file the data dir holds (walked
    /// only when its link count is above one — a single-link file outside the data dir
    /// cannot be one of its files).
    pub(crate) fn refuse_inside(&self, src: &SourceDir) -> Result<()> {
        let refuse = || {
            err(
                ErrorKind::Refused,
                format!(
                    "output `{}` is inside (or links into) the source data dir `{}`",
                    self.dest.display(),
                    src.path.display()
                ),
            )
        };
        if ancestor_ids(self.dir.as_fd(), &self.dir_path)?.contains(&src.id) {
            return Err(refuse());
        }
        if let Some(st) = self.check_dest()? {
            if nlink(&st) > 1 && tree_contains(src.fd.as_fd(), &src.path, file_id(&st))? {
                return Err(refuse());
            }
        }
        Ok(())
    }

    /// Atomically and durably publishes the bytes `fill` streams, entirely relative to
    /// the pinned directory: `O_EXCL` `0600` temp file → write → `fsync` → `linkat`
    /// (no-replace: atomically [`ErrorKind::Refused`] when `dest` appeared meanwhile) or,
    /// with `overwrite`, `renameat` → `fsync(dir)`. On any failure the temp file is
    /// removed and `dest` is untouched.
    pub(crate) fn write<T>(&self, fill: &mut dyn FnMut(&mut dyn Write) -> Result<T>) -> Result<T> {
        self.check_dest()?;
        let tmp = format!(".{}.tmp-{}", self.name, unique_suffix());
        let res = self.write_tmp_then_publish(&tmp, fill);
        // On success a no-replace publish leaves `tmp` as a second link: drop it either way.
        rustix::fs::unlinkat(&self.dir, tmp.as_str(), AtFlags::empty()).ok();
        let out = res?;
        sync_fd(self.dir.as_fd(), &self.dir_path)?;
        Ok(out)
    }

    fn write_tmp_then_publish<T>(
        &self,
        tmp: &str,
        fill: &mut dyn FnMut(&mut dyn Write) -> Result<T>,
    ) -> Result<T> {
        let tmp_path = self.dir_path.join(tmp);
        let f = rustix::fs::openat(
            &self.dir,
            tmp,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map(File::from)
        .map_err(|e| io_err("create file", &tmp_path, e.into()))?;
        let mut w = BufWriter::with_capacity(256 * 1024, f);
        let out = fill(&mut w)?;
        let f = w
            .into_inner()
            .map_err(|e| io_err("flush", &tmp_path, e.into_error()))?;
        f.sync_all().map_err(|e| io_err("fsync", &tmp_path, e))?;
        drop(f);
        let name = self.name.as_str();
        if self.overwrite {
            rustix::fs::renameat(&self.dir, tmp, &self.dir, name)
                .map_err(|e| io_err("rename into place", &self.dest, e.into()))?;
        } else {
            // `linkat(2)` never replaces: `EEXIST` if anyone published `dest` meanwhile.
            match rustix::fs::linkat(&self.dir, tmp, &self.dir, name, AtFlags::empty()) {
                Ok(()) => {}
                Err(Errno::EXIST) => return Err(exists_refusal(&self.dest)),
                Err(e) => return Err(io_err("link into place", &self.dest, e.into())),
            }
        }
        Ok(out)
    }
}

// ------------------------------------------------------------------ swaps

/// Atomically swaps the directory entries `a` and `b` (Linux
/// `renameat2(RENAME_EXCHANGE)`): both paths exist before and after, with no window in
/// which either is missing. Works for any pair of entry types (directory ↔ file too).
pub(crate) fn exchange(a: &Path, b: &Path) -> Result<()> {
    rustix::fs::renameat_with(CWD, a, CWD, b, RenameFlags::EXCHANGE).map_err(|e| {
        io_err(
            &format!("atomically exchange `{}` with", a.display()),
            b,
            e.into(),
        )
    })
}

/// `rename(2)` that never replaces an existing `to` (`renameat2(RENAME_NOREPLACE)`).
pub(crate) fn rename_noreplace(from: &Path, to: &Path) -> Result<()> {
    rustix::fs::renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE)
        .map_err(|e| io_err(&format!("rename `{}` to", from.display()), to, e.into()))
}

// ------------------------------------------------------------------ locks

fn try_flock(fd: &OwnedFd) -> rustix::io::Result<bool> {
    match rustix::fs::flock(fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(true),
        Err(Errno::WOULDBLOCK) => Ok(false),
        Err(e) => Err(e),
    }
}

#[cold]
#[inline(never)]
fn busy_data_dir(dir: &Path) -> crate::Error {
    err(
        ErrorKind::Refused,
        format!(
            "`{}` is locked by a concurrent restore or a starting store: retry once it finished",
            dir.display()
        ),
    )
}

#[cold]
#[inline(never)]
fn running_store(wal: &Path) -> crate::Error {
    err(
        ErrorKind::Refused,
        format!(
            "`{}` is locked by a running store: stop it before restoring over its data dir",
            wal.display()
        ),
    )
}

/// An open data dir holding its own exclusive `flock` (see the module docs).
#[derive(Debug)]
pub(crate) struct DataDirLock {
    pub(crate) fd: OwnedFd,
    pub(crate) id: FileId,
}

impl DataDirLock {
    /// Opens `dir` (following a symlinked path, exactly as the store's own path-based
    /// open does) and takes its non-blocking exclusive `flock`. A missing directory is
    /// [`ErrorKind::Refused`] (nothing to open), a held lock too.
    pub(crate) fn acquire(dir: &Path) -> Result<Self> {
        let fd = match open_dir_path(dir, false) {
            Ok(fd) => fd,
            Err(Errno::NOENT | Errno::NOTDIR) => {
                return Err(err(
                    ErrorKind::Refused,
                    format!(
                        "`{}` is not a directory: not a restored data dir",
                        dir.display()
                    ),
                ));
            }
            Err(e) => return Err(io_err("open data dir", dir, e.into())),
        };
        if !try_flock(&fd).map_err(|e| io_err("lock data dir", dir, e.into()))? {
            return Err(busy_data_dir(dir));
        }
        let id = fd_id(fd.as_fd(), dir)?;
        Ok(DataDirLock { fd, id })
    }

    /// Creates `rk-wal` (`0700`, `fsync`ed with its parent) when it is missing.
    pub(crate) fn ensure_wal_dir(&self, dir: &Path) -> Result<()> {
        let wal = dir.join(WAL_SUBDIR);
        match rustix::fs::mkdirat(&self.fd, WAL_SUBDIR, Mode::from_raw_mode(0o700)) {
            Ok(()) => {}
            Err(Errno::EXIST) => return Ok(()),
            Err(e) => return Err(io_err("create directory", &wal, e.into())),
        }
        let fd = open_subdir_at(self.fd.as_fd(), WAL_SUBDIR)
            .map_err(|e| io_err("open directory", &wal, e.into()))?;
        sync_fd(fd.as_fd(), &wal)?;
        sync_fd(self.fd.as_fd(), dir)
    }
}

/// The locks a forced restore holds on one existing **directory** target, from preflight
/// until every target was swapped: the target inode's own `flock` (excludes
/// [`crate::open_restored_single_voter`] and other restores) and the `rk-wal` `flock` a
/// store takes (excludes every store, also one starting right now). A target without
/// `rk-wal` gets one created first, so no store can create-and-lock it in a window
/// before the exchange.
#[derive(Debug)]
pub(crate) struct TargetLock {
    pub(crate) id: FileId,
    dir: OwnedFd,
    _wal: Option<OwnedFd>,
    created_wal: bool,
}

impl TargetLock {
    /// Locks the existing directory `target`; `expect` (when given) must still be its
    /// identity. [`ErrorKind::Refused`] when a store, a restore or a manifest-aware open
    /// holds either lock, or when the directory changed.
    pub(crate) fn acquire(target: &Path, expect: Option<FileId>) -> Result<Self> {
        let dir =
            open_dir_path(target, true).map_err(|e| io_err("open data dir", target, e.into()))?;
        let id = fd_id(dir.as_fd(), target)?;
        if expect.is_some_and(|x| x != id) {
            return Err(err(
                ErrorKind::Refused,
                format!(
                    "data dir `{}` was replaced during the restore",
                    target.display()
                ),
            ));
        }
        if !try_flock(&dir).map_err(|e| io_err("lock data dir", target, e.into()))? {
            return Err(busy_data_dir(target));
        }
        let wal_path = target.join(WAL_SUBDIR);
        let mut created_wal = false;
        let wal = loop {
            match open_subdir_at(dir.as_fd(), WAL_SUBDIR) {
                Ok(fd) => break Some(fd),
                Err(Errno::NOENT) => {
                    match rustix::fs::mkdirat(&dir, WAL_SUBDIR, Mode::from_raw_mode(0o700)) {
                        Ok(()) => created_wal = true,
                        Err(Errno::EXIST) => {}
                        Err(e) => return Err(io_err("create directory", &wal_path, e.into())),
                    }
                }
                // Not a directory: no store can ever open (or lock) it.
                Err(Errno::NOTDIR | Errno::LOOP) => break None,
                Err(e) => return Err(io_err("open WAL directory", &wal_path, e.into())),
            }
        };
        if let Some(fd) = &wal {
            if !try_flock(fd).map_err(|e| io_err("lock WAL directory", &wal_path, e.into()))? {
                return Err(running_store(&wal_path));
            }
        }
        Ok(TargetLock {
            id,
            dir,
            _wal: wal,
            created_wal,
        })
    }
}

impl Drop for TargetLock {
    /// Removes the `rk-wal` this lock created (only while still empty, and before the
    /// locks are released) from the directory it locked — which after a completed
    /// exchange is the swapped-out backup — so the previous contents stay exactly what
    /// the operator had, on success and on every failure path.
    fn drop(&mut self) {
        if self.created_wal {
            rustix::fs::unlinkat(&self.dir, WAL_SUBDIR, AtFlags::REMOVEDIR).ok();
        }
    }
}

/// Every UTF-8 name in `dir` (`.` / `..` excluded), listed through the pinned fd.
pub(crate) fn list_names(dir: BorrowedFd<'_>, display: &Path) -> Result<Vec<String>> {
    let rd = |e: Errno| io_err("read directory", display, e.into());
    let mut out = Vec::new();
    for entry in Dir::read_from(dir).map_err(rd)? {
        let entry = entry.map_err(rd)?;
        let name: &CStr = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        if let Ok(s) = name.to_str() {
            out.push(s.to_owned());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rk-fsx-{name}-{}", unique_suffix()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn write(dest: &Path, overwrite: bool, bytes: &'static [u8]) -> Result<()> {
        OutputFile::open(dest, overwrite)?.write(&mut |w| {
            w.write_all(bytes)
                .map_err(|e| io_err("write", Path::new("x"), e))
        })
    }

    /// Another writer publishes `dest` after the up-front check passed but before this
    /// save publishes: the no-replace `linkat(2)` refuses, the intruder's bytes survive
    /// and no temp file is left.
    #[test]
    fn publication_never_replaces_a_concurrently_created_dest() {
        let dir = scratch("noreplace");
        let dest = dir.join("out.rksnap");
        let out = OutputFile::open(&dest, false).unwrap();
        let res = out.write(&mut |w| {
            fs::write(&dest, b"intruder").unwrap();
            w.write_all(b"mine").map_err(|e| io_err("write", &dest, e))
        });
        assert_eq!(res.unwrap_err().kind(), ErrorKind::Refused);
        assert_eq!(fs::read(&dest).unwrap(), b"intruder");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1, "no temp file left");
        // With `overwrite`, the same race replaces it (atomically).
        write(&dest, true, b"mine").unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"mine");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        drop(fs::remove_dir_all(&dir));
    }

    /// Astra 6.2 R2 P1-4: the output's parent is pinned when the save starts. Re-pointing
    /// a symlinked parent at the source data dir's `rk-checkpoints` while the archive is
    /// being written cannot redirect the publication there (with or without overwrite).
    #[test]
    fn repointing_a_parent_symlink_mid_save_cannot_redirect_publication() {
        for overwrite in [false, true] {
            let dir = scratch("pinned-parent");
            let (safe, data) = (dir.join("safe"), dir.join("data"));
            let ckpts = data.join("rk-checkpoints");
            fs::create_dir_all(&safe).unwrap();
            fs::create_dir_all(&ckpts).unwrap();
            let link = dir.join("out");
            std::os::unix::fs::symlink(&safe, &link).unwrap();
            let dest = link.join("checkpoint-00000000000000000009.chk");
            let src = SourceDir::open(&data).unwrap();
            let out = OutputFile::open(&dest, overwrite).unwrap();
            out.refuse_inside(&src).unwrap();
            out.write(&mut |w| {
                fs::remove_file(&link).unwrap();
                std::os::unix::fs::symlink(&ckpts, &link).unwrap();
                w.write_all(b"archive")
                    .map_err(|e| io_err("write", &dest, e))
            })
            .unwrap();
            assert_eq!(
                fs::read(safe.join("checkpoint-00000000000000000009.chk")).unwrap(),
                b"archive"
            );
            assert_eq!(
                fs::read_dir(&ckpts).unwrap().count(),
                0,
                "nothing redirected"
            );
            // Opened *after* the re-point, the same path is refused up front.
            let e = OutputFile::open(&dest, true)
                .unwrap()
                .refuse_inside(&src)
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Refused);
            drop(fs::remove_dir_all(&dir));
        }
    }

    /// Astra 6.2 R2 P2-12: a hard link to a source file nested deeper than any fixed
    /// bound is still found; a single-link file is never walked for.
    #[test]
    fn hard_links_at_any_depth_are_refused() {
        let dir = scratch("deep-link");
        let data = dir.join("data");
        let mut deep = data.clone();
        for i in 0..12 {
            deep = deep.join(format!("d{i}"));
        }
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("seg"), b"wal").unwrap();
        let hl = dir.join("hl.rksnap");
        fs::hard_link(deep.join("seg"), &hl).unwrap();
        // A symlink loop inside the data dir is never followed.
        std::os::unix::fs::symlink(&data, deep.join("loop")).unwrap();
        let src = SourceDir::open(&data).unwrap();
        let e = OutputFile::open(&hl, true)
            .unwrap()
            .refuse_inside(&src)
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused);
        assert_eq!(fs::read(deep.join("seg")).unwrap(), b"wal");
        // An unrelated multi-link file outside is fine.
        fs::write(dir.join("other"), b"x").unwrap();
        fs::hard_link(dir.join("other"), dir.join("other2")).unwrap();
        OutputFile::open(&dir.join("other2"), true)
            .unwrap()
            .refuse_inside(&src)
            .unwrap();
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn exchange_swaps_two_directories_in_place() {
        let dir = scratch("exchange");
        let (a, b) = (dir.join("a"), dir.join("b"));
        create_private_dir(&a).unwrap();
        create_private_dir(&b).unwrap();
        fs::write(a.join("x"), b"A").unwrap();
        fs::write(b.join("x"), b"B").unwrap();
        exchange(&a, &b).unwrap();
        assert_eq!(fs::read(a.join("x")).unwrap(), b"B");
        assert_eq!(fs::read(b.join("x")).unwrap(), b"A");
        // No-replace rename refuses an existing destination.
        assert!(rename_noreplace(&a, &b).is_err());
        assert_eq!(fs::read(b.join("x")).unwrap(), b"A");
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn durable_mkdir_creates_every_missing_component_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("mkdir");
        let deep = dir.join("a").join("b").join("c");
        let made = create_dir_all_durable(&deep).unwrap();
        assert_eq!(made, [dir.join("a"), dir.join("a").join("b"), deep.clone()]);
        for d in &made {
            assert_eq!(fs::metadata(d).unwrap().permissions().mode() & 0o777, 0o700);
        }
        // Astra 6.2 R2 P2-7: an already existing directory (the retry of an attempt that
        // crashed before its parent `fsync`) is still `fsync`ed together with its parent.
        drop(fault::take_synced());
        assert!(create_dir_all_durable(&deep).unwrap().is_empty());
        let synced = fault::take_synced();
        assert!(synced.contains(&deep), "{synced:?}");
        assert!(synced.contains(&dir.join("a").join("b")), "{synced:?}");
        fs::write(dir.join("file"), b"").unwrap();
        assert_eq!(
            create_dir_all_durable(&dir.join("file").join("x"))
                .unwrap_err()
                .kind(),
            ErrorKind::Refused
        );
        drop(fs::remove_dir_all(&dir));
    }

    /// Astra 6.2 R2 P1-3: a target without `rk-wal` gets one created and locked, so no
    /// store can create-and-lock it first; the lock refuses a second holder and the
    /// created directory is removed again on request.
    #[test]
    fn target_lock_creates_and_holds_the_wal_lock() {
        let dir = scratch("tlock");
        let t = dir.join("t");
        fs::create_dir(&t).unwrap();
        fs::write(t.join("old"), b"x").unwrap();
        let lock = TargetLock::acquire(&t, None).unwrap();
        assert!(t.join(WAL_SUBDIR).is_dir());
        // A store opening now is refused by the `rk-wal` lock …
        let wal = open_dir_path(&t.join(WAL_SUBDIR), true).unwrap();
        assert!(!try_flock(&wal).unwrap());
        // … and so is a manifest-aware open / second restore by the data-dir lock.
        assert_eq!(
            DataDirLock::acquire(&t).unwrap_err().kind(),
            ErrorKind::Refused
        );
        assert_eq!(
            TargetLock::acquire(&t, None).unwrap_err().kind(),
            ErrorKind::Refused
        );
        drop(lock);
        assert!(!t.join(WAL_SUBDIR).exists(), "created rk-wal removed again");
        assert!(try_flock(&wal).unwrap());
        drop(fs::remove_dir_all(&dir));
    }
}
