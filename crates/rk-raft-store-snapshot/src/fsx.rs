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
//! * [`ParentLock`] / [`DataDirLock`] / [`TargetLock`]: non-blocking exclusive
//!   `flock(2)`s, always taken in one global order — the data dir's **parent**, the data
//!   dir inode, its `store/wal` directory (the lock `rk-wal`'s `LinuxDirectStore::open`
//!   takes). `restore` holds every target's parent lock across all of its swaps;
//!   [`crate::open_restored_single_voter`] and a cold save hold parent + data-dir lock,
//!   re-verify `stat(path) == fstat(fd)` under them and then open the store **through
//!   descriptors** (`store/` → `wal` / `checkpoints` `openat`ed component-wise `O_NOFOLLOW`
//!   relative to the locked fd), so neither an exchange nor a re-pointed ancestor symlink
//!   can redirect an open.
//! * [`rename_in`]: Linux `renameat2` (plain, `RENAME_EXCHANGE`, `RENAME_NOREPLACE`)
//!   inside one pinned parent fd — the same fd that is `fsync`ed afterwards — so a forced
//!   restore never has a window in which the data dir path is missing and re-pointing a
//!   symlinked parent can never redirect a publication.

use std::collections::HashSet;
use std::ffi::CStr;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(test)]
use rustix::fs::CWD;
use rustix::fs::{
    AtFlags, Dir, FileType, FlockOperation, Mode, OFlags, RenameFlags, Stat, StatxFlags,
};
use rustix::io::Errno;

use crate::error::{ErrorKind, Result, err, io_err};
use crate::save::{HA_SUBDIR, LEGACY_WAL_SUBDIR, STORE_SUBDIR, WAL_DIR_NAME, WAL_SUBDIR};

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

/// `fsync(2)` the parent (`..`, by descriptor) of the pinned directory `fd`; `display`
/// names `fd` in errors.
pub(crate) fn sync_parent_fd(fd: BorrowedFd<'_>, display: &Path) -> Result<()> {
    let parent = parent_of(display);
    let p = open_dir_at(fd, "..", &parent)?;
    sync_fd(p.as_fd(), &parent)
}

/// The kernel's current absolute path of the pinned directory `fd`
/// (`/proc/self/fd/<n>`), or `None` when it cannot be resolved (no `/proc`, or the
/// directory was removed). Diagnostics only — never used to open anything.
pub(crate) fn fd_path(fd: BorrowedFd<'_>) -> Option<PathBuf> {
    use std::os::fd::AsRawFd;
    let p = fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).ok()?;
    (p.is_absolute() && !p.to_string_lossy().ends_with(" (deleted)")).then_some(p)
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

// ------------------------------------------------------------------ directory creation

/// Creates directory `dir` (mode `0700`, parent must exist).
pub(crate) fn create_private_dir(dir: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(|e| io_err("create directory", dir, e))
}

/// Creates every missing component of `dir` (mode `0700`), then `fsync`s **every**
/// component of `dir` (innermost first) and the directory holding its outermost one —
/// existing components included. A retry after an attempt that crashed anywhere between a
/// `mkdir` and its parent's `fsync` (e.g. `base/a/b` created, `base` never synced)
/// therefore always leaves the whole chain durable (Astra 6.2 R3 P2-7). Returns the
/// components it created (outermost first).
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
    }
    let mut outermost = dir;
    for d in dir.ancestors().filter(|d| !d.as_os_str().is_empty()) {
        sync_dir(d)?;
        outermost = d;
    }
    // The directory holding the outermost component (`.` for a relative path; `/` is its
    // own parent and was synced above).
    if outermost.parent().is_some() {
        sync_dir(&parent_of(outermost))?;
    }
    Ok(missing)
}

/// Creates the private (`0700`) directory `name` relative to the pinned `dir` and opens it
/// (`O_NOFOLLOW`); `display` names it in errors.
pub(crate) fn mkdir_at(dir: BorrowedFd<'_>, name: &str, display: &Path) -> Result<OwnedFd> {
    rustix::fs::mkdirat(dir, name, Mode::from_raw_mode(0o700))
        .map_err(|e| io_err("create directory", display, e.into()))?;
    open_subdir_at(dir, name).map_err(|e| io_err("open directory", display, e.into()))
}

/// Creates a **new** private file (`0600`, `O_EXCL | O_NOFOLLOW`) relative to `dir`.
pub(crate) fn create_file_at(dir: BorrowedFd<'_>, name: &str, display: &Path) -> Result<File> {
    rustix::fs::openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map(File::from)
    .map_err(|e| io_err("create file", display, e.into()))
}

/// [`create_file_at`] + write `bytes` + `fsync`.
pub(crate) fn write_new_file_at(
    dir: BorrowedFd<'_>,
    name: &str,
    display: &Path,
    bytes: &[u8],
) -> Result<()> {
    let mut f = create_file_at(dir, name, display)?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| io_err("write file", display, e))
}

/// `renameat2(dir, from, dir, to, flags)` inside **one** pinned directory: re-pointing a
/// symlinked parent path can never redirect it.
pub(crate) fn rename_in(
    dir: BorrowedFd<'_>,
    from: &str,
    to: &str,
    flags: RenameFlags,
    display: &Path,
) -> Result<()> {
    let what = if flags.contains(RenameFlags::EXCHANGE) {
        "atomically exchange"
    } else {
        "rename"
    };
    rustix::fs::renameat_with(dir, from, dir, to, flags).map_err(|e| {
        io_err(
            &format!("{what} `{from}` with / to `{to}` in"),
            display,
            e.into(),
        )
    })
}

/// `true` when `name` (not followed) is absent from the pinned `dir` or an empty directory.
pub(crate) fn absent_or_empty_at(dir: BorrowedFd<'_>, name: &str, display: &Path) -> Result<bool> {
    match stat_at(dir, name, display)? {
        None => Ok(true),
        Some(st) if is_dir(&st) => {
            let fd = match open_subdir_at(dir, name) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => return Ok(true),
                Err(e) => return Err(io_err("open directory", display, e.into())),
            };
            let rd = |e: Errno| io_err("read directory", display, e.into());
            for entry in Dir::read_from(fd.as_fd()).map_err(rd)? {
                let entry = entry.map_err(rd)?;
                if entry.file_name() != c"." && entry.file_name() != c".." {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        Some(_) => Ok(false),
    }
}

/// Removes the directory `name` below the pinned `dir` and everything in it, never
/// following a symlink and never descending more than `depth` levels (best effort: used
/// only for this tool's own staging directories).
pub(crate) fn remove_tree_at(dir: BorrowedFd<'_>, name: &CStr, depth: u32) {
    if let Ok(sub) = open_subdir_at(dir, name) {
        if let Ok(rd) = Dir::read_from(sub.as_fd()) {
            let names: Vec<std::ffi::CString> = rd
                .filter_map(core::result::Result::ok)
                .map(|e| e.file_name().to_owned())
                .filter(|n| n.as_c_str() != c"." && n.as_c_str() != c"..")
                .collect();
            for n in &names {
                let child_is_dir =
                    rustix::fs::statat(&sub, n.as_c_str(), AtFlags::SYMLINK_NOFOLLOW)
                        .is_ok_and(|st| is_dir(&st));
                if child_is_dir {
                    if depth > 0 {
                        remove_tree_at(sub.as_fd(), n.as_c_str(), depth - 1);
                    }
                } else {
                    rustix::fs::unlinkat(&sub, n.as_c_str(), AtFlags::empty()).ok();
                }
            }
        }
    }
    rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR).ok();
}

// ------------------------------------------------------------------ file creation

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
        Ok(SourceDir {
            fd,
            path: path.to_path_buf(),
        })
    }

    /// Opens the sub-directory `name` (`O_NOFOLLOW`): [`ErrorKind::Refused`] when it is
    /// missing or not a directory.
    pub(crate) fn subdir(&self, name: &str, what: &str) -> Result<OwnedFd> {
        let p = self.path.join(name);
        open_subdir_checked(self.fd.as_fd(), name, &p, what)
    }
}

/// Opens sub-directory `name` relative to `dir` (`O_DIRECTORY | O_NOFOLLOW`):
/// [`ErrorKind::Refused`] when it is missing, a symlink or not a directory.
pub(crate) fn open_subdir_checked(
    dir: BorrowedFd<'_>,
    name: &str,
    display: &Path,
    what: &str,
) -> Result<OwnedFd> {
    match open_subdir_at(dir, name) {
        Ok(fd) => Ok(fd),
        Err(Errno::NOENT) => Err(err(
            ErrorKind::Refused,
            format!(
                "`{}` is missing: not an rk-raft-store data dir ({what})",
                display.display()
            ),
        )),
        Err(Errno::NOTDIR | Errno::LOOP) => Err(err(
            ErrorKind::Refused,
            format!("`{}` is not a directory ({what})", display.display()),
        )),
        Err(e) => Err(io_err("open", display, e.into())),
    }
}

/// Most directories one [`scan_tree`] visits before it refuses (a data dir or restore
/// target holds a handful; the bound keeps a pathological tree from stalling a save).
pub(crate) const MAX_SCAN_DIRS: usize = 1 << 16;

/// What [`scan_tree`] found below a root directory.
#[derive(Debug, Default)]
pub(crate) struct TreeScan {
    /// `(dev, ino)` of the root and of every directory below it (overlap comparisons).
    pub(crate) dirs: HashSet<FileId>,
    /// Traversal deduplication key of every directory visited: `(mount id, dev, ino)`.
    visited: HashSet<(u64, FileId)>,
    /// The non-directory identity asked for was found (the walk stopped there).
    pub(crate) found_file: bool,
}

impl TreeScan {
    /// Records directory `id` reached on mount `mnt`; `true` when this `(mount, dev,
    /// ino)` was not visited yet (descend into it). Two bind mounts of one directory
    /// share `(dev, ino)` but are distinct mounts that may expose **different child
    /// mounts**, so deduplicating by `(dev, ino)` alone would skip the second one's
    /// children (Astra 6.2 R4 P2-7); overlap checks keep comparing `(dev, ino)`. A
    /// bind-mount loop still terminates: each mount's directories are visited once and
    /// the walk is bounded by [`MAX_SCAN_DIRS`].
    fn visit(&mut self, mnt: u64, id: FileId) -> bool {
        self.dirs.insert(id);
        self.visited.insert((mnt, id))
    }

    /// `true` when any identity of `ids` (e.g. a destination's `..` chain) is a directory
    /// of the scanned tree. A bind mount shares the exact `(dev, ino)` of the directory
    /// it mounts, so a bind mount of a subdirectory (`data/rk-checkpoints`) is caught even
    /// though its own `..` chain never passes through the tree's root (Astra 6.2 R3 P1-5).
    pub(crate) fn hits(&self, ids: &[FileId]) -> bool {
        ids.iter().any(|id| self.dirs.contains(id))
    }
}

/// Collects the `(dev, ino)` of `root` and of every directory below it — an
/// unbounded-depth, descriptor-relative walk that never follows symlinks and visits every
/// directory once (cycle-safe: a bind-mount loop terminates), bounded to
/// [`MAX_SCAN_DIRS`] directories ([`ErrorKind::Refused`] beyond). With `file`, it also
/// looks for a non-directory with that identity and stops as soon as it is found.
pub(crate) fn scan_tree(
    root: BorrowedFd<'_>,
    display: &Path,
    file: Option<FileId>,
) -> Result<TreeScan> {
    let walk = |e: Errno| io_err("walk directory tree", display, e.into());
    let mut scan = TreeScan::default();
    scan.visit(mount_id_at(root, c""), fd_id(root, display)?);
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
            if Some(id) == file {
                scan.found_file = true;
                return Ok(scan);
            }
            continue;
        }
        if !scan.visit(mount_id_at(dfd, name), id) {
            continue;
        }
        if scan.visited.len() > MAX_SCAN_DIRS {
            return Err(err(
                ErrorKind::Refused,
                format!(
                    "more than {MAX_SCAN_DIRS} directories below `{}`: cannot prove the destination lies outside it",
                    display.display()
                ),
            ));
        }
        match open_subdir_at(dfd, name) {
            Ok(fd) => stack.push(Dir::new(fd).map_err(walk)?),
            Err(Errno::NOENT) => {}
            Err(e) => return Err(walk(e)),
        }
    }
    Ok(scan)
}

/// The mount ID (`statx(STATX_MNT_ID)`, not following a final symlink) of `name` in
/// `dir` — of `dir` itself for an empty `name`; `0` when the kernel cannot report it
/// (pre-5.8: deduplication then degrades to `(dev, ino)`, the previous behaviour).
fn mount_id_at(dir: BorrowedFd<'_>, name: &CStr) -> u64 {
    let flags = if name.is_empty() {
        AtFlags::SYMLINK_NOFOLLOW | AtFlags::EMPTY_PATH
    } else {
        AtFlags::SYMLINK_NOFOLLOW
    };
    match rustix::fs::statx(dir, name, flags, StatxFlags::MNT_ID) {
        Ok(x) if x.stx_mask & StatxFlags::MNT_ID.bits() != 0 => x.stx_mnt_id,
        _ => 0,
    }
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

    /// Refuses (even with `overwrite`) a destination whose pinned parent directory — or
    /// any directory on its `..` chain — is the source data dir or **any directory inside
    /// it** (all compared by `(dev, ino)` against a [`scan_tree`] of the pinned source, so
    /// symlinked aliases *and* bind mounts of a subdirectory such as `data/rk-checkpoints`,
    /// whose own `..` chain escapes the data dir, are caught), and an existing destination
    /// that is any file the data dir holds (a hard link, or a bind-mounted file: same
    /// `(dev, ino)`).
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
        let chain = ancestor_ids(self.dir.as_fd(), &self.dir_path)?;
        let dest = self.check_dest()?.map(|st| file_id(&st));
        let scan = scan_tree(src.fd.as_fd(), &src.path, dest)?;
        if scan.found_file || scan.hits(&chain) {
            return Err(refuse());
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

    /// Streams raw bytes into a staged `0600` temp file, runs `verify` over the flushed
    /// file from byte 0, `fsync`s it, and only then atomically publishes `dest` (leaving
    /// `dest` untouched and unlinking the temp file on any write or verification error).
    pub(crate) fn write_verified<T>(
        &self,
        fill: &mut dyn FnMut(&mut dyn Write) -> Result<()>,
        verify: &mut dyn FnMut(&mut dyn Read) -> Result<T>,
    ) -> Result<T> {
        self.check_dest()?;
        let tmp = format!(".{}.tmp-{}", self.name, unique_suffix());
        let res = self.write_tmp_verify_then_publish(&tmp, fill, verify);
        rustix::fs::unlinkat(&self.dir, tmp.as_str(), AtFlags::empty()).ok();
        let out = res?;
        sync_fd(self.dir.as_fd(), &self.dir_path)?;
        Ok(out)
    }

    fn write_tmp_verify_then_publish<T>(
        &self,
        tmp: &str,
        fill: &mut dyn FnMut(&mut dyn Write) -> Result<()>,
        verify: &mut dyn FnMut(&mut dyn Read) -> Result<T>,
    ) -> Result<T> {
        let tmp_path = self.dir_path.join(tmp);
        let f = rustix::fs::openat(
            &self.dir,
            tmp,
            OFlags::RDWR
                .union(OFlags::CREATE)
                .union(OFlags::EXCL)
                .union(OFlags::NOFOLLOW)
                .union(OFlags::CLOEXEC),
            Mode::from_raw_mode(0o600),
        )
        .map(File::from)
        .map_err(|e| io_err("create file", &tmp_path, e.into()))?;
        let mut w = BufWriter::with_capacity(256 * 1024, f);
        fill(&mut w)?;
        let mut f = w
            .into_inner()
            .map_err(|e| io_err("flush", &tmp_path, e.into_error()))?;
        f.seek(SeekFrom::Start(0))
            .map_err(|e| io_err("rewind", &tmp_path, e))?;
        let out = {
            let mut r = BufReader::with_capacity(256 * 1024, &f);
            verify(&mut r)?
        };
        f.sync_all().map_err(|e| io_err("fsync", &tmp_path, e))?;
        drop(f);
        self.publish_tmp(tmp)?;
        Ok(out)
    }

    fn publish_tmp(&self, tmp: &str) -> Result<()> {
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
        rustix::fs::fsync(&self.dir)
            .map_err(|e| io_err("fsync parent dir", &self.dest, e.into()))?;
        Ok(())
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
        rustix::fs::fsync(&self.dir)
            .map_err(|e| io_err("fsync parent dir", &self.dest, e.into()))?;
        Ok(out)
    }
}

// ------------------------------------------------------------------ swaps

/// Test helper: atomically swaps the directory entries `a` and `b` (Linux
/// `renameat2(RENAME_EXCHANGE)`): both paths exist before and after, with no window in
/// which either is missing. Works for any pair of entry types (directory ↔ file too).
/// (Restores use [`rename_in`] on a pinned parent fd instead.)
#[cfg(test)]
pub(crate) fn exchange(a: &Path, b: &Path) -> Result<()> {
    rustix::fs::renameat_with(CWD, a, CWD, b, RenameFlags::EXCHANGE).map_err(|e| {
        io_err(
            &format!("atomically exchange `{}` with", a.display()),
            b,
            e.into(),
        )
    })
}

/// Test helper: `rename(2)` that never replaces an existing `to`
/// (`renameat2(RENAME_NOREPLACE)`).
#[cfg(test)]
pub(crate) fn rename_noreplace(from: &Path, to: &Path) -> Result<()> {
    rustix::fs::renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE)
        .map_err(|e| io_err(&format!("rename `{}` to", from.display()), to, e.into()))
}

// ------------------------------------------------------------------ locks
//
// Global lock order (every taker is non-blocking `LOCK_EX | LOCK_NB`, and takes them in
// this order, so no two takers can ever deadlock or wait on each other):
//
// 1. the **parent** directory of every data dir involved (`restore`: every target's
//    parent, deduplicated and sorted by `(dev, ino)`; `open_restored_single_voter` and a
//    cold save: the `..` of the pinned data dir);
// 2. the data-dir inode(s) (`restore --force`: every existing directory target, sorted
//    by `(dev, ino)`);
// 3. `rk-wal` (taken by a restore on each locked target, and by the store itself).
//
// A forced restore holds (1) across **every** `RENAME_EXCHANGE`; a manifest-aware open
// and a cold save hold (1) + (2), re-verify `stat(path) == fstat(pinned fd)` under them
// and then hand the store descriptors opened relative to the pinned fd (never a path).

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
    crate::error::lock_busy(format!(
        "`{}` is locked by a concurrent restore or a starting store: retry once it finished",
        dir.display()
    ))
}

#[cold]
#[inline(never)]
fn busy_parent(dir: &Path) -> crate::Error {
    crate::error::lock_busy(format!(
        "`{}` is locked by a concurrent restore, cold save or starting store operating in that directory: retry once it finished",
        dir.display()
    ))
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

#[cold]
#[inline(never)]
fn replaced(dir: &Path) -> crate::Error {
    err(
        ErrorKind::Refused,
        format!(
            "`{}` was replaced (e.g. by a concurrent `restore --force`) before it could be locked: refusing to open it",
            dir.display()
        ),
    )
}

/// A directory pinned as one fd holding its exclusive `flock`: the parent directory of a
/// data dir (lock-order level 1). The lock is released when it is dropped.
#[derive(Debug)]
pub(crate) struct ParentLock {
    pub(crate) fd: OwnedFd,
    pub(crate) id: FileId,
    pub(crate) path: PathBuf,
}

impl ParentLock {
    /// Takes the non-blocking exclusive `flock` of the pinned directory `fd`
    /// ([`ErrorKind::Refused`] when a restore, cold save or manifest-aware open holds it).
    pub(crate) fn lock(fd: OwnedFd, path: &Path) -> Result<Self> {
        let id = fd_id(fd.as_fd(), path)?;
        if !try_flock(&fd).map_err(|e| io_err("lock directory", path, e.into()))? {
            return Err(busy_parent(path));
        }
        Ok(ParentLock {
            fd,
            id,
            path: path.to_path_buf(),
        })
    }
}

/// An open data dir holding its parent's and its own exclusive `flock`s (see the lock
/// order above). Field order is drop order: the data-dir lock goes before the parent's.
#[derive(Debug)]
pub(crate) struct DataDirLock {
    pub(crate) fd: OwnedFd,
    pub(crate) id: FileId,
    _parent: Option<ParentLock>,
}

impl DataDirLock {
    /// Opens `dir` (following a symlinked path: the operator's alias is resolved
    /// **once**, here) and locks it with [`DataDirLock::lock_pinned`]. A missing directory is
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
        Self::lock_pinned(fd, dir)
    }

    /// Locks the already pinned data dir `fd` in the global order — its parent (`..` of
    /// the fd: the directory any `RENAME_EXCHANGE` of it happens in) first, then the data
    /// dir itself — and only then re-verifies, under both locks, that `dir` still names
    /// the pinned directory and that the locked parent is still its `..`
    /// ([`ErrorKind::Refused`] otherwise: a forced restore exchanged it before the locks
    /// were taken). From here until the lock is dropped no restore can exchange `dir`.
    pub(crate) fn lock_pinned(fd: OwnedFd, dir: &Path) -> Result<Self> {
        fault::hit("lock:pinned", dir)?;
        let id = fd_id(fd.as_fd(), dir)?;
        let parent_path = parent_of(dir);
        let pfd = open_dir_at(fd.as_fd(), "..", &parent_path)?;
        // `/..` is `/`: one inode, one lock.
        let parent = if fd_id(pfd.as_fd(), &parent_path)? == id {
            None
        } else {
            Some(ParentLock::lock(pfd, &parent_path)?)
        };
        if !try_flock(&fd).map_err(|e| io_err("lock data dir", dir, e.into()))? {
            return Err(busy_data_dir(dir));
        }
        let lock = DataDirLock {
            fd,
            id,
            _parent: parent,
        };
        lock.verify_pinned(dir)?;
        Ok(lock)
    }

    /// [`ErrorKind::Refused`] unless `dir`, its `..` and (when present) `dir/store`,
    /// `dir/store/wal` and the `rk-etcd-shim` layout's `dir/rk-wal` still name the pinned
    /// directories — checked under the held locks when they are taken (Astra 6.2 R3
    /// P1-3); everything after that is descriptor-relative.
    pub(crate) fn verify_pinned(&self, dir: &Path) -> Result<()> {
        if path_id(dir)? != Some(self.id) {
            return Err(replaced(dir));
        }
        if let Some(p) = &self._parent {
            let now = open_dir_at(self.fd.as_fd(), "..", &p.path)?;
            if fd_id(now.as_fd(), &p.path)? != p.id {
                return Err(replaced(dir));
            }
        }
        let store_path = dir.join(STORE_SUBDIR);
        if let Some(store) = pinned_leaf(self.fd.as_fd(), STORE_SUBDIR, &store_path, dir)? {
            pinned_leaf(store.as_fd(), WAL_DIR_NAME, &dir.join(WAL_SUBDIR), dir)?;
        }
        let shim_wal = dir.join(LEGACY_WAL_SUBDIR);
        pinned_leaf(self.fd.as_fd(), LEGACY_WAL_SUBDIR, &shim_wal, dir)?;
        Ok(())
    }

    /// Creates `store/` and `store/wal/` (`0700`, `fsync`ed with their parents) when missing.
    pub(crate) fn ensure_wal_dir(&self, dir: &Path) -> Result<()> {
        let store_path = dir.join(STORE_SUBDIR);
        let mut created_store = false;
        match rustix::fs::mkdirat(&self.fd, STORE_SUBDIR, Mode::from_raw_mode(0o700)) {
            Ok(()) => created_store = true,
            Err(Errno::EXIST) => {}
            Err(e) => return Err(io_err("create directory", &store_path, e.into())),
        }
        let store_fd = open_subdir_at(self.fd.as_fd(), STORE_SUBDIR)
            .map_err(|e| io_err("open directory", &store_path, e.into()))?;
        let wal_path = dir.join(WAL_SUBDIR);
        let mut created_wal = false;
        match rustix::fs::mkdirat(&store_fd, WAL_DIR_NAME, Mode::from_raw_mode(0o700)) {
            Ok(()) => created_wal = true,
            Err(Errno::EXIST) => {}
            Err(e) => return Err(io_err("create directory", &wal_path, e.into())),
        }
        if created_wal {
            let wal_fd = open_subdir_at(store_fd.as_fd(), WAL_DIR_NAME)
                .map_err(|e| io_err("open directory", &wal_path, e.into()))?;
            sync_fd(wal_fd.as_fd(), &wal_path)?;
        }
        if created_wal || created_store {
            sync_fd(store_fd.as_fd(), &store_path)?;
        }
        if created_store {
            sync_fd(self.fd.as_fd(), dir)?;
        }
        Ok(())
    }
}

/// The parent and data-dir `flock`s of several pinned data dirs at once (the HA cold
/// save of every voter), in the global lock order: each **distinct** parent once (voters
/// are usually siblings, and a second `flock` of one directory through another
/// descriptor would refuse), then every data dir, re-verified under the locks exactly
/// like [`DataDirLock::lock_pinned`] (path still names the pinned directory, `..` still
/// the locked parent). One directory given twice is [`ErrorKind::Refused`]. Field order
/// is drop order: the data-dir locks go before their parents'.
#[derive(Debug)]
pub(crate) struct DataDirLocks {
    _dirs: Vec<DataDirLock>,
    _parents: Vec<ParentLock>,
}

impl DataDirLocks {
    pub(crate) fn lock_pinned(pinned: Vec<(OwnedFd, PathBuf)>) -> Result<Self> {
        let mut parents: Vec<ParentLock> = Vec::new();
        let mut planned: Vec<(OwnedFd, PathBuf, FileId, Option<FileId>)> =
            Vec::with_capacity(pinned.len());
        for (fd, dir) in pinned {
            let id = fd_id(fd.as_fd(), &dir)?;
            if planned.iter().any(|(_, _, other, _)| *other == id) {
                return Err(err(
                    ErrorKind::Refused,
                    format!("`{}` is given twice", dir.display()),
                ));
            }
            let parent_path = parent_of(&dir);
            let pfd = open_dir_at(fd.as_fd(), "..", &parent_path)?;
            let pid = fd_id(pfd.as_fd(), &parent_path)?;
            let parent = if pid == id {
                None
            } else {
                if !parents.iter().any(|p| p.id == pid) {
                    parents.push(ParentLock::lock(pfd, &parent_path)?);
                }
                Some(pid)
            };
            planned.push((fd, dir, id, parent));
        }
        let mut dirs = Vec::with_capacity(planned.len());
        for (fd, dir, id, parent) in planned {
            if !try_flock(&fd).map_err(|e| io_err("lock data dir", &dir, e.into()))? {
                return Err(busy_data_dir(&dir));
            }
            let lock = DataDirLock {
                fd,
                id,
                _parent: None,
            };
            lock.verify_pinned(&dir)?;
            if let Some(pid) = parent {
                let parent_path = parent_of(&dir);
                let now = open_dir_at(lock.fd.as_fd(), "..", &parent_path)?;
                if fd_id(now.as_fd(), &parent_path)? != pid {
                    return Err(replaced(&dir));
                }
            }
            dirs.push(lock);
        }
        Ok(DataDirLocks {
            _dirs: dirs,
            _parents: parents,
        })
    }
}

/// Opens directory `name` below `parent` (`O_NOFOLLOW`), creating it (`0700`) first when
/// missing: `(None, _)` when it is a symlink or not a directory; `.1` = created here.
fn open_or_create_dir(
    parent: BorrowedFd<'_>,
    name: &str,
    path: &Path,
) -> Result<(Option<OwnedFd>, bool)> {
    let mut created = false;
    loop {
        match open_subdir_at(parent, name) {
            Ok(fd) => return Ok((Some(fd), created)),
            Err(Errno::NOENT) => {
                match rustix::fs::mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
                    Ok(()) => created = true,
                    Err(Errno::EXIST) => {}
                    Err(e) => return Err(io_err("create directory", path, e.into())),
                }
            }
            Err(Errno::NOTDIR | Errno::LOOP) => return Ok((None, created)),
            Err(e) => return Err(io_err("open directory", path, e.into())),
        }
    }
}

/// `flock`s the target's `store/wal` (`wal`, when it is a directory), then opens and
/// `flock`s the existing HA voter WAL (`ha/wal`) and `rk-etcd-shim` WAL (`rk-wal`) of the
/// locked target `dir`, creating neither: [`ErrorKind::Refused`] (`running_store`) when
/// a running store / voter / shim holds one.
fn lock_wals(
    wal: Option<(&OwnedFd, &Path)>,
    dir: BorrowedFd<'_>,
    target: &Path,
) -> Result<(Option<OwnedFd>, Option<OwnedFd>)> {
    if let Some((fd, path)) = wal {
        if !try_flock(fd).map_err(|e| io_err("lock WAL directory", path, e.into()))? {
            return Err(running_store(path));
        }
    }
    let ha_path = target.join(HA_SUBDIR);
    let ha_wal_path = ha_path.join(WAL_DIR_NAME);
    let ha_wal = match open_subdir_at(dir, HA_SUBDIR) {
        Ok(ha_fd) => existing_dir_at(ha_fd.as_fd(), WAL_DIR_NAME, &ha_wal_path)?,
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => None,
        Err(e) => return Err(io_err("open HA store directory", &ha_path, e.into())),
    };
    let shim_wal_path = target.join(LEGACY_WAL_SUBDIR);
    let shim_wal = existing_dir_at(dir, LEGACY_WAL_SUBDIR, &shim_wal_path)?;
    for (fd, path) in [(&ha_wal, &ha_wal_path), (&shim_wal, &shim_wal_path)] {
        let Some(fd) = fd else { continue };
        if !try_flock(fd).map_err(|e| io_err("lock WAL directory", path, e.into()))? {
            return Err(running_store(path));
        }
    }
    Ok((ha_wal, shim_wal))
}

/// Opens the existing directory `name` below `parent` (`O_NOFOLLOW`): `Ok(None)` when it
/// is absent, a symlink or not a directory (nothing can lock it as a WAL then).
fn existing_dir_at(parent: BorrowedFd<'_>, name: &str, path: &Path) -> Result<Option<OwnedFd>> {
    match open_subdir_at(parent, name) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => Ok(None),
        Err(e) => Err(io_err("open WAL directory", path, e.into())),
    }
}

/// Opens directory `name` below the pinned `parent` (`O_NOFOLLOW`; `Ok(None)` when
/// absent) and checks that `path` — the caller-given path of that very entry — still
/// resolves to it: [`ErrorKind::Refused`] (data dir `data_dir` replaced) otherwise.
fn pinned_leaf(
    parent: BorrowedFd<'_>,
    name: &str,
    path: &Path,
    data_dir: &Path,
) -> Result<Option<OwnedFd>> {
    let fd = match open_subdir_at(parent, name) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(io_err("open directory", path, e.into())),
    };
    if path_id(path)? != Some(fd_id(fd.as_fd(), path)?) {
        return Err(replaced(data_dir));
    }
    Ok(Some(fd))
}

/// The locks a forced restore holds on one existing **directory** target, from preflight
/// until every target was swapped (lock-order levels 2 and 3): the target inode's own
/// `flock` (excludes [`crate::open_restored_single_voter`], cold saves and other
/// restores), the `store/wal` `flock` a single-node store takes (excludes every store,
/// also one starting right now), and — when an existing `ha/wal` or `rk-etcd-shim`
/// `rk-wal` directory is present — its `flock` too (excludes a running HA voter or shim;
/// neither is ever created here). A target without `store/wal` gets one
/// created first, so no store can create-and-lock it in a window before the exchange;
/// [`TargetLock::release`] removes what this lock created again, error-checked.
#[derive(Debug)]
pub(crate) struct TargetLock {
    pub(crate) id: FileId,
    dir: OwnedFd,
    store: Option<OwnedFd>,
    _wal: Option<OwnedFd>,
    _ha_wal: Option<OwnedFd>,
    _shim_wal: Option<OwnedFd>,
    created_store: bool,
    created_wal: bool,
    /// Where the locked directory is now: its target path, then (after the exchange) the
    /// staging path, then its `.pre-restore-*` backup.
    location: PathBuf,
}

impl TargetLock {
    /// Locks the existing directory `name` of the pinned (and locked) parent `parent`;
    /// `expect` (when given) must still be its identity. [`ErrorKind::Refused`] when a
    /// store, a restore or a manifest-aware open holds any lock, or when the directory
    /// changed.
    pub(crate) fn acquire_at(
        parent: BorrowedFd<'_>,
        name: &str,
        target: &Path,
        expect: Option<FileId>,
    ) -> Result<Self> {
        let dir =
            open_subdir_at(parent, name).map_err(|e| io_err("open data dir", target, e.into()))?;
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
        let store_path = target.join(STORE_SUBDIR);
        // Not a directory (`None`): no single-node store can open (or lock) it.
        let (store, created_store) = open_or_create_dir(dir.as_fd(), STORE_SUBDIR, &store_path)?;
        let wal_path = target.join(WAL_SUBDIR);
        let (wal, created_wal) = match &store {
            Some(store_fd) => match open_or_create_dir(store_fd.as_fd(), WAL_DIR_NAME, &wal_path) {
                Ok(w) => w,
                Err(e) => {
                    if created_store {
                        rustix::fs::unlinkat(&dir, STORE_SUBDIR, AtFlags::REMOVEDIR).ok();
                    }
                    return Err(e);
                }
            },
            None => (None, false),
        };
        // Lock `store/wal`, then an existing HA voter WAL (`ha/wal`) and `rk-etcd-shim`
        // WAL (`rk-wal`), creating neither of those: a running store, HA voter or shim
        // holds its `flock` and must never have its data dir exchanged under it.
        let locked = lock_wals(
            wal.as_ref().map(|fd| (fd, wal_path.as_path())),
            dir.as_fd(),
            target,
        );
        let (ha_wal, shim_wal) = match locked {
            Ok(l) => l,
            Err(e) => {
                if created_wal || created_store {
                    // Not ours to keep: remove what this attempt created, error-checked.
                    remove_created_wal(
                        dir.as_fd(),
                        store.as_ref().map(AsFd::as_fd),
                        created_store,
                        created_wal,
                        target,
                    )?;
                }
                return Err(e);
            }
        };
        Ok(TargetLock {
            id,
            dir,
            store,
            _wal: wal,
            _ha_wal: ha_wal,
            _shim_wal: shim_wal,
            created_store,
            created_wal,
            location: target.to_path_buf(),
        })
    }

    /// Records where the locked directory now is (named in [`TargetLock::release`]'s
    /// errors).
    pub(crate) fn relocated(&mut self, to: &Path) {
        self.location = to.to_path_buf();
    }

    /// Removes the `store/wal` (and `store/`, if created) this lock created — explicitly
    /// and error-checked, from the directory it locked (after a completed exchange: the
    /// swapped-out backup) — then `fsync`s that directory and releases every lock, so a
    /// backup reported as holding the previous contents never silently keeps stray dirs
    /// (Astra 6.2 R3 P2-8). The error names the exact directory to clean up by hand.
    pub(crate) fn release(mut self) -> Result<()> {
        if !self.created_wal && !self.created_store {
            return Ok(());
        }
        let created_store = self.created_store;
        let created_wal = self.created_wal;
        self.created_store = false;
        self.created_wal = false;
        remove_created_wal(
            self.dir.as_fd(),
            self.store.as_ref().map(AsFd::as_fd),
            created_store,
            created_wal,
            &self.location,
        )
    }
}

impl Drop for TargetLock {
    /// Last resort only (an unwinding panic): every normal path calls
    /// [`TargetLock::release`], which reports a failed removal instead.
    fn drop(&mut self) {
        if self.created_wal {
            if let Some(store) = &self.store {
                rustix::fs::unlinkat(store, WAL_DIR_NAME, AtFlags::REMOVEDIR).ok();
            }
        }
        if self.created_store {
            rustix::fs::unlinkat(&self.dir, STORE_SUBDIR, AtFlags::REMOVEDIR).ok();
        }
    }
}

/// Removes the empty `store/wal` (and `store/`, when created) a [`TargetLock`] created
/// inside the locked directory `dir` (now at `location`) and `fsync`s the affected parent.
/// The two failures are told apart (Astra 6.2 R4 P2-8): a failed **removal** names the
/// exact directory to remove by hand; a failed `fsync` **after** a successful removal says
/// the removal happened but may not be durable yet (nothing to remove by hand — `sync`
/// `location`).
fn remove_created_wal(
    dir: BorrowedFd<'_>,
    store: Option<BorrowedFd<'_>>,
    created_store: bool,
    created_wal: bool,
    location: &Path,
) -> Result<()> {
    let store_path = location.join(STORE_SUBDIR);
    let wal_path = location.join(WAL_SUBDIR);
    if created_wal {
        if let Some(store_fd) = store {
            fault::hit("tlock:remove-wal", &wal_path)
                .and_then(|()| {
                    rustix::fs::unlinkat(store_fd, WAL_DIR_NAME, AtFlags::REMOVEDIR)
                        .map_err(|e| io_err("remove directory", &wal_path, e.into()))
                })
                .map_err(|e| {
                    err(
                        e.kind(),
                        format!(
                            "the empty `{WAL_SUBDIR}` this restore created inside `{}` (to hold the store lock) could not be removed: remove `{}` by hand — everything else in `{}` is exactly the previous contents: {e}",
                            location.display(),
                            wal_path.display(),
                            location.display()
                        ),
                    )
                })?;
        }
    }
    if created_store {
        rustix::fs::unlinkat(dir, STORE_SUBDIR, AtFlags::REMOVEDIR)
            .map_err(|e| io_err("remove directory", &store_path, e.into()))
            .map_err(|e| {
                err(
                    e.kind(),
                    format!(
                        "the empty `{STORE_SUBDIR}` this restore created inside `{}` (to hold the store lock) could not be removed: remove `{}` by hand — everything else in `{}` is exactly the previous contents: {e}",
                        location.display(),
                        store_path.display(),
                        location.display()
                    ),
                )
            })?;
        fault::hit("tlock:sync-after-remove", location)
            .and_then(|()| sync_fd(dir, location))
            .map_err(|e| {
                err(
                    e.kind(),
                    format!(
                        "the empty `{WAL_SUBDIR}` this restore created inside `{}` was removed, but `fsync` of `{}` failed, so the removal may not be durable yet (nothing to remove by hand; `sync` the directory): {e}",
                        location.display(),
                        location.display()
                    ),
                )
            })
    } else if let Some(store_fd) = store {
        fault::hit("tlock:sync-after-remove", &store_path)
            .and_then(|()| sync_fd(store_fd, &store_path))
            .map_err(|e| {
                err(
                    e.kind(),
                    format!(
                        "the empty `{WAL_SUBDIR}` this restore created inside `{}` was removed, but `fsync` of `{}` failed, so the removal may not be durable yet (nothing to remove by hand; `sync` the directory): {e}",
                        location.display(),
                        store_path.display()
                    ),
                )
            })
    } else {
        Ok(())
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

    /// Astra 6.2 R4 P2-7: traversal deduplicates by `(mount id, dev, ino)` — two bind
    /// mounts of one directory (same `(dev, ino)`, different mounts, possibly exposing
    /// different child mounts) are both descended into — while overlap checks keep one
    /// `(dev, ino)` identity. The real walk reports mount IDs for every directory.
    #[test]
    fn subtree_dedup_is_keyed_by_mount_and_inode() {
        let mut scan = TreeScan::default();
        let id: FileId = (7, 42);
        assert!(scan.visit(100, id), "first mount");
        assert!(
            scan.visit(200, id),
            "a second bind mount of it is traversed too"
        );
        assert!(
            !scan.visit(100, id),
            "the same mount is visited once (loop-safe)"
        );
        assert_eq!(scan.dirs.len(), 1, "overlap identity stays (dev, ino)");
        assert!(scan.hits(&[id]));
        let dir = scratch("mntid");
        fs::create_dir_all(dir.join("a").join("b")).unwrap();
        let fd = open_dir_path(&dir, true).unwrap();
        let real = scan_tree(fd.as_fd(), &dir, None).unwrap();
        assert_eq!(real.dirs.len(), 3);
        assert_eq!(real.visited.len(), 3);
        let root_mnt = mount_id_at(fd.as_fd(), c"");
        assert!(real.visited.iter().all(|(m, _)| *m == root_mnt));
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
            let ckpts = data.join("store/checkpoints");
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
        // Astra 6.2 R2 P2-7 / R3 P2-7: an already existing directory (the retry of an
        // attempt that crashed anywhere before its ancestors' `fsync`) gets **every**
        // component of the path `fsync`ed — `dir`, `dir/a`, `dir/a/b`, `dir/a/b/c` —
        // and the directory holding the outermost one.
        drop(fault::take_synced());
        assert!(create_dir_all_durable(&deep).unwrap().is_empty());
        let synced = fault::take_synced();
        for d in deep.ancestors() {
            assert!(
                synced.iter().any(|s| s == d),
                "{} not synced: {synced:?}",
                d.display()
            );
        }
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
        let pfd = open_dir_path(&dir, false).unwrap();
        let lock = TargetLock::acquire_at(pfd.as_fd(), "t", &t, None).unwrap();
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
            TargetLock::acquire_at(pfd.as_fd(), "t", &t, None)
                .unwrap_err()
                .kind(),
            ErrorKind::Refused
        );
        lock.release().unwrap();
        assert!(
            !t.join(WAL_SUBDIR).exists(),
            "created store/wal removed again"
        );
        assert!(
            !t.join(STORE_SUBDIR).exists(),
            "created store removed again"
        );
        assert!(try_flock(&wal).unwrap());
        drop(fs::remove_dir_all(&dir));
    }

    /// Astra 6.2 R3 P1-5: a bind mount of a source *subdirectory* (`data/rk-checkpoints`)
    /// shares that directory's exact `(dev, ino)` but its own `..` chain never passes
    /// through `data` — the old `..`-chain-only check missed it. The subtree scan collects
    /// every directory identity below the source, so a destination chain that starts at
    /// such an alias (simulated: the subdirectory's real identity followed by an unrelated
    /// chain, exactly what `fstat` + `..` report for a bind mount) is refused.
    #[test]
    fn subtree_scan_catches_a_same_inode_alias_of_a_source_subdirectory() {
        let dir = scratch("subtree");
        let data = dir.join("data");
        let ckpts = data.join("store/checkpoints");
        let nested = ckpts.join("deeper").join("deepest");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir_all(data.join("store/wal")).unwrap();
        let elsewhere = dir.join("backup");
        fs::create_dir_all(&elsewhere).unwrap();
        let src = SourceDir::open(&data).unwrap();
        let scan = scan_tree(src.fd.as_fd(), &data, None).unwrap();
        let id_of = |p: &Path| fd_id(open_dir_path(p, true).unwrap().as_fd(), p).unwrap();
        for d in [&data, &ckpts, &data.join("store/wal"), &nested] {
            assert!(scan.dirs.contains(&id_of(d)), "{} not scanned", d.display());
        }
        // The real `..` chain of an unrelated backup dir: outside.
        let outside =
            ancestor_ids(open_dir_path(&elsewhere, true).unwrap().as_fd(), &elsewhere).unwrap();
        assert!(!scan.hits(&outside));
        // A bind mount of `data/rk-checkpoints` at `/backup`: fstat gives the
        // subdirectory's identity, `..` gives `/`. Only the subtree set catches it.
        let root_chain = ancestor_ids(
            open_dir_path(Path::new("/"), true).unwrap().as_fd(),
            Path::new("/"),
        )
        .unwrap();
        for alias_of in [&ckpts, &nested] {
            let mut alias_chain = vec![id_of(alias_of)];
            alias_chain.extend(&root_chain);
            assert!(
                !alias_chain.contains(&fd_id(src.fd.as_fd(), &src.path).unwrap()),
                "the `..` chain alone misses it"
            );
            assert!(
                scan.hits(&alias_chain),
                "{} alias missed",
                alias_of.display()
            );
        }
        // A symlinked alias resolves to the real directory: refused end to end.
        let link = dir.join("link");
        std::os::unix::fs::symlink(&nested, &link).unwrap();
        let e = OutputFile::open(&link.join("x.rksnap"), true)
            .unwrap()
            .refuse_inside(&src)
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused);
        OutputFile::open(&elsewhere.join("x.rksnap"), true)
            .unwrap()
            .refuse_inside(&src)
            .unwrap();
        drop(fs::remove_dir_all(&dir));
    }

    /// Astra 6.2 R3 P1-3: the parent lock comes first and the path is re-verified under
    /// both locks — a data dir exchanged between being pinned and being locked is refused.
    #[test]
    fn data_dir_lock_refuses_a_path_exchanged_before_the_locks() {
        let dir = scratch("dlock");
        let (a, b) = (dir.join("a"), dir.join("b"));
        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();
        let (a2, b2) = (a.clone(), b.clone());
        fault::set_hook(move |p| {
            if p == "lock:pinned" {
                exchange(&a2, &b2).unwrap();
            }
        });
        let res = DataDirLock::acquire(&a);
        fault::clear_hook();
        let e = res.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused);
        // F-061: a replaced data dir is final, never "retry once it finished".
        assert!(!e.is_lock_busy(), "{e}");
        // Every lock taken was released again.
        let l = DataDirLock::acquire(&a).unwrap();
        // While held, the parent is locked too: a second data dir in it is refused,
        // and only for the lock (F-061: a caller may retry it).
        let e = DataDirLock::acquire(&b).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Refused);
        assert!(e.is_lock_busy(), "{e}");
        // The data dir's own lock is busy too (a concurrent restore of `a` itself).
        let own = open_dir_path(&a, false).unwrap();
        drop(l);
        assert!(try_flock(&own).unwrap());
        assert!(DataDirLock::acquire(&a).unwrap_err().is_lock_busy());
        // A missing data dir is refused for good.
        assert!(
            !DataDirLock::acquire(&dir.join("none"))
                .unwrap_err()
                .is_lock_busy()
        );
        drop(own);
        drop(DataDirLock::acquire(&b).unwrap());
        drop(fs::remove_dir_all(&dir));
    }
}
