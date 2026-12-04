//! Durable, refusal-first filesystem helpers (blocking `std::fs` + safe `rustix`; never
//! call from an executor).
//!
//! * [`write_atomic`]: `create_new` temp file (`0600`) in the destination directory →
//!   write → `fsync` → publish → `fsync(parent)`. Without `overwrite` the publish is a
//!   **no-replace** `link(2)` (atomically `EEXIST` when `dest` appeared meanwhile, so two
//!   concurrent saves can never clobber each other); with it, `rename(2)`. A crash leaves
//!   either the old state or the complete new file, never a torn one; a failed write
//!   removes its temp file.
//! * [`check_target`]: refuses a symlink at the destination and any `..` component, so
//!   a crafted path can never redirect a save or a restore outside the operator's intent.
//! * [`exchange`]: Linux `renameat2(RENAME_EXCHANGE)` — two paths swap in one syscall,
//!   so a forced restore never has a window in which the data dir path is missing.
//! * [`WalLock`]: the same non-blocking exclusive `flock(2)` on `<data-dir>/rk-wal` that
//!   `rk-wal`'s `LinuxDirectStore::open` takes, held across a forced replacement.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{CWD, FlockOperation, Mode, OFlags, RenameFlags};

use crate::error::{ErrorKind, Result, err, io_err};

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

/// `fsync(2)` a directory so created / renamed entries are durable.
pub(crate) fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|e| io_err("fsync directory", dir, e))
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

/// `canonicalize(parent) / leaf`: the absolute, symlink-free location `path` names (its
/// parent must exist; the leaf itself need not).
pub(crate) fn canonical_target(path: &Path) -> Result<PathBuf> {
    let parent = parent_of(path);
    let canon = fs::canonicalize(&parent).map_err(|e| io_err("resolve directory", &parent, e))?;
    Ok(canon.join(leaf_name(path)?))
}

/// Refuses `..` components and a symlink **at** `path` (ancestors are the operator's
/// layout and are trusted).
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

/// Creates directory `dir` (mode `0700`, parent must exist).
pub(crate) fn create_private_dir(dir: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(|e| io_err("create directory", dir, e))
}

/// Creates every missing component of `dir` (mode `0700`), `fsync`ing each newly created
/// directory **and** its parent, so a power cut can never lose a component a later
/// restore step already relies on. Returns the components it created (outermost first).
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
    Ok(missing)
}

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

/// Opens `path` read-only with `O_NOFOLLOW` (a symlink at `path` fails with `ELOOP`).
pub(crate) fn open_nofollow(path: &Path) -> Result<File> {
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|e| io_err("open", path, e.into()))
}

/// The refusals of [`write_atomic`], checked up front (before any expensive work):
/// a symlink or `..` at `dest`, a directory at `dest`, an existing `dest` without
/// `overwrite`, or a missing parent directory.
pub(crate) fn precheck_output(dest: &Path, overwrite: bool) -> Result<()> {
    check_target(dest)?;
    match fs::symlink_metadata(dest) {
        Ok(m) if m.is_dir() => {
            return Err(err(
                ErrorKind::Refused,
                format!("`{}` is a directory", dest.display()),
            ));
        }
        Ok(_) if !overwrite => return Err(exists_refusal(dest)),
        _ => {}
    }
    let dir = parent_of(dest);
    if !dir.is_dir() {
        return Err(err(
            ErrorKind::InvalidArgument,
            format!("output directory `{}` does not exist", dir.display()),
        ));
    }
    Ok(())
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

/// Atomically and durably publishes the bytes `fill` streams as `dest`.
///
/// Refuses ([`ErrorKind::Refused`]) a symlink or `..` at `dest`, and an existing `dest`
/// unless `overwrite` — **atomically** at publication time too (no-replace `link(2)`),
/// not only in the up-front check. The parent directory must exist. On any failure the
/// temp file is removed and `dest` is untouched.
pub(crate) fn write_atomic<T>(
    dest: &Path,
    overwrite: bool,
    fill: &mut dyn FnMut(&mut dyn Write) -> Result<T>,
) -> Result<T> {
    precheck_output(dest, overwrite)?;
    let dir = parent_of(dest);
    let name = leaf_name(dest)?;
    let tmp = dir.join(format!(".{name}.tmp-{}", unique_suffix()));
    let res = write_tmp_then_publish(&tmp, dest, overwrite, fill);
    // On success a no-replace publish leaves `tmp` as a second link: drop it either way.
    drop(fs::remove_file(&tmp));
    let out = res?;
    sync_dir(&dir)?;
    Ok(out)
}

fn write_tmp_then_publish<T>(
    tmp: &Path,
    dest: &Path,
    overwrite: bool,
    fill: &mut dyn FnMut(&mut dyn Write) -> Result<T>,
) -> Result<T> {
    let f = create_new_file(tmp)?;
    let mut w = BufWriter::with_capacity(256 * 1024, f);
    let out = fill(&mut w)?;
    let f = w
        .into_inner()
        .map_err(|e| io_err("flush", tmp, e.into_error()))?;
    f.sync_all().map_err(|e| io_err("fsync", tmp, e))?;
    drop(f);
    if overwrite {
        fs::rename(tmp, dest).map_err(|e| io_err("rename into place", dest, e))?;
    } else {
        // `link(2)` never replaces: `EEXIST` if anyone published `dest` meanwhile.
        match fs::hard_link(tmp, dest) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(exists_refusal(dest));
            }
            Err(e) => return Err(io_err("link into place", dest, e)),
        }
    }
    Ok(out)
}

/// Atomically swaps the directory entries `a` and `b` (Linux
/// `renameat2(RENAME_EXCHANGE)`): both paths exist before and after, with no window in
/// which either is missing.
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

/// The non-blocking exclusive `flock(2)` a running `rk-wal` store holds on its WAL
/// directory (`rk_wal::LinuxDirectStore::open`), held by this process until drop.
#[derive(Debug)]
pub(crate) struct WalLock {
    _fd: OwnedFd,
}

/// Takes `<data_dir>/<wal_subdir>`'s store lock. `Ok(None)` when there is no WAL
/// directory (nothing can be running on it); [`ErrorKind::Refused`] when a store (or
/// anything else) holds it.
pub(crate) fn lock_wal_dir(wal_dir: &Path) -> Result<Option<WalLock>> {
    let fd = match rustix::fs::open(
        wal_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(io_err("open WAL directory", wal_dir, e.into())),
    };
    match rustix::fs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(WalLock { _fd: fd })),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(err(
            ErrorKind::Refused,
            format!(
                "`{}` is locked by a running store: stop it before restoring over its data dir",
                wal_dir.display()
            ),
        )),
        Err(e) => Err(io_err("lock WAL directory", wal_dir, e.into())),
    }
}

/// `(st_dev, st_ino)` of every non-directory entry below `root` (depth-bounded walk,
/// symlinks not followed): the identity of every file a data dir owns.
pub(crate) fn file_ids_below(root: &Path, depth: u32) -> Result<Vec<(u64, u64)>> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0u32)];
    while let Some((dir, d)) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io_err("read directory", &dir, e)),
        };
        for entry in rd {
            let entry = entry.map_err(|e| io_err("read directory", &dir, e))?;
            let p = entry.path();
            // A running store may prune a file between listing and stat.
            let m = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(io_err("stat", &p, e)),
            };
            if m.is_dir() {
                if d < depth {
                    stack.push((p, d + 1));
                }
            } else {
                out.push((m.dev(), m.ino()));
            }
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

    /// Another writer publishes `dest` after the up-front check passed but before this
    /// save publishes: the no-replace `link(2)` refuses, the intruder's bytes survive and
    /// no temp file is left.
    #[test]
    fn publication_never_replaces_a_concurrently_created_dest() {
        let dir = scratch("noreplace");
        let dest = dir.join("out.rksnap");
        let res = write_atomic(&dest, false, &mut |w| {
            fs::write(&dest, b"intruder").unwrap();
            w.write_all(b"mine").map_err(|e| io_err("write", &dest, e))
        });
        assert_eq!(res.unwrap_err().kind(), ErrorKind::Refused);
        assert_eq!(fs::read(&dest).unwrap(), b"intruder");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1, "no temp file left");
        // With `overwrite`, the same race replaces it (atomically).
        write_atomic(&dest, true, &mut |w| {
            w.write_all(b"mine").map_err(|e| io_err("write", &dest, e))
        })
        .unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"mine");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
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
        assert!(create_dir_all_durable(&deep).unwrap().is_empty());
        fs::write(dir.join("file"), b"").unwrap();
        assert_eq!(
            create_dir_all_durable(&dir.join("file").join("x"))
                .unwrap_err()
                .kind(),
            ErrorKind::Refused
        );
        drop(fs::remove_dir_all(&dir));
    }
}
