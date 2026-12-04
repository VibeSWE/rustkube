//! Durable, refusal-first filesystem helpers (blocking `std::fs`; never call from an
//! executor).
//!
//! * [`write_atomic`]: `create_new` temp file (`0600`) in the destination directory →
//!   write → `fsync` → `rename` → `fsync(parent)`. A crash leaves either the old state or
//!   the complete new file, never a torn one; a failed write removes its temp file.
//! * [`check_target`]: refuses a symlink at the destination and any `..` component, so
//!   a crafted path can never redirect a save or a restore outside the operator's intent.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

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

/// Creates a **new** private file (`0600`, `O_EXCL`), writes `bytes`, `fsync`s it.
pub(crate) fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| io_err("create file", path, e))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| io_err("write file", path, e))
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
        Ok(_) if !overwrite => {
            return Err(err(
                ErrorKind::Refused,
                format!(
                    "`{}` already exists (pass --force to replace it)",
                    dest.display()
                ),
            ));
        }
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

/// Atomically and durably publishes the bytes `fill` streams as `dest`.
///
/// Refuses ([`ErrorKind::Refused`]) a symlink or `..` at `dest`, and an existing `dest`
/// unless `overwrite`. The parent directory must exist. On any failure the temp file
/// is removed and `dest` is untouched.
pub(crate) fn write_atomic<T>(
    dest: &Path,
    overwrite: bool,
    fill: &mut dyn FnMut(&mut dyn Write) -> Result<T>,
) -> Result<T> {
    precheck_output(dest, overwrite)?;
    let dir = parent_of(dest);
    let name = leaf_name(dest)?;
    let tmp = dir.join(format!(".{name}.tmp-{}", unique_suffix()));
    let res = write_tmp_then_rename(&tmp, dest, fill);
    if res.is_err() {
        drop(fs::remove_file(&tmp));
        return res;
    }
    sync_dir(&dir)?;
    res
}

fn write_tmp_then_rename<T>(
    tmp: &Path,
    dest: &Path,
    fill: &mut dyn FnMut(&mut dyn Write) -> Result<T>,
) -> Result<T> {
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(tmp)
        .map_err(|e| io_err("create temp file", tmp, e))?;
    let mut w = BufWriter::with_capacity(256 * 1024, f);
    let out = fill(&mut w)?;
    let f = w
        .into_inner()
        .map_err(|e| io_err("flush", tmp, e.into_error()))?;
    f.sync_all().map_err(|e| io_err("fsync", tmp, e))?;
    drop(f);
    fs::rename(tmp, dest).map_err(|e| io_err("rename into place", dest, e))?;
    Ok(out)
}
