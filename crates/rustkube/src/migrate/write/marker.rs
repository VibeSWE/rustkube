//! RC16FA-02-B: the [`IMPORT_PENDING_FILE`] marker. Only this tool's own marker is ever
//! reused or removed: a new one is written in the staging directory and renamed in
//! (RC16FA-02-D: the marker name never shows a partial file), and a marker left by an
//! interrupted import is accepted only as a regular, single-link file holding exactly
//! [`text`] of a staging directory name, or the legacy [`LEGACY_TEXT`]. Any other entry
//! at that path (a source file, a link to one, a directory) is refused before anything
//! is written and is never truncated, followed or removed.
//!
//! RC16FA-02-E: the marker names the staging directory of the attempt that wrote it
//! (for the operator: a forced retry never removes a staging directory, it stages
//! into a new one and rewrites the marker to name that; a legacy marker names none),
//! and RC16FA-02-G: its text says that --force refuses once the store is in place.

use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use rustix::fs::{Mode, OFlags};

use super::super::{Error, ErrorKind};
use super::{IMPORT_PENDING_FILE, io_err, sync_dir};

/// The marker of earlier rc17 builds (names no staging directory), still recognized.
pub(super) const LEGACY_TEXT: &[u8] =
    b"rustkube migrate import-snapshot in progress: re-run it with --force\n";

const HEAD: &str = "rustkube migrate import-snapshot in progress (staging ";
const TAIL: &str = "): re-run it with --force to finish it; once store/ is in place --force \
                    refuses: move the directory aside and import into a fresh --data-dir\n";

/// The longest marker accepted (the text plus a staging name).
const MAX_LEN: u64 = 512;

/// The marker naming staging directory `staging`.
pub(super) fn text(staging: &str) -> String {
    format!("{HEAD}{staging}{TAIL}")
}

/// The staging directory a marker's content names: `Some(None)` for the legacy text,
/// `None` when it is no marker of this tool.
fn parse(got: &[u8]) -> Option<Option<String>> {
    if got == LEGACY_TEXT {
        return Some(None);
    }
    let name = std::str::from_utf8(got)
        .ok()?
        .strip_prefix(HEAD)?
        .strip_suffix(TAIL)?;
    super::is_staging_name(name).then(|| Some(name.to_owned()))
}

fn unrelated(p: &Path, why: &str) -> Error {
    Error::new(
        ErrorKind::Refused,
        format!(
            "`{}` {why}: it is not a marker of `rustkube migrate import-snapshot`, so import \
             refuses to touch it (move it out of the data dir); nothing was written",
            p.display()
        ),
    )
}

/// Opens the marker without following a symlink or blocking on a FIFO; `create`
/// makes a new one exclusively (`0600`).
fn open_marker(p: &Path, create: bool) -> io::Result<File> {
    let base = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let flags = if create {
        base | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL
    } else {
        base | OFlags::RDONLY
    };
    rustix::fs::open(p, flags, Mode::RUSR | Mode::WUSR)
        .map(File::from)
        .map_err(io::Error::from)
}

/// The marker of an earlier, interrupted import: `None` when there is none,
/// `Some(staging)` for a verified marker (naming its staging directory, or none for a
/// legacy marker); [`ErrorKind::Refused`] for any other entry there.
pub(super) fn inherited(data_dir: &Path) -> Result<Option<Option<String>>, Error> {
    let p = data_dir.join(IMPORT_PENDING_FILE);
    let meta = match fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err("stat", &p, &e)),
    };
    if !meta.file_type().is_file() {
        return Err(unrelated(&p, "is not a regular file"));
    }
    let f = open_marker(&p, false)
        .map_err(|e| unrelated(&p, &format!("cannot be opened as a regular file ({e})")))?;
    let m = f.metadata().map_err(|e| io_err("stat", &p, &e))?;
    if !m.file_type().is_file() || m.nlink() != 1 || m.len() > MAX_LEN {
        return Err(unrelated(
            &p,
            "has other links, another type or another size",
        ));
    }
    let mut got = Vec::new();
    f.take(MAX_LEN + 1)
        .read_to_end(&mut got)
        .map_err(|e| io_err("read", &p, &e))?;
    parse(&got)
        .map(Some)
        .ok_or_else(|| unrelated(&p, "has other content"))
}

/// Makes the marker naming `staging` durable (RC16FA-02-D): writes and syncs it as
/// `staging/rk-import.pending`, then renames it into the data dir and syncs that, so
/// the marker name never shows a partial file. A fresh target gets it with
/// `RENAME_NOREPLACE`; with `inherited` (a verified marker, under the import's locks)
/// it atomically replaces that one, so a marker is always present and names this
/// attempt's staging directory.
pub(super) fn mark(data_dir: &Path, staging: &Path, inherited: bool) -> Result<(), Error> {
    let p = data_dir.join(IMPORT_PENDING_FILE);
    let name = staging
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| super::is_staging_name(n))
        .ok_or_else(|| {
            io_err(
                "name",
                staging,
                &io::Error::other("not a staging directory"),
            )
        })?;
    let tmp = staging.join(IMPORT_PENDING_FILE);
    let mut f = open_marker(&tmp, true).map_err(|e| io_err("create", &tmp, &e))?;
    f.write_all(text(name).as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| io_err("write", &tmp, &e))?;
    drop(f);
    let flags = if inherited {
        rustix::fs::RenameFlags::empty()
    } else {
        rustix::fs::RenameFlags::NOREPLACE
    };
    rustix::fs::renameat_with(rustix::fs::CWD, &tmp, rustix::fs::CWD, &p, flags).map_err(|e| {
        if e == rustix::io::Errno::EXIST {
            unrelated(&p, "appeared while importing")
        } else {
            io_err("move into place", &p, &e.into())
        }
    })?;
    sync_dir(data_dir)
}

/// Removes the marker durably — only after verifying it is one ([`inherited`]).
pub(super) fn clear(data_dir: &Path) -> Result<(), Error> {
    if inherited(data_dir)?.is_none() {
        return Ok(());
    }
    let p = data_dir.join(IMPORT_PENDING_FILE);
    fs::remove_file(&p).map_err(|e| io_err("remove", &p, &e))?;
    sync_dir(data_dir)
}
