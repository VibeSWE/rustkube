//! RC16FA-02-B: the [`IMPORT_PENDING_FILE`] marker. Only this tool's own marker is ever
//! reused or removed: a new one is written in the staging directory and renamed in
//! without replacing anything (RC16FA-02-D: the marker name never shows a partial
//! file), and a marker left by an interrupted import is accepted only as a regular,
//! single-link file holding exactly [`TEXT`]. Any other entry at that path (a source
//! file, a link to one, a directory) is refused before anything is written and is
//! never truncated, followed or removed.

use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use rustix::fs::{Mode, OFlags};

use super::super::{Error, ErrorKind};
use super::{IMPORT_PENDING_FILE, io_err, sync_dir};

/// The marker's exact content.
pub(super) const TEXT: &[u8] =
    b"rustkube migrate import-snapshot in progress: re-run it with --force\n";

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

/// `true` when `data_dir` holds a verified marker of an earlier, interrupted import,
/// `false` when there is none; [`ErrorKind::Refused`] for any other entry there.
pub(super) fn inherited(data_dir: &Path) -> Result<bool, Error> {
    let p = data_dir.join(IMPORT_PENDING_FILE);
    let meta = match fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(io_err("stat", &p, &e)),
    };
    if !meta.file_type().is_file() {
        return Err(unrelated(&p, "is not a regular file"));
    }
    let f = open_marker(&p, false)
        .map_err(|e| unrelated(&p, &format!("cannot be opened as a regular file ({e})")))?;
    let m = f.metadata().map_err(|e| io_err("stat", &p, &e))?;
    if !m.file_type().is_file() || m.nlink() != 1 || m.len() != TEXT.len() as u64 {
        return Err(unrelated(
            &p,
            "has other links, another type or another size",
        ));
    }
    let mut got = Vec::with_capacity(TEXT.len());
    f.take(TEXT.len() as u64 + 1)
        .read_to_end(&mut got)
        .map_err(|e| io_err("read", &p, &e))?;
    if got != TEXT {
        return Err(unrelated(&p, "has other content"));
    }
    Ok(true)
}

/// Makes the marker durable (RC16FA-02-D): writes and syncs it as
/// `staging/rk-import.pending`, then renames it into the data dir with
/// `RENAME_NOREPLACE` and syncs that, so the marker name never shows a partial file.
/// With `inherited` the verified marker an interrupted import left is re-synced.
pub(super) fn mark(data_dir: &Path, staging: &Path, inherited: bool) -> Result<(), Error> {
    let p = data_dir.join(IMPORT_PENDING_FILE);
    if inherited {
        open_marker(&p, false)
            .and_then(|f| f.sync_all())
            .map_err(|e| io_err("sync", &p, &e))?;
        return sync_dir(data_dir);
    }
    let tmp = staging.join(IMPORT_PENDING_FILE);
    let mut f = open_marker(&tmp, true).map_err(|e| io_err("create", &tmp, &e))?;
    f.write_all(TEXT)
        .and_then(|()| f.sync_all())
        .map_err(|e| io_err("write", &tmp, &e))?;
    drop(f);
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        &tmp,
        rustix::fs::CWD,
        &p,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .map_err(|e| {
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
    if !inherited(data_dir)? {
        return Ok(());
    }
    let p = data_dir.join(IMPORT_PENDING_FILE);
    fs::remove_file(&p).map_err(|e| io_err("remove", &p, &e))?;
    sync_dir(data_dir)
}
