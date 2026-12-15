//! RC16FA-08-A: the locks an import holds from its last target-layout check until its
//! publication is durable, so no server start, snapshot operation or second import
//! interleaves with it.
//!
//! In this order, each **non-blocking** (a busy lock refuses the import, nothing is
//! waited for, so no lock-order cycle with a blocking holder is possible):
//!
//! 1. the data dir's parent, then the data dir itself — the snapshot crate's global
//!    order, which every `ctl snapshot` operation, cold save and restored-store open
//!    (the single-node server's first boot of an import) takes, and which a forced
//!    restore holds across its exchange of the data dir;
//! 2. `<data-dir>/.init.lock` — what every server start mode holds while it checks the
//!    restore gate and initializes its store (`ha/`, `store/`, PKI). A start blocked on
//!    it re-checks the gate once the import released it, so it sees the published
//!    manifest (the HA modes refuse it) or the pending marker (every mode refuses).

use std::fs::File;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use rustix::fs::{FlockOperation, Mode, OFlags};

use super::super::{Error, ErrorKind};

/// The server's init lock file, inside the data dir.
pub(super) const INIT_LOCK_FILE: &str = ".init.lock";

/// The held locks. Field order is drop order: init lock, data dir, then its parent.
#[derive(Debug)]
pub(super) struct ImportLock {
    _init: File,
    _dir: OwnedFd,
    _parent: Option<OwnedFd>,
}

fn busy(data_dir: &Path, what: &str) -> Error {
    Error::new(
        ErrorKind::Refused,
        format!(
            "data dir `{}`: {what} (a server is starting, or a snapshot operation or another \
             import is running): retry once it is done; nothing was published",
            data_dir.display()
        ),
    )
}

fn os_err(what: &str, p: &Path, e: rustix::io::Errno) -> Error {
    Error::new(ErrorKind::Io, format!("{what} `{}`: {e}", p.display()))
}

/// Takes `LOCK_EX | LOCK_NB` on `fd`; `false` when another holder has it.
fn try_lock(fd: impl AsFd, what: &str, p: &Path) -> Result<bool, Error> {
    loop {
        match rustix::fs::flock(fd.as_fd(), FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(true),
            Err(rustix::io::Errno::WOULDBLOCK) => return Ok(false),
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(os_err(what, p, e)),
        }
    }
}

fn same_file(a: impl AsFd, b: impl AsFd, p: &Path) -> Result<bool, Error> {
    let (x, y) = (
        rustix::fs::fstat(a).map_err(|e| os_err("stat", p, e))?,
        rustix::fs::fstat(b).map_err(|e| os_err("stat", p, e))?,
    );
    Ok(x.st_dev == y.st_dev && x.st_ino == y.st_ino)
}

/// Locks the existing, real directory `data_dir` (see the module docs). Refused when a
/// lock is busy, when `.init.lock` is not a regular file, or when `data_dir` no longer
/// names the locked directory.
pub(super) fn acquire(data_dir: &Path) -> Result<ImportLock, Error> {
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let dir = rustix::fs::open(data_dir, dir_flags | OFlags::NOFOLLOW, Mode::empty())
        .map_err(|e| os_err("open data dir", data_dir, e))?;
    let parent = rustix::fs::openat(&dir, "..", dir_flags, Mode::empty())
        .map_err(|e| os_err("open the parent of", data_dir, e))?;
    // `/..` is `/`: one inode, one lock.
    let parent = if same_file(&parent, &dir, data_dir)? {
        None
    } else {
        if !try_lock(&parent, "lock the parent of", data_dir)? {
            return Err(busy(data_dir, "its parent directory is locked"));
        }
        Some(parent)
    };
    if !try_lock(&dir, "lock data dir", data_dir)? {
        return Err(busy(data_dir, "the data dir is locked"));
    }
    let init_path = data_dir.join(INIT_LOCK_FILE);
    let init = rustix::fs::openat(
        &dir,
        INIT_LOCK_FILE,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|e| os_err("open init lock", &init_path, e))?;
    let st = rustix::fs::fstat(&init).map_err(|e| os_err("stat", &init_path, e))?;
    if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile {
        return Err(Error::new(
            ErrorKind::Refused,
            format!("`{}` is not a regular file", init_path.display()),
        ));
    }
    if !try_lock(&init, "lock", &init_path)? {
        return Err(busy(data_dir, "its `.init.lock` is held"));
    }
    // Under the locks: the path still names the directory that was locked.
    let now = rustix::fs::open(data_dir, dir_flags | OFlags::NOFOLLOW, Mode::empty())
        .map_err(|e| os_err("open data dir", data_dir, e))?;
    if !same_file(&now, &dir, data_dir)? {
        return Err(Error::new(
            ErrorKind::Refused,
            format!(
                "data dir `{}` was replaced while it was being locked",
                data_dir.display()
            ),
        ));
    }
    Ok(ImportLock {
        _init: File::from(init),
        _dir: dir,
        _parent: parent,
    })
}
