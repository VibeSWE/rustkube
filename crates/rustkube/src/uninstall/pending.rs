//! One outstanding rename per host (serialized by HostLock). The record
//! lives outside the removed roots and survives reboot and loss of the
//! configuration that named a custom root. Never infer ownership by glob.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::os::fd::BorrowedFd;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use super::handles::Ident;

#[cfg(not(test))]
fn path() -> PathBuf {
    PathBuf::from("/var/lib/.rustkube-uninstall.pending")
}

#[cfg(test)]
fn path() -> PathBuf {
    thread_local! {
        static ROOT: tempfile::TempDir = tempfile::tempdir().unwrap();
    }
    ROOT.with(|root| root.path().join("pending"))
}

/// Reject even keep-data and dry-run when a prior act did not finish.
/// The record is only a diagnostic. Never execute paths read from it.
pub(crate) fn check() -> Result<(), String> {
    let p = path();
    let detail = match crate::hostroles::read_file(&p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => format!("cannot read record: {e}"),
        Ok(text) => text,
    };
    Err(format!(
        "incomplete uninstall at {}: {detail}; verify the original and staged locations and resolve the pending removal before clearing the record",
        p.display()
    ))
}

fn sync_dir(p: &Path) -> io::Result<()> {
    File::open(
        p.parent()
            .ok_or_else(|| io::Error::other("missing record directory"))?,
    )?
    .sync_all()
}

/// No Drop cleanup. An interrupted operation must leave the record intact.
pub(super) struct Record(PathBuf);

impl Record {
    pub(super) fn prepare(at: &Path, staged: &Path, id: &Ident) -> Result<Self, String> {
        let p = path();
        let create = || -> io::Result<()> {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&p)?;
            write!(
                f,
                "original {at:?}, staged {staged:?}, device {}, inode {}, mount {}",
                id.dev, id.ino, id.mnt
            )?;
            f.sync_all()?;
            sync_dir(&p)
        };
        create().map_err(|e| format!("record pending removal in {}: {e}", p.display()))?;
        Ok(Self(p))
    }

    /// Sync the final deletion or restoration before retiring the record.
    pub(super) fn finish(self, dir: BorrowedFd<'_>) -> Result<(), String> {
        use rustix::fs::{Mode, OFlags, fsync, openat};
        let fd = openat(dir, ".", OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty());
        fd.and_then(fsync)
            .map_err(|e| format!("sync removal parent failed ({e}), verify the final tree state before clearing pending {}", self.0.display()))?;
        self.cancel()
    }

    /// No rename took place.
    pub(super) fn cancel(self) -> Result<(), String> {
        fs::remove_file(&self.0)
            .and_then(|()| sync_dir(&self.0))
            .map_err(|e| format!("clear pending removal {}: {e}", self.0.display()))
    }
}
