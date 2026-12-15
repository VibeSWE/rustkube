//! F-324 R9-2: `install-service` and `uninstall` exclude each other, and
//! an uninstall excludes every start of the roles it removes, by
//! construction rather than by a check that a start can race.
//!
//! - [`lock`]: one exclusive host lock ([`HOST_LOCK`], a `flock` on a
//!   root-owned file in `/run`, outside every tree an uninstall removes),
//!   taken by `install-service` for its whole run and by `uninstall`
//!   before it reads the host, held through the destructive phase.
//! - [`mask`]: a runtime mask of the units an uninstall removes (a
//!   `/dev/null` link in [`MASK_DIR`]; [`RuntimeMask::apply`] then runs
//!   `daemon-reload`, after the units were stopped: a reload of a masked
//!   RUNNING unit replaces its loaded settings by the mask's, so its stop
//!   would lose the unit's `ExecStop=` and `KillMode=`, measured on
//!   systemd 255; a start between the stop and the reload leaves the
//!   unit active, which the uninstall's quiescence check refuses). systemd then
//!   refuses every start, restart and enable of them until the links go
//!   ([`RuntimeMask::unmask`], also on drop; a reboot clears `/run` too).
//!   `systemctl mask --runtime` is NOT used: its link lands in
//!   `/run/systemd/system`, which systemd searches after
//!   `/etc/systemd/system`, where `install-service` writes the units, so it
//!   masks nothing there (measured on systemd 255: the link is created,
//!   the command exits 0, and a later `systemctl start` succeeds).
//!   [`MASK_DIR`] is searched first of all, so a link there masks a unit
//!   whatever directory its file is in (`LoadState=masked`; start, restart
//!   and enable are refused).

use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, FlockOperation, Mode, OFlags};
use rustix::io::Errno;

/// The host lock both `install-service` and `uninstall` take ([`lock`]).
pub const HOST_LOCK: &str = "/run/rustkube-host.lock";

/// systemd's first unit search directory (`/run/systemd/system.control`,
/// systemd.unit(5)): a `/dev/null` link there masks a unit whatever
/// directory its file is in.
pub const MASK_DIR: &str = "/run/systemd/system.control";

/// The held host lock: released when dropped (the process exits).
#[derive(Debug)]
pub struct HostLock {
    _fd: OwnedFd,
}

/// Takes the host lock ([`HOST_LOCK`]): [`lock_at`].
///
/// # Errors
/// As [`lock_at`].
pub fn lock() -> Result<HostLock, String> {
    lock_at(Path::new(HOST_LOCK))
}

/// Takes the exclusive, non-blocking `flock` on `path` (created `0600`,
/// never through a symlink; it must be a regular file owned by this
/// user).
///
/// # Errors
/// Another `install-service` or `uninstall` holds it, or `path` cannot be
/// opened as such a file.
pub fn lock_at(path: &Path) -> Result<HostLock, String> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| lock_err(path, &format!("cannot open it: {e}")))?;
    let st = rustix::fs::fstat(&fd).map_err(|e| lock_err(path, &format!("fstat: {e}")))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(lock_err(path, "not a regular file"));
    }
    if st.st_uid != rustix::process::geteuid().as_raw() {
        return Err(lock_err(path, &format!("owned by uid {}", st.st_uid)));
    }
    match rustix::fs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(HostLock { _fd: fd }),
        Err(Errno::WOULDBLOCK) => Err(format!(
            "another `rustkube install-service` or `rustkube uninstall` is running (it holds \
             {}): nothing was changed; wait for it to finish, then rerun",
            path.display()
        )),
        Err(e) => Err(lock_err(path, &format!("flock: {e}"))),
    }
}

#[cold]
#[inline(never)]
fn lock_err(path: &Path, why: &str) -> String {
    format!(
        "the host lock {} cannot be taken ({why}): nothing was changed",
        path.display()
    )
}

/// How the mask's links are made visible to systemd (`daemon-reload`;
/// tests pass a stand-in).
pub type Reload = fn() -> Result<(), String>;

/// `systemctl daemon-reload`.
///
/// # Errors
/// It failed.
pub fn daemon_reload() -> Result<(), String> {
    let o = std::process::Command::new("systemctl")
        .arg("daemon-reload")
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("systemctl daemon-reload: {e}"))?;
    if o.status.success() {
        Ok(())
    } else {
        Err(format!(
            "systemctl daemon-reload: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        ))
    }
}

/// A runtime mask of some units ([`mask`]); [`RuntimeMask::unmask`]
/// removes exactly the links it made (also on drop).
#[derive(Debug)]
pub struct RuntimeMask {
    dir: PathBuf,
    ours: Vec<String>,
    reload: Reload,
    done: bool,
}

/// Masks `units` for this boot ([`MASK_DIR`]): [`mask_in`].
///
/// # Errors
/// As [`mask_in`].
pub fn mask(units: &[String]) -> Result<RuntimeMask, String> {
    mask_in(Path::new(MASK_DIR), units, daemon_reload)
}

/// Links each of `units` to `/dev/null` in `dir` (created when missing,
/// never through a symlink); they take effect at [`RuntimeMask::apply`]
/// (`reload`). A link already there to
/// `/dev/null` (masked by someone else) is kept and never removed; any
/// other entry of that name refuses.
///
/// # Errors
/// A link cannot be made: the links made are removed again (nothing
/// stays masked).
pub fn mask_in(dir: &Path, units: &[String], reload: Reload) -> Result<RuntimeMask, String> {
    let mut m = RuntimeMask {
        dir: dir.to_path_buf(),
        ours: Vec::new(),
        reload,
        done: false,
    };
    if units.is_empty() {
        m.done = true;
        return Ok(m);
    }
    let fd = open_mask_dir(dir).map_err(|e| mask_err(dir, &e))?;
    for u in units {
        match rustix::fs::symlinkat("/dev/null", fd.as_fd(), u.as_str()) {
            Ok(()) => m.ours.push(u.clone()),
            Err(Errno::EXIST) if is_null_link(&fd, u) => {}
            Err(e) => {
                let why = format!("{}: {e}", dir.join(u).display());
                drop(m.unlink_ours());
                m.done = true;
                return Err(mask_err(dir, &why));
            }
        }
    }
    Ok(m)
}

impl RuntimeMask {
    /// Makes the links visible to systemd (`daemon-reload`): from then on
    /// every start, restart and enable of the units is refused.
    ///
    /// # Errors
    /// The reload failed: the links are removed again.
    pub fn apply(&mut self) -> Result<(), String> {
        if self.done {
            return Ok(());
        }
        if let Err(e) = (self.reload)() {
            let dir = self.dir.clone();
            return Err(match self.unmask() {
                Ok(()) => mask_err(&dir, &e),
                Err(u) => format!("{}; {u}", mask_err(&dir, &e)),
            });
        }
        Ok(())
    }

    /// The units this mask linked (those masked before it are not listed).
    #[must_use]
    pub fn units(&self) -> &[String] {
        &self.ours
    }

    /// Removes the links this mask made (each only while it is still a
    /// link to `/dev/null`) and reloads, once.
    ///
    /// # Errors
    /// A link could not be removed or the reload failed.
    pub fn unmask(&mut self) -> Result<(), String> {
        if self.done {
            return Ok(());
        }
        self.done = true;
        let unlinked = self.unlink_ours();
        let reloaded = (self.reload)();
        unlinked.and(reloaded).map_err(|e| {
            format!(
                "the runtime mask of {} in {} could not be removed ({e}): remove those links \
                 and run `systemctl daemon-reload` (a reboot clears them too)",
                self.ours.join(", "),
                self.dir.display()
            )
        })
    }

    fn unlink_ours(&self) -> Result<(), String> {
        let fd = open_mask_dir(&self.dir)?;
        let mut failed = Vec::new();
        for u in &self.ours {
            if !is_null_link(&fd, u) {
                continue;
            }
            if let Err(e) = rustix::fs::unlinkat(fd.as_fd(), u.as_str(), AtFlags::empty()) {
                failed.push(format!("{u}: {e}"));
            }
        }
        if failed.is_empty() {
            Ok(())
        } else {
            Err(failed.join("; "))
        }
    }
}

impl Drop for RuntimeMask {
    fn drop(&mut self) {
        drop(self.unmask());
    }
}

fn open_mask_dir(dir: &Path) -> Result<OwnedFd, String> {
    if let Some(parent) = dir.parent() {
        if !parent.is_dir() {
            return Err(format!("{} is not a directory", parent.display()));
        }
    }
    match rustix::fs::mkdir(dir, Mode::from_raw_mode(0o755)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => return Err(format!("mkdir {}: {e}", dir.display())),
    }
    rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open {}: {e}", dir.display()))
}

fn is_null_link(dir: &OwnedFd, name: &str) -> bool {
    rustix::fs::readlinkat(dir.as_fd(), name, Vec::new())
        .is_ok_and(|t| t.as_bytes() == b"/dev/null")
}

#[cold]
#[inline(never)]
fn mask_err(dir: &Path, why: &str) -> String {
    format!(
        "the units to remove could not be masked for this run in {} ({why}): nothing was \
         removed",
        dir.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::unnecessary_wraps)]
    fn no_reload() -> Result<(), String> {
        Ok(())
    }

    fn failed_reload() -> Result<(), String> {
        Err("reload failed".to_owned())
    }

    /// A second holder of the host lock is refused while the first holds
    /// it; once it is released the lock can be taken again.
    #[test]
    fn the_host_lock_excludes_a_second_holder() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("host.lock");
        let first = lock_at(&p).unwrap();
        let e = lock_at(&p).unwrap_err();
        assert!(
            e.contains("is running") && e.contains("nothing was changed"),
            "{e}"
        );
        drop(first);
        assert!(lock_at(&p).is_ok());
    }

    /// The lock is never taken through a symlink.
    #[test]
    fn the_host_lock_refuses_a_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        std::fs::write(&real, "").unwrap();
        let p = tmp.path().join("host.lock");
        std::os::unix::fs::symlink(&real, &p).unwrap();
        let e = lock_at(&p).unwrap_err();
        assert!(e.contains("cannot be taken"), "{e}");
    }

    /// The mask links exactly the units given, keeps a link someone else
    /// made, and removes only its own on unmask (and on drop).
    #[test]
    fn the_runtime_mask_removes_only_its_own_links() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("system.control");
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink("/dev/null", dir.join("b.service")).unwrap();
        let units = vec!["a.service".to_owned(), "b.service".to_owned()];
        let mut m = mask_in(&dir, &units, no_reload).unwrap();
        m.apply().unwrap();
        assert_eq!(m.units(), ["a.service".to_owned()]);
        for u in &units {
            assert_eq!(
                std::fs::read_link(dir.join(u)).unwrap(),
                Path::new("/dev/null")
            );
        }
        m.unmask().unwrap();
        assert!(dir.join("a.service").symlink_metadata().is_err());
        assert!(dir.join("b.service").symlink_metadata().is_ok());
        let m = mask_in(&dir, &units[..1], no_reload).unwrap();
        drop(m);
        assert!(dir.join("a.service").symlink_metadata().is_err());
    }

    /// Another entry of a unit's name, or a failed reload, refuses and
    /// leaves nothing masked.
    #[test]
    fn a_runtime_mask_that_cannot_take_effect_leaves_nothing_masked() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("system.control");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("b.service"), "").unwrap();
        let units = vec!["a.service".to_owned(), "b.service".to_owned()];
        let e = mask_in(&dir, &units, no_reload).unwrap_err();
        assert!(e.contains("nothing was removed"), "{e}");
        assert!(dir.join("a.service").symlink_metadata().is_err());
        let mut m = mask_in(&dir, &units[..1], failed_reload).unwrap();
        let e = m.apply().unwrap_err();
        assert!(e.contains("reload failed"), "{e}");
        assert!(dir.join("a.service").symlink_metadata().is_err());
    }
}
