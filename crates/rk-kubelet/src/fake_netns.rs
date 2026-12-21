//! Fd-anchored `netns` pin helpers for [`super::FakeRuntime`] (extracted from
//! `fake.rs` to keep file line budgets compact).

use std::path::Path;

#[cfg(target_os = "linux")]
fn open_pin_dir(root: &Path, uid: &str, create: bool) -> std::io::Result<std::os::fd::OwnedFd> {
    use rk_mount::rustix::fs::{CWD, Mode, OFlags, mkdirat, openat};
    let dir = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    if create {
        std::fs::create_dir_all(root)?;
    }
    let root_fd = openat(CWD, root, dir, Mode::empty())?;
    if create {
        match mkdirat(&root_fd, uid, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(rk_mount::rustix::io::Errno::EXIST) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(openat(
        &root_fd,
        uid,
        dir | OFlags::NOFOLLOW,
        Mode::empty(),
    )?)
}

/// Creates `<root>/<uid>/net` through an `O_NOFOLLOW` dirfd (Linux only).
#[cfg(target_os = "linux")]
pub(super) fn pin_netns_file(root: &Path, uid: &str) -> std::io::Result<()> {
    use rk_mount::rustix::fs::{AtFlags, FileType, Mode, OFlags, openat, statat};
    let dir = open_pin_dir(root, uid, true)?;
    match openat(
        &dir,
        "net",
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    ) {
        Ok(_) => Ok(()),
        Err(rk_mount::rustix::io::Errno::EXIST) => {
            let meta = statat(&dir, "net", AtFlags::SYMLINK_NOFOLLOW)?;
            if FileType::from_raw_mode(meta.st_mode) == FileType::RegularFile {
                Ok(())
            } else {
                Err(std::io::Error::other("existing pin is not a regular file"))
            }
        }
        Err(e) => Err(e.into()),
    }
}

/// No-op on non-Linux hosts without Linux network namespaces.
#[cfg(not(target_os = "linux"))]
pub(super) fn pin_netns_file(_root: &Path, _uid: &str) -> std::io::Result<()> {
    Ok(())
}

/// Unlinks `<root>/<uid>/net` through an `O_NOFOLLOW` dirfd (Linux only).
#[cfg(target_os = "linux")]
pub(super) fn unpin_netns_file(root: &Path, uid: &str) {
    if let Ok(dir) = open_pin_dir(root, uid, false) {
        let _gone =
            rk_mount::rustix::fs::unlinkat(&dir, "net", rk_mount::rustix::fs::AtFlags::empty())
                .is_err();
    }
}

/// No-op on non-Linux hosts without Linux network namespaces.
#[cfg(not(target_os = "linux"))]
pub(super) fn unpin_netns_file(_root: &Path, _uid: &str) {}
