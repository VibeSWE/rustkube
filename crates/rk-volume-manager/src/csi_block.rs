//! Raw block (`volumeMode: Block`) CSI publication helpers.
//!
//! A raw block publication target is a non-directory block device node (not
//! a directory or mount point). These helpers keep the manager's block
//! dispatch small: target presence, identity capture, reconstruction root
//! capture and post-`NodeUnpublishVolume` cleanup of the file/device node.

use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;

use rk_mount::rustix::fs::{self as rfs, AtFlags, CWD, Mode, OFlags, unlinkat};
use rk_mount::rustix::io::Errno;

use crate::error::{Error, ErrorKind, Result};
use crate::mountinfo::MountTable;
use crate::observe::{self, Root};

/// Whether the target path is a block device node (`S_ISBLK`, never
/// following a symlink).
pub(crate) fn node_present(path: &Path) -> bool {
    observe::is_block_path(path)
}

/// Whether `path` exists (without following a final symlink; `O_PATH`
/// succeeds for every existing inode without opening it for I/O).
pub(crate) fn entry_exists(path: &Path) -> io::Result<bool> {
    match rfs::open(
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(_) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(e) => Err(io::Error::from(e)),
    }
}

/// Captures the verified root of a raw block publication right after
/// `NodePublishVolume`, returning the non-directory `O_PATH` descriptor.
pub(crate) fn capture_publication(path: &Path) -> std::result::Result<(Root, OwnedFd), String> {
    observe::capture_publication_block(path)
}

/// Captures a root, dispatching on whether the volume is raw block.
pub(crate) fn capture_stage(path: &Path, block: bool) -> io::Result<Root> {
    if block {
        observe::capture_block(path)
    } else {
        observe::capture(path)
    }
}

/// Captures a root by inspecting the path (reconstruction: a block node is
/// a raw block root, anything else the regular directory/mount/symlink root).
pub(crate) fn capture_any(path: &Path) -> io::Result<Root> {
    if observe::is_block_path(path) {
        observe::capture_block(path)
    } else {
        observe::capture(path)
    }
}

/// Removes a raw block publication target left behind after
/// `NodeUnpublishVolume` (a regular file or block device node). A still
/// mounted target is refused so teardown retries instead of unlinking over a
/// live mount; directories are left to the normal cleanup path.
///
/// # Errors
/// [`ErrorKind::StillMounted`] or an unlink failure.
pub(crate) fn remove_published_target(target: &Path, mounts: &MountTable) -> Result<()> {
    if mounts.is_mount_point(target) {
        return Err(Error::new(
            ErrorKind::StillMounted,
            format!(
                "refusing to remove raw block target {}: still a mount point",
                target.display()
            ),
        ));
    }
    match std::fs::symlink_metadata(target) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => unlinkat(CWD, target, AtFlags::empty()).map_err(|e| {
            Error::new(
                ErrorKind::Io,
                format!("remove raw block target {}: {e}", target.display()),
            )
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::new(
            ErrorKind::Io,
            format!("stat raw block target {}: {e}", target.display()),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_block_target_cleanup_removes_nodes_and_refuses_live_mounts() {
        let tmp = tempfile::tempdir().expect("tmp");
        let target = tmp.path().join("mount");
        std::fs::write(&target, b"").expect("target");
        let mounts = MountTable::default().with_mount_points([target.clone()]);
        let err = remove_published_target(&target, &mounts).expect_err("mounted target");
        assert_eq!(err.kind(), ErrorKind::StillMounted);
        assert!(target.exists());
        let mounts = MountTable::default();
        remove_published_target(&target, &mounts).expect("remove target");
        assert!(!target.exists());
        remove_published_target(&target, &mounts).expect("idempotent");
        let dir = tmp.path().join("dir");
        std::fs::create_dir(&dir).expect("dir");
        remove_published_target(&dir, &mounts).expect("directories left to cleanup");
        assert!(dir.exists());
    }
}
