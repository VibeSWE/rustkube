//! fd-only recursive removal that never follows symlinks and never crosses
//! a mount boundary (used for orphan `..data` generation sweeping and volume
//! teardown).

#![forbid(unsafe_code)]

use rustix::fd::{AsFd, BorrowedFd};
use rustix::fs::{self, AtFlags, Dir, Mode, OFlags, ResolveFlags};

use crate::error::{Errno, Error, Result};
use crate::fsgroup::DEFAULT_MAX_DEPTH;
use crate::mount::{MountKey, mount_key};

/// Bounded number of directory re-scans when entries keep appearing while a
/// directory is being emptied.
const MAX_RESCANS: u32 = 8;

/// Opens directory `name` beneath `parent` for removal:
/// `openat2(O_DIRECTORY | O_NOFOLLOW, RESOLVE_BENEATH | RESOLVE_NO_XDEV |
/// RESOLVE_NO_SYMLINKS)`. A mountpoint (any filesystem, including a
/// same-filesystem bind mount) fails with `EXDEV`, a symlink with `ELOOP`.
/// The opened fd must also live on mount `mnt` (defence in depth; a mount
/// ID, never `st_dev`, which differs per layer on `overlayfs` and is shared
/// by same-filesystem bind mounts).
fn open_dir_nofollow(
    parent: BorrowedFd<'_>,
    name: &[u8],
    mnt: Option<MountKey>,
) -> core::result::Result<Dir, Errno> {
    let mut attempts = 0_u32;
    let fd = loop {
        match fs::openat2(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
        ) {
            Err(Errno::AGAIN) if attempts < 64 => attempts += 1,
            other => break other?,
        }
    };
    if let Some(mnt) = mnt {
        let have = mount_key(fd.as_fd())?;
        if have != mnt {
            return Err(Errno::XDEV);
        }
    }
    Dir::new(fd)
}

fn mount_boundary(errno: Errno) -> Error {
    match errno {
        Errno::XDEV => Error::Sys {
            op: "remove_tree_at: refusing to cross a mount boundary",
            errno: Errno::BUSY,
        },
        errno => Error::Sys {
            op: "openat2(O_DIRECTORY|O_NOFOLLOW, RESOLVE_NO_XDEV)",
            errno,
        },
    }
}

/// Removes `name` (relative to `parent`) and, if it is a directory,
/// everything beneath it. Symlinks are unlinked, never followed; every
/// directory is opened with `O_NOFOLLOW` relative to its pinned parent fd.
/// A missing `name` is success.
///
/// **Mount boundary:** `name` and every directory beneath it are opened with
/// `RESOLVE_NO_XDEV` and must share `name`'s mount ID. Teardown therefore
/// never descends into (and never empties) a nested mountpoint — another
/// filesystem or a same-filesystem bind mount; it fails with `EBUSY`
/// instead, leaving the mounted contents intact.
///
/// # Errors
/// [`Error::InvalidPath`] if `name` is not a single component,
/// [`Error::TooDeep`], or [`Error::Sys`] (`EBUSY` for a mount point).
pub fn remove_tree_at(parent: impl AsFd, name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(Error::InvalidPath {
            path: name.to_owned(),
            reason: "must be a single path component",
        });
    }
    let parent = parent.as_fd();
    match fs::unlinkat(parent, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => return Ok(()),
        Err(Errno::ISDIR | Errno::PERM) => {}
        Err(errno) => {
            return Err(Error::Sys {
                op: "unlinkat",
                errno,
            });
        }
    }
    let root = match open_dir_nofollow(parent, name.as_bytes(), None) {
        Ok(dir) => dir,
        Err(Errno::NOENT) => return Ok(()),
        // Swapped for a symlink/file after unlinkat said "directory": retry as a file.
        Err(Errno::LOOP | Errno::NOTDIR) => {
            return fs::unlinkat(parent, name, AtFlags::empty()).map_err(Error::sys("unlinkat"));
        }
        Err(errno) => return Err(mount_boundary(errno)),
    };
    let mnt = mount_key(root.fd().map_err(Error::sys("dirfd"))?)
        .map_err(Error::sys("mount ID (root)"))?;
    drain(parent, root, Some(name.as_bytes().to_vec()), mnt)
}

/// Empties the directory pinned by `dir` (any fd on it, `O_PATH`
/// included) without removing `dir` itself: every entry is reached with
/// `*at` syscalls relative to an already-open directory fd, symlinks are
/// unlinked (never followed), sub-directories are opened with
/// `O_NOFOLLOW | RESOLVE_NO_XDEV` and must share `dir`'s mount ID. Nothing
/// is ever resolved by path name from outside `dir`, so a rename or swap of
/// `dir`'s name (or of any ancestor) cannot redirect the removal: exactly
/// the pinned inode's contents are removed. Callers remove the then-empty
/// directory with a verified `unlinkat(parent, name, AT_REMOVEDIR)`.
///
/// # Errors
/// [`Error::TooDeep`]; [`Error::Sys`] (`EBUSY` for a nested mount point,
/// `ENOTEMPTY` when entries keep appearing).
pub fn remove_dir_contents(dir: impl AsFd) -> Result<()> {
    let fd = fs::openat(
        dir.as_fd(),
        c".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(Error::sys("openat(.)"))?;
    let mnt = mount_key(fd.as_fd()).map_err(Error::sys("mount ID (root)"))?;
    let root = Dir::new(fd).map_err(Error::sys("opendir"))?;
    drain(dir.as_fd(), root, None, mnt)
}

fn has_entries(dir: &mut Dir) -> Result<bool> {
    dir.rewind();
    while let Some(entry) = dir.read() {
        let entry = entry.map_err(Error::sys("getdents64"))?;
        let n = entry.file_name().to_bytes();
        if n != b"." && n != b".." {
            dir.rewind();
            return Ok(true);
        }
    }
    dir.rewind();
    Ok(false)
}

/// Removes everything beneath `root` (an open directory on mount `mnt`)
/// and then `root` itself as `root_name` in `parent` — or, for `None`,
/// leaves the (verified empty) `root` in place.
fn drain(
    parent: BorrowedFd<'_>,
    root: Dir,
    root_name: Option<Vec<u8>>,
    mnt: MountKey,
) -> Result<()> {
    // Each frame: (open directory, its name in the parent frame — `None`
    // for a pinned root that is kept —, rescans).
    let mut stack: Vec<(Dir, Option<Vec<u8>>, u32)> = vec![(root, root_name, 0)];
    while let Some((dir, _, _)) = stack.last_mut() {
        match dir.read() {
            Some(entry) => {
                let entry = entry.map_err(Error::sys("getdents64"))?;
                let child = entry.file_name().to_bytes();
                if child == b"." || child == b".." {
                    continue;
                }
                let child = child.to_vec();
                let dir_fd = dir.fd().map_err(Error::sys("dirfd"))?;
                match fs::unlinkat(dir_fd, child.as_slice(), AtFlags::empty()) {
                    Ok(()) | Err(Errno::NOENT) => {}
                    Err(Errno::ISDIR | Errno::PERM) => {
                        let sub = match open_dir_nofollow(dir_fd, &child, Some(mnt)) {
                            Ok(sub) => sub,
                            Err(Errno::NOENT) => continue,
                            Err(Errno::LOOP | Errno::NOTDIR) => {
                                fs::unlinkat(dir_fd, child.as_slice(), AtFlags::empty())
                                    .map_err(Error::sys("unlinkat"))?;
                                continue;
                            }
                            Err(errno) => return Err(mount_boundary(errno)),
                        };
                        if stack.len() >= DEFAULT_MAX_DEPTH {
                            return Err(Error::TooDeep {
                                limit: DEFAULT_MAX_DEPTH,
                            });
                        }
                        stack.push((sub, Some(child), 0));
                    }
                    Err(errno) => {
                        return Err(Error::Sys {
                            op: "unlinkat",
                            errno,
                        });
                    }
                }
            }
            None => {
                let Some((mut done, done_name, rescans)) = stack.pop() else {
                    break;
                };
                let Some(done_name) = done_name else {
                    // The kept root: done once it is verifiably empty.
                    if has_entries(&mut done)? {
                        if rescans < MAX_RESCANS {
                            stack.push((done, None, rescans + 1));
                        } else {
                            return Err(Error::Sys {
                                op: "remove_dir_contents",
                                errno: Errno::NOTEMPTY,
                            });
                        }
                    }
                    continue;
                };
                let parent_fd = match stack.last() {
                    Some((p, _, _)) => p.fd().map_err(Error::sys("dirfd"))?,
                    None => parent,
                };
                match fs::unlinkat(parent_fd, done_name.as_slice(), AtFlags::REMOVEDIR) {
                    Ok(()) | Err(Errno::NOENT) => {}
                    Err(Errno::NOTEMPTY) if rescans < MAX_RESCANS => {
                        done.rewind();
                        stack.push((done, Some(done_name), rescans + 1));
                    }
                    Err(errno) => {
                        return Err(Error::Sys {
                            op: "unlinkat(AT_REMOVEDIR)",
                            errno,
                        });
                    }
                }
            }
        }
    }
    Ok(())
}
