//! fd-only recursive removal that never follows symlinks and never crosses
//! a mount boundary (used for orphan `..data` generation sweeping and volume
//! teardown).

use rustix::fd::{AsFd, BorrowedFd};
use rustix::fs::{self, AtFlags, Dir, Mode, OFlags, ResolveFlags};

use crate::error::{Errno, Error, Result};
use crate::fsgroup::DEFAULT_MAX_DEPTH;

/// Bounded number of directory re-scans when entries keep appearing while a
/// directory is being emptied.
const MAX_RESCANS: u32 = 8;

/// Opens directory `name` beneath `parent` for removal:
/// `openat2(O_DIRECTORY | O_NOFOLLOW, RESOLVE_BENEATH | RESOLVE_NO_XDEV |
/// RESOLVE_NO_SYMLINKS)`. A mountpoint (any filesystem, including a
/// same-filesystem bind mount) fails with `EXDEV`, a symlink with `ELOOP`.
/// The opened fd must also share `dev` (defence in depth).
fn open_dir_nofollow(
    parent: BorrowedFd<'_>,
    name: &[u8],
    dev: Option<u64>,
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
    if let Some(dev) = dev {
        #[allow(clippy::useless_conversion)]
        let have = u64::from(fs::fstat(&fd)?.st_dev);
        if have != dev {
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
/// `RESOLVE_NO_XDEV` and must share `name`'s `st_dev`. Teardown therefore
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
    #[allow(clippy::useless_conversion)]
    let dev = u64::from(
        fs::fstat(root.fd().map_err(Error::sys("dirfd"))?)
            .map_err(Error::sys("fstat"))?
            .st_dev,
    );
    // Each frame: (open directory, its name in the parent frame, rescans).
    let mut stack: Vec<(Dir, Vec<u8>, u32)> = vec![(root, name.as_bytes().to_vec(), 0)];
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
                        let sub = match open_dir_nofollow(dir_fd, &child, Some(dev)) {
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
                        stack.push((sub, child, 0));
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
                let Some((done, done_name, rescans)) = stack.pop() else {
                    break;
                };
                let parent_fd = match stack.last() {
                    Some((p, _, _)) => p.fd().map_err(Error::sys("dirfd"))?,
                    None => parent,
                };
                match fs::unlinkat(parent_fd, done_name.as_slice(), AtFlags::REMOVEDIR) {
                    Ok(()) | Err(Errno::NOENT) => {}
                    Err(Errno::NOTEMPTY) if rescans < MAX_RESCANS => {
                        let mut done = done;
                        done.rewind();
                        stack.push((done, done_name, rescans + 1));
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
