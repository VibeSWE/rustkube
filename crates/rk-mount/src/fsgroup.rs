//! Symlink-safe, fd-only `fsGroup` ownership walker (replaces Rusternetes'
//! forked `chown -R`).
//!
//! Every directory entry is first pinned with `openat(parent, name, O_PATH |
//! O_NOFOLLOW)`; ownership is then changed with
//! `fchownat(pinned, "", AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)` and the mode
//! on the same pinned inode, so the walker never follows a symlink and a
//! concurrent rename/symlink swap inside the volume can never redirect a
//! `chown`/`chmod` outside it. Directories are descended through
//! `openat(pinned, ".", O_DIRECTORY)` re-opens of the already pinned inode.
//!
//! Semantics match upstream `SetVolumeOwnership`: group set to `fsGroup`,
//! `ug+rw` (`ug+r` if read-only) on files, plus `setgid` and `ug+x` on
//! directories; symlinks get `lchown` only. `fsGroupChangePolicy:
//! OnRootMismatch` skips the walk when the root already matches.
//!
//! Crash/retry safety and boundaries:
//! * The volume **root is changed last**, only after every descendant
//!   succeeded. An interrupted, failed or depth-limited walk therefore leaves
//!   the root mismatching, so an `OnRootMismatch` retry walks again instead
//!   of skipping a half-done tree.
//! * After a `fchownat` the inode is re-`fstat`ed before its mode is
//!   computed: the kernel clears `S_ISUID`/`S_ISGID` on a group change and
//!   the walker must never put them back.
//! * Children are pinned with `openat2(RESOLVE_BENEATH | RESOLVE_NO_XDEV)`
//!   (a mount crossing fails with `EXDEV`) and must then share the root's
//!   *mount ID* (`statx(STATX_MNT_ID[_UNIQUE])`, else `/proc/self/fdinfo`):
//!   a nested mount (another filesystem *or* a same-filesystem bind mount)
//!   is never chowned or descended into. `st_dev` is deliberately not the
//!   key: on `overlayfs` regular files report their layer's `st_dev`, not
//!   the overlay's, although they live on the same mount (and a
//!   same-filesystem bind mount shares `st_dev` with its parent).

#![forbid(unsafe_code)]

use std::os::fd::AsRawFd;

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{self, AtFlags, Dir, FileType, Gid, Mode, OFlags, ResolveFlags, Stat};

use crate::error::{Errno, Error, Result};
use crate::mount::mount_key;

/// Default directory-depth limit (fd-exhaustion guard; one fd per level).
pub const DEFAULT_MAX_DEPTH: usize = 512;

const RW_MASK: u32 = 0o660;
const RO_MASK: u32 = 0o440;
const EXEC_MASK: u32 = 0o110;
const SETGID: u32 = 0o2000;
const PERM_BITS: u32 = 0o7777;

/// Kubernetes `fsGroupChangePolicy`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FsGroupChangePolicy {
    /// Always walk the whole volume (Kubernetes default).
    #[default]
    Always,
    /// Skip the walk if the volume root already has the right group,
    /// `setgid` bit and permissions.
    OnRootMismatch,
}

/// Options for [`apply_fs_group`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FsGroupOptions {
    /// The pod's `fsGroup`.
    pub gid: u32,
    /// Change policy.
    pub policy: FsGroupChangePolicy,
    /// Volume is mounted read-only (`ug+r` instead of `ug+rw`).
    pub read_only: bool,
    /// Maximum directory depth before failing with [`Error::TooDeep`].
    pub max_depth: usize,
}

impl FsGroupOptions {
    /// Options for `gid` with the `Always` policy.
    #[must_use]
    pub const fn new(gid: u32) -> Self {
        Self {
            gid,
            policy: FsGroupChangePolicy::Always,
            read_only: false,
            max_depth: DEFAULT_MAX_DEPTH,
        }
    }

    /// Returns a copy with the given policy.
    #[must_use]
    pub const fn with_policy(mut self, policy: FsGroupChangePolicy) -> Self {
        self.policy = policy;
        self
    }
}

/// What [`apply_fs_group`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FsGroupReport {
    /// `OnRootMismatch` found the root already correct; nothing was walked.
    pub skipped: bool,
    /// Inodes visited (including the root).
    pub visited: u64,
    /// Inodes whose group was changed.
    pub chowned: u64,
    /// Inodes whose mode was changed.
    pub chmodded: u64,
    /// Nested mountpoints left untouched (not chowned, not descended).
    pub skipped_mounts: u64,
}

fn is_dir(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::Directory
}

fn mask_for(stat: &Stat, read_only: bool) -> u32 {
    let base = if read_only { RO_MASK } else { RW_MASK };
    if is_dir(stat) {
        base | SETGID | EXEC_MASK
    } else {
        base
    }
}

/// Upstream `requiresPermissionChange`: `true` unless the root already has
/// group `gid`, the `setgid` bit (directories) and the required permissions.
#[must_use]
pub fn requires_permission_change(root: &Stat, gid: u32, read_only: bool) -> bool {
    if root.st_gid != gid {
        return true;
    }
    let mask = mask_for(root, read_only);
    root.st_mode & mask != mask
}

/// Applies `opts.gid` to the tree rooted at the directory `root`, fd-only and
/// without following symlinks. See the module docs for the exact semantics.
///
/// # Errors
/// [`Error::WrongType`] if `root` is not a directory, [`Error::TooDeep`] past
/// `opts.max_depth`, otherwise [`Error::Sys`].
pub fn apply_fs_group(root: impl AsFd, opts: &FsGroupOptions) -> Result<FsGroupReport> {
    let root_dir = fs::openat(
        root,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| match errno {
        Errno::NOTDIR => Error::WrongType {
            path: ".".to_owned(),
            expected: "directory",
        },
        _ => Error::Sys {
            op: "openat(volume root)",
            errno,
        },
    })?;
    let root_stat = fs::fstat(&root_dir).map_err(Error::sys("fstat"))?;
    let mut report = FsGroupReport::default();
    if opts.policy == FsGroupChangePolicy::OnRootMismatch
        && !requires_permission_change(&root_stat, opts.gid, opts.read_only)
    {
        report.skipped = true;
        return Ok(report);
    }
    let gid = Gid::from_raw(opts.gid);
    // Kept open so the root can be changed *after* the walk.
    let root_pin = fs::openat(
        &root_dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(Error::sys("openat(volume root)"))?;
    let root_mnt = mount_key(root_pin.as_fd()).map_err(Error::sys("mount ID (root)"))?;

    let mut stack: Vec<Dir> = vec![Dir::new(root_dir).map_err(Error::sys("fdopendir"))?];
    while let Some(top) = stack.last_mut() {
        let entry = match top.read() {
            None => {
                stack.pop();
                continue;
            }
            Some(entry) => entry.map_err(Error::sys("getdents64"))?,
        };
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        let parent = top.fd().map_err(Error::sys("dirfd"))?;
        let pinned = match pin_child(parent, name) {
            Ok(fd) => fd,
            // Removed concurrently: nothing to change.
            Err(Errno::NOENT) => continue,
            // A nested mountpoint: outside this volume's boundary.
            Err(Errno::XDEV) => {
                report.skipped_mounts += 1;
                continue;
            }
            Err(errno) => {
                return Err(Error::Sys {
                    op: "openat2(O_PATH|O_NOFOLLOW, RESOLVE_NO_XDEV)",
                    errno,
                });
            }
        };
        // Defence in depth behind `RESOLVE_NO_XDEV`: the pinned inode must
        // live on the root's mount (never compare `st_dev`, see module docs).
        let child_mnt = mount_key(pinned.as_fd()).map_err(Error::sys("mount ID (child)"))?;
        if child_mnt != root_mnt {
            report.skipped_mounts += 1;
            continue;
        }
        let stat = fs::fstat(&pinned).map_err(Error::sys("fstat"))?;
        if is_dir(&stat) {
            // Re-open the *pinned* inode for reading; "." cannot be swapped.
            let dir_fd = fs::openat(
                &pinned,
                ".",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(Error::sys("openat(pinned dir)"))?;
            change_pinned(dir_fd.as_fd(), &stat, gid, opts.read_only, &mut report)?;
            if stack.len() >= opts.max_depth {
                return Err(Error::TooDeep {
                    limit: opts.max_depth,
                });
            }
            stack.push(Dir::new(dir_fd).map_err(Error::sys("fdopendir"))?);
        } else {
            change_pinned(pinned.as_fd(), &stat, gid, opts.read_only, &mut report)?;
        }
    }
    // Every descendant succeeded: only now mark the root as done.
    change_pinned(
        root_pin.as_fd(),
        &root_stat,
        gid,
        opts.read_only,
        &mut report,
    )?;
    Ok(report)
}

/// Pins one directory entry without following a trailing symlink and
/// without crossing onto another mount (`EXDEV`).
fn pin_child(
    parent: BorrowedFd<'_>,
    name: &core::ffi::CStr,
) -> core::result::Result<OwnedFd, Errno> {
    let mut attempts = 0_u32;
    loop {
        match fs::openat2(
            parent,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_XDEV | ResolveFlags::NO_MAGICLINKS,
        ) {
            Err(Errno::AGAIN) if attempts < 64 => attempts += 1,
            other => return other,
        }
    }
}

/// Changes group and mode of one pinned inode. `fd` is either an `O_PATH |
/// O_NOFOLLOW` fd (non-directories, possibly a symlink itself) or an
/// `O_DIRECTORY` fd.
fn change_pinned(
    fd: BorrowedFd<'_>,
    stat: &Stat,
    gid: Gid,
    read_only: bool,
    report: &mut FsGroupReport,
) -> Result<()> {
    report.visited += 1;
    let refreshed;
    let mut stat = stat;
    if stat.st_gid != gid.as_raw() {
        fs::chownat(
            fd,
            "",
            None,
            Some(gid),
            AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(Error::sys("fchownat(AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW)"))?;
        report.chowned += 1;
        // The kernel may have cleared S_ISUID/S_ISGID: never restore them.
        refreshed = fs::fstat(fd).map_err(Error::sys("fstat"))?;
        stat = &refreshed;
    }
    let file_type = FileType::from_raw_mode(stat.st_mode);
    if file_type == FileType::Symlink {
        // Symlink permissions are meaningless; never chmod through them.
        return Ok(());
    }
    let old = stat.st_mode & PERM_BITS;
    let new = old | mask_for(stat, read_only);
    if new != old {
        let mode = Mode::from_raw_mode(new);
        if file_type == FileType::Directory {
            fs::fchmod(fd, mode).map_err(Error::sys("fchmod"))?;
        } else {
            chmod_pinned(fd, mode)?;
        }
        report.chmodded += 1;
    }
    Ok(())
}

/// `chmod` the exact inode behind an `O_PATH` fd: `fchmod` rejects `O_PATH`
/// fds and `fchmodat(AT_SYMLINK_NOFOLLOW)` is unavailable before Linux 6.6,
/// so go through the `/proc/self/fd` magic link (the glibc technique). The
/// kernel resolves the link to the pinned inode, never to a path.
fn chmod_pinned(fd: BorrowedFd<'_>, mode: Mode) -> Result<()> {
    fs::chmod(format!("/proc/self/fd/{}", fd.as_raw_fd()), mode)
        .map_err(Error::sys("chmod(/proc/self/fd)"))
}
