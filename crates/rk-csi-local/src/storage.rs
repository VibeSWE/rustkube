//! Storage backends: btrfs subvolumes + qgroups, or a portable
//! directory-per-volume fallback, plus the `FICLONE` reflink tree cloner
//! used for snapshots of adopted (non-subvolume) local-path directories.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rk_csi_node::{Code, Status};
use rk_mount::rustix::fs::{self as rfs, Mode, OFlags};
use rk_mount::rustix::io::Errno as rfs_errno;
use serde::{Deserialize, Serialize};

use crate::btrfs::{BTRFS_SUPER_MAGIC, Btrfs, QgroupUsage};
use crate::error;
use crate::stamp::{XATTR_PV_UID, XATTR_VOLUME, XATTR_VOLUME_LEGACY};

/// Which backend a driver instance runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BackendKind {
    /// Volumes are btrfs subvolumes; snapshots are btrfs snapshots.
    Btrfs,
    /// Volumes are plain directories; snapshots are reflink (or copy)
    /// trees; capacity is advisory.
    Portable,
}

impl BackendKind {
    /// Lower-case name (`btrfs` / `portable`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Btrfs => "btrfs",
            Self::Portable => "portable",
        }
    }
}

/// Requested backend.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum BackendSelection {
    /// btrfs when the storage root is on btrfs and the CLI works, portable
    /// otherwise.
    #[default]
    Auto,
    /// btrfs (fails initialization when unavailable). With a fake
    /// [`crate::CommandRunner`] this drives the full btrfs state machine on
    /// any filesystem.
    Btrfs,
    /// Plain directories.
    Portable,
}

/// How capacity is enforced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuotaMode {
    /// Kernel-enforced btrfs qgroup or XFS project limits (`EDQUOT` on writes).
    Enforced,
    /// Recorded and reported (`NodeGetVolumeStats` flags overuse as an
    /// abnormal `VolumeCondition`), not kernel-enforced; carries why.
    Advisory(String),
}

impl QuotaMode {
    /// Whether the kernel enforces capacity limits.
    #[must_use]
    pub fn is_enforced(&self) -> bool {
        matches!(self, Self::Enforced)
    }
}

/// How a point-in-time copy was produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CloneMethod {
    /// `btrfs subvolume snapshot` (O(1), CoW).
    BtrfsSnapshot,
    /// Per-file `FICLONE` reflinks (O(metadata), CoW, space shared).
    Reflink,
    /// Byte copy (filesystem without reflink support; opt-in fallback).
    Copy,
}

impl CloneMethod {
    /// Lower-case name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BtrfsSnapshot => "btrfs-snapshot",
            Self::Reflink => "reflink",
            Self::Copy => "copy",
        }
    }
}

/// Statistics of one [`clone_tree_fd`] run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CloneStats {
    /// Regular files cloned (one per distinct inode).
    pub files: u64,
    /// Of which shared via `FICLONE`.
    pub reflinked: u64,
    /// Of which byte-copied.
    pub copied: u64,
    /// Apparent bytes.
    pub bytes: u64,
    /// Always zero for successful clones. Unsupported entries abort the walk.
    pub skipped: u64,
    /// Order-independent fingerprint of the source tree as it was read
    /// (path, inode, size, mode and `ctime` of every entry): compare with a
    /// later [`scan_tree_fd`] to detect concurrent source mutation.
    pub fingerprint: u64,
}

impl CloneStats {
    /// `Reflink` unless any file had to be byte-copied.
    #[must_use]
    pub fn method(&self) -> CloneMethod {
        if self.copied == 0 {
            CloneMethod::Reflink
        } else {
            CloneMethod::Copy
        }
    }
}

/// Result of [`scan_tree_fd`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreeScan {
    /// Apparent bytes of every regular file.
    pub bytes: u64,
    /// Entries (inodes) beneath the root.
    pub inodes: u64,
    /// Same fingerprint as [`CloneStats::fingerprint`].
    pub fingerprint: u64,
}

fn reflink_unsupported(e: &io::Error) -> bool {
    // EOPNOTSUPP, EXDEV, EINVAL, ENOTTY, ENOSYS
    matches!(e.raw_os_error(), Some(95 | 18 | 22 | 25 | 38))
}

/// Deepest directory nesting walked.
const MAX_TREE_DEPTH: usize = 1024;

const DIR_RDONLY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

#[allow(clippy::useless_conversion)]
fn dev_ino(st: &rfs::Stat) -> (u64, u64) {
    (u64::from(st.st_dev), u64::from(st.st_ino))
}

fn size_of_stat(st: &rfs::Stat) -> u64 {
    u64::try_from(st.st_size).unwrap_or(0)
}

/// FNV-1a of one entry; summed (wrapping) so the fingerprint does not
/// depend on `getdents` order.
fn entry_hash(path: &[u8], st: &rfs::Stat) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |bytes: &[u8]| {
        for b in bytes {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    eat(path);
    eat(&st.st_ino.to_le_bytes());
    eat(&st.st_size.to_le_bytes());
    eat(&st.st_mode.to_le_bytes());
    eat(&st.st_ctime.to_le_bytes());
    eat(&st.st_ctime_nsec.to_le_bytes());
    eat(&st.st_mtime.to_le_bytes());
    eat(&st.st_mtime_nsec.to_le_bytes());
    h
}

#[cold]
#[inline(never)]
fn changed_during_walk(what: &str) -> Status {
    error::status(
        Code::Aborted,
        format!("{what} changed while it was being read (concurrent modification); retry"),
    )
}

/// Opens `name` in the directory `dir` read-only with `O_NOFOLLOW |
/// O_DIRECTORY` and checks it is the very inode `expect` was `lstat`ed as.
fn open_child_dir(dir: BorrowedFd<'_>, name: &CStr, expect: &rfs::Stat) -> Result<OwnedFd, Status> {
    let fd = rfs::openat(dir, name, DIR_RDONLY, Mode::empty()).map_err(|e| match e {
        rfs_errno::LOOP | rfs_errno::NOTDIR | rfs_errno::NOENT => {
            changed_during_walk("source tree")
        }
        e => error::io("openat directory", &e.into()),
    })?;
    let st = rfs::fstat(&fd).map_err(|e| error::io("fstat", &e.into()))?;
    if dev_ino(&st) != dev_ino(expect) {
        return Err(changed_during_walk("source tree"));
    }
    Ok(fd)
}

/// One directory being walked.
struct Frame {
    dir: rfs::Dir,
    /// Clone destination (`None` for a scan).
    dst: Option<OwnedFd>,
    /// Length of the relative path of this directory in the path buffer.
    plen: usize,
    /// Source attributes applied to `dst` once its children are written.
    attrs: Option<rfs::Stat>,
}

impl Frame {
    fn open(
        fd: OwnedFd,
        dst: Option<OwnedFd>,
        plen: usize,
        attrs: Option<rfs::Stat>,
    ) -> Result<Self, Status> {
        let dir = rfs::Dir::new(fd).map_err(|e| error::io("opendir", &e.into()))?;
        Ok(Self {
            dir,
            dst,
            plen,
            attrs,
        })
    }
}

/// Reopens a pinned directory (also an `O_PATH` fd) for reading.
fn reopen_dir(fd: BorrowedFd<'_>) -> Result<OwnedFd, Status> {
    rfs::openat(fd, c".", DIR_RDONLY, Mode::empty())
        .map_err(|e| error::io("reopen directory", &e.into()))
}

/// First destination name for a multiply linked inode. Keep names instead
/// of open files so a tree with many hard links cannot exhaust the fd limit.
struct HardLink {
    parent: Vec<u8>,
    name: CString,
}

impl HardLink {
    fn link(&self, root: BorrowedFd<'_>, dir: BorrowedFd<'_>, name: &CStr) -> Result<(), Status> {
        use rfs::ResolveFlags;
        let parent = rfs::openat2(
            root,
            self.parent.as_slice(),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )
        .map_err(|e| error::io("open cloned hard link parent", &e.into()))?;
        rfs::linkat(
            &parent,
            self.name.as_c_str(),
            dir,
            name,
            rfs::AtFlags::empty(),
        )
        .map_err(|e| error::io("link cloned file", &e.into()))
    }
}

/// Links `name` in `dir` to an earlier destination copy of the same inode if
/// seen before, returning `true` when linked; otherwise records the first
/// destination path for any multiply-linked file or FIFO.
fn link_or_record_hardlink(
    links: &mut BTreeMap<(u64, u64), HardLink>,
    root: BorrowedFd<'_>,
    dir: BorrowedFd<'_>,
    parent_path: &[u8],
    name: &CStr,
    st: &rfs::Stat,
) -> Result<bool, Status> {
    if st.st_nlink <= 1 {
        return Ok(false);
    }
    if let Some(first) = links.get(&dev_ino(st)) {
        first.link(root, dir, name)?;
        return Ok(true);
    }
    links.insert(
        dev_ino(st),
        HardLink {
            parent: parent_path.to_vec(),
            name: name.to_owned(),
        },
    );
    Ok(false)
}

/// Finishes a completed directory frame in postorder: copies workload `user.*`
/// xattrs, applies mode/owner/timestamps, verifies root attributes on the
/// cloned volume root, and `fsync`s the directory fd.
fn finish_dir_frame(done: Frame, is_root: bool) -> Result<(), Status> {
    let Some(d) = done.dst else {
        return Ok(());
    };
    if let Some(st) = done.attrs {
        let sfd = done.dir.fd().map_err(|e| error::io("dirfd", &e.into()))?;
        copy_user_xattrs_fd(sfd, d.as_fd(), is_root)?;
        copy_attrs_fd(&d, &st)?;
        // PR52-A2-09-R2-01: verify cloned root permissions and ownership
        // before syncing so an inaccessible clone never becomes Ready.
        if is_root {
            verify_root_attrs(&d, &st)?;
        }
    }
    // Postorder includes the staged root.
    rfs::fsync(&d).map_err(|e| error::io("fsync clone directory", &e.into()))
}

/// Walks `src` (and, with `dst`, clones it). Every entry is reached with
/// `*at` syscalls relative to its already-verified parent directory fd and
/// opened with `O_NOFOLLOW`: a directory swapped for a symlink (or moved)
/// while the walk runs fails with `ABORTED` instead of being followed, so
/// the walk can never leave the tree it started in.
fn walk(
    src: BorrowedFd<'_>,
    dst: Option<BorrowedFd<'_>>,
    allow_copy: bool,
    stats: &mut CloneStats,
    scan: &mut TreeScan,
) -> Result<(), Status> {
    let dst_root = match dst {
        Some(d) => Some(reopen_dir(d)?),
        None => None,
    };
    let src_root = reopen_dir(src)?;
    let root_attrs = if dst_root.is_some() {
        Some(rfs::fstat(&src_root).map_err(|e| error::io("fstat clone source root", &e.into()))?)
    } else {
        None
    };
    let mut links = BTreeMap::<(u64, u64), HardLink>::new();
    let mut path: Vec<u8> = Vec::new();
    let mut stack = vec![Frame::open(src_root, dst_root, 0, root_attrs)?];
    loop {
        let depth = stack.len();
        let Some(top) = stack.last_mut() else {
            break;
        };
        let Some(entry) = top.dir.read() else {
            if let Some(done) = stack.pop() {
                finish_dir_frame(done, stack.is_empty())?;
            }
            continue;
        };
        let entry = entry.map_err(|e| error::io("getdents64", &e.into()))?;
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        path.truncate(top.plen);
        path.push(b'/');
        path.extend_from_slice(name.to_bytes());
        let sdir = top.dir.fd().map_err(|e| error::io("dirfd", &e.into()))?;
        let st = match rfs::statat(sdir, name, rfs::AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(rfs_errno::NOENT) => return Err(changed_during_walk("source tree")),
            Err(e) => return Err(error::io("fstatat", &e.into())),
        };
        let h = entry_hash(&path, &st);
        stats.fingerprint = stats.fingerprint.wrapping_add(h);
        scan.fingerprint = scan.fingerprint.wrapping_add(h);
        scan.inodes += 1;
        let ddir = top.dst.as_ref().map(AsFd::as_fd);
        match rfs::FileType::from_raw_mode(st.st_mode) {
            rfs::FileType::Directory => {
                if depth >= MAX_TREE_DEPTH {
                    return Err(error::status(
                        Code::FailedPrecondition,
                        format!("directory tree is deeper than {MAX_TREE_DEPTH} levels"),
                    ));
                }
                let child = open_child_dir(sdir, name, &st)?;
                let dchild = match ddir {
                    Some(d) => {
                        rfs::mkdirat(d, name, Mode::from_raw_mode(0o700))
                            .map_err(|e| error::io("mkdirat", &e.into()))?;
                        Some(
                            rfs::openat(d, name, DIR_RDONLY, Mode::empty())
                                .map_err(|e| error::io("open clone dir", &e.into()))?,
                        )
                    }
                    None => None,
                };
                let plen = path.len();
                stack.push(Frame::open(child, dchild, plen, Some(st))?);
            }
            rfs::FileType::Symlink => {
                if let (Some(root), Some(d)) = (dst, ddir) {
                    // PR52-A2-09-R4-01: preserve hard-linked symlink inodes
                    // using no-follow `linkat` (`AtFlags::empty()`).
                    let parent = path.get(1..top.plen).unwrap_or(b".");
                    if link_or_record_hardlink(&mut links, root, d, parent, name, &st)? {
                        continue;
                    }
                    clone_symlink(sdir, d, name, &st)?;
                }
            }
            rfs::FileType::RegularFile => {
                scan.bytes = scan.bytes.saturating_add(size_of_stat(&st));
                if let (Some(root), Some(d)) = (dst, ddir) {
                    let parent = path.get(1..top.plen).unwrap_or(b".");
                    if link_or_record_hardlink(&mut links, root, d, parent, name, &st)? {
                        continue;
                    }
                    clone_file_at(sdir, d, name, &st, allow_copy, stats)?;
                }
            }
            rfs::FileType::Fifo => {
                if let (Some(root), Some(d)) = (dst, ddir) {
                    let parent = path.get(1..top.plen).unwrap_or(b".");
                    if link_or_record_hardlink(&mut links, root, d, parent, name, &st)? {
                        continue;
                    }
                    rfs::mkfifoat(d, name, Mode::RUSR)
                        .map_err(|e| error::io("create cloned FIFO", &e.into()))?;
                    let fifo = rfs::openat(
                        d,
                        name,
                        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|e| error::io("open cloned FIFO", &e.into()))?;
                    copy_attrs_fd(&fifo, &st)?;
                }
            }
            kind if ddir.is_some() => {
                return Err(error::status(
                    Code::FailedPrecondition,
                    format!("cannot clone unsupported {kind:?} entry {name:?}"),
                ));
            }
            _ => {} // Usage and fingerprint scans still count special entries.
        }
    }
    Ok(())
}

fn clone_symlink(
    sdir: BorrowedFd<'_>,
    ddir: BorrowedFd<'_>,
    name: &CStr,
    st: &rfs::Stat,
) -> Result<(), Status> {
    let target =
        rfs::readlinkat(sdir, name, Vec::new()).map_err(|e| error::io("readlinkat", &e.into()))?;
    rfs::symlinkat(target.as_c_str(), ddir, name).map_err(|e| error::io("symlinkat", &e.into()))?;
    // Ownership of the link itself, best effort.
    rfs::chownat(
        ddir,
        name,
        Some(rfs::Uid::from_raw(st.st_uid)),
        Some(rfs::Gid::from_raw(st.st_gid)),
        rfs::AtFlags::SYMLINK_NOFOLLOW,
    )
    .ok();
    Ok(())
}

fn clone_file_at(
    sdir: BorrowedFd<'_>,
    ddir: BorrowedFd<'_>,
    name: &CStr,
    st: &rfs::Stat,
    allow_copy: bool,
    stats: &mut CloneStats,
) -> Result<(), Status> {
    let src = rfs::openat(
        sdir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|e| match e {
        rfs_errno::LOOP | rfs_errno::NOENT => changed_during_walk("source tree"),
        e => error::io("open source", &e.into()),
    })?;
    let fst = rfs::fstat(&src).map_err(|e| error::io("fstat", &e.into()))?;
    if dev_ino(&fst) != dev_ino(st)
        || rfs::FileType::from_raw_mode(fst.st_mode) != rfs::FileType::RegularFile
    {
        return Err(changed_during_walk("source tree"));
    }
    let dst = rfs::openat(
        ddir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| error::io("create clone", &e.into()))?;
    let mut src = File::from(src);
    let mut dst = File::from(dst);
    let len = size_of_stat(&fst);
    stats.files += 1;
    stats.bytes += len;
    match rfs::ioctl_ficlone(&dst, &src) {
        Ok(()) => stats.reflinked += 1,
        Err(errno) => {
            let e = io::Error::from(errno);
            if len == 0 {
                // Nothing to share: an empty file is trivially identical.
                stats.reflinked += 1;
            } else if !reflink_unsupported(&e) {
                return Err(error::io("FICLONE", &e));
            } else if !allow_copy {
                return Err(error::status(
                    Code::FailedPrecondition,
                    format!(
                        "reflink of {} unsupported on this filesystem ({e}) and the copy \
                         fallback is disabled",
                        name.to_string_lossy()
                    ),
                ));
            } else {
                io::copy(&mut src, &mut dst).map_err(|e| error::io("copy", &e))?;
                stats.copied += 1;
            }
        }
    }
    copy_user_xattrs_fd(src.as_fd(), dst.as_fd(), false)?;
    copy_attrs_fd(&dst, &fst)?;
    dst.sync_all().map_err(|e| error::io("fsync clone", &e))
}

/// Lists NUL-delimited xattr names on `src`, returning `Ok(None)` when the
/// inode has none or the source filesystem does not support xattrs.
fn list_xattr_names(src: BorrowedFd<'_>) -> Result<Option<Vec<u8>>, Status> {
    let mut len = match rfs::flistxattr_query(src) {
        Ok(0) | Err(rfs_errno::OPNOTSUPP | rfs_errno::NOSYS) => return Ok(None),
        Ok(n) => n,
        Err(e) => return Err(error::io("flistxattr clone source", &e.into())),
    };
    for _ in 0..4 {
        let mut buf = vec![0u8; len];
        match rfs::flistxattr(src, &mut buf) {
            Ok(0) | Err(rfs_errno::OPNOTSUPP | rfs_errno::NOSYS) => return Ok(None),
            Ok(n) => {
                buf.truncate(n);
                return Ok(Some(buf));
            }
            Err(rfs_errno::RANGE) => {
                len = match rfs::flistxattr_query(src) {
                    Ok(0) | Err(rfs_errno::OPNOTSUPP | rfs_errno::NOSYS) => return Ok(None),
                    Ok(n) => n,
                    Err(e) => return Err(error::io("flistxattr clone source", &e.into())),
                };
            }
            Err(e) => return Err(error::io("flistxattr clone source", &e.into())),
        }
    }
    Err(changed_during_walk("source tree"))
}

/// Reads a single extended attribute `name` from `src`.
fn read_xattr_value(src: BorrowedFd<'_>, name: &CStr) -> Result<Vec<u8>, Status> {
    let mut len = match rfs::fgetxattr_query(src, name) {
        Ok(0) => return Ok(Vec::new()),
        Ok(n) => n,
        Err(rfs_errno::NODATA) => return Err(changed_during_walk("source tree")),
        Err(e) => return Err(error::io("fgetxattr clone source", &e.into())),
    };
    for _ in 0..4 {
        let mut buf = vec![0u8; len];
        match rfs::fgetxattr(src, name, &mut buf) {
            Ok(n) => {
                buf.truncate(n);
                return Ok(buf);
            }
            Err(rfs_errno::RANGE) => {
                len = match rfs::fgetxattr_query(src, name) {
                    Ok(0) => return Ok(Vec::new()),
                    Ok(n) => n,
                    Err(rfs_errno::NODATA) => return Err(changed_during_walk("source tree")),
                    Err(e) => return Err(error::io("fgetxattr clone source", &e.into())),
                };
            }
            Err(rfs_errno::NODATA) => return Err(changed_during_walk("source tree")),
            Err(e) => return Err(error::io("fgetxattr clone source", &e.into())),
        }
    }
    Err(changed_during_walk("source tree"))
}

/// Preserves workload `user.*` extended attributes from `src` to `dst` before
/// `copy_attrs_fd` and `fsync` (PR52-A2-09-R4-02).
///
/// On the cloned volume root (`is_root == true`), the driver's own
/// `user.rustkube.*` identity stamps are skipped so the destination keeps its
/// own provisioning stamp. If `src` carries workload `user.*` attributes that
/// cannot be set on `dst`, cloning fails with `FAILED_PRECONDITION` so the
/// provisioner rolls back instead of silently dropping application data.
fn copy_user_xattrs_fd(
    src: BorrowedFd<'_>,
    dst: BorrowedFd<'_>,
    is_root: bool,
) -> Result<(), Status> {
    let Some(names) = list_xattr_names(src)? else {
        return Ok(());
    };
    for raw_name in names.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        if !raw_name.starts_with(b"user.") {
            continue;
        }
        if is_root
            && (raw_name == XATTR_VOLUME.as_bytes()
                || raw_name == XATTR_VOLUME_LEGACY.as_bytes()
                || raw_name == XATTR_PV_UID.as_bytes())
        {
            continue;
        }
        let Ok(cname) = CString::new(raw_name) else {
            return Err(error::status(
                Code::FailedPrecondition,
                "invalid extended attribute name on clone source",
            ));
        };
        let val = read_xattr_value(src, cname.as_c_str())?;
        rfs::fsetxattr(dst, cname.as_c_str(), &val, rfs::XattrFlags::empty()).map_err(
            |e| match e {
                rfs_errno::OPNOTSUPP
                | rfs_errno::NOSYS
                | rfs_errno::PERM
                | rfs_errno::ACCESS
                | rfs_errno::NOSPC => error::status(
                    Code::FailedPrecondition,
                    format!(
                        "cannot preserve extended attribute {} on clone destination: {e}",
                        cname.to_string_lossy()
                    ),
                ),
                other => error::io("fsetxattr clone destination", &other.into()),
            },
        )?;
    }
    Ok(())
}

fn copy_attrs_fd(fd: impl AsFd, st: &rfs::Stat) -> Result<(), Status> {
    // Best effort: an unprivileged driver cannot chown to other users.
    drop(std::os::unix::fs::fchown(
        &fd,
        Some(st.st_uid),
        Some(st.st_gid),
    ));
    rfs::fchmod(&fd, Mode::from_raw_mode(st.st_mode & 0o7777))
        .map_err(|e| error::io("chmod clone", &e.into()))?;
    let times = rfs::Timestamps {
        last_access: rfs::Timespec {
            tv_sec: st.st_atime,
            tv_nsec: st
                .st_atime_nsec
                .try_into()
                .map_err(|e| error::internal("clone atime", e))?,
        },
        last_modification: rfs::Timespec {
            tv_sec: st.st_mtime,
            tv_nsec: st
                .st_mtime_nsec
                .try_into()
                .map_err(|e| error::internal("clone mtime", e))?,
        },
    };
    rfs::futimens(fd, &times).map_err(|e| error::io("set clone timestamps", &e.into()))
}

fn verify_root_attrs(fd: impl AsFd, expected: &rfs::Stat) -> Result<(), Status> {
    let actual = rfs::fstat(fd).map_err(|e| error::io("fstat cloned root", &e.into()))?;
    let want_mode = expected.st_mode & 0o7777;
    let got_mode = actual.st_mode & 0o7777;
    if got_mode != want_mode || actual.st_uid != expected.st_uid || actual.st_gid != expected.st_gid
    {
        return Err(error::status(
            Code::FailedPrecondition,
            format!(
                "cloned root attributes mismatch: expected mode={want_mode:04o} uid={} gid={}, \
                 got mode={got_mode:04o} uid={} gid={}",
                expected.st_uid, expected.st_gid, actual.st_uid, actual.st_gid
            ),
        ));
    }
    Ok(())
}

/// Clones the directory tree pinned by `src` into the (existing, empty)
/// directory pinned by `dst` without following symlinks: regular files via
/// `FICLONE` (falling back to a byte copy only when `allow_copy`),
/// regular hard links preserved, directories and FIFOs recreated,
/// symlinks recreated verbatim, modes preserved,
/// ownership preserved best-effort. Both fds may be `O_PATH`.
///
/// # Errors
/// I/O failures; `FAILED_PRECONDITION` when a reflink is impossible and
/// `allow_copy` is false or an entry is unsupported; `ABORTED` when
/// the source changed under the walk.
pub fn clone_tree_fd(
    src: BorrowedFd<'_>,
    dst: BorrowedFd<'_>,
    allow_copy: bool,
) -> Result<CloneStats, Status> {
    let mut stats = CloneStats::default();
    walk(
        src,
        Some(dst),
        allow_copy,
        &mut stats,
        &mut TreeScan::default(),
    )?;
    Ok(stats)
}

/// Apparent size, inode count and fingerprint of the tree pinned by `root`
/// (symlinks never followed). Deterministic across filesystems, so
/// portable-mode quota semantics do not depend on block allocation.
///
/// # Errors
/// I/O failures; `ABORTED` when the tree changed under the walk.
pub fn scan_tree_fd(root: BorrowedFd<'_>) -> Result<TreeScan, Status> {
    let mut scan = TreeScan::default();
    walk(root, None, false, &mut CloneStats::default(), &mut scan)?;
    Ok(scan)
}

fn open_path_dir(p: &Path) -> Result<OwnedFd, Status> {
    rfs::open(p, DIR_RDONLY, Mode::empty())
        .map_err(|e| error::io(&format!("open {}", p.display()), &e.into()))
}

/// [`clone_tree_fd`] between two directory paths (final components not
/// followed). Used by the simulated btrfs CLI.
///
/// # Errors
/// As [`clone_tree_fd`].
pub fn clone_tree(src: &Path, dst: &Path, allow_copy: bool) -> Result<CloneStats, Status> {
    let (s, d) = (open_path_dir(src)?, open_path_dir(dst)?);
    clone_tree_fd(s.as_fd(), d.as_fd(), allow_copy)
}

/// `(bytes, inodes)` of [`scan_tree_fd`] for a directory path.
///
/// # Errors
/// As [`scan_tree_fd`].
pub fn tree_usage(root: &Path) -> Result<(u64, u64), Status> {
    let fd = open_path_dir(root)?;
    scan_tree_fd(fd.as_fd()).map(|s| (s.bytes, s.inodes))
}

/// `statvfs` capacity of the filesystem holding `path`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FsCapacity {
    /// Total bytes.
    pub total: u64,
    /// Bytes available to unprivileged writers.
    pub available: u64,
    /// Total inodes.
    pub inodes: u64,
    /// Free inodes.
    pub inodes_free: u64,
}

/// `statvfs(path)`.
///
/// # Errors
/// I/O failures.
pub fn fs_capacity(path: &Path) -> Result<FsCapacity, Status> {
    let v = rfs::statvfs(path).map_err(|e| error::io("statvfs", &e.into()))?;
    Ok(FsCapacity {
        total: v.f_blocks.saturating_mul(v.f_frsize),
        available: v.f_bavail.saturating_mul(v.f_frsize),
        inodes: v.f_files,
        inodes_free: v.f_favail,
    })
}

/// Whether `path` lives on btrfs (`statfs` magic).
#[must_use]
#[allow(
    trivial_numeric_casts,
    clippy::cast_possible_wrap,
    clippy::unnecessary_cast
)]
pub fn is_btrfs(path: &Path) -> bool {
    // `f_type`'s integer type differs per architecture (as in `rk-mount`).
    rfs::statfs(path).is_ok_and(|s| s.f_type as i64 == BTRFS_SUPER_MAGIC)
}

/// Whether the directory `fd` pins (`O_PATH` is enough) is a btrfs
/// subvolume root on the real kernel: on a btrfs filesystem
/// (`fstatfs`) and inode 256.
///
/// # Errors
/// `fstat` / `fstatfs` failures (never mapped to `false`).
#[allow(
    trivial_numeric_casts,
    clippy::cast_possible_wrap,
    clippy::unnecessary_cast,
    clippy::useless_conversion
)]
pub fn is_btrfs_subvol_root(fd: BorrowedFd<'_>) -> Result<bool, Status> {
    let st = rfs::fstat(fd).map_err(|e| error::io("fstat", &e.into()))?;
    if u64::from(st.st_ino) != crate::btrfs::BTRFS_SUBVOL_ROOT_INO {
        return Ok(false);
    }
    let fs = rfs::fstatfs(fd).map_err(|e| error::io("fstatfs", &e.into()))?;
    Ok(fs.f_type as i64 == BTRFS_SUPER_MAGIC)
}

/// The volume store.
#[derive(Debug)]
pub struct Storage {
    xfs: Option<crate::xfs::Pool>,
    kind: BackendKind,
    quota: QuotaMode,
    btrfs: Option<Btrfs>,
    allow_copy: bool,
}

impl Storage {
    /// Picks and initializes the backend for `root`.
    ///
    /// On btrfs, `btrfs quota enable` is attempted once; when it fails
    /// (unprivileged driver) the backend stays btrfs with
    /// [`QuotaMode::Advisory`] unless `require_quota`.
    ///
    /// # Errors
    /// `FAILED_PRECONDITION` when btrfs was demanded but is unavailable, or
    /// quotas were demanded but cannot be enabled.
    pub fn init(
        root: &Path,
        selection: BackendSelection,
        btrfs: Btrfs,
        require_quota: bool,
        allow_copy: bool,
    ) -> Result<Self, Status> {
        let kind = match selection {
            BackendSelection::Portable => BackendKind::Portable,
            BackendSelection::Btrfs => {
                btrfs.version().map_err(|e| {
                    error::status(
                        Code::FailedPrecondition,
                        format!("btrfs backend requested but the btrfs CLI is unusable: {e}"),
                    )
                })?;
                BackendKind::Btrfs
            }
            BackendSelection::Auto => {
                if is_btrfs(root) && btrfs.version().is_ok() {
                    BackendKind::Btrfs
                } else {
                    BackendKind::Portable
                }
            }
        };
        let xfs = crate::xfs::Pool::configured(root)?;
        let quota = match kind {
            BackendKind::Portable if xfs.is_some() => QuotaMode::Enforced,
            BackendKind::Portable => {
                QuotaMode::Advisory("portable backend: no kernel quota".to_owned())
            }
            BackendKind::Btrfs => match btrfs.quota_enable(root) {
                Ok(()) => QuotaMode::Enforced,
                Err(e) => QuotaMode::Advisory(format!("btrfs quota enable failed: {e}")),
            },
        };
        if require_quota && !quota.is_enforced() {
            return Err(error::status(
                Code::FailedPrecondition,
                format!("enforced capacity quotas are required but unavailable: {quota:?}"),
            ));
        }
        Ok(Self {
            xfs,
            kind,
            quota,
            btrfs: (kind == BackendKind::Btrfs).then_some(btrfs),
            allow_copy,
        })
    }

    /// Backend in use.
    #[must_use]
    pub fn kind(&self) -> BackendKind {
        self.kind
    }

    /// Quota mode.
    #[must_use]
    pub fn quota(&self) -> &QuotaMode {
        &self.quota
    }

    /// Whether the byte-copy fallback is permitted for snapshots / clones.
    #[must_use]
    pub fn allow_copy(&self) -> bool {
        self.allow_copy
    }

    fn btrfs(&self) -> Option<&Btrfs> {
        self.btrfs.as_ref()
    }

    /// Creates an empty volume at `path` (subvolume on btrfs). Returns
    /// whether it is a subvolume. Exclusive: an existing `path` fails with
    /// `ALREADY_EXISTS` and is never touched.
    ///
    /// # Errors
    /// Backend failures.
    pub fn create_empty(&self, path: &Path) -> Result<bool, Status> {
        match self.btrfs() {
            Some(b) => b.subvolume_create(path).map(|()| true),
            None => std::fs::create_dir(path)
                .map(|()| false)
                .map_err(|e| error::io("mkdir volume", &e)),
        }
    }

    /// Whether a point-in-time copy of a source (`src_is_subvolume`) is an
    /// O(1) `btrfs subvolume snapshot` on this backend.
    #[must_use]
    pub fn snapshots_natively(&self, src_is_subvolume: bool) -> bool {
        self.btrfs.is_some() && src_is_subvolume
    }

    /// `btrfs subvolume snapshot [-r] src dst` (`dst` must not exist).
    ///
    /// # Errors
    /// Backend failures; `FAILED_PRECONDITION` on the portable backend.
    pub fn snapshot_subvolume(&self, src: &Path, dst: &Path, readonly: bool) -> Result<(), Status> {
        match self.btrfs() {
            Some(b) => b.subvolume_snapshot(src, dst, readonly),
            None => Err(error::status(
                Code::FailedPrecondition,
                "subvolume snapshots need the btrfs backend",
            )),
        }
    }

    /// Proves that the subvolume `snap` (a fresh `btrfs subvolume snapshot`)
    /// was cut from exactly the subvolume `src` pins: `snap`'s
    /// `parent_uuid` must *positively* equal `src`'s `uuid`, both read with
    /// the unprivileged `BTRFS_IOC_GET_SUBVOL_INFO` directly on the held
    /// fds (no path is resolved, no `CAP_SYS_ADMIN` needed). There is no
    /// skip: a permission or I/O failure, a non-snapshot, or a mismatch
    /// fails the creation (the caller rolls the snapshot back) before it
    /// is installed or sealed.
    ///
    /// # Errors
    /// `ABORTED` on a mismatch; the ioctl's classified error otherwise;
    /// `FAILED_PRECONDITION` without the btrfs backend.
    pub fn verify_snapshot_origin(
        &self,
        src: BorrowedFd<'_>,
        snap: BorrowedFd<'_>,
    ) -> Result<(), Status> {
        let Some(b) = self.btrfs() else {
            return Err(error::status(
                Code::FailedPrecondition,
                "native snapshot origin cannot be proven without the btrfs backend",
            ));
        };
        let source = b.subvolume_info(src)?;
        let copy = b.subvolume_info(snap)?;
        if copy.parent_uuid.as_deref() == Some(source.uuid.as_str()) {
            return Ok(());
        }
        Err(error::status(
            Code::Aborted,
            format!(
                "the new snapshot's Parent UUID {:?} is not the pinned source subvolume's UUID \
                 {} (the source was replaced while it was being snapshotted); rolled back",
                copy.parent_uuid, source.uuid
            ),
        ))
    }

    /// UUID of the btrfs subvolume root pinned by `fd` (its persistent
    /// identity: unlike `(st_dev, st_ino)` — always inode 256, anonymous
    /// device numbers reused — it never repeats). `None` on the portable
    /// backend.
    ///
    /// # Errors
    /// The ioctl's classified error.
    pub fn subvolume_uuid(&self, fd: BorrowedFd<'_>) -> Result<Option<String>, Status> {
        match self.btrfs() {
            Some(b) => b.subvolume_info(fd).map(|i| Some(i.uuid)),
            None => Ok(None),
        }
    }

    /// UUID of the btrfs subvolume whose **root** `fd` pins, on any
    /// backend: `Ok(None)` only when `fd` provably is not a subvolume root
    /// (not on btrfs, or not inode 256 — simulated subvolumes are asked of
    /// the configured runner). Used for directories the driver did not
    /// create (adopted local-path data, legacy records), which may be
    /// subvolumes even when the storage backend is portable.
    ///
    /// # Errors
    /// The classified ioctl error for a subvolume root whose UUID could not
    /// be read (`EPERM` / `EACCES` included — never mapped to `None`);
    /// `fstat` / `fstatfs` failures.
    pub fn subvolume_root_uuid(&self, fd: BorrowedFd<'_>) -> Result<Option<String>, Status> {
        if let Some(b) = self.btrfs() {
            return match b.subvolume_info(fd) {
                Ok(info) => Ok(Some(info.uuid)),
                Err(e) if e.code() == Code::FailedPrecondition && !is_btrfs_subvol_root(fd)? => {
                    Ok(None)
                }
                Err(e) => Err(e),
            };
        }
        if !is_btrfs_subvol_root(fd)? {
            return Ok(None);
        }
        crate::btrfs::subvolume_info_of_fd(fd)
            .map(|info| Some(info.uuid))
            .map_err(|e| crate::btrfs::subvol_info_error(&e))
    }

    /// Seals a cloned subvolume read-only (no-op for directories).
    ///
    /// # Errors
    /// Backend failures.
    pub fn seal_readonly(&self, path: &Path, subvolume: bool) -> Result<(), Status> {
        match (self.btrfs(), subvolume) {
            (Some(b), true) => b.set_readonly(path, true),
            _ => Ok(()),
        }
    }

    /// Whether the directory pinned by `fd` is a btrfs subvolume root
    /// (inode 256) on the btrfs backend: used to roll back storage whose
    /// record predates the type being known.
    #[must_use]
    pub fn is_subvolume_root(&self, fd: BorrowedFd<'_>) -> bool {
        self.btrfs.is_some()
            && rfs::fstat(fd).is_ok_and(|st| dev_ino(&st).1 == crate::btrfs::BTRFS_SUBVOL_ROOT_INO)
    }

    /// Deletes the directory / subvolume `name` of the pinned directory
    /// `parent`, which the caller opened as `entry` and verified to be the
    /// recorded inode (`abs` is its absolute path, for messages only).
    ///
    /// Fully fd-anchored ([`remove_pinned_dir`]): `name` is first moved
    /// into a private `0700` trash slot this removal creates exclusively
    /// (under the driver's own `trash` root, or — across filesystems — a
    /// `0700` sibling of `name`), re-verified there, its contents removed
    /// relative to `entry`, and the final `unlinkat(AT_REMOVEDIR)` runs
    /// inside that private slot — no path is ever resolved again by name
    /// and nothing in a directory anyone else can write to is ever
    /// `rmdir`ed (an empty sibling slot is left in place). A subvolume is first
    /// made writable (`btrfs property set -ts /proc/<pid>/fd/<entry> ro
    /// false`: the CLI opens the pinned inode itself, owner-permitted) and
    /// is removed by `rmdir(2)` once empty (Linux >= 4.18), so no
    /// path-based `btrfs subvolume delete` is ever issued; its level-0
    /// qgroup (id read through the pinned fd before) is destroyed
    /// afterwards, best effort.
    ///
    /// # Errors
    /// Backend / I/O failures; `FAILED_PRECONDITION` when `name` no longer
    /// is the pinned inode.
    pub fn delete_entry(
        &self,
        parent: BorrowedFd<'_>,
        name: &str,
        entry: BorrowedFd<'_>,
        abs: &Path,
        subvolume: bool,
        trash: Option<BorrowedFd<'_>>,
    ) -> Result<(), Status> {
        let qgroup = self.make_removable(entry, subvolume)?;
        remove_pinned_dir(parent, name, entry, abs, trash)?;
        self.drop_qgroup(parent, qgroup);
        Ok(())
    }

    /// Makes the subvolume `entry` pins writable (no-op for directories)
    /// and returns its level-0 qgroup id (enforced quotas only).
    fn make_removable(
        &self,
        entry: BorrowedFd<'_>,
        subvolume: bool,
    ) -> Result<Option<u64>, Status> {
        let mut qgroup = None;
        if let (Some(b), true) = (self.btrfs(), subvolume) {
            let pinned = crate::confine::proc_fd_path(entry);
            if self.quota.is_enforced() {
                qgroup = b.qgroup_show(&pinned).ok().map(|q| q.subvol_id);
            }
            match b.set_readonly(&pinned, false) {
                Ok(()) => {}
                // Not a subvolume after all (legacy / intended-type
                // record: "not a subvolume", or `EINVAL` from the
                // subvolume-flags ioctl): a plain directory.
                Err(e) if matches!(e.code(), Code::FailedPrecondition | Code::InvalidArgument) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(qgroup)
    }

    fn drop_qgroup(&self, anywhere: BorrowedFd<'_>, qgroup: Option<u64>) {
        if let (Some(b), Some(id)) = (self.btrfs(), qgroup) {
            // The kernel may already have dropped it (newer kernels
            // auto-remove); a leftover qgroup only wastes accounting.
            drop(b.qgroup_destroy(id, &crate::confine::proc_fd_path(anywhere)));
        }
    }

    /// Finishes a removal interrupted after `name` was moved into its
    /// private trash slot (a crash between [`remove_pinned_dir`]'s rename
    /// and its final `unlinkat`): looks for the slot `name` under `trash`
    /// and for the `0700` sibling slot of `name` in `parent`, and removes a
    /// slot's `entry` only if `owns` accepts its identity (the caller
    /// compares with the persisted record). Returns whether anything was
    /// found. An emptied slot is removed only from the driver's own trash
    /// root; the (empty, private) sibling slot in `parent` is left.
    ///
    /// # Errors
    /// I/O failures; `FAILED_PRECONDITION` when a slot is not private or
    /// holds an entry `owns` rejects (left untouched).
    pub fn reap_trash(
        &self,
        parent: BorrowedFd<'_>,
        name: &str,
        trash: Option<BorrowedFd<'_>>,
        subvolume: bool,
        owns: &dyn Fn(BorrowedFd<'_>) -> Result<bool, Status>,
    ) -> Result<bool, Status> {
        let sibling = sibling_slot_name(name);
        let slots = [
            (trash, name, SlotHome::TrashRoot),
            (Some(parent), sibling.as_str(), SlotHome::External),
        ];
        let mut found = false;
        for (dir, slot, home) in slots {
            let Some(dir) = dir else { continue };
            let Some(slot_fd) = open_private_dir(dir, slot)? else {
                continue;
            };
            found = true;
            match open_dir_path(slot_fd.as_fd(), TRASH_ENTRY) {
                Ok(entry) => {
                    if !owns(entry.as_fd())? {
                        return Err(error::status(
                            Code::FailedPrecondition,
                            format!(
                                "trash slot {slot} holds an entry that is not the recorded \
                                 directory; left for an operator"
                            ),
                        ));
                    }
                    let sub = subvolume || self.is_subvolume_root(entry.as_fd());
                    let qgroup = self.make_removable(entry.as_fd(), sub)?;
                    rk_mount::remove_dir_contents(entry.as_fd())
                        .map_err(|e| error::mount(&format!("empty trash slot {slot}"), &e))?;
                    match rfs::unlinkat(&slot_fd, TRASH_ENTRY, rfs::AtFlags::REMOVEDIR) {
                        Ok(()) | Err(rfs_errno::NOENT) => {}
                        Err(e) => return Err(error::io("rmdir trash entry", &e.into())),
                    }
                    self.drop_qgroup(dir, qgroup);
                }
                Err(rfs_errno::NOENT) => {}
                Err(e) => return Err(error::io("open trash entry", &e.into())),
            }
            remove_slot(dir, slot, slot_fd.as_fd(), home);
        }
        Ok(found)
    }

    pub(crate) fn uses_xfs(&self) -> bool {
        self.xfs.is_some()
    }

    pub(crate) fn initial_limit(
        &self,
        fd: BorrowedFd<'_>,
        subvolume: bool,
        bytes: u64,
    ) -> Result<bool, Status> {
        if let Some(pool) = &self.xfs {
            return pool.limit(fd, bytes, true);
        }
        self.set_quota(fd, subvolume, Some(bytes))
    }

    /// Applies `bytes` as the kernel quota of the subvolume pinned by
    /// `fd` (`None` lifts it). No-op (returns `false`) unless quotas are
    /// enforced and it is a subvolume; `true` means the limit is now
    /// enforced.
    ///
    /// The caller opened `fd` and verified on it that it is the recorded
    /// subvolume (full identity + subvolume UUID). `btrfs qgroup limit` is
    /// handed only `/proc/<pid>/fd/<n>` of that very fd (kept open by the
    /// borrow until the CLI has exited), never a path that could be renamed
    /// or swapped between the verification and the limit: there is no
    /// path-based variant.
    ///
    /// # Errors
    /// Backend failures.
    pub fn set_quota(
        &self,
        fd: BorrowedFd<'_>,
        subvolume: bool,
        bytes: Option<u64>,
    ) -> Result<bool, Status> {
        if let Some(pool) = &self.xfs {
            return pool.limit(
                fd,
                bytes.ok_or_else(|| error::invalid("XFS volumes require a limit"))?,
                false,
            );
        }
        match (self.btrfs(), subvolume && self.quota.is_enforced()) {
            (Some(b), true) => b
                .qgroup_limit(bytes, &crate::confine::proc_fd_path(fd))
                .map(|()| true),
            _ => Ok(false),
        }
    }

    /// Kernel qgroup accounting for an enforced subvolume.
    ///
    /// # Errors
    /// Backend failures.
    pub fn qgroup(&self, path: &Path, subvolume: bool) -> Result<Option<QgroupUsage>, Status> {
        match (self.btrfs(), subvolume && self.quota.is_enforced()) {
            (Some(b), true) => b.qgroup_show(path).map(Some),
            _ => Ok(None),
        }
    }

    /// Used bytes / inodes of the volume pinned by `fd` (at `path`): the
    /// kernel's qgroup `rfer` for enforced subvolumes (what the quota is
    /// enforced against), the apparent tree size otherwise. Errors are
    /// returned, never papered over.
    ///
    /// # Errors
    /// I/O / backend failures.
    pub fn usage(
        &self,
        fd: BorrowedFd<'_>,
        path: &Path,
        subvolume: bool,
    ) -> Result<(u64, u64), Status> {
        let scan = scan_tree_fd(fd)?;
        Ok(match self.qgroup(path, subvolume)? {
            Some(q) => (q.referenced, scan.inodes),
            None => (scan.bytes, scan.inodes),
        })
    }
}

/// Name of the driver's private trash root under its storage root.
pub const TRASH_DIR: &str = ".trash";

/// Name the removed entry gets inside its private trash slot.
pub const TRASH_ENTRY: &str = "entry";

/// The `0700` sibling trash slot used for `name` when the driver's trash
/// root is on another filesystem (`EXDEV`).
#[must_use]
pub fn sibling_slot_name(name: &str) -> String {
    format!("{name}.trash")
}

fn open_dir_path(dir: BorrowedFd<'_>, name: &str) -> Result<OwnedFd, rfs_errno> {
    rfs::openat(
        dir,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

#[cold]
#[inline(never)]
fn not_private(name: &str, why: &str) -> Status {
    error::status(
        Code::FailedPrecondition,
        format!("{name} is not a private driver directory ({why}); refusing to use it"),
    )
}

/// Opens the directory `name` of `dir` (never following a symlink) and
/// checks it is private to this driver: owned by the effective uid with no
/// group / other permission bits. `None` when it does not exist.
///
/// # Errors
/// I/O failures; `FAILED_PRECONDITION` for a directory that is not private.
pub fn open_private_dir(dir: BorrowedFd<'_>, name: &str) -> Result<Option<OwnedFd>, Status> {
    let fd = match open_dir_path(dir, name) {
        Ok(fd) => fd,
        Err(rfs_errno::NOENT) => return Ok(None),
        Err(rfs_errno::LOOP | rfs_errno::NOTDIR) => {
            return Err(not_private(name, "not a directory"));
        }
        Err(e) => return Err(error::io(&format!("open {name}"), &e.into())),
    };
    let st = rfs::fstat(&fd).map_err(|e| error::io("fstat", &e.into()))?;
    if st.st_uid != rk_mount::rustix::process::geteuid().as_raw() {
        return Err(not_private(name, "owned by another user"));
    }
    if st.st_mode & 0o077 != 0 {
        return Err(not_private(name, "accessible to other users"));
    }
    Ok(Some(fd))
}

/// Creates the private (`0700`) directory `name` in `dir` *exclusively*
/// (`mkdirat`: an existing entry fails with `ALREADY_EXISTS` and is never
/// reused) and opens it (verified private, see [`open_private_dir`]).
///
/// # Errors
/// I/O failures; `ALREADY_EXISTS`.
pub fn create_private_dir(dir: BorrowedFd<'_>, name: &str) -> Result<OwnedFd, Status> {
    rfs::mkdirat(dir, name, Mode::from_raw_mode(0o700)).map_err(|e| match e {
        rfs_errno::EXIST => error::status(
            Code::AlreadyExists,
            format!("private directory {name} already exists"),
        ),
        e => error::io(&format!("mkdir {name}"), &e.into()),
    })?;
    open_private_dir(dir, name)?
        .ok_or_else(|| error::status(Code::Aborted, format!("{name} vanished after mkdir")))
}

/// Opens (creating it `0700` if missing) the driver's private trash root
/// [`TRASH_DIR`] in the directory `root` pins.
///
/// # Errors
/// As [`open_private_dir`].
pub fn open_trash_root(root: BorrowedFd<'_>) -> Result<OwnedFd, Status> {
    match rfs::mkdirat(root, TRASH_DIR, Mode::from_raw_mode(0o700)) {
        Ok(()) | Err(rfs_errno::EXIST) => {}
        Err(e) => return Err(error::io("create trash root", &e.into())),
    }
    open_private_dir(root, TRASH_DIR)?.ok_or_else(|| {
        error::status(
            Code::Aborted,
            "the trash root vanished after it was created",
        )
    })
}

/// Where a private trash slot lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotHome {
    /// The driver's own `0700` trash root (`<storage>/.trash`): nobody else
    /// can create, rename or replace entries in it.
    TrashRoot,
    /// The `0700` sibling slot inside the removed entry's parent (the
    /// cross-filesystem fallback), which may be an external directory other
    /// users can write to (a local-path root).
    External,
}

/// Removes the (empty) private slot `slot` of `dir` if it still is the
/// pinned `slot_fd` — **only** inside the driver's exclusively owned trash
/// root. A sibling slot in an external parent is left in place (empty,
/// `0700`, ours): its name could be swapped between the `statat` check and
/// the `unlinkat` by anyone who can write to that parent, so no by-name
/// `rmdir` is ever issued there. The next removal of the same record
/// reuses it ([`remove_pinned_dir`]).
fn remove_slot(dir: BorrowedFd<'_>, slot: &str, slot_fd: BorrowedFd<'_>, home: SlotHome) {
    if home != SlotHome::TrashRoot {
        return;
    }
    let pinned = rfs::fstat(slot_fd).map(|st| dev_ino(&st));
    let named = rfs::statat(dir, slot, rfs::AtFlags::SYMLINK_NOFOLLOW).map(|st| dev_ino(&st));
    if let (Ok(p), Ok(n)) = (pinned, named) {
        if p == n {
            rfs::unlinkat(dir, slot, rfs::AtFlags::REMOVEDIR).ok();
        }
    }
}

/// A private trash slot used by one removal.
struct Slot<'a> {
    /// Directory holding the slot (the trash root or `parent`).
    dir: BorrowedFd<'a>,
    name: String,
    fd: OwnedFd,
    home: SlotHome,
}

impl Slot<'_> {
    fn remove(&self) {
        remove_slot(self.dir, &self.name, self.fd.as_fd(), self.home);
    }
}

/// The slot `name` of `dir`: created exclusively in the driver's trash
/// root; in an external parent, created exclusively or — when an earlier
/// removal of the same record left it there — reused if it is still a
/// private (`0700`, driver-owned) directory (a slot of anyone else's is
/// refused with `ALREADY_EXISTS`; an entry already inside it makes the
/// `RENAME_NOREPLACE` into it fail).
fn open_slot(dir: BorrowedFd<'_>, name: &str, home: SlotHome) -> Result<OwnedFd, Status> {
    match create_private_dir(dir, name) {
        Err(e) if e.code() == Code::AlreadyExists && home == SlotHome::External => {
            match open_private_dir(dir, name) {
                Ok(Some(fd)) => Ok(fd),
                _ => Err(e),
            }
        }
        other => other,
    }
}

/// Removes the directory `entry` pins — the entry `name` of `parent` —
/// anchored to the pinned inode, with the final `rmdir` confined to a
/// private directory no other user can write to:
///
/// 1. a `0700` slot is created exclusively (`mkdirat`) — `trash/<name>`
///    under the driver's private trash root, or, when that is on another
///    filesystem (`EXDEV`) or absent, the sibling `<name>.trash` of
///    `parent` (an empty private sibling slot left by an earlier removal
///    of the same record is reused) — and pinned by an fd;
/// 2. `name` is renamed into `slot/entry` (`RENAME_NOREPLACE`) and
///    re-verified there to be the pinned inode (a swapped-in foreign entry
///    is renamed back and left untouched: `FAILED_PRECONDITION`);
/// 3. its contents are removed relative to the verified `entry` fd
///    ([`rk_mount::remove_dir_contents`]: no symlink followed, no mount
///    crossed);
/// 4. `unlinkat(slot, "entry", AT_REMOVEDIR)` — inside the private slot,
///    so nothing placed at the original name (or anywhere else) can be
///    `rmdir`ed instead — and the empty slot is removed *only* when it is
///    in the driver's own trash root; an empty sibling slot in `parent`
///    (possibly writable by others) is left in place, never `rmdir`ed by
///    name.
///
/// A vanished `name` means the inode was moved away by someone else:
/// nothing left to remove. Deterministic slot names let
/// [`Storage::reap_trash`] finish a removal a crash interrupted.
///
/// # Errors
/// I/O failures; `FAILED_PRECONDITION` for a swapped entry; `ALREADY_EXISTS`
/// for a slot left by an interrupted removal (reap it first) or a sibling
/// slot that is not private.
pub fn remove_pinned_dir(
    parent: BorrowedFd<'_>,
    name: &str,
    entry: BorrowedFd<'_>,
    abs: &Path,
    trash: Option<BorrowedFd<'_>>,
) -> Result<(), Status> {
    remove_pinned_dir_with(parent, name, entry, abs, trash, &mut |_| {})
}

fn remove_pinned_dir_with(
    parent: BorrowedFd<'_>,
    name: &str,
    entry: BorrowedFd<'_>,
    abs: &Path,
    trash: Option<BorrowedFd<'_>>,
    after_move: &mut dyn FnMut(BorrowedFd<'_>),
) -> Result<(), Status> {
    let pinned = dev_ino(&rfs::fstat(entry).map_err(|e| error::io("fstat", &e.into()))?);
    let sibling = sibling_slot_name(name);
    let mut candidates = Vec::with_capacity(2);
    if let Some(t) = trash {
        candidates.push((t, name.to_owned(), SlotHome::TrashRoot));
    }
    candidates.push((parent, sibling, SlotHome::External));
    let mut moved = None;
    for (dir, slot_name, home) in candidates {
        let fd = open_slot(dir, &slot_name, home)?;
        let slot = Slot {
            dir,
            name: slot_name,
            fd,
            home,
        };
        match rfs::renameat_with(
            parent,
            name,
            &slot.fd,
            TRASH_ENTRY,
            rfs::RenameFlags::NOREPLACE,
        ) {
            Ok(()) => {
                moved = Some(slot);
                break;
            }
            // The trash root is on another filesystem / mount: fall back
            // to a private sibling slot.
            Err(rfs_errno::XDEV) => slot.remove(),
            Err(rfs_errno::NOENT) => {
                slot.remove();
                return Ok(());
            }
            Err(e) => {
                slot.remove();
                return Err(error::io(
                    &format!("move {} into its trash slot", abs.display()),
                    &e.into(),
                ));
            }
        }
    }
    let Some(slot) = moved else {
        return Err(error::status(
            Code::Internal,
            format!("no trash slot accepted {}", abs.display()),
        ));
    };
    match rfs::statat(&slot.fd, TRASH_ENTRY, rfs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) if dev_ino(&st) == pinned => {}
        _ => {
            // Not the verified inode: put it back, untouched.
            rfs::renameat_with(
                &slot.fd,
                TRASH_ENTRY,
                parent,
                name,
                rfs::RenameFlags::NOREPLACE,
            )
            .ok();
            slot.remove();
            return Err(error::status(
                Code::FailedPrecondition,
                format!(
                    "refusing to remove {}: the entry was swapped during deletion; it is not \
                     the directory this driver verified",
                    abs.display()
                ),
            ));
        }
    }
    after_move(slot.fd.as_fd());
    rk_mount::remove_dir_contents(entry)
        .map_err(|e| error::mount(&format!("empty {}", abs.display()), &e))?;
    match rfs::unlinkat(&slot.fd, TRASH_ENTRY, rfs::AtFlags::REMOVEDIR) {
        Ok(()) | Err(rfs_errno::NOENT) => {}
        Err(e) => return Err(error::io(&format!("rmdir {}", abs.display()), &e.into())),
    }
    slot.remove();
    Ok(())
}

/// `rm -rf` of a path without following symlinks (best effort on
/// missing). Only for the simulated btrfs CLI and tests: the driver removes
/// storage fd-relative ([`Storage::delete_entry`]).
///
/// # Errors
/// I/O failures other than `NotFound`.
pub fn remove_tree(path: &Path) -> Result<(), Status> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(error::io("lstat", &e)),
        Ok(md) if md.is_dir() => match std::fs::remove_dir_all(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(error::io(&format!("remove {}", path.display()), &e)),
        },
        Ok(_) => std::fs::remove_file(path).map_err(|e| error::io("unlink", &e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fd_walk_clones_scans_and_detects_mutation() {
        let tmp = tempfile::tempdir().unwrap();
        let (src, dst) = (tmp.path().join("src"), tmp.path().join("dst"));
        std::fs::create_dir_all(src.join("a/b")).unwrap();
        std::fs::write(src.join("a/b/f"), b"hello").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", src.join("abs-link")).unwrap();
        std::fs::create_dir(&dst).unwrap();
        let stats = clone_tree(&src, &dst, true).unwrap();
        assert_eq!((stats.files, stats.bytes), (1, 5));
        assert_eq!(std::fs::read(dst.join("a/b/f")).unwrap(), b"hello");
        // Symlinks are recreated verbatim, never followed.
        assert_eq!(
            std::fs::read_link(dst.join("abs-link")).unwrap(),
            Path::new("/etc/passwd")
        );
        let sfd = open_path_dir(&src).unwrap();
        let before = scan_tree_fd(sfd.as_fd()).unwrap();
        assert_eq!(before.fingerprint, stats.fingerprint);
        assert_eq!((before.bytes, before.inodes), (5, 4));
        std::fs::write(src.join("a/b/f"), b"HELLO").unwrap();
        assert_ne!(
            scan_tree_fd(sfd.as_fd()).unwrap().fingerprint,
            before.fingerprint
        );
    }

    #[test]
    fn pinned_removal_refuses_a_swapped_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = open_path_dir(tmp.path()).unwrap();
        std::fs::create_dir_all(tmp.path().join("tomb/sub")).unwrap();
        std::fs::write(tmp.path().join("tomb/sub/f"), b"ours").unwrap();
        let entry = rfs::openat(&parent, c"tomb", DIR_RDONLY, Mode::empty()).unwrap();
        // The verified entry is swapped for a victim directory (and the
        // pinned one moved away) between verification and removal.
        std::fs::rename(tmp.path().join("tomb"), tmp.path().join("moved")).unwrap();
        std::fs::create_dir(tmp.path().join("tomb")).unwrap();
        std::fs::write(tmp.path().join("tomb/victim"), b"keep").unwrap();
        let e = remove_pinned_dir(
            parent.as_fd(),
            "tomb",
            entry.as_fd(),
            Path::new("/x/tomb"),
            None,
        )
        .unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        // The victim was put back untouched and nothing was emptied; the
        // empty private sibling slot stays (never `rmdir`ed by name in a
        // parent others may write to).
        assert_eq!(
            std::fs::read(tmp.path().join("tomb/victim")).unwrap(),
            b"keep"
        );
        assert_eq!(
            std::fs::read(tmp.path().join("moved/sub/f")).unwrap(),
            b"ours"
        );
        assert_private_empty_slot(&tmp.path().join("tomb.trash"));
        // Unswapped: removed entirely, and a vanished entry is success.
        let gone = rfs::openat(&parent, c"moved", DIR_RDONLY, Mode::empty()).unwrap();
        std::fs::rename(tmp.path().join("moved"), tmp.path().join("back")).unwrap();
        remove_pinned_dir(
            parent.as_fd(),
            "moved",
            gone.as_fd(),
            Path::new("/x/moved"),
            None,
        )
        .unwrap();
        let back = rfs::openat(&parent, c"back", DIR_RDONLY, Mode::empty()).unwrap();
        remove_pinned_dir(
            parent.as_fd(),
            "back",
            back.as_fd(),
            Path::new("/x/back"),
            None,
        )
        .unwrap();
        assert!(!tmp.path().join("back").exists());
        assert_private_empty_slot(&tmp.path().join("back.trash"));
    }

    fn assert_private_empty_slot(slot: &Path) {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let md = std::fs::symlink_metadata(slot).unwrap();
        assert!(md.is_dir(), "{}", slot.display());
        assert_eq!(md.permissions().mode() & 0o777, 0o700);
        assert_eq!(md.uid(), rk_mount::rustix::process::geteuid().as_raw());
        assert_eq!(std::fs::read_dir(slot).unwrap().count(), 0);
    }

    /// The final `rmdir` runs inside the exclusively created, pinned `0700`
    /// slot: a foreign empty directory placed at the original name after
    /// the entry was moved (the old `statat` → `unlinkat(parent, name)`
    /// window) is never removed. Both slot kinds: the driver's trash root
    /// and the cross-filesystem sibling fallback.
    #[test]
    fn final_rmdir_is_confined_to_the_private_trash_slot() {
        use std::os::unix::fs::PermissionsExt;
        for use_root in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let state = tmp.path().join("state");
            std::fs::create_dir(&state).unwrap();
            let trash = open_trash_root(open_path_dir(&state).unwrap().as_fd()).unwrap();
            assert_eq!(
                std::fs::metadata(state.join(TRASH_DIR))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            let vols = tmp.path().join("vols");
            std::fs::create_dir_all(vols.join("victim-name/sub")).unwrap();
            std::fs::write(vols.join("victim-name/sub/f"), b"ours").unwrap();
            let parent = open_path_dir(&vols).unwrap();
            let entry = rfs::openat(&parent, c"victim-name", DIR_RDONLY, Mode::empty()).unwrap();
            let pinned = dev_ino(&rfs::fstat(&entry).unwrap());
            let slot_path = if use_root {
                state.join(TRASH_DIR).join("victim-name")
            } else {
                vols.join("victim-name.trash")
            };
            let mut hooked = false;
            remove_pinned_dir_with(
                parent.as_fd(),
                "victim-name",
                entry.as_fd(),
                Path::new("/x/victim-name"),
                use_root.then(|| trash.as_fd()),
                &mut |slot| {
                    hooked = true;
                    // The entry now lives in a private, driver-owned slot.
                    let st = rfs::fstat(slot).unwrap();
                    assert_eq!(st.st_mode & 0o777, 0o700);
                    assert_eq!(st.st_uid, rk_mount::rustix::process::geteuid().as_raw());
                    let moved =
                        rfs::statat(slot, TRASH_ENTRY, rfs::AtFlags::SYMLINK_NOFOLLOW).unwrap();
                    assert_eq!(dev_ino(&moved), pinned);
                    assert!(slot_path.join(TRASH_ENTRY).is_dir());
                    // A racer plants a foreign *empty* directory at the
                    // original name (the classic rmdir-by-name target).
                    std::fs::create_dir(vols.join("victim-name")).unwrap();
                },
            )
            .unwrap();
            assert!(hooked);
            // The foreign empty directory survives; ours and its slot are gone.
            let md = std::fs::symlink_metadata(vols.join("victim-name")).unwrap();
            assert!(md.is_dir());
            assert_ne!(
                (
                    std::os::unix::fs::MetadataExt::dev(&md),
                    std::os::unix::fs::MetadataExt::ino(&md)
                ),
                pinned
            );
            if use_root {
                assert!(!slot_path.exists());
            } else {
                assert_private_empty_slot(&slot_path);
            }
            assert!(rfs::fstat(&entry).unwrap().st_nlink == 0);
        }
    }

    /// Astra R4 P1-3: across filesystems the entry is moved into its
    /// private `0700` sibling slot in the (external, world-writable)
    /// parent and emptied there, but the emptied slot itself is never
    /// `rmdir`ed by name in that parent — it stays, empty and private, and
    /// the next removal of the same name reuses it. Only a slot in the
    /// driver's own trash root is removed (the `EXDEV` attempt there).
    #[test]
    fn cross_filesystem_sibling_slot_is_emptied_but_never_unlinked() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let ext = tmp.path().join("local-path");
        std::fs::create_dir(&ext).unwrap();
        std::fs::set_permissions(&ext, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let parent = open_path_dir(&ext).unwrap();
        // A trash root on a real other filesystem when one is available
        // (`EXDEV` on the first slot); otherwise none — the same fallback.
        let tmp_dev = std::fs::metadata(tmp.path()).unwrap().dev();
        let other_fs = tempfile::tempdir_in("/dev/shm")
            .ok()
            .filter(|d| std::fs::metadata(d.path()).is_ok_and(|m| m.dev() != tmp_dev));
        let trash = other_fs
            .as_ref()
            .map(|d| open_trash_root(open_path_dir(d.path()).unwrap().as_fd()).unwrap());
        let name = "pvc-a_default_data";
        let slot_path = ext.join(sibling_slot_name(name));
        for round in 0..2 {
            std::fs::create_dir_all(ext.join(name).join("sub")).unwrap();
            std::fs::write(ext.join(name).join("sub/f"), b"ours").unwrap();
            let entry = rfs::openat(&parent, name, DIR_RDONLY, Mode::empty()).unwrap();
            let pinned = dev_ino(&rfs::fstat(&entry).unwrap());
            let mut moved = false;
            remove_pinned_dir_with(
                parent.as_fd(),
                name,
                entry.as_fd(),
                Path::new("/x/pvc-a_default_data"),
                trash.as_ref().map(AsFd::as_fd),
                &mut |slot| {
                    moved = true;
                    let at =
                        rfs::statat(slot, TRASH_ENTRY, rfs::AtFlags::SYMLINK_NOFOLLOW).unwrap();
                    assert_eq!(dev_ino(&at), pinned);
                    assert!(slot_path.join(TRASH_ENTRY).join("sub/f").is_file());
                },
            )
            .unwrap();
            assert!(moved, "round {round}");
            assert!(!ext.join(name).exists());
            assert_eq!(rfs::fstat(&entry).unwrap().st_nlink, 0);
            // Emptied, but the sibling slot in the external parent stays.
            assert_private_empty_slot(&slot_path);
            if let Some(d) = &other_fs {
                // The driver-owned trash root's slot was removed.
                assert_eq!(
                    std::fs::read_dir(d.path().join(TRASH_DIR)).unwrap().count(),
                    0
                );
            }
        }
    }

    #[test]
    fn foreign_trash_roots_and_slots_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        // A world-accessible directory squatting on the trash root name.
        std::fs::create_dir(tmp.path().join(TRASH_DIR)).unwrap();
        std::fs::set_permissions(
            tmp.path().join(TRASH_DIR),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        let root = open_path_dir(tmp.path()).unwrap();
        let e = open_trash_root(root.as_fd()).unwrap_err();
        assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
        // A symlink is never followed.
        std::os::unix::fs::symlink("/tmp", tmp.path().join("slot")).unwrap();
        assert!(open_private_dir(root.as_fd(), "slot").is_err());
        // An existing slot that is not private is never used.
        std::fs::create_dir(tmp.path().join("x")).unwrap();
        std::fs::create_dir(tmp.path().join("x.trash")).unwrap();
        std::fs::set_permissions(
            tmp.path().join("x.trash"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let x = rfs::openat(&root, c"x", DIR_RDONLY, Mode::empty()).unwrap();
        let e =
            remove_pinned_dir(root.as_fd(), "x", x.as_fd(), Path::new("/x/x"), None).unwrap_err();
        assert_eq!(e.code(), Code::AlreadyExists, "{e}");
        assert!(tmp.path().join("x").is_dir());
    }

    #[test]
    fn fd_walk_never_follows_a_swapped_in_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let (src, outside) = (tmp.path().join("src"), tmp.path().join("outside"));
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), b"s").unwrap();
        std::fs::create_dir(&src).unwrap();
        // The tree a racing writer turned `dir` into: a symlink out.
        std::os::unix::fs::symlink(&outside, src.join("dir")).unwrap();
        let dst = tmp.path().join("dst");
        std::fs::create_dir(&dst).unwrap();
        clone_tree(&src, &dst, true).unwrap();
        assert!(
            std::fs::symlink_metadata(dst.join("dir"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(!dst.join("secret").exists());
        // A directory replaced by a symlink between lstat and open fails.
        let st = rfs::statat(rfs::CWD, outside.as_path(), rfs::AtFlags::SYMLINK_NOFOLLOW).unwrap();
        let sfd = open_path_dir(&src).unwrap();
        let e = open_child_dir(sfd.as_fd(), c"dir", &st).unwrap_err();
        assert_eq!(e.code(), Code::Aborted, "{e}");
    }

    /// [PR52-A2-09-R4-02] Exercises `clone_tree` directly to prove ordinary
    /// byte-copy fallback (on non-reflink filesystems like ext4, where
    /// `stats.copied == 1`) and empty/reflink paths preserve workload `user.*`
    /// extended attributes while isolating all three driver root identity
    /// stamps (`XATTR_VOLUME`, `XATTR_VOLUME_LEGACY`, `XATTR_PV_UID`).
    #[test]
    fn byte_copy_clone_preserves_user_xattrs_and_isolates_root_stamps() {
        let tmp = tempfile::tempdir().unwrap();
        let (src, dst) = (tmp.path().join("src"), tmp.path().join("dst"));
        std::fs::create_dir(&src).unwrap();
        std::fs::create_dir(&dst).unwrap();

        let payload = vec![b'x'; 4096];
        let data = src.join("data");
        std::fs::write(&data, &payload).unwrap();
        rfs::setxattr(&data, "user.app.revision", b"42", rfs::XattrFlags::empty())
            .expect("test filesystem must support user.* extended attributes");

        let empty = src.join("empty");
        std::fs::write(&empty, b"").unwrap();
        rfs::setxattr(&empty, "user.app.empty", b"", rfs::XattrFlags::empty()).unwrap();

        let sub = src.join("sub");
        std::fs::create_dir(&sub).unwrap();
        rfs::setxattr(&sub, "user.app.dir", b"child-dir", rfs::XattrFlags::empty()).unwrap();
        rfs::setxattr(
            &src,
            "user.app.root",
            b"keep-root",
            rfs::XattrFlags::empty(),
        )
        .unwrap();
        rfs::setxattr(&src, XATTR_VOLUME, b"src-vol", rfs::XattrFlags::empty()).unwrap();
        rfs::setxattr(
            &src,
            XATTR_VOLUME_LEGACY,
            b"src-vol-legacy",
            rfs::XattrFlags::empty(),
        )
        .unwrap();
        rfs::setxattr(&src, XATTR_PV_UID, b"src-pv-uid", rfs::XattrFlags::empty()).unwrap();

        // Probe whether the backing tempdir filesystem supports `FICLONE`.
        let p_src = tmp.path().join("probe-src");
        let p_dst = tmp.path().join("probe-dst");
        std::fs::write(&p_src, b"1").unwrap();
        let p_src_f = File::open(&p_src).unwrap();
        let p_dst_f = File::create(&p_dst).unwrap();
        let supports_reflink = rfs::ioctl_ficlone(&p_dst_f, &p_src_f).is_ok();

        let stats = clone_tree(&src, &dst, true).unwrap();
        assert_eq!(stats.files, 2);
        assert_eq!(stats.copied + stats.reflinked, 2);
        if supports_reflink {
            assert_eq!(stats.reflinked, 2, "reflink-capable fs should reflink both");
        } else {
            assert_eq!(
                stats.copied, 1,
                "non-reflink fs must exercise ordinary byte-copy fallback"
            );
            assert_eq!(
                stats.reflinked, 1,
                "empty file should take the zero-length reflinked path"
            );
        }

        let read_xattr = |p: &Path, name: &str| -> Result<Vec<u8>, rfs_errno> {
            let fd = rfs::openat(
                rfs::CWD,
                p,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap();
            let mut buf = [0u8; 64];
            let n = rfs::fgetxattr(&fd, name, &mut buf)?;
            Ok(buf.get(..n).unwrap().to_vec())
        };

        assert_eq!(std::fs::read(dst.join("data")).unwrap(), payload);
        assert_eq!(
            read_xattr(&dst.join("data"), "user.app.revision").unwrap(),
            b"42"
        );
        assert_eq!(
            read_xattr(&dst.join("empty"), "user.app.empty").unwrap(),
            b""
        );
        assert_eq!(
            read_xattr(&dst.join("sub"), "user.app.dir").unwrap(),
            b"child-dir"
        );
        assert_eq!(read_xattr(&dst, "user.app.root").unwrap(), b"keep-root");
        for stamp in [XATTR_VOLUME, XATTR_VOLUME_LEGACY, XATTR_PV_UID] {
            assert_eq!(
                read_xattr(&dst, stamp),
                Err(rfs_errno::NODATA),
                "driver root stamp {stamp} must not be copied onto destination root"
            );
        }
    }
}
