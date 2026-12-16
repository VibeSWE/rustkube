//! Confined path handling: every directory the driver touches is reached
//! from a pinned root directory fd with `openat2(RESOLVE_BENEATH |
//! RESOLVE_NO_MAGICLINKS)` plus `O_NOFOLLOW` on the final component
//! (`rk-mount`'s fd-only primitives), so neither `..` nor a symlink planted
//! anywhere in the chain can redirect the driver outside its configured
//! storage / `rancher.io/local-path` base roots.

#![forbid(unsafe_code)]

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use rk_csi_node::Status;
use rk_mount::rustix::fs::{self, Mode, OFlags};

use crate::error;

/// Longest accepted volume / snapshot id (a single path component). Kept
/// well below the 255-byte `NAME_MAX` so derived names such as the state
/// store's `.<id>.json.tmp<nnn>` temporaries always fit in one component.
pub const MAX_ID_LEN: usize = 240;

const _: () = assert!(".".len() + MAX_ID_LEN + ".json.tmp999".len() <= 255);

/// `(st_dev, st_ino)` of a directory: the identity used to prove that an
/// adopted or published volume is the *same inode* (zero copy).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct InodeId {
    /// `st_dev`.
    pub dev: u64,
    /// `st_ino`.
    pub ino: u64,
}

impl InodeId {
    /// Identity of the inode `fd` pins.
    ///
    /// # Errors
    /// `fstat` failures.
    pub fn of_fd(fd: impl AsFd) -> Result<Self, Status> {
        let st = fs::fstat(fd).map_err(|e| error::io("fstat", &e.into()))?;
        Ok(Self {
            dev: st.st_dev,
            ino: st.st_ino,
        })
    }

    /// Identity of `path` (symlinks followed, like `stat(2)`).
    ///
    /// # Errors
    /// `stat` failures (`NOT_FOUND` when missing).
    pub fn of_path(path: &Path) -> Result<Self, Status> {
        let md = std::fs::metadata(path).map_err(|e| error::io("stat", &e))?;
        Ok(Self::from_metadata(&md))
    }

    /// Whether a live identity (`self`, `live_fsid`) is the inode a record
    /// persisted as (`recorded`, `recorded_fsid`) — across reboots too.
    ///
    /// `st_dev` of btrfs subvolumes (anonymous block devices) and of many
    /// other filesystems is assigned at mount time and changes across
    /// reboots / remounts, so it cannot be compared across restarts. The
    /// filesystem id (`statvfs.f_fsid`: derived from the filesystem UUID,
    /// and on btrfs also from the subvolume's root object id) is stable,
    /// so a record matches when the inode number is equal and either the
    /// device is unchanged or the recorded, non-zero fsid is equal.
    ///
    /// A *contradictory* persistent identity always loses: when both the
    /// recorded and the live fsid are known (non-zero) and differ, the
    /// inode is a different filesystem / subvolume even if `(st_dev,
    /// st_ino)` happen to coincide — every btrfs subvolume root is inode
    /// 256 and anonymous `st_dev` numbers are reused after a subvolume is
    /// deleted, so a replacement subvolume can reproduce the recorded pair
    /// exactly.
    #[must_use]
    pub fn matches_persistent(self, live_fsid: u64, recorded: Self, recorded_fsid: u64) -> bool {
        if recorded_fsid != 0 && live_fsid != 0 && live_fsid != recorded_fsid {
            return false;
        }
        self.ino == recorded.ino
            && (self.dev == recorded.dev || (recorded_fsid != 0 && live_fsid == recorded_fsid))
    }

    /// Identity from `std::fs::Metadata`.
    #[must_use]
    pub fn from_metadata(md: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            dev: md.dev(),
            ino: md.ino(),
        }
    }
}

/// `statvfs.f_fsid` of the filesystem (btrfs: subvolume) `fd` lives on —
/// the reboot-stable half of a persistent identity
/// ([`InodeId::matches_persistent`]).
///
/// # Errors
/// `fstatvfs` failures.
pub fn fsid_of_fd(fd: impl AsFd) -> Result<u64, Status> {
    fs::fstatvfs(fd)
        .map(|v| v.f_fsid)
        .map_err(|e| error::io("fstatvfs", &e.into()))
}

/// Live identity plus fsid of `fd`.
///
/// # Errors
/// `fstat` / `fstatvfs` failures.
pub fn identity_of_fd(fd: BorrowedFd<'_>) -> Result<(InodeId, u64), Status> {
    Ok((InodeId::of_fd(fd)?, fsid_of_fd(fd)?))
}

/// Directory **and mount** identity of a configured target root (e.g.
/// `/var/lib/kubelet`), captured through the root fd a publication was
/// resolved beneath and persisted on its
/// [`crate::state::PublicationRecord`].
///
/// Target roots are reopened by pathname. A foreign mount covering the
/// root *itself* makes every later lookup start inside the covering mount,
/// where the target looks missing or empty while the original bind mount
/// is still attached underneath; `RESOLVE_NO_XDEV` beneath the reopened
/// root cannot notice. Recovery and teardown therefore only trust the
/// reopened root when [`Self::proves`] accepts it against the recorded one.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetRootIdentity {
    /// `statvfs.f_fsid` of the root (reboot-stable filesystem id).
    pub fs_id: u64,
    /// `st_ino` of the root directory.
    pub ino: u64,
    /// UUID of the btrfs subvolume containing the root (`None`: not btrfs),
    /// read with `BTRFS_IOC_GET_SUBVOL_INFO` through the pinned root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subvol_uuid: Option<String>,
    /// Mount id of the root's mount (`statx` `STATX_MNT_ID_UNIQUE`, else
    /// `STATX_MNT_ID`, else `/proc/self/fdinfo`): within one boot any mount
    /// over the root — even a same-filesystem bind of the very directory —
    /// changes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mnt_id: Option<u64>,
    /// `/proc/sys/kernel/random/boot_id` when [`Self::mnt_id`] was read:
    /// mount ids are only comparable within one boot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
}

const STATX_MNT_ID_UNIQUE: u32 = 0x4000;

impl TargetRootIdentity {
    /// Identity of the target root (or target parent directory) pinned by
    /// `fd` — the only way a live identity is captured, both for a new
    /// publication record, for a reboot refresh of a retained one and for
    /// the comparison against a recorded one.
    ///
    /// The mount id is **required**: an identity without one can never
    /// prove a same-boot root ([`Self::proves`]), so a record persisted
    /// with `mnt_id: None` would block its own teardown and retries for the
    /// rest of the boot even after the probes recover. Such an identity is
    /// refused here instead of being persisted (a deserialized legacy
    /// record may still carry `None` and then fails closed in
    /// [`Self::proves`]).
    ///
    /// # Errors
    /// `fstat` / `fstatvfs` / `fstatfs` failures, an unreadable btrfs
    /// subvolume UUID (never mapped to "not btrfs"), and an unreadable mount
    /// id (`FAILED_PRECONDITION`: neither `statx` nor
    /// `/proc/self/fdinfo` reported one). An unknown boot id is recorded as
    /// `None` (the mount id then still has to match).
    pub fn of_fd(fd: BorrowedFd<'_>) -> Result<Self, Status> {
        let (id, fs_id) = identity_of_fd(fd)?;
        let subvol_uuid = containing_subvol_uuid(fd)?;
        let Some(mnt_id) = mount_id_of(fd) else {
            return Err(unknown_mount_id());
        };
        Ok(Self {
            fs_id,
            ino: id.ino,
            subvol_uuid,
            mnt_id: Some(mnt_id),
            boot_id: boot_id(),
        })
    }

    /// Whether the live root identity `live` is the root this (recorded)
    /// identity was captured from: `(fs_id, ino)` and the containing btrfs
    /// subvolume must match; within the same boot (both boot ids known and
    /// equal) the mount id must match too. Across a reboot (boot ids known
    /// and different) the directory identity alone proves the root. When
    /// either boot id is unknown the mount ids must still be known and
    /// equal: a mount over the root cannot be ruled out otherwise.
    ///
    /// # Errors
    /// Why the live root is not (provably) the recorded one.
    pub fn proves(&self, live: &Self) -> Result<(), String> {
        if (self.fs_id, self.ino) != (live.fs_id, live.ino) {
            return Err(format!(
                "directory (fsid {:#x}, ino {}) != recorded (fsid {:#x}, ino {})",
                live.fs_id, live.ino, self.fs_id, self.ino
            ));
        }
        if self.subvol_uuid != live.subvol_uuid {
            return Err(format!(
                "btrfs subvolume {:?} != recorded {:?}",
                live.subvol_uuid, self.subvol_uuid
            ));
        }
        let rebooted = matches!(
            (&self.boot_id, &live.boot_id),
            (Some(a), Some(b)) if a != b
        );
        if rebooted {
            return Ok(());
        }
        match (self.mnt_id, live.mnt_id) {
            (Some(a), Some(b)) if a == b => Ok(()),
            (Some(a), Some(b)) => Err(format!(
                "mount id {b} != recorded {a} in the same boot (a mount covers the root)"
            )),
            _ => {
                Err("the mount id is unknown, so a mount over the root cannot be ruled out".into())
            }
        }
    }

    /// Whether `live` is a replaced directory (a different `(fs_id, ino)` or a
    /// different containing btrfs subvolume) as opposed to the same directory
    /// covered by a mount or carrying an unreadable/missing mount id.
    #[must_use]
    pub fn is_replaced_dir(&self, live: &Self) -> bool {
        (self.fs_id, self.ino) != (live.fs_id, live.ino) || self.subvol_uuid != live.subvol_uuid
    }
}

#[cold]
#[inline(never)]
fn unknown_mount_id() -> Status {
    error::status(
        rk_csi_node::Code::FailedPrecondition,
        "the mount id of a target directory cannot be read (statx and /proc/self/fdinfo both \
         failed): an identity without one could never prove the directory within this boot, \
         so no publication record is written or refreshed with it",
    )
}

/// UUID of the btrfs subvolume containing the directory `fd` pins
/// (`Ok(None)`: not on btrfs). The ioctl describes the *containing*
/// subvolume for any inode, so no subvolume-root check applies here.
///
/// # Errors
/// `fstatfs` failures; a failed `BTRFS_IOC_GET_SUBVOL_INFO` on btrfs.
#[allow(clippy::cast_possible_wrap, clippy::unnecessary_cast)]
fn containing_subvol_uuid(fd: BorrowedFd<'_>) -> Result<Option<String>, Status> {
    let sfs = fs::fstatfs(fd).map_err(|e| error::io("fstatfs target root", &e.into()))?;
    if sfs.f_type as i64 != crate::btrfs::BTRFS_SUPER_MAGIC {
        return Ok(None);
    }
    // `O_PATH` fds cannot carry ioctls: reopen the pinned directory itself.
    let dir = fs::openat(
        fd,
        c".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| error::io("reopen target root", &e.into()))?;
    crate::btrfs_ioctl::get_subvol_info(dir.as_fd())
        .map(|raw| Some(crate::btrfs_ioctl::format_uuid(&raw.uuid)))
        .map_err(|e| crate::btrfs::subvol_info_error(&e))
}

/// Mount id of the mount `fd` lives on (`None` when the kernel reports
/// none).
fn mount_id_of(fd: BorrowedFd<'_>) -> Option<u64> {
    use fs::{AtFlags, StatxFlags};
    #[cfg(test)]
    if fault::next_mount_id_failure() {
        return None;
    }
    let mask = StatxFlags::MNT_ID | StatxFlags::from_bits_retain(STATX_MNT_ID_UNIQUE);
    if let Ok(stx) = fs::statx(fd, c"", AtFlags::EMPTY_PATH, mask) {
        if stx.stx_mask & (StatxFlags::MNT_ID.bits() | STATX_MNT_ID_UNIQUE) != 0 {
            return Some(stx.stx_mnt_id);
        }
    }
    use std::os::fd::AsRawFd;
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).ok()?;
    info.lines()
        .find_map(|l| l.strip_prefix("mnt_id:"))
        .and_then(|v| v.trim().parse().ok())
}

/// This boot's id (`None` when unreadable). Read once: it cannot change
/// while the process lives.
fn boot_id() -> Option<String> {
    static BOOT_ID: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    BOOT_ID
        .get_or_init(|| {
            std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        })
        .clone()
}

/// The path the kernel currently associates with `fd`
/// (`readlink /proc/self/fd/<n>`): the canonical, symlink-free location
/// of a pinned directory.
///
/// A failure of the `/proc/self/fd` probe says nothing about the pinned
/// directory itself (it *is* open), so it is never mapped onto
/// `NOT_FOUND` — not even `ENOENT` from an unavailable procfs: callers
/// (publication recovery in particular) treat `NOT_FOUND` as "the target
/// is gone".
///
/// # Errors
/// `INTERNAL` for any `readlink` failure; `FAILED_PRECONDITION` for a
/// deleted / unreachable directory.
pub fn real_path(fd: BorrowedFd<'_>) -> Result<PathBuf, Status> {
    #[cfg(test)]
    if let Some(errno) = fault::next_real_path_error() {
        return Err(error::internal(
            "readlink /proc/self/fd",
            std::io::Error::from_raw_os_error(errno),
        ));
    }
    real_path_unhooked(fd)
}

pub(crate) fn real_path_unhooked(fd: BorrowedFd<'_>) -> Result<PathBuf, Status> {
    let p = std::fs::read_link(fd_path(fd))
        .map_err(|e| error::internal("readlink /proc/self/fd", e))?;
    if !p.is_absolute() || p.to_string_lossy().ends_with(" (deleted)") {
        return Err(error::status(
            rk_csi_node::Code::FailedPrecondition,
            format!("pinned directory has no reachable path ({})", p.display()),
        ));
    }
    Ok(p)
}

/// Whether `a` and `b` overlap (equal, or one is an ancestor of the other).
#[must_use]
pub fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// Splits a relative path into `(parent or ".", final component)`.
#[must_use]
pub fn split_parent(rel: &str) -> (&str, &str) {
    match rel.rsplit_once('/') {
        Some((p, n)) if !p.is_empty() => (p, n),
        Some((_, n)) => (".", n),
        None => (".", rel),
    }
}

/// Validates a volume / snapshot id or a local-path directory name: one
/// non-empty path component of `[A-Za-z0-9._-]`, not `.`/`..`, not starting
/// with `.` (reserved for driver bookkeeping), at most [`MAX_ID_LEN`] bytes.
///
/// # Errors
/// `INVALID_ARGUMENT` naming `what`.
pub fn validate_id(what: &str, id: &str) -> Result<(), Status> {
    if id.is_empty() {
        return Err(error::invalid(format!("{what} is required")));
    }
    if id.len() > MAX_ID_LEN {
        return Err(error::invalid(format!(
            "{what} {id:?} is longer than {MAX_ID_LEN} bytes"
        )));
    }
    if id.starts_with('.') {
        return Err(error::invalid(format!(
            "{what} {id:?} must not start with '.'"
        )));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(error::invalid(format!(
            "{what} {id:?} may only contain [A-Za-z0-9._-]"
        )));
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn symlink_or_not_dir(what: &(impl core::fmt::Display + ?Sized)) -> Status {
    error::status(
        rk_csi_node::Code::FailedPrecondition,
        format!("refusing symlink or non-directory at {what}"),
    )
}

fn validate_clean_abs(path: &Path) -> Result<Vec<&str>, Status> {
    if !path.is_absolute() {
        return Err(error::invalid(format!(
            "path {} must be absolute",
            path.display()
        )));
    }
    let mut parts = Vec::new();
    for c in path.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(s) => {
                parts.push(s.to_str().ok_or_else(|| {
                    error::invalid(format!("path {} is not UTF-8", path.display()))
                })?);
            }
            Component::ParentDir | Component::CurDir | Component::Prefix(_) => {
                return Err(error::invalid(format!(
                    "path {} must not contain '.' or '..' components",
                    path.display()
                )));
            }
        }
    }
    Ok(parts)
}

fn validate_single_component(name: &str) -> Result<(), Status> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(error::invalid(format!(
            "directory component {name:?} must be a single path segment"
        )));
    }
    Ok(())
}

/// Opens an existing single-component subdirectory `name` beneath `parent`
/// with `O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`. Symlinks and
/// non-directories fail with `FAILED_PRECONDITION`; missing entries fail
/// with `NOT_FOUND`.
///
/// # Errors
/// `INVALID_ARGUMENT`, `NOT_FOUND`, `FAILED_PRECONDITION`, or I/O errors.
pub fn open_dir_no_follow(parent: BorrowedFd<'_>, name: &str) -> Result<OwnedFd, Status> {
    validate_single_component(name)?;
    match fs::openat(
        parent,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(fd),
        Err(rk_mount::Errno::LOOP | rk_mount::Errno::NOTDIR) => Err(symlink_or_not_dir(name)),
        Err(e) => Err(error::io(&format!("open {name}"), &e.into())),
    }
}

/// Opens or creates a single-component subdirectory `name` beneath `parent`
/// using `mkdirat` + `openat(O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`.
/// Never follows symlinks (neither pre-existing nor raced).
///
/// # Errors
/// `INVALID_ARGUMENT`, `FAILED_PRECONDITION` for a symlink or non-directory,
/// or I/O errors.
pub fn ensure_dir_no_follow(
    parent: BorrowedFd<'_>,
    name: &str,
    mode: Mode,
) -> Result<OwnedFd, Status> {
    validate_single_component(name)?;
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match fs::openat(parent, name, flags, Mode::empty()) {
        Ok(fd) => Ok(fd),
        Err(rk_mount::Errno::NOENT) => {
            match fs::mkdirat(parent, name, mode) {
                Ok(()) | Err(rk_mount::Errno::EXIST) => {}
                Err(e) => return Err(error::io(&format!("mkdir {name}"), &e.into())),
            }
            match fs::openat(parent, name, flags, Mode::empty()) {
                Ok(fd) => Ok(fd),
                Err(rk_mount::Errno::LOOP | rk_mount::Errno::NOTDIR) => {
                    Err(symlink_or_not_dir(name))
                }
                Err(e) => Err(error::io(&format!("open {name}"), &e.into())),
            }
        }
        Err(rk_mount::Errno::LOOP | rk_mount::Errno::NOTDIR) => Err(symlink_or_not_dir(name)),
        Err(e) => Err(error::io(&format!("open {name}"), &e.into())),
    }
}

/// Opens (or creates missing tail components of) `dir` without following a
/// symlink at `dir` itself or any created/traversed ancestor beneath its
/// deepest existing directory.
fn open_anchor_no_follow(dir: &Path, create: bool) -> Result<OwnedFd, Status> {
    let _ = validate_clean_abs(dir)?;
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match fs::open(dir, flags, Mode::empty()) {
        Ok(fd) => return Ok(fd),
        Err(rk_mount::Errno::LOOP | rk_mount::Errno::NOTDIR) => {
            return Err(symlink_or_not_dir(&dir.display()));
        }
        Err(rk_mount::Errno::NOENT) if create => {}
        Err(e) => return Err(error::io(&format!("open {}", dir.display()), &e.into())),
    }
    // Walk upward until an existing ancestor is opened with `O_NOFOLLOW`,
    // then create missing tail components one by one via `ensure_dir_no_follow`.
    let mut missing: Vec<&str> = Vec::new();
    let mut cur = dir;
    let base_fd = loop {
        let Some(name) = cur.file_name().and_then(|n| n.to_str()) else {
            return Err(error::io(
                &format!("open {}", cur.display()),
                &std::io::Error::from(std::io::ErrorKind::NotFound),
            ));
        };
        missing.push(name);
        let Some(parent) = cur.parent() else {
            return Err(error::io(
                &format!("open {}", cur.display()),
                &std::io::Error::from(std::io::ErrorKind::NotFound),
            ));
        };
        cur = parent;
        match fs::open(cur, flags, Mode::empty()) {
            Ok(fd) => break fd,
            Err(rk_mount::Errno::NOENT) => continue,
            Err(rk_mount::Errno::LOOP | rk_mount::Errno::NOTDIR) => {
                return Err(symlink_or_not_dir(&cur.display()));
            }
            Err(e) => return Err(error::io(&format!("open {}", cur.display()), &e.into())),
        }
    };
    let mut fd = base_fd;
    for comp in missing.into_iter().rev() {
        fd = ensure_dir_no_follow(fd.as_fd(), comp, Mode::from_raw_mode(0o755))?;
    }
    Ok(fd)
}

/// A base directory pinned by an `O_PATH | O_DIRECTORY` fd.
#[derive(Debug)]
pub struct ConfinedRoot {
    path: PathBuf,
    fd: OwnedFd,
}

impl ConfinedRoot {
    /// Opens (creating when `create`) and canonicalizes `path`.
    ///
    /// # Errors
    /// I/O failures, or `path` not being a directory.
    pub fn open(path: &Path, create: bool) -> Result<Self, Status> {
        if create {
            std::fs::create_dir_all(path).map_err(|e| error::io("create root", &e))?;
        }
        let canonical = std::fs::canonicalize(path)
            .map_err(|e| error::io(&format!("canonicalize {}", path.display()), &e))?;
        let fd = fs::open(
            &canonical,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| error::io(&format!("open {}", canonical.display()), &e.into()))?;
        Ok(Self {
            path: canonical,
            fd,
        })
    }

    /// Opens (creating when `create`) `path` without following symlinks:
    /// every component from `base` (when given) down to `path`, as well as
    /// `path` itself, is opened with `O_PATH | O_DIRECTORY | O_NOFOLLOW`.
    /// Never canonicalizes a symlinked storage root outside `base`.
    ///
    /// # Errors
    /// `FAILED_PRECONDITION` when `path` (or any component beneath `base`)
    /// is a symlink or non-directory, `PERMISSION_DENIED` when `path` is not
    /// beneath `base`, `NOT_FOUND` when `!create` and missing, or I/O errors.
    pub fn open_no_follow(path: &Path, base: Option<&Path>, create: bool) -> Result<Self, Status> {
        let _ = validate_clean_abs(path)?;
        let fd = match base {
            Some(base) => {
                let _ = validate_clean_abs(base)?;
                let rel = path.strip_prefix(base).map_err(|_outside| {
                    error::status(
                        rk_csi_node::Code::PermissionDenied,
                        format!(
                            "path {} is outside base directory {}",
                            path.display(),
                            base.display()
                        ),
                    )
                })?;
                let base_fd = open_anchor_no_follow(base, create)?;
                let base_real = real_path_unhooked(base_fd.as_fd())?;
                let mut cur = base_fd;
                let mut depth = 0usize;
                for c in rel.components() {
                    let Component::Normal(seg) = c else {
                        return Err(error::invalid(format!(
                            "path {} has non-normal relative component",
                            path.display()
                        )));
                    };
                    let seg = seg.to_str().ok_or_else(|| {
                        error::invalid(format!("path {} is not UTF-8", path.display()))
                    })?;
                    cur = if create {
                        ensure_dir_no_follow(cur.as_fd(), seg, Mode::from_raw_mode(0o755))?
                    } else {
                        open_dir_no_follow(cur.as_fd(), seg)?
                    };
                    depth += 1;
                }
                let canon = real_path_unhooked(cur.as_fd())?;
                if !canon.starts_with(&base_real) || (depth > 0 && canon == base_real) {
                    return Err(error::status(
                        rk_csi_node::Code::PermissionDenied,
                        format!(
                            "path {} resolved to {} outside base {}",
                            path.display(),
                            canon.display(),
                            base_real.display()
                        ),
                    ));
                }
                return Ok(Self {
                    path: canon,
                    fd: cur,
                });
            }
            None => open_anchor_no_follow(path, create)?,
        };
        let canonical = real_path_unhooked(fd.as_fd())?;
        Ok(Self {
            path: canonical,
            fd,
        })
    }

    /// Opens or creates a single-component subdirectory `name` beneath this
    /// root without following symlinks (`O_PATH | O_DIRECTORY | O_NOFOLLOW`).
    ///
    /// # Errors
    /// As [`ensure_dir_no_follow`].
    pub fn ensure_subdir(&self, name: &str, mode: Mode) -> Result<OwnedFd, Status> {
        ensure_dir_no_follow(self.fd(), name, mode)
    }

    /// Canonical absolute path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The pinned fd.
    #[must_use]
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Lexically confines an absolute `abs` beneath this root, returning the
    /// relative remainder. `..`, `.` (other than a leading root) and
    /// non-UTF-8 components are rejected; the kernel re-checks symlinks
    /// when the result is opened with [`Self::open_dir`].
    ///
    /// # Errors
    /// `INVALID_ARGUMENT` for relative paths / `..`; `PERMISSION_DENIED` for
    /// paths outside the root.
    pub fn relative(&self, abs: &Path) -> Result<String, Status> {
        if !abs.is_absolute() {
            return Err(error::invalid(format!(
                "path {} must be absolute",
                abs.display()
            )));
        }
        let mut parts = Vec::new();
        for c in abs.components() {
            match c {
                Component::RootDir => {}
                Component::Normal(s) => parts.push(s.to_str().ok_or_else(|| {
                    error::invalid(format!("path {} is not UTF-8", abs.display()))
                })?),
                Component::ParentDir | Component::CurDir | Component::Prefix(_) => {
                    return Err(error::invalid(format!(
                        "path {} must not contain '.' or '..' components",
                        abs.display()
                    )));
                }
            }
        }
        let normalized: PathBuf = std::iter::once("/").chain(parts.iter().copied()).collect();
        let rel = normalized.strip_prefix(&self.path).map_err(|_outside| {
            error::status(
                rk_csi_node::Code::PermissionDenied,
                format!(
                    "path {} is outside the configured root {}",
                    abs.display(),
                    self.path.display()
                ),
            )
        })?;
        let rel = rel.to_str().unwrap_or_default().to_owned();
        if rel.is_empty() {
            return Err(error::invalid(format!(
                "path {} is the root itself, not a volume directory",
                abs.display()
            )));
        }
        Ok(rel)
    }

    /// Opens `rel` beneath the root as an `O_PATH | O_DIRECTORY |
    /// O_NOFOLLOW` fd (`RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS`): symlinks
    /// that leave the root fail with `PERMISSION_DENIED`, a symlink as the
    /// final component fails with `FAILED_PRECONDITION` (`ELOOP`).
    ///
    /// # Errors
    /// As described; `NOT_FOUND` when missing.
    pub fn open_dir(&self, rel: &str) -> Result<OwnedFd, Status> {
        rk_mount::validate_relative_path(rel).map_err(|e| error::mount("validate path", &e))?;
        rk_mount::open_beneath(
            self.fd(),
            rel,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        )
        .map_err(|e| error::mount(&format!("open {rel} beneath {}", self.path.display()), &e))
    }

    /// [`Self::open_dir`] that also refuses to cross any mount point on the
    /// way (`RESOLVE_NO_XDEV`, final component included).
    ///
    /// # Errors
    /// `PERMISSION_DENIED` for an escape or a mount crossing; otherwise as
    /// [`Self::open_dir`].
    pub fn open_dir_no_xdev(&self, rel: &str) -> Result<OwnedFd, Status> {
        rk_mount::validate_relative_path(rel).map_err(|e| error::mount("validate path", &e))?;
        rk_mount::open_beneath_no_xdev(
            self.fd(),
            rel,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        )
        .map_err(|e| {
            error::mount(
                &format!(
                    "open {rel} beneath {} without crossing a mount point",
                    self.path.display()
                ),
                &e,
            )
        })
    }

    /// [`Self::relative`] + [`Self::open_dir_no_xdev`].
    ///
    /// # Errors
    /// As those.
    pub fn open_abs_no_xdev(&self, abs: &Path) -> Result<OwnedFd, Status> {
        self.open_dir_no_xdev(&self.relative(abs)?)
    }

    /// [`Self::relative`] + [`Self::open_dir`].
    ///
    /// # Errors
    /// As those.
    pub fn open_abs(&self, abs: &Path) -> Result<(String, OwnedFd), Status> {
        let rel = self.relative(abs)?;
        let fd = self.open_dir(&rel)?;
        Ok((rel, fd))
    }

    /// Opens the parent directory of `rel` (an `O_PATH` fd confined like
    /// [`Self::open_dir`]) and returns it with the final component, so the
    /// final component can be inspected / created / removed with `*at`
    /// syscalls relative to a pinned directory.
    ///
    /// # Errors
    /// As [`Self::open_dir`].
    pub fn open_parent<'r>(&self, rel: &'r str) -> Result<(OwnedFd, &'r str), Status> {
        let (parent, name) = split_parent(rel);
        Ok((self.open_dir(parent)?, name))
    }

    /// [`Self::open_parent`] that also refuses to cross any mount point
    /// (`RESOLVE_NO_XDEV`) on the way to the parent: a stage / publish
    /// target can never be placed inside a directory reached through a
    /// mount — in particular inside another volume's bind publication,
    /// which would plant the target (and a nested mount) in that volume's
    /// data.
    ///
    /// # Errors
    /// `PERMISSION_DENIED` for an escape or a mount crossing; otherwise as
    /// [`Self::open_dir`].
    pub fn open_parent_no_xdev<'r>(&self, rel: &'r str) -> Result<(OwnedFd, &'r str), Status> {
        self.open_parent_no_xdev_raw(rel).map_err(|e| {
            error::mount(
                &format!(
                    "open {} beneath {} without crossing a mount point",
                    split_parent(rel).0,
                    self.path.display()
                ),
                &e,
            )
        })
    }

    /// [`Self::open_parent_no_xdev`] with the raw `rk-mount` error, so a
    /// teardown can tell a **mount crossing** on the way to the parent
    /// ([`rk_mount::Error::is_escape`]: a mount covers an ancestor of the
    /// target, or a symlink leads out of the root) from "the parent does
    /// not exist" (`ENOENT`).
    ///
    /// # Errors
    /// As described.
    pub(crate) fn open_parent_no_xdev_raw<'r>(
        &self,
        rel: &'r str,
    ) -> Result<(OwnedFd, &'r str), rk_mount::Error> {
        let (parent, name) = split_parent(rel);
        rk_mount::validate_relative_path(parent)?;
        let fd = rk_mount::open_beneath_no_xdev(
            self.fd(),
            parent,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        )?;
        Ok((fd, name))
    }

    /// Whether `abs` is lexically beneath this root.
    #[must_use]
    pub fn contains(&self, abs: &Path) -> bool {
        self.relative(abs).is_ok()
    }
}

/// `/proc/self/fd/<n>`: a path that resolves to exactly the inode `fd`
/// pins, immune to later renames / symlink swaps of the original path.
#[must_use]
pub fn fd_path(fd: BorrowedFd<'_>) -> PathBuf {
    use std::os::fd::AsRawFd;
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

/// `/proc/<pid>/fd/<n>`: like [`fd_path`], but valid in a *child* process
/// (the `btrfs` CLI) too — `/proc/self` would name the child. Opening it
/// reaches exactly the inode `fd` pins (a magic link: no path lookup by
/// name), so a CLI given this path cannot be redirected by a rename or
/// swap of the original path or of any ancestor.
#[must_use]
pub fn proc_fd_path(fd: BorrowedFd<'_>) -> PathBuf {
    use std::os::fd::AsRawFd;
    PathBuf::from(format!(
        "/proc/{}/fd/{}",
        std::process::id(),
        fd.as_raw_fd()
    ))
}

/// Scripted probe failures for unit tests (per thread: the driver's
/// synchronous methods run on the calling test thread).
#[cfg(test)]
pub(crate) mod fault {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    thread_local! {
        static MNT_ID: RefCell<VecDeque<bool>> = const { RefCell::new(VecDeque::new()) };
        static REAL_PATH: RefCell<VecDeque<i32>> = const { RefCell::new(VecDeque::new()) };
    }

    /// The next mount-id probes on this thread: `true` finds no mount id
    /// (`statx` and `/proc/self/fdinfo` both failing), `false` asks the
    /// kernel as usual.
    pub(crate) fn script_missing_mount_ids(probes: &[bool]) {
        MNT_ID.with(|q| q.borrow_mut().extend(probes.iter().copied()));
    }

    /// Scripted mount-id probes not consumed yet.
    pub(crate) fn pending_mount_id_probes() -> usize {
        MNT_ID.with(|q| q.borrow().len())
    }

    pub(super) fn next_mount_id_failure() -> bool {
        MNT_ID.with(|q| q.borrow_mut().pop_front().unwrap_or(false))
    }

    /// The next [`super::real_path`] probes on this thread fail with the
    /// raw `errnos` (in order), as `readlink("/proc/self/fd/<n>")` would.
    pub(crate) fn script_real_path_errors(errnos: &[i32]) {
        REAL_PATH.with(|q| q.borrow_mut().extend(errnos.iter().copied()));
    }

    /// Scripted `real_path` failures not consumed yet.
    pub(crate) fn pending_real_path_errors() -> usize {
        REAL_PATH.with(|q| q.borrow().len())
    }

    pub(super) fn next_real_path_error() -> Option<i32> {
        REAL_PATH.with(|q| q.borrow_mut().pop_front())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Astra R8 P1-1: the target-root proof. Directory and subvolume must
    /// always match; within one boot the mount id must too (a bind of the
    /// very directory over the root changes only that); across a reboot
    /// the directory identity suffices; an unknown boot or mount id never
    /// proves a root.
    #[test]
    fn target_root_identity_proof() {
        let rec = TargetRootIdentity {
            fs_id: 0xf5,
            ino: 2,
            subvol_uuid: Some("u".into()),
            mnt_id: Some(40),
            boot_id: Some("boot-a".into()),
        };
        assert_eq!(rec.proves(&rec.clone()), Ok(()));
        let rejected = [
            TargetRootIdentity {
                fs_id: 0xf6,
                ..rec.clone()
            },
            TargetRootIdentity {
                ino: 3,
                ..rec.clone()
            },
            TargetRootIdentity {
                subvol_uuid: Some("v".into()),
                ..rec.clone()
            },
            TargetRootIdentity {
                subvol_uuid: None,
                ..rec.clone()
            },
            TargetRootIdentity {
                mnt_id: Some(41),
                ..rec.clone()
            },
            TargetRootIdentity {
                mnt_id: None,
                ..rec.clone()
            },
            TargetRootIdentity {
                boot_id: None,
                mnt_id: Some(41),
                ..rec.clone()
            },
            // A reboot never excuses another directory / subvolume.
            TargetRootIdentity {
                boot_id: Some("boot-b".into()),
                ino: 3,
                ..rec.clone()
            },
            TargetRootIdentity {
                boot_id: Some("boot-b".into()),
                subvol_uuid: None,
                ..rec
            },
        ];
        for live in rejected {
            assert!(rec.proves(&live).is_err(), "{live:?}");
        }
        let rebooted = TargetRootIdentity {
            boot_id: Some("boot-b".into()),
            mnt_id: Some(7),
            ..rec.clone()
        };
        assert_eq!(rec.proves(&rebooted), Ok(()));
        let unknown_boot = TargetRootIdentity {
            boot_id: None,
            ..rec.clone()
        };
        assert_eq!(
            unknown_boot.proves(&rec),
            Ok(()),
            "equal mount ids still prove it"
        );
        // The live root of a real directory reads its own identity.
        let tmp = tempfile::tempdir().unwrap();
        let root = ConfinedRoot::open(tmp.path(), false).unwrap();
        let live = TargetRootIdentity::of_fd(root.fd()).unwrap();
        assert_eq!(live.ino, InodeId::of_path(tmp.path()).unwrap().ino);
        assert!(live.mnt_id.is_some() && live.boot_id.is_some(), "{live:?}");
        assert_eq!(live.proves(&live.clone()), Ok(()));
    }

    /// Astra R9 P1-3 / P1-2: a live identity is never captured without a
    /// mount id, and a failed `/proc/self/fd` probe — `ENOENT` included —
    /// is never `NOT_FOUND`.
    #[test]
    fn identity_requires_a_mount_id_and_real_path_never_reports_not_found() {
        let tmp = tempfile::tempdir().unwrap();
        let root = ConfinedRoot::open(tmp.path(), false).unwrap();
        fault::script_missing_mount_ids(&[true]);
        let e = TargetRootIdentity::of_fd(root.fd()).unwrap_err();
        assert_eq!(e.code(), rk_csi_node::Code::FailedPrecondition, "{e}");
        assert!(e.message().contains("mount id"), "{e}");
        assert_eq!(fault::pending_mount_id_probes(), 0);
        assert!(
            TargetRootIdentity::of_fd(root.fd())
                .unwrap()
                .mnt_id
                .is_some()
        );
        for errno in [2, 13, 5] {
            fault::script_real_path_errors(&[errno]);
            let e = real_path(root.fd()).unwrap_err();
            assert_eq!(e.code(), rk_csi_node::Code::Internal, "{errno}: {e}");
        }
        assert_eq!(fault::pending_real_path_errors(), 0);
        assert_eq!(real_path(root.fd()).unwrap(), root.path());
    }

    #[test]
    fn id_validation() {
        let longest = "x".repeat(MAX_ID_LEN);
        for ok in ["pvc-1", "a.b_c-D", "pvc-3f2_default_data", longest.as_str()] {
            validate_id("id", ok).unwrap();
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "a/b",
            "a b",
            "a\0b",
            &"x".repeat(MAX_ID_LEN + 1),
        ] {
            assert!(validate_id("id", bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn persistent_identity_survives_dev_change_but_not_inode_or_fsid_change() {
        let rec = InodeId { dev: 40, ino: 256 };
        // Same boot.
        assert!(rec.matches_persistent(0, rec, 0));
        // Reboot: anonymous st_dev changed, fsid (UUID ^ subvol id) did not.
        let rebooted = InodeId { dev: 57, ino: 256 };
        assert!(rebooted.matches_persistent(0xfeed, rec, 0xfeed));
        // Another subvolume / filesystem: different fsid.
        assert!(!rebooted.matches_persistent(0xbeef, rec, 0xfeed));
        // Legacy record without fsid: st_dev must match.
        assert!(!rebooted.matches_persistent(0xfeed, rec, 0));
        // Different inode.
        assert!(!InodeId { dev: 40, ino: 257 }.matches_persistent(0xfeed, rec, 0xfeed));
    }

    #[test]
    fn contradictory_persistent_fsid_never_matches_even_with_equal_dev_ino() {
        // A replacement subvolume on a reused anonymous `st_dev`: its root
        // is inode 256 like every subvolume root, so `(dev, ino)` coincide,
        // but its persistent fsid (UUID ^ subvolume id) differs.
        let rec = InodeId { dev: 40, ino: 256 };
        let live = InodeId { dev: 40, ino: 256 };
        assert!(!live.matches_persistent(0xbeef, rec, 0xfeed));
        assert!(!live.matches_persistent(0xfeed, rec, 0xbeef));
        // Same persistent fsid: still the same subvolume.
        assert!(live.matches_persistent(0xfeed, rec, 0xfeed));
        // Only one side known (legacy record / fsid unavailable): `st_dev`
        // decides as before.
        assert!(live.matches_persistent(0xbeef, rec, 0));
        assert!(live.matches_persistent(0, rec, 0xfeed));
    }

    #[test]
    fn parent_split_and_overlap() {
        assert_eq!(split_parent("a"), (".", "a"));
        assert_eq!(split_parent("a/b/c"), ("a/b", "c"));
        assert!(overlaps(Path::new("/a/b"), Path::new("/a")));
        assert!(overlaps(Path::new("/a"), Path::new("/a/b/c")));
        assert!(!overlaps(Path::new("/a/bc"), Path::new("/a/b")));
    }

    #[test]
    fn relative_rejects_dotdot_and_outside() {
        let tmp = tempfile::tempdir().unwrap();
        let root = ConfinedRoot::open(tmp.path(), false).unwrap();
        let inside = root.path().join("v1");
        assert_eq!(root.relative(&inside).unwrap(), "v1");
        let dotdot = root.path().join("v1/../../etc");
        assert_eq!(
            root.relative(&dotdot).unwrap_err().code(),
            rk_csi_node::Code::InvalidArgument
        );
        assert_eq!(
            root.relative(Path::new("/etc")).unwrap_err().code(),
            rk_csi_node::Code::PermissionDenied
        );
        assert!(root.relative(Path::new("relative")).is_err());
        assert!(root.relative(root.path()).is_err());
    }

    #[test]
    fn open_dir_refuses_symlink_escape_and_final_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("base");
        std::fs::create_dir_all(base.join("real")).unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, base.join("escape")).unwrap();
        std::os::unix::fs::symlink("real", base.join("inner-link")).unwrap();
        let root = ConfinedRoot::open(&base, false).unwrap();
        root.open_dir("real").unwrap();
        let esc = root.open_dir("escape").unwrap_err();
        assert!(
            matches!(
                esc.code(),
                rk_csi_node::Code::PermissionDenied | rk_csi_node::Code::FailedPrecondition
            ),
            "{esc}"
        );
        // Escaping through an intermediate component is EXDEV.
        let mid = root.open_dir("escape/x").unwrap_err();
        assert_eq!(mid.code(), rk_csi_node::Code::PermissionDenied, "{mid}");
        // Even an in-root symlink is refused as the final component.
        assert_eq!(
            root.open_dir("inner-link").unwrap_err().code(),
            rk_csi_node::Code::FailedPrecondition
        );
        assert_eq!(
            root.open_dir("missing").unwrap_err().code(),
            rk_csi_node::Code::NotFound
        );
    }

    #[test]
    fn open_no_follow_refuses_symlinked_storage_root_and_subdir_before_creating_anything() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();

        // `<data-dir>/csi-local` is a symlink pointing outside `data_dir`.
        let csi_local = data_dir.join("csi-local");
        std::os::unix::fs::symlink(&outside, &csi_local).unwrap();
        let err = ConfinedRoot::open_no_follow(&csi_local, Some(&data_dir), true).unwrap_err();
        assert_eq!(err.code(), rk_csi_node::Code::FailedPrecondition, "{err}");
        let err2 = ConfinedRoot::open_no_follow(&csi_local, None, true).unwrap_err();
        assert_eq!(err2.code(), rk_csi_node::Code::FailedPrecondition, "{err2}");
        assert!(
            std::fs::read_dir(&outside).unwrap().next().is_none(),
            "nothing created in symlink target"
        );

        // Once replaced with a real directory, a symlinked `volumes` subdir is also refused.
        std::fs::remove_file(&csi_local).unwrap();
        let root = ConfinedRoot::open_no_follow(&csi_local, Some(&data_dir), true).unwrap();
        std::os::unix::fs::symlink(&outside, root.path().join("volumes")).unwrap();
        let err = root
            .ensure_subdir("volumes", Mode::from_raw_mode(0o755))
            .unwrap_err();
        assert_eq!(err.code(), rk_csi_node::Code::FailedPrecondition, "{err}");
        assert!(std::fs::read_dir(&outside).unwrap().next().is_none());
    }
}
