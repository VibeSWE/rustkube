//! fd-pinned mount publication: `open_tree(OPEN_TREE_CLONE)` + `move_mount`
//! bind mounts and `fsopen`/`fsmount` tmpfs, with per-mount attributes and
//! propagation applied to the *pinned* mount, never to a re-resolved string.
//!
//! ## Per-mount attributes without `mount_setattr(2)`
//! `rustix` 1.1 does not wrap `mount_setattr(2)` and this crate is
//! `#![forbid(unsafe_code)]`. Attributes are therefore applied as follows:
//! * **tmpfs:** atomically at `fsmount(..., MOUNT_ATTR_*)` time, before the
//!   mount is ever attached.
//! * **bind mounts:** after `move_mount`, with
//!   `mount(NULL, "/proc/self/fd/N", NULL, MS_REMOUNT | MS_BIND | MS_*)`, where
//!   `N` is the `open_tree` fd. The `/proc/self/fd` magic link is resolved by
//!   the kernel to exactly the pinned mount (no attacker-controlled path
//!   component is ever walked). If this step fails the mount is detached
//!   again (fail closed: a mount requested read-only is never left writable).
//!
//! `MS_REMOUNT | MS_BIND` only affects the top mount, so read-only is refused
//! for *recursive* clones ([`Error::Unsupported`]) instead of silently
//! producing writable sub-mounts.
//!
//! ## Inherited flags are never cleared
//! `MS_REMOUNT | MS_BIND` *replaces* the per-mount flag set. A clone of a
//! `ro`/`noexec`/`nodev`/`nosuid` source would therefore silently become
//! writable/executable if only the requested [`MountAttrs`] were passed. The
//! current flags of the pinned clone are read first with `fstatvfs(2)` and
//! OR-ed with the requested ones, so attributes can only ever be *tightened*
//! (the atime policy and `nosymfollow` of the source are preserved too).

use std::os::fd::AsRawFd;

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{self, AtFlags, Mode, OFlags, StatVfsMountFlags, StatxAttributes, StatxFlags};
use rustix::mount::{
    self, FsMountFlags, FsOpenFlags, MountAttrFlags, MountFlags, MountPropagationFlags,
    MoveMountFlags, OpenTreeFlags, UnmountFlags,
};

use crate::error::{Errno, Error, Result};

/// Mount propagation, applied recursively (`MS_REC`), mapped from the
/// Kubernetes `mountPropagation` field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Propagation {
    /// `rprivate` — Kubernetes `None` (default).
    #[default]
    RPrivate,
    /// `rslave` — Kubernetes `HostToContainer`.
    RSlave,
    /// `rshared` — Kubernetes `Bidirectional` (CSI node plugins such as
    /// SeaweedFS).
    RShared,
}

impl Propagation {
    fn flags(self) -> MountPropagationFlags {
        let base = match self {
            Self::RPrivate => MountPropagationFlags::PRIVATE,
            Self::RSlave => MountPropagationFlags::DOWNSTREAM,
            Self::RShared => MountPropagationFlags::SHARED,
        };
        base | MountPropagationFlags::REC
    }
}

/// Per-mount attributes for a published mount.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MountAttrs {
    /// `MOUNT_ATTR_RDONLY` / `MS_RDONLY`.
    pub read_only: bool,
    /// `MOUNT_ATTR_NOSUID` / `MS_NOSUID`.
    pub nosuid: bool,
    /// `MOUNT_ATTR_NODEV` / `MS_NODEV`.
    pub nodev: bool,
    /// `MOUNT_ATTR_NOEXEC` / `MS_NOEXEC`.
    pub noexec: bool,
    /// Recursive propagation type.
    pub propagation: Propagation,
}

impl MountAttrs {
    /// `nosuid,nodev`, `rprivate`: the kubelet default for pod volumes.
    #[must_use]
    pub const fn hardened() -> Self {
        Self {
            read_only: false,
            nosuid: true,
            nodev: true,
            noexec: false,
            propagation: Propagation::RPrivate,
        }
    }

    /// Returns a copy with `read_only` set.
    #[must_use]
    pub const fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Returns a copy with the given propagation.
    #[must_use]
    pub const fn with_propagation(mut self, propagation: Propagation) -> Self {
        self.propagation = propagation;
        self
    }

    fn ms_flags(self) -> MountFlags {
        let mut flags = MountFlags::empty();
        flags.set(MountFlags::RDONLY, self.read_only);
        flags.set(MountFlags::NOSUID, self.nosuid);
        flags.set(MountFlags::NODEV, self.nodev);
        flags.set(MountFlags::NOEXEC, self.noexec);
        flags
    }

    fn attr_flags(self) -> MountAttrFlags {
        let mut flags = MountAttrFlags::empty();
        flags.set(MountAttrFlags::MOUNT_ATTR_RDONLY, self.read_only);
        flags.set(MountAttrFlags::MOUNT_ATTR_NOSUID, self.nosuid);
        flags.set(MountAttrFlags::MOUNT_ATTR_NODEV, self.nodev);
        flags.set(MountAttrFlags::MOUNT_ATTR_NOEXEC, self.noexec);
        flags
    }
}

fn proc_fd_path(fd: BorrowedFd<'_>) -> String {
    format!("/proc/self/fd/{}", fd.as_raw_fd())
}

/// `statfs(2)` `f_type` of tmpfs.
pub const TMPFS_MAGIC: i64 = 0x0102_1994;

/// `ST_NOSYMFOLLOW` (Linux >= 5.10, `0x2000`): not (yet) named by
/// `rustix`'s [`StatVfsMountFlags`], but retained in `f_flag` by
/// `fstatvfs`.
pub const ST_NOSYMFOLLOW: StatVfsMountFlags = StatVfsMountFlags::from_bits_retain(0x2000);

/// The per-mount flags currently in effect on the mount that `fd` lives on
/// (`fstatvfs(2)` `f_flag`), as `MS_*` flags suitable for
/// `MS_REMOUNT | MS_BIND`.
///
/// `ST_RDONLY`, `ST_NOSUID`, `ST_NODEV`, `ST_NOEXEC`, `ST_SYNCHRONOUS`,
/// `ST_NOSYMFOLLOW` ([`ST_NOSYMFOLLOW`] -> `MS_NOSYMFOLLOW`) and the atime
/// policy (`ST_NOATIME`, `ST_NODIRATIME`, `ST_RELATIME`; neither
/// `noatime` nor `relatime` means `strictatime`) are carried over.
///
/// # Errors
/// [`Error::Sys`] if `fstatvfs` fails.
pub fn inherited_mount_flags(fd: impl AsFd) -> Result<MountFlags> {
    let vfs = fs::fstatvfs(fd).map_err(Error::sys("fstatvfs"))?;
    Ok(mount_flags_from_statvfs(vfs.f_flag))
}

/// The pure half of [`inherited_mount_flags`]: `fstatvfs` `f_flag` bits as
/// the `MS_*` flags a `MS_REMOUNT | MS_BIND` must carry to keep them
/// (including [`ST_NOSYMFOLLOW`] -> `MS_NOSYMFOLLOW`).
#[must_use]
pub fn mount_flags_from_statvfs(have: StatVfsMountFlags) -> MountFlags {
    let mut flags = MountFlags::empty();
    for (st, ms) in [
        (StatVfsMountFlags::RDONLY, MountFlags::RDONLY),
        (StatVfsMountFlags::NOSUID, MountFlags::NOSUID),
        (StatVfsMountFlags::NODEV, MountFlags::NODEV),
        (StatVfsMountFlags::NOEXEC, MountFlags::NOEXEC),
        (StatVfsMountFlags::NOATIME, MountFlags::NOATIME),
        (StatVfsMountFlags::NODIRATIME, MountFlags::NODIRATIME),
        (StatVfsMountFlags::RELATIME, MountFlags::RELATIME),
        (StatVfsMountFlags::SYNCHRONOUS, MountFlags::SYNCHRONOUS),
        (ST_NOSYMFOLLOW, MountFlags::NOSYMFOLLOW),
    ] {
        flags.set(ms, have.contains(st));
    }
    if !have.intersects(StatVfsMountFlags::NOATIME | StatVfsMountFlags::RELATIME) {
        // The kernel defaults a remount to `relatime`; keep `strictatime`.
        flags |= MountFlags::STRICTATIME;
    }
    flags
}

/// Mount ID (`statx(STATX_MNT_ID)`, the `/proc/self/mountinfo` ID) of the
/// mount `fd` lives on.
///
/// # Errors
/// [`Error::Unsupported`] before Linux 5.8, otherwise [`Error::Sys`].
pub fn mount_id(fd: impl AsFd) -> Result<u64> {
    let stx = fs::statx(fd, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
        .map_err(Error::sys("statx(STATX_MNT_ID)"))?;
    if !StatxFlags::from_bits_retain(stx.stx_mask).contains(StatxFlags::MNT_ID) {
        return Err(Error::Unsupported {
            what: "statx(STATX_MNT_ID) (Linux >= 5.8)",
            errno: Errno::NOSYS,
        });
    }
    Ok(stx.stx_mnt_id)
}

/// `true` if the inode pinned by `child` (opened relative to `parent`, so
/// path lookup already stepped onto anything mounted there) is the root of a
/// mount that is distinct from `parent`'s mount — i.e. `child` is an
/// active mountpoint, including a same-filesystem bind mount.
///
/// Uses `STATX_ATTR_MOUNT_ROOT` when the kernel reports it, else compares
/// `STATX_MNT_ID`s, else `st_dev`.
///
/// # Errors
/// [`Error::Sys`] if `statx`/`fstat` fails.
pub fn is_mount_root(parent: impl AsFd, child: impl AsFd) -> Result<bool> {
    let child = child.as_fd();
    let stx = fs::statx(child, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
        .map_err(Error::sys("statx"))?;
    if stx
        .stx_attributes_mask
        .contains(StatxAttributes::MOUNT_ROOT)
    {
        return Ok(stx.stx_attributes.contains(StatxAttributes::MOUNT_ROOT));
    }
    if StatxFlags::from_bits_retain(stx.stx_mask).contains(StatxFlags::MNT_ID) {
        return Ok(mount_id(parent)? != stx.stx_mnt_id);
    }
    let a = fs::fstat(parent).map_err(Error::sys("fstat"))?;
    let b = fs::fstat(child).map_err(Error::sys("fstat"))?;
    Ok(a.st_dev != b.st_dev)
}

/// Detaches `mount` after `cause`; a failed detach is surfaced as
/// [`Error::RollbackFailed`], never discarded.
fn rollback(mount: AttachedMount, cause: Error) -> Error {
    match mount.unmount() {
        Ok(()) => cause,
        Err(rollback) => Error::RollbackFailed {
            cause: Box::new(cause),
            rollback: Box::new(rollback),
        },
    }
}

fn map_mount_api_err(op: &'static str) -> impl FnOnce(Errno) -> Error {
    move |errno| match errno {
        Errno::NOSYS => Error::Unsupported {
            what: "new mount API (Linux >= 5.2)",
            errno,
        },
        _ => Error::Sys { op, errno },
    }
}

/// A detached clone of a mount tree created with `open_tree(OPEN_TREE_CLONE)`.
/// It is invisible to every path lookup until [`DetachedTree::attach`]ed;
/// dropping it discards the clone.
#[derive(Debug)]
pub struct DetachedTree {
    fd: OwnedFd,
    recursive: bool,
}

/// Clones the mount subtree rooted at the inode pinned by `source` (typically
/// the `O_PATH` fd from [`crate::resolve_subpath_beneath`]) via
/// `open_tree(source, "", AT_EMPTY_PATH | OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC
/// [| AT_RECURSIVE])`.
///
/// Because the clone is taken from the fd, a symlink swapped into the path
/// after resolution has no effect: the clone references the already-checked
/// inode.
///
/// # Errors
/// [`Error::Unsupported`] on kernels without `open_tree`; [`Error::Sys`]
/// otherwise (`EPERM` without `CAP_SYS_ADMIN`).
pub fn clone_tree(source: impl AsFd, recursive: bool) -> Result<DetachedTree> {
    let mut flags = OpenTreeFlags::AT_EMPTY_PATH
        | OpenTreeFlags::OPEN_TREE_CLONE
        | OpenTreeFlags::OPEN_TREE_CLOEXEC;
    if recursive {
        flags |= OpenTreeFlags::AT_RECURSIVE;
    }
    let fd = mount::open_tree(source, "", flags).map_err(map_mount_api_err("open_tree"))?;
    Ok(DetachedTree { fd, recursive })
}

impl DetachedTree {
    /// Whether the clone includes sub-mounts (`AT_RECURSIVE`).
    #[must_use]
    pub fn is_recursive(&self) -> bool {
        self.recursive
    }

    /// Sets recursive propagation on the detached tree before it is attached.
    ///
    /// Applying [`Propagation::RPrivate`] (or [`Propagation::RSlave`]) while the
    /// clone is still detached severs (or downgrades) any inherited shared peer
    /// group from the source mount before [`Self::attach`] ever makes it visible
    /// in the target mount namespace.
    ///
    /// # Errors
    /// [`Error::Sys`].
    pub fn set_propagation(&self, propagation: Propagation) -> Result<()> {
        mount::mount_change(proc_fd_path(self.fd.as_fd()), propagation.flags())
            .map_err(Error::sys("mount(MS_PRIVATE|MS_SLAVE|MS_SHARED)"))
    }

    /// Applies `attrs.propagation` to the detached clone, attaches it on top of
    /// the mount point pinned by `target` with
    /// `move_mount(tree, "", target, "", MOVE_MOUNT_F_EMPTY_PATH |
    /// MOVE_MOUNT_T_EMPTY_PATH)`, then applies `attrs` to the pinned mount.
    ///
    /// Setting propagation *before* `move_mount` guarantees a clone of a shared
    /// host mount leaves its peer group before entering the target mount
    /// namespace (and fails closed without attaching if `mount_change` fails).
    /// Propagation is applied again after `move_mount` in case `target` itself
    /// sits on a shared mount.
    ///
    /// Flags already in effect on the source mount (`ro`, `noexec`, ...) are
    /// preserved; see [`AttachedMount::remount_bind`].
    ///
    /// # Errors
    /// [`Error::Unsupported`] for read-only on a recursive clone; otherwise
    /// [`Error::Sys`]. On attribute failure the mount is detached again; if
    /// that detach fails too, [`Error::RollbackFailed`] carries both errors.
    pub fn attach(self, target: impl AsFd, attrs: &MountAttrs) -> Result<AttachedMount> {
        if self.recursive && attrs.read_only {
            return Err(Error::Unsupported {
                what: "recursive read-only bind requires mount_setattr(AT_RECURSIVE)",
                errno: Errno::OPNOTSUPP,
            });
        }
        self.set_propagation(attrs.propagation)?;
        mount::move_mount(
            &self.fd,
            "",
            target,
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        )
        .map_err(map_mount_api_err("move_mount"))?;
        let attached = AttachedMount { fd: self.fd };
        if let Err(e) = attached
            .remount_bind(attrs)
            .and_then(|()| attached.set_propagation(attrs.propagation))
        {
            return Err(rollback(attached, e));
        }
        Ok(attached)
    }
}

/// A mount attached to the filesystem tree, pinned by its root fd.
#[derive(Debug)]
pub struct AttachedMount {
    fd: OwnedFd,
}

impl AttachedMount {
    /// The fd pinning the mount root (usable as a dirfd for `openat`, as the
    /// source of another `open_tree`, ...).
    #[must_use]
    pub fn root(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Applies per-mount flags to the pinned bind mount via
    /// `MS_REMOUNT | MS_BIND` on its `/proc/self/fd` magic link.
    ///
    /// The flags currently in effect ([`inherited_mount_flags`]) are OR-ed
    /// with `attrs`, so this can only *add* `ro`/`nosuid`/`nodev`/`noexec`:
    /// binding a read-only or `noexec` source with
    /// [`MountAttrs::hardened`] keeps it read-only and `noexec`.
    ///
    /// # Errors
    /// [`Error::Sys`].
    pub fn remount_bind(&self, attrs: &MountAttrs) -> Result<()> {
        let flags = MountFlags::BIND | inherited_mount_flags(self.root())? | attrs.ms_flags();
        mount::mount_remount(proc_fd_path(self.root()), flags, "")
            .map_err(Error::sys("mount(MS_REMOUNT|MS_BIND)"))
    }

    /// Sets recursive propagation on the pinned mount.
    ///
    /// # Errors
    /// [`Error::Sys`].
    pub fn set_propagation(&self, propagation: Propagation) -> Result<()> {
        mount::mount_change(proc_fd_path(self.root()), propagation.flags())
            .map_err(Error::sys("mount(MS_PRIVATE|MS_SLAVE|MS_SHARED)"))
    }

    /// Lazily detaches the pinned mount (`umount2(MNT_DETACH)` on its magic
    /// link). Open fds into it stay valid until closed.
    ///
    /// # Errors
    /// [`Error::Sys`].
    pub fn unmount(self) -> Result<()> {
        mount::unmount(proc_fd_path(self.root()), UnmountFlags::DETACH)
            .map_err(Error::sys("umount2(MNT_DETACH)"))
    }

    /// Consumes `self` without unmounting, returning the pinned fd.
    #[must_use]
    pub fn into_fd(self) -> OwnedFd {
        self.fd
    }
}

/// Resolves `subpath` beneath `volume_root` with `RESOLVE_BENEATH`, clones
/// the pinned inode with `open_tree` and attaches it on `target`.
/// The full fd-only `subPath` publication path in one call.
///
/// # Errors
/// Any error of [`crate::resolve_subpath_beneath`], [`clone_tree`] or
/// [`DetachedTree::attach`]; nothing is mounted on failure.
pub fn bind_subpath(
    volume_root: impl AsFd,
    subpath: &str,
    target: impl AsFd,
    attrs: &MountAttrs,
) -> Result<AttachedMount> {
    let resolved = crate::resolve_subpath_beneath(volume_root, subpath)?;
    clone_tree(resolved.fd(), false)?.attach(target, attrs)
}

/// Whether to request tmpfs `noswap` (Linux >= 6.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum NoSwap {
    /// Never request `noswap`.
    Disabled,
    /// Request `noswap`; silently fall back on kernels that reject it.
    #[default]
    IfSupported,
    /// Request `noswap`; fail with [`Error::Unsupported`] if rejected.
    Required,
}

/// Options for [`mount_tmpfs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TmpfsOptions {
    /// `size=` in bytes; `None` keeps the kernel default (50% of RAM).
    pub size_bytes: Option<u64>,
    /// Root directory mode (`mode=`).
    pub mode: u32,
    /// Root directory owner (`uid=`).
    pub uid: Option<u32>,
    /// Root directory group (`gid=`).
    pub gid: Option<u32>,
    /// `noswap` policy (secrets and tokens must never reach swap).
    pub noswap: NoSwap,
    /// Per-mount attributes (applied atomically by `fsmount`).
    pub attrs: MountAttrs,
}

impl Default for TmpfsOptions {
    fn default() -> Self {
        Self {
            size_bytes: None,
            mode: 0o755,
            uid: None,
            gid: None,
            noswap: NoSwap::IfSupported,
            attrs: MountAttrs::hardened(),
        }
    }
}

/// A tmpfs attached by [`mount_tmpfs`].
#[derive(Debug)]
pub struct TmpfsMount {
    /// The attached mount.
    pub mount: AttachedMount,
    /// Whether `noswap` was actually applied.
    pub noswap: bool,
}

fn tmpfs_context(opts: &TmpfsOptions, noswap: bool) -> Result<OwnedFd> {
    let fs = mount::fsopen("tmpfs", FsOpenFlags::FSOPEN_CLOEXEC)
        .map_err(map_mount_api_err("fsopen(tmpfs)"))?;
    let set = |key: &str, value: String| {
        mount::fsconfig_set_string(&fs, key, value).map_err(Error::sys("fsconfig(SET_STRING)"))
    };
    set("source", "tmpfs".to_owned())?;
    set("mode", format!("{:o}", opts.mode & 0o7777))?;
    if let Some(size) = opts.size_bytes {
        set("size", size.to_string())?;
    }
    if let Some(uid) = opts.uid {
        set("uid", uid.to_string())?;
    }
    if let Some(gid) = opts.gid {
        set("gid", gid.to_string())?;
    }
    if noswap {
        mount::fsconfig_set_flag(&fs, "noswap").map_err(|errno| Error::Unsupported {
            what: "tmpfs noswap (Linux >= 6.4)",
            errno,
        })?;
    }
    mount::fsconfig_create(&fs).map_err(Error::sys("fsconfig(CMD_CREATE)"))?;
    mount::fsmount(&fs, FsMountFlags::FSMOUNT_CLOEXEC, opts.attrs.attr_flags())
        .map_err(Error::sys("fsmount"))
}

/// Creates a size-capped tmpfs with `fsopen`/`fsconfig`/`fsmount` (attributes
/// applied atomically at creation) and attaches it on the directory pinned by
/// `target` with `move_mount(MOVE_MOUNT_T_EMPTY_PATH)`.
///
/// # Errors
/// [`Error::Unsupported`] when the mount API (or required `noswap`) is
/// unavailable, otherwise [`Error::Sys`].
pub fn mount_tmpfs(target: impl AsFd, opts: &TmpfsOptions) -> Result<TmpfsMount> {
    let (mnt, noswap) = match opts.noswap {
        NoSwap::Disabled => (tmpfs_context(opts, false)?, false),
        NoSwap::Required => (tmpfs_context(opts, true)?, true),
        NoSwap::IfSupported => match tmpfs_context(opts, true) {
            Ok(fd) => (fd, true),
            Err(Error::Unsupported {
                errno: Errno::INVAL,
                ..
            }) => (tmpfs_context(opts, false)?, false),
            Err(e) => return Err(e),
        },
    };
    mount::move_mount(
        &mnt,
        "",
        target,
        "",
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
    )
    .map_err(map_mount_api_err("move_mount"))?;
    let mount = AttachedMount { fd: mnt };
    if let Err(e) = mount.set_propagation(opts.attrs.propagation) {
        return Err(rollback(mount, e));
    }
    Ok(TmpfsMount { mount, noswap })
}

/// `true` if the `/proc/self/mountinfo` entry for mount `id` lists `noswap`
/// among its super-block options. Unreadable mountinfo reads as `false`.
fn mountinfo_has_noswap(id: u64) -> bool {
    std::fs::read("/proc/self/mountinfo").is_ok_and(|info| mountinfo_bytes_has_noswap(&info, id))
}

/// Byte-level `/proc/self/mountinfo` lookup: mount points are arbitrary
/// bytes (only space, tab, newline and backslash are octal-escaped by the
/// kernel), so an unrelated mount with a non-UTF-8 path must never make the
/// whole table unreadable.
///
/// Line format: `id parent maj:min root mountpoint opts [optional...] -
/// fstype source superopts`.
fn mountinfo_bytes_has_noswap(info: &[u8], id: u64) -> bool {
    let id = id.to_string();
    info.split(|&b| b == b'\n')
        .find(|line| line.split(|&b| b == b' ').next() == Some(id.as_bytes()))
        .and_then(|line| {
            line.split(|&b| b == b' ')
                .skip(6)
                .skip_while(|field| *field != b"-")
                .nth(3)
        })
        .is_some_and(|opts| opts.split(|&b| b == b',').any(|o| o == b"noswap"))
}

/// Checks that an existing tmpfs (statted via `fstatvfs`) satisfies `want`:
/// every requested per-mount flag is in effect and its capacity does not
/// exceed the requested `size=` cap (tmpfs rounds `size=` up to whole
/// pages, `f_frsize`; `f_blocks == 0` means unlimited).
fn check_adoptable(vfs: &fs::StatVfs, want: &TmpfsOptions) -> Result<()> {
    let mismatch = |reason| Err(Error::AdoptMismatch { reason });
    for (requested, flag, reason) in [
        (
            want.attrs.read_only,
            StatVfsMountFlags::RDONLY,
            "existing tmpfs is not read-only",
        ),
        (
            want.attrs.nosuid,
            StatVfsMountFlags::NOSUID,
            "existing tmpfs is not nosuid",
        ),
        (
            want.attrs.nodev,
            StatVfsMountFlags::NODEV,
            "existing tmpfs is not nodev",
        ),
        (
            want.attrs.noexec,
            StatVfsMountFlags::NOEXEC,
            "existing tmpfs is not noexec",
        ),
    ] {
        if requested && !vfs.f_flag.contains(flag) {
            return mismatch(reason);
        }
    }
    if let Some(limit) = want.size_bytes.filter(|&n| n > 0) {
        if vfs.f_blocks == 0 {
            return mismatch("existing tmpfs has no size cap");
        }
        let allowed_blocks = limit.div_ceil(vfs.f_frsize.max(1));
        if vfs.f_blocks > allowed_blocks {
            return mismatch("existing tmpfs is larger than the requested size cap");
        }
    }
    Ok(())
}

impl TmpfsMount {
    /// Adopts an *already attached* tmpfs whose root is the directory pinned
    /// by `dir` (opened relative to `parent`). Used to make memory-backed
    /// volume setup idempotent instead of stacking a second tmpfs over live
    /// data.
    ///
    /// The existing mount must satisfy `want` (the options a fresh
    /// [`mount_tmpfs`] would have used): every requested `ro` / `nosuid` /
    /// `nodev` / `noexec` flag in effect, capacity (`f_blocks * f_frsize`)
    /// not above `want.size_bytes` (rounded up to whole pages), and `noswap`
    /// in effect when [`NoSwap::Required`]. On mismatch this fails closed and
    /// touches nothing: the existing mount and its contents are kept.
    ///
    /// Returns `Ok(None)` when `dir` is not a mountpoint.
    ///
    /// # Errors
    /// [`Error::WrongType`] if `dir` is a mountpoint of a filesystem other
    /// than tmpfs; [`Error::AdoptMismatch`] if the tmpfs is weaker than
    /// `want`; [`Error::Unsupported`] if `noswap` is required but not in
    /// effect; otherwise [`Error::Sys`].
    pub fn adopt(parent: impl AsFd, dir: impl AsFd, want: &TmpfsOptions) -> Result<Option<Self>> {
        let dir = dir.as_fd();
        if !is_mount_root(parent, dir)? {
            return Ok(None);
        }
        #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
        let f_type = fs::fstatfs(dir).map_err(Error::sys("fstatfs"))?.f_type as i64;
        if f_type != TMPFS_MAGIC {
            return Err(Error::WrongType {
                path: ".".to_owned(),
                expected: "tmpfs mount",
            });
        }
        check_adoptable(&fs::fstatvfs(dir).map_err(Error::sys("fstatvfs"))?, want)?;
        let noswap = mount_id(dir).is_ok_and(mountinfo_has_noswap);
        if want.noswap == NoSwap::Required && !noswap {
            return Err(Error::Unsupported {
                what: "existing tmpfs volume is not mounted noswap",
                errno: Errno::OPNOTSUPP,
            });
        }
        let fd = fs::openat(
            dir,
            ".",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(Error::sys("openat(tmpfs root)"))?;
        Ok(Some(Self {
            mount: AttachedMount { fd },
            noswap,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INFO: &[u8] = b"22 1 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw\n\
          77 22 0:50 / /tmp/caf\xe9\xff\\040x rw,relatime - tmpfs tmpfs rw,size=64k\n\
          91 22 0:51 / /run/a rw,nosuid,nodev shared:5 master:1 - tmpfs tmpfs rw,size=64k,noswap,mode=755\n\
          92 22 0:52 / /run/b rw - tmpfs tmpfs rw,size=64k\n";

    #[test]
    fn mountinfo_noswap_is_parsed_from_raw_bytes() {
        // `\xe9\xff` is not valid UTF-8: the old `read_to_string` parser
        // returned `false` for *every* mount on such a table.
        assert!(INFO.windows(2).any(|w| w == b"\xe9\xff"));
        assert!(mountinfo_bytes_has_noswap(INFO, 91));
        assert!(!mountinfo_bytes_has_noswap(INFO, 92));
        assert!(!mountinfo_bytes_has_noswap(INFO, 77));
        assert!(!mountinfo_bytes_has_noswap(INFO, 22));
        assert!(!mountinfo_bytes_has_noswap(INFO, 9));
        assert!(!mountinfo_bytes_has_noswap(b"", 91));
        // `noswap` only counts in the super-block options, not elsewhere.
        assert!(!mountinfo_bytes_has_noswap(
            b"5 1 0:9 / /noswap rw,noswap - tmpfs noswap rw\n",
            5
        ));
    }

    #[test]
    fn st_nosymfollow_matches_kernel_abi() {
        assert_eq!(ST_NOSYMFOLLOW.bits(), 0x2000);
        assert_eq!(MountFlags::NOSYMFOLLOW.bits(), 256);
    }

    /// R4 P1-2: `ST_NOSYMFOLLOW` survives the statvfs -> `MS_*` mapping
    /// every pinned-fd remount builds on.
    #[test]
    fn statvfs_mapping_preserves_nosymfollow() {
        let f = mount_flags_from_statvfs(ST_NOSYMFOLLOW | StatVfsMountFlags::NOSUID);
        assert!(f.contains(MountFlags::NOSYMFOLLOW | MountFlags::NOSUID));
        assert!(
            !mount_flags_from_statvfs(StatVfsMountFlags::empty()).contains(MountFlags::NOSYMFOLLOW)
        );
    }
}
