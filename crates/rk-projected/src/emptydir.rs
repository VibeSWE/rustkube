//! `emptyDir` (disk or size-capped `tmpfs`) and memory-backed volume
//! directories for Secrets / bound tokens (zero plaintext on NVMe).

#[cfg(target_os = "linux")]
use rk_mount::rustix::fd::{AsFd, BorrowedFd, OwnedFd};
#[cfg(target_os = "linux")]
use rk_mount::rustix::fs::{self, Mode, OFlags};
#[cfg(target_os = "linux")]
use rk_mount::{Errno, MountAttrs, NoSwap, TmpfsMount, TmpfsOptions, mount_tmpfs, remove_tree_at};

use crate::error::{Error, Result};

/// Upstream `emptyDir` permissions (`0777`, world-writable for any UID).
pub const EMPTY_DIR_MODE: u32 = 0o777;

/// Root of a `medium: Memory` `emptyDir`: upstream mounts its tmpfs without
/// `mode=`, so the root keeps tmpfs's default `1777` (world-writable and
/// sticky: only a file's owner may remove it).
pub const EMPTY_DIR_TMPFS_MODE: u32 = 0o1777;

/// The root mode of an `emptyDir` on `medium` ([`EMPTY_DIR_MODE`] on disk,
/// [`EMPTY_DIR_TMPFS_MODE`] on tmpfs).
#[must_use]
pub const fn empty_dir_mode(medium: EmptyDirMedium) -> u32 {
    match medium {
        EmptyDirMedium::Disk => EMPTY_DIR_MODE,
        EmptyDirMedium::Memory { .. } => EMPTY_DIR_TMPFS_MODE,
    }
}

/// `emptyDir.medium`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum EmptyDirMedium {
    /// Node disk (default).
    #[default]
    Disk,
    /// `Memory`: a pod-scoped `tmpfs`, capped at `size_limit_bytes` (the
    /// kubelet passes `sizeLimit`, or the pod's memory limit / node
    /// allocatable when unset).
    Memory {
        /// `size=` cap in bytes. `None` and `Some(0)` both mean "unset"
        /// (kernel default), never a zero-byte tmpfs.
        size_limit_bytes: Option<u64>,
    },
}

/// A set-up `emptyDir` (or memory-backed secret/token volume directory).
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct EmptyDirVolume {
    dir: OwnedFd,
    mount: Option<TmpfsMount>,
    /// An existing tmpfs was adopted rather than mounted by this call.
    adopted: bool,
}

#[cfg(target_os = "linux")]
impl EmptyDirVolume {
    /// fd on the volume root (the tmpfs root when memory-backed).
    #[must_use]
    pub fn dir(&self) -> BorrowedFd<'_> {
        self.dir.as_fd()
    }

    /// Whether the volume is a `tmpfs`.
    #[must_use]
    pub fn is_memory_backed(&self) -> bool {
        self.mount.is_some()
    }

    /// Whether an existing tmpfs was adopted (a retry or a kubelet restart)
    /// instead of mounted by this call: its contents and root mode are the
    /// ones left there. Always `false` for a disk volume.
    #[must_use]
    pub fn adopted(&self) -> bool {
        self.adopted
    }

    /// Whether the tmpfs was mounted with `noswap`.
    #[must_use]
    pub fn noswap(&self) -> bool {
        self.mount.as_ref().is_some_and(|m| m.noswap)
    }

    /// Unmounts (if memory-backed) and removes `name` from `parent`, fd-only.
    ///
    /// # Errors
    /// [`Error::Mount`].
    pub fn teardown(self, parent: impl AsFd, name: &str) -> Result<()> {
        drop(self.dir);
        if let Some(m) = self.mount {
            m.mount.unmount()?;
        }
        remove_tree_at(parent, name)?;
        Ok(())
    }
}

/// Validates a pod volume directory name: one path component, not `.`/`..`,
/// no NUL, ≤ 255 bytes.
///
/// # Errors
/// [`Error::InvalidVolumeName`].
pub fn validate_volume_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\0')
        || name.len() > 255
    {
        return Err(Error::InvalidVolumeName(name.to_owned()));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_dir(parent: BorrowedFd<'_>, name: &str) -> Result<OwnedFd> {
    fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(Error::sys("openat(volume dir)"))
}

/// Creates `parent/name` (mode `mode`, umask-proof) and, for
/// [`EmptyDirMedium::Memory`], mounts a hardened (`nosuid,nodev`),
/// size-capped, `noswap`-when-supported tmpfs on it via `fsmount` +
/// `move_mount`.
///
/// Idempotent: if `parent/name` is already an active tmpfs mountpoint (pod
/// sync retry, kubelet restart), that mount is adopted and its contents are
/// kept — a second tmpfs is never stacked over live volume data. The
/// existing tmpfs is only adopted if it is at least as strict as a fresh
/// mount would be (`nosuid,nodev`, capacity within `size_limit_bytes`,
/// `noswap` when required); otherwise setup fails closed and the existing
/// mount and its contents are left untouched.
///
/// # Errors
/// [`Error::InvalidVolumeName`] or [`Error::Mount`] (including when
/// `parent/name` is a mountpoint of a non-tmpfs filesystem, or a weaker
/// tmpfs: [`rk_mount::Error::AdoptMismatch`]).
#[cfg(target_os = "linux")]
pub fn setup_volume_dir(
    parent: impl AsFd,
    name: &str,
    medium: EmptyDirMedium,
    mode: u32,
) -> Result<EmptyDirVolume> {
    setup_volume_dir_with(parent, name, medium, mode, NoSwap::IfSupported, false)
}

/// `resize_adopted`: an existing tmpfs of another size is adopted and resized
/// to the cap (as far as its contents allow) instead of refused.
#[cfg(target_os = "linux")]
fn setup_volume_dir_with(
    parent: impl AsFd,
    name: &str,
    medium: EmptyDirMedium,
    mode: u32,
    noswap: NoSwap,
    resize_adopted: bool,
) -> Result<EmptyDirVolume> {
    validate_volume_name(name)?;
    let parent = parent.as_fd();
    match fs::mkdirat(parent, name, Mode::from_raw_mode(mode)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(errno) => return Err(Error::sys("mkdirat(volume dir)")(errno)),
    }
    let dir = open_dir(parent, name)?;
    let EmptyDirMedium::Memory { size_limit_bytes } = medium else {
        fs::fchmod(&dir, Mode::from_raw_mode(mode)).map_err(Error::sys("fchmod"))?;
        return Ok(EmptyDirVolume {
            dir,
            mount: None,
            adopted: false,
        });
    };
    let opts = TmpfsOptions {
        size_bytes: size_limit_bytes.filter(|&n| n > 0),
        mode,
        noswap,
        attrs: MountAttrs::hardened(),
        ..TmpfsOptions::default()
    };
    // Already set up (retry / restart): reuse, never stack a second tmpfs —
    // but only if it satisfies `opts` (size cap, hardening, noswap).
    let mut want = opts;
    if resize_adopted {
        want.size_bytes = None;
    }
    if let Some(existing) = TmpfsMount::adopt(parent, &dir, &want)? {
        if let (true, Some(cap)) = (resize_adopted, opts.size_bytes) {
            // Refused while more than `cap` is in use: the pod keeps its data.
            drop(existing.resize(cap));
        }
        return Ok(EmptyDirVolume {
            dir,
            mount: Some(existing),
            adopted: true,
        });
    }
    fs::fchmod(&dir, Mode::from_raw_mode(mode)).map_err(Error::sys("fchmod"))?;
    let mount = mount_tmpfs(&dir, &opts)?;
    // Re-open through the mount so `dir()` is the tmpfs root, not the
    // covered directory underneath it.
    let dir = fs::openat(
        mount.mount.root(),
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(Error::sys("openat(tmpfs root)"))?;
    Ok(EmptyDirVolume {
        dir,
        mount: Some(mount),
        adopted: false,
    })
}

/// Sets up an `emptyDir` volume ([`empty_dir_mode`]: `0777` on disk, `1777`
/// on tmpfs). An existing tmpfs is adopted with whatever root mode it has.
///
/// # Errors
/// As [`setup_volume_dir`].
#[cfg(target_os = "linux")]
pub fn setup_empty_dir(
    parent: impl AsFd,
    name: &str,
    medium: EmptyDirMedium,
) -> Result<EmptyDirVolume> {
    setup_volume_dir(parent, name, medium, empty_dir_mode(medium))
}

/// Like [`setup_empty_dir`] for a volume whose size may change while it is in
/// use, with an optional `emptyDir.mode`:
///
/// * `mode` replaces the root mode of a disk volume. Like upstream v1.38
///   (which applies it to the directory the tmpfs is mounted over), it does
///   not change the root of a memory-backed one.
/// * an existing tmpfs is adopted whatever its size, and resized to the
///   requested cap unless more than that is in use.
///
/// # Errors
/// As [`setup_volume_dir`].
#[cfg(target_os = "linux")]
pub fn setup_resizable_empty_dir(
    parent: impl AsFd,
    name: &str,
    medium: EmptyDirMedium,
    mode: Option<u32>,
) -> Result<EmptyDirVolume> {
    let root_mode = match medium {
        EmptyDirMedium::Disk => mode.map_or(EMPTY_DIR_MODE, |m| m & 0o7777),
        EmptyDirMedium::Memory { .. } => EMPTY_DIR_TMPFS_MODE,
    };
    setup_volume_dir_with(parent, name, medium, root_mode, NoSwap::IfSupported, true)
}

/// Changes the size cap of the memory-backed `emptyDir` `parent/name` in
/// place (in-place pod resize). `false` when it is not a tmpfs mount.
///
/// # Errors
/// [`Error::InvalidVolumeName`], or [`Error::Mount`] when the kernel refuses
/// (more than `bytes` in use): the volume keeps its size.
#[cfg(target_os = "linux")]
pub fn resize_memory_empty_dir(parent: impl AsFd, name: &str, bytes: u64) -> Result<bool> {
    validate_volume_name(name)?;
    let parent = parent.as_fd();
    let dir = open_dir(parent, name)?;
    let any = TmpfsOptions {
        size_bytes: None,
        noswap: NoSwap::IfSupported,
        attrs: MountAttrs::hardened(),
        ..TmpfsOptions::default()
    };
    let Some(mount) = TmpfsMount::adopt(parent, &dir, &any)? else {
        return Ok(false);
    };
    mount.resize(bytes)?;
    Ok(true)
}

/// Sets up the memory-backed directory for a Secret / bound-token /
/// projected volume (`tmpfs`, `0755`), ready for [`crate::AtomicWriter`].
///
/// `noswap` is **required** ([`NoSwap::Required`]): Secret and token bytes
/// must never reach swap, so this fails closed on kernels without tmpfs
/// `noswap` (Linux < 6.4) instead of silently mounting a swappable tmpfs.
/// Idempotent like [`setup_volume_dir`].
///
/// # Errors
/// As [`setup_volume_dir`]; [`Error::Mount`] (`Unsupported`) when `noswap`
/// cannot be guaranteed.
#[cfg(target_os = "linux")]
pub fn setup_memory_backed_dir(
    parent: impl AsFd,
    name: &str,
    size_limit_bytes: Option<u64>,
) -> Result<EmptyDirVolume> {
    setup_volume_dir_with(
        parent,
        name,
        EmptyDirMedium::Memory { size_limit_bytes },
        0o755,
        NoSwap::Required,
        false,
    )
}
