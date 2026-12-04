//! Linux `overlayfs` rootfs mounter with mount-option injection validation,
//! optional [`MountFlags`] (e.g. `NOSUID | NODEV`), absolute mountpoint
//! canonicalization for `chdir`-safe cleanup, `MNT_DETACH` fallback on busy
//! unmounts, and RAII [`MountedRootfs`] guard.
//!
//! Uses [`rustix::mount::mount`] and [`rustix::mount::unmount`] directly so
//! this crate remains `#![forbid(unsafe_code)]`.

use std::ffi::CString;
use std::path::{Path, PathBuf};

pub use rustix::mount::MountFlags;
use rustix::mount::UnmountFlags;

use crate::error::{Error, Result};
use crate::store::PulledImage;

/// Options controlling Linux `overlayfs` `mount(2)` behavior.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct OverlayMountOptions {
    /// Linux `mount(2)` flags (defaults to [`MountFlags::empty()`]; callers can
    /// pass e.g. `MountFlags::NOSUID | MountFlags::NODEV` via [`Self::with_flags`]
    /// or [`Self::hardened`]).
    pub mount_flags: MountFlags,
}

impl Default for OverlayMountOptions {
    fn default() -> Self {
        Self {
            mount_flags: MountFlags::empty(),
        }
    }
}

impl OverlayMountOptions {
    /// Creates [`OverlayMountOptions`] with explicit Linux [`MountFlags`].
    #[must_use]
    pub const fn with_flags(mount_flags: MountFlags) -> Self {
        Self { mount_flags }
    }

    /// Creates hardened mount options (`MountFlags::NOSUID | MountFlags::NODEV`).
    #[must_use]
    pub fn hardened() -> Self {
        Self {
            mount_flags: MountFlags::NOSUID | MountFlags::NODEV,
        }
    }
}

/// RAII handle to an active Linux `overlayfs` mount.
///
/// Always stores the canonicalized **absolute** mountpoint path so dropping a
/// [`MountedRootfs`] unmounts `merged_dir` cleanly (with `MNT_DETACH` fallback)
/// even if the process changed working directories (`chdir`) after mounting.
/// Call [`MountedRootfs::unmount`] for explicit error handling, or
/// [`MountedRootfs::disarm`] to hand ownership to a long-lived runtime supervisor.
#[derive(Debug)]
pub struct MountedRootfs {
    merged_dir: PathBuf,
    active: bool,
}

impl MountedRootfs {
    /// Returns the canonical absolute path of the merged overlayfs mountpoint.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.merged_dir
    }

    /// Explicitly unmounts the overlayfs rootfs and returns any OS error.
    pub fn unmount(mut self) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        self.active = false;
        unmount_overlayfs(&self.merged_dir)
    }

    /// Disarms automatic unmount on drop and returns the mounted absolute path.
    #[must_use]
    pub fn disarm(mut self) -> PathBuf {
        self.active = false;
        self.merged_dir.clone()
    }
}

impl Drop for MountedRootfs {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            // Best-effort unmount during Drop (cannot propagate errors from Drop).
            drop(unmount_overlayfs(&self.merged_dir));
        }
    }
}

/// Validates a single directory path for inclusion in a Linux `overlayfs` mount
/// data string.
///
/// Rejects empty paths, non-UTF-8 paths, and characters with special meaning in
/// kernel overlayfs option parsing: `,` (option delimiter), `:` (`lowerdir`
/// delimiter), `=` (key/value delimiter), `\` (escape character), `\0`, and `\n`.
pub fn validate_overlay_path(path: &Path) -> Result<&str> {
    let Some(s) = path.to_str() else {
        return Err(Error::overlay(
            "validate overlay path",
            format!("path `{}` is not valid UTF-8", path.display()),
        ));
    };
    if s.is_empty() {
        return Err(Error::overlay(
            "validate overlay path",
            "overlay path must not be empty",
        ));
    }
    for &b in s.as_bytes() {
        if matches!(b, b',' | b':' | b'=' | b'\\' | b'\0' | b'\n' | b'\r') {
            return Err(Error::overlay(
                "validate overlay path",
                format!(
                    "path `{s}` contains forbidden overlayfs mount option character (0x{b:02x})"
                ),
            ));
        }
    }
    Ok(s)
}

/// Builds and validates the `mount(2)` `data` string for Linux `overlayfs`.
///
/// `lower_dirs` MUST be ordered topmost-layer-first (`lower_dirs[0]` shadows
/// `lower_dirs[1]`, etc.), matching Linux `overlayfs` `lowerdir=TOP:...:BASE`
/// semantics.
///
/// Both `upper_dir` and `work_dir` must be `Some` for a writable rootfs, or
/// both `None` for a read-only overlay mount (which requires at least 2 lower
/// layers on Linux overlayfs).
pub fn build_overlay_options(
    lower_dirs: &[PathBuf],
    upper_dir: Option<&Path>,
    work_dir: Option<&Path>,
) -> Result<String> {
    if lower_dirs.is_empty() {
        return Err(Error::overlay(
            "build overlay options",
            "at least one lowerdir is required",
        ));
    }
    if upper_dir.is_some() != work_dir.is_some() {
        return Err(Error::overlay(
            "build overlay options",
            "upperdir and workdir must either both be provided or both omitted",
        ));
    }
    if upper_dir.is_none() && lower_dirs.len() < 2 {
        return Err(Error::overlay(
            "build overlay options",
            "read-only overlayfs without upperdir/workdir requires at least 2 lowerdirs",
        ));
    }

    let mut opts = String::from("lowerdir=");
    for (idx, dir) in lower_dirs.iter().enumerate() {
        let valid = validate_overlay_path(dir)?;
        if idx > 0 {
            opts.push(':');
        }
        opts.push_str(valid);
    }

    if let (Some(upper), Some(work)) = (upper_dir, work_dir) {
        let valid_upper = validate_overlay_path(upper)?;
        let valid_work = validate_overlay_path(work)?;
        opts.push_str(",upperdir=");
        opts.push_str(valid_upper);
        opts.push_str(",workdir=");
        opts.push_str(valid_work);
    }

    Ok(opts)
}

/// Mounts a writable Linux `overlayfs` rootfs at `merged_dir` using default
/// [`OverlayMountOptions`].
///
/// `lower_dirs` are ordered topmost-layer-first (`lowerdir=L_top:...:L_base`).
/// Single-layer (`lower_dirs.len() == 1`) and multi-layer stacks are both
/// supported cleanly.
pub fn mount_overlayfs(
    lower_dirs: &[PathBuf],
    upper_dir: &Path,
    work_dir: &Path,
    merged_dir: &Path,
) -> Result<MountedRootfs> {
    mount_overlayfs_with_options(
        lower_dirs,
        upper_dir,
        work_dir,
        merged_dir,
        OverlayMountOptions::default(),
    )
}

/// Mounts a writable Linux `overlayfs` rootfs at `merged_dir` with explicit
/// [`OverlayMountOptions`] (e.g. `MountFlags::NOSUID | MountFlags::NODEV`).
///
/// Resolves `merged_dir` to its canonical absolute path before mounting and
/// stores that absolute path in [`MountedRootfs`] so `Drop` / `unmount` works
/// reliably even after `std::env::set_current_dir`.
pub fn mount_overlayfs_with_options(
    lower_dirs: &[PathBuf],
    upper_dir: &Path,
    work_dir: &Path,
    merged_dir: &Path,
    mount_options: OverlayMountOptions,
) -> Result<MountedRootfs> {
    let options = build_overlay_options(lower_dirs, Some(upper_dir), Some(work_dir))?;
    let options_cstr = CString::new(options)
        .map_err(|err| Error::overlay("encode overlayfs options", err.to_string()))?;

    for dir in lower_dirs {
        if !dir.is_dir() {
            return Err(Error::overlay(
                "mount overlayfs",
                format!(
                    "lowerdir `{}` does not exist or is not a directory",
                    dir.display()
                ),
            ));
        }
    }
    for (label, dir) in [
        ("upperdir", upper_dir),
        ("workdir", work_dir),
        ("merged", merged_dir),
    ] {
        if !dir.is_dir() {
            return Err(Error::overlay(
                "mount overlayfs",
                format!(
                    "{label} `{}` does not exist or is not a directory",
                    dir.display()
                ),
            ));
        }
    }

    let abs_merged = std::fs::canonicalize(merged_dir).map_err(|err| {
        Error::overlay(
            format!("canonicalize merged dir `{}`", merged_dir.display()),
            err.to_string(),
        )
    })?;

    rustix::mount::mount(
        "overlay",
        &abs_merged,
        "overlay",
        mount_options.mount_flags,
        Some(options_cstr.as_c_str()),
    )
    .map_err(|errno| {
        Error::overlay(
            format!("mount overlayfs at `{}`", abs_merged.display()),
            format!("mount(2) failed: {errno}"),
        )
    })?;

    Ok(MountedRootfs {
        merged_dir: abs_merged,
        active: true,
    })
}

/// Convenience helper that mounts a [`PulledImage`]'s layers in correct
/// overlayfs order (reversing `image.layer_dirs` from base-first to top-first).
pub fn mount_image_rootfs(
    image: &PulledImage,
    upper_dir: &Path,
    work_dir: &Path,
    merged_dir: &Path,
) -> Result<MountedRootfs> {
    mount_image_rootfs_with_options(
        image,
        upper_dir,
        work_dir,
        merged_dir,
        OverlayMountOptions::default(),
    )
}

/// Convenience helper that mounts a [`PulledImage`]'s layers with explicit
/// [`OverlayMountOptions`] (e.g. `MountFlags::NOSUID | MountFlags::NODEV`).
pub fn mount_image_rootfs_with_options(
    image: &PulledImage,
    upper_dir: &Path,
    work_dir: &Path,
    merged_dir: &Path,
    mount_options: OverlayMountOptions,
) -> Result<MountedRootfs> {
    let lowers = image.overlay_lower_dirs();
    mount_overlayfs_with_options(&lowers, upper_dir, work_dir, merged_dir, mount_options)
}

/// Unmounts an `overlayfs` mountpoint, falling back to `MNT_DETACH` on `EBUSY`.
pub fn unmount_overlayfs(merged_dir: &Path) -> Result<()> {
    match rustix::mount::unmount(merged_dir, UnmountFlags::empty()) {
        Ok(()) => Ok(()),
        Err(rustix::io::Errno::BUSY) => rustix::mount::unmount(merged_dir, UnmountFlags::DETACH)
            .map_err(|errno| {
                Error::overlay(
                    format!("lazy unmount `{}`", merged_dir.display()),
                    format!("umount2(MNT_DETACH) failed: {errno}"),
                )
            }),
        Err(errno) => Err(Error::overlay(
            format!("unmount `{}`", merged_dir.display()),
            format!("umount2 failed: {errno}"),
        )),
    }
}
