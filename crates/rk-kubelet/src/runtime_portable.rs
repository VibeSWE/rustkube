//! Portable non-Linux counterparts for [`VolumeHandle`], [`PrivateDir`], and
//! [`crate::runtime::Mount`] source helpers.
//!
//! On Linux, `rk-kubelet` pins every volume root with an `O_PATH` descriptor
//! (`OwnedFd`). On non-Linux hosts (macOS / Windows), there are no Linux mount
//! namespaces or `openat2(RESOLVE_BENEATH)` descriptors, so [`VolumeHandle`]
//! carries a validated [`PathBuf`] and enforces lexical containment checks;
//! Linux-only bind-mount staging (`stage_host_path`) fails closed.

use std::ffi::CString;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::error::{ErrorKind, Result, err};
use crate::runtime::{Mount, is_component};

/// Portable validated handle to a pod volume root on non-Linux hosts.
#[derive(Clone, Debug)]
pub struct VolumeHandle(Arc<PathBuf>);

impl VolumeHandle {
    /// Wraps a volume root path.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self(Arc::new(path))
    }

    /// Underlying path of the volume root.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

impl PartialEq for VolumeHandle {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for VolumeHandle {}

/// Portable check proving `path` lies lexically beneath `private_root` without
/// `..` traversal components.
///
/// # Errors
/// [`ErrorKind::Volume`] if `path` is not strictly beneath `private_root` or
/// contains `..`.
pub fn check_private_path(private_root: &Path, path: &Path) -> Result<()> {
    let has_parent_dir = |p: &Path| {
        p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    };
    if has_parent_dir(private_root) || has_parent_dir(path) {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "{} / private root {}: traversal component is forbidden",
                path.display(),
                private_root.display()
            ),
        ));
    }
    if !path.starts_with(private_root) || path == private_root {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "{} is not beneath private root {}",
                path.display(),
                private_root.display()
            ),
        ));
    }
    Ok(())
}

/// Ensures `dir` exists as a non-symlink directory on non-Linux hosts.
///
/// # Errors
/// [`ErrorKind::Volume`] if creation or verification fails.
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    PrivateDir::open_root(dir, true)?.map(drop).ok_or_else(|| {
        err(
            ErrorKind::Volume,
            format!("{}: private directory vanished", dir.display()),
        )
    })
}

/// Portable private staging directory on non-Linux hosts.
#[derive(Debug)]
pub struct PrivateDir {
    path: PathBuf,
}

impl PrivateDir {
    /// Opens or creates `path` as a real directory (refusing symlinks).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] if `path` is a symlink or cannot be created.
    pub fn open_root(path: &Path, create: bool) -> Result<Option<Self>> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(err(
                        ErrorKind::Volume,
                        format!("{} is not a real directory", path.display()),
                    ));
                }
                Ok(Some(Self {
                    path: path.to_path_buf(),
                }))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !create {
                    return Ok(None);
                }
                std::fs::create_dir_all(path).map_err(|err_io| {
                    err(
                        ErrorKind::Volume,
                        format!("create {}: {err_io}", path.display()),
                    )
                })?;
                Ok(Some(Self {
                    path: path.to_path_buf(),
                }))
            }
            Err(e) => Err(err(
                ErrorKind::Volume,
                format!("stat {}: {e}", path.display()),
            )),
        }
    }

    /// Directory path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Opens or creates a direct single-component child directory (refusing
    /// symlinks and traversal names).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] if `name` is not a single component, names a
    /// symlink/non-directory, or cannot be created.
    pub fn child(&self, name: &str, create: bool) -> Result<Option<Self>> {
        if !is_component(name) {
            return Err(err(
                ErrorKind::Volume,
                format!("invalid child directory name {name:?}"),
            ));
        }
        let target = self.path.join(name);
        match std::fs::symlink_metadata(&target) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(err(
                        ErrorKind::Volume,
                        format!("{} is not a real directory", target.display()),
                    ));
                }
                Ok(Some(Self { path: target }))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !create {
                    return Ok(None);
                }
                std::fs::create_dir(&target).map_err(|io_err| {
                    err(
                        ErrorKind::Volume,
                        format!("create {}: {io_err}", target.display()),
                    )
                })?;
                Ok(Some(Self { path: target }))
            }
            Err(e) => Err(err(
                ErrorKind::Volume,
                format!("stat {}: {e}", target.display()),
            )),
        }
    }

    /// Lists entry names inside this directory as `CString` (matching Linux
    /// `PrivateDir::entries` signature).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] if reading the directory fails.
    pub fn entries(&self) -> Result<Vec<CString>> {
        let mut out = Vec::new();
        let rd = std::fs::read_dir(&self.path).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("read_dir {}: {e}", self.path.display()),
            )
        })?;
        for entry in rd {
            let entry = entry.map_err(|e| {
                err(
                    ErrorKind::Volume,
                    format!("read_dir entry in {}: {e}", self.path.display()),
                )
            })?;
            if let Some(s) = entry.file_name().to_str() {
                if let Ok(cs) = CString::new(s) {
                    out.push(cs);
                }
            }
        }
        Ok(out)
    }

    /// Removes a direct non-symlink staging child directory if present.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] on invalid name, symlink, or removal failure.
    pub fn remove_staging_child(&self, name: &str) -> Result<()> {
        if !is_component(name) {
            return Err(err(
                ErrorKind::Volume,
                format!("invalid staging child name {name:?}"),
            ));
        }
        let target = self.path.join(name);
        match std::fs::symlink_metadata(&target) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(err(
                ErrorKind::Volume,
                format!("stat {}: {e}", target.display()),
            )),
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(err(
                        ErrorKind::Volume,
                        format!("refusing to remove symlink {}", target.display()),
                    ));
                }
                if meta.file_type().is_dir() {
                    std::fs::remove_dir(&target).map_err(|e| {
                        err(
                            ErrorKind::Volume,
                            format!("remove_dir {}: {e}", target.display()),
                        )
                    })
                } else {
                    std::fs::remove_file(&target).map_err(|e| {
                        err(
                            ErrorKind::Volume,
                            format!("remove_file {}: {e}", target.display()),
                        )
                    })
                }
            }
        }
    }
}

impl Mount {
    /// Resolves the bind source path on non-Linux hosts, rejecting any
    /// traversal (`..`, NUL, or absolute `sub_path`).
    ///
    /// # Errors
    /// [`ErrorKind::Config`] on invalid `sub_path`; [`ErrorKind::Volume`] if
    /// no root handle is present.
    pub fn open_source(&self) -> Result<PathBuf> {
        let Some(root) = &self.root else {
            return Err(err(
                ErrorKind::Volume,
                format!("mount {:?}: volume root is not pinned", self.container_path),
            ));
        };
        if self.sub_path.is_empty() {
            return Ok(root.as_path().to_path_buf());
        }
        if self.sub_path.starts_with('/')
            || self.sub_path.starts_with('\\')
            || self.sub_path.contains('\0')
            || self.sub_path.split(['/', '\\']).any(|c| c == "..")
        {
            return Err(err(
                ErrorKind::Config,
                format!(
                    "mount {:?}: invalid subPath {:?}",
                    self.container_path, self.sub_path
                ),
            ));
        }
        Ok(root.as_path().join(&self.sub_path))
    }

    /// Resolves and pins the target path for a bind mount on non-Linux hosts.
    ///
    /// # Errors
    /// As [`Self::open_source`].
    pub fn pin_source(&self) -> Result<Self> {
        let resolved = self.open_source()?;
        let mut out = self.clone();
        out.host_path = resolved.clone();
        out.sub_path.clear();
        out.root = Some(VolumeHandle::new(resolved));
        Ok(out)
    }

    /// Verifies that `host_path` matches the pinned root and is not a symlink.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] if unpinned, missing, symlinked, or mismatched.
    pub fn verify_host_path(&self) -> Result<()> {
        let Some(root) = &self.root else {
            return Err(err(
                ErrorKind::Volume,
                format!("mount {:?}: volume root is not pinned", self.container_path),
            ));
        };
        if self.host_path != root.as_path() {
            return Err(err(
                ErrorKind::Volume,
                format!(
                    "mount {:?}: host path {} does not match pinned root {}",
                    self.container_path,
                    self.host_path.display(),
                    root.as_path().display()
                ),
            ));
        }
        let meta = std::fs::symlink_metadata(&self.host_path).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!(
                    "mount {:?}: stat {}: {e}",
                    self.container_path,
                    self.host_path.display()
                ),
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(err(
                ErrorKind::Volume,
                format!(
                    "mount {:?}: host path {} is a symlink",
                    self.container_path,
                    self.host_path.display()
                ),
            ));
        }
        Ok(())
    }

    /// Verifies that `host_path` lies strictly beneath `private_root` and
    /// passes [`Self::verify_host_path`].
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] if outside `private_root` or unverified.
    pub fn verify_private_host_path(&self, private_root: &Path) -> Result<()> {
        if !self.host_path.starts_with(private_root) || self.host_path == private_root {
            return Err(err(
                ErrorKind::Volume,
                format!(
                    "mount {:?}: host path {} is not beneath private root {}",
                    self.container_path,
                    self.host_path.display(),
                    private_root.display()
                ),
            ));
        }
        self.verify_host_path()
    }

    /// Linux `open_tree` / `move_mount` bind staging is unavailable on
    /// non-Linux hosts; always fails closed.
    ///
    /// # Errors
    /// Always returns [`ErrorKind::Volume`].
    pub fn stage_host_path(&self, _dir: &PrivateDir, _name: &str) -> Result<PathBuf> {
        Err(err(
            ErrorKind::Volume,
            format!(
                "mount {:?}: host bind-mount staging requires Linux mount namespaces",
                self.container_path
            ),
        ))
    }

    /// Portable hosts do not expose Linux `(st_dev, st_ino)` fd-pinned IDs.
    #[must_use]
    pub fn pinned_id(&self) -> Option<(u64, u64)> {
        None
    }
}
