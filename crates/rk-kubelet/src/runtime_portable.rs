//! Portable non-Linux counterparts for [`VolumeHandle`], [`PrivateDir`], and
//! [`crate::runtime::Mount`] source helpers.
//!
//! On Linux, `rk-kubelet` pins every volume root with an `O_PATH` descriptor
//! (`OwnedFd`). On non-Linux hosts (macOS / Windows), there are no Linux mount
//! namespaces or `openat2(RESOLVE_BENEATH)` descriptors, so [`VolumeHandle`]
//! carries a validated [`PathBuf`] and enforces lexical containment checks.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::error::{ErrorKind, Result, err};
use crate::runtime::Mount;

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
}
