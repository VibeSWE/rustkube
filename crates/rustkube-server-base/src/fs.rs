//! Durable directory creation shared by the `rustkube server` crates: every
//! created component's parent directory is `fsync`ed, symlinks are refused.

use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::error::{ServerError, err_io};

fn parent_dir_of(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| {
            if path.is_absolute() {
                Path::new("/")
            } else {
                Path::new(".")
            }
        })
}

/// Creates `path` and every missing ancestor top-down with `mode`, walking ALL
/// components of `path` and `fsync`ing every component's parent directory (even
/// for already-existing ancestors, so a retry after a crash between `mkdir(a)`
/// and `fsync(parent(a))` still durably syncs `parent(a)`). Rejects symlink
/// components along the path.
pub fn create_dir_all_durable(path: &Path, mode: u32) -> Result<(), ServerError> {
    create_dir_all_durable_with_sync(path, mode, &mut sync_dir_path)
}

/// Same as [`create_dir_all_durable`] with an injectable `sync_dir` callback
/// (for deterministic unit testing of ancestor parent `fsync` coverage).
///
/// # Errors
/// [`ServerError`] if any path component is a symlink/non-directory, cannot be
/// created or chmodded, or `sync_dir` fails.
pub fn create_dir_all_durable_with_sync(
    path: &Path,
    mode: u32,
    sync_dir: &mut impl FnMut(&Path) -> Result<(), ServerError>,
) -> Result<(), ServerError> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }

    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if matches!(
            comp,
            Component::Prefix(_) | Component::RootDir | Component::CurDir | Component::ParentDir
        ) {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if !meta.file_type().is_dir() {
                    return Err(err_io(format!(
                        "directory path {} exists and is not a real directory (symlink or file)",
                        cur.display()
                    )));
                }
                // Always fsync this component's parent even if `cur` already existed:
                // an earlier run may have crashed between `mkdir(cur)` and `fsync(parent(cur))`.
                sync_dir(parent_dir_of(&cur))?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt as _;
                    builder.mode(mode);
                }
                #[cfg(not(unix))]
                let _ = mode;

                match builder.create(&cur) {
                    Ok(()) => {}
                    Err(ce) if ce.kind() == io::ErrorKind::AlreadyExists => {
                        let meta = fs::symlink_metadata(&cur).map_err(|se| {
                            err_io(format!("stat directory {}: {se}", cur.display()))
                        })?;
                        if !meta.file_type().is_dir() {
                            return Err(err_io(format!(
                                "directory path {} is not a real directory",
                                cur.display()
                            )));
                        }
                    }
                    Err(ce) => {
                        return Err(err_io(format!("create directory {}: {ce}", cur.display())));
                    }
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    fs::set_permissions(&cur, fs::Permissions::from_mode(mode)).map_err(|pe| {
                        err_io(format!("chmod {:04o} {}: {pe}", mode, cur.display()))
                    })?;
                }
                sync_dir(parent_dir_of(&cur))?;
            }
            Err(e) => {
                return Err(err_io(format!("stat directory {}: {e}", cur.display())));
            }
        }
    }

    Ok(())
}

/// Ensures `path` exists as a private `0700` non-symlink directory, durably
/// `fsync`ing every created ancestor.
pub fn ensure_private_dir(path: &Path) -> Result<(), ServerError> {
    create_dir_all_durable(path, 0o700)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let meta = fs::symlink_metadata(path)
            .map_err(|e| err_io(format!("stat private dir {}: {e}", path.display())))?;
        if !meta.file_type().is_dir() {
            return Err(err_io(format!(
                "private dir {} is not a real directory",
                path.display()
            )));
        }
        if (meta.permissions().mode() & 0o777) != 0o700 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .map_err(|e| err_io(format!("chmod 0700 {}: {e}", path.display())))?;
        }
    }
    Ok(())
}

/// `fsync`s directory `dir` (no-op off Unix).
///
/// # Errors
/// [`ServerError`] if `dir` cannot be opened or synced.
pub fn sync_dir_path(dir: &Path) -> Result<(), ServerError> {
    #[cfg(unix)]
    {
        File::open(dir)
            .and_then(|f| f.sync_all())
            .map_err(|e| err_io(format!("fsync directory {}: {e}", dir.display())))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}
