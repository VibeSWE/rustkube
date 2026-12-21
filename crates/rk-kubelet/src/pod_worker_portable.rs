//! Portable non-Linux pod log directory cleanup helpers for [`crate::pod_worker`].

use std::path::Path;

use crate::error::{ErrorKind, Result, err};
use crate::log_layout::parse_pod_log_dir_name;

/// Removes `<log_root>/<ns>_<pod>_<uid>` on non-Linux hosts without following a
/// symlink at the pod directory itself.
///
/// # Errors
/// [`ErrorKind::Volume`] if removing an existing directory fails.
pub(crate) fn remove_pod_logs_dir(
    log_root: &Path,
    pod_namespace: &str,
    pod_name: &str,
    pod_uid: &str,
) -> Result<()> {
    let pod_dir = format!("{pod_namespace}_{pod_name}_{pod_uid}");
    if parse_pod_log_dir_name(&pod_dir).is_none() {
        return Ok(());
    }
    let path = log_root.join(&pod_dir);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => Ok(()),
        Ok(meta) if meta.file_type().is_dir() => std::fs::remove_dir_all(&path).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("remove pod log dir {pod_dir:?}: {e}"),
            )
        }),
        Ok(_) => Ok(()),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(err(
            ErrorKind::Volume,
            format!("stat pod log dir {pod_dir:?}: {e}"),
        )),
    }
}

/// Lists `(namespace, name, uid)` of every validated pod log directory directly
/// under `log_root`.
///
/// # Errors
/// [`ErrorKind::Volume`] if `log_root` cannot be read.
pub(crate) fn list_pod_log_dirs(log_root: &Path) -> Result<Vec<(String, String, String)>> {
    let entries = match std::fs::read_dir(log_root) {
        Ok(rd) => rd,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(Vec::new());
        }
        Err(e) => {
            return Err(err(
                ErrorKind::Volume,
                format!("read log_root {}: {e}", log_root.display()),
            ));
        }
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|e| err(ErrorKind::Volume, format!("read log_root entry: {e}")))?;
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if let Some((ns, pod, uid)) = parse_pod_log_dir_name(&name) {
            out.push((ns.to_owned(), pod.to_owned(), uid.to_owned()));
        }
    }
    Ok(out)
}

/// Removes any `<log_root>/*_<uid>` directories owned by an orphaned pod UID.
///
/// # Errors
/// [`ErrorKind::Volume`] if reading or removing fails.
pub(crate) fn remove_orphan_pod_logs(log_root: &Path, uid: &str) -> Result<()> {
    if uid.is_empty() || uid.contains('/') || uid.contains('\\') || uid.contains('\0') {
        return Ok(());
    }
    let entries = match std::fs::read_dir(log_root) {
        Ok(rd) => rd,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(());
        }
        Err(e) => {
            return Err(err(
                ErrorKind::Volume,
                format!("read log_root {}: {e}", log_root.display()),
            ));
        }
    };
    let suffix = format!("_{uid}");
    for entry in entries {
        let entry =
            entry.map_err(|e| err(ErrorKind::Volume, format!("read log_root entry: {e}")))?;
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name.ends_with(&suffix) && name.len() > suffix.len() {
            std::fs::remove_dir_all(entry.path()).map_err(|e| {
                err(
                    ErrorKind::Volume,
                    format!("remove orphan pod log dir {name:?}: {e}"),
                )
            })?;
        }
    }
    Ok(())
}
