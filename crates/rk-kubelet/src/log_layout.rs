//! Unified CRI pod-log layout and legacy `/var/log/containers` symlinks.
//!
//! Upstream Kubernetes exposes two coordinated log locations on every node:
//!
//! * **Pod logs directory (`pod_logs_dir`)**: e.g. `/var/log/pods` (or
//!   `<data-dir>/logs` in isolated single-node/agent installs). Container log
//!   files live at `<pod_logs_dir>/<ns>_<pod>_<uid>/<container>/<attempt>.log`.
//! * **Legacy container logs directory (`container_logs_dir`)**: the sibling
//!   `containers` directory next to `pod_logs_dir` (`/var/log/containers` for
//!   `/var/log/pods`, `<data-dir>/containers` for `<data-dir>/logs`). Each
//!   container incarnation gets a relative symlink:
//!   `<pod>_<ns>_<container>-<containerID>.log -> ../<pods-dir>/<ns>_<pod>_<uid>/<container>/<attempt>.log`
//!   where `<containerID>` has any `<runtime>://` scheme prefix stripped.
//!
//! ## Lifecycle & confinement contracts
//!
//! * Legacy symlinks are created **after** the container ID is known (never in
//!   `lifecycle::log_path`, where no container ID exists) and **survive**
//!   container exit and Pod completion (`Succeeded` / `Failed`) until Pod
//!   deletion or orphan pod log garbage collection removes the pod's logs.
//! * Multiple restart attempts (`0.log`, `1.log`, ...) carry distinct container
//!   IDs and coexist cleanly; CRI log rotation renames `<attempt>.log` and
//!   creates a fresh `<attempt>.log` at the same path, so the symlink stays
//!   transparent across rotations.
//! * Every create, replace, read, and unlink operation goes strictly through a
//!   directory fd opened with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`
//!   (`statat(AT_SYMLINK_NOFOLLOW)`, `readlinkat`, `symlinkat`, `unlinkat`).
//!   Pre-existing regular files, directories, or other non-symlink entries in
//!   `container_logs_dir` are **never** unlinked or clobbered, and cleanup
//!   matches symlinks by their `readlinkat` target pod UID so deleting a pod
//!   never touches a recreated pod with the same `namespace/name`.

use std::ffi::OsStr;
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt as _;
#[cfg(target_os = "linux")]
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Component, Path, PathBuf};

#[cfg(target_os = "linux")]
use rk_mount::Errno;
#[cfg(target_os = "linux")]
use rk_mount::rustix::fs::{self as rfs, AtFlags, Dir, FileType, Mode, OFlags};

use crate::error::{ErrorKind, Result, err};

/// Default upstream CRI pod-log root (`/var/log/pods`).
pub const DEFAULT_POD_LOGS_DIR: &str = "/var/log/pods";

/// Default upstream legacy container-log symlink directory (`/var/log/containers`).
pub const DEFAULT_CONTAINER_LOGS_DIR: &str = "/var/log/containers";

/// Sibling directory name for legacy container log symlinks.
pub const CONTAINER_LOGS_DIR_NAME: &str = "containers";

/// Default directory mode for `pod_logs_dir` (matches `rustkube-rt` `LOG_DIR_MODE`).
pub const POD_LOGS_DIR_MODE: u32 = 0o750;

/// Default directory mode for `container_logs_dir` (matches upstream kubelet `setupDataDirs`).
pub const CONTAINER_LOGS_DIR_MODE: u32 = 0o755;

/// Linux single-filename upper bound (`NAME_MAX`).
pub const MAX_LOG_FILENAME_BYTES: usize = 255;

/// Resolved CRI pod-log root and sibling legacy container-log symlink directory.
///
/// Constructing a [`LogLayout`] guarantees both paths are clean absolute paths
/// (no `.` or `..` components) and distinct so legacy symlinks never collide
/// with pod log directories.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogLayout {
    /// CRI pod-log root (`<pod_logs_dir>/<ns>_<pod>_<uid>/<container>/<attempt>.log`).
    pub pod_logs_dir: PathBuf,
    /// Legacy container-log symlink directory
    /// (`<container_logs_dir>/<pod>_<ns>_<container>-<containerID>.log`).
    pub container_logs_dir: PathBuf,
}

impl LogLayout {
    /// Derives a [`LogLayout`] from `pod_logs_dir`, placing legacy container
    /// log symlinks in the sibling `<parent>/containers` directory
    /// (`/var/log/pods` → `/var/log/containers`, `<data-dir>/logs` →
    /// `<data-dir>/containers`).
    ///
    /// Returns `None` if `pod_logs_dir` is not a valid clean absolute directory
    /// path with a parent or if its final component is `"containers"` (which
    /// would collide with its own sibling).
    #[must_use]
    pub fn from_pod_logs_dir(pod_logs_dir: impl Into<PathBuf>) -> Option<Self> {
        let pod_logs_dir = strip_trailing_slashes(&pod_logs_dir.into());
        Self::validate_pod_logs_dir(&pod_logs_dir).ok()?;
        let parent = pod_logs_dir.parent()?;
        let container_logs_dir = parent.join(CONTAINER_LOGS_DIR_NAME);
        Some(Self {
            pod_logs_dir,
            container_logs_dir,
        })
    }

    /// Builds a [`LogLayout`] from explicit `pod_logs_dir` and
    /// `container_logs_dir` paths.
    ///
    /// Returns `None` if either path is not a clean absolute path with a file
    /// name, or if both paths resolve to the same directory.
    #[must_use]
    pub fn new(
        pod_logs_dir: impl Into<PathBuf>,
        container_logs_dir: impl Into<PathBuf>,
    ) -> Option<Self> {
        let pod_logs_dir = strip_trailing_slashes(&pod_logs_dir.into());
        let container_logs_dir = strip_trailing_slashes(&container_logs_dir.into());
        if !is_clean_absolute(&pod_logs_dir)
            || !is_clean_absolute(&container_logs_dir)
            || pod_logs_dir.file_name().is_none()
            || container_logs_dir.file_name().is_none()
            || pod_logs_dir == container_logs_dir
        {
            return None;
        }
        Some(Self {
            pod_logs_dir,
            container_logs_dir,
        })
    }

    /// Validates a configured `--log-root` (`pod_logs_dir`) path.
    ///
    /// # Errors
    /// [`ErrorKind::Config`] if `path` is relative, contains `.` or `..`,
    /// names `/` (no parent for the sibling `containers` directory), or has
    /// basename `containers` (would collide with the sibling legacy directory).
    pub fn validate_pod_logs_dir(path: &Path) -> Result<()> {
        if !is_clean_absolute(path) {
            return Err(err(
                ErrorKind::Config,
                format!(
                    "--log-root {} must be an absolute path without `.` or `..`",
                    path.display()
                ),
            ));
        }
        let Some(name) = path.file_name() else {
            return Err(err(
                ErrorKind::Config,
                format!(
                    "--log-root {} must not be the filesystem root",
                    path.display()
                ),
            ));
        };
        if path.parent().is_none() {
            return Err(err(
                ErrorKind::Config,
                format!("--log-root {} must have a parent directory", path.display()),
            ));
        }
        if name == OsStr::new(CONTAINER_LOGS_DIR_NAME) {
            return Err(err(
                ErrorKind::Config,
                format!(
                    "--log-root {} must not end in {:?} (reserved for sibling legacy container log symlinks)",
                    path.display(),
                    CONTAINER_LOGS_DIR_NAME
                ),
            ));
        }
        Ok(())
    }

    /// Lexical relative path from [`Self::container_logs_dir`] to
    /// [`Self::pod_logs_dir`] (e.g. `../pods` for `/var/log/pods` and
    /// `/var/log/containers`, or `../logs` for `<data-dir>/logs` and
    /// `<data-dir>/containers`).
    ///
    /// # Errors
    /// [`ErrorKind::Config`] if either path is not a clean absolute path.
    pub fn relative_pod_logs_prefix(&self) -> Result<PathBuf> {
        relative_dir_path(&self.container_logs_dir, &self.pod_logs_dir)
    }

    /// Resolves the unified log layout for a server or agent with `data_dir`
    /// and an optional `--log-root` override (`None` defaults to
    /// `<data-dir>/logs` with sibling `<data-dir>/containers`).
    #[must_use]
    pub fn resolve(data_dir: &Path, log_root: Option<&Path>) -> Self {
        let pod_logs_dir = log_root.map_or_else(|| data_dir.join("logs"), Path::to_path_buf);
        Self::from_pod_logs_dir(pod_logs_dir.clone()).unwrap_or_else(|| Self {
            container_logs_dir: data_dir.join(CONTAINER_LOGS_DIR_NAME),
            pod_logs_dir,
        })
    }
}

/// Strips any `<runtime>://` scheme prefix (e.g. `rustkube://`, `containerd://`,
/// `cri-o://`) from a container ID.
#[must_use]
pub fn strip_container_id_scheme(container_id: &str) -> &str {
    container_id
        .split_once("://")
        .map_or(container_id, |(_, rest)| rest)
}

/// Computes the legacy container log symlink filename:
/// `<pod_name>_<pod_namespace>_<container_name>-<raw_container_id>.log`.
///
/// Any `<scheme>://` prefix on `container_id` is stripped before formatting.
///
/// # Errors
/// [`ErrorKind::Invalid`] if any component is empty, `.`, `..`, contains `/`
/// or NUL, or if the resulting filename exceeds [`MAX_LOG_FILENAME_BYTES`].
pub fn legacy_container_log_filename(
    pod_name: &str,
    pod_namespace: &str,
    container_name: &str,
    container_id: &str,
) -> Result<String> {
    let raw_id = strip_container_id_scheme(container_id);
    validate_component("pod name", pod_name)?;
    validate_component("pod namespace", pod_namespace)?;
    validate_component("container name", container_name)?;
    validate_component("container ID", raw_id)?;
    let filename = format!("{pod_name}_{pod_namespace}_{container_name}-{raw_id}.log");
    if filename.len() > MAX_LOG_FILENAME_BYTES {
        return Err(err(
            ErrorKind::Invalid,
            format!(
                "legacy container log filename exceeds {MAX_LOG_FILENAME_BYTES} bytes ({} bytes)",
                filename.len()
            ),
        ));
    }
    Ok(filename)
}

/// Computes the relative symlink target from `layout.container_logs_dir` to
/// `<pod_logs_dir>/<ns>_<pod>_<uid>/<container>/<attempt>.log`
/// (e.g. `../pods/<ns>_<pod>_<uid>/<container>/<attempt>.log`).
///
/// # Errors
/// [`ErrorKind::Invalid`] or [`ErrorKind::Config`] if any component or layout
/// path is invalid.
pub fn legacy_container_log_target(
    layout: &LogLayout,
    pod_namespace: &str,
    pod_name: &str,
    pod_uid: &str,
    container_name: &str,
    attempt: u32,
) -> Result<PathBuf> {
    let pod_dir = validated_pod_dir_name(pod_namespace, pod_name, pod_uid)?;
    validate_component("container name", container_name)?;
    let prefix = layout.relative_pod_logs_prefix()?;
    Ok(prefix
        .join(pod_dir)
        .join(container_name)
        .join(format!("{attempt}.log")))
}

/// Pre-creates `layout.pod_logs_dir` (`0750`) and `layout.container_logs_dir`
/// (`0755`) and verifies both are real directories (never symlinks) via
/// `O_DIRECTORY | O_NOFOLLOW`.
///
/// # Errors
/// [`ErrorKind::Volume`] if either directory cannot be created or is a symlink
/// / non-directory.
#[cfg(target_os = "linux")]
pub fn ensure_log_dirs(layout: &LogLayout) -> Result<()> {
    let _pod_fd = open_confined_dir(&layout.pod_logs_dir, true, POD_LOGS_DIR_MODE)?;
    let _ctr_fd = open_confined_dir(&layout.container_logs_dir, true, CONTAINER_LOGS_DIR_MODE)?;
    Ok(())
}

/// Ensures `layout.pod_logs_dir` exists on non-Linux hosts (refusing symlinks).
///
/// # Errors
/// [`ErrorKind::Volume`] if creation fails or the path is a symlink.
#[cfg(not(target_os = "linux"))]
pub fn ensure_log_dirs(layout: &LogLayout) -> Result<()> {
    let _ = crate::runtime::PrivateDir::open_root(&layout.pod_logs_dir, true)?;
    Ok(())
}

/// Creates (or idempotently replaces a stale symlink at) the legacy container
/// log symlink `<container_logs_dir>/<pod>_<ns>_<container>-<raw_id>.log`
/// pointing to `../<pod-logs-dir>/<ns>_<pod>_<uid>/<container>/<attempt>.log`.
///
/// Strictly confined to a trusted `O_DIRECTORY | O_NOFOLLOW` descriptor on
/// `layout.container_logs_dir`. Refuses to replace or unlink any pre-existing
/// regular file, directory, FIFO, or other non-symlink entry.
///
/// # Errors
/// [`ErrorKind::Invalid`] for invalid names / over-long filenames;
/// [`ErrorKind::Volume`] for symlinked `container_logs_dir`, non-symlink
/// collisions, or syscall errors.
#[cfg(target_os = "linux")]
pub fn create_legacy_container_log_symlink(
    layout: &LogLayout,
    pod_namespace: &str,
    pod_name: &str,
    pod_uid: &str,
    container_name: &str,
    container_id: &str,
    attempt: u32,
) -> Result<()> {
    let link_name =
        legacy_container_log_filename(pod_name, pod_namespace, container_name, container_id)?;
    let target = legacy_container_log_target(
        layout,
        pod_namespace,
        pod_name,
        pod_uid,
        container_name,
        attempt,
    )?;
    let Some(dir_fd) =
        open_confined_dir(&layout.container_logs_dir, true, CONTAINER_LOGS_DIR_MODE)?
    else {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "container_logs_dir {} unavailable",
                layout.container_logs_dir.display()
            ),
        ));
    };
    create_or_replace_symlink_at(dir_fd.as_fd(), &link_name, &target)
}

/// Non-Linux no-op counterpart of [`create_legacy_container_log_symlink`].
///
/// # Errors
/// Never fails on non-Linux hosts.
#[cfg(not(target_os = "linux"))]
pub fn create_legacy_container_log_symlink(
    _layout: &LogLayout,
    _pod_namespace: &str,
    _pod_name: &str,
    _pod_uid: &str,
    _container_name: &str,
    _container_id: &str,
    _attempt: u32,
) -> Result<()> {
    Ok(())
}

/// Safely removes a single legacy container log symlink (used only when rolling
/// back an unstarted `Created` container whose `StartContainer` never ran).
///
/// Never removes regular files or non-symlink entries. A missing directory or
/// missing symlink is `Ok(())`.
///
/// # Errors
/// [`ErrorKind::Volume`] if `container_logs_dir` is a symlink or a syscall
/// fails.
#[cfg(target_os = "linux")]
pub fn remove_legacy_container_log_symlink(
    layout: &LogLayout,
    pod_name: &str,
    pod_namespace: &str,
    container_name: &str,
    container_id: &str,
) -> Result<()> {
    let Ok(link_name) =
        legacy_container_log_filename(pod_name, pod_namespace, container_name, container_id)
    else {
        return Ok(());
    };
    let Some(dir_fd) = open_confined_dir(&layout.container_logs_dir, false, 0)? else {
        return Ok(());
    };
    unlink_symlink_only_at(dir_fd.as_fd(), &link_name)
}

/// Non-Linux no-op counterpart of [`remove_legacy_container_log_symlink`].
///
/// # Errors
/// Never fails on non-Linux hosts.
#[cfg(not(target_os = "linux"))]
pub fn remove_legacy_container_log_symlink(
    _layout: &LogLayout,
    _pod_name: &str,
    _pod_namespace: &str,
    _container_name: &str,
    _container_id: &str,
) -> Result<()> {
    Ok(())
}

/// Safely removes all legacy container log symlinks in
/// `layout.container_logs_dir` whose `readlinkat` target belongs to
/// `<ns>_<name>_<uid>` under `layout.pod_logs_dir`.
///
/// Matching by symlink target (including the exact pod UID) guarantees that:
/// * all containers (init, sidecar, regular, ephemeral) and all restart
///   attempts of this pod are cleaned up;
/// * a recreated pod with the same `namespace/name` and a different UID is
///   never touched;
/// * regular files, directories, and foreign symlinks are never unlinked.
///
/// # Errors
/// [`ErrorKind::Volume`] if `container_logs_dir` is a symlink or directory
/// iteration / unlink fails.
#[cfg(target_os = "linux")]
pub fn remove_pod_container_log_symlinks(
    layout: &LogLayout,
    pod_namespace: &str,
    pod_name: &str,
    pod_uid: &str,
) -> Result<()> {
    let Ok(pod_dir) = validated_pod_dir_name(pod_namespace, pod_name, pod_uid) else {
        return Ok(());
    };
    let prefix = layout.relative_pod_logs_prefix()?;
    let target_prefix = format!("{}/{pod_dir}/", prefix.to_string_lossy());
    let Some(dir_fd) = open_confined_dir(&layout.container_logs_dir, false, 0)? else {
        return Ok(());
    };
    let victims =
        matching_symlinks_at(dir_fd.as_fd(), |target| target.starts_with(&target_prefix))?;
    for name in victims {
        unlink_symlink_only_at(dir_fd.as_fd(), &name)?;
    }
    Ok(())
}

/// Non-Linux no-op counterpart of [`remove_pod_container_log_symlinks`].
///
/// # Errors
/// Never fails on non-Linux hosts.
#[cfg(not(target_os = "linux"))]
pub fn remove_pod_container_log_symlinks(
    _layout: &LogLayout,
    _pod_namespace: &str,
    _pod_name: &str,
    _pod_uid: &str,
) -> Result<()> {
    Ok(())
}

/// Safely removes all legacy container log symlinks in
/// `layout.container_logs_dir` whose `readlinkat` target points into any
/// validated pod log directory owned by `uid` (`<rel_prefix>/<ns>_<pod>_<uid>/...`).
///
/// # Errors
/// [`ErrorKind::Volume`] if `container_logs_dir` is a symlink or directory
/// iteration / unlink fails.
#[cfg(target_os = "linux")]
pub fn remove_orphan_container_log_symlinks(layout: &LogLayout, uid: &str) -> Result<()> {
    if uid.is_empty() || uid.contains('/') || uid.contains('\0') {
        return Ok(());
    }
    let prefix = layout.relative_pod_logs_prefix()?;
    let base_prefix = format!("{}/", prefix.to_string_lossy());
    let Some(dir_fd) = open_confined_dir(&layout.container_logs_dir, false, 0)? else {
        return Ok(());
    };
    let victims = matching_symlinks_at(dir_fd.as_fd(), |target| {
        target_pod_identity(target, &base_prefix).is_some_and(|(_, _, t_uid)| t_uid == uid)
    })?;
    for name in victims {
        unlink_symlink_only_at(dir_fd.as_fd(), &name)?;
    }
    Ok(())
}

/// Non-Linux no-op counterpart of [`remove_orphan_container_log_symlinks`].
///
/// # Errors
/// Never fails on non-Linux hosts.
#[cfg(not(target_os = "linux"))]
pub fn remove_orphan_container_log_symlinks(_layout: &LogLayout, _uid: &str) -> Result<()> {
    Ok(())
}

/// Lists `(namespace, name, uid)` of every pod referenced by a legacy container
/// log symlink in `layout.container_logs_dir` pointing beneath
/// `layout.pod_logs_dir`.
///
/// Used by the orphan sweep so stale legacy symlinks whose pod log directory
/// was already removed out-of-band are still discovered and cleaned up.
///
/// # Errors
/// [`ErrorKind::Volume`] when `container_logs_dir` is a symlink or unreadable.
#[cfg(target_os = "linux")]
pub fn list_container_log_symlink_pods(
    layout: &LogLayout,
) -> Result<Vec<(String, String, String)>> {
    let prefix = layout.relative_pod_logs_prefix()?;
    let base_prefix = format!("{}/", prefix.to_string_lossy());
    let Some(dir_fd) = open_confined_dir(&layout.container_logs_dir, false, 0)? else {
        return Ok(Vec::new());
    };
    let dir = Dir::read_from(&dir_fd).map_err(|e| {
        err(
            ErrorKind::Volume,
            format!(
                "read container_logs_dir {}: {e}",
                layout.container_logs_dir.display()
            ),
        )
    })?;
    let mut out = Vec::new();
    for entry in dir {
        let entry = entry.map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("read container_logs_dir entry: {e}"),
            )
        })?;
        if !matches!(entry.file_type(), FileType::Symlink | FileType::Unknown) {
            continue;
        }
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if !name.ends_with(".log") {
            continue;
        }
        let Ok(st) = rfs::statat(dir_fd.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW) else {
            continue;
        };
        if FileType::from_raw_mode(st.st_mode) != FileType::Symlink {
            continue;
        }
        let Ok(raw_target) = rfs::readlinkat(dir_fd.as_fd(), name, Vec::new()) else {
            continue;
        };
        let Ok(target) = raw_target.to_str() else {
            continue;
        };
        if let Some((ns, pod, uid)) = target_pod_identity(target, &base_prefix) {
            out.push((ns.to_owned(), pod.to_owned(), uid.to_owned()));
        }
    }
    Ok(out)
}

/// Non-Linux counterpart of [`list_container_log_symlink_pods`] (always empty).
///
/// # Errors
/// Never fails on non-Linux hosts.
#[cfg(not(target_os = "linux"))]
pub fn list_container_log_symlink_pods(
    _layout: &LogLayout,
) -> Result<Vec<(String, String, String)>> {
    Ok(Vec::new())
}

/// `true` for a lowercase RFC 1123 name of `max` bytes at most (`[a-z0-9]`
/// plus the `extra` punctuation, alphanumeric first and last).
fn is_rfc1123_name(s: &str, max: usize, extra: &[u8]) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= max
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || extra.contains(c))
        && b.first().is_some_and(u8::is_ascii_alphanumeric)
        && b.last().is_some_and(u8::is_ascii_alphanumeric)
}

/// Parses a pod log directory name `<namespace>_<name>_<uid>` written by
/// this kubelet ([`crate::lifecycle::log_path`]): exactly three non-empty
/// `_`-separated parts, a DNS-1123 label namespace, a DNS-1123 subdomain pod
/// name and a UID of `[A-Za-z0-9-]` (no `_`, `/`, `.`). Anything else in the
/// log root is never treated as a pod's.
#[must_use]
pub fn parse_pod_log_dir_name(dir: &str) -> Option<(&str, &str, &str)> {
    let mut parts = dir.split('_');
    let (ns, name, uid) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || !is_rfc1123_name(ns, 63, b"-")
        || !is_rfc1123_name(name, 253, b"-.")
        || uid.is_empty()
        || uid.len() > 128
        || !uid.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    {
        return None;
    }
    Some((ns, name, uid))
}

#[cfg(target_os = "linux")]
fn target_pod_identity<'a>(
    target: &'a str,
    base_prefix: &str,
) -> Option<(&'a str, &'a str, &'a str)> {
    let rest = target.strip_prefix(base_prefix)?;
    let (pod_dir, tail) = rest.split_once('/')?;
    if tail.is_empty() {
        return None;
    }
    parse_pod_log_dir_name(pod_dir)
}

#[cfg(target_os = "linux")]
fn create_or_replace_symlink_at(
    dir_fd: BorrowedFd<'_>,
    link_name: &str,
    target: &Path,
) -> Result<()> {
    match rfs::symlinkat(target, dir_fd, link_name) {
        Ok(()) => return Ok(()),
        Err(Errno::EXIST) => {}
        Err(e) => {
            return Err(err(
                ErrorKind::Volume,
                format!("symlinkat {link_name:?} -> {}: {e}", target.display()),
            ));
        }
    }
    // Entry already exists: inspect strictly without following symlinks.
    let st = rfs::statat(dir_fd, link_name, AtFlags::SYMLINK_NOFOLLOW).map_err(|e| {
        err(
            ErrorKind::Volume,
            format!("statat existing entry {link_name:?}: {e}"),
        )
    })?;
    let ftype = FileType::from_raw_mode(st.st_mode);
    if ftype != FileType::Symlink {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "refusing to replace non-symlink ({ftype:?}) entry {link_name:?} in container_logs_dir"
            ),
        ));
    }
    if symlink_matches_at(dir_fd, link_name, target)? {
        return Ok(());
    }
    // Replace stale/mismatched symlink. Because `symlinkat` never overwrites an
    // existing entry, a racing non-symlink cannot be clobbered.
    match rfs::unlinkat(dir_fd, link_name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(e) => {
            return Err(err(
                ErrorKind::Volume,
                format!("unlink stale container log symlink {link_name:?}: {e}"),
            ));
        }
    }
    match rfs::symlinkat(target, dir_fd, link_name) {
        Ok(()) => Ok(()),
        Err(Errno::EXIST) => {
            let st = rfs::statat(dir_fd, link_name, AtFlags::SYMLINK_NOFOLLOW).map_err(|e| {
                err(
                    ErrorKind::Volume,
                    format!("statat raced entry {link_name:?}: {e}"),
                )
            })?;
            if FileType::from_raw_mode(st.st_mode) == FileType::Symlink
                && symlink_matches_at(dir_fd, link_name, target)?
            {
                return Ok(());
            }
            Err(err(
                ErrorKind::Volume,
                format!("refusing to replace concurrent entry {link_name:?} in container_logs_dir"),
            ))
        }
        Err(e) => Err(err(
            ErrorKind::Volume,
            format!("symlinkat {link_name:?} -> {}: {e}", target.display()),
        )),
    }
}

#[cfg(target_os = "linux")]
fn symlink_matches_at(dir_fd: BorrowedFd<'_>, link_name: &str, expected: &Path) -> Result<bool> {
    let current = rfs::readlinkat(dir_fd, link_name, Vec::new())
        .map_err(|e| err(ErrorKind::Volume, format!("readlinkat {link_name:?}: {e}")))?;
    Ok(current.as_bytes() == expected.as_os_str().as_bytes())
}

#[cfg(target_os = "linux")]
fn unlink_symlink_only_at(dir_fd: BorrowedFd<'_>, name: &str) -> Result<()> {
    let st = match rfs::statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(Errno::NOENT) => return Ok(()),
        Err(e) => {
            return Err(err(
                ErrorKind::Volume,
                format!("statat {name:?} before unlink: {e}"),
            ));
        }
    };
    if FileType::from_raw_mode(st.st_mode) != FileType::Symlink {
        return Ok(());
    }
    match rfs::unlinkat(dir_fd, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(err(
            ErrorKind::Volume,
            format!("unlink container log symlink {name:?}: {e}"),
        )),
    }
}

#[cfg(target_os = "linux")]
fn matching_symlinks_at(
    dir_fd: BorrowedFd<'_>,
    predicate: impl Fn(&str) -> bool,
) -> Result<Vec<String>> {
    let dir = Dir::read_from(dir_fd)
        .map_err(|e| err(ErrorKind::Volume, format!("read container_logs_dir: {e}")))?;
    let mut matched = Vec::new();
    for entry in dir {
        let entry = entry.map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("read container_logs_dir entry: {e}"),
            )
        })?;
        if !matches!(entry.file_type(), FileType::Symlink | FileType::Unknown) {
            continue;
        }
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if !name.ends_with(".log") {
            continue;
        }
        let Ok(st) = rfs::statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) else {
            continue;
        };
        if FileType::from_raw_mode(st.st_mode) != FileType::Symlink {
            continue;
        }
        let Ok(raw_target) = rfs::readlinkat(dir_fd, name, Vec::new()) else {
            continue;
        };
        let Ok(target) = raw_target.to_str() else {
            continue;
        };
        if predicate(target) {
            matched.push(name.to_owned());
        }
    }
    Ok(matched)
}

/// Opens `dir` strictly as a real directory (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`).
///
/// When `create` is `true` and `dir` does not exist, creates missing parent
/// directories and `dir` itself (with `mode`), then re-opens with `O_NOFOLLOW`
/// so a symlink at `dir` is always refused (`ELOOP` / `ENOTDIR`).
/// When `create` is `false`, a missing or inaccessible directory (`ENOENT`,
/// `EACCES`, `EPERM`) returns `Ok(None)`.
#[cfg(target_os = "linux")]
fn open_confined_dir(dir: &Path, create: bool, mode: u32) -> Result<Option<OwnedFd>> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match rfs::open(dir, flags, Mode::empty()) {
        Ok(fd) => return Ok(Some(fd)),
        Err(Errno::NOENT) if create => {}
        Err(Errno::NOENT | Errno::ACCESS | Errno::PERM) if !create => return Ok(None),
        Err(e) => {
            return Err(err(
                ErrorKind::Volume,
                format!("open log directory {}: {e}", dir.display()),
            ));
        }
    }
    if let Some(parent) = dir.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(mode)
            .create(parent)
            .map_err(|e| {
                err(
                    ErrorKind::Volume,
                    format!("create parent directory {}: {e}", parent.display()),
                )
            })?;
    }
    match rfs::mkdir(dir, Mode::from_raw_mode(mode)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => {
            return Err(err(
                ErrorKind::Volume,
                format!("create log directory {}: {e}", dir.display()),
            ));
        }
    }
    rfs::open(dir, flags, Mode::empty()).map(Some).map_err(|e| {
        err(
            ErrorKind::Volume,
            format!("open log directory {}: {e}", dir.display()),
        )
    })
}

fn validate_component(label: &str, value: &str) -> Result<()> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\0')
    {
        return Err(err(
            ErrorKind::Invalid,
            format!("invalid {label} {value:?} for container log path"),
        ));
    }
    Ok(())
}

fn validated_pod_dir_name(namespace: &str, name: &str, uid: &str) -> Result<String> {
    validate_component("pod namespace", namespace)?;
    validate_component("pod name", name)?;
    validate_component("pod uid", uid)?;
    let dir = format!("{namespace}_{name}_{uid}");
    if dir.len() > MAX_LOG_FILENAME_BYTES {
        return Err(err(
            ErrorKind::Invalid,
            format!(
                "pod log directory name exceeds {MAX_LOG_FILENAME_BYTES} bytes ({} bytes)",
                dir.len()
            ),
        ));
    }
    Ok(dir)
}

fn is_clean_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

fn strip_trailing_slashes(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        out.push(comp.as_os_str());
    }
    out
}

fn relative_dir_path(from_dir: &Path, to_dir: &Path) -> Result<PathBuf> {
    if !is_clean_absolute(from_dir) || !is_clean_absolute(to_dir) {
        return Err(err(
            ErrorKind::Config,
            format!(
                "log layout paths must be clean absolute paths (from={}, to={})",
                from_dir.display(),
                to_dir.display()
            ),
        ));
    }
    let from_comps: Vec<&OsStr> = from_dir
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    let to_comps: Vec<&OsStr> = to_dir
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    let common = from_comps
        .iter()
        .zip(&to_comps)
        .take_while(|(a, b)| a == b)
        .count();
    let mut rel = PathBuf::new();
    for _ in common..from_comps.len() {
        rel.push("..");
    }
    if let Some(tail) = to_comps.get(common..) {
        for comp in tail {
            rel.push(comp);
        }
    }
    if rel.as_os_str().is_empty() {
        return Err(err(
            ErrorKind::Config,
            "container_logs_dir and pod_logs_dir must be distinct directories",
        ));
    }
    Ok(rel)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_layout_derives_sibling_containers_dir_and_rejects_invalid_roots() {
        let std_layout = LogLayout::from_pod_logs_dir("/var/log/pods").expect("standard layout");
        assert_eq!(std_layout.pod_logs_dir, PathBuf::from("/var/log/pods"));
        assert_eq!(
            std_layout.container_logs_dir,
            PathBuf::from("/var/log/containers")
        );
        assert_eq!(
            std_layout.relative_pod_logs_prefix().unwrap(),
            PathBuf::from("../pods")
        );

        let isolated =
            LogLayout::from_pod_logs_dir("/var/lib/rustkube/logs/").expect("isolated layout");
        assert_eq!(
            isolated.pod_logs_dir,
            PathBuf::from("/var/lib/rustkube/logs")
        );
        assert_eq!(
            isolated.container_logs_dir,
            PathBuf::from("/var/lib/rustkube/containers")
        );
        assert_eq!(
            isolated.relative_pod_logs_prefix().unwrap(),
            PathBuf::from("../logs")
        );

        // Non-sibling explicit layout computes exact relative path.
        let custom =
            LogLayout::new("/opt/rk/var/pods", "/var/log/containers").expect("custom layout");
        assert_eq!(
            custom.relative_pod_logs_prefix().unwrap(),
            PathBuf::from("../../../opt/rk/var/pods")
        );

        for bad in [
            "relative/logs",
            "/var/log/../pods",
            "/",
            "/var/log/containers",
            "",
        ] {
            assert!(
                LogLayout::from_pod_logs_dir(bad).is_none(),
                "must reject {bad:?}"
            );
            assert!(
                LogLayout::validate_pod_logs_dir(Path::new(bad)).is_err(),
                "validate must reject {bad:?}"
            );
        }
    }

    #[test]
    fn strip_scheme_and_legacy_filename_format_and_length_bound() {
        assert_eq!(strip_container_id_scheme("rustkube://k1234-0"), "k1234-0");
        assert_eq!(
            strip_container_id_scheme("containerd://deadbeef01"),
            "deadbeef01"
        );
        assert_eq!(strip_container_id_scheme("k1234-0"), "k1234-0");

        let name = legacy_container_log_filename(
            "web-0",
            "default",
            "app",
            "rustkube://k0123456789abcdef-0",
        )
        .unwrap();
        assert_eq!(name, "web-0_default_app-k0123456789abcdef-0.log");

        // Rejects path traversal / invalid components.
        assert!(legacy_container_log_filename("../evil", "default", "app", "id").is_err());
        assert!(legacy_container_log_filename("web", "default", "app", "rustkube://").is_err());
        assert!(legacy_container_log_filename("web", "default", "a/b", "id").is_err());

        // Enforces Linux NAME_MAX (255 bytes).
        let exact_pod = "a".repeat(255 - "_default_app-cid.log".len());
        let ok = legacy_container_log_filename(&exact_pod, "default", "app", "cid").unwrap();
        assert_eq!(ok.len(), MAX_LOG_FILENAME_BYTES);
        let too_long = "a".repeat(exact_pod.len() + 1);
        assert!(legacy_container_log_filename(&too_long, "default", "app", "cid").is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn confined_symlink_create_replace_rotation_restart_and_gc() {
        let dir = tempfile::tempdir().unwrap();
        let layout = LogLayout::from_pod_logs_dir(dir.path().join("pods")).unwrap();

        // Create actual CRI log files for attempt 0 and attempt 1.
        let pod_dir = layout.pod_logs_dir.join("default_logger_uid-1").join("app");
        std::fs::create_dir_all(&pod_dir).unwrap();
        std::fs::write(
            pod_dir.join("0.log"),
            b"2026-01-01T00:00:00Z stdout F hello-0\n",
        )
        .unwrap();
        std::fs::write(
            pod_dir.join("1.log"),
            b"2026-01-01T00:00:01Z stdout F hello-1\n",
        )
        .unwrap();

        create_legacy_container_log_symlink(
            &layout,
            "default",
            "logger",
            "uid-1",
            "app",
            "rustkube://k1111-0",
            0,
        )
        .unwrap();
        let link0 = layout
            .container_logs_dir
            .join("logger_default_app-k1111-0.log");
        assert_eq!(
            std::fs::read_link(&link0).unwrap(),
            PathBuf::from("../pods/default_logger_uid-1/app/0.log")
        );
        assert_eq!(
            std::fs::read_to_string(&link0).unwrap(),
            "2026-01-01T00:00:00Z stdout F hello-0\n"
        );

        // Idempotent re-creation succeeds without error.
        create_legacy_container_log_symlink(
            &layout, "default", "logger", "uid-1", "app", "k1111-0", 0,
        )
        .unwrap();

        // Container restart (attempt 1) coexists with attempt 0.
        create_legacy_container_log_symlink(
            &layout,
            "default",
            "logger",
            "uid-1",
            "app",
            "rustkube://k1111-1",
            1,
        )
        .unwrap();
        let link1 = layout
            .container_logs_dir
            .join("logger_default_app-k1111-1.log");
        assert!(link0.symlink_metadata().is_ok());
        assert_eq!(
            std::fs::read_to_string(&link1).unwrap(),
            "2026-01-01T00:00:01Z stdout F hello-1\n"
        );

        // Log rotation: rename 1.log -> 1.log.<stamp>, create fresh 1.log;
        // following the legacy symlink reads the newly rotated live file.
        std::fs::rename(pod_dir.join("1.log"), pod_dir.join("1.log.20260101-000002")).unwrap();
        std::fs::write(
            pod_dir.join("1.log"),
            b"2026-01-01T00:00:02Z stdout F rotated\n",
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(&link1).unwrap(),
            "2026-01-01T00:00:02Z stdout F rotated\n"
        );

        // Stale symlink at the same filename is replaced safely.
        let stale_link = layout
            .container_logs_dir
            .join("logger_default_app-k2222-0.log");
        std::os::unix::fs::symlink("../pods/stale/app/0.log", &stale_link).unwrap();
        create_legacy_container_log_symlink(
            &layout, "default", "logger", "uid-1", "app", "k2222-0", 0,
        )
        .unwrap();
        assert_eq!(
            std::fs::read_link(&stale_link).unwrap(),
            PathBuf::from("../pods/default_logger_uid-1/app/0.log")
        );

        // Recreated pod with the SAME namespace/name but different UID is
        // protected when uid-1 is deleted.
        create_legacy_container_log_symlink(
            &layout,
            "default",
            "logger",
            "uid-2",
            "app",
            "rustkube://k9999-0",
            0,
        )
        .unwrap();
        let link_uid2 = layout
            .container_logs_dir
            .join("logger_default_app-k9999-0.log");

        // Pre-existing regular file and foreign symlink must NEVER be touched.
        let regular = layout
            .container_logs_dir
            .join("logger_default_app-kreg-0.log");
        std::fs::write(&regular, b"keep-me").unwrap();
        assert!(
            create_legacy_container_log_symlink(
                &layout, "default", "logger", "uid-1", "app", "kreg-0", 0,
            )
            .is_err(),
            "must refuse to clobber pre-existing regular file"
        );
        assert_eq!(std::fs::read(&regular).unwrap(), b"keep-me");

        let foreign = layout.container_logs_dir.join("foreign.log");
        std::os::unix::fs::symlink("/etc/hostname", &foreign).unwrap();

        // Removing uid-1 removes all uid-1 attempts/links, keeping uid-2,
        // the regular file, and the foreign symlink intact.
        remove_pod_container_log_symlinks(&layout, "default", "logger", "uid-1").unwrap();
        assert!(link0.symlink_metadata().is_err());
        assert!(link1.symlink_metadata().is_err());
        assert!(stale_link.symlink_metadata().is_err());
        assert!(link_uid2.symlink_metadata().is_ok());
        assert_eq!(std::fs::read(&regular).unwrap(), b"keep-me");
        assert!(foreign.symlink_metadata().is_ok());

        // Orphan discovery & orphan removal by UID only.
        let discovered = list_container_log_symlink_pods(&layout).unwrap();
        assert_eq!(
            discovered,
            vec![(
                "default".to_owned(),
                "logger".to_owned(),
                "uid-2".to_owned()
            )]
        );
        remove_orphan_container_log_symlinks(&layout, "uid-2").unwrap();
        assert!(link_uid2.symlink_metadata().is_err());
        assert_eq!(std::fs::read(&regular).unwrap(), b"keep-me");
        assert!(foreign.symlink_metadata().is_ok());
    }

    #[test]
    fn refuses_symlinked_container_logs_dir() {
        let dir = tempfile::tempdir().unwrap();
        let real_outside = dir.path().join("outside");
        std::fs::create_dir_all(&real_outside).unwrap();
        let pod_logs_dir = dir.path().join("pods");
        let sym_containers = dir.path().join("containers");
        std::os::unix::fs::symlink(&real_outside, &sym_containers).unwrap();
        let layout = LogLayout::new(&pod_logs_dir, &sym_containers).unwrap();

        assert!(
            create_legacy_container_log_symlink(
                &layout, "default", "web", "uid-1", "app", "k1-0", 0
            )
            .is_err(),
            "O_NOFOLLOW must refuse symlinked container_logs_dir on create"
        );
        assert!(
            remove_pod_container_log_symlinks(&layout, "default", "web", "uid-1").is_err(),
            "O_NOFOLLOW must refuse symlinked container_logs_dir on remove"
        );
        assert!(
            ensure_log_dirs(&layout).is_err(),
            "O_NOFOLLOW must refuse symlinked container_logs_dir on ensure"
        );
        assert!(
            std::fs::read_dir(&real_outside).unwrap().next().is_none(),
            "nothing created outside container_logs_dir"
        );
    }
}
