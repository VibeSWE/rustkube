//! Static async trait boundaries between kubelet policy and node mechanisms:
//! [`PodRuntime`] (`rustkube-rt` via `rustkube-kubelet-rt`), [`ImageService`]
//! (`rustkube-oci`), [`PodNetwork`] (`rk-cni`) and the synchronous
//! [`crate::volumes::VolumeManager`] (`rk-projected` / `rk-mount`).
//!
//! All runtime state is keyed by **pod UID** (sandboxes) and by
//! kubelet-chosen container ids derived from `(pod UID, container name,
//! attempt)` ([`container_id`]), so a delete + recreate with the same
//! `namespace/name` can never alias the old pod's sandbox, mounts or
//! containers, and a restarted kubelet can map every runtime container back
//! to its pod and restart count without any side database.

use core::future::Future;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;

use crate::error::{ErrorKind, Result, err};

/// Sandbox creation request.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SandboxConfig {
    /// Pod UID (the sandbox key).
    pub pod_uid: String,
    /// Pod name.
    pub name: String,
    /// Pod namespace.
    pub namespace: String,
    /// UTS hostname.
    pub hostname: String,
    /// `spec.hostNetwork`: the sandbox joins the host network namespace.
    pub host_network: bool,
    /// `spec.shareProcessNamespace`.
    pub share_pid: bool,
    /// Runtime handler of the pod's `RuntimeClass` (`spec.runtimeClassName`
    /// resolved through `node.k8s.io/v1` `RuntimeClass.handler`); empty for
    /// the node's default runtime. Routed by [`crate::router::RuntimeRouter`].
    /// A backend MUST reject a handler it does not serve (fail closed),
    /// never run the pod on its own default runtime instead.
    pub runtime_handler: String,
    /// Any container of the pod (regular, init or ephemeral) is
    /// `privileged` (upstream `HasPrivilegedContainer`): a CRI runtime needs
    /// a privileged sandbox to host privileged containers.
    pub privileged: bool,
    /// `spec.hostUsers: false`: the pod must run in its own user namespace.
    /// A backend that cannot provide one (or got no valid
    /// [`Self::user_namespace`] mapping) MUST reject the sandbox (fail
    /// closed), never run the pod in the host user namespace.
    pub user_namespace_required: bool,
    /// The pod's user-namespace ID mappings (`None` = none allocated).
    pub user_namespace: Option<UserNamespaceMapping>,
}

/// One contiguous user-namespace ID mapping (CRI `IDMapping`): container
/// IDs `container_id..container_id + length` are host IDs
/// `host_id..host_id + length`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IdMapping {
    /// First host ID.
    pub host_id: u32,
    /// First container ID.
    pub container_id: u32,
    /// Number of IDs.
    pub length: u32,
}

/// UID / GID mappings of a pod user namespace (CRI `UserNamespace`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UserNamespaceMapping {
    /// UID mappings.
    pub uids: Vec<IdMapping>,
    /// GID mappings.
    pub gids: Vec<IdMapping>,
}

impl UserNamespaceMapping {
    /// `true` for a mapping that actually isolates the pod: both UID and
    /// GID mappings are present, every range is non-empty and does not
    /// overflow, and no range maps host ID `0` (host root) into the pod.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let ok = |m: &IdMapping| {
            m.length > 0
                && m.host_id > 0
                && m.host_id.checked_add(m.length - 1).is_some()
                && m.container_id.checked_add(m.length - 1).is_some()
        };
        !self.uids.is_empty()
            && !self.gids.is_empty()
            && self.uids.iter().all(ok)
            && self.gids.iter().all(ok)
    }
}

/// Sandbox as listed by the runtime.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SandboxInfo {
    /// Pod UID.
    pub pod_uid: String,
    /// Pod name.
    pub name: String,
    /// Pod namespace.
    pub namespace: String,
    /// Namespaces pinned and usable.
    pub ready: bool,
    /// Creation time (ns since epoch).
    pub created_ns: u64,
    /// `RuntimeClass` handler the sandbox was created for, as recorded by
    /// its backend (handler provenance). Backends that serve only native
    /// handlers and do not persist it report `""`; compare with
    /// [`PodRuntime::runtime_handler_matches`], never with `==`.
    pub runtime_handler: String,
}

/// Runtime container state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContainerRunState {
    /// Created, never started.
    Created,
    /// Running.
    Running,
    /// Exited.
    Exited,
    /// The runtime cannot tell (CRI `CONTAINER_UNKNOWN`, e.g. its shim
    /// died): indeterminate — it may still be running and it never counts
    /// as succeeded. The kubelet stops it and waits for a definite state
    /// before acting on it (upstream reports it as `waiting`).
    Unknown,
}

/// Terminal status of a container.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContainerExit {
    /// Kubernetes `exitCode` (`128 + signal` when signalled).
    pub code: i32,
    /// Terminating signal (`0` when exited normally).
    pub signal: i32,
    /// `Completed` / `Error` / `OOMKilled` / `ContainerStatusUnknown`.
    pub reason: String,
    /// Exit time (ns since epoch).
    pub finished_ns: u64,
}

/// Container as listed by the runtime.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContainerInfo {
    /// Runtime container id ([`container_id`]).
    pub id: String,
    /// Owning pod UID.
    pub pod_uid: String,
    /// Container name.
    pub name: String,
    /// Restart attempt encoded in the id (`0` = first run).
    pub attempt: u32,
    /// State.
    pub state: ContainerRunState,
    /// Creation time (ns).
    pub created_ns: u64,
    /// Start time (ns, `0` if never started).
    pub started_ns: u64,
    /// Exit info once exited.
    pub exit: Option<ContainerExit>,
}

impl ContainerInfo {
    /// `true` while running.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.state == ContainerRunState::Running
    }

    /// `true` while it may be running: [`ContainerRunState::Running`] or
    /// the indeterminate [`ContainerRunState::Unknown`] (teardown must stop
    /// both).
    #[must_use]
    pub fn may_be_running(&self) -> bool {
        matches!(
            self.state,
            ContainerRunState::Running | ContainerRunState::Unknown
        )
    }

    /// `true` when exited with code 0 (never for [`ContainerRunState::Unknown`]).
    #[must_use]
    pub fn succeeded(&self) -> bool {
        self.state == ContainerRunState::Exited && self.exit.as_ref().is_some_and(|e| e.code == 0)
    }
}

/// Validated, pinned (`O_PATH`) handle on a materialised volume root.
///
/// Mounts carry the handle opened (and type-checked) at volume setup instead
/// of a raw path string, so a later swap of the host path for a symlink can
/// never redirect a bind (TOCTOU). Equality is handle identity.
#[derive(Clone, Debug)]
pub struct VolumeHandle(Arc<OwnedFd>);

impl VolumeHandle {
    /// Wraps a pinned volume-root fd.
    #[must_use]
    pub fn new(fd: OwnedFd) -> Self {
        Self(Arc::new(fd))
    }
}

impl AsFd for VolumeHandle {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl PartialEq for VolumeHandle {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for VolumeHandle {}

/// One bind mount into a container.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Mount {
    /// Volume root on the host (diagnostics / legacy adapters only: binds
    /// must go through [`Mount::open_source`]).
    pub host_path: PathBuf,
    /// Pinned handle on the volume root taken at setup (`None` only for
    /// synthetic test volumes).
    pub root: Option<VolumeHandle>,
    /// Relative `subPath` beneath the volume root (empty = whole volume).
    pub sub_path: String,
    /// Absolute path inside the container.
    pub container_path: String,
    /// Read-only bind (always `true` for Secret / ConfigMap / downwardAPI /
    /// projected volumes, whatever `volumeMounts[].readOnly` says).
    pub read_only: bool,
    /// The volume is a kubelet-owned atomic-writer volume (Secret /
    /// ConfigMap / downwardAPI / projected): its `..data` symlinks are written
    /// only by the kubelet, so `subPath` may follow symlinks that stay beneath
    /// the root (`RESOLVE_BENEATH`). Every other volume — anything a
    /// container can write — resolves `subPath` with `RESOLVE_NO_SYMLINKS`.
    pub atomic_writer: bool,
}

impl Mount {
    /// Resolves the bind source fd-only: `subPath` is opened beneath the
    /// pinned volume root with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
    /// RESOLVE_NO_MAGICLINKS` (any symlink, `..` or escape fails; only
    /// [`Self::atomic_writer`] volumes drop `RESOLVE_NO_SYMLINKS`, still
    /// failing escapes with `EXDEV`), yielding an `O_PATH` fd the runtime
    /// binds via `open_tree` / `/proc/self/fd`. The out-of-process runtime
    /// re-applies exactly this policy at launch time.
    ///
    /// An empty `subPath` binds the pinned root itself (a duplicate of the
    /// pinned fd, never a `"."` lookup), so whole-file volumes such as
    /// `hostPath` `type: File` work.
    ///
    /// # Errors
    /// [`ErrorKind::Config`] for an escaping / missing `subPath`,
    /// [`ErrorKind::Volume`] when no pinned root exists or it cannot be duplicated.
    pub fn open_source(&self) -> Result<OwnedFd> {
        let Some(root) = &self.root else {
            return Err(err(
                ErrorKind::Volume,
                format!("mount {:?}: volume root is not pinned", self.container_path),
            ));
        };
        if self.sub_path.is_empty() {
            return root.as_fd().try_clone_to_owned().map_err(|e| {
                err(
                    ErrorKind::Volume,
                    format!("mount {:?}: dup volume root: {e}", self.container_path),
                )
            });
        }
        let resolved = if self.atomic_writer {
            rk_mount::resolve_subpath_beneath(root, &self.sub_path)
        } else {
            rk_mount::resolve_subpath_beneath_strict(root, &self.sub_path)
        };
        resolved.map(rk_mount::Resolved::into_fd).map_err(|e| {
            err(
                ErrorKind::Config,
                format!("subPath {:?}: {e}", self.sub_path),
            )
        })
    }

    /// Proves that [`Self::host_path`] still names the pinned volume root:
    /// the absolute path is resolved from `/` with `RESOLVE_NO_SYMLINKS |
    /// RESOLVE_NO_MAGICLINKS` (a symlink anywhere on the walk fails) and the
    /// result must have the pinned root's `(st_dev, st_ino)`.
    ///
    /// For out-of-process runtimes that only accept a host **path** (CRI
    /// `Mount.host_path`): the kubelet runs this right before handing the
    /// path over, so a volume path swapped for a symlink or replaced by
    /// another inode after it was pinned is rejected instead of bound.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] for an unpinned root, a non-absolute /
    /// non-UTF-8 path, a symlinked or missing path, or an identity mismatch.
    pub fn verify_host_path(&self) -> Result<()> {
        use rk_mount::rustix::fs::{OFlags, fstat};
        let Some(root) = &self.root else {
            return Err(err(
                ErrorKind::Volume,
                format!("mount {:?}: volume root is not pinned", self.container_path),
            ));
        };
        let Some(rel) = self.host_path.to_str().and_then(|p| p.strip_prefix('/')) else {
            return Err(err(
                ErrorKind::Volume,
                format!(
                    "mount {:?}: host path {:?} is not an absolute UTF-8 path",
                    self.container_path, self.host_path
                ),
            ));
        };
        let vol_err = |what: &str, e: &dyn core::fmt::Display| {
            err(
                ErrorKind::Volume,
                format!(
                    "mount {:?}: host path {:?}: {what}: {e}",
                    self.container_path, self.host_path
                ),
            )
        };
        let slash = std::fs::File::open("/").map_err(|e| vol_err("open /", &e))?;
        let at_path = rk_mount::open_beneath_no_symlinks(&slash, rel, OFlags::PATH)
            .map_err(|e| vol_err("not a symlink-free path", &e))?;
        let now = fstat(&at_path).map_err(|e| vol_err("fstat", &e))?;
        let pinned = fstat(root).map_err(|e| vol_err("fstat pinned root", &e))?;
        if (now.st_dev, now.st_ino) != (pinned.st_dev, pinned.st_ino) {
            return Err(err(
                ErrorKind::Volume,
                format!(
                    "mount {:?}: host path {:?} no longer names the pinned volume root (replaced since it was pinned)",
                    self.container_path, self.host_path
                ),
            ));
        }
        Ok(())
    }

    /// [`Self::verify_host_path`] for a path handed to an out-of-process
    /// runtime **as is**: additionally proves ([`check_private_path`]) that
    /// [`Self::host_path`] lies strictly beneath the kubelet-owned `0700`
    /// directory `private_root` and that nobody but the kubelet (or root)
    /// can replace any directory on the walk to it. Only then does the
    /// identity proven here still hold when the runtime resolves the path
    /// itself later (its parents are immutable to everyone else).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] when either proof fails.
    pub fn verify_private_host_path(&self, private_root: &Path) -> Result<()> {
        check_private_path(private_root, &self.host_path)?;
        self.verify_host_path()
    }

    /// Publishes the **pinned** volume root (never a path lookup) at
    /// `<dir>/<name>`: a fresh mount point (a directory, or an empty file
    /// for a file volume) is created there and a recursive clone of the
    /// pinned inode (`open_tree(OPEN_TREE_CLONE | AT_RECURSIVE)` of
    /// [`Self::root`], `rprivate`) is attached on it with `move_mount`.
    /// `dir` must be a kubelet-owned private directory
    /// ([`ensure_private_dir`]); the returned path then names exactly the
    /// verified inode for as long as it stays staged ([`unstage_dir`]).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] without a pinned root, for an invalid `name`,
    /// or when the mount cannot be staged (no `CAP_SYS_ADMIN`, no new mount
    /// API); nothing is left behind on failure.
    pub fn stage_host_path(&self, dir: &Path, name: &str) -> Result<PathBuf> {
        use rk_mount::rustix::fs::{
            AtFlags, FileType, Mode, OFlags, fstat, mkdirat, openat, unlinkat,
        };
        let Some(root) = &self.root else {
            return Err(err(
                ErrorKind::Volume,
                format!("mount {:?}: volume root is not pinned", self.container_path),
            ));
        };
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            return Err(err(
                ErrorKind::Volume,
                format!("invalid staging name {name:?}"),
            ));
        }
        let stage_err = |what: &str, e: &dyn core::fmt::Display| {
            err(
                ErrorKind::Volume,
                format!(
                    "mount {:?}: cannot stage the pinned volume root of {:?} at {}: {what}: {e}",
                    self.container_path,
                    self.host_path,
                    dir.join(name).display()
                ),
            )
        };
        let st = fstat(root).map_err(|e| stage_err("fstat pinned root", &e))?;
        let is_dir = FileType::from_raw_mode(st.st_mode) == FileType::Directory;
        let dirfd = openat(
            rk_mount::rustix::fs::CWD,
            dir,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| stage_err("open staging dir", &e))?;
        let target = if is_dir {
            mkdirat(&dirfd, name, Mode::from_raw_mode(0o700))
                .map_err(|e| stage_err("mkdir mount point", &e))?;
            openat(
                &dirfd,
                name,
                OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
        } else {
            openat(
                &dirfd,
                name,
                OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
        };
        let flags = if is_dir {
            AtFlags::REMOVEDIR
        } else {
            AtFlags::empty()
        };
        let attached = target
            .map_err(|e| stage_err("open mount point", &e))
            .and_then(|t| {
                rk_mount::clone_tree(root, true)
                    .and_then(|tree| tree.attach(&t, &rk_mount::MountAttrs::default()))
                    .map_err(|e| stage_err("bind", &e))
            });
        match attached {
            // The mount stays attached after its fd is closed.
            Ok(m) => {
                drop(m.into_fd());
                Ok(dir.join(name))
            }
            Err(e) => {
                let _gone = unlinkat(&dirfd, name, flags).is_err();
                Err(e)
            }
        }
    }
}

/// Kernel UID the kubelet runs as.
fn kubelet_euid() -> u32 {
    rk_mount::rustix::process::geteuid().as_raw()
}

/// The normal components of an absolute path (`None` for a relative path
/// or one with `.` / `..` components).
fn normal_components(p: &Path) -> Option<Vec<&std::ffi::OsStr>> {
    let mut it = p.components();
    if it.next() != Some(std::path::Component::RootDir) {
        return None;
    }
    it.map(|c| match c {
        std::path::Component::Normal(n) => Some(n),
        _ => None,
    })
    .collect()
}

/// `(st_uid, st_mode)` of every directory on the symlink-free walk from `/`
/// through `comps` (`O_PATH | O_DIRECTORY | O_NOFOLLOW`, fd-relative).
fn walk_dirs(comps: &[&std::ffi::OsStr], shown: &Path) -> Result<Vec<(u32, u32)>> {
    use rk_mount::rustix::fs::{CWD, Mode, OFlags, fstat, openat};
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let walk_err = |e: &dyn core::fmt::Display| {
        err(
            ErrorKind::Volume,
            format!(
                "{}: not a symlink-free directory walk: {e}",
                shown.display()
            ),
        )
    };
    let mut cur = openat(CWD, "/", flags, Mode::empty()).map_err(|e| walk_err(&e))?;
    let mut out = Vec::with_capacity(comps.len() + 1);
    let st = fstat(&cur).map_err(|e| walk_err(&e))?;
    out.push((st.st_uid, st.st_mode));
    for c in comps {
        cur = openat(&cur, *c, flags, Mode::empty()).map_err(|e| walk_err(&e))?;
        let st = fstat(&cur).map_err(|e| walk_err(&e))?;
        out.push((st.st_uid, st.st_mode));
    }
    Ok(out)
}

/// Checks the walk to (and including) the directory `dirs` with private
/// root depth `root_depth` (see [`check_private_path`]).
fn check_walk(dirs: &[&std::ffi::OsStr], root_depth: usize, shown: &Path) -> Result<()> {
    const GROUP_OTHER_WRITE: u32 = 0o022;
    const GROUP_OTHER_ANY: u32 = 0o077;
    const STICKY: u32 = 0o1000;
    let euid = kubelet_euid();
    let trusted = |uid: u32| uid == 0 || uid == euid;
    let stats = walk_dirs(dirs, shown)?;
    let reject = |why: String| {
        Err(err(
            ErrorKind::Volume,
            format!(
                "{}: not on a kubelet-private path ({why}); a runtime resolving it later could be redirected",
                shown.display()
            ),
        ))
    };
    for (depth, &(uid, mode)) in stats.iter().enumerate() {
        let next_uid = stats.get(depth + 1).map(|(u, _)| *u);
        if depth >= root_depth {
            if uid != euid || mode & GROUP_OTHER_WRITE != 0 {
                return reject(format!(
                    "directory at depth {depth} is not owned by uid {euid} or is group/other-writable (mode {mode:o})"
                ));
            }
            if depth == root_depth && mode & GROUP_OTHER_ANY != 0 {
                return reject(format!("private root mode {:o} is not 0700", mode & 0o7777));
            }
        } else if !trusted(uid)
            || (mode & GROUP_OTHER_WRITE != 0
                && (mode & STICKY == 0 || !next_uid.is_some_and(trusted)))
        {
            return reject(format!(
                "ancestor directory at depth {depth} (uid {uid}, mode {mode:o}) is writable by others"
            ));
        }
    }
    Ok(())
}

/// Proves that `path` can only be replaced by the kubelet (its effective
/// UID) or root, so a path verified now still names the same inode when
/// an out-of-process runtime resolves it later:
///
/// * `path` is absolute, free of `.` / `..`, and strictly beneath
///   `private_root`;
/// * every directory from `/` down to `private_root` (exclusive) is owned
///   by root or the kubelet and not group/other-writable — unless it is
///   sticky (`/tmp`) and the next directory is owned by root or the kubelet;
/// * `private_root` is a directory owned by the kubelet with mode `0700`;
/// * every directory below it down to `path`'s parent is owned by the
///   kubelet and not group/other-writable.
///
/// The walk opens each directory fd-relative with `O_NOFOLLOW`, so a
/// symlink anywhere fails. The final component itself is not inspected
/// (its identity is [`Mount::verify_host_path`]'s job).
///
/// # Errors
/// [`ErrorKind::Volume`] naming the violated rule.
pub fn check_private_path(private_root: &Path, path: &Path) -> Result<()> {
    let (Some(root), Some(full)) = (normal_components(private_root), normal_components(path))
    else {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "{} / private root {}: not a canonical absolute path",
                path.display(),
                private_root.display()
            ),
        ));
    };
    let beneath = full.len() > root.len() && full.get(..root.len()) == Some(root.as_slice());
    let parent = full.get(..full.len().saturating_sub(1)).unwrap_or_default();
    if !beneath {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "{} is not beneath the kubelet-owned private root {}",
                path.display(),
                private_root.display()
            ),
        ));
    }
    check_walk(parent, root.len(), path)
}

/// Creates (if missing) the kubelet-private directory `dir` with mode
/// `0700` and proves it is one ([`check_private_path`] rules, `dir` being
/// its own private root).
///
/// # Errors
/// [`ErrorKind::Volume`] if it cannot be created or is not private.
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    let mk = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir);
    if let Err(e) = mk {
        return Err(err(
            ErrorKind::Volume,
            format!("mkdir {}: {e}", dir.display()),
        ));
    }
    let Some(comps) = normal_components(dir) else {
        return Err(err(
            ErrorKind::Volume,
            format!("{}: not a canonical absolute path", dir.display()),
        ));
    };
    // Tighten a pre-existing directory we own; the walk below decides.
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| err(ErrorKind::Volume, format!("stat {}: {e}", dir.display())))?;
    if meta.is_dir() && meta.permissions().mode() & 0o077 != 0 {
        let _kept = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).is_err();
    }
    check_walk(&comps, comps.len(), dir)
}

/// Detaches and removes every entry [`Mount::stage_host_path`] published
/// directly beneath `dir`, then `dir` itself (a missing `dir` is success).
/// Entries are only ever unmounted (`MNT_DETACH`) and then unlinked /
/// `rmdir`ed — never recursed into — so a staging that could not be
/// detached fails (`EBUSY` / `ENOTEMPTY`) instead of touching the volume's
/// contents.
///
/// # Errors
/// [`ErrorKind::Volume`] if an entry cannot be detached or removed.
pub fn unstage_dir(dir: &Path) -> Result<()> {
    use rk_mount::rustix::mount::{UnmountFlags, unmount};
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(err(
                ErrorKind::Volume,
                format!("read staging dir {}: {e}", dir.display()),
            ));
        }
    };
    let rm_err = |p: &Path, e: &dyn core::fmt::Display| {
        err(ErrorKind::Volume, format!("unstage {}: {e}", p.display()))
    };
    for entry in rd {
        let p = entry.map_err(|e| rm_err(dir, &e))?.path();
        // EINVAL: not (or no longer) a mount point; EPERM: no mount
        // privileges (then nothing was staged — and removing a mount point
        // that is still attached fails with EBUSY below, never touching the
        // volume).
        match unmount(&p, UnmountFlags::DETACH | UnmountFlags::NOFOLLOW) {
            Ok(()) => {}
            Err(e)
                if e == rk_mount::rustix::io::Errno::INVAL
                    || e == rk_mount::rustix::io::Errno::NOENT
                    || e == rk_mount::rustix::io::Errno::PERM => {}
            Err(e) => return Err(rm_err(&p, &e)),
        }
        let meta = std::fs::symlink_metadata(&p).map_err(|e| rm_err(&p, &e))?;
        let removed = if meta.is_dir() {
            std::fs::remove_dir(&p)
        } else {
            std::fs::remove_file(&p)
        };
        removed.map_err(|e| rm_err(&p, &e))?;
    }
    match std::fs::remove_dir(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(rm_err(dir, &e)),
        _ => Ok(()),
    }
}

/// Process security settings (resolved from pod + container `securityContext`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SecurityConfig {
    /// UID.
    pub uid: u32,
    /// GID.
    pub gid: u32,
    /// Supplementary groups.
    pub groups: Vec<u32>,
    /// `readOnlyRootFilesystem`.
    pub readonly_rootfs: bool,
    /// `allowPrivilegeEscalation: false` ⇒ `no_new_privs`.
    pub no_new_privs: bool,
    /// `privileged`.
    pub privileged: bool,
    /// Effective capability bitmask (`bit n = CAP_n`).
    pub capabilities: u64,
    /// `securityContext.procMount: Unmasked`: no masked / read-only `/proc`
    /// paths. `false` (`Default`) applies the upstream default lists.
    pub unmasked_proc_mount: bool,
}

/// cgroup limits.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResourceLimits {
    /// `memory.max` bytes (0 = unlimited).
    pub memory_max: u64,
    /// `cpu.max` quota µs (0 = unlimited).
    pub cpu_quota_us: u32,
    /// `cpu.max` period µs.
    pub cpu_period_us: u32,
    /// `pids.max` (0 = unlimited).
    pub pids_max: u32,
}

/// Resolved image (result of [`ImageService::pull_image`] / [`ImageService::image_status`]).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImageRef {
    /// Normalized reference (`docker.io/library/nginx:1.27`).
    pub image: String,
    /// `imageID` (`docker.io/library/nginx@sha256:...`).
    pub image_id: String,
    /// Image config `Entrypoint`.
    pub entrypoint: Vec<String>,
    /// Image config `Cmd`.
    pub cmd: Vec<String>,
    /// Image config `Env` (`KEY=VALUE`).
    pub env: Vec<String>,
    /// Image config `WorkingDir`.
    pub working_dir: String,
    /// Image config `User` (`uid`, `uid:gid`, `user`, `user:group`; empty = root).
    pub user: String,
    /// Read-only lower layers (topmost first) for the rootfs.
    pub layers: Vec<PathBuf>,
    /// Credential provenance (who may reuse the local copy).
    pub access: ImageAccess,
}

/// Credential provenance of a locally present image (upstream
/// `EnsureImageExists` / KEP-2535 pull records).
///
/// The default is [`ImageAccess::Unknown`] (fail closed): an image whose
/// provenance was never recorded — or whose record could not be read — is
/// never served from the local cache; it must be (re-)pulled, which
/// re-authenticates the pod against the registry and records provenance.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum ImageAccess {
    /// No (readable) provenance record: nobody may use the local copy
    /// without a pull (`IfNotPresent` re-pulls, `Never` fails with
    /// `ErrImageNeverPull`).
    #[default]
    Unknown,
    /// Pulled anonymously: every pod on the node may use the local copy.
    Public,
    /// Pulled with pod `imagePullSecrets`: only pods presenting one of these
    /// credential identities ([`ImageService::credential_ids`]) may reuse the
    /// local copy; any other pod must re-authenticate with the registry.
    Credentials(Vec<String>),
}

impl ImageAccess {
    /// `true` if a pod presenting `ids` may use the local copy without a pull.
    #[must_use]
    pub fn allows(&self, ids: &[String]) -> bool {
        match self {
            Self::Unknown => false,
            Self::Public => true,
            Self::Credentials(have) => ids.iter().any(|i| have.contains(i)),
        }
    }
}

/// A registry credential resolved from the pod's `imagePullSecrets` (or a
/// node credential) for one image, handed to a runtime that pulls images
/// itself (CRI `AuthConfig`, same fields). Its `Debug` output redacts every
/// secret; it is never logged or put into an error.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct RegistryAuth {
    /// Username.
    pub username: String,
    /// Password.
    pub password: String,
    /// Base64 `username:password` (Docker config `auth`).
    pub auth: String,
    /// Registry the credential is for (empty = the image's registry).
    pub server_address: String,
    /// OAuth2 identity (refresh) token.
    pub identity_token: String,
    /// Registry bearer token.
    pub registry_token: String,
}

impl core::fmt::Debug for RegistryAuth {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let redact = |s: &str| if s.is_empty() { "" } else { "<redacted>" };
        f.debug_struct("RegistryAuth")
            .field("username", &self.username)
            .field("password", &redact(&self.password))
            .field("auth", &redact(&self.auth))
            .field("server_address", &self.server_address)
            .field("identity_token", &redact(&self.identity_token))
            .field("registry_token", &redact(&self.registry_token))
            .finish()
    }
}

/// Container creation request.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ContainerConfig {
    /// Owning pod UID.
    pub pod_uid: String,
    /// Pod name.
    pub pod_name: String,
    /// Pod namespace.
    pub pod_namespace: String,
    /// Container name.
    pub name: String,
    /// Restart attempt.
    pub attempt: u32,
    /// Container id ([`container_id`]).
    pub id: String,
    /// Image the kubelet authorized ([`ImageRef::image_id`] is the
    /// digest-pinned identity a runtime with its own image store must
    /// create the container from).
    pub image: ImageRef,
    /// Effective `imagePullPolicy` (`Always` / `IfNotPresent` / `Never`;
    /// empty = `IfNotPresent`) for runtimes that keep their own image store.
    pub image_pull_policy: String,
    /// The registry credential the kubelet authenticated the pod's pull
    /// with ([`ImageService::registry_auth`]), for runtimes that pull into
    /// their own image store (`None` = anonymous).
    pub pull_auth: Option<RegistryAuth>,
    /// Full argv.
    pub argv: Vec<String>,
    /// Environment (ordered, deduplicated, last wins).
    pub env: Vec<(String, String)>,
    /// Working dir.
    pub working_dir: String,
    /// Mounts.
    pub mounts: Vec<Mount>,
    /// Security.
    pub security: SecurityConfig,
    /// Limits.
    pub resources: ResourceLimits,
    /// CRI log path (`<log_root>/<ns>_<name>_<uid>/<ctr>/<attempt>.log`).
    pub log_path: String,
    /// `tty`.
    pub tty: bool,
}

/// `ExecSync` result.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ExecResult {
    /// Exit code (`-1` on timeout).
    pub exit_code: i32,
    /// Combined output (bounded).
    pub output: Vec<u8>,
    /// The command timed out.
    pub timed_out: bool,
}

/// Lifecycle event pushed by the runtime (event-driven PLEG).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeEvent {
    /// Pod UID.
    pub pod_uid: String,
    /// Container id (empty for sandbox events).
    pub container_id: String,
    /// What happened.
    pub kind: RuntimeEventKind,
}

/// Event kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeEventKind {
    /// Container started.
    ContainerStarted,
    /// Container exited.
    ContainerExited,
    /// Container removed.
    ContainerRemoved,
    /// Sandbox stopped / removed.
    SandboxChanged,
    /// The runtime lost events (journal window evicted): every pod must resync.
    ResyncAll,
}

/// Opaque token (e.g. the orphan sweep's reap claim of a pod UID) that a
/// destructive operation keeps alive until it has **completely** finished.
///
/// The `*_held` methods of [`PodRuntime`] and [`PodNetwork`] take one: an
/// implementation that offloads the work to a blocking thread
/// (`spawn_blocking`) MUST move the token into that job, so dropping the
/// calling future while the job is queued or running never releases it
/// early — no new pod worker for the same UID can be admitted (and create a
/// sandbox / attachment) that the abandoned job then destroys. The default
/// implementations hold it across the `await` only, which is exact for
/// implementations whose work never outlives their future.
pub type TeardownHold = Arc<dyn core::any::Any + Send + Sync>;

/// Container runtime boundary (zero-pause sandbox + containers, keyed by pod UID).
pub trait PodRuntime: Send + Sync + 'static {
    /// Creates (idempotently) the pod sandbox. Must succeed if it already exists.
    fn create_sandbox(&self, cfg: &SandboxConfig) -> impl Future<Output = Result<()>> + Send;
    /// Stops the sandbox after every container exited (`grace` bounds stragglers).
    fn stop_sandbox(
        &self,
        pod_uid: &str,
        grace: Duration,
    ) -> impl Future<Output = Result<()>> + Send;
    /// Removes the sandbox and every container of the pod (`NotFound` is success).
    fn remove_sandbox(&self, pod_uid: &str) -> impl Future<Output = Result<()>> + Send;
    /// [`Self::stop_sandbox`] keeping `hold` alive until the stop has
    /// completely finished — even when this future is dropped first
    /// ([`TeardownHold`]).
    fn stop_sandbox_held(
        &self,
        pod_uid: &str,
        grace: Duration,
        hold: TeardownHold,
    ) -> impl Future<Output = Result<()>> + Send {
        let fut = self.stop_sandbox(pod_uid, grace);
        async move {
            let r = fut.await;
            drop(hold);
            r
        }
    }
    /// [`Self::remove_sandbox`] keeping `hold` alive until the removal has
    /// completely finished — even when this future is dropped first
    /// ([`TeardownHold`]).
    fn remove_sandbox_held(
        &self,
        pod_uid: &str,
        hold: TeardownHold,
    ) -> impl Future<Output = Result<()>> + Send {
        let fut = self.remove_sandbox(pod_uid);
        async move {
            let r = fut.await;
            drop(hold);
            r
        }
    }
    /// [`Self::stop_container`] keeping `hold` alive until the stop has
    /// completely finished — even when this future is dropped first
    /// ([`TeardownHold`]).
    fn stop_container_held(
        &self,
        id: &str,
        grace: Duration,
        hold: TeardownHold,
    ) -> impl Future<Output = Result<()>> + Send {
        let fut = self.stop_container(id, grace);
        async move {
            let r = fut.await;
            drop(hold);
            r
        }
    }
    /// Lists sandboxes. Whole-node inventory (orphan sweep): an
    /// implementation spanning several backends fails if any of them
    /// cannot be listed.
    fn list_sandboxes(&self) -> impl Future<Output = Result<Vec<SandboxInfo>>> + Send;
    /// `pod_uid`'s sandbox as observed by the backend that owns it, or —
    /// when no owner is recorded — by the backend serving
    /// `runtime_handler` only (pod-worker observation): an unrelated,
    /// unavailable backend never fails it. Default: [`Self::list_sandboxes`].
    fn pod_sandbox(
        &self,
        pod_uid: &str,
        _runtime_handler: &str,
    ) -> impl Future<Output = Result<Option<SandboxInfo>>> + Send {
        let list = self.list_sandboxes();
        async move { Ok(list.await?.into_iter().find(|s| s.pod_uid == pod_uid)) }
    }
    /// `true` when a sandbox recorded with handler `recorded`
    /// ([`SandboxInfo::runtime_handler`]) belongs to the runtime that serves
    /// `requested` — required before a sandbox is adopted. Default: equal.
    fn runtime_handler_matches(&self, recorded: &str, requested: &str) -> bool {
        recorded == requested
    }
    /// Node `RuntimeReady`: the node's runtime answers. Default:
    /// [`Self::list_sandboxes`] succeeds.
    fn runtime_ready(&self) -> impl Future<Output = bool> + Send {
        let list = self.list_sandboxes();
        async move { list.await.is_ok() }
    }
    /// Creates a container (id chosen by the kubelet).
    fn create_container(&self, cfg: &ContainerConfig) -> impl Future<Output = Result<()>> + Send;
    /// Starts a created container.
    fn start_container(&self, id: &str) -> impl Future<Output = Result<()>> + Send;
    /// `SIGTERM`, wait up to `grace`, then `SIGKILL`; returns once the exit is recorded.
    fn stop_container(&self, id: &str, grace: Duration) -> impl Future<Output = Result<()>> + Send;
    /// Removes an exited container (`NotFound` is success).
    fn remove_container(&self, id: &str) -> impl Future<Output = Result<()>> + Send;
    /// Lists containers (all pods when `pod_uid` is `None`).
    fn list_containers(
        &self,
        pod_uid: Option<&str>,
    ) -> impl Future<Output = Result<Vec<ContainerInfo>>> + Send;
    /// Runs `cmd` inside a running container, bounded by `timeout`.
    fn exec_sync(
        &self,
        id: &str,
        cmd: &[String],
        timeout: Duration,
    ) -> impl Future<Output = Result<ExecResult>> + Send;
    /// Pod UIDs that still own runtime-side leftovers **without** a sandbox
    /// record — e.g. a container overlay rootfs whose `pod-uid` marker
    /// survived a crash after the sandbox and the volumes were already
    /// removed. The startup orphan sweep releases them through
    /// [`Self::remove_sandbox`]. Default: none.
    ///
    /// A leftover whose owner cannot be read (unreadable marker) never hides
    /// the readable ones: it is counted in
    /// [`LeakedRootfsInventory::unreadable_markers`] (the sweep keeps
    /// retrying) while every readable UID is still returned. `Err` = the
    /// inventory as a whole could not be taken.
    fn list_leaked_pod_uids(&self) -> impl Future<Output = Result<LeakedRootfsInventory>> + Send {
        core::future::ready(Ok(LeakedRootfsInventory::default()))
    }
    /// Offline inventory, used only when the runtime itself is unreachable
    /// (a node-owned runtime died): pod UIDs that still own on-host sandbox
    /// state the runtime would normally release — e.g. pinned sandbox
    /// namespaces under `<run_dir>/sandboxes/<uid>`. Never contacts the
    /// runtime. Default: none.
    fn list_offline_pod_uids(&self) -> impl Future<Output = Result<Vec<String>>> + Send {
        core::future::ready(Ok(Vec::new()))
    }
    /// Offline teardown step 1 (runtime unreachable): stops every process
    /// of `pod_uid` WITHOUT the runtime (e.g. `cgroup.kill` of its pod
    /// cgroup) and waits — bounded — until none is left. Idempotent.
    /// Default: [`ErrorKind::Unsupported`].
    fn kill_pod_offline(
        &self,
        pod_uid: &str,
        hold: TeardownHold,
    ) -> impl Future<Output = Result<()>> + Send {
        drop(hold);
        let e = err(
            ErrorKind::Unsupported,
            format!("runtime unreachable: no offline kill for pod {pod_uid}"),
        );
        core::future::ready(Err(e))
    }
    /// Offline teardown step 2 (after [`Self::kill_pod_offline`] and the
    /// CNI `DEL`): releases `pod_uid`'s on-host sandbox state WITHOUT the
    /// runtime — unpins its namespaces, unmounts its rootfs overlays and
    /// removes its (empty) pod cgroup. Idempotent.
    /// Default: [`ErrorKind::Unsupported`].
    fn release_pod_offline(
        &self,
        pod_uid: &str,
        hold: TeardownHold,
    ) -> impl Future<Output = Result<()>> + Send {
        drop(hold);
        let e = err(
            ErrorKind::Unsupported,
            format!("runtime unreachable: no offline release for pod {pod_uid}"),
        );
        core::future::ready(Err(e))
    }
    /// Pod IPs of `pod_uid`'s sandbox when the **runtime** owns pod
    /// networking (a CRI runtime such as containerd runs CNI itself), or
    /// `Ok(None)` when the kubelet attaches the sandbox through its own
    /// [`PodNetwork`] (default). `Ok(Some(vec![]))` = the runtime owns the
    /// network but reports no IP (the kubelet treats that as a failed
    /// sandbox for non-`hostNetwork` pods).
    fn sandbox_ips(
        &self,
        _pod_uid: &str,
    ) -> impl Future<Output = Result<Option<Vec<String>>>> + Send {
        core::future::ready(Ok(None))
    }
    /// Takes the (single) lifecycle event receiver. `None` once taken or when
    /// the runtime has no event stream (the kubelet then relies on resyncs).
    fn take_events(&self) -> Option<mpsc::Receiver<RuntimeEvent>>;
    /// Pinned network namespace of a sandbox (handed to CNI). Defaults to the
    /// `rustkube-rt` layout `<run_dir>/sandboxes/<uid>/net`.
    fn sandbox_netns(&self, pod_uid: &str) -> PathBuf {
        PathBuf::from(DEFAULT_RUN_DIR)
            .join("sandboxes")
            .join(pod_uid)
            .join("net")
    }
}

/// Default `rustkube-rt` run directory.
pub const DEFAULT_RUN_DIR: &str = "/run/rustkube";

/// Image service boundary.
pub trait ImageService: Send + Sync + 'static {
    /// Returns the image if it is present locally.
    fn image_status(&self, image: &str) -> impl Future<Output = Result<Option<ImageRef>>> + Send;
    /// Pulls `image` with optional `.dockerconfigjson` pull-secret payloads,
    /// recording the credential provenance ([`ImageRef::access`]).
    fn pull_image(
        &self,
        image: &str,
        pull_secrets: &[Vec<u8>],
    ) -> impl Future<Output = Result<ImageRef>> + Send;
    /// Stable, non-reversible identities of the registry credentials that
    /// `pull_secrets` supply for `image` (empty = anonymous).
    fn credential_ids(&self, image: &str, pull_secrets: &[Vec<u8>]) -> Vec<String>;
    /// The one registry credential a pull of `image` presents given the
    /// pod's `pull_secrets` (the same selection as [`Self::pull_image`]),
    /// for runtimes that pull into their own image store
    /// ([`ContainerConfig::pull_auth`]). Default: `None` (anonymous).
    fn registry_auth(&self, _image: &str, _pull_secrets: &[Vec<u8>]) -> Option<RegistryAuth> {
        None
    }
}

/// Pod IP assignment.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PodIps {
    /// IPs (first = primary `podIP`).
    pub ips: Vec<String>,
}

/// Pod network attachment request.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NetworkAttachment {
    /// Pod UID (sandbox id).
    pub pod_uid: String,
    /// Pod name.
    pub name: String,
    /// Pod namespace.
    pub namespace: String,
    /// Path of the sandbox's pinned network namespace.
    pub netns: PathBuf,
}

/// Pod network (CNI) boundary. Never called for `hostNetwork: true` pods.
pub trait PodNetwork: Send + Sync + 'static {
    /// `ADD`: attaches the sandbox; returns its IPs.
    fn setup(&self, att: &NetworkAttachment) -> impl Future<Output = Result<PodIps>> + Send;
    /// `DEL`: detaches (idempotent).
    fn teardown(&self, att: &NetworkAttachment) -> impl Future<Output = Result<()>> + Send;
    /// [`Self::teardown`] keeping `hold` alive until the `DEL` has
    /// completely finished — even when this future is dropped first
    /// ([`TeardownHold`]).
    fn teardown_held(
        &self,
        att: &NetworkAttachment,
        hold: TeardownHold,
    ) -> impl Future<Output = Result<()>> + Send {
        let fut = self.teardown(att);
        async move {
            let r = fut.await;
            drop(hold);
            r
        }
    }
    /// IPs of an existing attachment (kubelet restart adoption), `None` if unknown.
    fn status(&self, pod_uid: &str) -> impl Future<Output = Result<Option<PodIps>>> + Send;
    /// `true` while **any** attachment state of `pod_uid` remains: a
    /// committed attachment *or* an unfinished `ADD` / `DEL` (pending /
    /// deleting intent). Teardown is retried until this is `false`, even
    /// across kubelet restarts. Defaults to [`Self::status`]` != None`.
    fn attached(&self, pod_uid: &str) -> impl Future<Output = Result<bool>> + Send {
        let st = self.status(pod_uid);
        async move { st.await.map(|s| s.is_some()) }
    }
    /// Pod network readiness (`NetworkReady`): a default network is configured.
    fn ready(&self) -> impl Future<Output = bool> + Send {
        core::future::ready(true)
    }
}

/// Runtime leftovers without a sandbox record
/// ([`PodRuntime::list_leaked_pod_uids`]).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LeakedRootfsInventory {
    /// Owners (pod UIDs) of every leftover whose owner could be read.
    pub pod_uids: Vec<String>,
    /// Leftovers whose owner marker could not be read: the orphan sweep
    /// stays pending (retried) until they are readable or gone.
    pub unreadable_markers: usize,
}

/// Max container id length accepted by `rustkube-rt` (`[A-Za-z0-9_][A-Za-z0-9._-]{0,62}`).
pub const MAX_CONTAINER_ID: usize = 63;

/// FNV-1a 64-bit.
#[must_use]
pub fn fnv1a64(parts: &[&[u8]]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            h ^= 0x1f;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        for &b in *p {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    h
}

/// Kubelet-chosen container id: `k<16 hex of fnv(uid, name)>-<attempt>`.
///
/// Deterministic, collision-resistant across pods, a valid single path
/// component for `rustkube-rt`, and the attempt (= `restartCount`) is
/// recoverable after a kubelet restart ([`parse_attempt`]).
#[must_use]
pub fn container_id(pod_uid: &str, name: &str, attempt: u32) -> String {
    let h = fnv1a64(&[pod_uid.as_bytes(), name.as_bytes()]);
    format!("k{h:016x}-{attempt}")
}

/// Attempt encoded in a [`container_id`] (`0` if the id is foreign).
#[must_use]
pub fn parse_attempt(id: &str) -> u32 {
    id.rsplit_once('-')
        .and_then(|(_, n)| n.parse().ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_namespace_mappings_must_isolate() {
        let r = |host_id, container_id, length| IdMapping {
            host_id,
            container_id,
            length,
        };
        let ok = UserNamespaceMapping {
            uids: vec![r(65_536, 0, 65_536)],
            gids: vec![r(65_536, 0, 65_536)],
        };
        assert!(ok.is_valid());
        for bad in [
            UserNamespaceMapping::default(),
            UserNamespaceMapping {
                gids: Vec::new(),
                ..ok.clone()
            },
            UserNamespaceMapping {
                uids: vec![r(0, 0, 65_536)],
                ..ok.clone()
            },
            UserNamespaceMapping {
                gids: vec![r(1, 0, 0)],
                ..ok.clone()
            },
            UserNamespaceMapping {
                uids: vec![r(u32::MAX, 0, 2)],
                ..ok.clone()
            },
        ] {
            assert!(!bad.is_valid(), "{bad:?}");
        }
    }

    #[test]
    fn private_paths_need_a_kubelet_owned_0700_root_and_immutable_parents() {
        use std::os::unix::fs::PermissionsExt as _;
        let chmod = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).expect("chmod");
        };
        let base = std::fs::canonicalize(std::env::temp_dir())
            .expect("tmp")
            .join(format!("rk-kubelet-private-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&base).is_err();
        let root = base.join("root");
        let vol = root.join("pods/u/volumes/v");
        std::fs::create_dir_all(&vol).expect("mkdir");
        chmod(&base, 0o755);
        chmod(&root, 0o700);
        check_private_path(&root, &vol).expect("private");
        // The private root must be 0700.
        chmod(&root, 0o750);
        assert!(check_private_path(&root, &vol).is_err());
        chmod(&root, 0o700);
        // No group/other-writable directory on the way.
        chmod(&root.join("pods"), 0o777);
        assert!(check_private_path(&root, &vol).is_err());
        chmod(&root.join("pods"), 0o755);
        chmod(&base, 0o777);
        assert!(check_private_path(&root, &vol).is_err(), "mutable ancestor");
        chmod(&base, 0o755);
        // Strictly beneath the root, canonical, symlink-free.
        assert!(check_private_path(&root, &root).is_err());
        assert!(check_private_path(&root, &base.join("elsewhere")).is_err());
        assert!(check_private_path(&root, &root.join("pods/../pods/u")).is_err());
        std::os::unix::fs::symlink(root.join("pods"), root.join("link")).expect("symlink");
        assert!(check_private_path(&root, &root.join("link/u/volumes/v")).is_err());
        // A private staging directory is created / tightened to 0700.
        let stage = base.join("stage/a");
        ensure_private_dir(&stage).expect("stage dir");
        let mode = std::fs::metadata(&stage)
            .expect("stat")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        chmod(&stage, 0o755);
        ensure_private_dir(&stage).expect("tightened");
        unstage_dir(&stage).expect("empty dir removed");
        assert!(!stage.exists());
        unstage_dir(&stage).expect("missing is success");
        let _cleanup = std::fs::remove_dir_all(&base).is_err();
    }

    #[test]
    fn container_ids_are_uid_scoped_and_round_trip_attempts() {
        let a = container_id("uid-1", "app", 0);
        let b = container_id("uid-2", "app", 0);
        assert_ne!(a, b, "same name, different pod UID must never alias");
        assert!(a.len() <= MAX_CONTAINER_ID);
        assert_eq!(parse_attempt(&container_id("u", "c", 17)), 17);
        assert_eq!(parse_attempt("foreign"), 0);
        assert!(a.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'));
    }
}
