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

use crate::error::{Error, ErrorKind, Result, err};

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
    /// Pod Security Admission relaxes `runAsNonRoot` / `runAsUser` for such
    /// Pods (v1.35+), so a backend that cannot provide one (or got no valid
    /// [`Self::user_namespace`] / [`Self::user_ns`] mapping) MUST reject the
    /// sandbox (fail closed), never run the pod in the host user namespace.
    pub user_namespace_required: bool,
    /// The pod's user-namespace ID mappings (`None` = none allocated).
    pub user_namespace: Option<UserNamespaceMapping>,
    /// `spec.hostUsers: false`: contiguous pod user-namespace range (KEP-127).
    /// `None` = the host user namespace (or CRI-only multi-range mapping in
    /// [`Self::user_namespace`]).
    pub user_ns: Option<UserNsMapping>,
}

/// One pod's user-namespace ID mapping: container IDs `0..length` map to
/// host IDs `host_start..host_start + length` (uids and gids alike, like
/// upstream's single `idsPerPod` range).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct UserNsMapping {
    /// First host uid / gid of the range.
    pub host_start: u32,
    /// Number of IDs (upstream: 65536 per pod).
    pub length: u32,
}

impl UserNsMapping {
    /// Converts this contiguous range into a [`UserNamespaceMapping`].
    #[must_use]
    pub fn to_user_namespace(self) -> UserNamespaceMapping {
        let entry = IdMapping {
            host_id: self.host_start,
            container_id: 0,
            length: self.length,
        };
        UserNamespaceMapping {
            uids: vec![entry],
            gids: vec![entry],
        }
    }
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

    /// Extracts a single contiguous 0-based KEP-127 [`UserNsMapping`] when
    /// UID and GID mappings are both a single matching `[0..length)` range.
    #[must_use]
    pub fn to_user_ns(&self) -> Option<UserNsMapping> {
        let [u] = self.uids.as_slice() else {
            return None;
        };
        let [g] = self.gids.as_slice() else {
            return None;
        };
        if u == g && u.container_id == 0 && self.is_valid() {
            Some(UserNsMapping {
                host_start: u.host_id,
                length: u.length,
            })
        } else {
            None
        }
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
    /// Observed `RuntimeClass` handler that created this sandbox, as recorded
    /// by its backend (`Some("")` for the default handler, `Some(h)` for a
    /// named handler, `None` for legacy sandboxes whose handler provenance was
    /// not recorded). Compare with [`PodRuntime::sandbox_matches_handler`]
    /// (and [`PodRuntime::runtime_handler_matches`]), never raw `==`.
    pub runtime_handler: Option<String>,
    /// The pod user namespace the sandbox **actually runs in**, as proven
    /// by its backend (`None` = the host user namespace, or not proven).
    /// A `hostUsers: false` pod is only ever adopted into a sandbox that
    /// reports a valid mapping here ([`UserNamespaceMapping::is_valid`]).
    pub user_namespace: Option<UserNamespaceMapping>,
    /// Verified active contiguous KEP-127 user-namespace ID mapping of this
    /// sandbox (`None` = host user namespace or unverified pin).
    pub user_ns: Option<UserNsMapping>,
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
    /// Log-drain state of the container:
    /// - `Some(true)` once the container has exited **and** its output pipes have reached EOF
    ///   and been flushed to the CRI log file;
    /// - `Some(false)` while running or still draining output pipes;
    /// - `None` when the runtime peer does not report drain state (e.g. protocol v1).
    pub logs_drained: Option<bool>,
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
    /// The kubelet materialised this volume itself beneath its private pod
    /// directory (`emptyDir`, Secret / ConfigMap / downwardAPI / projected,
    /// the pod's `resolv.conf`): no workload-supplied path is involved, so
    /// an out-of-process runtime may be handed its path directly (after
    /// [`Mount::verify_private_host_path`]). `false` for `hostPath` (even
    /// one beneath the kubelet root) and CSI volumes: their pinned inode is
    /// always staged instead ([`Mount::stage_host_path`]).
    pub kubelet_managed: bool,
    /// The volume is a kubelet-owned atomic-writer volume (Secret /
    /// ConfigMap / downwardAPI / projected): its `..data` symlinks are written
    /// only by the kubelet, so `subPath` may follow symlinks that stay beneath
    /// the root (`RESOLVE_BENEATH`). Every other volume — anything a
    /// container can write — resolves `subPath` with `RESOLVE_NO_SYMLINKS`.
    pub atomic_writer: bool,
    /// The kubelet may create a missing writable `subPath` beneath this
    /// volume root ([`Mount::open_source`]). Set **only** for roots the
    /// kubelet materialised itself under its own pods directory (`emptyDir`,
    /// published CSI volumes) — never for a pod-supplied `hostPath`, whose
    /// root the out-of-process runtime may still refuse (`--volume-root`):
    /// the kubelet never writes beneath a host directory before the runtime
    /// authorised the mount.
    pub create_missing_sub_path: bool,
    /// `true` when backed by a `hostPath` volume (may live outside the
    /// kubelet's `--volume-root`, verified by its pinned `root` identity).
    pub is_host_path: bool,
}

/// Permission bits a created `subPath` component inherits from its volume
/// root: rwx for user/group/other **plus `setgid`** (`0o2000`), so the
/// group inheritance of a volume prepared as `02770` (e.g. `fsGroup`)
/// survives on every nested component.
pub const SUB_PATH_INHERITED_MODE_BITS: u32 = 0o2777;

/// Mode of a created `subPath` component for a volume root mode `root_mode`:
/// the root's [`SUB_PATH_INHERITED_MODE_BITS`], falling back to `0o750`
/// when the root grants no permission at all.
#[must_use]
pub const fn sub_path_dir_mode(root_mode: u32) -> u32 {
    let inherited = root_mode & SUB_PATH_INHERITED_MODE_BITS;
    if inherited & 0o777 == 0 {
        0o750
    } else {
        inherited
    }
}

impl Mount {
    /// Resolves the bind source fd-only: `subPath` is opened beneath the
    /// pinned volume root with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
    /// RESOLVE_NO_MAGICLINKS` (any symlink, `..` or escape fails; only
    /// [`Self::atomic_writer`] volumes drop `RESOLVE_NO_SYMLINKS`, still
    /// failing escapes with `EXDEV`), yielding an `O_PATH` fd the runtime
    /// binds via `open_tree` / `/proc/self/fd`. For writable non-atomic-writer
    /// mounts on a kubelet-managed root (`!read_only && !atomic_writer &&
    /// create_missing_sub_path`), a missing `subPath` (`ENOENT`) is created
    /// safely beneath the pinned root via [`rk_mount::ensure_dir_beneath_strict`]
    /// (never following symlinks, inheriting the volume root's permission
    /// and `setgid` bits — [`sub_path_dir_mode`]). A `hostPath` root is never
    /// written to: a missing `subPath` there fails like any other. The
    /// out-of-process runtime re-applies the strict open policy at launch time.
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
            match rk_mount::resolve_subpath_beneath_strict(root, &self.sub_path) {
                Ok(r) => Ok(r),
                Err(rk_mount::Error::Sys {
                    errno: rk_mount::Errno::NOENT,
                    ..
                }) if !self.read_only && self.create_missing_sub_path => {
                    // Upstream `pkg/kubelet/kubelet_pods.go` (`makeMounts` ->
                    // `SafeMakeDir`): create a missing `subPath` directory
                    // beneath a writable kubelet-managed volume root,
                    // inheriting the root's permission + `setgid` bits
                    // (falling back to `0o750`), without ever following
                    // symlinks or escaping `root`.
                    rk_mount::rustix::fs::fstat(root)
                        .map_err(|errno| rk_mount::Error::Sys {
                            op: "fstat(volume root)",
                            errno,
                        })
                        .and_then(|st| {
                            rk_mount::ensure_dir_beneath_strict(
                                root,
                                &self.sub_path,
                                rk_mount::rustix::fs::Mode::from_raw_mode(sub_path_dir_mode(
                                    st.st_mode,
                                )),
                            )
                        })
                }
                Err(e) => Err(e),
            }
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

    /// `(st_dev, st_ino)` of the pinned volume root ([`Self::root`]), the
    /// identity a staged or handed-over path must resolve to in any mount
    /// namespace. `None` when unpinned or the `fstat` fails.
    #[must_use]
    pub fn pinned_id(&self) -> Option<(u64, u64)> {
        let st = rk_mount::rustix::fs::fstat(self.root.as_ref()?).ok()?;
        Some((st.st_dev, st.st_ino))
    }

    /// Publishes the **pinned** volume root (never a path lookup) as entry
    /// `name` of the verified kubelet-private directory `dir`: a fresh
    /// mount point (a directory, or an empty file for a file volume) is
    /// created fd-relative to `dir`'s pinned descriptor (`mkdirat` /
    /// `openat(O_CREAT | O_EXCL | O_NOFOLLOW)`) and a recursive clone of the
    /// pinned inode (`open_tree(OPEN_TREE_CLONE | AT_RECURSIVE)` of
    /// [`Self::root`]) is attached on it with `move_mount`. The returned
    /// path then names exactly the verified inode for as long as it stays
    /// staged ([`PrivateDir::unstage_entries`]).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] without a pinned root, for an invalid `name`,
    /// or when the mount cannot be staged (no `CAP_SYS_ADMIN`, no new mount
    /// API); nothing is left behind on failure.
    pub fn stage_host_path(&self, dir: &PrivateDir, name: &str) -> Result<PathBuf> {
        use rk_mount::rustix::fs::{FileType, fstat};
        let Some(root) = &self.root else {
            return Err(err(
                ErrorKind::Volume,
                format!("mount {:?}: volume root is not pinned", self.container_path),
            ));
        };
        if !is_component(name) {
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
                    dir.path().join(name).display()
                ),
            )
        };
        let st = fstat(root).map_err(|e| stage_err("fstat pinned root", &e))?;
        let is_dir = FileType::from_raw_mode(st.st_mode) == FileType::Directory;
        let mut private_dir_fd: Option<OwnedFd> = None;
        let mut ops = RealStageOps {
            dir_fd: dir.as_fd(),
            dir_path: dir.path(),
            private_dir_fd: &mut private_dir_fd,
            root: root.as_fd(),
            name,
            is_dir,
            stage_err: &stage_err,
        };
        stage_with_private_root(&mut ops)?;
        drop(private_dir_fd);
        Ok(dir.path().join(name))
    }
}

/// Durable, owner-only (`0600`) sidecar stored in `<pods>/<uid>/` recording
/// the unique mount identity (`boot_id`, `STATX_MNT_ID_UNIQUE`, legacy mount
/// ID, root `st_dev`/`st_ino`) of `<pods>/<uid>/rustkube-rt-staging` when
/// [`PrivateDir::ensure_private_mount`] created its private self-bind mount.
/// Teardown detaches the staging root **only** when its live unique mount
/// identity matches this recorded record (and no descendant mounts remain).
pub const STAGING_ROOT_MNT_ID_FILE: &str = ".rk-staging-mnt-id";

/// Non-recyclable identity of a mount created by kubelet staging.
///
/// Legacy `STATX_MNT_ID` / `fdinfo` mount IDs are 32-bit recyclable integers
/// scoped to a single boot; ownership verification requires all four of:
/// `boot_id` (`/proc/sys/kernel/random/boot_id`), 64-bit monotonic
/// `STATX_MNT_ID_UNIQUE` (Linux >= 6.8), and mount root `(root_dev, root_ino)`.
#[derive(Clone, Debug, Eq, PartialEq)]
struct OwnedMountIdentity {
    boot_id: String,
    unique_mnt_id: u64,
    legacy_mnt_id: u64,
    root_dev: u64,
    root_ino: u64,
}

impl OwnedMountIdentity {
    fn encode(&self) -> String {
        format!(
            "v2 {} {} {} {} {}\n",
            self.boot_id, self.unique_mnt_id, self.legacy_mnt_id, self.root_dev, self.root_ino
        )
    }

    fn decode(s: &str) -> Option<Self> {
        let mut parts = s.split_whitespace();
        if parts.next()? != "v2" {
            return None;
        }
        let boot_id = parts.next()?.to_owned();
        if boot_id.is_empty() {
            return None;
        }
        let unique_mnt_id = parts.next()?.parse::<u64>().ok()?;
        let legacy_mnt_id = parts.next()?.parse::<u64>().ok()?;
        let root_dev = parts.next()?.parse::<u64>().ok()?;
        let root_ino = parts.next()?.parse::<u64>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            boot_id,
            unique_mnt_id,
            legacy_mnt_id,
            root_dev,
            root_ino,
        })
    }

    fn matches_recorded(&self, recorded: &Self) -> bool {
        self.boot_id == recorded.boot_id
            && self.unique_mnt_id == recorded.unique_mnt_id
            && self.root_dev == recorded.root_dev
            && self.root_ino == recorded.root_ino
    }
}

fn current_boot_id() -> Option<String> {
    let raw = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Reads the live unique mount identity of `fd`. Returns `Ok(None)` (fail
/// closed: never authorize detach) if `/proc/sys/kernel/random/boot_id` is
/// unavailable or the kernel lacks `STATX_MNT_ID_UNIQUE` (< 6.8).
fn live_mount_identity(fd: BorrowedFd<'_>) -> Result<Option<OwnedMountIdentity>> {
    use rk_mount::rustix::fs::fstat;
    let Some(boot_id) = current_boot_id() else {
        return Ok(None);
    };
    let unique_mnt_id = match rk_mount::mount_id_unique(fd) {
        Ok(id) => id,
        Err(rk_mount::Error::Unsupported { .. }) => return Ok(None),
        Err(e) => {
            return Err(err(
                ErrorKind::Volume,
                format!("read STATX_MNT_ID_UNIQUE: {e}"),
            ));
        }
    };
    let legacy_mnt_id = rk_mount::mount_id_any(fd)
        .map_err(|e| err(ErrorKind::Volume, format!("read legacy mount ID: {e}")))?;
    let st = fstat(fd).map_err(|e| err(ErrorKind::Volume, format!("fstat mount root: {e}")))?;
    #[allow(clippy::useless_conversion)]
    Ok(Some(OwnedMountIdentity {
        boot_id,
        unique_mnt_id,
        legacy_mnt_id,
        root_dev: u64::from(st.st_dev),
        root_ino: u64::from(st.st_ino),
    }))
}

fn child_mnt_id_sidecar(name: &str) -> String {
    format!(".{name}.rk-mnt-id")
}

fn is_mnt_id_sidecar(name: &[u8]) -> bool {
    name == STAGING_ROOT_MNT_ID_FILE.as_bytes()
        || name.starts_with(b".rk-staging-mnt-id.tmp.")
        || (name.starts_with(b".")
            && (name.ends_with(b".rk-mnt-id") || name.windows(15).any(|w| w == b".rk-mnt-id.tmp.")))
}

fn write_mnt_id_sidecar(
    dir: BorrowedFd<'_>,
    filename: &str,
    ident: &OwnedMountIdentity,
) -> Result<()> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rk_mount::rustix::fs::{AtFlags, Mode, OFlags, fsync, openat, renameat, unlinkat};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = format!("{filename}.tmp.{}.{seq}", std::process::id());
    let io_err = |what: &str, e: &dyn core::fmt::Display| {
        err(
            ErrorKind::Volume,
            format!("record mount ID sidecar {filename}: {what}: {e}"),
        )
    };
    let fd = openat(
        dir,
        &tmp,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| io_err("open temp", &e))?;
    let mut file = std::fs::File::from(fd);
    let write_res = file
        .write_all(ident.encode().as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = write_res {
        let _gone = unlinkat(dir, &tmp, AtFlags::empty()).is_err();
        return Err(io_err("write/fsync", &e));
    }
    if let Err(e) = renameat(dir, &tmp, dir, filename) {
        let _gone = unlinkat(dir, &tmp, AtFlags::empty()).is_err();
        return Err(io_err("rename", &e));
    }
    if let Ok(rd) = openat(
        dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        let _synced = fsync(&rd).is_ok();
    }
    Ok(())
}

fn read_mnt_id_sidecar(dir: BorrowedFd<'_>, filename: &str) -> Result<Option<OwnedMountIdentity>> {
    use std::io::Read as _;

    use rk_mount::rustix::fs::{FileType, Mode, OFlags, fstat, openat};
    use rk_mount::rustix::io::Errno;
    let fd = match openat(
        dir,
        filename,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::LOOP | Errno::NOTDIR) => return Ok(None),
        Err(e) => {
            return Err(err(
                ErrorKind::Volume,
                format!("read mount ID sidecar {filename}: {e}"),
            ));
        }
    };
    let st = fstat(&fd).map_err(|e| {
        err(
            ErrorKind::Volume,
            format!("fstat mount ID sidecar {filename}: {e}"),
        )
    })?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != kubelet_euid()
        || st.st_mode & 0o077 != 0
    {
        return Ok(None);
    }
    let mut file = std::fs::File::from(fd);
    let mut buf = [0u8; 256];
    let n = file.read(&mut buf).map_err(|e| {
        err(
            ErrorKind::Volume,
            format!("read mount ID sidecar {filename}: {e}"),
        )
    })?;
    let Some(bytes) = buf.get(..n) else {
        return Ok(None);
    };
    Ok(core::str::from_utf8(bytes)
        .ok()
        .and_then(OwnedMountIdentity::decode))
}

fn remove_mnt_id_sidecar(dir: BorrowedFd<'_>, filename: &str) -> Result<()> {
    use rk_mount::rustix::fs::{AtFlags, unlinkat};
    use rk_mount::rustix::io::Errno;
    match unlinkat(dir, filename, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(err(
            ErrorKind::Volume,
            format!("remove mount ID sidecar {filename}: {e}"),
        )),
    }
}

fn log_skipped_mount_once(path: &Path, live_legacy_id: u64, reason: &str) {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};

    static WARNED: OnceLock<Mutex<HashSet<(PathBuf, u64)>>> = OnceLock::new();
    let set = WARNED.get_or_init(|| Mutex::new(HashSet::new()));
    let should_log = set
        .lock()
        .map_or(true, |mut g| g.insert((path.to_path_buf(), live_legacy_id)));
    if should_log {
        #[allow(clippy::print_stderr)]
        {
            eprintln!(
                "rk-kubelet: skipping detach of mountpoint {} (mnt_id={live_legacy_id}): {reason}",
                path.display()
            );
        }
    }
}

/// Ownership and safety decision for detaching a path during staging teardown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DetachDecision {
    /// Not a mountpoint (same mount ID as parent and not a mount root).
    NotAMount,
    /// Live unique mount identity matches our durably recorded record (and,
    /// when required, zero descendant mounts remain) — safe to detach by fd.
    DetachOwned(u64),
    /// Active mountpoint whose live unique identity cannot be proven owned by
    /// us (missing sidecar, boot_id mismatch, recycled legacy ID, dev/ino
    /// mismatch, or kernel without `STATX_MNT_ID_UNIQUE`).
    SkipUnowned {
        live_legacy_id: u64,
        reason: &'static str,
    },
    /// Owned ancestor mount still has at least one active descendant mount in
    /// `/proc/self/mountinfo` (or mountinfo is unreadable): never lazy-detach.
    SkipForeignDescendant { live_legacy_id: u64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DescendantCheck {
    /// Recursive volume bind mount (its own cloned submounts are expected).
    Allow,
    /// Non-recursive ancestor mount: must have `Some(false)` descendants in
    /// `/proc/self/mountinfo` before detaching (`Some(true)` or `None` skips).
    RequireEmpty(Option<bool>),
}

fn decide_detach(
    parent_legacy_id: u64,
    live_legacy_id: u64,
    is_mount_root: bool,
    live_identity: Option<&OwnedMountIdentity>,
    recorded: Option<&OwnedMountIdentity>,
    descendants: DescendantCheck,
) -> DetachDecision {
    if !is_mount_root && live_legacy_id == parent_legacy_id {
        return DetachDecision::NotAMount;
    }
    let Some(live) = live_identity else {
        return DetachDecision::SkipUnowned {
            live_legacy_id,
            reason: "unique mount ID or boot_id unavailable",
        };
    };
    let Some(rec) = recorded else {
        return DetachDecision::SkipUnowned {
            live_legacy_id,
            reason: "no valid v2 ownership sidecar recorded",
        };
    };
    if !live.matches_recorded(rec) {
        return DetachDecision::SkipUnowned {
            live_legacy_id,
            reason: "mount identity mismatch (boot_id/unique_mnt_id/dev/ino)",
        };
    }
    if matches!(
        descendants,
        DescendantCheck::RequireEmpty(Some(true) | None)
    ) {
        return DetachDecision::SkipForeignDescendant { live_legacy_id };
    }
    DetachDecision::DetachOwned(live.unique_mnt_id)
}

/// Internal seam for ownership-checked mount teardown so unit tests can prove
/// recycled IDs, boot_id mismatches, foreign descendants, and unrecorded
/// mountpoints are never detached while verified owned mounts are detached
/// strictly by their validated fd.
trait TeardownMountOps {
    fn parent_legacy_id(&self) -> Result<u64>;
    fn live_legacy_id(&self) -> Result<u64>;
    fn is_mount_root(&self) -> Result<bool>;
    fn live_identity(&self) -> Result<Option<OwnedMountIdentity>>;
    fn read_recorded(&self) -> Result<Option<OwnedMountIdentity>>;
    fn require_no_descendants(&self) -> bool;
    fn has_descendants(&self) -> Option<bool>;
    fn detach_validated_mount(&mut self, expected: &OwnedMountIdentity) -> Result<()>;
    fn remove_sidecar(&mut self) -> Result<()>;
    fn log_skipped(&mut self, live_legacy_id: u64, reason: &'static str);
}

fn teardown_owned_mount_with(ops: &mut impl TeardownMountOps) -> Result<DetachDecision> {
    let live_identity = ops.live_identity()?;
    let recorded = ops.read_recorded()?;
    let descendants = if ops.require_no_descendants() {
        DescendantCheck::RequireEmpty(ops.has_descendants())
    } else {
        DescendantCheck::Allow
    };
    let decision = decide_detach(
        ops.parent_legacy_id()?,
        ops.live_legacy_id()?,
        ops.is_mount_root()?,
        live_identity.as_ref(),
        recorded.as_ref(),
        descendants,
    );
    match decision {
        DetachDecision::NotAMount => {
            ops.remove_sidecar()?;
        }
        DetachDecision::DetachOwned(_) => {
            if let Some(rec) = recorded.as_ref() {
                ops.detach_validated_mount(rec)?;
                ops.remove_sidecar()?;
            }
        }
        DetachDecision::SkipUnowned {
            live_legacy_id,
            reason,
        } => {
            ops.log_skipped(live_legacy_id, reason);
        }
        DetachDecision::SkipForeignDescendant { live_legacy_id } => {
            ops.log_skipped(
                live_legacy_id,
                "active or unverified descendant mount beneath owned ancestor",
            );
        }
    }
    Ok(decision)
}

/// Internal seam for [`PrivateDir::remove_staging_child`] proving that child
/// mount ownership is checked BEFORE touching any entries inside the child.
trait RemoveChildOps {
    fn check_child_ownership(&mut self) -> Result<DetachDecision>;
    fn empty_child_contents(&mut self) -> Result<bool>;
    fn detach_child_mount(&mut self) -> Result<DetachDecision>;
    fn unlink_child_dir(&mut self) -> Result<()>;
}

fn remove_staging_child_with(ops: &mut impl RemoveChildOps) -> Result<()> {
    // Blocker (2): prove ownership of the child BEFORE touching any contents.
    if matches!(
        ops.check_child_ownership()?,
        DetachDecision::SkipUnowned { .. }
    ) {
        return Ok(());
    }
    let kept_unowned_entry = ops.empty_child_contents()?;
    if kept_unowned_entry {
        return Ok(());
    }
    let decision = ops.detach_child_mount()?;
    if matches!(
        decision,
        DetachDecision::SkipUnowned { .. } | DetachDecision::SkipForeignDescendant { .. }
    ) {
        return Ok(());
    }
    ops.unlink_child_dir()
}

/// Detaches the **exact** mount pinned by `target_fd` via `/proc/self/fd/<fd>`
/// (never re-resolving any directory entry by name), after re-verifying its
/// unique mount identity and (when `require_no_descendants`) confirming zero
/// descendant mounts right before `umount2`.
fn detach_validated_fd(
    target_fd: BorrowedFd<'_>,
    expected: &OwnedMountIdentity,
    require_no_descendants: bool,
    shown: &Path,
) -> Result<()> {
    use std::os::fd::AsRawFd as _;

    use rk_mount::rustix::io::Errno;
    use rk_mount::rustix::mount::{UnmountFlags, unmount};
    let Some(live) = live_mount_identity(target_fd)? else {
        return Ok(());
    };
    if !live.matches_recorded(expected) {
        log_skipped_mount_once(
            shown,
            live.legacy_mnt_id,
            "mount identity changed before detach",
        );
        return Ok(());
    }
    if require_no_descendants && rk_mount::mount_has_descendants(target_fd).ok() != Some(false) {
        log_skipped_mount_once(
            shown,
            live.legacy_mnt_id,
            "descendant mount appeared before detach",
        );
        return Ok(());
    }
    let anchored = format!("/proc/self/fd/{}", target_fd.as_raw_fd());
    match unmount(&anchored, UnmountFlags::DETACH) {
        Ok(()) | Err(Errno::INVAL | Errno::NOENT) => Ok(()),
        Err(e) => Err(err(
            ErrorKind::Volume,
            format!("unmount {}: {e}", shown.display()),
        )),
    }
}

/// Internal seam for [`Mount::stage_host_path`] and
/// [`PrivateDir::ensure_private_mount`]: proves the staging directory is never
/// on a shared mount before any clone is attached beneath it.
trait StageMountOps {
    fn dir_is_shared(&mut self) -> Result<bool>;
    fn make_dir_private(&mut self) -> Result<()>;
    fn attach_clone(&mut self) -> Result<()>;
}

fn stage_with_private_root(ops: &mut impl StageMountOps) -> Result<()> {
    if ops.dir_is_shared()? {
        ops.make_dir_private()?;
    }
    ops.attach_clone()
}

struct RealStageOps<'a, F> {
    dir_fd: BorrowedFd<'a>,
    dir_path: &'a Path,
    private_dir_fd: &'a mut Option<OwnedFd>,
    root: BorrowedFd<'a>,
    name: &'a str,
    is_dir: bool,
    stage_err: &'a F,
}

impl<F: Fn(&str, &dyn core::fmt::Display) -> Error> StageMountOps for RealStageOps<'_, F> {
    fn dir_is_shared(&mut self) -> Result<bool> {
        match rk_mount::is_mount_shared(self.dir_fd) {
            Ok(shared) => Ok(shared),
            Err(rk_mount::Error::Unsupported { .. }) => Ok(true),
            Err(e) => Err((self.stage_err)("check staging propagation", &e)),
        }
    }

    fn make_dir_private(&mut self) -> Result<()> {
        use rk_mount::rustix::fs::{CWD, Mode, openat};
        let parent_path = self.dir_path.parent().ok_or_else(|| {
            (self.stage_err)("resolve staging parent", &"staging directory has no parent")
        })?;
        let dir_name = self
            .dir_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| {
                (self.stage_err)(
                    "resolve staging directory name",
                    &"non-UTF-8 staging directory",
                )
            })?;
        let parent_fd = openat(CWD, parent_path, dir_path_flags(), Mode::empty())
            .map_err(|e| (self.stage_err)("open staging parent", &e))?;
        let m = rk_mount::make_private_mount(self.dir_fd)
            .map_err(|e| (self.stage_err)("privatize staging directory", &e))?;
        let ident = match live_mount_identity(m.root()) {
            Ok(id) => id,
            Err(e) => {
                let _rolled = m.unmount().is_ok();
                return Err(e);
            }
        };
        if let Some(ident) = ident {
            let sidecar = child_mnt_id_sidecar(dir_name);
            if let Err(e) = write_mnt_id_sidecar(parent_fd.as_fd(), &sidecar, &ident) {
                let _rolled = m.unmount().is_ok();
                return Err(e);
            }
        }
        *self.private_dir_fd = Some(m.into_fd());
        Ok(())
    }

    fn attach_clone(&mut self) -> Result<()> {
        use rk_mount::rustix::fs::{AtFlags, Mode, OFlags, mkdirat, openat, unlinkat};
        let active_dir = self
            .private_dir_fd
            .as_ref()
            .map_or(self.dir_fd, AsFd::as_fd);
        let target = if self.is_dir {
            mkdirat(active_dir, self.name, Mode::from_raw_mode(0o700))
                .map_err(|e| (self.stage_err)("mkdir mount point", &e))?;
            openat(active_dir, self.name, dir_path_flags(), Mode::empty())
        } else {
            openat(
                active_dir,
                self.name,
                OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
        };
        let flags = if self.is_dir {
            AtFlags::REMOVEDIR
        } else {
            AtFlags::empty()
        };
        let attached = target
            .map_err(|e| (self.stage_err)("open mount point", &e))
            .and_then(|t| {
                rk_mount::clone_tree(self.root, true)
                    .and_then(|tree| tree.attach(&t, &rk_mount::MountAttrs::default()))
                    .map_err(|e| (self.stage_err)("bind", &e))
            });
        match attached {
            // Record the unique mount identity durably before keeping attached.
            Ok(m) => {
                let ident = match live_mount_identity(m.root()) {
                    Ok(id) => id,
                    Err(e) => {
                        let _rolled = m.unmount().is_ok();
                        let _gone = unlinkat(active_dir, self.name, flags).is_err();
                        return Err(e);
                    }
                };
                if let Some(ident) = ident {
                    let sidecar = child_mnt_id_sidecar(self.name);
                    if let Err(e) = write_mnt_id_sidecar(active_dir, &sidecar, &ident) {
                        let _rolled = m.unmount().is_ok();
                        let _gone = unlinkat(active_dir, self.name, flags).is_err();
                        return Err(e);
                    }
                }
                drop(m.into_fd());
                Ok(())
            }
            Err(e) => {
                let _gone = unlinkat(active_dir, self.name, flags).is_err();
                Err(e)
            }
        }
    }
}

/// `true` for a valid single path component (staging entry names).
#[must_use]
pub fn is_component(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && !s.contains(['/', '\0'])
}

/// `O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`: every directory of a
/// verified walk is pinned with these (a symlink fails, never followed).
fn dir_path_flags() -> rk_mount::rustix::fs::OFlags {
    use rk_mount::rustix::fs::OFlags;
    OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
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
/// `0700` and proves it is one ([`PrivateDir::open_root`]).
///
/// # Errors
/// [`ErrorKind::Volume`] if it cannot be created or is not private.
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    PrivateDir::open_root(dir, true)?.map(drop).ok_or_else(|| {
        err(
            ErrorKind::Volume,
            format!("{}: private directory vanished", dir.display()),
        )
    })
}

/// A kubelet-private directory pinned by an `O_PATH | O_DIRECTORY |
/// O_NOFOLLOW | O_CLOEXEC` descriptor whose whole walk from `/` was proven
/// ([`Self::open_root`], [`Self::child`]) **before** anything was created,
/// tightened or removed in it. Every later mutation — creating a child,
/// staging ([`Mount::stage_host_path`]), unstaging, removing — is an `*at`
/// call relative to that descriptor, so a symlink or a renamed component
/// anywhere on the path can never redirect it outside the verified
/// directory.
#[derive(Debug)]
pub struct PrivateDir {
    fd: OwnedFd,
    path: PathBuf,
}

impl AsFd for PrivateDir {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// `openat(dir, name)` as a pinned directory; a missing entry is created
/// (`mkdirat`, `0700`) when `create` (else `Ok(None)`).
fn open_child_dir(
    dir: BorrowedFd<'_>,
    name: &std::ffi::OsStr,
    create: bool,
) -> core::result::Result<Option<OwnedFd>, rk_mount::rustix::io::Errno> {
    use rk_mount::rustix::fs::{Mode, mkdirat, openat};
    use rk_mount::rustix::io::Errno;
    match openat(dir, name, dir_path_flags(), Mode::empty()) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT) if create => {
            match mkdirat(dir, name, Mode::from_raw_mode(0o700)) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(e) => return Err(e),
            }
            openat(dir, name, dir_path_flags(), Mode::empty()).map(Some)
        }
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

impl PrivateDir {
    /// Opens (creating missing components `0700` when `create`) the
    /// kubelet-private root `dir`, walking from `/` fd-relative with
    /// `O_NOFOLLOW` (a symlinked component fails). Each ancestor is proven
    /// (owned by root or the kubelet and not group/other-writable — unless
    /// sticky with a trusted next directory) **before** anything is created
    /// in it; `dir` itself must be owned by the kubelet and not
    /// group/other-writable. Only then, and only when `create`, are stray
    /// group/other read/search bits of `dir` tightened to `0700` (through
    /// the pinned descriptor); without `create` a non-`0700` `dir` is
    /// refused and nothing is ever mutated.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] naming the violated rule; `Ok(None)` when a
    /// component is missing and `create` is `false`.
    pub fn open_root(dir: &Path, create: bool) -> Result<Option<Self>> {
        use rk_mount::rustix::fs::{CWD, Mode, fstat, openat};
        const GROUP_OTHER_WRITE: u32 = 0o022;
        const STICKY: u32 = 0o1000;
        let Some(comps) = normal_components(dir) else {
            return Err(err(
                ErrorKind::Volume,
                format!("{}: not a canonical absolute path", dir.display()),
            ));
        };
        let euid = kubelet_euid();
        let trusted = |uid: u32| uid == 0 || uid == euid;
        let fail = |what: String| {
            err(
                ErrorKind::Volume,
                format!(
                    "{}: not a kubelet-private directory ({what}); nothing was created or removed in it",
                    dir.display()
                ),
            )
        };
        let mut cur = openat(CWD, "/", dir_path_flags(), Mode::empty())
            .map_err(|e| fail(format!("open /: {e}")))?;
        let mut st = fstat(&cur).map_err(|e| fail(format!("fstat /: {e}")))?;
        for (depth, c) in comps.iter().enumerate() {
            // `cur` is an ancestor: proven before anything is created in it.
            let open_to_others = st.st_mode & GROUP_OTHER_WRITE != 0;
            if !trusted(st.st_uid) || (open_to_others && st.st_mode & STICKY == 0) {
                return Err(fail(format!(
                    "ancestor directory at depth {depth} (uid {}, mode {:o}) is writable by others",
                    st.st_uid, st.st_mode
                )));
            }
            let Some(next) = open_child_dir(cur.as_fd(), c, create).map_err(|e| {
                fail(format!(
                    "component {:?} is not a symlink-free directory: {e}",
                    c
                ))
            })?
            else {
                return Ok(None);
            };
            let next_st = fstat(&next).map_err(|e| fail(format!("fstat {c:?}: {e}")))?;
            if open_to_others && !trusted(next_st.st_uid) {
                return Err(fail(format!(
                    "{c:?} (uid {}) beneath a sticky shared directory is not owned by root or the kubelet",
                    next_st.st_uid
                )));
            }
            cur = next;
            st = next_st;
        }
        if st.st_uid != euid || st.st_mode & GROUP_OTHER_WRITE != 0 {
            return Err(fail(format!(
                "owned by uid {} (kubelet uid {euid}) or group/other-writable (mode {:o})",
                st.st_uid, st.st_mode
            )));
        }
        if st.st_mode & 0o077 != 0 {
            if !create {
                return Err(fail(format!("mode {:o} is not 0700", st.st_mode & 0o7777)));
            }
            Self::tighten(&cur).map_err(|e| fail(format!("chmod 0700: {e}")))?;
        }
        Ok(Some(Self {
            fd: cur,
            path: dir.to_path_buf(),
        }))
    }

    /// `fchmod(0700)` of the pinned directory (through a readable
    /// descriptor of `"."` relative to it: no path lookup).
    fn tighten(fd: &OwnedFd) -> core::result::Result<(), rk_mount::rustix::io::Errno> {
        use rk_mount::rustix::fs::{Mode, OFlags, fchmod, openat};
        let rd = openat(
            fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        fchmod(&rd, Mode::from_raw_mode(0o700))
    }

    /// The verified path (diagnostics, and what a runtime is handed).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Opens (creating it `0700` when `create`) the private child directory
    /// `name` relative to this directory's pinned descriptor (`O_NOFOLLOW`:
    /// a planted symlink fails). It must be owned by the kubelet and carry
    /// no group/other permission bits.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] for an invalid name or a child that is a
    /// symlink / not private; `Ok(None)` if missing and not `create`.
    pub fn child(&self, name: &str, create: bool) -> Result<Option<Self>> {
        use rk_mount::rustix::fs::fstat;
        let path = self.path.join(name);
        let fail = |what: String| {
            err(
                ErrorKind::Volume,
                format!(
                    "{}: not a kubelet-private directory ({what}); nothing was created or removed in it",
                    path.display()
                ),
            )
        };
        if !is_component(name) {
            return Err(fail("not a single path component".to_owned()));
        }
        let Some(fd) = open_child_dir(self.fd.as_fd(), name.as_ref(), create)
            .map_err(|e| fail(format!("not a symlink-free directory: {e}")))?
        else {
            return Ok(None);
        };
        let st = fstat(&fd).map_err(|e| fail(format!("fstat: {e}")))?;
        if st.st_uid != kubelet_euid() || st.st_mode & 0o077 != 0 {
            return Err(fail(format!(
                "uid {}, mode {:o}",
                st.st_uid,
                st.st_mode & 0o7777
            )));
        }
        Ok(Some(Self { fd, path }))
    }

    /// Names of every entry directly beneath this directory.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] if it cannot be read.
    pub fn entries(&self) -> Result<Vec<std::ffi::CString>> {
        use rk_mount::rustix::fs::{Dir, Mode, OFlags, openat};
        let rd_err = |e: &dyn core::fmt::Display| {
            err(
                ErrorKind::Volume,
                format!("read {}: {e}", self.path.display()),
            )
        };
        // `"."` of the pinned descriptor: the verified directory itself.
        let rd = openat(
            &self.fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| rd_err(&e))?;
        let mut dir = Dir::new(rd).map_err(|e| rd_err(&e))?;
        let mut out = Vec::new();
        while let Some(ent) = dir.read() {
            let ent = ent.map_err(|e| rd_err(&e))?;
            let name = ent.file_name();
            let b = name.to_bytes();
            if b != b"." && b != b".." && !is_mnt_id_sidecar(b) {
                out.push(name.to_owned());
            }
        }
        Ok(out)
    }

    /// Detaches (only when the live mount ID matches our durably recorded
    /// sidecar) and removes (`unlinkat`) every owned entry
    /// [`Mount::stage_host_path`] published directly beneath this directory.
    /// Entries are never recursed into, unowned mountpoints are left untouched
    /// (and logged once), and a planted symlink is only unlinked (never
    /// followed).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] if an owned entry cannot be detached or removed.
    pub fn unstage_entries(&self) -> Result<()> {
        let _kept_unowned = self.unstage_entries_checked()?;
        Ok(())
    }

    fn unstage_entries_checked(&self) -> Result<bool> {
        let mut kept_unowned = false;
        for name in self.entries()? {
            if self.unstage_entry(&name)? {
                kept_unowned = true;
            }
        }
        Ok(kept_unowned)
    }

    /// Returns `Ok(true)` if `name` was an unowned mountpoint and was left
    /// intact (never detached or unlinked).
    fn unstage_entry(&self, name: &std::ffi::CStr) -> Result<bool> {
        use std::os::unix::ffi::OsStrExt as _;

        use rk_mount::rustix::fs::{AtFlags, FileType, Mode, OFlags, openat, statat};
        use rk_mount::rustix::io::Errno;
        let os = std::ffi::OsStr::from_bytes(name.to_bytes());
        let shown = self.path.join(os);
        let rm_err = |e: &dyn core::fmt::Display| {
            err(
                ErrorKind::Volume,
                format!("unstage {}: {e}", shown.display()),
            )
        };
        let st = match statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(Errno::NOENT) => return Ok(false),
            Err(e) => return Err(rm_err(&e)),
        };
        let ft = FileType::from_raw_mode(st.st_mode);
        if ft == FileType::Symlink {
            // A symlink cannot be a mountpoint; unlink only the symlink itself.
            self.unlink(name, false).map_err(|e| rm_err(&e))?;
            return Ok(false);
        }
        let sidecar = os.to_str().map(child_mnt_id_sidecar);
        let entry_fd = match openat(
            &self.fd,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(false),
            Err(e) => return Err(rm_err(&e)),
        };
        let mut ops = RealTeardownOps {
            parent_fd: self.fd.as_fd(),
            target_fd: entry_fd.as_fd(),
            shown: &shown,
            sidecar: sidecar.as_deref(),
            require_no_descendants: false,
        };
        let decision = teardown_owned_mount_with(&mut ops)?;
        drop(entry_fd);
        if matches!(
            decision,
            DetachDecision::SkipUnowned { .. } | DetachDecision::SkipForeignDescendant { .. }
        ) {
            return Ok(true);
        }
        // Re-verify `name` is not now an active replacement mount before unlinking.
        if self.name_is_mountpoint(name) {
            return Ok(true);
        }
        let is_dir = ft == FileType::Directory;
        self.unlink(name, is_dir).map_err(|e| rm_err(&e))?;
        Ok(false)
    }

    /// Returns `true` if `name` currently resolves to a distinct mountpoint
    /// beneath `self` (e.g. a replacement mount swapped in after validation).
    fn name_is_mountpoint(&self, name: &std::ffi::CStr) -> bool {
        use rk_mount::rustix::fs::{Mode, OFlags, openat};
        let Ok(fd) = openat(
            &self.fd,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return false;
        };
        rk_mount::is_mount_root(&self.fd, &fd).unwrap_or(true)
    }

    /// `unlinkat` of entry `name` (`AT_REMOVEDIR` for a directory); a
    /// missing entry is success.
    fn unlink(
        &self,
        name: &std::ffi::CStr,
        is_dir: bool,
    ) -> core::result::Result<(), rk_mount::rustix::io::Errno> {
        use rk_mount::rustix::fs::{AtFlags, unlinkat};
        use rk_mount::rustix::io::Errno;
        let flags = if is_dir {
            AtFlags::REMOVEDIR
        } else {
            AtFlags::empty()
        };
        match unlinkat(&self.fd, name, flags) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Ensures this directory lives on a non-shared mount by self-binding it
    /// onto itself, marking the attached mount `MS_PRIVATE | MS_REC`, and
    /// durably recording its unique mount identity in
    /// `<parent>/.rk-staging-mnt-id` once, idempotently.
    ///
    /// If the directory already lives on a non-shared mount (e.g. a host
    /// pre-mounted private tmpfs, or a prior call), no mount is created and no
    /// sidecar is written. Replacing `self.fd` with the attached mount
    /// descriptor ensures every subsequent child lookup and `move_mount`
    /// beneath `self` happens on the private mount (zero peers to propagate
    /// to), without ever changing propagation on a detached `OPEN_TREE_CLONE`
    /// fd (Linux >= 6.16 rejects that with `EINVAL`).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] if the shared check, self-bind privatization, or
    /// durable mount-ID sidecar write fails (rolling back the mount on error).
    pub fn ensure_private_mount(&mut self) -> Result<()> {
        use rk_mount::rustix::fs::{CWD, Mode, openat};
        let is_shared = match rk_mount::is_mount_shared(self.fd.as_fd()) {
            Ok(shared) => shared,
            Err(rk_mount::Error::Unsupported { .. }) => true,
            Err(e) => {
                return Err(err(
                    ErrorKind::Volume,
                    format!(
                        "cannot stage the pinned volume root at {}: check staging propagation: {e}",
                        self.path.display()
                    ),
                ));
            }
        };
        if !is_shared {
            return Ok(());
        }
        let parent_path = self.path.parent().ok_or_else(|| {
            err(
                ErrorKind::Volume,
                format!(
                    "cannot stage the pinned volume root at {}: staging root has no parent",
                    self.path.display()
                ),
            )
        })?;
        let parent_fd = openat(CWD, parent_path, dir_path_flags(), Mode::empty()).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!(
                    "cannot stage the pinned volume root at {}: open staging parent: {e}",
                    self.path.display()
                ),
            )
        })?;
        let attached = rk_mount::make_private_mount(self.fd.as_fd()).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!(
                    "cannot stage the pinned volume root at {}: privatize staging root: {e}",
                    self.path.display()
                ),
            )
        })?;
        let ident = match live_mount_identity(attached.root()) {
            Ok(id) => id,
            Err(e) => {
                let _rolled = attached.unmount().is_ok();
                return Err(e);
            }
        };
        if let Some(ident) = ident {
            if let Err(e) =
                write_mnt_id_sidecar(parent_fd.as_fd(), STAGING_ROOT_MNT_ID_FILE, &ident)
            {
                let _rolled = attached.unmount().is_ok();
                return Err(e);
            }
        }
        self.fd = attached.into_fd();
        Ok(())
    }

    /// Returns `Ok(true)` if `self` is either a plain directory (not a mount
    /// root relative to `parent_path`) or an owned mount whose live unique
    /// identity matches `<parent_path>/.rk-staging-mnt-id`. Returns `Ok(false)`
    /// (and logs once) if `self` is an unowned foreign mountpoint, so callers
    /// never inspect or delete entries inside a host-created mount.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] on unexpected I/O failure.
    pub fn is_owned_or_plain_dir(&self, parent_path: &Path) -> Result<bool> {
        use rk_mount::rustix::fs::{CWD, Mode, openat};
        use rk_mount::rustix::io::Errno;
        let parent = match openat(CWD, parent_path, dir_path_flags(), Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(true),
            Err(e) => {
                return Err(err(
                    ErrorKind::Volume,
                    format!("open staging parent {}: {e}", parent_path.display()),
                ));
            }
        };
        let parent_id = rk_mount::mount_id_any(&parent).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("read parent mount ID for {}: {e}", self.path.display()),
            )
        })?;
        let live_id = rk_mount::mount_id_any(&self.fd).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("read live mount ID for {}: {e}", self.path.display()),
            )
        })?;
        let is_root = rk_mount::is_mount_root(&parent, &self.fd).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("check mount root for {}: {e}", self.path.display()),
            )
        })?;
        let live_ident = live_mount_identity(self.fd.as_fd())?;
        let recorded = read_mnt_id_sidecar(parent.as_fd(), STAGING_ROOT_MNT_ID_FILE)?;
        match decide_detach(
            parent_id,
            live_id,
            is_root,
            live_ident.as_ref(),
            recorded.as_ref(),
            DescendantCheck::Allow,
        ) {
            DetachDecision::NotAMount
            | DetachDecision::DetachOwned(_)
            | DetachDecision::SkipForeignDescendant { .. } => Ok(true),
            DetachDecision::SkipUnowned {
                live_legacy_id,
                reason,
            } => {
                log_skipped_mount_once(&self.path, live_legacy_id, reason);
                Ok(false)
            }
        }
    }

    /// Lazily detaches this directory's own private mount **only** if its live
    /// unique mount identity matches `<parent_path>/.rk-staging-mnt-id` AND
    /// `/proc/self/mountinfo` confirms zero descendant mounts remain beneath
    /// it. Any host-created mountpoint or ancestor of a foreign child mount is
    /// left intact (and logged once), surviving kubelet restarts.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] if inspecting or detaching an owned mount fails.
    pub fn unmount_if_owned(&self, parent_path: &Path) -> Result<()> {
        use rk_mount::rustix::fs::{CWD, Mode, openat};
        use rk_mount::rustix::io::Errno;
        let parent = match openat(CWD, parent_path, dir_path_flags(), Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(()),
            Err(e) => {
                return Err(err(
                    ErrorKind::Volume,
                    format!("open staging parent {}: {e}", parent_path.display()),
                ));
            }
        };
        let mut ops = RealTeardownOps {
            parent_fd: parent.as_fd(),
            target_fd: self.fd.as_fd(),
            shown: &self.path,
            sidecar: Some(STAGING_ROOT_MNT_ID_FILE),
            require_no_descendants: true,
        };
        let _decision = teardown_owned_mount_with(&mut ops)?;
        Ok(())
    }

    /// Unstages ([`Self::unstage_entries`]) and removes the private child
    /// directory `name`; a missing child is success. Checks child mount
    /// ownership **before** touching any entries inside it, skips any foreign
    /// mount or ancestor of a foreign descendant mount, and detaches strictly
    /// by validated fd.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] if it is not private or cannot be emptied /
    /// removed.
    pub fn remove_staging_child(&self, name: &str) -> Result<()> {
        let Some(child) = self.child(name, false)? else {
            return Ok(());
        };
        let shown = self.path.join(name);
        let sidecar = child_mnt_id_sidecar(name);
        let mut ops = RealRemoveChildOps {
            parent: self,
            child: Some(child),
            name,
            shown: &shown,
            sidecar: &sidecar,
        };
        remove_staging_child_with(&mut ops)
    }
}

struct RealRemoveChildOps<'a> {
    parent: &'a PrivateDir,
    child: Option<PrivateDir>,
    name: &'a str,
    shown: &'a Path,
    sidecar: &'a str,
}

impl RemoveChildOps for RealRemoveChildOps<'_> {
    fn check_child_ownership(&mut self) -> Result<DetachDecision> {
        let Some(child) = self.child.as_ref() else {
            return Ok(DetachDecision::NotAMount);
        };
        let parent_id = rk_mount::mount_id_any(&self.parent.fd).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("read parent mount ID for {}: {e}", self.shown.display()),
            )
        })?;
        let live_id = rk_mount::mount_id_any(child.as_fd()).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("read live mount ID for {}: {e}", self.shown.display()),
            )
        })?;
        let is_root = rk_mount::is_mount_root(&self.parent.fd, child.as_fd()).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("check mount root for {}: {e}", self.shown.display()),
            )
        })?;
        let live_ident = live_mount_identity(child.as_fd())?;
        let recorded = read_mnt_id_sidecar(self.parent.fd.as_fd(), self.sidecar)?;
        let decision = decide_detach(
            parent_id,
            live_id,
            is_root,
            live_ident.as_ref(),
            recorded.as_ref(),
            DescendantCheck::Allow,
        );
        if let DetachDecision::SkipUnowned {
            live_legacy_id,
            reason,
        } = decision
        {
            log_skipped_mount_once(self.shown, live_legacy_id, reason);
        }
        Ok(decision)
    }

    fn empty_child_contents(&mut self) -> Result<bool> {
        let Some(child) = self.child.as_ref() else {
            return Ok(false);
        };
        child.unstage_entries_checked()
    }

    fn detach_child_mount(&mut self) -> Result<DetachDecision> {
        let Some(child) = self.child.take() else {
            return Ok(DetachDecision::NotAMount);
        };
        let mut ops = RealTeardownOps {
            parent_fd: self.parent.fd.as_fd(),
            target_fd: child.as_fd(),
            shown: self.shown,
            sidecar: Some(self.sidecar),
            require_no_descendants: true,
        };
        let decision = teardown_owned_mount_with(&mut ops)?;
        drop(child);
        Ok(decision)
    }

    fn unlink_child_dir(&mut self) -> Result<()> {
        let c = std::ffi::CString::new(self.name).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("{}: {e}", self.parent.path.display()),
            )
        })?;
        if self.parent.name_is_mountpoint(&c) {
            return Ok(());
        }
        self.parent.unlink(&c, true).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("remove {}: {e}", self.shown.display()),
            )
        })
    }
}

struct RealTeardownOps<'a> {
    parent_fd: BorrowedFd<'a>,
    target_fd: BorrowedFd<'a>,
    shown: &'a Path,
    sidecar: Option<&'a str>,
    require_no_descendants: bool,
}

impl TeardownMountOps for RealTeardownOps<'_> {
    fn parent_legacy_id(&self) -> Result<u64> {
        rk_mount::mount_id_any(self.parent_fd).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("read parent mount ID for {}: {e}", self.shown.display()),
            )
        })
    }

    fn live_legacy_id(&self) -> Result<u64> {
        rk_mount::mount_id_any(self.target_fd).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("read live mount ID for {}: {e}", self.shown.display()),
            )
        })
    }

    fn is_mount_root(&self) -> Result<bool> {
        rk_mount::is_mount_root(self.parent_fd, self.target_fd).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("check mount root for {}: {e}", self.shown.display()),
            )
        })
    }

    fn live_identity(&self) -> Result<Option<OwnedMountIdentity>> {
        live_mount_identity(self.target_fd)
    }

    fn read_recorded(&self) -> Result<Option<OwnedMountIdentity>> {
        match self.sidecar {
            Some(name) => read_mnt_id_sidecar(self.parent_fd, name),
            None => Ok(None),
        }
    }

    fn require_no_descendants(&self) -> bool {
        self.require_no_descendants
    }

    fn has_descendants(&self) -> Option<bool> {
        rk_mount::mount_has_descendants(self.target_fd).ok()
    }

    fn detach_validated_mount(&mut self, expected: &OwnedMountIdentity) -> Result<()> {
        detach_validated_fd(
            self.target_fd,
            expected,
            self.require_no_descendants,
            self.shown,
        )
    }

    fn remove_sidecar(&mut self) -> Result<()> {
        match self.sidecar {
            Some(name) => remove_mnt_id_sidecar(self.parent_fd, name),
            None => Ok(()),
        }
    }

    fn log_skipped(&mut self, live_legacy_id: u64, reason: &'static str) {
        log_skipped_mount_once(self.shown, live_legacy_id, reason);
    }
}

/// Effective seccomp profile resolved from container + pod `securityContext`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum SeccompProfile {
    /// No seccomp confinement (`Unconfined` or unset).
    #[default]
    Unconfined,
    /// Runtime's default seccomp profile (`RuntimeDefault`).
    RuntimeDefault,
    /// Node-local seccomp profile path (`Localhost`).
    Localhost(String),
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
    /// Effective seccomp profile (container-or-pod-inherited).
    pub seccomp_profile: SeccompProfile,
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
    /// Cgroup v1-scale CPU shares (`2..=262144`, `0` = unset), mapped to cgroup v2 `cpu.weight`.
    pub cpu_shares: u64,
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
    /// Registry the credential is for, as a URL whose host is its
    /// `host[:port]` (`https://ghcr.io`; empty = the image's registry).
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

impl RegistryAuth {
    /// Every secret value this credential could leak through a runtime's
    /// error text: `password`, `auth`, `identity_token`, `registry_token`
    /// and the base64 `username:password` pair (Docker `auth` /
    /// `Authorization: Basic`), longest first.
    #[must_use]
    pub fn secrets(&self) -> Vec<String> {
        let mut v: Vec<String> = [
            &self.password,
            &self.auth,
            &self.identity_token,
            &self.registry_token,
        ]
        .into_iter()
        .filter(|s| !s.is_empty())
        .cloned()
        .collect();
        if !self.password.is_empty() {
            let pair = format!("{}:{}", self.username, self.password);
            let b64 = base64_std(pair.as_bytes());
            v.push(b64.trim_end_matches('=').to_owned());
            v.push(b64);
        }
        v.sort_by_key(|s| core::cmp::Reverse(s.len()));
        v.dedup();
        v
    }
}

/// Standard (padded) base64 of `data`.
fn base64_std(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let sym = |i: u32| {
        let at = usize::try_from(i & 63).unwrap_or_default();
        char::from(ALPHABET.get(at).copied().unwrap_or(b'='))
    };
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let n = (b(0) << 16) | (b(1) << 8) | b(2);
        out.push(sym(n >> 18));
        out.push(sym(n >> 12));
        out.push(if chunk.len() > 1 { sym(n >> 6) } else { '=' });
        out.push(if chunk.len() > 2 { sym(n) } else { '=' });
    }
    out
}

/// Replacement text of scrubbed credential material.
pub const REDACTED: &str = "<redacted>";

/// `msg` with every credential secret scrubbed: each value of `auth`
/// ([`RegistryAuth::secrets`]) and any `Basic` / `Bearer` authorization
/// token, whatever credential it carries. Runtime pull errors (CRI
/// `PullImage` status messages) pass through this before they reach a pod
/// Event, a container's `waiting` message or a log line.
#[must_use]
pub fn redact_credentials(msg: &str, auth: Option<&RegistryAuth>) -> String {
    let mut out = msg.to_owned();
    if let Some(a) = auth {
        for secret in a.secrets() {
            if out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), REDACTED);
            }
        }
    }
    redact_auth_schemes(&out)
}

/// Replaces the token after every (case-insensitive) `basic ` / `bearer `
/// with [`REDACTED`].
fn redact_auth_schemes(msg: &str) -> String {
    let token_char = |c: char| c.is_ascii_alphanumeric() || "+/=._~-".contains(c);
    let lower = msg.to_ascii_lowercase();
    let mut out = String::with_capacity(msg.len());
    let mut pos = 0;
    while pos < msg.len() {
        let next = ["basic ", "bearer "]
            .iter()
            .filter_map(|k| lower.get(pos..)?.find(k).map(|i| (pos + i, k.len())))
            .min();
        let Some((at, klen)) = next else {
            break;
        };
        let tok_start = at + klen;
        let rest = msg.get(tok_start..).unwrap_or_default();
        let tok_len = rest.find(|c: char| !token_char(c)).unwrap_or(rest.len());
        out.push_str(msg.get(pos..tok_start).unwrap_or_default());
        if tok_len > 0 {
            out.push_str(REDACTED);
        }
        pos = tok_start + tok_len;
    }
    out.push_str(msg.get(pos..).unwrap_or_default());
    out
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
    /// `stdin`: keep container stdin open for attach sessions.
    pub stdin: bool,
    /// `stdinOnce`: close container stdin after the first attach session disconnects.
    pub stdin_once: bool,
    /// `tty`.
    pub tty: bool,
    /// Ephemeral container with `targetContainerName`: the id of the
    /// running container whose **process namespace** this one joins
    /// (upstream `NamespaceMode_TARGET`). `None` = its own / the pod's.
    pub pid_target: Option<String>,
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
    ///
    /// "Already exists" includes a sandbox for the same pod UID created by
    /// someone else in between — possibly with a DIFFERENT runtime handler
    /// than `cfg.runtime_handler` (or with unknown `None` provenance). Success
    /// therefore proves nothing about the handler: callers re-observe the
    /// sandbox ([`Self::list_sandboxes`], [`SandboxInfo::runtime_handler`]) and
    /// refuse a provenance mismatch before attaching networking or starting
    /// containers.
    fn create_sandbox(&self, cfg: &SandboxConfig) -> impl Future<Output = Result<()>> + Send;
    /// Verifies — without creating or touching anything — that this runtime
    /// can honour every isolation requirement of `cfg`, i.e. that
    /// [`Self::create_sandbox`] would not refuse it for its isolation.
    ///
    /// The kubelet calls this before **adopting** an existing sandbox (e.g.
    /// after a kubelet upgrade), so a sandbox established without a
    /// required isolation (a `hostUsers: false` Pod in the host user
    /// namespace) is torn down instead of having containers (re)started
    /// in it. Default: fail closed on `hostUsers: false`
    /// ([`SandboxConfig::user_namespace_required`] / [`SandboxConfig::user_namespace`]);
    /// runtimes that do establish user namespaces override it.
    ///
    /// # Errors
    /// [`ErrorKind::Config`] when a required isolation is unsupported.
    fn check_sandbox(&self, cfg: &SandboxConfig) -> Result<()> {
        if cfg.user_namespace_required || cfg.user_namespace.is_some() {
            return Err(err(
                ErrorKind::Config,
                "hostUsers: false requires user-namespace isolation, which this runtime \
                 cannot establish; refusing to run the pod in the host user namespace",
            ));
        }
        Ok(())
    }
    /// Stops the sandbox after every container exited (`grace` bounds stragglers).
    fn stop_sandbox(
        &self,
        pod_uid: &str,
        grace: Duration,
    ) -> impl Future<Output = Result<()>> + Send;
    /// Removes the sandbox and every container of the pod (`NotFound` is success).
    fn remove_sandbox(&self, pod_uid: &str) -> impl Future<Output = Result<()>> + Send;
    /// Releases the writable container filesystems (overlay rootfs mounts
    /// and their upper layers) of every **exited** container of a completed
    /// pod whose stopped sandbox, exited container records and log files are
    /// retained until pod deletion: the records and logs stay readable
    /// (`kubectl logs`, `previous=true`, `PodStatus`) while no mount or
    /// writable-layer disk usage outlives completion. Idempotent;
    /// [`Self::remove_sandbox`] releases whatever is left. Default: nothing
    /// to release.
    fn release_container_filesystems(
        &self,
        _pod_uid: &str,
    ) -> impl Future<Output = Result<()>> + Send {
        core::future::ready(Ok(()))
    }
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
    /// `true` when an observed `sandbox` (including its owning backend when
    /// routed across multiple runtimes) satisfies `requested` (`""` = default
    /// handler).
    ///
    /// Default: `Some(recorded)` delegates to [`Self::runtime_handler_matches`];
    /// `None` (legacy sandbox without recorded handler provenance) is accepted
    /// only when `requested` is empty (`""`). Multi-backend routers override
    /// this so an alternate runtime's legacy sandbox is never accepted for `""`.
    fn sandbox_matches_handler(&self, sandbox: &SandboxInfo, requested: &str) -> bool {
        match sandbox.runtime_handler.as_deref() {
            None => requested.is_empty(),
            Some(recorded) => self.runtime_handler_matches(recorded, requested),
        }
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
    /// `true` if [`Self::update_container_resources`] is implemented: the
    /// kubelet then reports `containerStatuses[].resources` and admits
    /// in-place resizes; otherwise every resize is `Infeasible`.
    fn supports_resource_update(&self) -> bool {
        false
    }
    /// CRI `UpdateContainerResources`: rewrites the cgroup limits of a
    /// **running** container without restarting it. Must be idempotent, must
    /// only touch that container's own cgroup, and must fail (leaving the
    /// previous limits) rather than set a memory limit below current usage.
    fn update_container_resources(
        &self,
        id: &str,
        limits: &ResourceLimits,
    ) -> impl Future<Output = Result<()>> + Send {
        let _ = (id, limits);
        core::future::ready(Err(err(
            ErrorKind::Runtime,
            "runtime does not support in-place resource updates",
        )))
    }
    /// Rewrites the parent cgroup limits (`pod-<uid>`) of a pod sandbox for
    /// pod-level `spec.resources` (KEP-2837 / KEP-1287).
    fn update_pod_resources(
        &self,
        pod_uid: &str,
        limits: &ResourceLimits,
    ) -> impl Future<Output = Result<()>> + Send {
        let _ = (pod_uid, limits);
        core::future::ready(Ok(()))
    }
    /// `true` if a pod can run in its own user namespace
    /// ([`SandboxConfig::user_ns`]). When `false` the kubelet fails a
    /// `hostUsers: false` pod closed instead of running it on host IDs.
    fn supports_user_namespaces(&self) -> bool {
        false
    }
    /// `true` if `runtime_handler` (`""` = default handler) is configured and
    /// supported by this runtime. Default: only the default handler (`""`).
    fn supports_runtime_handler(&self, runtime_handler: &str) -> bool {
        runtime_handler.is_empty()
    }
    /// `true` if `runtime_handler` (`""` = default handler) supports running a
    /// pod in its own user namespace (`hostUsers: false`). Default: delegates to
    /// [`Self::supports_user_namespaces`] for the default handler only.
    fn supports_user_namespaces_for_handler(&self, runtime_handler: &str) -> bool {
        runtime_handler.is_empty() && self.supports_user_namespaces()
    }
    /// `true` if this runtime can enforce `profile` on containers.
    /// Default: only [`SeccompProfile::Unconfined`].
    fn supports_seccomp_profile(&self, profile: &SeccompProfile) -> bool {
        matches!(profile, SeccompProfile::Unconfined)
    }
    /// `true` if [`ContainerConfig::pid_target`] is honoured.
    fn supports_pid_target(&self) -> bool {
        false
    }
    /// Reclaims runtime-side rootfs cache artifacts (e.g. ComposeFS EROFS images
    /// and blobs) no longer referenced by any live container. Default: no-op.
    fn reclaim_rootfs_cache(&self) -> impl Future<Output = Result<usize>> + Send {
        core::future::ready(Ok(0))
    }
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
    /// `true` when `pod_uid`'s sandbox runs in the **host** network
    /// namespace (`spec.hostNetwork`), as recorded by its backend in on-host
    /// state that survives a kubelet restart AND the runtime's death.
    ///
    /// Astra R1 BLOCKER #2: the orphan sweep and the owned-runtime shutdown
    /// teardown (online or offline) have no Pod object to consult; they skip
    /// CNI `DEL` for such a sandbox (upstream never calls CNI for a
    /// hostNetwork pod — with no attachment record a `DEL` would run the
    /// node's default plugin chain). `Ok(false)` when nothing records it:
    /// the caller runs `DEL` as for any pod network. Never contacts the
    /// runtime (the offline teardown uses it). Default: `Ok(false)`.
    fn sandbox_host_network(&self, _pod_uid: &str) -> impl Future<Output = Result<bool>> + Send {
        core::future::ready(Ok(false))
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
    /// Reclaims cached images not referenced in `in_use` (image refs or image
    /// IDs of active pods/containers). Returns the number of images removed.
    /// Default: no-op (`Ok(0)`).
    fn reclaim_unused(
        &self,
        in_use: &std::collections::HashSet<String>,
    ) -> impl Future<Output = Result<usize>> + Send {
        let _ = in_use;
        core::future::ready(Ok(0))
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
        let parent = PrivateDir::open_root(&base.join("stage"), false)
            .expect("private")
            .expect("present");
        parent.remove_staging_child("a").expect("empty dir removed");
        assert!(!stage.exists());
        parent
            .remove_staging_child("a")
            .expect("missing is success");
        let _cleanup = std::fs::remove_dir_all(&base).is_err();
    }

    /// Astra R3 P1-7: staging setup and cleanup are anchored at verified
    /// directory descriptors — a symlink anywhere in a pre-existing staging
    /// hierarchy (root, pod or container level) or a group/other-writable
    /// ancestor is refused before any `mkdir` / `chmod` / `unlink`, and no
    /// entry outside the verified directory is ever removed or changed.
    #[test]
    fn staging_dirs_refuse_symlinks_and_mutable_ancestors_before_mutating() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let mode = |p: &Path| {
            std::fs::symlink_metadata(p)
                .expect("stat")
                .permissions()
                .mode()
                & 0o7777
        };
        let base = std::fs::canonicalize(std::env::temp_dir())
            .expect("tmp")
            .join(format!("rk-kubelet-stage-sym-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&base).is_err();
        std::fs::create_dir_all(&base).expect("mkdir");
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        // A victim directory outside the staging hierarchy, with entries
        // that a path-based cleanup following a symlink would delete.
        let victim = base.join("victim");
        std::fs::create_dir_all(victim.join("c1/0")).expect("victim");
        std::fs::write(victim.join("c1/keep"), b"x").expect("victim file");
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let intact = |why: &str| {
            assert!(victim.join("c1/0").is_dir(), "{why}: victim entry kept");
            assert!(victim.join("c1/keep").is_file(), "{why}: victim file kept");
            assert_eq!(mode(&victim), 0o755, "{why}: victim never chmodded");
        };

        // 1. The staging root itself is a symlink to the victim.
        let root_link = base.join("root-link");
        symlink(&victim, &root_link).expect("symlink");
        assert_eq!(
            PrivateDir::open_root(&root_link, true)
                .expect_err("symlinked root")
                .kind(),
            ErrorKind::Volume
        );
        assert!(PrivateDir::open_root(&root_link, false).is_err());
        assert!(ensure_private_dir(&root_link).is_err());
        intact("symlinked root");

        // 2. A symlinked ancestor of the staging root.
        let anc_link = base.join("anc-link");
        symlink(&base, &anc_link).expect("symlink");
        assert!(PrivateDir::open_root(&anc_link.join("victim"), true).is_err());
        intact("symlinked ancestor");

        // 3. A pod-level symlink inside a genuine private root.
        let root = base.join("staging");
        let pr = PrivateDir::open_root(&root, true)
            .expect("private root")
            .expect("created");
        assert_eq!(mode(&root), 0o700);
        symlink(&victim, root.join("pod")).expect("symlink");
        assert!(pr.child("pod", false).is_err(), "symlinked pod dir");
        assert!(pr.child("pod", true).is_err(), "never replaced or followed");
        assert!(pr.remove_staging_child("pod").is_err());
        intact("symlinked pod dir");

        // 4. A container-level symlink inside a genuine pod directory.
        let pod = pr.child("pod2", true).expect("pod").expect("created");
        symlink(victim.join("c1"), root.join("pod2/c1")).expect("symlink");
        assert!(pod.remove_staging_child("c1").is_err());
        intact("symlinked container dir");
        // Unstaging the pod directory's entries only unlinks the planted
        // symlink itself (never its target).
        pod.unstage_entries().expect("unlinks the link");
        assert!(std::fs::symlink_metadata(root.join("pod2/c1")).is_err());
        intact("unlinked symlink entry");

        // 5. A group/other-writable (non-sticky) ancestor: refused before
        // anything is created beneath it.
        let open = base.join("open");
        std::fs::create_dir_all(&open).expect("mkdir");
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).expect("chmod");
        assert!(PrivateDir::open_root(&open.join("staging"), true).is_err());
        assert!(!open.join("staging").exists(), "nothing created");
        assert_eq!(mode(&open), 0o777, "never chmodded");

        // 6. A non-private existing root is refused (never tightened)
        // without `create`.
        let loose = base.join("loose");
        std::fs::create_dir_all(&loose).expect("mkdir");
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o750)).expect("chmod");
        assert!(PrivateDir::open_root(&loose, false).is_err());
        assert_eq!(mode(&loose), 0o750, "cleanup never mutates");
        let _cleanup = std::fs::remove_dir_all(&base).is_err();
    }

    /// Astra R3 P2-3: credential material is scrubbed from runtime error
    /// text — the known secret values, the base64 `user:pass` pair and any
    /// `Basic` / `Bearer` token.
    #[test]
    fn pull_errors_are_scrubbed_of_credentials() {
        assert_eq!(base64_std(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64_std(b"a"), "YQ==");
        assert_eq!(base64_std(b"ab"), "YWI=");
        let auth = RegistryAuth {
            username: "user".to_owned(),
            password: "pass".to_owned(),
            auth: "QUxMOlNFQ1JFVA==".to_owned(),
            identity_token: "id-tok-123".to_owned(),
            registry_token: "reg.tok.456".to_owned(),
            ..RegistryAuth::default()
        };
        let msg = "pull failed: password pass, auth QUxMOlNFQ1JFVA==, identity id-tok-123, \
                   token reg.tok.456, header Authorization: Basic dXNlcjpwYXNz; \
                   www-authenticate: Bearer other.jwt.value done";
        let out = redact_credentials(msg, Some(&auth));
        for secret in [
            "pass,",
            "QUxMOlNFQ1JFVA",
            "id-tok-123",
            "reg.tok.456",
            "dXNlcjpwYXNz",
            "other.jwt.value",
        ] {
            assert!(!out.contains(secret), "{secret} leaked: {out}");
        }
        assert!(out.starts_with("pull failed: "), "{out}");
        assert!(out.ends_with(" done"), "{out}");
        assert!(out.contains(REDACTED));
        // Without a credential only authorization tokens are scrubbed.
        assert_eq!(
            redact_credentials("BEARER abc.def x", None),
            "BEARER <redacted> x"
        );
        assert_eq!(
            redact_credentials("no secrets here", None),
            "no secrets here"
        );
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

    /// Astra R4 Blocker (pure unit seam test): staging beneath a shared mount
    /// makes the staging root its own private mount BEFORE attaching the clone,
    /// is idempotent once private, and fails closed without attaching if
    /// privatization fails.
    #[test]
    fn staging_root_is_made_private_once_before_attach() {
        #[derive(Debug, Eq, PartialEq)]
        enum Op {
            CheckShared(bool),
            MakePrivateMount,
            AttachClone,
        }
        struct MockStage {
            shared: bool,
            fail_privatize: bool,
            log: Vec<Op>,
        }
        impl StageMountOps for MockStage {
            fn dir_is_shared(&mut self) -> Result<bool> {
                self.log.push(Op::CheckShared(self.shared));
                Ok(self.shared)
            }

            fn make_dir_private(&mut self) -> Result<()> {
                self.log.push(Op::MakePrivateMount);
                if self.fail_privatize {
                    return Err(err(ErrorKind::Volume, "privatize failed"));
                }
                self.shared = false;
                Ok(())
            }

            fn attach_clone(&mut self) -> Result<()> {
                self.log.push(Op::AttachClone);
                Ok(())
            }
        }

        // First attach under a shared parent: privatize staging root, then attach.
        let mut ops = MockStage {
            shared: true,
            fail_privatize: false,
            log: Vec::new(),
        };
        stage_with_private_root(&mut ops).expect("first stage succeeds");
        assert_eq!(
            ops.log,
            vec![Op::CheckShared(true), Op::MakePrivateMount, Op::AttachClone]
        );

        // Second attach (now private): idempotent — no redundant self-bind.
        ops.log.clear();
        stage_with_private_root(&mut ops).expect("second stage succeeds");
        assert_eq!(ops.log, vec![Op::CheckShared(false), Op::AttachClone]);

        // Privatization failure fails closed: attach is never attempted.
        let mut failing = MockStage {
            shared: true,
            fail_privatize: true,
            log: Vec::new(),
        };
        assert!(stage_with_private_root(&mut failing).is_err());
        assert_eq!(
            failing.log,
            vec![Op::CheckShared(true), Op::MakePrivateMount]
        );
    }

    /// Astra R4 Blocker (kernel test): staging a shared hostPath beneath a
    /// **shared** parent (`base`, peered with `peer`) makes the staging root a
    /// private mount once (idempotently) BEFORE `move_mount`, so `peer` never
    /// receives the staged mount or any host submount beneath `shared_src`.
    /// Fails (never skips) under `RK_REQUIRE_USERNS=1`.
    #[test]
    fn stage_host_path_under_shared_parent_never_propagates_to_peer() {
        use std::process::{Command, Stdio};
        const INNER: &str = "RK_KUBELET_STAGE_SHARED_PARENT_INNER";
        const NAME: &str =
            "runtime::tests::stage_host_path_under_shared_parent_never_propagates_to_peer";
        if std::env::var_os(INNER).is_some() {
            stage_shared_parent_inner();
            return;
        }
        let flag = if rk_mount::rustix::process::geteuid().is_root()
            && Command::new("unshare")
                .args(["-m", "true"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        {
            Some("-m")
        } else if Command::new("unshare")
            .args(["-Urm", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            Some("-Urm")
        } else {
            None
        };
        let Some(flag) = flag else {
            let require = std::env::var_os("RK_REQUIRE_USERNS").is_some()
                || std::env::var_os("RK_REQUIRE_PRIVILEGED").is_some();
            assert!(
                !require,
                "{NAME}: RK_REQUIRE_USERNS/RK_REQUIRE_PRIVILEGED is set but neither `unshare -m` (root) nor `unshare -Urm` is permitted"
            );
            #[allow(clippy::print_stderr)]
            {
                eprintln!("SKIP {NAME}: neither root nor `unshare -Urm` is permitted here");
            }
            return;
        };
        let out = Command::new("unshare")
            .args([flag, "--"])
            .arg(std::env::current_exe().expect("current_exe"))
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(INNER, "1")
            .stdin(Stdio::null())
            .output()
            .expect("spawn unshare");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success() && text.contains("1 passed"),
            "inner run of {NAME} failed ({}):\n{text}",
            out.status
        );
    }

    fn stage_shared_parent_inner() {
        use std::os::unix::fs::PermissionsExt as _;

        use rk_mount::rustix::fs::{Mode, OFlags};
        use rk_mount::rustix::mount::{MountFlags, MountPropagationFlags, UnmountFlags};
        use rk_mount::{MountAttrs, Propagation, TmpfsOptions, clone_tree, mount_tmpfs};

        let root_dir =
            std::env::temp_dir().join(format!("rk-kubelet-stage-shared-{}", std::process::id()));
        std::fs::create_dir_all(&root_dir).expect("mkdir");
        rk_mount::rustix::mount::mount("tmpfs", &root_dir, "tmpfs", MountFlags::empty(), None)
            .expect("mount private tmpfs");
        rk_mount::rustix::mount::mount_change(
            &root_dir,
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )
        .expect("make tmpfs private");
        std::fs::set_permissions(&root_dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");

        for d in ["shared_src", "base", "peer"] {
            std::fs::create_dir(root_dir.join(d)).expect("mkdir");
        }
        let shared_opts = TmpfsOptions {
            size_bytes: Some(1 << 20),
            mode: 0o755,
            attrs: MountAttrs::hardened().with_propagation(Propagation::RShared),
            ..TmpfsOptions::default()
        };
        let open_dir = |p: &Path| {
            rk_mount::rustix::fs::open(p, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())
                .expect("open")
        };
        let shared_src = mount_tmpfs(open_dir(&root_dir.join("shared_src")), &shared_opts)
            .expect("mount shared_src")
            .mount;
        std::fs::create_dir(root_dir.join("shared_src/sub")).expect("mkdir sub");
        let base = mount_tmpfs(open_dir(&root_dir.join("base")), &shared_opts)
            .expect("mount base")
            .mount;
        let peer = clone_tree(base.root(), false)
            .expect("clone base")
            .attach(
                open_dir(&root_dir.join("peer")),
                &MountAttrs::hardened().with_propagation(Propagation::RShared),
            )
            .expect("attach peer");

        let staging_path = root_dir.join("base/staging");
        let mut staging = PrivateDir::open_root(&staging_path, true)
            .expect("open staging")
            .expect("staging dir");
        assert!(rk_mount::is_mount_shared(&staging).expect("shared check"));
        staging.ensure_private_mount().expect("privatize staging");
        assert!(!rk_mount::is_mount_shared(&staging).expect("private check"));
        let mnt_id_before = rk_mount::mount_id(&staging).expect("mount_id");
        staging.ensure_private_mount().expect("idempotent");
        assert_eq!(rk_mount::mount_id(&staging).expect("id"), mnt_id_before);

        let m = Mount {
            host_path: root_dir.join("shared_src"),
            root: Some(VolumeHandle::new(open_dir(&root_dir.join("shared_src")))),
            sub_path: String::new(),
            container_path: "/mnt/shared".to_owned(),
            read_only: false,
            atomic_writer: false,
            kubelet_managed: false,
            create_missing_sub_path: false,
            is_host_path: true,
        };
        assert_eq!(
            m.stage_host_path(&staging, "0").expect("stage_host_path"),
            staging_path.join("0")
        );

        let host_sub = mount_tmpfs(
            open_dir(&root_dir.join("shared_src/sub")),
            &TmpfsOptions {
                size_bytes: Some(1 << 20),
                ..TmpfsOptions::default()
            },
        )
        .expect("mount host sub")
        .mount;
        std::fs::write(root_dir.join("shared_src/sub/host_only"), b"secret").expect("write");

        let mi = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
        let peer_entry = root_dir.join("peer/staging/0");
        let peer_entry_str = peer_entry.to_string_lossy();
        assert!(
            !mi.lines()
                .any(|l| l.split(' ').nth(4) == Some(peer_entry_str.as_ref())),
            "staged mount leaked onto peer mount {peer_entry_str}:\n{mi}"
        );
        assert!(!root_dir.join("base/staging/0/sub/host_only").exists());
        assert!(!root_dir.join("peer/staging/0/sub/host_only").exists());

        staging.unstage_entries().expect("unstage entries");
        staging
            .unmount_if_owned(&root_dir.join("base"))
            .expect("unmount owned staging root");
        assert!(
            !root_dir
                .join("base")
                .join(STAGING_ROOT_MNT_ID_FILE)
                .exists(),
            "sidecar removed after owned detach"
        );
        drop(staging);
        let _detached =
            rk_mount::rustix::mount::unmount(root_dir.join("peer/staging"), UnmountFlags::DETACH)
                .is_ok();
        host_sub.unmount().expect("unmount host_sub");
        peer.unmount().expect("unmount peer");
        base.unmount().expect("unmount base");
        shared_src.unmount().expect("unmount shared_src");
        rk_mount::rustix::mount::unmount(&root_dir, UnmountFlags::DETACH)
            .expect("unmount root tmpfs");
        let _rm = std::fs::remove_dir_all(&root_dir).is_ok();
    }

    #[derive(Debug, Eq, PartialEq)]
    enum MockTeardownOp {
        DetachByValidatedFd(u64),
        RemoveSidecar,
        LogSkipped(u64),
    }

    struct MockTeardownOps {
        parent_legacy_id: u64,
        live_legacy_id: u64,
        mount_root: bool,
        live_identity: Option<OwnedMountIdentity>,
        recorded: Option<OwnedMountIdentity>,
        require_no_descendants: bool,
        has_descendants: Option<bool>,
        log: Vec<MockTeardownOp>,
    }

    impl TeardownMountOps for MockTeardownOps {
        fn parent_legacy_id(&self) -> Result<u64> {
            Ok(self.parent_legacy_id)
        }
        fn live_legacy_id(&self) -> Result<u64> {
            Ok(self.live_legacy_id)
        }
        fn is_mount_root(&self) -> Result<bool> {
            Ok(self.mount_root)
        }
        fn live_identity(&self) -> Result<Option<OwnedMountIdentity>> {
            Ok(self.live_identity.clone())
        }
        fn read_recorded(&self) -> Result<Option<OwnedMountIdentity>> {
            Ok(self.recorded.clone())
        }
        fn require_no_descendants(&self) -> bool {
            self.require_no_descendants
        }
        fn has_descendants(&self) -> Option<bool> {
            self.has_descendants
        }
        fn detach_validated_mount(&mut self, expected: &OwnedMountIdentity) -> Result<()> {
            self.log
                .push(MockTeardownOp::DetachByValidatedFd(expected.unique_mnt_id));
            Ok(())
        }
        fn remove_sidecar(&mut self) -> Result<()> {
            self.log.push(MockTeardownOp::RemoveSidecar);
            Ok(())
        }
        fn log_skipped(&mut self, live_legacy_id: u64, _reason: &'static str) {
            self.log.push(MockTeardownOp::LogSkipped(live_legacy_id));
        }
    }

    fn sample_ident(
        boot: &str,
        unique: u64,
        legacy: u64,
        dev: u64,
        ino: u64,
    ) -> OwnedMountIdentity {
        OwnedMountIdentity {
            boot_id: boot.to_owned(),
            unique_mnt_id: unique,
            legacy_mnt_id: legacy,
            root_dev: dev,
            root_ino: ino,
        }
    }

    /// Astra R6 Blockers (1) & (3) pure unit seam test:
    /// - Rejects recycled legacy IDs (same legacy ID, different unique ID),
    ///   `boot_id` mismatch across reboot, `(dev, ino)` mismatch, missing
    ///   `STATX_MNT_ID_UNIQUE`, and legacy v1 single-integer sidecars.
    /// - Refuses to detach an owned ancestor when any descendant mount exists
    ///   (or mountinfo is unreadable).
    /// - Detaches ONLY when the full unique identity matches and zero
    ///   descendants remain, and persists owner-only `0600` v2 sidecars.
    #[test]
    fn teardown_detaches_only_recorded_owned_mount_ids() {
        let orig = sample_ident("boot-1", 1001, 77, 9, 1);

        // 1a. Blocker (1): SAME legacy ID 77, DIFFERENT unique ID 1002 (recycled!).
        let mut recycled = MockTeardownOps {
            parent_legacy_id: 10,
            live_legacy_id: 77,
            mount_root: true,
            live_identity: Some(sample_ident("boot-1", 1002, 77, 9, 1)),
            recorded: Some(orig.clone()),
            require_no_descendants: true,
            has_descendants: Some(false),
            log: Vec::new(),
        };
        assert!(matches!(
            teardown_owned_mount_with(&mut recycled).expect("recycled skipped"),
            DetachDecision::SkipUnowned {
                live_legacy_id: 77,
                ..
            }
        ));
        assert_eq!(recycled.log, vec![MockTeardownOp::LogSkipped(77)]);

        // 1b. Blocker (1): SAME legacy+unique ID, DIFFERENT boot_id across reboot.
        let mut rebooted = MockTeardownOps {
            parent_legacy_id: 10,
            live_legacy_id: 77,
            mount_root: true,
            live_identity: Some(sample_ident("boot-2", 1001, 77, 9, 1)),
            recorded: Some(orig.clone()),
            require_no_descendants: true,
            has_descendants: Some(false),
            log: Vec::new(),
        };
        assert!(matches!(
            teardown_owned_mount_with(&mut rebooted).expect("boot mismatch skipped"),
            DetachDecision::SkipUnowned {
                live_legacy_id: 77,
                ..
            }
        ));
        assert_eq!(rebooted.log, vec![MockTeardownOp::LogSkipped(77)]);

        // 1c. Blocker (1): missing STATX_MNT_ID_UNIQUE -> NEVER detach.
        let mut no_unique = MockTeardownOps {
            parent_legacy_id: 10,
            live_legacy_id: 77,
            mount_root: true,
            live_identity: None,
            recorded: Some(orig.clone()),
            require_no_descendants: true,
            has_descendants: Some(false),
            log: Vec::new(),
        };
        assert!(matches!(
            teardown_owned_mount_with(&mut no_unique).expect("missing unique skipped"),
            DetachDecision::SkipUnowned {
                live_legacy_id: 77,
                ..
            }
        ));
        assert_eq!(no_unique.log, vec![MockTeardownOp::LogSkipped(77)]);

        // 3. Blocker (3): owned ancestor with foreign descendant -> NEVER detach.
        let mut with_child = MockTeardownOps {
            parent_legacy_id: 10,
            live_legacy_id: 77,
            mount_root: true,
            live_identity: Some(orig.clone()),
            recorded: Some(orig.clone()),
            require_no_descendants: true,
            has_descendants: Some(true),
            log: Vec::new(),
        };
        assert_eq!(
            teardown_owned_mount_with(&mut with_child).expect("foreign child skipped"),
            DetachDecision::SkipForeignDescendant { live_legacy_id: 77 }
        );
        assert_eq!(with_child.log, vec![MockTeardownOp::LogSkipped(77)]);

        // Positive: full identity matches AND zero descendants -> detach by fd.
        let mut owned = MockTeardownOps {
            parent_legacy_id: 10,
            live_legacy_id: 77,
            mount_root: true,
            live_identity: Some(orig.clone()),
            recorded: Some(orig.clone()),
            require_no_descendants: true,
            has_descendants: Some(false),
            log: Vec::new(),
        };
        assert_eq!(
            teardown_owned_mount_with(&mut owned).expect("detach owned"),
            DetachDecision::DetachOwned(1001)
        );
        assert_eq!(
            owned.log,
            vec![
                MockTeardownOp::DetachByValidatedFd(1001),
                MockTeardownOp::RemoveSidecar,
            ]
        );
    }

    #[test]
    fn v2_mount_identity_sidecar_round_trip_and_strict_validation() {
        use std::os::unix::fs::PermissionsExt as _;

        let orig = sample_ident("boot-1", 1001, 77, 9, 1);
        // Legacy v1 single-integer sidecars are refused (never authorize detach).
        assert_eq!(OwnedMountIdentity::decode("77\n"), None);
        let base =
            std::env::temp_dir().join(format!("rk-kubelet-mnt-id-sidecar-{}", std::process::id()));
        let _clean = std::fs::remove_dir_all(&base).is_err();
        std::fs::create_dir_all(&base).expect("mkdir");
        let dir_fd = rk_mount::rustix::fs::openat(
            rk_mount::rustix::fs::CWD,
            &base,
            dir_path_flags(),
            rk_mount::rustix::fs::Mode::empty(),
        )
        .expect("open base");
        write_mnt_id_sidecar(dir_fd.as_fd(), STAGING_ROOT_MNT_ID_FILE, &orig).expect("write");
        let sidecar_path = base.join(STAGING_ROOT_MNT_ID_FILE);
        let mode = std::fs::symlink_metadata(&sidecar_path)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            read_mnt_id_sidecar(dir_fd.as_fd(), STAGING_ROOT_MNT_ID_FILE).expect("read"),
            Some(orig)
        );
        std::fs::set_permissions(&sidecar_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod");
        assert_eq!(
            read_mnt_id_sidecar(dir_fd.as_fd(), STAGING_ROOT_MNT_ID_FILE).expect("loose refused"),
            None
        );
        remove_mnt_id_sidecar(dir_fd.as_fd(), STAGING_ROOT_MNT_ID_FILE).expect("remove");
        let _clean = std::fs::remove_dir_all(&base).is_err();
    }

    /// Astra R6 Blocker (2) pure unit seam test: `remove_staging_child` proves
    /// child mount ownership BEFORE touching any contents inside the child,
    /// and never unlinks/detaches when an unowned entry or foreign descendant
    /// exists.
    #[test]
    fn remove_staging_child_proves_ownership_before_emptying_contents() {
        #[derive(Debug, Eq, PartialEq)]
        enum Op {
            CheckOwnership,
            EmptyContents,
            DetachChild,
            UnlinkChild,
        }
        struct MockChild {
            ownership: DetachDecision,
            kept_unowned: bool,
            detach_result: DetachDecision,
            log: Vec<Op>,
        }
        impl RemoveChildOps for MockChild {
            fn check_child_ownership(&mut self) -> Result<DetachDecision> {
                self.log.push(Op::CheckOwnership);
                Ok(self.ownership)
            }
            fn empty_child_contents(&mut self) -> Result<bool> {
                self.log.push(Op::EmptyContents);
                Ok(self.kept_unowned)
            }
            fn detach_child_mount(&mut self) -> Result<DetachDecision> {
                self.log.push(Op::DetachChild);
                Ok(self.detach_result)
            }
            fn unlink_child_dir(&mut self) -> Result<()> {
                self.log.push(Op::UnlinkChild);
                Ok(())
            }
        }

        // Foreign mount at child: MUST stop before emptying contents!
        let mut foreign = MockChild {
            ownership: DetachDecision::SkipUnowned {
                live_legacy_id: 55,
                reason: "unowned",
            },
            kept_unowned: false,
            detach_result: DetachDecision::NotAMount,
            log: Vec::new(),
        };
        remove_staging_child_with(&mut foreign).expect("foreign child skipped");
        assert_eq!(foreign.log, vec![Op::CheckOwnership]);

        // Plain dir holding an owned entry: empties, skips detach, unlinks.
        let mut owned_dir = MockChild {
            ownership: DetachDecision::NotAMount,
            kept_unowned: false,
            detach_result: DetachDecision::NotAMount,
            log: Vec::new(),
        };
        remove_staging_child_with(&mut owned_dir).expect("plain dir cleaned");
        assert_eq!(
            owned_dir.log,
            vec![
                Op::CheckOwnership,
                Op::EmptyContents,
                Op::DetachChild,
                Op::UnlinkChild,
            ]
        );

        // Owned mount with a foreign entry inside: NEVER detaches or unlinks.
        let mut kept = MockChild {
            ownership: DetachDecision::DetachOwned(999),
            kept_unowned: true,
            detach_result: DetachDecision::DetachOwned(999),
            log: Vec::new(),
        };
        remove_staging_child_with(&mut kept).expect("kept foreign entry");
        assert_eq!(kept.log, vec![Op::CheckOwnership, Op::EmptyContents]);
    }

    /// Astra R6 Blocker (4) kernel test: swapping which mount a directory
    /// entry name resolves to AFTER validation leaves the replacement mount
    /// intact because detach operates strictly on the validated `O_PATH` fd
    /// (`/proc/self/fd/<fd>`), never re-resolving `<parent>/<name>`. Fails
    /// (never skips) under `RK_REQUIRE_USERNS=1`.
    #[test]
    fn swapping_mount_after_validation_leaves_replacement_intact() {
        use std::process::{Command, Stdio};
        const INNER: &str = "RK_KUBELET_SWAP_MOUNT_TOCTOU_INNER";
        const NAME: &str =
            "runtime::tests::swapping_mount_after_validation_leaves_replacement_intact";
        if std::env::var_os(INNER).is_some() {
            swap_mount_after_validation_inner();
            return;
        }
        let flag = if rk_mount::rustix::process::geteuid().is_root()
            && Command::new("unshare")
                .args(["-m", "true"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        {
            Some("-m")
        } else if Command::new("unshare")
            .args(["-Urm", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            Some("-Urm")
        } else {
            None
        };
        let Some(flag) = flag else {
            let require = std::env::var_os("RK_REQUIRE_USERNS").is_some()
                || std::env::var_os("RK_REQUIRE_PRIVILEGED").is_some();
            assert!(
                !require,
                "{NAME}: RK_REQUIRE_USERNS/RK_REQUIRE_PRIVILEGED is set but neither `unshare -m` (root) nor `unshare -Urm` is permitted"
            );
            #[allow(clippy::print_stderr)]
            {
                eprintln!("SKIP {NAME}: neither root nor `unshare -Urm` is permitted here");
            }
            return;
        };
        let out = Command::new("unshare")
            .args([flag, "--"])
            .arg(std::env::current_exe().expect("current_exe"))
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(INNER, "1")
            .stdin(Stdio::null())
            .output()
            .expect("spawn unshare");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success() && text.contains("1 passed"),
            "inner run of {NAME} failed ({}):\n{text}",
            out.status
        );
    }

    fn swap_mount_after_validation_inner() {
        use rk_mount::rustix::fs::{Mode, OFlags, openat};
        use rk_mount::rustix::mount::{
            MountFlags, MountPropagationFlags, MoveMountFlags, UnmountFlags,
        };

        let base =
            std::env::temp_dir().join(format!("rk-kubelet-swap-toctou-{}", std::process::id()));
        std::fs::create_dir_all(&base).expect("mkdir");
        rk_mount::rustix::mount::mount("tmpfs", &base, "tmpfs", MountFlags::empty(), None)
            .expect("mount base");
        rk_mount::rustix::mount::mount_change(
            &base,
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )
        .expect("private base");

        let slot = base.join("0");
        let moved = base.join("0-moved");
        std::fs::create_dir(&slot).expect("mkdir 0");
        std::fs::create_dir(&moved).expect("mkdir 0-moved");
        rk_mount::rustix::mount::mount("tmpfs", &slot, "tmpfs", MountFlags::empty(), None)
            .expect("mount A");
        let open_path = |p: &Path| {
            openat(
                rk_mount::rustix::fs::CWD,
                p,
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .expect("open")
        };

        // Validate mount A on its pinned O_PATH fd.
        let validated_fd = open_path(&slot);
        let ident_a = live_mount_identity(validated_fd.as_fd())
            .expect("ident A")
            .expect("kernel >= 6.8 STATX_MNT_ID_UNIQUE");

        // Attacker swaps what name `0` resolves to AFTER validation: moves A
        // aside to `0-moved` and mounts foreign replacement B at `0`.
        let moved_fd = open_path(&moved);
        rk_mount::rustix::mount::move_mount(
            &validated_fd,
            "",
            &moved_fd,
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        )
        .expect("move A aside");
        rk_mount::rustix::mount::mount("tmpfs", &slot, "tmpfs", MountFlags::empty(), None)
            .expect("mount replacement B at 0");
        std::fs::write(slot.join("sentinel"), b"replacement-b").expect("write sentinel");
        let ident_b = live_mount_identity(open_path(&slot).as_fd())
            .expect("ident B")
            .expect("unique B");
        assert_ne!(ident_a.unique_mnt_id, ident_b.unique_mnt_id);

        // Detach strictly via the validated fd: A is detached, B at `0` SURVIVES!
        detach_validated_fd(validated_fd.as_fd(), &ident_a, false, &slot).expect("detach A");
        drop((validated_fd, moved_fd));

        let after_b = live_mount_identity(open_path(&slot).as_fd())
            .expect("after B")
            .expect("unique after B");
        assert_eq!(
            after_b.unique_mnt_id, ident_b.unique_mnt_id,
            "replacement mount B at `0` must survive fd-based detach of A"
        );
        assert_eq!(
            std::fs::read(slot.join("sentinel")).expect("sentinel intact"),
            b"replacement-b"
        );
        assert!(
            !rk_mount::is_mount_root(open_path(&base), open_path(&moved)).expect("check moved"),
            "validated mount A should have been detached"
        );

        rk_mount::rustix::mount::unmount(&slot, UnmountFlags::DETACH).expect("unmount B");
        rk_mount::rustix::mount::unmount(&base, UnmountFlags::DETACH).expect("unmount base");
        let _rm = std::fs::remove_dir_all(&base).is_ok();
    }
}
