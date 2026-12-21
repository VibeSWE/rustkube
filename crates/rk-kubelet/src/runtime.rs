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
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;

use crate::error::{ErrorKind, Result, err};

/// Network namespace mode recorded on host for a sandbox (survives kubelet
/// restart and runtime death).
///
/// Mirrors upstream `PodSandboxConfig.Linux.SecurityContext.NamespaceOptions.Network`:
/// teardown must never assume "pod network" when no record exists — a missing
/// marker on a retry sweep (after sandbox removal) must NOT fall through to
/// default-network CNI `DEL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxNetworkMode {
    /// Explicitly recorded as `spec.hostNetwork: true`: never had a CNI
    /// attachment; CNI `DEL` must be skipped.
    Host,
    /// Explicitly recorded as a pod-network sandbox (`spec.hostNetwork: false`),
    /// or a legacy sandbox with a pinned network namespace: CNI `DEL` is
    /// required on teardown.
    Pod,
    /// No on-host network-mode record exists (e.g. sandbox already removed on
    /// an earlier sweep): teardown skips CNI `DEL` as a fail-safe default.
    Unknown,
}

/// Effective Windows security options (`windowsOptions`).
pub use crate::windows_sec::WindowsSecurityOptions;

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
    /// `spec.shareProcessNamespace`: every container of the pod joins one
    /// pod-scoped PID namespace (CRI `NamespaceMode::POD`).
    pub share_pid: bool,
    /// `spec.hostPID`: every container stays in the node's PID namespace
    /// (CRI `NamespaceMode::NODE`). A backend MUST refuse it together with
    /// [`Self::share_pid`] or a pod user namespace (fail closed), never run
    /// the pod in an isolated PID namespace instead.
    pub host_pid: bool,
    /// `spec.hostIPC`: every container stays in the node's IPC namespace
    /// (CRI `NamespaceMode::NODE`). A backend MUST refuse it together with a
    /// pod user namespace (fail closed).
    pub host_ipc: bool,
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
    /// `securityContext.sysctls` admitted by the kubelet
    /// ([`crate::sysctl::admit`]): normalized dotted names and values, in
    /// spec order. A backend writes them inside the sandbox's **own** IPC /
    /// network namespaces before [`PodRuntime::create_sandbox`] returns, and
    /// fails the sandbox (fail closed) when it cannot — never by writing
    /// the node's namespaces.
    pub sysctls: Vec<(String, String)>,
    /// The pod's validated `hostPort` forwards
    /// ([`crate::allocation::pod_port_mappings`]), handed to a CRI runtime
    /// as `PodSandboxConfig.port_mappings` exactly as admitted (empty for
    /// `hostNetwork` pods). The node-owned runtime installs them through
    /// CNI ([`NetworkAttachment::port_mappings`]).
    pub port_mappings: Vec<HostPortMapping>,
    /// Effective Windows sandbox security options (`None` for Linux pods).
    pub windows: Option<WindowsSecurityOptions>,
    /// Resolved pod DNS configuration for CRI `PodSandboxConfig.dns_config`.
    pub dns_config: Option<crate::dns::PodDnsConfig>,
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
    /// Observed PID namespace mode of this sandbox, as reported by its
    /// backend from the sandbox's **actual** namespace configuration (rt:
    /// the persisted sandbox spec; CRI: `PodSandboxStatus.linux.namespaces
    /// .options`, never creation-time annotations). `None` = unknown (not
    /// reported, or a mode this kubelet does not understand).
    /// Astra R1 P1-5 / R2 P1-2: a pod is never adopted into (nor kept in) a
    /// sandbox whose modes differ from its spec — e.g. a private sandbox for
    /// a `hostPID` / `hostIPC` node-debug pod — and an unknown mode never
    /// matches (`pod_worker::sandbox_namespace_modes_match`).
    pub host_pid: Option<bool>,
    /// See [`Self::host_pid`]: the sandbox uses the node's IPC namespace.
    pub host_ipc: Option<bool>,
    /// See [`Self::host_pid`]: `shareProcessNamespace` (one pod PID namespace).
    pub share_pid: Option<bool>,
    /// See [`Self::host_pid`]: the sandbox uses the node's network namespace.
    pub host_network: Option<bool>,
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

#[cfg(not(target_os = "linux"))]
pub use crate::runtime_portable::{PrivateDir, VolumeHandle, check_private_path, ensure_private_dir};
/// Validated, pinned (`O_PATH`) handle on a materialised volume root.
/// Mounts carry the handle opened at volume setup instead of a raw path string.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
pub struct VolumeHandle(Arc<OwnedFd>);
#[cfg(target_os = "linux")]
impl VolumeHandle {
    /// Wraps a pinned volume-root fd.
    #[must_use]
    pub fn new(fd: OwnedFd) -> Self { Self(Arc::new(fd)) }
    /// Weak reference to the underlying fd for teardown tests.
    #[must_use]
    pub(crate) fn downgrade(&self) -> std::sync::Weak<OwnedFd> { Arc::downgrade(&self.0) }
}
#[cfg(target_os = "linux")]
impl AsFd for VolumeHandle { fn as_fd(&self) -> BorrowedFd<'_> { self.0.as_fd() } }
#[cfg(target_os = "linux")]
impl PartialEq for VolumeHandle { fn eq(&self, other: &Self) -> bool { Arc::ptr_eq(&self.0, &other.0) } }
#[cfg(target_os = "linux")]
impl Eq for VolumeHandle {}

/// `volumeMounts[].mountPropagation` of a [`Mount`] (re-exported so runtime
/// adapters without their own `rk-mount` dependency name the same type).
pub use rk_mount::MountPropagation;

/// A host device node exposed in a container (device plugins, F-300):
/// a plugin's `DeviceSpec`, or a plugin mount of one of those same nodes.
/// The runtime opens `host_path` itself, creates the node at
/// `container_path` and allows it in the device cgroup with `permissions`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceMapping {
    /// Device node on the host.
    pub host_path: String,
    /// Absolute path in the container.
    pub container_path: String,
    /// Device-cgroup access, a non-empty subset of `rwm`.
    pub permissions: String,
}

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
    /// Opt into non-recursive read-only enforcement (`volumeMounts[].readOnly:
    /// true` with `recursiveReadOnly: Disabled` or unset on non-forced
    /// volumes; always `false` for writable mounts, forced-RO / security-derived
    /// volumes, `Enabled`, and supported `IfPossible`).
    pub non_recursive_read_only: bool,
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
    /// volume root ([`Mount::open_source`]). Set for roots the kubelet
    /// materialised itself under its own pods directory (`emptyDir`,
    /// published CSI volumes) and for pod-supplied `hostPath` roots
    /// (upstream `makeMounts` -> `SafeMakeDir` creates the `subPath` for
    /// every volume type): creation always goes through the pinned root fd
    /// with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`, never outside it, and
    /// never for a read-only mount.
    pub create_missing_sub_path: bool,
    /// `true` when backed by a `hostPath` volume (may live outside the
    /// kubelet's `--volume-root`, verified by its pinned `root` identity).
    pub is_host_path: bool,
    /// `volumeMounts[].mountPropagation`, already validated by
    /// [`crate::volumes::validate_mount_propagation`]
    /// ([`MountPropagation::authorize`]: `Bidirectional` only for a
    /// privileged container; any propagating mode only on a writable mount
    /// of a pod without `hostUsers: false`).
    /// A propagating mount is never staged ([`Self::stage_host_path`]
    /// refuses it): runtimes clone it from the pinned source itself.
    pub propagation: MountPropagation,
}

/// Permission bits a created `subPath` component inherits from its volume
/// root: rwx for user/group/other plus `setgid` (`0o2000`) and sticky
/// (`0o1000`). `setgid` keeps the group inheritance of a volume prepared as
/// `02770` (e.g. `fsGroup`) on every nested component; sticky keeps a
/// `/tmp`-like `01777` root from producing a non-sticky world-writable
/// directory (where any host user could unlink the container's files).
/// `setuid` is deliberately never inherited (meaningless on Linux
/// directories, and `rk-mount` only ever adds `S_ISGID | S_ISVTX`).
pub const SUB_PATH_INHERITED_MODE_BITS: u32 = 0o3777;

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

#[cfg(target_os = "linux")]
impl Mount {
    /// Resolves the bind source fd-only: `subPath` is opened beneath the
    /// pinned volume root with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
    /// RESOLVE_NO_MAGICLINKS` (any symlink, `..` or escape fails; only
    /// [`Self::atomic_writer`] volumes drop `RESOLVE_NO_SYMLINKS`, still
    /// failing escapes with `EXDEV`), yielding an `O_PATH` fd the runtime
    /// binds via `open_tree` / `/proc/self/fd`. For writable non-atomic-writer
    /// mounts on a kubelet-managed or `hostPath` root (`!read_only &&
    /// !atomic_writer && create_missing_sub_path`), a missing `subPath`
    /// (`ENOENT`) is created safely beneath the pinned root via
    /// [`rk_mount::ensure_dir_beneath_strict`] (never following symlinks,
    /// inheriting the volume root's permission and `setgid` bits —
    /// [`sub_path_dir_mode`]). Upstream does the same for every volume type
    /// (`makeMounts` -> `SafeMakeDir`); confinement is unchanged because the
    /// walk is fd-only beneath the pinned root. A read-only mount never
    /// creates anything. The out-of-process runtime re-applies the strict
    /// open policy at launch time.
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
                    // beneath a writable kubelet-managed or `hostPath` volume
                    // root, inheriting the root's permission + `setgid` bits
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

    /// Resolves this mount's source once ([`Self::open_source`]) and returns a
    /// [`Mount`] re-rooted at that resolved `O_PATH` fd
    /// (`root = Some(VolumeHandle::new(fd))`, `sub_path = ""`,
    /// `atomic_writer = false`, `create_missing_sub_path = false`).
    ///
    /// For a non-empty `subPath`, the resolved path is folded into
    /// [`Self::host_path`] for diagnostics: for [`Self::atomic_writer`]
    /// volumes, the concrete symlink-free target path beneath
    /// [`Self::host_path`] is recovered from `/proc/self/fd/<fd>` relative to
    /// the canonicalized root; otherwise `host_path.join(&self.sub_path)`.
    /// Every runtime then verifies or stages that exact pinned inode instead
    /// of re-resolving `subPath` after the kubelet identified it.
    ///
    /// # Errors
    /// Any error from [`Self::open_source`], or [`ErrorKind::Volume`] if an
    /// atomic-writer target's path cannot be resolved beneath the volume root.
    pub fn pin_source(&self) -> Result<Self> {
        let fd = self.open_source()?;
        let host_path = if self.sub_path.is_empty() {
            self.host_path.clone()
        } else if self.atomic_writer {
            use std::os::fd::AsRawFd as _;
            let link =
                std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).map_err(|e| {
                    err(
                        ErrorKind::Volume,
                        format!("resolve pinned atomic-writer mount path: {e}"),
                    )
                })?;
            let canon_root =
                std::fs::canonicalize(&self.host_path).unwrap_or_else(|_| self.host_path.clone());
            let rel = link
                .strip_prefix(&canon_root)
                .or_else(|_| link.strip_prefix(&self.host_path))
                .map_err(|_err| {
                    err(
                        ErrorKind::Volume,
                        "pinned atomic-writer target escapes volume root",
                    )
                })?;
            if rel.as_os_str().is_empty() {
                self.host_path.clone()
            } else {
                self.host_path.join(rel)
            }
        } else {
            self.host_path.join(&self.sub_path)
        };
        Ok(Self {
            host_path,
            root: Some(VolumeHandle::new(fd)),
            sub_path: String::new(),
            atomic_writer: false,
            create_missing_sub_path: false,
            ..self.clone()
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
    /// staged ([`PrivateDir::unstage_entries`]). The staged clone is always
    /// `rprivate`, so a mount with a propagating [`Self::propagation`] is
    /// refused (see there).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] without a pinned root, for a propagating
    /// `mountPropagation`, for an invalid `name`,
    /// or when the mount cannot be staged (no `CAP_SYS_ADMIN`, no new mount
    /// API); nothing is left behind on failure.
    pub fn stage_host_path(&self, dir: &PrivateDir, name: &str) -> Result<PathBuf> {
        use rk_mount::rustix::fs::{
            AtFlags, FileType, Mode, OFlags, fstat, mkdirat, openat, unlinkat,
        };
        let Some(root) = &self.root else {
            return Err(err(
                ErrorKind::Volume,
                format!("mount {:?}: volume root is not pinned", self.container_path),
            ));
        };
        if self.propagation != MountPropagation::None {
            // A staged clone stays `rprivate`; one that kept the source's
            // peer group would be a host-visible peer / slave of (typically)
            // an ancestor of the staging directory itself, so every later
            // staging would propagate into it again (exponential mount
            // growth on the host). Never degrade to `rprivate` silently.
            return Err(err(
                ErrorKind::Volume,
                format!(
                    "mount {:?}: mountPropagation {} cannot be staged; the runtime must clone the pinned source directly",
                    self.container_path,
                    self.propagation.as_str()
                ),
            ));
        }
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
        let target = if is_dir {
            mkdirat(dir, name, Mode::from_raw_mode(0o700))
                .map_err(|e| stage_err("mkdir mount point", &e))?;
            openat(dir, name, dir_path_flags(), Mode::empty())
        } else {
            openat(
                dir,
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
                Ok(dir.path().join(name))
            }
            Err(e) => {
                let _gone = unlinkat(dir, name, flags).is_err();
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

#[cfg(target_os = "linux")]
mod linux_private_dir {
    use super::*;

/// `O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`: every directory of a
/// verified walk is pinned with these (a symlink fails, never followed).
pub(super) fn dir_path_flags() -> rk_mount::rustix::fs::OFlags {
    use rk_mount::rustix::fs::OFlags;
    OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// Kernel UID the kubelet runs as.
pub(super) fn kubelet_euid() -> u32 {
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

/// Verifies that `child` lives on the exact same mount as `parent` using
/// `statx(STATX_MNT_ID)` ([`rk_mount::mount_id`]), refusing any bind mount or
/// filesystem crossing at that directory boundary before enumeration or
/// mutation. Fails closed if mount identity cannot be read.
fn require_same_mount(parent: BorrowedFd<'_>, child: BorrowedFd<'_>, path: &Path) -> Result<()> {
    let parent_mnt = rk_mount::mount_id(parent).map_err(|e| {
        err(
            ErrorKind::Volume,
            format!("{}: read parent mount id: {e}", path.display()),
        )
    })?;
    let child_mnt = rk_mount::mount_id(child).map_err(|e| {
        err(
            ErrorKind::Volume,
            format!("{}: read mount id: {e}", path.display()),
        )
    })?;
    if parent_mnt != child_mnt {
        return Err(err(
            ErrorKind::Volume,
            format!(
                "{}: mount boundary crossed (parent mount id {parent_mnt}, child mount id {child_mnt}); \
                 refusing to enumerate or remove mounted directory",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Walks from `/` to `dir` symlink-free (`O_NOFOLLOW | O_DIRECTORY`), proving
/// every ancestor is owned by root or `euid` and not group/other-writable
/// (unless sticky with a trusted next component). Returns `Ok(None)` when any
/// component is missing.
fn open_trusted_existing_dir(
    dir: &Path,
    euid: u32,
) -> Result<Option<(OwnedFd, rk_mount::rustix::fs::Stat)>> {
    use rk_mount::rustix::fs::{CWD, Mode, fstat, openat};
    const GROUP_OTHER_WRITE: u32 = 0o022;
    const STICKY: u32 = 0o1000;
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
    let Some(comps) = normal_components(dir) else {
        return Err(err(
            ErrorKind::Volume,
            format!("{}: not a canonical absolute path", dir.display()),
        ));
    };
    if comps.is_empty() {
        return Err(fail("cannot use / as volume root".to_owned()));
    }
    let mut cur = openat(CWD, "/", dir_path_flags(), Mode::empty())
        .map_err(|e| fail(format!("open /: {e}")))?;
    let mut st = fstat(&cur).map_err(|e| fail(format!("fstat /: {e}")))?;
    for (depth, &c) in comps.iter().enumerate() {
        let open_to_others = st.st_mode & GROUP_OTHER_WRITE != 0;
        if !trusted(st.st_uid) || (open_to_others && st.st_mode & STICKY == 0) {
            return Err(fail(format!(
                "ancestor directory at depth {depth} (uid {}, mode {:o}) is writable by others",
                st.st_uid, st.st_mode
            )));
        }
        let Some(next) = open_child_dir(cur.as_fd(), c, false).map_err(|e| {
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
    Ok(Some((cur, st)))
}

/// Opens existing child directory `name` relative to trusted `parent`
/// (`O_NOFOLLOW | O_DIRECTORY`), checks parent ownership/writability and
/// sticky-dir child ownership, and enforces `statx(STATX_MNT_ID)` mount-ID
/// equality while both descriptors remain open.
fn open_same_mount_child(
    parent: BorrowedFd<'_>,
    parent_st: &rk_mount::rustix::fs::Stat,
    parent_path: &Path,
    name: &str,
    child_path: &Path,
    euid: u32,
) -> Result<Option<(OwnedFd, rk_mount::rustix::fs::Stat)>> {
    use rk_mount::rustix::fs::fstat;
    const GROUP_OTHER_WRITE: u32 = 0o022;
    const STICKY: u32 = 0o1000;
    let trusted = |uid: u32| uid == 0 || uid == euid;
    let fail = |shown: &Path, what: String| {
        err(
            ErrorKind::Volume,
            format!(
                "{}: not a kubelet-private directory ({what}); nothing was created or removed in it",
                shown.display()
            ),
        )
    };
    let parent_open = parent_st.st_mode & GROUP_OTHER_WRITE != 0;
    if !trusted(parent_st.st_uid) || (parent_open && parent_st.st_mode & STICKY == 0) {
        return Err(fail(
            parent_path,
            format!(
                "parent directory (uid {}, mode {:o}) is writable by others",
                parent_st.st_uid, parent_st.st_mode
            ),
        ));
    }
    let Some(child_fd) = open_child_dir(parent, name.as_ref(), false).map_err(|e| {
        fail(
            child_path,
            format!("component {name:?} is not a symlink-free directory: {e}"),
        )
    })?
    else {
        return Ok(None);
    };
    let child_st =
        fstat(&child_fd).map_err(|e| fail(child_path, format!("fstat {name:?}: {e}")))?;
    if parent_open && !trusted(child_st.st_uid) {
        return Err(fail(
            child_path,
            format!(
                "{name:?} (uid {}) beneath a sticky shared directory is not owned by root or the kubelet",
                child_st.st_uid
            ),
        ));
    }
    require_same_mount(parent, child_fd.as_fd(), child_path)?;
    Ok(Some((child_fd, child_st)))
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

    /// Walks from `/` to `volume_root` (proving every ancestor symlink-free and
    /// trusted), pins `volume_root`, then opens `pod_name` relative to the
    /// pinned `volume_root` fd and `staging_name` relative to the pinned
    /// `pod_name` fd (`O_NOFOLLOW | O_DIRECTORY`), enforcing
    /// `statx(STATX_MNT_ID)` mount-ID equality ([`require_same_mount`]) at
    /// **both** boundaries while keeping parent and child descriptors open:
    /// * `volume_root` → `pod_name` (refuses a foreign pod tree bind-mounted at
    ///   `<pod_uid>`);
    /// * `pod_name` → `staging_name` (refuses a foreign directory bind-mounted
    ///   at `rustkube-rt-staging`).
    ///
    /// Returns `(pod_fd, staging_cname, PrivateDir)` so callers can remove the
    /// emptied staging directory with `unlinkat(pod_fd, staging_cname,
    /// AT_REMOVEDIR)` rather than by pathname.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] if `volume_root` is `/` or not canonical,
    /// `pod_name` or `staging_name` is not a single path component, any
    /// ancestor is untrusted/symlinked, `staging_name` is not kubelet-owned
    /// `0700`, or either `volume_root -> pod_name` or `pod_name ->
    /// staging_name` crosses a mount boundary; `Ok(None)` if any component is
    /// missing.
    pub fn open_pod_staging_root_with_parent(
        volume_root: &Path,
        pod_name: &str,
        staging_name: &str,
    ) -> Result<Option<(OwnedFd, std::ffi::CString, Self)>> {
        let pod_path = volume_root.join(pod_name);
        let staging_path = pod_path.join(staging_name);
        let fail = |shown: &Path, what: String| {
            err(
                ErrorKind::Volume,
                format!(
                    "{}: not a kubelet-private directory ({what}); nothing was created or removed in it",
                    shown.display()
                ),
            )
        };
        if !is_component(pod_name) {
            return Err(fail(
                &pod_path,
                "pod_uid is not a single path component".to_owned(),
            ));
        }
        if !is_component(staging_name) {
            return Err(fail(
                &staging_path,
                "staging dir is not a single path component".to_owned(),
            ));
        }
        let euid = kubelet_euid();

        // 1. Pin `volume_root` symlink-free from `/`.
        let Some((vroot_fd, vroot_st)) = open_trusted_existing_dir(volume_root, euid)? else {
            return Ok(None);
        };
        // 2. Hop `volume_root -> pod_name` (fd-relative + mount-ID boundary check).
        let Some((pod_fd, pod_st)) = open_same_mount_child(
            vroot_fd.as_fd(),
            &vroot_st,
            volume_root,
            pod_name,
            &pod_path,
            euid,
        )?
        else {
            return Ok(None);
        };
        drop(vroot_fd);
        // 3. Hop `pod_name -> staging_name` (fd-relative + mount-ID boundary check + 0700).
        let Some((staging_fd, staging_st)) = open_same_mount_child(
            pod_fd.as_fd(),
            &pod_st,
            &pod_path,
            staging_name,
            &staging_path,
            euid,
        )?
        else {
            return Ok(None);
        };
        if staging_st.st_uid != euid || staging_st.st_mode & 0o077 != 0 {
            return Err(fail(
                &staging_path,
                format!(
                    "owned by uid {} (kubelet uid {euid}) or mode {:o} is not 0700",
                    staging_st.st_uid,
                    staging_st.st_mode & 0o7777
                ),
            ));
        }
        let leaf_name = std::ffi::CString::new(staging_name)
            .map_err(|e| fail(&staging_path, format!("invalid staging dir name: {e}")))?;
        Ok(Some((
            pod_fd,
            leaf_name,
            Self {
                fd: staging_fd,
                path: staging_path,
            },
        )))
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

    /// Like [`Self::child`] with `create = false`, and additionally verifies via
    /// `statx(STATX_MNT_ID)` ([`rk_mount::mount_id`]) that the opened child
    /// directory lies on the **exact same mount** as `self` (refusing any
    /// foreign bind mount at `name` **before** enumerating or unlinking).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] if `name` is invalid, a symlink, not private, or
    /// crosses a mount boundary; `Ok(None)` if missing.
    pub fn child_same_mount(&self, name: &str) -> Result<Option<Self>> {
        let Some(child) = self.child(name, false)? else {
            return Ok(None);
        };
        require_same_mount(self.fd.as_fd(), child.fd.as_fd(), &child.path)?;
        Ok(Some(child))
    }

    /// Reads at most `limit` entry names directly beneath this directory,
    /// bounding memory and work **while** enumerating rather than after
    /// collecting the whole directory. Returns `(batch, has_more)`, where
    /// `has_more` is `true` iff at least one additional entry remained unread.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] if the directory cannot be read.
    pub fn entries_bounded(&self, limit: usize) -> Result<(Vec<std::ffi::CString>, bool)> {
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
        let mut out = Vec::with_capacity(limit.min(64));
        let mut has_more = false;
        while let Some(ent) = dir.read() {
            let ent = ent.map_err(|e| rd_err(&e))?;
            let name = ent.file_name();
            if name.to_bytes() == b"." || name.to_bytes() == b".." {
                continue;
            }
            if out.len() >= limit {
                has_more = true;
                break;
            }
            out.push(name.to_owned());
        }
        Ok((out, has_more))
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
            if name.to_bytes() != b"." && name.to_bytes() != b".." {
                out.push(name.to_owned());
            }
        }
        Ok(out)
    }

    /// Detaches (`MNT_DETACH | UMOUNT_NOFOLLOW` of the fd-anchored
    /// `/proc/self/fd/<dir>/<name>`) and removes (`unlinkat`) every entry
    /// [`Mount::stage_host_path`] published directly beneath this
    /// directory. Entries are never recursed into, so a staging that could
    /// not be detached fails (`EBUSY` / `ENOTEMPTY`) instead of touching
    /// the volume's contents, and a planted symlink is only unlinked
    /// (never followed).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] if an entry cannot be detached or removed.
    pub fn unstage_entries(&self) -> Result<()> {
        for name in self.entries()? {
            self.unstage_entry(&name)?;
        }
        Ok(())
    }

    /// Bounded version of [`Self::unstage_entries`]: reads and processes at
    /// most `limit` entries per pass ([`Self::entries_bounded`]), returning
    /// `Ok(true)` when more entries remain so retries make monotonic forward
    /// progress without unbounded memory or per-pass work.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] if an entry cannot be detached or removed.
    pub fn unstage_entries_bounded(&self, limit: usize) -> Result<bool> {
        let (batch, has_more) = self.entries_bounded(limit)?;
        for name in batch {
            self.unstage_entry(&name)?;
        }
        Ok(has_more)
    }

    fn unstage_entry(&self, name: &std::ffi::CStr) -> Result<()> {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::ffi::OsStrExt as _;

        use rk_mount::rustix::fs::{AtFlags, FileType, statat};
        use rk_mount::rustix::io::Errno;
        use rk_mount::rustix::mount::{UnmountFlags, unmount};
        let os = std::ffi::OsStr::from_bytes(name.to_bytes());
        let shown = self.path.join(os);
        let rm_err = |e: &dyn core::fmt::Display| {
            err(
                ErrorKind::Volume,
                format!("unstage {}: {e}", shown.display()),
            )
        };
        let anchored = PathBuf::from(format!("/proc/self/fd/{}", self.fd.as_raw_fd())).join(os);
        // EINVAL: not (or no longer) a mount point; EPERM: no mount
        // privileges (then nothing was staged — and removing a mount point
        // that is still attached fails with EBUSY below, never touching the
        // volume); ENOENT: already gone.
        match unmount(&anchored, UnmountFlags::DETACH | UnmountFlags::NOFOLLOW) {
            Ok(()) | Err(Errno::INVAL | Errno::NOENT | Errno::PERM) => {}
            Err(e) => return Err(rm_err(&e)),
        }
        let st = match statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(Errno::NOENT) => return Ok(()),
            Err(e) => return Err(rm_err(&e)),
        };
        let is_dir = FileType::from_raw_mode(st.st_mode) == FileType::Directory;
        self.unlink(name, is_dir).map_err(|e| rm_err(&e))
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

    /// Unstages ([`Self::unstage_entries`]) and removes the private child
    /// directory `name`; a missing child is success. Refuses any mount-ID
    /// change at `name` ([`Self::child_same_mount`]) before enumerating.
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] if it is not private, crosses a mount boundary, or
    /// cannot be emptied / removed.
    pub fn remove_staging_child(&self, name: &str) -> Result<()> {
        let Some(child) = self.child_same_mount(name)? else {
            return Ok(());
        };
        child.unstage_entries()?;
        drop(child);
        let c = std::ffi::CString::new(name)
            .map_err(|e| err(ErrorKind::Volume, format!("{}: {e}", self.path.display())))?;
        self.unlink(&c, true).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("remove {}: {e}", self.path.join(name).display()),
            )
        })
    }

    /// Bounded, mount-boundary-checked version of [`Self::remove_staging_child`]:
    /// refuses any symlink or mount-ID change at child `name`
    /// ([`Self::child_same_mount`]) **before** enumerating, drains at most
    /// `max_slots` entries per pass ([`Self::unstage_entries_bounded`]), and
    /// unlinks `name` relative to `self.fd` once drained. Returns `Ok(true)` if
    /// more slots remain for the next retry pass (strict forward progress).
    ///
    /// # Errors
    /// [`ErrorKind::Volume`] if `name` is not private, crosses a mount boundary,
    /// or an entry cannot be detached / removed.
    pub fn remove_staging_child_bounded(&self, name: &str, max_slots: usize) -> Result<bool> {
        let Some(child) = self.child_same_mount(name)? else {
            return Ok(false);
        };
        let has_more = child.unstage_entries_bounded(max_slots)?;
        drop(child);
        if has_more {
            return Ok(true);
        }
        let c = std::ffi::CString::new(name)
            .map_err(|e| err(ErrorKind::Volume, format!("{}: {e}", self.path.display())))?;
        self.unlink(&c, true).map_err(|e| {
            err(
                ErrorKind::Volume,
                format!("remove {}: {e}", self.path.join(name).display()),
            )
        })?;
        Ok(false)
    }
}
}
#[cfg(target_os = "linux")]
pub use linux_private_dir::{PrivateDir, check_private_path, ensure_private_dir};
#[cfg(target_os = "linux")]
use linux_private_dir::dir_path_flags;
#[cfg(all(test, target_os = "linux"))]
use linux_private_dir::kubelet_euid;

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

/// Effective `AppArmor` profile of a container (upstream
/// `apparmor.GetProfile`: container field > `container.apparmor.security.
/// beta.kubernetes.io/<name>` annotation > pod field), as the kubelet hands
/// it to the runtime (CRI `LinuxContainerSecurityContext.apparmor`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum AppArmorProfile {
    /// No profile requested (CRI field absent: the runtime's default).
    #[default]
    Unset,
    /// `Unconfined`.
    Unconfined,
    /// `RuntimeDefault` (`runtime/default`).
    RuntimeDefault,
    /// `Localhost` (`localhost/<name>`): a profile loaded on the node.
    Localhost(String),
}

/// What a runtime reports about a running container's effective `AppArmor`
/// confinement (F-303: a container adopted across an upgrade may predate the
/// runtime's `Localhost` support and run unconfined).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AppArmorConfinement {
    /// The runtime does not report it: it applied the requested profile
    /// itself when it created the container, and the kubelet trusts that, as
    /// upstream does (a CRI runtime).
    NotReported,
    /// The `AppArmor` label of the container's init process, as
    /// `/proc/<pid>/attr/current` reads (`<profile> (<mode>)` or
    /// `unconfined`).
    Label(String),
}

/// Whether the runtime applies `Localhost` `AppArmor` profiles (F-303: a
/// runtime adopted from an older release may not).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LocalhostAppArmorSupport {
    /// It applies them, to a container's init and to every exec.
    Applies,
    /// Definitively not (the same runtime answered so): an older runtime
    /// adopted across an upgrade.
    Missing,
    /// Not decided yet (probe failed, runtime restarting): exec into a
    /// `Localhost` container is refused, nothing is stopped for it.
    Unknown(String),
}

/// The node condition type set while the runtime cannot apply `Localhost`
/// `AppArmor` (F-303).
pub const APPARMOR_CONDITION: &str = "RuntimeAppArmorUnavailable";
/// [`APPARMOR_CONDITION`] reason while `True`.
pub const APPARMOR_CONDITION_MISSING: &str = "AdoptedRuntimeLacksAppArmor";
/// [`APPARMOR_CONDITION`] reason once a capable runtime is connected.
pub const APPARMOR_CONDITION_APPLIES: &str = "RuntimeAppliesAppArmor";
/// The node condition type set while the runtime does not attach the device
/// cgroup program to non-privileged containers (F-301).
pub const DEVICE_CGROUP_CONDITION: &str = "DeviceCgroupUnavailable";
/// [`DEVICE_CGROUP_CONDITION`] reason while `True`.
pub const DEVICE_CGROUP_CONDITION_MISSING: &str = "DeviceCgroupNotAttached";
/// [`DEVICE_CGROUP_CONDITION`] reason while `False`.
pub const DEVICE_CGROUP_CONDITION_ATTACHED: &str = "DeviceCgroupAttached";
/// [`DEVICE_CGROUP_CONDITION`] message while `True`.
pub const DEVICE_CGROUP_MISSING_MESSAGE: &str = "the container runtime does not attach the device \
     cgroup program (bpf(2) refused by the host, --isolation none, or an older runtime): \
     containers run with nodev on every mount and no device program, and hostPath device binds \
     of non-privileged containers are refused; see the runtime log for the cause";

/// What to do about [`LocalhostAppArmorSupport::Missing`].
pub const APPARMOR_RESTART_HINT: &str = "adopted runtime cannot apply Localhost AppArmor; restart \
     the runtime: stop the server with --stop-runtime-on-exit, then start it again";

/// How the runtime calculates supplementary groups for a container's first
/// process (KEP-3619 / `PodSecurityContext.supplementalGroupsPolicy`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SupplementalGroupsPolicy {
    /// Merge groups defined in the container image with pod `supplementalGroups` / `fsGroup`.
    #[default]
    Merge,
    /// Use only explicitly configured pod `supplementalGroups` / `fsGroup`.
    Strict,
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
    /// Effective `PodSecurityContext.supplementalGroupsPolicy` (KEP-3619).
    pub supplemental_groups_policy: SupplementalGroupsPolicy,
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
    /// Effective `AppArmor` profile (F-286).
    pub apparmor_profile: AppArmorProfile,
    /// Effective Windows container security options (`None` for Linux containers).
    pub windows: Option<WindowsSecurityOptions>,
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
    /// Image config `StopSignal` parsed as a Linux signal number (e.g. `SIGQUIT` = 3).
    pub stop_signal: Option<i32>,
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

impl Drop for RegistryAuth {
    fn drop(&mut self) {
        rk_authn::Zeroize::zeroize(&mut self.password);
        rk_authn::Zeroize::zeroize(&mut self.auth);
        rk_authn::Zeroize::zeroize(&mut self.identity_token);
        rk_authn::Zeroize::zeroize(&mut self.registry_token);
    }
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

/// The namespace modes a Pod requests (`hostNetwork`, `hostPID`,
/// `hostIPC`, `shareProcessNamespace`), carried on every
/// [`ContainerConfig`] so a runtime can verify the sandbox it is about to
/// create the container in against the **Pod** — never against the
/// sandbox's own (forgeable) creation record.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PodNamespaceModes {
    /// `hostNetwork`.
    pub host_network: bool,
    /// `hostPID`.
    pub host_pid: bool,
    /// `hostIPC`.
    pub host_ipc: bool,
    /// `shareProcessNamespace`.
    pub share_pid: bool,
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
    /// Device nodes from device plugins (F-300). Non-empty only when the
    /// runtime reports [`PodRuntime::device_mappings_support`].
    pub devices: Vec<DeviceMapping>,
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
    /// The owning Pod's requested namespace modes. `None` = unknown: a
    /// runtime that must verify the sandbox's modes refuses the container.
    pub pod_namespaces: Option<PodNamespaceModes>,
    /// Graceful stop signal (`lifecycle.stopSignal` > OCI image `StopSignal` > `SIGTERM`).
    pub stop_signal: Option<i32>,
    /// Linux `oom_score_adj` (`-1000..=1000`, upstream `qos.GetContainerOOMScoreAdjust`).
    pub oom_score_adj: Option<i32>,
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
    /// Detaches every host-visible bind-mount staging directory owned by this
    /// backend using filesystem inspection only (never contacts the runtime
    /// socket/gRPC endpoint; no-op for runtimes that do not stage mounts on
    /// the host). Called once at the start of shutdown teardown before
    /// stopping any sandbox so a staged recursive `hostPath: /` clone (even
    /// from an orphan or late-discovered pod) never pins another pod's
    /// sandbox namespace mountpoints (`EBUSY` on `stop_sandbox`).
    fn unstage_all_staging_mounts(&self) -> impl Future<Output = Result<()>> + Send {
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
    /// `true` if every read-only mount `runtime_handler` (`""` = default
    /// handler) binds is **recursively** read-only: each submount it carries
    /// is `ro` too and none can arrive later (upstream CRI
    /// `RuntimeHandlerFeatures.recursive_read_only_mounts`). The kubelet
    /// refuses a `recursiveReadOnly: Enabled` mount on a handler without it
    /// (upstream `resolveRecursiveReadOnly`, F-287) instead of running it
    /// with plain `ro`. Default `false` (fail closed).
    fn supports_recursive_read_only_for_handler(&self, runtime_handler: &str) -> bool {
        let _ = runtime_handler;
        false
    }
    /// Every runtime handler this runtime serves (`""` = the default
    /// handler), default first: what `node.status.runtimeHandlers`
    /// advertises (upstream CRI `RuntimeStatus.runtime_handlers`, F-292,
    /// [`crate::node::runtime_handlers`]). Default: the default handler only.
    fn runtime_handler_names(&self) -> Vec<String> {
        vec![String::new()]
    }
    /// `Some(true)` if this runtime creates [`ContainerConfig::devices`]
    /// (and allows them in the container's device cgroup); `None` while
    /// that is not known (probe failed, runtime restarting). Asked on every
    /// health check, which starts or stops the device-plugin service
    /// ([`crate::devices::PluginSwitch`]; `None` keeps it as it is), and
    /// before creating a container with devices, so a runtime restarted
    /// onto other bytes moves both. Default: `Some(false)`, so the kubelet
    /// refuses a container that was allocated plugin devices rather than
    /// run it without them.
    fn device_mappings_support(&self) -> impl Future<Output = Option<bool>> + Send {
        core::future::ready(Some(false))
    }
    /// `true` if this runtime can enforce `profile` on containers.
    /// Default: only [`SeccompProfile::Unconfined`].
    fn supports_seccomp_profile(&self, profile: &SeccompProfile) -> bool {
        matches!(profile, SeccompProfile::Unconfined)
    }
    /// `true` if this runtime applies `profile` (F-286). Default: only
    /// [`AppArmorProfile::Unset`] / [`AppArmorProfile::Unconfined`], so a
    /// runtime that cannot apply a profile refuses the container
    /// (`CreateContainerConfigError`) instead of running it unconfined.
    fn supports_apparmor_profile(&self, profile: &AppArmorProfile) -> bool {
        matches!(
            profile,
            AppArmorProfile::Unset | AppArmorProfile::Unconfined
        )
    }
    /// The effective `AppArmor` confinement of the running container `id`
    /// (F-303). Default: [`AppArmorConfinement::NotReported`].
    ///
    /// # Errors
    /// The runtime should report it but cannot (container gone, `/proc`
    /// unreadable): the kubelet then treats a requested `Localhost` profile
    /// as unverified and replaces the container.
    fn apparmor_confinement(
        &self,
        _id: &str,
    ) -> impl Future<Output = Result<AppArmorConfinement>> + Send {
        core::future::ready(Ok(AppArmorConfinement::NotReported))
    }
    /// Whether this runtime applies `Localhost` `AppArmor` profiles
    /// (F-303). Default: [`LocalhostAppArmorSupport::Applies`] — a runtime
    /// that cannot refuses them at create
    /// ([`Self::supports_apparmor_profile`]).
    fn localhost_apparmor_support(&self) -> impl Future<Output = LocalhostAppArmorSupport> + Send {
        core::future::ready(LocalhostAppArmorSupport::Applies)
    }
    /// Whether this runtime attaches the device cgroup program to
    /// non-privileged containers right now (F-301, it can change while the
    /// runtime runs): `Some(false)` sets [`DEVICE_CGROUP_CONDITION`].
    /// `None`: not reported (a runtime without such a program, or no answer
    /// this time) and the condition keeps its last status. Default `None`.
    fn device_cgroup_support(&self) -> impl Future<Output = Option<bool>> + Send {
        core::future::ready(None)
    }
    /// Whether this runtime supports `PodSecurityContext.supplementalGroupsPolicy`
    /// (KEP-3619, upstream CRI `StatusResponse.features.supplemental_groups_policy`).
    ///
    /// - `Some(true)` / `Some(false)` -> advertised in `Node.status.features.supplementalGroupsPolicy`.
    /// - `None` -> runtime features not reported (omit `Node.status.features`).
    ///
    /// Default: `None` (fail-closed; native `rustkube-rt` reports `Some(true)`,
    /// external CRI runtimes report what CRI `Status` advertises).
    fn supplemental_groups_policy_support(&self) -> impl Future<Output = Option<bool>> + Send {
        core::future::ready(None)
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
    /// On-host network namespace mode of `pod_uid`'s sandbox, surviving a
    /// kubelet restart AND the runtime's death.
    ///
    /// Mirrors upstream kubelet checkpointing `hostNetwork` in sandbox config
    /// (Astra R1 BLOCKER #2 + post-merge P0 on `cbc51413`): the orphan sweep
    /// and owned-runtime shutdown teardown (online or offline) have no Pod
    /// object to consult. Returning [`SandboxNetworkMode::Host`] skips CNI
    /// `DEL`; returning [`SandboxNetworkMode::Unknown`] (e.g. when the sandbox
    /// and its marker were already removed on an earlier sweep before a
    /// checkpoint release failed) **also** skips CNI `DEL` as a fail-safe
    /// default so a missing marker is NEVER read as "pod network". Only
    /// [`SandboxNetworkMode::Pod`] invokes CNI `DEL`. An unreadable on-host
    /// marker returns `Err` (fail closed, retried). Never contacts the
    /// runtime (the offline teardown uses it). Default: `Ok(SandboxNetworkMode::Unknown)`.
    fn sandbox_network_mode(
        &self,
        _pod_uid: &str,
    ) -> impl Future<Output = Result<SandboxNetworkMode>> + Send {
        core::future::ready(Ok(SandboxNetworkMode::Unknown))
    }
    /// Takes the (single) lifecycle event receiver. `None` once taken or when
    /// the runtime has no event stream (the kubelet then relies on resyncs).
    fn take_events(&self) -> Option<mpsc::Receiver<RuntimeEvent>>;
    /// `true` while the default (non-`RuntimeClass`) backend's own lifecycle
    /// event stream is actively running. Routers override this so an alternate
    /// backend's event stream never keeps the default backend's pods on the
    /// extended `STEADY_POD_RESYNC` interval when the default backend lacks or
    /// loses its stream.
    fn default_events_active(&self) -> bool {
        true
    }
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
    /// `hostPort` forwards of the pod's app containers
    /// ([`crate::allocation::pod_port_mappings`]), handed to CNI as the
    /// `portMappings` capability (`runtimeConfig.portMappings`, e.g. the
    /// `portmap` plugin). Empty for teardown-only attachments: `DEL`
    /// replays the mappings `rk-cni` journaled at `ADD`, so the forwarding
    /// rules of a pod are removed even when only its UID is known.
    pub port_mappings: Vec<HostPortMapping>,
}

/// Transport protocol of a [`HostPortMapping`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PortProtocol {
    /// `TCP` (the Kubernetes default).
    #[default]
    Tcp,
    /// `UDP`.
    Udp,
    /// `SCTP`.
    Sctp,
}

impl PortProtocol {
    /// Parses a `containerPorts[].protocol` (`""` = `TCP`); `None` for any
    /// other spelling (never silently forwarded as TCP).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "" | "TCP" => Some(Self::Tcp),
            "UDP" => Some(Self::Udp),
            "SCTP" => Some(Self::Sctp),
            _ => None,
        }
    }

    /// The lower-case CNI `portMappings[].protocol` spelling.
    #[must_use]
    pub const fn as_cni_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Sctp => "sctp",
        }
    }
}

/// One `(hostIP, hostPort, protocol) → containerPort` forward of a pod
/// (upstream CRI `PortMapping`, CNI `runtimeConfig.portMappings[]`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct HostPortMapping {
    /// `hostPort` (`1..=65535`).
    pub host_port: u16,
    /// `containerPort` (`1..=65535`).
    pub container_port: u16,
    /// Transport protocol.
    pub protocol: PortProtocol,
    /// Canonical host IP the forward is bound to; empty = every host
    /// address (`hostIP` omitted, `0.0.0.0` or `::`).
    pub host_ip: String,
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
    /// Monotonic readiness epoch; advances whenever [`Self::ready`] may have
    /// changed so `node_status_loop` re-checks without waiting for
    /// `node_status_update_frequency`.
    fn ready_epoch(&self) -> u64 {
        0
    }
    /// Resolves once [`Self::ready_epoch`] advances past `seen`.
    ///
    /// Implementations without an event-driven readiness source keep the
    /// default (`pending`), falling back to periodic polling.
    fn wait_ready_changed(&self, _seen: u64) -> impl Future<Output = ()> + Send {
        core::future::pending()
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

/// Test-only: a fresh, uniquely named (`pid` + nanos, created exclusively,
/// mode `0755`) directory under the canonical `temp_dir()` whose ancestry
/// passes the kubelet-private walk ([`check_private_path`]).
///
/// `None` (the reason printed) only when the walk rejects the temp dir's
/// ancestry for a NON-root euid — e.g. a `TMPDIR` beneath a directory owned
/// by another user or group-writable without the sticky bit. That is a
/// property of the test host, not of the code under test; as root any
/// rejection still panics, so CI never silently skips.
#[cfg(test)]
pub(crate) fn private_test_tmp(prefix: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = std::fs::canonicalize(std::env::temp_dir())
        .expect("temp dir")
        .join(format!("{prefix}-{}-{nanos}", std::process::id()));
    std::fs::create_dir(&base).expect("fresh test dir");
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let probe = base.join("probe");
    std::fs::create_dir(&probe).expect("probe dir");
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let verdict = check_private_path(&probe, &probe.join("x"));
    let _cleanup = std::fs::remove_dir(&probe).is_err();
    match verdict {
        Ok(()) => Some(base),
        Err(e) if kubelet_euid() != 0 => {
            let _cleanup = std::fs::remove_dir_all(&base).is_err();
            eprintln!(
                "skipped: temp dir ancestry is not kubelet-private for this non-root uid: {e}"
            );
            None
        }
        Err(e) => panic!("temp dir ancestry rejected as root: {e}"),
    }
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
                ..ok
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
        let Some(base) = super::private_test_tmp("rk-kubelet-private") else {
            return;
        };
        let root = base.join("root");
        let vol = root.join("pods/u/volumes/v");
        // Explicit 0755: never the host umask (a `002` one makes them
        // group-writable, which the walk below rightly refuses).
        crate::volumes::create_kubelet_dirs(&vol).expect("mkdir");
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
            server_address: String::new(),
            identity_token: "id-tok-123".to_owned(),
            registry_token: "reg.tok.456".to_owned(),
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
}
