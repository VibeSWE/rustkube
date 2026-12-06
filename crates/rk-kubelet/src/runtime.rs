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
use std::path::PathBuf;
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
