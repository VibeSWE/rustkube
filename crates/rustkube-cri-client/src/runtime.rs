//! [`CriPodRuntime`]: the `rk-kubelet` [`PodRuntime`] over a CRI v1 runtime.
//!
//! Identity mapping (no side database, survives kubelet restarts): every
//! sandbox / container this backend creates carries the upstream kubelet
//! labels (`io.kubernetes.pod.{uid,name,namespace}`,
//! `io.kubernetes.container.name`) plus [`LABEL_MANAGED`] and, on
//! containers, [`LABEL_CONTAINER_ID`] holding the kubelet-chosen id
//! (`rk_kubelet::runtime::container_id`). All lookups go through CRI label
//! selectors restricted to [`LABEL_MANAGED`], so sandboxes owned by another
//! client of the same runtime (e.g. K3s's own kubelet) are never listed,
//! stopped or removed. Small id caches only save round trips.
//!
//! Semantics:
//! * `create_sandbox` is idempotent (a Ready sandbox of the pod is reused);
//!   a retry after a failed one uses the next `attempt`.
//! * The runtime owns pod networking ([`PodRuntime::sandbox_ips`] reports
//!   `PodSandboxStatus.network`), so the kubelet never runs its own CNI for
//!   these pods.
//! * `NotFound` is success for every stop / remove.
//! * `exec_sync` keeps at most [`EXEC_OUTPUT_LIMIT`] bytes per stream and
//!   reports a runtime- or locally-detected deadline as `timed_out`.
//!
//! # Known gaps (documented, fail closed)
//! * `subPath` mounts are rejected ([`ErrorKind::Unsupported`]): the CRI
//!   `Mount` only carries a host path, so the fd-pinned `subPath` contract
//!   ([`rk_kubelet::runtime::Mount::open_source`]) cannot be forwarded
//!   without a TOCTOU window.
//! * Image pulls through CRI are anonymous: pod `imagePullSecrets` are not
//!   part of the [`PodRuntime`] container request.
//! * No CRI event stream (`GetContainerEvents`): the kubelet relies on its
//!   periodic pod resync.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rk_kubelet::ErrorKind;
use rk_kubelet::router::RuntimeRouter;
use rk_kubelet::runtime::{
    ContainerConfig, ContainerExit, ContainerInfo, ContainerRunState, ExecResult, PodRuntime,
    ResourceLimits, RuntimeEvent, SandboxConfig, SandboxInfo, SecurityConfig,
};
use tokio::sync::mpsc;

use crate::client::{CriClient, CriTimeouts};
use crate::endpoint::{CriEndpoint, EndpointError, HandlerSpec};
use crate::error::CriError;
use crate::proto::{
    AttachRequest, Capability, Container, ContainerFilter, ContainerMetadata, ContainerState,
    ContainerStatus, CreateContainerRequest, ExecRequest, Int64Value, KeyValue,
    LinuxContainerConfig, LinuxContainerResources, LinuxContainerSecurityContext,
    LinuxPodSandboxConfig, LinuxSandboxSecurityContext, Mount as CriMount, NamespaceMode,
    NamespaceOption, PodSandbox, PodSandboxConfig, PodSandboxFilter, PodSandboxMetadata,
    PodSandboxState,
};

/// Marks sandboxes / containers created by this backend.
pub const LABEL_MANAGED: &str = "io.rustkube.managed";
/// Upstream kubelet pod UID label.
pub const LABEL_POD_UID: &str = "io.kubernetes.pod.uid";
/// Upstream kubelet pod name label.
pub const LABEL_POD_NAME: &str = "io.kubernetes.pod.name";
/// Upstream kubelet pod namespace label.
pub const LABEL_POD_NAMESPACE: &str = "io.kubernetes.pod.namespace";
/// Upstream kubelet container name label.
pub const LABEL_CONTAINER_NAME: &str = "io.kubernetes.container.name";
/// Kubelet-chosen container id (`rk_kubelet::runtime::container_id`).
pub const LABEL_CONTAINER_ID: &str = "io.rustkube.container-id";
/// Sandbox annotation: `spec.hostNetwork` (`"true"` / `"false"`).
pub const ANNOTATION_HOST_NETWORK: &str = "io.rustkube.host-network";
/// Sandbox annotation: `spec.shareProcessNamespace`.
pub const ANNOTATION_SHARE_PID: &str = "io.rustkube.share-pid";
/// Sandbox annotation: the requested hostname.
pub const ANNOTATION_HOSTNAME: &str = "io.rustkube.hostname";

/// Bytes kept per exec output stream (upstream exec probes keep 10 KiB).
pub const EXEC_OUTPUT_LIMIT: usize = 10 * 1024;

/// Default kubelet pod log root.
pub const DEFAULT_LOG_ROOT: &str = "/var/log/pods";

/// Linux capability names by bit number (`CAP_CHOWN` = 0 … `CAP_CHECKPOINT_RESTORE` = 40).
pub const CAPABILITY_NAMES: [&str; 41] = [
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_SETGID",
    "CAP_SETUID",
    "CAP_SETPCAP",
    "CAP_LINUX_IMMUTABLE",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_BROADCAST",
    "CAP_NET_ADMIN",
    "CAP_NET_RAW",
    "CAP_IPC_LOCK",
    "CAP_IPC_OWNER",
    "CAP_SYS_MODULE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_CHROOT",
    "CAP_SYS_PTRACE",
    "CAP_SYS_PACCT",
    "CAP_SYS_ADMIN",
    "CAP_SYS_BOOT",
    "CAP_SYS_NICE",
    "CAP_SYS_RESOURCE",
    "CAP_SYS_TIME",
    "CAP_SYS_TTY_CONFIG",
    "CAP_MKNOD",
    "CAP_LEASE",
    "CAP_AUDIT_WRITE",
    "CAP_AUDIT_CONTROL",
    "CAP_SETFCAP",
    "CAP_MAC_OVERRIDE",
    "CAP_MAC_ADMIN",
    "CAP_SYSLOG",
    "CAP_WAKE_ALARM",
    "CAP_BLOCK_SUSPEND",
    "CAP_AUDIT_READ",
    "CAP_PERFMON",
    "CAP_BPF",
    "CAP_CHECKPOINT_RESTORE",
];

/// Node-side configuration of a [`CriPodRuntime`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CriRuntimeConfig {
    /// Kubelet pod log root: sandboxes log under
    /// `<log_root>/<namespace>_<name>_<uid>` (the directory the kubelet's
    /// `ContainerConfig::log_path` lives in).
    pub log_root: PathBuf,
    /// `LinuxPodSandboxConfig.cgroup_parent` (empty = runtime default).
    pub cgroup_parent: String,
    /// Call deadlines.
    pub timeouts: CriTimeouts,
}

impl Default for CriRuntimeConfig {
    fn default() -> Self {
        Self {
            log_root: PathBuf::from(DEFAULT_LOG_ROOT),
            cgroup_parent: String::new(),
            timeouts: CriTimeouts::default(),
        }
    }
}

type Result<T, E = rk_kubelet::Error> = core::result::Result<T, E>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cold]
#[inline(never)]
fn kerr(kind: ErrorKind, msg: impl Into<String>) -> rk_kubelet::Error {
    rk_kubelet::Error::new(kind, msg)
}

/// `NotFound` → `Ok(())`.
fn ok_if_gone(r: Result<(), CriError>) -> Result<()> {
    match r {
        Err(e) if e.is_not_found() => Ok(()),
        other => other.map_err(rk_kubelet::Error::from),
    }
}

fn ns_to_u64(ns: i64) -> u64 {
    u64::try_from(ns).unwrap_or(0)
}

fn flag(v: bool) -> String {
    if v { "true" } else { "false" }.to_owned()
}

/// Capability bitmask → CRI add-list (prefixed names, unknown bits dropped).
#[must_use]
pub fn capability_names(mask: u64) -> Vec<String> {
    CAPABILITY_NAMES
        .iter()
        .enumerate()
        .filter(|(bit, _)| u32::try_from(*bit).is_ok_and(|b| mask & (1u64 << b) != 0))
        .map(|(_, n)| (*n).to_owned())
        .collect()
}

/// CRI view of the cgroup limits (`0` = unlimited everywhere).
#[must_use]
pub fn linux_resources(r: &ResourceLimits) -> LinuxContainerResources {
    let mut unified = BTreeMap::new();
    if r.pids_max > 0 {
        unified.insert("pids.max".to_owned(), r.pids_max.to_string());
    }
    LinuxContainerResources {
        cpu_period: if r.cpu_quota_us > 0 {
            i64::from(r.cpu_period_us)
        } else {
            0
        },
        cpu_quota: i64::from(r.cpu_quota_us),
        memory_limit_in_bytes: i64::try_from(r.memory_max).unwrap_or(i64::MAX),
        unified,
        ..LinuxContainerResources::default()
    }
}

/// CRI security context of a container in a sandbox with `ns` namespaces.
#[must_use]
pub fn security_context(s: &SecurityConfig, ns: NamespaceOption) -> LinuxContainerSecurityContext {
    let capabilities = (!s.privileged).then(|| Capability {
        add_capabilities: capability_names(s.capabilities),
        drop_capabilities: vec!["ALL".to_owned()],
    });
    LinuxContainerSecurityContext {
        capabilities,
        privileged: s.privileged,
        namespace_options: Some(ns),
        run_as_user: Some(Int64Value {
            value: i64::from(s.uid),
        }),
        run_as_group: Some(Int64Value {
            value: i64::from(s.gid),
        }),
        readonly_rootfs: s.readonly_rootfs,
        supplemental_groups: s.groups.iter().map(|g| i64::from(*g)).collect(),
        no_new_privs: s.no_new_privs,
    }
}

/// Namespace modes of a pod (upstream `kuberuntime` mapping).
#[must_use]
pub fn namespace_options(host_network: bool, share_pid: bool) -> NamespaceOption {
    NamespaceOption {
        network: if host_network {
            NamespaceMode::Node
        } else {
            NamespaceMode::Pod
        } as i32,
        pid: if share_pid {
            NamespaceMode::Pod
        } else {
            NamespaceMode::Container
        } as i32,
        ipc: NamespaceMode::Pod as i32,
        target_id: String::new(),
    }
}

/// `<log_root>/<namespace>_<name>_<uid>` (upstream `BuildPodLogsDirectory`).
#[must_use]
pub fn pod_log_directory(log_root: &Path, namespace: &str, name: &str, uid: &str) -> PathBuf {
    log_root.join(format!("{namespace}_{name}_{uid}"))
}

/// Upstream exit `reason` when the runtime reports none.
fn exit_reason(st: &ContainerStatus) -> String {
    if !st.reason.is_empty() {
        return st.reason.clone();
    }
    if st.state() == ContainerState::ContainerUnknown {
        return "ContainerStatusUnknown".to_owned();
    }
    if st.exit_code == 0 {
        "Completed"
    } else {
        "Error"
    }
    .to_owned()
}

/// Kubelet view of one CRI container (`None` without our id label).
#[must_use]
pub fn container_info(c: &Container, st: &ContainerStatus) -> Option<ContainerInfo> {
    let id = c.labels.get(LABEL_CONTAINER_ID)?;
    let pod_uid = c.labels.get(LABEL_POD_UID)?;
    let meta = st.metadata.as_ref().or(c.metadata.as_ref());
    let state = match st.state() {
        ContainerState::ContainerCreated => ContainerRunState::Created,
        ContainerState::ContainerRunning => ContainerRunState::Running,
        ContainerState::ContainerExited | ContainerState::ContainerUnknown => {
            ContainerRunState::Exited
        }
    };
    let exit = (state == ContainerRunState::Exited).then(|| {
        let signal = if (129..160).contains(&st.exit_code) {
            st.exit_code - 128
        } else {
            0
        };
        ContainerExit {
            code: st.exit_code,
            signal,
            reason: exit_reason(st),
            finished_ns: ns_to_u64(st.finished_at),
        }
    });
    Some(ContainerInfo {
        id: id.clone(),
        pod_uid: pod_uid.clone(),
        name: meta.map_or_else(String::new, |m| m.name.clone()),
        attempt: meta.map_or(0, |m| m.attempt),
        state,
        created_ns: ns_to_u64(st.created_at.max(c.created_at)),
        started_ns: ns_to_u64(st.started_at),
        exit,
    })
}

/// Bounded concatenation of exec output (each stream ≤ [`EXEC_OUTPUT_LIMIT`]).
#[must_use]
pub fn exec_output(stdout: &[u8], stderr: &[u8]) -> Vec<u8> {
    let out = stdout
        .get(..stdout.len().min(EXEC_OUTPUT_LIMIT))
        .unwrap_or_default();
    let err = stderr
        .get(..stderr.len().min(EXEC_OUTPUT_LIMIT))
        .unwrap_or_default();
    let mut v = Vec::with_capacity(out.len() + err.len());
    v.extend_from_slice(out);
    v.extend_from_slice(err);
    v
}

fn managed_selector() -> BTreeMap<String, String> {
    BTreeMap::from([(LABEL_MANAGED.to_owned(), "true".to_owned())])
}

fn pod_selector(pod_uid: &str) -> BTreeMap<String, String> {
    let mut s = managed_selector();
    s.insert(LABEL_POD_UID.to_owned(), pod_uid.to_owned());
    s
}

/// [`PodRuntime`] over one CRI v1 endpoint (see the module docs).
#[derive(Debug)]
pub struct CriPodRuntime {
    client: CriClient,
    cfg: CriRuntimeConfig,
    /// Kubelet container id → (CRI container id, pod UID).
    ids: Mutex<HashMap<String, (String, String)>>,
}

impl CriPodRuntime {
    /// Wraps an existing client.
    #[must_use]
    pub fn new(client: CriClient, cfg: CriRuntimeConfig) -> Self {
        Self {
            client,
            cfg,
            ids: Mutex::new(HashMap::new()),
        }
    }

    /// Verifies `endpoint` and connects (lazily) to it. Must run inside a
    /// Tokio runtime.
    ///
    /// # Errors
    /// [`EndpointError`] if the socket fails verification.
    pub fn connect(endpoint: CriEndpoint, cfg: CriRuntimeConfig) -> Result<Self, EndpointError> {
        let client = CriClient::connect(endpoint, cfg.timeouts)?;
        Ok(Self::new(client, cfg))
    }

    /// The CRI client (image / streaming calls not covered by [`PodRuntime`]).
    #[must_use]
    pub fn client(&self) -> &CriClient {
        &self.client
    }

    /// Every managed sandbox of `pod_uid` (newest last).
    async fn sandboxes_of(&self, pod_uid: &str) -> Result<Vec<PodSandbox>> {
        let filter = PodSandboxFilter {
            label_selector: pod_selector(pod_uid),
            ..PodSandboxFilter::default()
        };
        let mut v = self.client.list_pod_sandbox(Some(filter)).await?;
        v.sort_by_key(|s| s.created_at);
        Ok(v)
    }

    /// The newest Ready sandbox of `pod_uid`.
    async fn ready_sandbox(&self, pod_uid: &str) -> Result<Option<PodSandbox>> {
        Ok(self
            .sandboxes_of(pod_uid)
            .await?
            .into_iter()
            .rev()
            .find(|s| s.state() == PodSandboxState::SandboxReady))
    }

    /// Builds the `PodSandboxConfig` for `cfg` / `attempt`.
    fn sandbox_config(&self, cfg: &SandboxConfig, attempt: u32) -> PodSandboxConfig {
        let mut labels = pod_selector(&cfg.pod_uid);
        labels.insert(LABEL_POD_NAME.to_owned(), cfg.name.clone());
        labels.insert(LABEL_POD_NAMESPACE.to_owned(), cfg.namespace.clone());
        let annotations = BTreeMap::from([
            (ANNOTATION_HOST_NETWORK.to_owned(), flag(cfg.host_network)),
            (ANNOTATION_SHARE_PID.to_owned(), flag(cfg.share_pid)),
            (ANNOTATION_HOSTNAME.to_owned(), cfg.hostname.clone()),
        ]);
        PodSandboxConfig {
            metadata: Some(PodSandboxMetadata {
                name: cfg.name.clone(),
                uid: cfg.pod_uid.clone(),
                namespace: cfg.namespace.clone(),
                attempt,
            }),
            // A hostNetwork pod keeps the node's hostname (upstream).
            hostname: if cfg.host_network {
                String::new()
            } else {
                cfg.hostname.clone()
            },
            log_directory: pod_log_directory(
                &self.cfg.log_root,
                &cfg.namespace,
                &cfg.name,
                &cfg.pod_uid,
            )
            .to_string_lossy()
            .into_owned(),
            labels,
            annotations,
            linux: Some(LinuxPodSandboxConfig {
                cgroup_parent: self.cfg.cgroup_parent.clone(),
                security_context: Some(LinuxSandboxSecurityContext {
                    namespace_options: Some(namespace_options(cfg.host_network, cfg.share_pid)),
                    privileged: false,
                }),
            }),
        }
    }

    /// Reconstructs the creation-time [`SandboxConfig`] of a listed sandbox.
    fn sandbox_config_of(sb: &PodSandbox) -> SandboxConfig {
        let meta = sb.metadata.clone().unwrap_or_default();
        let ann = |k: &str| sb.annotations.get(k).map(String::as_str);
        SandboxConfig {
            pod_uid: sb.labels.get(LABEL_POD_UID).cloned().unwrap_or(meta.uid),
            name: meta.name,
            namespace: meta.namespace,
            hostname: ann(ANNOTATION_HOSTNAME).unwrap_or_default().to_owned(),
            host_network: ann(ANNOTATION_HOST_NETWORK) == Some("true"),
            share_pid: ann(ANNOTATION_SHARE_PID) == Some("true"),
            runtime_handler: String::new(),
        }
    }

    /// CRI container id of kubelet container `id` (`None` if unknown).
    async fn cri_id(&self, id: &str) -> Result<Option<String>> {
        if let Some((c, _)) = lock(&self.ids).get(id).cloned() {
            return Ok(Some(c));
        }
        let mut selector = managed_selector();
        selector.insert(LABEL_CONTAINER_ID.to_owned(), id.to_owned());
        let filter = ContainerFilter {
            label_selector: selector,
            ..ContainerFilter::default()
        };
        let Some(found) = self
            .client
            .list_containers(Some(filter))
            .await?
            .into_iter()
            .max_by_key(|c| c.created_at)
        else {
            return Ok(None);
        };
        let pod_uid = found.labels.get(LABEL_POD_UID).cloned().unwrap_or_default();
        let entry = (id.to_owned(), (found.id.clone(), pod_uid));
        lock(&self.ids).insert(entry.0, entry.1);
        Ok(Some(found.id))
    }

    async fn require_cri_id(&self, id: &str) -> Result<String> {
        self.cri_id(id)
            .await?
            .ok_or_else(|| kerr(ErrorKind::NotFound, format!("container {id} not found")))
    }

    /// Ensures `image` is present in the runtime's image store.
    async fn ensure_image(&self, image: &str, sandbox: &PodSandboxConfig) -> Result<String> {
        if let Some(img) = self.client.image_status(image).await? {
            return Ok(img.id);
        }
        Ok(self
            .client
            .pull_image(image, None, Some(sandbox.clone()))
            .await?)
    }

    /// Streaming URL for `kubectl exec` (`Exec`).
    ///
    /// # Errors
    /// `NotFound` for an unknown container, or the runtime's error.
    pub async fn exec_url(
        &self,
        id: &str,
        cmd: &[String],
        tty: bool,
        stdin: bool,
        stdout: bool,
        stderr: bool,
    ) -> Result<String> {
        let container_id = self.require_cri_id(id).await?;
        let req = ExecRequest {
            container_id,
            cmd: cmd.to_vec(),
            tty,
            stdin,
            stdout,
            stderr,
        };
        Ok(self.client.exec(req).await?)
    }

    /// Streaming URL for `kubectl attach` (`Attach`).
    ///
    /// # Errors
    /// `NotFound` for an unknown container, or the runtime's error.
    pub async fn attach_url(
        &self,
        id: &str,
        tty: bool,
        stdin: bool,
        stdout: bool,
        stderr: bool,
    ) -> Result<String> {
        let container_id = self.require_cri_id(id).await?;
        let req = AttachRequest {
            container_id,
            stdin,
            tty,
            stdout,
            stderr,
        };
        Ok(self.client.attach(req).await?)
    }

    /// Streaming URL for `kubectl port-forward` (`PortForward`).
    ///
    /// # Errors
    /// `NotFound` without a Ready sandbox, or the runtime's error.
    pub async fn port_forward_url(&self, pod_uid: &str, ports: &[i32]) -> Result<String> {
        let Some(sb) = self.ready_sandbox(pod_uid).await? else {
            return Err(kerr(
                ErrorKind::NotFound,
                format!("no ready sandbox for pod {pod_uid}"),
            ));
        };
        Ok(self.client.port_forward(&sb.id, ports).await?)
    }

    /// Builds the CRI `CreateContainerRequest` for `cfg` in sandbox `sb`.
    ///
    /// # Errors
    /// [`ErrorKind::Unsupported`] for a `subPath` mount,
    /// [`ErrorKind::Config`] for a relative host path or a log path outside
    /// the sandbox log directory.
    pub fn container_request(
        &self,
        cfg: &ContainerConfig,
        sb: &PodSandbox,
        image_ref: &str,
    ) -> Result<CreateContainerRequest> {
        let sandbox_cfg = Self::sandbox_config_of(sb);
        let attempt = sb.metadata.as_ref().map_or(0, |m| m.attempt);
        let sandbox_config = self.sandbox_config(&sandbox_cfg, attempt);
        let mut mounts = Vec::with_capacity(cfg.mounts.len());
        for m in &cfg.mounts {
            if !m.sub_path.is_empty() {
                return Err(kerr(
                    ErrorKind::Unsupported,
                    format!(
                        "subPath {:?} for {:?} is not supported by the CRI runtime backend",
                        m.sub_path, m.container_path
                    ),
                ));
            }
            if !m.host_path.is_absolute() {
                return Err(kerr(
                    ErrorKind::Config,
                    format!("volume host path {:?} is not absolute", m.host_path),
                ));
            }
            mounts.push(CriMount {
                container_path: m.container_path.clone(),
                host_path: m.host_path.to_string_lossy().into_owned(),
                readonly: m.read_only,
                ..CriMount::default()
            });
        }
        let log_path = if cfg.log_path.is_empty() {
            String::new()
        } else {
            let dir = Path::new(&sandbox_config.log_directory);
            Path::new(&cfg.log_path)
                .strip_prefix(dir)
                .map_err(|_outside| {
                    kerr(
                        ErrorKind::Config,
                        format!(
                            "container log path {:?} is outside the sandbox log directory {:?}",
                            cfg.log_path, sandbox_config.log_directory
                        ),
                    )
                })?
                .to_string_lossy()
                .into_owned()
        };
        let mut labels = pod_selector(&cfg.pod_uid);
        labels.insert(LABEL_POD_NAME.to_owned(), cfg.pod_name.clone());
        labels.insert(LABEL_POD_NAMESPACE.to_owned(), cfg.pod_namespace.clone());
        labels.insert(LABEL_CONTAINER_NAME.to_owned(), cfg.name.clone());
        labels.insert(LABEL_CONTAINER_ID.to_owned(), cfg.id.clone());
        let ns = namespace_options(sandbox_cfg.host_network, sandbox_cfg.share_pid);
        let config = crate::proto::ContainerConfig {
            metadata: Some(ContainerMetadata {
                name: cfg.name.clone(),
                attempt: cfg.attempt,
            }),
            image: Some(crate::client::image_spec(image_ref)),
            // The kubelet already resolved entrypoint/cmd + command/args.
            command: cfg.argv.clone(),
            args: Vec::new(),
            working_dir: cfg.working_dir.clone(),
            envs: cfg
                .env
                .iter()
                .map(|(key, value)| KeyValue {
                    key: key.clone(),
                    value: value.clone(),
                })
                .collect(),
            mounts,
            labels,
            log_path,
            tty: cfg.tty,
            linux: Some(LinuxContainerConfig {
                resources: Some(linux_resources(&cfg.resources)),
                security_context: Some(security_context(&cfg.security, ns)),
            }),
            ..crate::proto::ContainerConfig::default()
        };
        Ok(CreateContainerRequest {
            pod_sandbox_id: sb.id.clone(),
            config: Some(config),
            sandbox_config: Some(sandbox_config),
        })
    }

    async fn create_sandbox_impl(&self, cfg: &SandboxConfig) -> Result<()> {
        let existing = self.sandboxes_of(&cfg.pod_uid).await?;
        if existing
            .iter()
            .any(|s| s.state() == PodSandboxState::SandboxReady)
        {
            return Ok(());
        }
        let attempt = u32::try_from(existing.len()).unwrap_or(u32::MAX);
        let config = self.sandbox_config(cfg, attempt);
        let remote = self.client.endpoint().remote_handler().to_owned();
        self.client.run_pod_sandbox(config, &remote).await?;
        Ok(())
    }

    async fn stop_sandbox_impl(&self, pod_uid: &str, grace: Duration) -> Result<()> {
        let filter = ContainerFilter {
            label_selector: pod_selector(pod_uid),
            ..ContainerFilter::default()
        };
        for c in self.client.list_containers(Some(filter)).await? {
            if c.state() == ContainerState::ContainerRunning {
                ok_if_gone(self.client.stop_container(&c.id, grace).await)?;
            }
        }
        for sb in self.sandboxes_of(pod_uid).await? {
            ok_if_gone(self.client.stop_pod_sandbox(&sb.id).await)?;
        }
        Ok(())
    }

    async fn remove_sandbox_impl(&self, pod_uid: &str) -> Result<()> {
        for sb in self.sandboxes_of(pod_uid).await? {
            // `RemovePodSandbox` forcibly removes the sandbox's containers.
            ok_if_gone(self.client.remove_pod_sandbox(&sb.id).await)?;
        }
        let filter = ContainerFilter {
            label_selector: pod_selector(pod_uid),
            ..ContainerFilter::default()
        };
        // Containers whose sandbox vanished first (runtime crash).
        for c in self.client.list_containers(Some(filter)).await? {
            ok_if_gone(self.client.remove_container(&c.id).await)?;
        }
        lock(&self.ids).retain(|_, (_, uid)| uid != pod_uid);
        Ok(())
    }

    async fn list_sandboxes_impl(&self) -> Result<Vec<SandboxInfo>> {
        let filter = PodSandboxFilter {
            label_selector: managed_selector(),
            ..PodSandboxFilter::default()
        };
        let mut by_uid: BTreeMap<String, PodSandbox> = BTreeMap::new();
        for sb in self.client.list_pod_sandbox(Some(filter)).await? {
            let Some(uid) = sb.labels.get(LABEL_POD_UID).cloned() else {
                continue;
            };
            // One entry per pod: a Ready sandbox wins, then the newest.
            let replace = by_uid.get(&uid).is_none_or(|cur| {
                let ready = |s: &PodSandbox| s.state() == PodSandboxState::SandboxReady;
                (ready(&sb), sb.created_at) > (ready(cur), cur.created_at)
            });
            if replace {
                by_uid.insert(uid, sb);
            }
        }
        Ok(by_uid
            .into_iter()
            .map(|(pod_uid, sb)| {
                let meta = sb.metadata.clone().unwrap_or_default();
                SandboxInfo {
                    pod_uid,
                    name: meta.name,
                    namespace: meta.namespace,
                    ready: sb.state() == PodSandboxState::SandboxReady,
                    created_ns: ns_to_u64(sb.created_at),
                }
            })
            .collect())
    }

    async fn create_container_impl(&self, cfg: &ContainerConfig) -> Result<()> {
        let Some(sb) = self.ready_sandbox(&cfg.pod_uid).await? else {
            return Err(kerr(
                ErrorKind::NotFound,
                format!("no ready sandbox for pod {}", cfg.pod_uid),
            ));
        };
        let image = if cfg.image.image.is_empty() {
            cfg.image.image_id.as_str()
        } else {
            cfg.image.image.as_str()
        };
        let attempt = sb.metadata.as_ref().map_or(0, |m| m.attempt);
        let sandbox_config = self.sandbox_config(&Self::sandbox_config_of(&sb), attempt);
        self.ensure_image(image, &sandbox_config).await?;
        let req = self.container_request(cfg, &sb, image)?;
        let cri = self.client.create_container(req).await?;
        let entry = (cfg.id.clone(), (cri, cfg.pod_uid.clone()));
        lock(&self.ids).insert(entry.0, entry.1);
        Ok(())
    }

    async fn stop_container_impl(&self, id: &str, grace: Duration) -> Result<()> {
        let Some(cri) = self.cri_id(id).await? else {
            return Ok(());
        };
        ok_if_gone(self.client.stop_container(&cri, grace).await)
    }

    async fn remove_container_impl(&self, id: &str) -> Result<()> {
        let Some(cri) = self.cri_id(id).await? else {
            return Ok(());
        };
        ok_if_gone(self.client.remove_container(&cri).await)?;
        lock(&self.ids).remove(id);
        Ok(())
    }

    async fn list_containers_impl(&self, pod_uid: Option<&str>) -> Result<Vec<ContainerInfo>> {
        let filter = ContainerFilter {
            label_selector: pod_uid.map_or_else(managed_selector, pod_selector),
            ..ContainerFilter::default()
        };
        let listed = self.client.list_containers(Some(filter)).await?;
        let mut out = Vec::with_capacity(listed.len());
        for c in &listed {
            let st = match self.client.container_status(&c.id).await {
                Ok(st) => st,
                // Removed between the listing and the status call.
                Err(e) if e.is_not_found() => continue,
                Err(e) => return Err(e.into()),
            };
            if let Some(info) = container_info(c, &st) {
                out.push(info);
            }
        }
        let fresh: Vec<(String, (String, String))> = listed
            .iter()
            .filter_map(|c| {
                let k = c.labels.get(LABEL_CONTAINER_ID)?;
                let uid = c.labels.get(LABEL_POD_UID)?;
                Some((k.clone(), (c.id.clone(), uid.clone())))
            })
            .collect();
        lock(&self.ids).extend(fresh);
        Ok(out)
    }

    async fn exec_sync_impl(
        &self,
        id: &str,
        cmd: &[String],
        timeout: Duration,
    ) -> Result<ExecResult> {
        let cri = self.require_cri_id(id).await?;
        match self.client.exec_sync(&cri, cmd, timeout).await {
            Ok(r) => Ok(ExecResult {
                exit_code: r.exit_code,
                output: exec_output(&r.stdout, &r.stderr),
                timed_out: false,
            }),
            Err(e) if e.code() == tonic::Code::DeadlineExceeded => Ok(ExecResult {
                exit_code: -1,
                output: Vec::new(),
                timed_out: true,
            }),
            Err(e) => Err(e.into()),
        }
    }

    async fn sandbox_ips_impl(&self, pod_uid: &str) -> Result<Option<Vec<String>>> {
        let Some(sb) = self.ready_sandbox(pod_uid).await? else {
            return Err(kerr(
                ErrorKind::NotFound,
                format!("no ready sandbox for pod {pod_uid}"),
            ));
        };
        let st = self.client.pod_sandbox_status(&sb.id).await?;
        let net = st.status.and_then(|s| s.network).unwrap_or_default();
        let ips = core::iter::once(net.ip)
            .chain(net.additional_ips.into_iter().map(|p| p.ip))
            .filter(|ip| !ip.is_empty())
            .collect();
        Ok(Some(ips))
    }
}

impl PodRuntime for CriPodRuntime {
    fn create_sandbox(
        &self,
        cfg: &SandboxConfig,
    ) -> impl core::future::Future<Output = Result<()>> + Send {
        Box::pin(self.create_sandbox_impl(cfg))
    }

    fn stop_sandbox(
        &self,
        pod_uid: &str,
        grace: Duration,
    ) -> impl core::future::Future<Output = Result<()>> + Send {
        Box::pin(self.stop_sandbox_impl(pod_uid, grace))
    }

    fn remove_sandbox(
        &self,
        pod_uid: &str,
    ) -> impl core::future::Future<Output = Result<()>> + Send {
        Box::pin(self.remove_sandbox_impl(pod_uid))
    }

    fn list_sandboxes(
        &self,
    ) -> impl core::future::Future<Output = Result<Vec<SandboxInfo>>> + Send {
        Box::pin(self.list_sandboxes_impl())
    }

    fn create_container(
        &self,
        cfg: &ContainerConfig,
    ) -> impl core::future::Future<Output = Result<()>> + Send {
        Box::pin(self.create_container_impl(cfg))
    }

    fn start_container(&self, id: &str) -> impl core::future::Future<Output = Result<()>> + Send {
        Box::pin(async move {
            let cri = self.require_cri_id(id).await?;
            Ok(self.client.start_container(&cri).await?)
        })
    }

    fn stop_container(
        &self,
        id: &str,
        grace: Duration,
    ) -> impl core::future::Future<Output = Result<()>> + Send {
        Box::pin(self.stop_container_impl(id, grace))
    }

    fn remove_container(&self, id: &str) -> impl core::future::Future<Output = Result<()>> + Send {
        Box::pin(self.remove_container_impl(id))
    }

    fn list_containers(
        &self,
        pod_uid: Option<&str>,
    ) -> impl core::future::Future<Output = Result<Vec<ContainerInfo>>> + Send {
        Box::pin(self.list_containers_impl(pod_uid))
    }

    fn exec_sync(
        &self,
        id: &str,
        cmd: &[String],
        timeout: Duration,
    ) -> impl core::future::Future<Output = Result<ExecResult>> + Send {
        Box::pin(self.exec_sync_impl(id, cmd, timeout))
    }

    fn sandbox_ips(
        &self,
        pod_uid: &str,
    ) -> impl core::future::Future<Output = Result<Option<Vec<String>>>> + Send {
        Box::pin(self.sandbox_ips_impl(pod_uid))
    }

    /// No CRI event stream: the kubelet relies on its periodic resync.
    fn take_events(&self) -> Option<mpsc::Receiver<RuntimeEvent>> {
        None
    }
}

/// Connects one [`CriPodRuntime`] per `cri:` handler entry
/// ([`HandlerSpec::parse`]) and registers them on a [`RuntimeRouter`] over
/// `default` (which also serves every `default_aliases` handler). Any other
/// handler fails closed. Must run inside a Tokio runtime.
///
/// # Errors
/// [`ErrorKind::Config`] for an invalid entry or a socket failing
/// verification, [`ErrorKind::Invalid`] for a duplicate handler.
pub fn cri_router<D: PodRuntime>(
    default: Arc<D>,
    default_aliases: &[&str],
    entries: &[&str],
    cfg: &CriRuntimeConfig,
) -> Result<RuntimeRouter<D, CriPodRuntime>> {
    let mut router = RuntimeRouter::new(default);
    for alias in default_aliases {
        router = router.with_default_handler(alias)?;
    }
    for entry in entries {
        let spec = HandlerSpec::parse(entry).map_err(|e| kerr(ErrorKind::Config, e.to_string()))?;
        let rt = CriPodRuntime::connect(spec.endpoint, cfg.clone())
            .map_err(|e| kerr(ErrorKind::Config, e.to_string()))?;
        router = router.with_handler(&spec.handler, Arc::new(rt))?;
    }
    Ok(router)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_bits_map_to_names() {
        assert_eq!(capability_names(0), Vec::<String>::new());
        assert_eq!(
            capability_names(1 | (1 << 21)),
            ["CAP_CHOWN", "CAP_SYS_ADMIN"]
        );
        assert_eq!(capability_names(1 << 40), ["CAP_CHECKPOINT_RESTORE"]);
        assert!(capability_names(1 << 63).is_empty(), "unknown bits dropped");
    }

    #[test]
    fn resources_and_namespaces() {
        let r = linux_resources(&ResourceLimits {
            memory_max: 64 << 20,
            cpu_quota_us: 50_000,
            cpu_period_us: 100_000,
            pids_max: 128,
        });
        assert_eq!(r.memory_limit_in_bytes, 64 << 20);
        assert_eq!((r.cpu_quota, r.cpu_period), (50_000, 100_000));
        assert_eq!(r.unified.get("pids.max").map(String::as_str), Some("128"));
        let unlimited = linux_resources(&ResourceLimits::default());
        assert_eq!((unlimited.cpu_quota, unlimited.cpu_period), (0, 0));
        assert!(unlimited.unified.is_empty());

        let host = namespace_options(true, true);
        assert_eq!(host.network, NamespaceMode::Node as i32);
        assert_eq!(host.pid, NamespaceMode::Pod as i32);
        let pod = namespace_options(false, false);
        assert_eq!(pod.network, NamespaceMode::Pod as i32);
        assert_eq!(pod.pid, NamespaceMode::Container as i32);
    }

    #[test]
    fn exec_output_is_bounded_per_stream() {
        let big = vec![b'o'; EXEC_OUTPUT_LIMIT + 5];
        let out = exec_output(&big, b"err");
        assert_eq!(out.len(), EXEC_OUTPUT_LIMIT + 3);
        assert!(out.ends_with(b"err"));
    }
}
