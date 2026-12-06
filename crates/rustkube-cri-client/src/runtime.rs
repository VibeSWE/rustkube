//! [`CriPodRuntime`]: the `rk-kubelet` [`PodRuntime`] over a CRI v1 runtime.
//!
//! Identity mapping (no side database, survives kubelet restarts): every
//! sandbox / container this backend creates carries the upstream kubelet
//! labels (`io.kubernetes.pod.{uid,name,namespace}`,
//! `io.kubernetes.container.name`) plus [`LABEL_MANAGED`],
//! [`LABEL_RUNTIME_HANDLER`] (handler provenance: the `RuntimeClass` handler
//! this backend serves) and, on containers, [`LABEL_CONTAINER_ID`] holding
//! the kubelet-chosen id (`rk_kubelet::runtime::container_id`). All lookups
//! go through CRI label selectors restricted to [`LABEL_MANAGED`] **and**
//! this backend's [`LABEL_RUNTIME_HANDLER`]; sandboxes are additionally
//! checked against the CRI-reported `runtime_handler`. So sandboxes owned by
//! another client of the same runtime (e.g. K3s's own kubelet) — or by
//! another handler entry on the same socket (`#runc` vs `#kata`) — are
//! never listed, reused, stopped or removed. Small id caches only save
//! round trips.
//!
//! Semantics:
//! * `create_sandbox` is idempotent (a Ready sandbox of the pod *with this
//!   handler's provenance* is reused); a retry after a failed one uses the
//!   next `attempt` (numbered across every handler, so CRI sandbox names
//!   never collide).
//! * The sandbox is `privileged` when any container of the pod is
//!   ([`SandboxConfig::privileged`]).
//! * Containers are created from the image the kubelet authorized
//!   ([`ContainerConfig::image`]`.image_id`, digest-pinned): the runtime's
//!   image is looked up / pulled by that digest, verified against it
//!   ([`image_matches`]) and the container is created by the runtime's
//!   image id; `imagePullPolicy: Never` never pulls.
//! * Whole-volume mounts are handed over as host paths only after
//!   [`rk_kubelet::runtime::Mount::verify_host_path`] proved the symlink-free
//!   path still names the pinned volume root; the proof is repeated right
//!   before `StartContainer` (the runtime binds at start).
//! * `CONTAINER_UNKNOWN` is reported as
//!   [`ContainerRunState::Unknown`] (never a success).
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
//! * Whole-volume host paths: between the last identity proof (right before
//!   `StartContainer`) and the runtime's own bind, the runtime resolves the
//!   path itself; the kubelet owns every path it hands over (no container
//!   can write them), and a path found replaced is never started.
//! * Image pulls through CRI are anonymous: pod `imagePullSecrets` are not
//!   part of the [`PodRuntime`] container request.
//! * No CRI event stream (`GetContainerEvents`): the kubelet relies on its
//!   periodic pod resync.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use rk_kubelet::ErrorKind;
use rk_kubelet::router::RuntimeRouter;
use rk_kubelet::runtime::{
    ContainerConfig, ContainerExit, ContainerInfo, ContainerRunState, ExecResult, Mount,
    PodRuntime, ResourceLimits, RuntimeEvent, SandboxConfig, SandboxInfo, SecurityConfig,
};
use tokio::sync::mpsc;

use crate::client::{CriClient, CriTimeouts};
use crate::endpoint::{CriEndpoint, EndpointError, HandlerSpec};
use crate::error::CriError;
use crate::proto::{
    AttachRequest, Capability, Container, ContainerFilter, ContainerMetadata, ContainerState,
    ContainerStatus, CreateContainerRequest, ExecRequest, Image, ImageSpec, Int64Value, KeyValue,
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
/// Handler provenance: the `RuntimeClass` handler of the backend that
/// created the sandbox / container ([`CriPodRuntime::handler`]).
pub const LABEL_RUNTIME_HANDLER: &str = "io.rustkube.runtime-handler";
/// Sandbox annotation: the sandbox is privileged ([`SandboxConfig::privileged`]).
pub const ANNOTATION_PRIVILEGED: &str = "io.rustkube.privileged";
/// Sandbox annotation: `spec.hostNetwork` (`"true"` / `"false"`).
pub const ANNOTATION_HOST_NETWORK: &str = "io.rustkube.host-network";
/// Sandbox annotation: `spec.shareProcessNamespace`.
pub const ANNOTATION_SHARE_PID: &str = "io.rustkube.share-pid";
/// Sandbox annotation: the requested hostname.
pub const ANNOTATION_HOSTNAME: &str = "io.rustkube.hostname";

/// Upstream default masked paths for `procMount: Default`
/// (`pkg/securitycontext` `defaultMaskedPaths`, Kubernetes v1.37, kept in
/// sync with moby); [`default_masked_paths`] adds the node's per-CPU
/// `thermal_throttle` directories like upstream.
pub const DEFAULT_MASKED_PATHS: [&str; 12] = [
    "/proc/asound",
    "/proc/acpi",
    "/proc/interrupts",
    "/proc/kcore",
    "/proc/keys",
    "/proc/latency_stats",
    "/proc/timer_list",
    "/proc/timer_stats",
    "/proc/sched_debug",
    "/proc/scsi",
    "/sys/firmware",
    "/sys/devices/virtual/powercap",
];

/// Upstream default read-only paths for `procMount: Default`
/// (`pkg/securitycontext` `defaultReadonlyPaths`, Kubernetes v1.37).
pub const DEFAULT_READONLY_PATHS: [&str; 5] = [
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/sys",
    "/proc/sysrq-trigger",
];

/// Largest CPU number considered for `thermal_throttle` masking.
const MAX_CPUS: u32 = 8192;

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

/// CPU numbers of a sysfs CPU list (`0-3,8,10-11`); malformed entries and
/// CPUs above an internal bound are skipped (upstream `cpuset.Parse`).
#[must_use]
pub fn parse_cpu_list(list: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for part in list.trim().split(',').filter(|p| !p.is_empty()) {
        let (lo, hi) = part.split_once('-').unwrap_or((part, part));
        let (Ok(lo), Ok(hi)) = (lo.trim().parse::<u32>(), hi.trim().parse::<u32>()) else {
            continue;
        };
        out.extend(lo..=hi.min(MAX_CPUS));
    }
    out
}

/// Masked paths for `procMount: Default`: [`DEFAULT_MASKED_PATHS`] plus
/// every existing `/sys/devices/system/cpu/cpu<N>/thermal_throttle` of the
/// node's possible CPUs (upstream `defaultMaskedPaths`, computed once).
#[must_use]
pub fn default_masked_paths() -> &'static [String] {
    static PATHS: OnceLock<Vec<String>> = OnceLock::new();
    PATHS.get_or_init(|| {
        let mut v: Vec<String> = DEFAULT_MASKED_PATHS
            .iter()
            .map(|p| (*p).to_owned())
            .collect();
        let possible =
            std::fs::read_to_string("/sys/devices/system/cpu/possible").unwrap_or_default();
        for cpu in parse_cpu_list(&possible) {
            let p = format!("/sys/devices/system/cpu/cpu{cpu}/thermal_throttle");
            if Path::new(&p).exists() {
                v.push(p);
            }
        }
        v
    })
}

/// CRI security context of a container in a sandbox with `ns` namespaces.
///
/// `procMount: Default` sends upstream's masked / read-only path lists
/// ([`default_masked_paths`], [`DEFAULT_READONLY_PATHS`]); only `Unmasked`
/// sends empty lists (a runtime with proc-mount support applies the
/// client's lists verbatim, so omitting them would unmask `/proc`).
#[must_use]
pub fn security_context(s: &SecurityConfig, ns: NamespaceOption) -> LinuxContainerSecurityContext {
    let capabilities = (!s.privileged).then(|| Capability {
        add_capabilities: capability_names(s.capabilities),
        drop_capabilities: vec!["ALL".to_owned()],
    });
    let (masked_paths, readonly_paths) = if s.unmasked_proc_mount {
        (Vec::new(), Vec::new())
    } else {
        (
            default_masked_paths().to_vec(),
            DEFAULT_READONLY_PATHS
                .iter()
                .map(|p| (*p).to_owned())
                .collect(),
        )
    };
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
        masked_paths,
        readonly_paths,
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
    // `CONTAINER_UNKNOWN` stays indeterminate: its protobuf `exit_code`
    // (default 0) is never reported as an exit, so it never "succeeds".
    let state = match st.state() {
        ContainerState::ContainerCreated => ContainerRunState::Created,
        ContainerState::ContainerRunning => ContainerRunState::Running,
        ContainerState::ContainerExited => ContainerRunState::Exited,
        ContainerState::ContainerUnknown => ContainerRunState::Unknown,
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

/// The digest of a digest-pinned reference (`repo@sha256:…` → `sha256:…`).
fn ref_digest(r: &str) -> Option<&str> {
    r.rsplit_once('@').map(|(_, d)| d).filter(|d| !d.is_empty())
}

/// `true` when the runtime's `img` is the image the kubelet authorized
/// (`authorized` = [`rk_kubelet::runtime::ImageRef::image_id`]): for a
/// digest-pinned `repo@sha256:…` one of `img.repo_digests` must carry that
/// digest; any other non-empty id must equal `img.id` or a repo digest.
/// An empty `authorized` id (nothing resolved) matches.
#[must_use]
pub fn image_matches(img: &Image, authorized: &str) -> bool {
    if authorized.is_empty() {
        return true;
    }
    match ref_digest(authorized) {
        Some(d) => img.repo_digests.iter().any(|r| ref_digest(r) == Some(d)),
        None => img.id == authorized || img.repo_digests.iter().any(|r| r == authorized),
    }
}

#[cold]
#[inline(never)]
fn digest_mismatch(cfg: &ContainerConfig, img: &Image) -> rk_kubelet::Error {
    kerr(
        ErrorKind::Image,
        format!(
            "image {:?} in the CRI runtime (id {}, digests {:?}) is not the image the kubelet authorized ({})",
            cfg.image.image, img.id, img.repo_digests, cfg.image.image_id
        ),
    )
}

/// [`PodRuntime`] over one CRI v1 endpoint (see the module docs).
#[derive(Debug)]
pub struct CriPodRuntime {
    client: CriClient,
    cfg: CriRuntimeConfig,
    /// `RuntimeClass` handler this backend serves (provenance label value).
    handler: String,
    /// Kubelet container id → (CRI container id, pod UID).
    ids: Mutex<HashMap<String, (String, String)>>,
    /// Kubelet container id → its pinned mounts, re-verified right before
    /// `StartContainer` ([`Mount::verify_host_path`]).
    pins: Mutex<HashMap<String, Vec<Mount>>>,
}

impl CriPodRuntime {
    /// Wraps an existing client; the handler is the endpoint spec
    /// (`cri:<socket>[#remote]`, the bare handler form).
    #[must_use]
    pub fn new(client: CriClient, cfg: CriRuntimeConfig) -> Self {
        let handler = client.endpoint().to_string();
        Self::named(handler, client, cfg)
    }

    /// Wraps an existing client serving `RuntimeClass` handler `handler`.
    #[must_use]
    pub fn named(handler: impl Into<String>, client: CriClient, cfg: CriRuntimeConfig) -> Self {
        Self {
            client,
            cfg,
            handler: handler.into(),
            ids: Mutex::new(HashMap::new()),
            pins: Mutex::new(HashMap::new()),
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

    /// [`Self::connect`] serving `RuntimeClass` handler `handler`.
    ///
    /// # Errors
    /// [`EndpointError`] if the socket fails verification.
    pub fn connect_named(
        handler: impl Into<String>,
        endpoint: CriEndpoint,
        cfg: CriRuntimeConfig,
    ) -> Result<Self, EndpointError> {
        let client = CriClient::connect(endpoint, cfg.timeouts)?;
        Ok(Self::named(handler, client, cfg))
    }

    /// The CRI client (image / streaming calls not covered by [`PodRuntime`]).
    #[must_use]
    pub fn client(&self) -> &CriClient {
        &self.client
    }

    /// The `RuntimeClass` handler this backend serves ([`LABEL_RUNTIME_HANDLER`]).
    #[must_use]
    pub fn handler(&self) -> &str {
        &self.handler
    }

    /// Selects everything this backend created: [`LABEL_MANAGED`] and this
    /// handler's [`LABEL_RUNTIME_HANDLER`].
    fn managed_selector(&self) -> BTreeMap<String, String> {
        BTreeMap::from([
            (LABEL_MANAGED.to_owned(), "true".to_owned()),
            (LABEL_RUNTIME_HANDLER.to_owned(), self.handler.clone()),
        ])
    }

    fn pod_selector(&self, pod_uid: &str) -> BTreeMap<String, String> {
        let mut s = self.managed_selector();
        s.insert(LABEL_POD_UID.to_owned(), pod_uid.to_owned());
        s
    }

    /// Handler provenance of a listed sandbox: our labels and — when both
    /// sides name one — the CRI-reported `runtime_handler` equal to the
    /// remote handler this backend requests.
    fn owns_sandbox(&self, sb: &PodSandbox) -> bool {
        let label = |k: &str| sb.labels.get(k).map(String::as_str);
        let remote = self.client.endpoint().remote_handler();
        label(LABEL_MANAGED) == Some("true")
            && label(LABEL_RUNTIME_HANDLER) == Some(self.handler.as_str())
            && (remote.is_empty() || sb.runtime_handler.is_empty() || sb.runtime_handler == remote)
    }

    /// Every sandbox of `pod_uid` this backend owns (newest last).
    async fn sandboxes_of(&self, pod_uid: &str) -> Result<Vec<PodSandbox>> {
        let filter = PodSandboxFilter {
            label_selector: self.pod_selector(pod_uid),
            ..PodSandboxFilter::default()
        };
        let mut v: Vec<PodSandbox> = self
            .client
            .list_pod_sandbox(Some(filter))
            .await?
            .into_iter()
            .filter(|s| self.owns_sandbox(s))
            .collect();
        v.sort_by_key(|s| s.created_at);
        Ok(v)
    }

    /// The next free sandbox `attempt` of `pod_uid` across every
    /// rustkube-managed handler on this runtime (CRI sandbox names embed the
    /// attempt and must stay unique per pod).
    async fn next_attempt(&self, pod_uid: &str) -> Result<u32> {
        let filter = PodSandboxFilter {
            label_selector: BTreeMap::from([
                (LABEL_MANAGED.to_owned(), "true".to_owned()),
                (LABEL_POD_UID.to_owned(), pod_uid.to_owned()),
            ]),
            ..PodSandboxFilter::default()
        };
        Ok(self
            .client
            .list_pod_sandbox(Some(filter))
            .await?
            .iter()
            .filter_map(|s| s.metadata.as_ref().map(|m| m.attempt))
            .max()
            .map_or(0, |a| a.saturating_add(1)))
    }

    fn sandbox_info(&self, pod_uid: String, sb: &PodSandbox) -> SandboxInfo {
        let meta = sb.metadata.clone().unwrap_or_default();
        SandboxInfo {
            pod_uid,
            name: meta.name,
            namespace: meta.namespace,
            ready: sb.state() == PodSandboxState::SandboxReady,
            created_ns: ns_to_u64(sb.created_at),
            runtime_handler: self.handler.clone(),
        }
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
        let mut labels = self.pod_selector(&cfg.pod_uid);
        labels.insert(LABEL_POD_NAME.to_owned(), cfg.name.clone());
        labels.insert(LABEL_POD_NAMESPACE.to_owned(), cfg.namespace.clone());
        let annotations = BTreeMap::from([
            (ANNOTATION_HOST_NETWORK.to_owned(), flag(cfg.host_network)),
            (ANNOTATION_SHARE_PID.to_owned(), flag(cfg.share_pid)),
            (ANNOTATION_HOSTNAME.to_owned(), cfg.hostname.clone()),
            (ANNOTATION_PRIVILEGED.to_owned(), flag(cfg.privileged)),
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
                    // Upstream `HasPrivilegedContainer`: containerd refuses a
                    // privileged container in an unprivileged sandbox.
                    privileged: cfg.privileged,
                }),
            }),
        }
    }

    /// Reconstructs the creation-time [`SandboxConfig`] of a listed sandbox.
    fn sandbox_config_of(&self, sb: &PodSandbox) -> SandboxConfig {
        let meta = sb.metadata.clone().unwrap_or_default();
        let ann = |k: &str| sb.annotations.get(k).map(String::as_str);
        SandboxConfig {
            pod_uid: sb.labels.get(LABEL_POD_UID).cloned().unwrap_or(meta.uid),
            name: meta.name,
            namespace: meta.namespace,
            hostname: ann(ANNOTATION_HOSTNAME).unwrap_or_default().to_owned(),
            host_network: ann(ANNOTATION_HOST_NETWORK) == Some("true"),
            share_pid: ann(ANNOTATION_SHARE_PID) == Some("true"),
            runtime_handler: self.handler.clone(),
            privileged: ann(ANNOTATION_PRIVILEGED) == Some("true"),
        }
    }

    /// CRI container id of kubelet container `id` (`None` if unknown).
    async fn cri_id(&self, id: &str) -> Result<Option<String>> {
        if let Some((c, _)) = lock(&self.ids).get(id).cloned() {
            return Ok(Some(c));
        }
        let mut selector = self.managed_selector();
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

    /// Resolves the runtime's copy of the image the kubelet authorized
    /// ([`ContainerConfig::image`]) and returns its runtime image id (what
    /// the container is created from).
    ///
    /// Lookup / pull go by the digest-pinned `image_id` (the mutable tag
    /// only as a lookup fallback); every candidate must pass
    /// [`image_matches`]. `Always` skips the lookup, `Never` never pulls.
    ///
    /// # Errors
    /// [`ErrorKind::ImageNeverPull`] under `Never` without a local copy,
    /// [`ErrorKind::Image`] for a digest mismatch, or the runtime's error.
    async fn ensure_image(
        &self,
        cfg: &ContainerConfig,
        sandbox: &PodSandboxConfig,
    ) -> Result<String> {
        let authorized = cfg.image.image_id.as_str();
        let name = cfg.image.image.as_str();
        let pinned = if ref_digest(authorized).is_some() {
            authorized
        } else {
            ""
        };
        let pull_ref = [pinned, name, authorized]
            .into_iter()
            .find(|r| !r.is_empty())
            .ok_or_else(|| {
                kerr(
                    ErrorKind::Config,
                    format!("container {:?} has no image", cfg.name),
                )
            })?;
        let policy = cfg.image_pull_policy.as_str();
        if policy != "Always" {
            let mut mismatch = None;
            for r in [pinned, name] {
                if r.is_empty() {
                    continue;
                }
                if let Some(img) = self.client.image_status(r).await? {
                    if image_matches(&img, authorized) {
                        return Ok(img.id);
                    }
                    mismatch.get_or_insert(img);
                }
            }
            if policy == "Never" {
                return Err(match mismatch {
                    Some(img) => digest_mismatch(cfg, &img),
                    None => kerr(
                        ErrorKind::ImageNeverPull,
                        format!(
                            "Container image {name:?} is not present with pull policy of Never"
                        ),
                    ),
                });
            }
        }
        let image_ref = self
            .client
            .pull_image(pull_ref, None, Some(sandbox.clone()))
            .await?;
        let Some(img) = self.client.image_status(&image_ref).await? else {
            return Err(kerr(
                ErrorKind::Image,
                format!("pulled image {pull_ref:?} ({image_ref}) is not present in the runtime"),
            ));
        };
        if !image_matches(&img, authorized) {
            return Err(digest_mismatch(cfg, &img));
        }
        // `PullImageResponse.image_ref` and `Image.id` name the same image.
        Ok(if img.id.is_empty() { image_ref } else { img.id })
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

    /// Builds the CRI `CreateContainerRequest` for `cfg` in sandbox `sb`,
    /// creating it from runtime image id `image_ref`.
    ///
    /// # Errors
    /// [`ErrorKind::Unsupported`] for a `subPath` mount,
    /// [`ErrorKind::Volume`] for a mount whose host path no longer names
    /// its pinned volume root ([`Mount::verify_host_path`]: unpinned,
    /// symlinked, replaced), [`ErrorKind::Config`] for a relative host path
    /// or a log path outside the sandbox log directory.
    pub fn container_request(
        &self,
        cfg: &ContainerConfig,
        sb: &PodSandbox,
        image_ref: &str,
    ) -> Result<CreateContainerRequest> {
        let sandbox_cfg = self.sandbox_config_of(sb);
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
            // The CRI boundary carries a path, not the pinned fd: the path
            // must still be the pinned root, reached without any symlink.
            m.verify_host_path()?;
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
        let mut labels = self.pod_selector(&cfg.pod_uid);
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
            // Created from the verified runtime image id; the user's
            // (mutable) reference is informational only.
            image: Some(ImageSpec {
                image: image_ref.to_owned(),
                user_specified_image: cfg.image.image.clone(),
                ..ImageSpec::default()
            }),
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
        // Only a Ready sandbox with THIS handler's provenance is reused.
        let existing = self.sandboxes_of(&cfg.pod_uid).await?;
        if existing
            .iter()
            .any(|s| s.state() == PodSandboxState::SandboxReady)
        {
            return Ok(());
        }
        let attempt = self.next_attempt(&cfg.pod_uid).await?;
        let config = self.sandbox_config(cfg, attempt);
        let remote = self.client.endpoint().remote_handler().to_owned();
        self.client.run_pod_sandbox(config, &remote).await?;
        Ok(())
    }

    async fn stop_sandbox_impl(&self, pod_uid: &str, grace: Duration) -> Result<()> {
        let filter = ContainerFilter {
            label_selector: self.pod_selector(pod_uid),
            ..ContainerFilter::default()
        };
        for c in self.client.list_containers(Some(filter)).await? {
            // An unknown container may still run: stop it too.
            if matches!(
                c.state(),
                ContainerState::ContainerRunning | ContainerState::ContainerUnknown
            ) {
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
            label_selector: self.pod_selector(pod_uid),
            ..ContainerFilter::default()
        };
        // Containers whose sandbox vanished first (runtime crash).
        for c in self.client.list_containers(Some(filter)).await? {
            ok_if_gone(self.client.remove_container(&c.id).await)?;
        }
        let mut ids = lock(&self.ids);
        let gone: Vec<String> = ids
            .iter()
            .filter(|(_, (_, uid))| uid == pod_uid)
            .map(|(k, _)| k.clone())
            .collect();
        ids.retain(|_, (_, uid)| uid != pod_uid);
        drop(ids);
        let mut pins = lock(&self.pins);
        for k in &gone {
            pins.remove(k);
        }
        Ok(())
    }

    async fn list_sandboxes_impl(&self) -> Result<Vec<SandboxInfo>> {
        let filter = PodSandboxFilter {
            label_selector: self.managed_selector(),
            ..PodSandboxFilter::default()
        };
        let mut by_uid: BTreeMap<String, PodSandbox> = BTreeMap::new();
        for sb in self.client.list_pod_sandbox(Some(filter)).await? {
            if !self.owns_sandbox(&sb) {
                continue;
            }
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
            .map(|(pod_uid, sb)| self.sandbox_info(pod_uid, &sb))
            .collect())
    }

    async fn pod_sandbox_impl(&self, pod_uid: &str) -> Result<Option<SandboxInfo>> {
        let ready = |s: &PodSandbox| s.state() == PodSandboxState::SandboxReady;
        Ok(self
            .sandboxes_of(pod_uid)
            .await?
            .iter()
            .max_by_key(|s| (ready(s), s.created_at))
            .map(|sb| self.sandbox_info(pod_uid.to_owned(), sb)))
    }

    async fn create_container_impl(&self, cfg: &ContainerConfig) -> Result<()> {
        let Some(sb) = self.ready_sandbox(&cfg.pod_uid).await? else {
            return Err(kerr(
                ErrorKind::NotFound,
                format!("no ready sandbox for pod {}", cfg.pod_uid),
            ));
        };
        let attempt = sb.metadata.as_ref().map_or(0, |m| m.attempt);
        let sandbox_config = self.sandbox_config(&self.sandbox_config_of(&sb), attempt);
        let image_id = self.ensure_image(cfg, &sandbox_config).await?;
        let req = self.container_request(cfg, &sb, &image_id)?;
        let cri = self.client.create_container(req).await?;
        let entry = (cfg.id.clone(), (cri, cfg.pod_uid.clone()));
        lock(&self.ids).insert(entry.0, entry.1);
        lock(&self.pins).insert(cfg.id.clone(), cfg.mounts.clone());
        Ok(())
    }

    /// Re-proves every pinned mount of `id` right before the runtime binds
    /// it (`StartContainer`); a replaced path removes the container.
    /// Without a record (kubelet restart between create and start) a
    /// container with mounts is refused: it must be recreated.
    async fn start_container_impl(&self, id: &str) -> Result<()> {
        let cri = self.require_cri_id(id).await?;
        let pinned = lock(&self.pins).get(id).cloned();
        match pinned {
            Some(mounts) => {
                if let Some(e) = mounts.iter().find_map(|m| m.verify_host_path().err()) {
                    let _gone = self.client.remove_container(&cri).await.is_err();
                    lock(&self.ids).remove(id);
                    lock(&self.pins).remove(id);
                    return Err(e);
                }
            }
            None => {
                let st = self.client.container_status(&cri).await?;
                if !st.mounts.is_empty() {
                    return Err(kerr(
                        ErrorKind::Volume,
                        format!(
                            "container {id}: the pinned volume identity of its mounts was lost (kubelet restart before start); it must be recreated"
                        ),
                    ));
                }
            }
        }
        self.client.start_container(&cri).await?;
        lock(&self.pins).remove(id);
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
        lock(&self.pins).remove(id);
        Ok(())
    }

    async fn list_containers_impl(&self, pod_uid: Option<&str>) -> Result<Vec<ContainerInfo>> {
        let filter = ContainerFilter {
            label_selector: pod_uid
                .map_or_else(|| self.managed_selector(), |uid| self.pod_selector(uid)),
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

    /// This backend's own sandbox of `pod_uid` (handler provenance checked).
    fn pod_sandbox(
        &self,
        pod_uid: &str,
        _runtime_handler: &str,
    ) -> impl core::future::Future<Output = Result<Option<SandboxInfo>>> + Send {
        Box::pin(self.pod_sandbox_impl(pod_uid))
    }

    fn create_container(
        &self,
        cfg: &ContainerConfig,
    ) -> impl core::future::Future<Output = Result<()>> + Send {
        Box::pin(self.create_container_impl(cfg))
    }

    fn start_container(&self, id: &str) -> impl core::future::Future<Output = Result<()>> + Send {
        Box::pin(self.start_container_impl(id))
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
        let rt = CriPodRuntime::connect_named(spec.handler.clone(), spec.endpoint, cfg.clone())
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
    fn proc_mount_default_masks_and_unmasked_clears() {
        let ns = namespace_options(false, false);
        let sc = security_context(&SecurityConfig::default(), ns.clone());
        assert!(
            sc.masked_paths.starts_with(
                &DEFAULT_MASKED_PATHS
                    .iter()
                    .map(|p| (*p).to_owned())
                    .collect::<Vec<_>>()
            )
        );
        for p in [
            "/proc/kcore",
            "/proc/keys",
            "/sys/firmware",
            "/proc/interrupts",
        ] {
            assert!(sc.masked_paths.iter().any(|m| m == p), "{p} masked");
        }
        assert_eq!(sc.readonly_paths, DEFAULT_READONLY_PATHS);
        assert!(sc.readonly_paths.iter().any(|r| r == "/proc/sys"));
        let unmasked = security_context(
            &SecurityConfig {
                unmasked_proc_mount: true,
                ..SecurityConfig::default()
            },
            ns,
        );
        assert!(unmasked.masked_paths.is_empty() && unmasked.readonly_paths.is_empty());
        assert_eq!(parse_cpu_list("0-2,5,x,7-6\n"), [0, 1, 2, 5]);
        assert!(parse_cpu_list("").is_empty());
    }

    #[test]
    fn unknown_container_state_is_never_a_success() {
        let c = Container {
            id: "c1".to_owned(),
            labels: BTreeMap::from([
                (LABEL_CONTAINER_ID.to_owned(), "k1-0".to_owned()),
                (LABEL_POD_UID.to_owned(), "u".to_owned()),
            ]),
            ..Container::default()
        };
        let st = ContainerStatus {
            state: ContainerState::ContainerUnknown as i32,
            exit_code: 0,
            ..ContainerStatus::default()
        };
        let info = container_info(&c, &st).expect("ours");
        assert_eq!(info.state, ContainerRunState::Unknown);
        assert!(info.exit.is_none());
        assert!(!info.succeeded() && !info.is_running() && info.may_be_running());
        let exited = ContainerStatus {
            state: ContainerState::ContainerExited as i32,
            ..st
        };
        assert!(container_info(&c, &exited).expect("ours").succeeded());
    }

    #[test]
    fn image_identity_is_digest_pinned() {
        let img = Image {
            id: "sha256:cfg".to_owned(),
            repo_digests: vec!["docker.io/library/busybox@sha256:aaa".to_owned()],
            ..Image::default()
        };
        assert!(image_matches(&img, "docker.io/library/busybox@sha256:aaa"));
        assert!(image_matches(&img, "busybox@sha256:aaa"), "digest identity");
        assert!(!image_matches(&img, "docker.io/library/busybox@sha256:bbb"));
        assert!(image_matches(&img, "sha256:cfg"));
        assert!(!image_matches(&img, "sha256:other"));
        assert!(image_matches(&img, ""));
    }

    #[test]
    fn exec_output_is_bounded_per_stream() {
        let big = vec![b'o'; EXEC_OUTPUT_LIMIT + 5];
        let out = exec_output(&big, b"err");
        assert_eq!(out.len(), EXEC_OUTPUT_LIMIT + 3);
        assert!(out.ends_with(b"err"));
    }
}
