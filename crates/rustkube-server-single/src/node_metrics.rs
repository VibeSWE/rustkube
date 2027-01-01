//! Built-in `metrics.k8s.io/v1beta1` for the shipped single-node server
//! (build-graph nodes `rk-metrics-api` / `test-kubectl-top`).
//!
//! [`metrics_api`] builds the [`MetricsApi`] engine the server installs with
//! [`rk_apiserver::ApiPipeline::with_metrics_api`]: `nodes` / `pods` then show
//! in `/apis`, `/apis/metrics.k8s.io/v1beta1` and aggregated discovery, and
//! `GET .../nodes[/{name}]`, `.../pods`, `.../namespaces/{ns}/pods[/{name}]`
//! (with `labelSelector` / `fieldSelector`) run the regular HTTPS path:
//! authentication, RBAC on `metrics.k8s.io` `nodes` / `pods`, APF, audit.
//!
//! Every other Node is scraped at its kubelet's `/metrics/resource` over
//! mTLS like upstream metrics-server ([`cluster`] plans, [`remote`] keeps
//! the sources current; F-173). The local node ([`LocalNodeSource`]) is
//! read in process: each scrape lists this node's pods straight from the
//! pipeline (a read, never a write) and renders a kubelet
//! `/metrics/resource` exposition from it:
//!
//! * **Node**: cgroup v2 root `cpu.stat` `usage_usec` and the root
//!   working set (`rk-kubelet-streaming`'s [`CgroupV2StatsSource`], the same
//!   reader the kubelet's `/metrics/resource` uses); if the root `cpu.stat`
//!   is unreadable (no cgroup v2), `/proc/stat` CPU time.
//! * **Pods, real runtime** ([`UsageMode::Cgroup`]): every running
//!   container's leaf `<rt cgroup parent>/pod-<uid>/ctr-<runtime id>`
//!   resolved exactly like `rustkube-rt` lays it out
//!   ([`rustkube_rt::ids::resolve_existing_leaf`], pre-R2 leaves included),
//!   the pod total from `pod-<uid>` itself. The runtime id is the status
//!   `containerID` without its `rustkube://` scheme. The parent is the
//!   managed runtime's owned subtree (`--spawn-runtime`), an external
//!   runtime's `--rt-cgroup-parent`, else `rustkube-rt`'s default
//!   ([`usage_mode`]). Init containers that are running (native sidecars,
//!   an init container a pod still waits on) and ephemeral containers are
//!   metered like regular ones.
//! * **Pods, `--fake-runtime`** ([`UsageMode::Fake`]): there are no
//!   containers, so each running container reports a constant synthetic
//!   usage equal to its requests (`cpu` request as the CPU rate, `memory`
//!   request as the working set; [`FAKE_DEFAULT_CPU_MILLI`] /
//!   [`FAKE_DEFAULT_MEMORY_BYTES`] without one). Samples carry exact
//!   millisecond timestamps, so the engine's rate is exactly the request.
//!
//! Nothing is persisted: metrics live only in the engine's in-memory store.
//!
//! The node's kubelet HTTPS endpoint serves the same readings on
//! `/metrics/resource` ([`KubeletResourceStats`], wired by
//! `crate::node_proxy`): that is what a stock `metrics-server` scrapes. Its
//! pod inventory is the kubelet's own (informer + latest cached statuses),
//! and `--fake-runtime` containers report the same synthetic usage.
//!
//! The same endpoint serves the upstream `stats/v1alpha1` `/stats/summary`
//! ([`KubeletSummaryStats`], build-graph node `rk-kubelet-stats-summary`):
//! the inventory of [`summary_pods`] (every non-terminal pod of this node with
//! its `status.startTime` and running containers) collected by
//! `rk-kubelet-streaming`'s [`SummaryCollector`], which finds the CRI log and
//! kubelet volume directories itself, fd-confined below the pinned log root
//! and pods directory — what the OpenTelemetry `kubeletstats` receiver reads.

pub mod cluster;
pub mod remote;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use rk_api_core::{Container, ContainerStatus, Pod};
use rk_apiserver::{ApiPipeline, ListParams};
use rk_kubelet_streaming::stats::{
    CgroupV2StatsSource, ContainerCgroupEntry, ContainerResourceStats, PodCgroupEntry,
    PodResourceStats, ResourceSnapshot, ResourceStatsSource, encode,
};
use rk_kubelet_streaming::summary::{
    CollectCtx, ContainerUsage, HostPaths, Summary, SummaryCollector, SummaryContainer,
    SummaryError, SummaryPod, SummarySource,
};
use rk_metrics_api::{
    BoxFuture, MetricsApi, MetricsConfig, MetricsSource, ResourceSample, ScrapePermit, TextSource,
};
use rk_store_api::KvStore;
use rustkube_rt::ids::{ContainerId, PodUid, resolve_existing_leaf, resolve_pod_cgroup};

use crate::config::{DEFAULT_RT_CGROUP_PARENT, RuntimeMode, ServerConfig};

/// The cgroup v2 mount every Linux host exposes.
pub const CGROUP_V2_ROOT: &str = "/sys/fs/cgroup";

/// `--fake-runtime` CPU rate (millicores) of a container without a `cpu`
/// request.
pub const FAKE_DEFAULT_CPU_MILLI: u64 = 1;

/// `--fake-runtime` working set of a container without a `memory` request.
pub const FAKE_DEFAULT_MEMORY_BYTES: u64 = 1 << 20;

/// Kernel `USER_HZ` (`/proc/stat` tick unit; 100 on every Linux ABI).
const USER_HZ: u64 = 100;

/// How container usage is obtained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UsageMode {
    /// Real containers under `rustkube-rt`'s cgroup parent (absolute path of
    /// the directory holding the `pod-<uid>` cgroups).
    Cgroup {
        /// `rustkube-rt`'s `--cgroup-parent`.
        pod_parent: PathBuf,
        /// The runtime's API socket: the process listening on it is the
        /// runtime whose cgroup `/stats/summary` reports.
        runtime_socket: PathBuf,
    },
    /// `--fake-runtime`: synthetic usage from container requests.
    Fake,
}

impl UsageMode {
    /// [`Self::Cgroup`] of a runtime.
    #[must_use]
    pub fn cgroup(pod_parent: impl Into<PathBuf>, runtime_socket: impl Into<PathBuf>) -> Self {
        Self::Cgroup {
            pod_parent: pod_parent.into(),
            runtime_socket: runtime_socket.into(),
        }
    }
}

/// Where the local node's container usage comes from:
/// * `--fake-runtime`: [`UsageMode::Fake`];
/// * `--spawn-runtime`: the managed runtime's owned subtree
///   ([`ServerConfig::rt_pod_cgroup_parent`], set once it exists);
/// * an external `--runtime-socket` runtime: its `--cgroup-parent` as given
///   by `--rt-cgroup-parent` ([`ServerConfig::external_rt_cgroup_parent`]),
///   else `rustkube-rt`'s default [`DEFAULT_RT_CGROUP_PARENT`].
#[must_use]
pub fn usage_mode(config: &ServerConfig) -> UsageMode {
    match &config.runtime {
        RuntimeMode::Fake => UsageMode::Fake,
        RuntimeMode::Rt { socket } => UsageMode::cgroup(
            config
                .rt_pod_cgroup_parent
                .clone()
                .or_else(|| config.external_rt_cgroup_parent.clone())
                .unwrap_or_else(|| PathBuf::from(DEFAULT_RT_CGROUP_PARENT)),
            socket,
        ),
        #[cfg(feature = "cri")]
        RuntimeMode::Cri { socket, .. } => UsageMode::cgroup(DEFAULT_RT_CGROUP_PARENT, socket),
    }
}

/// One running container of a local pod.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalContainer {
    /// Container name.
    pub name: String,
    /// Runtime container id (status `containerID` without its scheme).
    pub runtime_id: String,
    /// `state.running.startedAt` (Unix seconds).
    pub started_unix_s: i64,
    /// `resources.requests.cpu` in millicores (`0` = unset).
    pub request_cpu_milli: u64,
    /// `resources.requests.memory` in bytes (`0` = unset).
    pub request_memory_bytes: u64,
}

/// One pod bound to the local node with at least one running container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalPod {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// `metadata.uid` (the runtime's `pod-<uid>` cgroup).
    pub uid: String,
    /// Running containers: regular (`status.containerStatuses`), init
    /// (`status.initContainerStatuses`: native sidecars and init containers
    /// still running) and ephemeral (`status.ephemeralContainerStatuses`),
    /// exactly the containers with a live cgroup the kubelet's
    /// `/metrics/resource` reports; the pod total sums all of them.
    pub containers: Vec<LocalContainer>,
}

fn request_of(
    c: Option<&Container>,
    key: &str,
    f: fn(&rk_api_meta::Quantity) -> Option<i64>,
) -> u64 {
    c.and_then(|c| c.resources.requests.as_ref())
        .and_then(|r| r.get(key))
        .and_then(f)
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0)
}

fn running_container(spec: Option<&Container>, cs: &ContainerStatus) -> Option<LocalContainer> {
    let running = cs.state.running.as_ref()?;
    let runtime_id = cs
        .container_id
        .split_once("://")
        .map_or(cs.container_id.as_str(), |(_, id)| id);
    if runtime_id.is_empty() {
        return None;
    }
    Some(LocalContainer {
        name: cs.name.clone(),
        runtime_id: runtime_id.to_owned(),
        started_unix_s: running.started_at.unix_seconds(),
        request_cpu_milli: request_of(spec, "cpu", rk_api_meta::Quantity::as_milli_i64),
        request_memory_bytes: request_of(spec, "memory", rk_api_meta::Quantity::as_bytes_i64),
    })
}

/// Every running container of `p`: regular containers, then init
/// containers (native sidecars — `restartPolicy: Always` init containers —
/// and an init container that is still running), then ephemeral
/// containers. Requests come from the matching spec entry (ephemeral
/// containers have none).
fn running_containers(p: &Pod) -> Vec<LocalContainer> {
    fn spec_of<'a>(specs: &'a [Container], name: &str) -> Option<&'a Container> {
        specs.iter().find(|c| c.name == name)
    }
    let regular = p.spec.containers.as_deref().unwrap_or_default();
    let init = p.spec.init_containers.as_slice();
    let s = &p.status;
    s.container_statuses
        .iter()
        .map(|cs| (spec_of(regular, &cs.name), cs))
        .chain(
            s.init_container_statuses
                .iter()
                .map(|cs| (spec_of(init, &cs.name), cs)),
        )
        .chain(s.ephemeral_container_statuses.iter().map(|cs| (None, cs)))
        .filter_map(|(spec, cs)| running_container(spec, cs))
        .collect()
}

/// The pods of `node` with running containers (terminated / deleted pods
/// and pods of other nodes excluded), in input order.
#[must_use]
pub fn local_pods(pods: &[Pod], node: &str) -> Vec<LocalPod> {
    pods.iter()
        .filter(|p| p.spec.node_name == node)
        .filter(|p| !matches!(p.status.phase.as_str(), "Succeeded" | "Failed"))
        .filter_map(|p| {
            let containers = running_containers(p);
            (!containers.is_empty()).then(|| LocalPod {
                namespace: p.metadata.namespace.clone(),
                name: p.metadata.name.clone(),
                uid: p.metadata.uid.clone(),
                containers,
            })
        })
        .collect()
}

/// Cumulative node CPU (core-seconds) from `/proc/stat`'s aggregate `cpu`
/// line (`user nice system idle iowait irq softirq steal`, busy = all but
/// `idle` / `iowait`).
#[must_use]
pub fn proc_stat_cpu_seconds(proc_stat: &str) -> Option<f64> {
    let line = proc_stat.lines().find(|l| l.starts_with("cpu "))?;
    let f: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .take(8)
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    let [user, nice, system, _idle, _iowait, irq, softirq, steal] = f.as_slice() else {
        return None;
    };
    let ticks = [user, nice, system, irq, softirq, steal]
        .into_iter()
        .fold(0u64, |a, b| a.saturating_add(*b));
    #[allow(clippy::cast_precision_loss)]
    let secs = ticks as f64 / USER_HZ as f64;
    Some(secs)
}

/// Fills a missing node CPU reading from `/proc/stat`.
fn node_cpu_fallback(snap: &mut ResourceSnapshot) {
    if snap.node_cpu_usage_seconds.is_none() {
        snap.node_cpu_usage_seconds = std::fs::read_to_string("/proc/stat")
            .ok()
            .as_deref()
            .and_then(proc_stat_cpu_seconds);
    }
}

/// `path` relative to `root` when it lies under it, else `path` itself
/// (`CgroupV2StatsSource` joins it onto its root; an absolute path stays
/// absolute).
fn rel_to(root: &Path, path: &Path) -> PathBuf {
    path.strip_prefix(root)
        .map_or_else(|_| path.to_path_buf(), Path::to_path_buf)
}

/// The cgroup v2 inventory of `pods` under `pod_parent` (pods or containers
/// whose ids are not valid `rustkube-rt` ids are skipped).
#[must_use]
pub fn cgroup_inventory(root: &Path, pod_parent: &Path, pods: &[LocalPod]) -> Vec<PodCgroupEntry> {
    pods.iter()
        .filter_map(|p| {
            let uid = PodUid::new(&p.uid)?;
            let pod_dir = resolve_pod_cgroup(pod_parent, &uid).ok()?;
            let containers: Vec<ContainerCgroupEntry> = p
                .containers
                .iter()
                .filter_map(|c| {
                    let id = ContainerId::new(&c.runtime_id)?;
                    let leaf = resolve_existing_leaf(pod_parent, &uid, &id).ok()?;
                    #[allow(clippy::cast_precision_loss)]
                    let started = c.started_unix_s as f64;
                    Some(ContainerCgroupEntry {
                        name: c.name.clone(),
                        cgroup_rel_path: rel_to(root, &leaf),
                        start_time_seconds: Some(started),
                    })
                })
                .collect();
            (!containers.is_empty()).then(|| PodCgroupEntry {
                namespace: p.namespace.clone(),
                name: p.name.clone(),
                cgroup_rel_path: Some(rel_to(root, &pod_dir)),
                containers,
            })
        })
        .collect()
}

/// `ns` nanoseconds as exact decimal seconds.
fn exact_seconds(ns: u128) -> String {
    format!("{}.{:09}", ns / 1_000_000_000, ns % 1_000_000_000)
}

/// `--fake-runtime` usage of `c` at `now_ms`: `(cumulative CPU ns, working
/// set bytes)`, a CPU counter growing at the `cpu` request rate since
/// `startedAt` and the `memory` request as working set.
fn fake_usage(c: &LocalContainer, now_ms: u64) -> (u128, u64) {
    let cpu_m = if c.request_cpu_milli == 0 {
        FAKE_DEFAULT_CPU_MILLI
    } else {
        c.request_cpu_milli
    };
    let mem = if c.request_memory_bytes == 0 {
        FAKE_DEFAULT_MEMORY_BYTES
    } else {
        c.request_memory_bytes
    };
    let start_ms = u64::try_from(c.started_unix_s)
        .unwrap_or(0)
        .saturating_mul(1_000);
    // `m` millicores for `Δms` milliseconds = `m × 1000 × Δms` ns.
    let cpu_ns = u128::from(cpu_m) * 1_000 * u128::from(now_ms.saturating_sub(start_ms));
    (cpu_ns, mem)
}

/// Appends the `--fake-runtime` container series at `now_ms`: a CPU
/// counter growing at the request rate since `startedAt` and the memory
/// request as working set, every sample stamped `now_ms`.
pub fn render_fake_containers(pods: &[LocalPod], now_ms: u64, out: &mut String) {
    use core::fmt::Write as _;
    for p in pods {
        for c in &p.containers {
            let (cpu_ns, mem) = fake_usage(c, now_ms);
            let labels = format!(
                "container=\"{}\",namespace=\"{}\",pod=\"{}\"",
                c.name, p.namespace, p.name
            );
            let _w = writeln!(
                out,
                "container_cpu_usage_seconds_total{{{labels}}} {} {now_ms}",
                exact_seconds(cpu_ns)
            );
            let _w = writeln!(
                out,
                "container_memory_working_set_bytes{{{labels}}} {mem} {now_ms}"
            );
            let _w = writeln!(
                out,
                "container_start_time_seconds{{{labels}}} {} {now_ms}",
                c.started_unix_s
            );
        }
    }
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Adds the `--fake-runtime` pod and container stats of `pods` at `now_ms`
/// ([`fake_usage`]; the pod total sums its containers) to `snap`.
fn add_fake_stats(snap: &mut ResourceSnapshot, pods: &[LocalPod], now_ms: u64) {
    #[allow(clippy::cast_precision_loss)]
    let secs = |ns: u128| ns as f64 / 1e9;
    for p in pods {
        let (mut pod_cpu, mut pod_mem) = (0u128, 0u64);
        for c in &p.containers {
            let (cpu_ns, mem) = fake_usage(c, now_ms);
            pod_cpu = pod_cpu.saturating_add(cpu_ns);
            pod_mem = pod_mem.saturating_add(mem);
            #[allow(clippy::cast_precision_loss)]
            let start_time_seconds = c.started_unix_s as f64;
            snap.containers.push(ContainerResourceStats {
                namespace: p.namespace.clone(),
                pod: p.name.clone(),
                container: c.name.clone(),
                cpu_usage_seconds: Some(secs(cpu_ns)),
                memory_working_set_bytes: Some(mem),
                start_time_seconds,
            });
        }
        snap.pods.push(PodResourceStats {
            namespace: p.namespace.clone(),
            pod: p.name.clone(),
            cpu_usage_seconds: Some(secs(pod_cpu)),
            memory_working_set_bytes: Some(pod_mem),
        });
    }
}

/// The local node's `/metrics/resource` snapshot for `pods` at `now_ms`:
/// node usage from the cgroup v2 root (`/proc/stat` CPU fallback), container
/// and pod usage from `rustkube-rt`'s cgroups ([`UsageMode::Cgroup`]) or the
/// synthetic `--fake-runtime` usage ([`UsageMode::Fake`]).
#[must_use]
pub fn resource_snapshot(
    root: &Path,
    mode: &UsageMode,
    pods: &[LocalPod],
    now_ms: u64,
) -> ResourceSnapshot {
    let mut snap = match mode {
        UsageMode::Cgroup { pod_parent, .. } => CgroupV2StatsSource::new(root)
            .with_pods(cgroup_inventory(root, pod_parent, pods))
            .snapshot(),
        UsageMode::Fake => CgroupV2StatsSource::new(root).snapshot(),
    };
    node_cpu_fallback(&mut snap);
    if matches!(mode, UsageMode::Fake) {
        add_fake_stats(&mut snap, pods, now_ms);
    }
    snap
}

/// Renders the local node's `/metrics/resource` exposition for `pods`.
#[must_use]
pub fn render_exposition(root: &Path, mode: &UsageMode, pods: &[LocalPod]) -> String {
    let mut out = String::new();
    match mode {
        UsageMode::Cgroup { .. } => {
            encode(&resource_snapshot(root, mode, pods, unix_ms()), &mut out);
        }
        UsageMode::Fake => {
            let mut snap = CgroupV2StatsSource::new(root).snapshot();
            node_cpu_fallback(&mut snap);
            encode(&snap, &mut out);
            if !out.ends_with('\n') {
                out.push('\n');
            }
            render_fake_containers(pods, unix_ms(), &mut out);
        }
    }
    out
}

/// Lists every pod bound to the local node.
pub type PodLister = Arc<dyn Fn() -> BoxFuture<'static, Option<Vec<Pod>>> + Send + Sync>;

/// A [`PodLister`] reading the pipeline's storage directly (a `spec.nodeName`
/// field-selected list; `None` once the server is gone or on a store error).
#[must_use]
pub fn pipeline_pod_lister<S: KvStore + 'static>(
    pipeline: Weak<ApiPipeline<S>>,
    node: String,
) -> PodLister {
    Arc::new(move || {
        let pipeline = pipeline.clone();
        let params = ListParams {
            field_selector: format!("spec.nodeName={node}"),
            ..ListParams::default()
        };
        Box::pin(async move {
            let p = pipeline.upgrade()?;
            p.list::<Pod>("", &params)
                .await
                .ok()
                .map(|(_, items)| items)
        })
    })
}

/// The local node's [`MetricsSource`]: refreshes the pod inventory, then
/// scrapes through an in-process [`TextSource`] (blocking cgroup reads; the
/// scrape slot is held until they end).
pub struct LocalNodeSource {
    node: String,
    lister: PodLister,
    inventory: Arc<RwLock<Vec<LocalPod>>>,
    inner: Arc<dyn MetricsSource>,
}

impl core::fmt::Debug for LocalNodeSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LocalNodeSource")
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

impl LocalNodeSource {
    /// A source for `node` reading cgroups under `root` (normally
    /// [`CGROUP_V2_ROOT`]).
    #[must_use]
    pub fn new(node: impl Into<String>, root: PathBuf, mode: UsageMode, lister: PodLister) -> Self {
        let node = node.into();
        let inventory: Arc<RwLock<Vec<LocalPod>>> = Arc::default();
        let inv = Arc::clone(&inventory);
        let inner = TextSource::new(node.clone(), move || {
            let pods = inv.read().unwrap_or_else(PoisonError::into_inner).clone();
            render_exposition(&root, &mode, &pods)
        });
        Self {
            node,
            lister,
            inventory,
            inner: Arc::new(inner),
        }
    }

    /// Lists the node's pods; a failed list keeps the previous inventory.
    async fn refresh_inventory(&self) {
        if let Some(pods) = (self.lister)().await {
            let local = local_pods(&pods, &self.node);
            *self
                .inventory
                .write()
                .unwrap_or_else(PoisonError::into_inner) = local;
        }
    }
}

impl MetricsSource for LocalNodeSource {
    fn node_name(&self) -> &str {
        &self.node
    }

    fn scrape(&self) -> BoxFuture<'_, rk_metrics_api::Result<ResourceSample>> {
        Box::pin(async move {
            self.refresh_inventory().await;
            self.inner.scrape().await
        })
    }

    fn scrape_with_permit(
        &self,
        permit: ScrapePermit,
    ) -> BoxFuture<'_, rk_metrics_api::Result<ResourceSample>> {
        Box::pin(async move {
            self.refresh_inventory().await;
            self.inner.scrape_with_permit(permit).await
        })
    }
}

/// Lists every pod the local kubelet currently sees, synchronously (its
/// informer cache with the latest cached statuses,
/// [`rk_kubelet::KubeletPodLookup::pods`]).
pub type SyncPodLister = Arc<dyn Fn() -> Vec<Pod> + Send + Sync>;

/// The kubelet endpoint's `/metrics/resource` source (what a stock
/// `metrics-server` scrapes): the local node's [`resource_snapshot`] over
/// the kubelet's own running pods, read fresh on every scrape.
pub struct KubeletResourceStats {
    node: String,
    root: PathBuf,
    mode: UsageMode,
    lister: SyncPodLister,
}

impl core::fmt::Debug for KubeletResourceStats {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KubeletResourceStats")
            .field("node", &self.node)
            .field("root", &self.root)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl KubeletResourceStats {
    /// A source for `node` reading cgroups under `root` (normally
    /// [`CGROUP_V2_ROOT`]) with container usage per `mode`
    /// ([`usage_mode`]).
    #[must_use]
    pub fn new(
        node: impl Into<String>,
        root: PathBuf,
        mode: UsageMode,
        lister: SyncPodLister,
    ) -> Self {
        Self {
            node: node.into(),
            root,
            mode,
            lister,
        }
    }
}

impl ResourceStatsSource for KubeletResourceStats {
    fn snapshot(&self) -> ResourceSnapshot {
        let pods = local_pods(&(self.lister)(), &self.node);
        resource_snapshot(&self.root, &self.mode, &pods, unix_ms())
    }
}

/// Where the `/stats/summary` collector finds the node's files. The log root
/// and pods directory are trusted roots: the collector pins them as directory
/// fds and reaches every pod's log and volume directory only through
/// `openat(O_NOFOLLOW)` below them (`rk_kubelet_streaming::summary`), so
/// nothing here resolves an API-named path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SummaryLayout {
    /// cgroup v2 mount (normally [`CGROUP_V2_ROOT`]).
    pub cgroup_root: PathBuf,
    /// `KubeletConfig::log_root` (configured `--log-root`, defaulting to
    /// `<data-dir>/logs`): CRI logs at `<ns>_<pod>_<uid>/<container>/`.
    pub log_root: PathBuf,
    /// `<kubelet root>/pods`: volumes at `<uid>/volumes/<name>`.
    pub pods_dir: PathBuf,
}

/// The pod's memory limit in bytes, as upstream writes it to the pod cgroup
/// (`PodLimits`: none unless every container has one).
fn pod_memory_limit(p: &Pod) -> Option<u64> {
    rk_kubelet::pod_resources::pod_limits_list(p)
        .get("memory")
        .and_then(rk_api_meta::Quantity::as_bytes_i64)
        .and_then(|v| u64::try_from(v).ok())
        .filter(|v| *v > 0)
}

/// The volumes whose usage upstream reports: those of a plugin that has a
/// metrics provider. `hostPath`, `image`, `gitRepo` and `fc` have none
/// (`volume.MetricsNil`, `SupportsMetrics() == false`). A projected volume has
/// one, so a service account token volume (`kube-api-access-*`) is reported
/// like any other.
fn metered_volumes(p: &Pod) -> Vec<String> {
    p.spec
        .volumes
        .iter()
        .filter(|v| {
            let s = &v.volume_source;
            s.host_path.is_none() && s.image.is_none() && s.git_repo.is_none() && s.fc.is_none()
        })
        .map(|v| v.name.clone())
        .collect()
}

/// The `/stats/summary` inventory of `pods` at `now_ms`: every pod of `node`
/// that is not terminal (`Succeeded` / `Failed`), with `status.startTime` and
/// its running containers ([`UsageMode::Cgroup`]: `rustkube-rt`'s
/// `pod-<uid>/ctr-<id>` leaves, the pod total from `pod-<uid>`;
/// [`UsageMode::Fake`]: the synthetic request usage), its memory limit
/// (upstream `PodLimits`) and the volumes upstream meters. Pure data: log and
/// volume directories are found by the collector, fd-confined. The cgroup
/// leaf resolution touches cgroupfs per container, so `ctx`'s request
/// deadline is checked for every pod and every container.
///
/// # Errors
/// [`SummaryError::DeadlineExceeded`].
pub fn summary_pods(
    pods: &[Pod],
    node: &str,
    mode: &UsageMode,
    layout: &SummaryLayout,
    now_ms: u64,
    ctx: &CollectCtx,
) -> Result<Vec<SummaryPod>, SummaryError> {
    let mut out = Vec::new();
    let local = pods
        .iter()
        .filter(|p| p.spec.node_name == node && !p.metadata.uid.is_empty())
        .filter(|p| !matches!(p.status.phase.as_str(), "Succeeded" | "Failed"));
    for p in local {
        ctx.check()?;
        let (ns, name, uid) = (&p.metadata.namespace, &p.metadata.name, &p.metadata.uid);
        let rt_uid = PodUid::new(uid);
        let parent = match mode {
            UsageMode::Cgroup { pod_parent, .. } => Some(pod_parent.as_path()),
            UsageMode::Fake => None,
        };
        let pod_cgroup_rel = parent
            .zip(rt_uid.as_ref())
            .and_then(|(parent, u)| resolve_pod_cgroup(parent, u).ok())
            .map(|d| rel_to(&layout.cgroup_root, &d));
        // Raw statuses, the deadline checked for EACH before any work on it
        // (spec lookup through a name map, never a scan per status).
        let regular: BTreeMap<&str, &Container> = p
            .spec
            .containers
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|c| (c.name.as_str(), c))
            .collect();
        let init: BTreeMap<&str, &Container> = p
            .spec
            .init_containers
            .iter()
            .map(|c| (c.name.as_str(), c))
            .collect();
        let st = &p.status;
        let statuses = st
            .container_statuses
            .iter()
            .map(|cs| (regular.get(cs.name.as_str()).copied(), cs))
            .chain(
                st.init_container_statuses
                    .iter()
                    .map(|cs| (init.get(cs.name.as_str()).copied(), cs)),
            )
            .chain(st.ephemeral_container_statuses.iter().map(|cs| (None, cs)));
        let mut containers = Vec::new();
        for (spec, cs) in statuses {
            ctx.check()?;
            let Some(c) = running_container(spec, cs) else {
                continue;
            };
            let usage = match mode {
                UsageMode::Fake => {
                    let (cpu_ns, memory_bytes) = fake_usage(&c, now_ms);
                    ContainerUsage::Synthetic {
                        cpu_ns: u64::try_from(cpu_ns).unwrap_or(u64::MAX),
                        memory_bytes,
                    }
                }
                UsageMode::Cgroup { pod_parent, .. } => rt_uid
                    .as_ref()
                    .zip(ContainerId::new(&c.runtime_id))
                    .and_then(|(u, id)| resolve_existing_leaf(pod_parent, u, &id).ok())
                    .map_or(ContainerUsage::Unknown, |leaf| {
                        ContainerUsage::Cgroup(rel_to(&layout.cgroup_root, &leaf))
                    }),
            };
            containers.push(SummaryContainer {
                start_time: Some(c.started_unix_s).filter(|s| *s > 0),
                name: c.name,
                usage,
                // The fake runtime's containers have no writable layer.
                runtime_id: parent.is_some().then_some(c.runtime_id),
            });
        }
        out.push(SummaryPod {
            namespace: ns.clone(),
            name: name.clone(),
            uid: uid.clone(),
            start_time: p
                .status
                .start_time
                .as_ref()
                .map(rk_api_meta::Time::unix_seconds),
            cgroup_rel_path: pod_cgroup_rel,
            memory_limit: pod_memory_limit(p),
            metered_volumes: metered_volumes(p),
            containers,
        });
    }
    Ok(out)
}

/// The kubelet endpoint's `/stats/summary` source: [`summary_pods`] over the
/// kubelet's own pods, collected fresh on every request by one long-lived
/// [`SummaryCollector`] (which keeps the previous CPU readings for
/// `usageNanoCores`).
pub struct KubeletSummaryStats {
    node: String,
    mode: UsageMode,
    lister: SyncPodLister,
    layout: SummaryLayout,
    collector: SummaryCollector,
}

impl core::fmt::Debug for KubeletSummaryStats {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KubeletSummaryStats")
            .field("node", &self.node)
            .field("mode", &self.mode)
            .field("layout", &self.layout)
            .finish_non_exhaustive()
    }
}

/// The first of `dirs` that exists (`statvfs` needs an existing path).
fn first_existing(dirs: [PathBuf; 2]) -> Option<PathBuf> {
    dirs.into_iter().find(|d| d.is_dir())
}

impl KubeletSummaryStats {
    /// A source for `node` whose server keeps its state under `data_dir`
    /// (node `fs`: the kubelet root `<data-dir>/kubelet`; `imageFs`:
    /// `<data-dir>/images`; both fall back to `data_dir` itself;
    /// `containerFs` and the writable layers: `rustkube-rt`'s
    /// `<data-dir>/kubelet-rt/containers`).
    #[must_use]
    pub fn new(
        node: impl Into<String>,
        mode: UsageMode,
        lister: SyncPodLister,
        data_dir: &Path,
        layout: SummaryLayout,
    ) -> Self {
        let mut paths = HostPaths::new(layout.cgroup_root.clone());
        paths.node_fs = first_existing([data_dir.join("kubelet"), data_dir.to_path_buf()]);
        paths.image_fs = first_existing([data_dir.join("images"), data_dir.to_path_buf()]);
        paths.log_root = Some(layout.log_root.clone());
        paths.pods_dir = Some(layout.pods_dir.clone());
        if let UsageMode::Cgroup {
            pod_parent,
            runtime_socket,
        } = &mode
        {
            paths.writable_layers = Some(data_dir.join("kubelet-rt").join("containers"));
            paths.runtime_socket = Some(runtime_socket.clone());
            paths.pods_cgroup = Some(rel_to(&layout.cgroup_root, pod_parent));
        }
        Self {
            node: node.into(),
            mode,
            lister,
            layout,
            collector: SummaryCollector::new(paths),
        }
    }
}

impl SummarySource for KubeletSummaryStats {
    fn summary(&self, node_name: &str, ctx: &CollectCtx) -> Result<Summary, SummaryError> {
        ctx.check()?;
        let pods = summary_pods(
            &(self.lister)(),
            &self.node,
            &self.mode,
            &self.layout,
            unix_ms(),
            ctx,
        )?;
        self.collector.collect(node_name, &pods, ctx)
    }
}

/// A source-less engine with metrics-server's default sampling policy; the
/// server attaches [`LocalNodeSource`] once the pipeline exists.
#[must_use]
pub fn metrics_api() -> Arc<MetricsApi> {
    Arc::new(MetricsApi::new(MetricsConfig::default()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_core::{
        ContainerState, ContainerStateRunning, ResourceRequirements, Volume, VolumeSource,
    };
    use rk_api_meta::Quantity;
    use rk_metrics_api::{ParseLimits, parse_resource_metrics};
    use std::collections::BTreeMap;

    const NS: u64 = 1_000_000_000;

    fn container(name: &str, cpu: Option<&str>, mem: Option<&str>) -> Container {
        let mut req = BTreeMap::new();
        if let Some(c) = cpu {
            req.insert("cpu".to_owned(), Quantity::parse(c).unwrap());
        }
        if let Some(m) = mem {
            req.insert("memory".to_owned(), Quantity::parse(m).unwrap());
        }
        Container {
            name: name.to_owned(),
            resources: ResourceRequirements {
                requests: (!req.is_empty()).then_some(req),
                ..ResourceRequirements::default()
            },
            ..Container::default()
        }
    }

    fn status(name: &str, id: &str, started: i64, running: bool) -> ContainerStatus {
        ContainerStatus {
            name: name.to_owned(),
            container_id: id.to_owned(),
            state: ContainerState {
                running: running.then(|| {
                    Box::new(ContainerStateRunning {
                        started_at: rk_api_meta::Time::from_unix_seconds(started),
                    })
                }),
                ..ContainerState::default()
            },
            ..ContainerStatus::default()
        }
    }

    fn pod(ns: &str, name: &str, uid: &str, node: &str, phase: &str) -> Pod {
        let mut p = Pod::default();
        p.metadata.namespace = ns.to_owned();
        p.metadata.name = name.to_owned();
        p.metadata.uid = uid.to_owned();
        p.spec.node_name = node.to_owned();
        p.status.phase = phase.to_owned();
        p
    }

    #[test]
    fn local_pods_keep_running_containers_of_this_node_only() {
        let mut a = pod("ns", "a", "uid-a", "n1", "Running");
        a.spec.containers = Some(vec![
            container("app", Some("250m"), Some("64Mi")),
            container("side", None, None),
        ]);
        a.status.container_statuses = vec![
            status("app", "rustkube://k1-0", 100, true),
            status("side", "rustkube://k2-0", 100, false),
        ];
        let mut other_node = pod("ns", "b", "uid-b", "n2", "Running");
        other_node.status.container_statuses = vec![status("app", "rustkube://k3-0", 1, true)];
        let mut done = pod("ns", "c", "uid-c", "n1", "Succeeded");
        done.status.container_statuses = vec![status("app", "rustkube://k4-0", 1, true)];
        let mut no_id = pod("ns", "d", "uid-d", "n1", "Pending");
        no_id.status.container_statuses = vec![status("app", "", 1, true)];

        let got = local_pods(&[a, other_node, done, no_id], "n1");
        assert_eq!(
            got,
            vec![LocalPod {
                namespace: "ns".into(),
                name: "a".into(),
                uid: "uid-a".into(),
                containers: vec![LocalContainer {
                    name: "app".into(),
                    runtime_id: "k1-0".into(),
                    started_unix_s: 100,
                    request_cpu_milli: 250,
                    request_memory_bytes: 64 << 20,
                }],
            }]
        );
    }

    /// Astra R1 P1 #3: running init containers (native sidecars and an init
    /// container a pod is still waiting on) and running ephemeral containers
    /// are metered like regular ones; terminated init containers are not.
    #[test]
    fn local_pods_include_running_init_sidecar_and_ephemeral_containers() {
        let mut web = pod("ns", "web", "uid-w", "n1", "Running");
        web.spec.containers = Some(vec![container("app", Some("250m"), Some("64Mi"))]);
        let mut sidecar = container("log-shipper", Some("50m"), Some("16Mi"));
        sidecar.restart_policy = Some("Always".to_owned());
        web.spec.init_containers = vec![container("migrate", Some("1"), Some("1Gi")), sidecar];
        web.status.init_container_statuses = vec![
            status("migrate", "rustkube://k0-0", 90, false),
            status("log-shipper", "rustkube://k1-0", 95, true),
        ];
        web.status.container_statuses = vec![status("app", "rustkube://k2-0", 100, true)];
        web.status.ephemeral_container_statuses =
            vec![status("debugger", "rustkube://k3-0", 110, true)];

        let mut init_only = pod("ns", "seed", "uid-s", "n1", "Pending");
        init_only.spec.containers = Some(vec![container("app", Some("100m"), None)]);
        init_only.spec.init_containers = vec![container("wait", Some("20m"), Some("8Mi"))];
        init_only.status.init_container_statuses =
            vec![status("wait", "rustkube://k4-0", 120, true)];
        init_only.status.container_statuses = vec![status("app", "", 0, false)];

        let got = local_pods(&[web, init_only], "n1");
        let c = |name: &str, id: &str, started: i64, cpu: u64, mem: u64| LocalContainer {
            name: name.into(),
            runtime_id: id.into(),
            started_unix_s: started,
            request_cpu_milli: cpu,
            request_memory_bytes: mem,
        };
        assert_eq!(
            got,
            vec![
                LocalPod {
                    namespace: "ns".into(),
                    name: "web".into(),
                    uid: "uid-w".into(),
                    containers: vec![
                        c("app", "k2-0", 100, 250, 64 << 20),
                        c("log-shipper", "k1-0", 95, 50, 16 << 20),
                        c("debugger", "k3-0", 110, 0, 0),
                    ],
                },
                LocalPod {
                    namespace: "ns".into(),
                    name: "seed".into(),
                    uid: "uid-s".into(),
                    containers: vec![c("wait", "k4-0", 120, 20, 8 << 20)],
                },
            ]
        );
    }

    #[test]
    fn proc_stat_busy_ticks() {
        let s = "cpu  100 20 30 5000 40 5 6 7 0 0\ncpu0 1 2 3 4 5 6 7 8 0 0\n";
        // 100 + 20 + 30 + 5 + 6 + 7 = 168 ticks.
        assert_eq!(proc_stat_cpu_seconds(s), Some(1.68));
        assert_eq!(proc_stat_cpu_seconds("cpu0 1 2\n"), None);
        assert_eq!(proc_stat_cpu_seconds("cpu  1 2 x 4 5 6 7 8\n"), None);
    }

    fn local(ns: &str, name: &str, uid: &str, ctrs: &[(&str, &str, u64, u64)]) -> LocalPod {
        LocalPod {
            namespace: ns.into(),
            name: name.into(),
            uid: uid.into(),
            containers: ctrs
                .iter()
                .map(|(n, id, cpu, mem)| LocalContainer {
                    name: (*n).into(),
                    runtime_id: (*id).into(),
                    started_unix_s: 1_000,
                    request_cpu_milli: *cpu,
                    request_memory_bytes: *mem,
                })
                .collect(),
        }
    }

    /// Two fake renders 1.5 s apart parse to exactly the request rate.
    #[test]
    fn fake_containers_rate_is_exactly_the_request() {
        let pods = [
            local(
                "ns",
                "web",
                "u1",
                &[("app", "k1-0", 250, 64 << 20), ("side", "k2-0", 0, 0)],
            ),
            local(
                "kube-system",
                "dns",
                "u2",
                &[("coredns", "k3-0", 100, 70 << 20)],
            ),
        ];
        let limits = ParseLimits::default();
        let (t0, t1) = (1_000_000u64, 1_001_500u64);
        let mut a = String::new();
        render_fake_containers(&pods, t0, &mut a);
        let mut b = String::new();
        render_fake_containers(&pods, t1, &mut b);
        let sa = parse_resource_metrics(a.as_bytes(), &limits).unwrap();
        let sb = parse_resource_metrics(b.as_bytes(), &limits).unwrap();
        assert_eq!(sa.containers.len(), 3);
        for (key, cb) in &sb.containers {
            let ca = sa.containers.get(key).unwrap();
            let d_cpu = cb.usage.cpu_ns.unwrap() - ca.usage.cpu_ns.unwrap();
            let d_t = cb.usage.cpu_ts_ns.unwrap() - ca.usage.cpu_ts_ns.unwrap();
            let nanocores = u128::from(d_cpu) * u128::from(NS) / u128::from(d_t);
            let (want_m, want_mem) = match key.container.as_str() {
                "app" => (250u128, 64u64 << 20),
                "side" => (
                    u128::from(FAKE_DEFAULT_CPU_MILLI),
                    FAKE_DEFAULT_MEMORY_BYTES,
                ),
                _ => (100, 70 << 20),
            };
            assert_eq!(nanocores, want_m * 1_000_000, "{key:?}");
            assert_eq!(cb.usage.memory_bytes, Some(want_mem), "{key:?}");
        }
    }

    /// A running two-container pod on `n1` started at Unix second 1000.
    fn snap_pod() -> Pod {
        let mut a = pod("ns", "web", "uid-a", "n1", "Running");
        a.spec.containers = Some(vec![
            container("app", Some("250m"), Some("64Mi")),
            container("side", None, None),
        ]);
        a.status.container_statuses = vec![
            status("app", "rustkube://k1-0", 1_000, true),
            status("side", "rustkube://k2-0", 1_000, true),
        ];
        a
    }

    /// The kubelet endpoint's `--fake-runtime` source: only this node's
    /// running pods, node usage present, containers at the request rate and
    /// pod totals summing them, all encoded as `/metrics/resource` series.
    #[test]
    fn kubelet_stats_fake_runtime_reports_node_pods_and_containers() {
        let mut other = pod("ns", "far", "uid-b", "n2", "Running");
        other.status.container_statuses = vec![status("app", "rustkube://k3-0", 1_000, true)];
        let pods = vec![snap_pod(), other];
        let src = KubeletResourceStats::new(
            "n1",
            PathBuf::from(CGROUP_V2_ROOT),
            UsageMode::Fake,
            Arc::new(move || pods.clone()),
        );
        let snap = src.snapshot();
        assert!(snap.node_cpu_usage_seconds.is_some(), "{snap:?}");
        let names: Vec<_> = snap
            .containers
            .iter()
            .map(|c| (c.pod.as_str(), c.container.as_str()))
            .collect();
        assert_eq!(names, vec![("web", "app"), ("web", "side")]);
        assert_eq!(snap.pods.len(), 1);

        // Deterministic values at a fixed instant: 2 s after startedAt.
        let local = local_pods(&[snap_pod()], "n1");
        let s = resource_snapshot(
            Path::new("/nonexistent-cgroup-root"),
            &UsageMode::Fake,
            &local,
            1_002_000,
        );
        let app = s.containers.first().unwrap();
        assert!(
            (app.cpu_usage_seconds.unwrap() - 0.5).abs() < 1e-9,
            "{app:?}"
        );
        assert_eq!(app.memory_working_set_bytes, Some(64 << 20));
        assert!((app.start_time_seconds - 1_000.0).abs() < f64::EPSILON);
        let p = s.pods.first().unwrap();
        assert_eq!(
            p.memory_working_set_bytes,
            Some((64 << 20) + FAKE_DEFAULT_MEMORY_BYTES)
        );

        let mut text = String::new();
        encode(&s, &mut text);
        for series in [
            "container_cpu_usage_seconds_total{",
            "container_memory_working_set_bytes{",
            "container_start_time_seconds{",
            "pod_cpu_usage_seconds_total{",
            "pod_memory_working_set_bytes{",
        ] {
            assert!(text.contains(series), "{series} missing: {text}");
        }
        let parsed = parse_resource_metrics(text.as_bytes(), &ParseLimits::default()).unwrap();
        assert_eq!(parsed.containers.len(), 2, "{text}");
    }

    /// The real-runtime inventory uses `rustkube-rt`'s exact layout:
    /// `<parent>/pod-<uid>/ctr-<id>`, a pre-R2 `<parent>/pod-<uid>/<id>`
    /// leaf when only that exists, and paths relative to the cgroup root.
    #[test]
    fn cgroup_inventory_matches_rustkube_rt_layout() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().to_path_buf();
        let parent = root.join("rustkube/rk-managed-1-ab");
        std::fs::create_dir_all(parent.join("pod-u1/ctr-k1-0")).unwrap();
        std::fs::create_dir_all(parent.join("pod-u1/k2-0")).unwrap();
        let pods = [
            local(
                "ns",
                "web",
                "u1",
                &[("app", "k1-0", 0, 0), ("legacy", "k2-0", 0, 0)],
            ),
            local("ns", "bad", "../x", &[("app", "k3-0", 0, 0)]),
        ];
        let inv = cgroup_inventory(&root, &parent, &pods);
        assert_eq!(inv.len(), 1);
        let p = inv.first().unwrap();
        assert_eq!(
            p.cgroup_rel_path.as_deref(),
            Some(Path::new("rustkube/rk-managed-1-ab/pod-u1"))
        );
        let leaves: Vec<_> = p
            .containers
            .iter()
            .map(|c| c.cgroup_rel_path.clone())
            .collect();
        assert_eq!(
            leaves,
            vec![
                PathBuf::from("rustkube/rk-managed-1-ab/pod-u1/ctr-k1-0"),
                PathBuf::from("rustkube/rk-managed-1-ab/pod-u1/k2-0"),
            ]
        );
    }

    /// Astra R1 P1 #4: an external runtime's `--rt-cgroup-parent` is where
    /// container counters are read (never the default parent); the managed
    /// subtree wins with `--spawn-runtime`; the fake runtime stays fake.
    #[test]
    fn usage_mode_follows_the_runtime_cgroup_parent() {
        let mut cfg = ServerConfig::new("/var/lib/rk");
        let parent = |cfg: &ServerConfig| match usage_mode(cfg) {
            UsageMode::Cgroup { pod_parent, .. } => Some(pod_parent),
            UsageMode::Fake => None,
        };
        assert_eq!(parent(&cfg), Some(PathBuf::from(DEFAULT_RT_CGROUP_PARENT)));
        cfg.external_rt_cgroup_parent = Some(PathBuf::from("/sys/fs/cgroup/ext/rt"));
        assert_eq!(parent(&cfg), Some(PathBuf::from("/sys/fs/cgroup/ext/rt")));
        cfg.rt_pod_cgroup_parent = Some(PathBuf::from("/sys/fs/cgroup/rustkube/rk-managed-1-a"));
        assert_eq!(
            parent(&cfg),
            Some(PathBuf::from("/sys/fs/cgroup/rustkube/rk-managed-1-a"))
        );
        cfg.runtime = RuntimeMode::Rt {
            socket: PathBuf::from("/run/ext/rt.sock"),
        };
        assert_eq!(
            usage_mode(&cfg),
            UsageMode::cgroup("/sys/fs/cgroup/rustkube/rk-managed-1-a", "/run/ext/rt.sock"),
            "the summary's `runtime` system container is found by the socket"
        );
        cfg.runtime = RuntimeMode::Fake;
        assert_eq!(usage_mode(&cfg), UsageMode::Fake);
    }

    /// A pod under an external runtime's custom parent is read from there,
    /// sidecar included; the same pod is invisible under the default parent.
    #[test]
    fn custom_external_parent_resolves_container_counters() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().to_path_buf();
        let custom = root.join("custom/rt");
        for (dir, usec, mem) in [
            (root.clone(), 5_000_000u64, 4u64 << 30),
            (custom.join("pod-u9"), 3_000_000, 90 << 20),
            (custom.join("pod-u9/ctr-k1-0"), 2_000_000, 70 << 20),
            (custom.join("pod-u9/ctr-k2-0"), 1_000_000, 20 << 20),
        ] {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("cpu.stat"), format!("usage_usec {usec}\n")).unwrap();
            std::fs::write(dir.join("memory.current"), format!("{mem}\n")).unwrap();
            std::fs::write(dir.join("memory.stat"), "anon 1\nfile 0\ninactive_file 0\n").unwrap();
        }
        let pods = [local(
            "ns",
            "ext",
            "u9",
            &[("app", "k1-0", 0, 0), ("log-shipper", "k2-0", 0, 0)],
        )];
        let mut cfg = ServerConfig::new("/var/lib/rk");
        cfg.external_rt_cgroup_parent = Some(custom);
        let text = render_exposition(&root, &usage_mode(&cfg), &pods);
        let s = parse_resource_metrics(text.as_bytes(), &ParseLimits::default()).unwrap();
        let got: BTreeMap<_, _> = s
            .containers
            .iter()
            .map(|(k, c)| (k.container.clone(), (c.usage.cpu_ns, c.usage.memory_bytes)))
            .collect();
        assert_eq!(
            got,
            BTreeMap::from([
                ("app".to_owned(), (Some(2 * NS), Some(70 << 20))),
                ("log-shipper".to_owned(), (Some(NS), Some(20 << 20))),
            ]),
            "{text}"
        );
        // The default parent does not hold this runtime's pods: no counters
        // are read there (the inventoried leaves do not exist).
        let text = render_exposition(
            &root,
            &UsageMode::cgroup(root.join("rustkube"), "rt.sock"),
            &pods,
        );
        let s = parse_resource_metrics(text.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(s.scrape_error, "{text}");
        assert!(
            s.containers
                .values()
                .all(|c| c.usage.cpu_ns.is_none() && c.usage.memory_bytes.is_none()),
            "{text}"
        );
    }

    /// End to end over a fixture cgroup tree: node, pod and container
    /// series read by the kubelet's reader and parsed by the engine.
    #[test]
    fn cgroup_exposition_reads_node_pod_and_containers() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().to_path_buf();
        let parent = root.join("rk");
        let write = |dir: &Path, usec: u64, cur: u64, inactive: u64| {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join("cpu.stat"), format!("usage_usec {usec}\n")).unwrap();
            std::fs::write(dir.join("memory.current"), format!("{cur}\n")).unwrap();
            std::fs::write(
                dir.join("memory.stat"),
                format!("anon 1\nfile 2\ninactive_file {inactive}\n"),
            )
            .unwrap();
        };
        write(&root, 9_000_000, 8 << 30, 1 << 30);
        write(&parent.join("pod-u1"), 3_000_000, 100 << 20, 10 << 20);
        write(&parent.join("pod-u1/ctr-k1-0"), 2_000_000, 60 << 20, 0);
        write(&parent.join("pod-u1/ctr-k2-0"), 1_000_000, 30 << 20, 0);
        let pods = [local(
            "ns",
            "web",
            "u1",
            &[("app", "k1-0", 0, 0), ("side", "k2-0", 0, 0)],
        )];
        let text = render_exposition(&root, &UsageMode::cgroup(parent, "rt.sock"), &pods);
        let s = parse_resource_metrics(text.as_bytes(), &ParseLimits::default()).unwrap();
        assert!(!s.scrape_error, "{text}");
        assert_eq!(s.node.cpu_ns, Some(9 * NS));
        assert_eq!(s.node.memory_bytes, Some(7 << 30));
        assert_eq!(s.containers.len(), 2);
        let mem: Vec<_> = s
            .containers
            .values()
            .map(|c| c.usage.memory_bytes)
            .collect();
        assert_eq!(mem, vec![Some(60 << 20), Some(30 << 20)]);
    }

    /// The `/stats/summary` inventory honours the request deadline inside
    /// its per-pod / per-container resolution loop, including a deadline that
    /// passes in the middle of the container loop.
    #[test]
    fn summary_pods_check_the_request_deadline() {
        let layout = SummaryLayout {
            cgroup_root: PathBuf::from("/nonexistent-cg"),
            log_root: PathBuf::from("/nonexistent-logs"),
            pods_dir: PathBuf::from("/nonexistent-pods"),
        };
        let pods = vec![snap_pod()];
        let live = CollectCtx::new(
            rk_kubelet_streaming::summary::SummaryOptions::default(),
            std::time::Instant::now() + std::time::Duration::from_secs(60),
        );
        let inv = summary_pods(&pods, "n1", &UsageMode::Fake, &layout, 2_000_000, &live).unwrap();
        assert_eq!(inv.len(), 1);
        assert_eq!(inv.first().unwrap().containers.len(), 2);
        let expired = CollectCtx::new(
            rk_kubelet_streaming::summary::SummaryOptions::default(),
            std::time::Instant::now(),
        );
        assert_eq!(
            summary_pods(&pods, "n1", &UsageMode::Fake, &layout, 2_000_000, &expired),
            Err(SummaryError::DeadlineExceeded)
        );
        // Checks: the pod, then one per raw container status (2). Three
        // succeed; two (pod + first container) expire before the second.
        let after = |n: usize| {
            CollectCtx::new(
                rk_kubelet_streaming::summary::SummaryOptions::default(),
                std::time::Instant::now() + std::time::Duration::from_secs(60),
            )
            .expire_after_checks(n)
        };
        assert!(summary_pods(&pods, "n1", &UsageMode::Fake, &layout, 2_000_000, &after(3)).is_ok());
        assert_eq!(
            summary_pods(&pods, "n1", &UsageMode::Fake, &layout, 2_000_000, &after(2)),
            Err(SummaryError::DeadlineExceeded),
            "deadline passing mid container loop"
        );
    }

    fn summary_ctx() -> CollectCtx {
        CollectCtx::new(
            rk_kubelet_streaming::summary::SummaryOptions::default(),
            std::time::Instant::now() + std::time::Duration::from_secs(60),
        )
    }

    fn with_memory_limit(mut c: Container, limit: &str) -> Container {
        c.resources.limits = Some(BTreeMap::from([(
            "memory".to_owned(),
            Quantity::parse(limit).unwrap(),
        )]));
        c
    }

    /// Upstream limits the pod only when every container is limited, and
    /// meters volumes by their kind: a token volume is one of them, a
    /// `hostPath` or `image` volume is not.
    #[test]
    fn summary_pods_carry_the_memory_limit_and_metered_volumes() {
        let layout = SummaryLayout {
            cgroup_root: PathBuf::from("/nonexistent-cg"),
            log_root: PathBuf::from("/nonexistent-logs"),
            pods_dir: PathBuf::from("/nonexistent-pods"),
        };
        let mode = UsageMode::cgroup("/nonexistent-cg/rk", "/nonexistent.sock");
        let mut p = snap_pod();
        let volume = |name: &str, volume_source: VolumeSource| Volume {
            name: name.to_owned(),
            volume_source,
        };
        p.spec.volumes = vec![
            volume(
                "host",
                VolumeSource {
                    host_path: Some(Box::default()),
                    ..VolumeSource::default()
                },
            ),
            volume(
                "scratch",
                VolumeSource {
                    empty_dir: Some(Box::default()),
                    ..VolumeSource::default()
                },
            ),
            volume(
                "oci",
                VolumeSource {
                    image: Some(Box::default()),
                    ..VolumeSource::default()
                },
            ),
            volume(
                "kube-api-access-x2x4z",
                VolumeSource {
                    projected: Some(Box::default()),
                    ..VolumeSource::default()
                },
            ),
        ];
        let inventory = |p: &Pod, mode: &UsageMode| {
            let pods = [p.clone()];
            let inv = summary_pods(&pods, "n1", mode, &layout, 2_000_000, &summary_ctx());
            inv.unwrap().pop().unwrap()
        };
        let got = inventory(&p, &mode);
        assert_eq!(got.metered_volumes, ["scratch", "kube-api-access-x2x4z"]);
        assert_eq!(got.memory_limit, None, "no container is limited");
        let ids: Vec<_> = got
            .containers
            .iter()
            .map(|c| c.runtime_id.as_deref())
            .collect();
        assert_eq!(ids, [Some("k1-0"), Some("k2-0")]);

        p.spec.containers = Some(vec![
            with_memory_limit(container("app", None, None), "64Mi"),
            container("side", None, None),
        ]);
        assert_eq!(inventory(&p, &mode).memory_limit, None, "one is not");
        p.spec.containers = Some(vec![
            with_memory_limit(container("app", None, None), "64Mi"),
            with_memory_limit(container("side", None, None), "16Mi"),
        ]);
        assert_eq!(inventory(&p, &mode).memory_limit, Some(80 << 20));

        let fake = inventory(&p, &UsageMode::Fake);
        assert!(fake.containers.iter().all(|c| c.runtime_id.is_none()));
    }

    /// The whole node source over a `rustkube-rt` data directory: the layer
    /// below `<data-dir>/kubelet-rt/containers/<id>/upper`, `containerFs`, the
    /// `pods` cgroup and the pod's available memory all reach the summary.
    #[test]
    fn kubelet_summary_reads_rustkube_rts_layout() {
        let td = tempfile::tempdir().unwrap();
        let (cg, data) = (td.path().join("cg"), td.path().join("data"));
        let write = |dir: &Path, file: &str, body: &str| {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join(file), body).unwrap();
        };
        for dir in [
            cg.clone(),
            cg.join("rk"),
            cg.join("rk/pod-uid-a"),
            cg.join("rk/pod-uid-a/ctr-k1-0"),
        ] {
            write(&dir, "cpu.stat", "usage_usec 1000\n");
            write(&dir, "memory.current", "4096\n");
            write(&dir, "memory.stat", "anon 1\nfile 0\ninactive_file 0\n");
            write(&dir, "memory.max", "max\n");
        }
        let layer = data.join("kubelet-rt/containers/k1-0/upper");
        write(&layer, "out", &"w".repeat(32 * 1024));
        let mut p = snap_pod();
        p.spec.containers = Some(vec![with_memory_limit(
            container("app", None, None),
            "64Mi",
        )]);
        p.status.container_statuses.truncate(1);
        let source = KubeletSummaryStats::new(
            "n1",
            UsageMode::cgroup(cg.join("rk"), td.path().join("no.sock")),
            Arc::new(move || vec![p.clone()]),
            &data,
            SummaryLayout {
                cgroup_root: cg,
                log_root: td.path().join("logs"),
                pods_dir: data.join("kubelet/pods"),
            },
        );
        let s = source.summary("n1", &summary_ctx()).unwrap();
        assert!(s.node.runtime.as_ref().unwrap().container_fs.is_some());
        let system = |name: &'static str| s.node.system_containers.iter().find(|c| c.name == name);
        let pods = system("pods").unwrap();
        assert!(pods.memory.unwrap().available_bytes.is_some());
        assert!(system("runtime").is_none(), "nothing listens");
        let pod = s.pods.first().unwrap();
        assert_eq!(pod.memory.unwrap().available_bytes, Some((64 << 20) - 4096));
        let rootfs = pod.containers.first().unwrap().rootfs.unwrap();
        assert!(rootfs.used_bytes.unwrap() >= 32 * 1024, "{rootfs:?}");
        assert_eq!(rootfs.inodes_used, Some(2), "upper + out");
    }
}
