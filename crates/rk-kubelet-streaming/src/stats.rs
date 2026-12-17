//! `/metrics/resource` Prometheus exposition backed by cgroup v2 (`cpu.stat`,
//! `memory.current`, `memory.stat`; at the Linux cgroup v2 root, which has no
//! `memory.current`, the root `memory.stat` `anon + file - inactive_file` like runc +
//! cAdvisor, or its `/proc/meminfo` equivalent on kernels without a root `memory.stat`),
//! with a pluggable cgroup root and pod/container inventory.
//!
//! Emits the canonical kubelet resource metrics:
//! * `scrape_error`
//! * `node_cpu_usage_seconds_total`
//! * `node_memory_working_set_bytes`
//! * `pod_cpu_usage_seconds_total`
//! * `pod_memory_working_set_bytes`
//! * `container_cpu_usage_seconds_total`
//! * `container_memory_working_set_bytes`
//! * `container_start_time_seconds`

use std::collections::BTreeMap;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::UNIX_EPOCH;

use rk_metrics::{MetricType, MetricsEncoder};

/// Parsed cgroup v2 CPU and memory usage for one cgroup directory.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CgroupV2Usage {
    /// Cumulative CPU time in microseconds (`cpu.stat` `usage_usec`).
    pub cpu_usage_usec: u64,
    /// Current memory usage in bytes (`memory.current`).
    pub memory_current_bytes: u64,
    /// Inactive file-backed cache in bytes (`memory.stat` `inactive_file`).
    pub memory_inactive_file_bytes: u64,
}

impl CgroupV2Usage {
    /// Cumulative CPU time in seconds (`usage_usec / 1e6`).
    #[must_use]
    pub fn cpu_usage_seconds(self) -> f64 {
        usec_to_seconds(self.cpu_usage_usec)
    }

    /// Kubernetes / cAdvisor working-set bytes (`memory.current - inactive_file`, clamped at 0).
    #[must_use]
    pub const fn memory_working_set_bytes(self) -> u64 {
        self.memory_current_bytes
            .saturating_sub(self.memory_inactive_file_bytes)
    }
}

fn usec_to_seconds(usec: u64) -> f64 {
    #[allow(clippy::cast_precision_loss)]
    {
        (usec as f64) / 1_000_000.0
    }
}

/// Stack-buffer size for small cgroup / proc files (`cpu.stat`,
/// `memory.current`, `memory.stat`). Files larger than this spill to a heap
/// `Vec<u8>`.
const SMALL_FILE_STACK_BUF: usize = 4096;

pub(crate) fn read_small_text_with<T>(
    path: &Path,
    parse: impl FnOnce(&str) -> io::Result<T>,
) -> io::Result<T> {
    let mut f = std::fs::File::open(path)?;
    let mut stack = [0u8; SMALL_FILE_STACK_BUF];
    let mut len = 0usize;
    let mut eof = false;
    while len < stack.len() {
        let Some(dst) = stack.get_mut(len..) else {
            break;
        };
        match f.read(dst) {
            Ok(0) => {
                eof = true;
                break;
            }
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    if eof {
        let text = std::str::from_utf8(stack.get(..len).unwrap_or_default())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        return parse(text);
    }
    let mut heap = Vec::with_capacity(SMALL_FILE_STACK_BUF * 2);
    heap.extend_from_slice(stack.get(..len).unwrap_or_default());
    f.read_to_end(&mut heap)?;
    let text =
        std::str::from_utf8(&heap).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    parse(text)
}

/// Read cgroup v2 `cpu.stat` `usage_usec` from `dir`.
///
/// # Errors
/// Missing `cpu.stat`, missing `usage_usec`, or unparseable integer.
pub fn read_cgroup_v2_cpu(dir: &Path) -> io::Result<u64> {
    read_small_text_with(&dir.join("cpu.stat"), |cpu_raw| {
        parse_kv_u64(cpu_raw, "usage_usec").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "cpu.stat missing or invalid usage_usec field",
            )
        })
    })
}

/// Read cgroup v2 `memory.current` and `memory.stat` (`inactive_file`) from `dir`.
///
/// Missing `memory.stat` or a missing/non-numeric `inactive_file` field is returned as an
/// error so callers report `scrape_error 1` instead of silently assuming `inactive_file = 0`.
///
/// # Errors
/// Missing or malformed `memory.current` or `memory.stat`.
pub fn read_cgroup_v2_memory(dir: &Path) -> io::Result<(u64, u64)> {
    let mut path = dir.join("memory.current");
    let memory_current_bytes = read_small_text_with(&path, |mem_cur_raw| {
        mem_cur_raw.trim().parse::<u64>().map_err(|_e| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid memory.current integer")
        })
    })?;

    path.set_file_name("memory.stat");
    let memory_inactive_file_bytes = read_small_text_with(&path, |stat_raw| {
        parse_kv_u64(stat_raw, "inactive_file").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "memory.stat missing or invalid inactive_file field",
            )
        })
    })?;

    Ok((memory_current_bytes, memory_inactive_file_bytes))
}

/// Read cgroup v2 `cpu.stat`, `memory.current`, and `memory.stat` from `dir`.
///
/// # Errors
/// Any I/O or parse failure reading the cgroup files.
pub fn read_cgroup_v2_usage(dir: &Path) -> io::Result<CgroupV2Usage> {
    let cpu_usage_usec = read_cgroup_v2_cpu(dir)?;
    let (memory_current_bytes, memory_inactive_file_bytes) = read_cgroup_v2_memory(dir)?;
    Ok(CgroupV2Usage {
        cpu_usage_usec,
        memory_current_bytes,
        memory_inactive_file_bytes,
    })
}

/// Read the cgroup v2 **root** working set from the root `memory.stat`, exactly as
/// runc / cAdvisor do when the root has no `memory.current`.
///
/// `opencontainers/cgroups` `fs2.statMemory` (v0.0.1) parses `memory.stat` and, when
/// `memory.current` is `ENOENT` at the unified mountpoint, emulates the usage in
/// `rootStatsFromMeminfo` as `anon + file` (cgroup v1's `rss + cache`); cAdvisor's
/// `setMemoryStats` (`container/libcontainer/handler.go`, v0.52.1) then reports
/// `working_set = usage - inactive_file` (clamped at 0). So the root working set is
/// `anon + file - inactive_file` (`≈ anon + active_file`), **not** a `/proc/meminfo`
/// `MemTotal - MemFree - …` total, which also counts kernel / slab / page-table memory
/// and overstates the node by tens of percent.
///
/// # Errors
/// I/O error (`NotFound` when the kernel exposes no root `memory.stat`), or a missing /
/// malformed `anon`, `file` or `inactive_file` field.
pub fn read_cgroup_v2_root_memory_stat_working_set(dir: &Path) -> io::Result<u64> {
    read_small_text_with(&dir.join("memory.stat"), |stat_raw| {
        let field = |key: &str| {
            parse_kv_u64(stat_raw, key).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("root memory.stat missing or invalid {key} field"),
                )
            })
        };
        let usage = field("anon")?.saturating_add(field("file")?);
        Ok(usage.saturating_sub(field("inactive_file")?))
    })
}

/// Read host node memory working-set bytes from a Linux `/proc/meminfo` file — the
/// fallback for kernels whose cgroup v2 root exposes neither `memory.current` nor
/// `memory.stat` (cAdvisor reports no root memory there at all).
///
/// Computes the `/proc/meminfo` equivalents of the root `memory.stat` formula
/// ([`read_cgroup_v2_root_memory_stat_working_set`]): `anon` = `AnonPages`
/// (`NR_ANON_MAPPED`), `file` = `Buffers + Cached + SwapCached` (`NR_FILE_PAGES`), minus
/// `Inactive(file)`. `SwapCached` defaults to 0 when absent.
///
/// # Errors
/// I/O error or missing/malformed required meminfo fields.
pub fn read_proc_meminfo_working_set(path: &Path) -> io::Result<u64> {
    let raw = std::fs::read_to_string(path)?;
    parse_proc_meminfo_working_set(&raw)
}

fn parse_meminfo_bytes(rest: &str) -> Option<u64> {
    let mut parts = rest.split_whitespace();
    let val = parts.next()?.parse::<u64>().ok()?;
    match parts.next() {
        None | Some("B") => Some(val),
        Some("kB") => val.checked_mul(1024),
        Some("mB") => val.checked_mul(1024 * 1024),
        _ => None,
    }
}

fn parse_proc_meminfo_working_set(text: &str) -> io::Result<u64> {
    let mut anon_pages: Option<u64> = None;
    let mut buffers: Option<u64> = None;
    let mut cached: Option<u64> = None;
    let mut swap_cached: Option<u64> = None;
    let mut inactive_file: Option<u64> = None;

    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let slot = match key.trim() {
            "AnonPages" => &mut anon_pages,
            "Buffers" => &mut buffers,
            "Cached" => &mut cached,
            "SwapCached" => &mut swap_cached,
            "Inactive(file)" => &mut inactive_file,
            _ => continue,
        };
        let bytes = parse_meminfo_bytes(rest).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("malformed /proc/meminfo entry for {key}"),
            )
        })?;
        *slot = Some(bytes);
    }

    match (anon_pages, buffers, cached, inactive_file) {
        (Some(anon), Some(buf), Some(cache), Some(inact)) => {
            let file = buf
                .saturating_add(cache)
                .saturating_add(swap_cached.unwrap_or(0));
            Ok(anon.saturating_add(file).saturating_sub(inact))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "/proc/meminfo missing AnonPages/Buffers/Cached/Inactive(file)",
        )),
    }
}

pub(crate) fn parse_kv_u64(text: &str, key: &str) -> Option<u64> {
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some(key) {
            let val = parts.next()?.parse::<u64>().ok()?;
            if parts.next().is_some() {
                return None;
            }
            return Some(val);
        }
    }
    None
}

fn dir_start_time_seconds(dir: &Path) -> f64 {
    let Ok(meta) = std::fs::metadata(dir) else {
        return 0.0;
    };
    let time = meta.created().or_else(|_| meta.modified());
    match time.ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()) {
        Some(d) => d.as_secs_f64(),
        None => 0.0,
    }
}

/// Resource metrics snapshot for a single pod.
#[derive(Debug, Clone, PartialEq)]
pub struct PodResourceStats {
    /// Pod namespace.
    pub namespace: String,
    /// Pod name.
    pub pod: String,
    /// Cumulative CPU usage in core-seconds (omitted if CPU scrape failed).
    pub cpu_usage_seconds: Option<f64>,
    /// Memory working-set in bytes (omitted if memory scrape failed).
    pub memory_working_set_bytes: Option<u64>,
}

/// Resource metrics snapshot for a single container.
#[derive(Debug, Clone, PartialEq)]
pub struct ContainerResourceStats {
    /// Pod namespace.
    pub namespace: String,
    /// Pod name.
    pub pod: String,
    /// Container name.
    pub container: String,
    /// Cumulative CPU usage in core-seconds (omitted if CPU scrape failed).
    pub cpu_usage_seconds: Option<f64>,
    /// Memory working-set in bytes (omitted if memory scrape failed).
    pub memory_working_set_bytes: Option<u64>,
    /// Container start time in Unix epoch seconds.
    pub start_time_seconds: f64,
}

/// Full `/metrics/resource` snapshot encoded into Prometheus text format.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ResourceSnapshot {
    /// Node cumulative CPU usage in core-seconds.
    pub node_cpu_usage_seconds: Option<f64>,
    /// Node memory working-set in bytes.
    pub node_memory_working_set_bytes: Option<u64>,
    /// Per-pod resource usage.
    pub pods: Vec<PodResourceStats>,
    /// Per-container resource usage: every inventoried container, including
    /// one whose cgroup reads all failed (no CPU / memory, but its start
    /// time is still encoded so consumers see the pod as incomplete).
    pub containers: Vec<ContainerResourceStats>,
    /// Whether any cgroup read failed during this scrape (`scrape_error`).
    pub scrape_error: bool,
}

/// Source of `/metrics/resource` snapshots (invoked on a blocking thread).
pub trait ResourceStatsSource: Send + Sync + 'static {
    /// Collect a fresh resource metrics snapshot.
    fn snapshot(&self) -> ResourceSnapshot;
}

/// Static / empty [`ResourceStatsSource`] returning a fixed [`ResourceSnapshot`].
#[derive(Debug, Clone, Default)]
pub struct StaticStatsSource {
    snapshot: ResourceSnapshot,
}

impl StaticStatsSource {
    /// Wrap a fixed snapshot.
    #[must_use]
    pub const fn new(snapshot: ResourceSnapshot) -> Self {
        Self { snapshot }
    }
}

impl ResourceStatsSource for StaticStatsSource {
    fn snapshot(&self) -> ResourceSnapshot {
        self.snapshot.clone()
    }
}

/// One container cgroup mapping inside a [`PodCgroupEntry`].
#[derive(Debug, Clone, PartialEq)]
pub struct ContainerCgroupEntry {
    /// Container name.
    pub name: String,
    /// Relative path under the cgroup v2 root (e.g. `kubepods/pod123/app`).
    pub cgroup_rel_path: PathBuf,
    /// Optional explicit container start time (Unix seconds); defaults to cgroup dir time.
    pub start_time_seconds: Option<f64>,
}

/// One pod and its containers mapped to cgroup v2 directories under a pluggable root.
#[derive(Debug, Clone, PartialEq)]
pub struct PodCgroupEntry {
    /// Pod namespace.
    pub namespace: String,
    /// Pod name.
    pub name: String,
    /// Optional pod-level cgroup relative path. When absent (or missing stats files), pod
    /// totals are summed across its containers.
    pub cgroup_rel_path: Option<PathBuf>,
    /// Containers belonging to the pod.
    pub containers: Vec<ContainerCgroupEntry>,
}

/// Cgroup v2 [`ResourceStatsSource`] with a pluggable filesystem root (e.g. `/sys/fs/cgroup`
/// in production or a temp fixture directory in tests) and pluggable `/proc/meminfo` path
/// for host root memory when the cgroup v2 root has neither `memory.current` nor
/// `memory.stat` (see [`read_cgroup_v2_root_memory_stat_working_set`]).
#[derive(Debug)]
pub struct CgroupV2StatsSource {
    cgroup_root: PathBuf,
    node_cgroup_rel_path: PathBuf,
    proc_meminfo_path: PathBuf,
    pods: RwLock<Arc<[PodCgroupEntry]>>,
}

impl CgroupV2StatsSource {
    /// Create a cgroup v2 reader rooted at `cgroup_root` with `/proc/meminfo` as the host
    /// memory fallback when the cgroup root has neither `memory.current` nor
    /// `memory.stat`.
    #[must_use]
    pub fn new(cgroup_root: impl Into<PathBuf>) -> Self {
        Self {
            cgroup_root: cgroup_root.into(),
            node_cgroup_rel_path: PathBuf::new(),
            proc_meminfo_path: PathBuf::from("/proc/meminfo"),
            pods: RwLock::new(Arc::from([])),
        }
    }

    /// Override the relative path for node-level cgroup files (default: root itself).
    #[must_use]
    pub fn with_node_cgroup_rel_path(mut self, rel: impl Into<PathBuf>) -> Self {
        self.node_cgroup_rel_path = rel.into();
        self
    }

    /// Override the `/proc/meminfo` path used when both `memory.current` and
    /// `memory.stat` are absent at the cgroup v2 root.
    #[must_use]
    pub fn with_proc_meminfo_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.proc_meminfo_path = path.into();
        self
    }

    /// Populate the initial pod/container cgroup inventory.
    #[must_use]
    pub fn with_pods(self, pods: Vec<PodCgroupEntry>) -> Self {
        self.set_pods(pods);
        self
    }

    /// Atomically replace the active pod/container cgroup inventory.
    pub fn set_pods(&self, pods: Vec<PodCgroupEntry>) {
        let mut guard = match self.pods.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = Arc::from(pods);
    }

    /// Shared handle helper.
    #[must_use]
    pub fn into_arc(self) -> Arc<Self> {
        Arc::new(self)
    }
}

impl CgroupV2StatsSource {
    /// Node memory working set. A cgroup with `memory.current` reports `memory.current -
    /// inactive_file`. The cgroup v2 root (normal on Linux `/sys/fs/cgroup`) has no
    /// `memory.current`: like runc + cAdvisor, use the root `memory.stat`
    /// (`anon + file - inactive_file`), and only on kernels without a root `memory.stat`
    /// fall back to the `/proc/meminfo` equivalent. If `memory.current` exists but
    /// `memory.stat` is missing or malformed, the read fails (`scrape_error`).
    fn node_memory_working_set(&self, node_dir: &Path, is_root_node: bool) -> io::Result<u64> {
        match read_cgroup_v2_memory(node_dir) {
            Ok((cur, inact)) => Ok(cur.saturating_sub(inact)),
            Err(e)
                if is_root_node
                    && e.kind() == io::ErrorKind::NotFound
                    && !node_dir.join("memory.current").exists() =>
            {
                match read_cgroup_v2_root_memory_stat_working_set(node_dir) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        read_proc_meminfo_working_set(&self.proc_meminfo_path)
                    }
                    other => other,
                }
            }
            Err(e) => Err(e),
        }
    }
}

impl ResourceStatsSource for CgroupV2StatsSource {
    fn snapshot(&self) -> ResourceSnapshot {
        let mut snap = ResourceSnapshot::default();
        let is_root_node = self.node_cgroup_rel_path.as_os_str().is_empty();
        let node_dir = if is_root_node {
            self.cgroup_root.clone()
        } else {
            self.cgroup_root.join(&self.node_cgroup_rel_path)
        };

        // Read node CPU independently so absent `memory.current` never discards CPU metrics.
        match read_cgroup_v2_cpu(&node_dir) {
            Ok(usec) => snap.node_cpu_usage_seconds = Some(usec_to_seconds(usec)),
            Err(_) => snap.scrape_error = true,
        }

        match self.node_memory_working_set(&node_dir, is_root_node) {
            Ok(ws) => snap.node_memory_working_set_bytes = Some(ws),
            Err(_) => snap.scrape_error = true,
        }

        let pods = match self.pods.read() {
            Ok(g) => Arc::clone(&g),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        };

        // Keep pod/container output deterministically ordered.
        let mut pod_map: BTreeMap<(String, String), PodResourceStats> = BTreeMap::new();
        let mut ctr_map: BTreeMap<(String, String, String), ContainerResourceStats> =
            BTreeMap::new();

        for pod in pods.iter() {
            let mut sum_cpu = 0.0f64;
            let mut any_cpu = false;
            let mut sum_mem = 0u64;
            let mut any_mem = false;
            for ctr in &pod.containers {
                let cdir = self.cgroup_root.join(&ctr.cgroup_rel_path);
                let cpu = match read_cgroup_v2_cpu(&cdir) {
                    Ok(usec) => {
                        let secs = usec_to_seconds(usec);
                        sum_cpu += secs;
                        any_cpu = true;
                        Some(secs)
                    }
                    Err(_) => {
                        snap.scrape_error = true;
                        None
                    }
                };
                let mem = match read_cgroup_v2_memory(&cdir) {
                    Ok((cur, inact)) => {
                        let ws = cur.saturating_sub(inact);
                        sum_mem = sum_mem.saturating_add(ws);
                        any_mem = true;
                        Some(ws)
                    }
                    Err(_) => {
                        snap.scrape_error = true;
                        None
                    }
                };
                // Every inventoried container is kept, even when both reads
                // failed: its `container_start_time_seconds` line (without
                // CPU / memory) tells a consumer the pod is incomplete, so it
                // omits the pod instead of summing only the readable siblings.
                let start = ctr
                    .start_time_seconds
                    .unwrap_or_else(|| dir_start_time_seconds(&cdir));
                ctr_map.insert(
                    (pod.namespace.clone(), pod.name.clone(), ctr.name.clone()),
                    ContainerResourceStats {
                        namespace: pod.namespace.clone(),
                        pod: pod.name.clone(),
                        container: ctr.name.clone(),
                        cpu_usage_seconds: cpu,
                        memory_working_set_bytes: mem,
                        start_time_seconds: start,
                    },
                );
            }

            let (pod_cpu, pod_mem) = if let Some(rel) = &pod.cgroup_rel_path {
                let pdir = self.cgroup_root.join(rel);
                let cpu = match read_cgroup_v2_cpu(&pdir) {
                    Ok(usec) => Some(usec_to_seconds(usec)),
                    Err(_) => {
                        snap.scrape_error = true;
                        any_cpu.then_some(sum_cpu)
                    }
                };
                let mem = match read_cgroup_v2_memory(&pdir) {
                    Ok((cur, inact)) => Some(cur.saturating_sub(inact)),
                    Err(_) => {
                        snap.scrape_error = true;
                        any_mem.then_some(sum_mem)
                    }
                };
                (cpu, mem)
            } else {
                (any_cpu.then_some(sum_cpu), any_mem.then_some(sum_mem))
            };

            if pod_cpu.is_some() || pod_mem.is_some() {
                pod_map.insert(
                    (pod.namespace.clone(), pod.name.clone()),
                    PodResourceStats {
                        namespace: pod.namespace.clone(),
                        pod: pod.name.clone(),
                        cpu_usage_seconds: pod_cpu,
                        memory_working_set_bytes: pod_mem,
                    },
                );
            }
        }

        snap.pods = pod_map.into_values().collect();
        snap.containers = ctr_map.into_values().collect();
        snap
    }
}

/// Encode `snapshot` into Prometheus text exposition format 0.0.4 using
/// [`rk_metrics::MetricsEncoder`].
pub fn encode(snapshot: &ResourceSnapshot, out: &mut String) {
    out.clear();
    let mut encoder = MetricsEncoder::new();
    // Formatting into `String` is infallible.
    let _encoded = encoder.encode_custom_to_fmt(out, |mw| {
        mw.write_header(
            "scrape_error",
            "1 if there was an error while getting container metrics, 0 otherwise",
            MetricType::Gauge,
        )?;
        mw.write_gauge_sample("scrape_error", &[], i64::from(snapshot.scrape_error))?;

        if let Some(cpu) = snapshot.node_cpu_usage_seconds {
            mw.write_header(
                "node_cpu_usage_seconds_total",
                "Cumulative cpu time consumed by the node in core-seconds",
                MetricType::Counter,
            )?;
            mw.write_float_gauge_sample("node_cpu_usage_seconds_total", &[], cpu)?;
        }

        if let Some(mem) = snapshot.node_memory_working_set_bytes {
            mw.write_header(
                "node_memory_working_set_bytes",
                "Current working set of the node in bytes",
                MetricType::Gauge,
            )?;
            mw.write_gauge_sample(
                "node_memory_working_set_bytes",
                &[],
                i64::try_from(mem).unwrap_or(i64::MAX),
            )?;
        }

        encode_pods(mw, &snapshot.pods)?;
        encode_containers(mw, &snapshot.containers)?;

        Ok(())
    });
}

/// Encode `snapshot` in cAdvisor-compatible Prometheus exposition format
/// (`/metrics/cadvisor`).
pub fn encode_cadvisor(snapshot: &ResourceSnapshot, out: &mut String) {
    out.clear();
    let mut encoder = MetricsEncoder::new();
    let _encoded = encoder.encode_custom_to_fmt(out, |mw| {
        mw.write_header(
            "cadvisor_version_info",
            "A metric with a constant '1' value labeled by kernel version, OS version, docker version, cadvisor version & cadvisor revision.",
            MetricType::Gauge,
        )?;
        mw.write_gauge_sample(
            "cadvisor_version_info",
            &[("cadvisorVersion", "rustkube-native")],
            1,
        )?;
        if snapshot.node_memory_working_set_bytes.is_some()
            || snapshot
                .containers
                .iter()
                .any(|c| c.memory_working_set_bytes.is_some())
        {
            mw.write_header(
                "container_memory_working_set_bytes",
                "Current working set in bytes.",
                MetricType::Gauge,
            )?;
            if let Some(mem) = snapshot.node_memory_working_set_bytes {
                mw.write_gauge_sample(
                    "container_memory_working_set_bytes",
                    &[("container", ""), ("id", "/"), ("namespace", ""), ("pod", "")],
                    i64::try_from(mem).unwrap_or(i64::MAX),
                )?;
            }
            for c in &snapshot.containers {
                if let Some(cmem) = c.memory_working_set_bytes {
                    let cid = format!("/kubepods/{}/{}/{}", c.namespace, c.pod, c.container);
                    mw.write_gauge_sample(
                        "container_memory_working_set_bytes",
                        &[
                            ("container", &c.container),
                            ("id", &cid),
                            ("namespace", &c.namespace),
                            ("pod", &c.pod),
                        ],
                        i64::try_from(cmem).unwrap_or(i64::MAX),
                    )?;
                }
            }
        }
        if snapshot.node_cpu_usage_seconds.is_some()
            || snapshot
                .containers
                .iter()
                .any(|c| c.cpu_usage_seconds.is_some())
        {
            mw.write_header(
                "container_cpu_usage_seconds_total",
                "Cumulative cpu time consumed in seconds.",
                MetricType::Counter,
            )?;
            if let Some(cpu) = snapshot.node_cpu_usage_seconds {
                mw.write_float_gauge_sample(
                    "container_cpu_usage_seconds_total",
                    &[("container", ""), ("id", "/"), ("namespace", ""), ("pod", "")],
                    cpu,
                )?;
            }
            for c in &snapshot.containers {
                if let Some(cpu) = c.cpu_usage_seconds {
                    let cid = format!("/kubepods/{}/{}/{}", c.namespace, c.pod, c.container);
                    mw.write_float_gauge_sample(
                        "container_cpu_usage_seconds_total",
                        &[
                            ("container", &c.container),
                            ("id", &cid),
                            ("namespace", &c.namespace),
                            ("pod", &c.pod),
                        ],
                        cpu,
                    )?;
                }
            }
        }
        if !snapshot.containers.is_empty() {
            mw.write_header(
                "container_start_time_seconds",
                "Start time of the container since unix epoch in seconds.",
                MetricType::Gauge,
            )?;
            for c in &snapshot.containers {
                let cid = format!("/kubepods/{}/{}/{}", c.namespace, c.pod, c.container);
                mw.write_float_gauge_sample(
                    "container_start_time_seconds",
                    &[
                        ("container", &c.container),
                        ("id", &cid),
                        ("namespace", &c.namespace),
                        ("pod", &c.pod),
                    ],
                    c.start_time_seconds,
                )?;
            }
        }
        Ok(())
    });
}

/// Encode kubelet probe metrics (`/metrics/probes`).
pub fn encode_probe_metrics(out: &mut String) {
    out.clear();
    let mut encoder = MetricsEncoder::new();
    let _encoded = encoder.encode_custom_to_fmt(out, |mw| {
        mw.write_header(
            "prober_probe_total",
            "Cumulative number of a liveness, readiness or startup probe for a container by result.",
            MetricType::Counter,
        )?;
        Ok(())
    });
}

fn encode_pods<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    pods: &[PodResourceStats],
) -> Result<(), S::Error> {
    if pods.iter().any(|p| p.cpu_usage_seconds.is_some()) {
        mw.write_header(
            "pod_cpu_usage_seconds_total",
            "Cumulative cpu time consumed by the pod in core-seconds",
            MetricType::Counter,
        )?;
        for p in pods {
            if let Some(cpu) = p.cpu_usage_seconds {
                mw.write_float_gauge_sample(
                    "pod_cpu_usage_seconds_total",
                    &[("namespace", &p.namespace), ("pod", &p.pod)],
                    cpu,
                )?;
            }
        }
    }

    if pods.iter().any(|p| p.memory_working_set_bytes.is_some()) {
        mw.write_header(
            "pod_memory_working_set_bytes",
            "Current working set of the pod in bytes",
            MetricType::Gauge,
        )?;
        for p in pods {
            if let Some(mem) = p.memory_working_set_bytes {
                mw.write_gauge_sample(
                    "pod_memory_working_set_bytes",
                    &[("namespace", &p.namespace), ("pod", &p.pod)],
                    i64::try_from(mem).unwrap_or(i64::MAX),
                )?;
            }
        }
    }
    Ok(())
}

fn encode_containers<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    containers: &[ContainerResourceStats],
) -> Result<(), S::Error> {
    if containers.is_empty() {
        return Ok(());
    }
    if containers.iter().any(|c| c.cpu_usage_seconds.is_some()) {
        mw.write_header(
            "container_cpu_usage_seconds_total",
            "Cumulative cpu time consumed by the container in core-seconds",
            MetricType::Counter,
        )?;
        for c in containers {
            if let Some(cpu) = c.cpu_usage_seconds {
                mw.write_float_gauge_sample(
                    "container_cpu_usage_seconds_total",
                    &[
                        ("container", &c.container),
                        ("namespace", &c.namespace),
                        ("pod", &c.pod),
                    ],
                    cpu,
                )?;
            }
        }
    }
    encode_container_mem_and_start(mw, containers)
}

fn encode_container_mem_and_start<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    containers: &[ContainerResourceStats],
) -> Result<(), S::Error> {
    if containers
        .iter()
        .any(|c| c.memory_working_set_bytes.is_some())
    {
        mw.write_header(
            "container_memory_working_set_bytes",
            "Current working set of the container in bytes",
            MetricType::Gauge,
        )?;
        for c in containers {
            if let Some(mem) = c.memory_working_set_bytes {
                mw.write_gauge_sample(
                    "container_memory_working_set_bytes",
                    &[
                        ("container", &c.container),
                        ("namespace", &c.namespace),
                        ("pod", &c.pod),
                    ],
                    i64::try_from(mem).unwrap_or(i64::MAX),
                )?;
            }
        }
    }

    mw.write_header(
        "container_start_time_seconds",
        "Start time of the container since unix epoch in seconds",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_float_gauge_sample(
            "container_start_time_seconds",
            &[
                ("container", &c.container),
                ("namespace", &c.namespace),
                ("pod", &c.pod),
            ],
            c.start_time_seconds,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cgroup_v2_and_encodes_prometheus() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("cpu.stat"),
            "usage_usec 2500000\nuser_usec 2000000\nsystem_usec 500000\n",
        )
        .unwrap();
        std::fs::write(root.path().join("memory.current"), "10000000\n").unwrap();
        std::fs::write(
            root.path().join("memory.stat"),
            "anon 6000000\ninactive_file 2500000\n",
        )
        .unwrap();

        let ctr_dir = root.path().join("kubepods/pod1/app");
        std::fs::create_dir_all(&ctr_dir).unwrap();
        std::fs::write(ctr_dir.join("cpu.stat"), "usage_usec 500000\n").unwrap();
        std::fs::write(ctr_dir.join("memory.current"), "4096000\n").unwrap();
        std::fs::write(ctr_dir.join("memory.stat"), "inactive_file 96000\n").unwrap();

        let src = CgroupV2StatsSource::new(root.path()).with_pods(vec![PodCgroupEntry {
            namespace: "default".into(),
            name: "web-0".into(),
            cgroup_rel_path: None,
            containers: vec![ContainerCgroupEntry {
                name: "app".into(),
                cgroup_rel_path: PathBuf::from("kubepods/pod1/app"),
                start_time_seconds: Some(1_700_000_000.0),
            }],
        }]);
        let snap = src.snapshot();
        assert!(!snap.scrape_error);
        assert_eq!(snap.node_memory_working_set_bytes, Some(7_500_000));
        let mut out = String::new();
        encode(&snap, &mut out);
        assert!(out.contains("scrape_error 0\n"));
        assert!(out.contains("node_cpu_usage_seconds_total 2.5\n"));
        assert!(out.contains("node_memory_working_set_bytes 7500000\n"));
        assert!(
            out.contains("pod_cpu_usage_seconds_total{namespace=\"default\",pod=\"web-0\"} 0.5\n")
        );
        assert!(out.contains(
            "pod_memory_working_set_bytes{namespace=\"default\",pod=\"web-0\"} 4000000\n"
        ));
        assert!(out.contains(
            "container_cpu_usage_seconds_total{container=\"app\",namespace=\"default\",pod=\"web-0\"} 0.5\n"
        ));
        assert!(out.contains(
            "container_memory_working_set_bytes{container=\"app\",namespace=\"default\",pod=\"web-0\"} 4000000\n"
        ));
        assert!(out.contains(
            "container_start_time_seconds{container=\"app\",namespace=\"default\",pod=\"web-0\"} 1700000000\n"
        ));
    }

    /// A `/proc/meminfo` whose naive `MemTotal - MemFree - Inactive(file)` total
    /// (6500 KiB) is far above the cAdvisor root working set: it must never be used.
    const MEMINFO: &str = concat!(
        "MemTotal:       10000 kB\n",
        "MemFree:         2000 kB\n",
        "MemAvailable:    5000 kB\n",
        "Buffers:          100 kB\n",
        "Cached:          2400 kB\n",
        "SwapCached:        50 kB\n",
        "Inactive(file):  1500 kB\n",
        "AnonPages:       1000 kB\n",
    );

    #[test]
    fn real_linux_cgroup_v2_root_without_memory_current_uses_root_memory_stat() {
        let dir = tempfile::tempdir().unwrap();
        let cg_root = dir.path().join("cgroup");
        std::fs::create_dir_all(&cg_root).unwrap();
        // Real Linux /sys/fs/cgroup root: cpu.stat + memory.stat, NO memory.current.
        std::fs::write(cg_root.join("cpu.stat"), "usage_usec 4250000\n").unwrap();
        std::fs::write(
            cg_root.join("memory.stat"),
            "anon 136609792\nfile 413077504\nkernel 28475392\nshmem 999424\ninactive_file 61685760\nactive_file 341516288\n",
        )
        .unwrap();
        let meminfo = dir.path().join("meminfo");
        std::fs::write(&meminfo, MEMINFO).unwrap();

        let src = CgroupV2StatsSource::new(&cg_root).with_proc_meminfo_path(&meminfo);
        let snap = src.snapshot();
        assert!(
            !snap.scrape_error,
            "real root layout must have scrape_error 0"
        );
        assert_eq!(snap.node_cpu_usage_seconds, Some(4.25));
        // cAdvisor: usage = anon + file; working_set = usage - inactive_file.
        // 136609792 + 413077504 - 61685760 = 488_001_536
        assert_eq!(snap.node_memory_working_set_bytes, Some(488_001_536));
        let mut out = String::new();
        encode(&snap, &mut out);
        assert!(out.contains("scrape_error 0\n"));
        assert!(out.contains("node_cpu_usage_seconds_total 4.25\n"));
        assert!(out.contains("node_memory_working_set_bytes 488001536\n"));

        // inactive_file larger than the usage clamps at 0 (cAdvisor's guard).
        std::fs::write(
            cg_root.join("memory.stat"),
            "anon 10\nfile 20\ninactive_file 100\n",
        )
        .unwrap();
        assert_eq!(src.snapshot().node_memory_working_set_bytes, Some(0));

        // A root memory.stat without `anon` is an error, never a guess.
        std::fs::write(cg_root.join("memory.stat"), "file 20\ninactive_file 1\n").unwrap();
        let snap = src.snapshot();
        assert!(snap.scrape_error);
        assert_eq!(snap.node_memory_working_set_bytes, None);
    }

    #[test]
    fn root_without_memory_current_or_memory_stat_uses_proc_meminfo_equivalent() {
        let dir = tempfile::tempdir().unwrap();
        let cg_root = dir.path().join("cgroup");
        std::fs::create_dir_all(&cg_root).unwrap();
        std::fs::write(cg_root.join("cpu.stat"), "usage_usec 4250000\n").unwrap();
        let meminfo = dir.path().join("meminfo");
        std::fs::write(&meminfo, MEMINFO).unwrap();

        let src = CgroupV2StatsSource::new(&cg_root).with_proc_meminfo_path(&meminfo);
        let snap = src.snapshot();
        assert!(!snap.scrape_error);
        // AnonPages + (Buffers + Cached + SwapCached) - Inactive(file)
        // = 1000 + (100 + 2400 + 50) - 1500 = 2050 KiB = 2_099_200 bytes.
        assert_eq!(snap.node_memory_working_set_bytes, Some(2_099_200));

        // Missing required fields: scrape_error, no sample.
        std::fs::write(&meminfo, "MemTotal: 10000 kB\nMemAvailable: 5000 kB\n").unwrap();
        let snap = src.snapshot();
        assert!(snap.scrape_error);
        assert_eq!(snap.node_memory_working_set_bytes, None);
        assert_eq!(snap.node_cpu_usage_seconds, Some(4.25));
    }

    #[test]
    fn missing_or_malformed_memory_stat_reports_scrape_error_and_omits_corrupt_sample() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("cpu.stat"), "usage_usec 1000000\n").unwrap();
        std::fs::write(root.path().join("memory.current"), "8000000\n").unwrap();
        std::fs::write(root.path().join("memory.stat"), "inactive_file 1000000\n").unwrap();

        let c1 = root.path().join("kubepods/pod1/missing-stat");
        std::fs::create_dir_all(&c1).unwrap();
        std::fs::write(c1.join("cpu.stat"), "usage_usec 250000\n").unwrap();
        std::fs::write(c1.join("memory.current"), "4000000\n").unwrap();
        // Intentionally NO memory.stat!

        let c2 = root.path().join("kubepods/pod1/bad-stat");
        std::fs::create_dir_all(&c2).unwrap();
        std::fs::write(c2.join("cpu.stat"), "usage_usec 500000\n").unwrap();
        std::fs::write(c2.join("memory.current"), "4000000\n").unwrap();
        std::fs::write(c2.join("memory.stat"), "inactive_file not_a_number\n").unwrap();

        let src = CgroupV2StatsSource::new(root.path()).with_pods(vec![PodCgroupEntry {
            namespace: "default".into(),
            name: "badmem".into(),
            cgroup_rel_path: None,
            containers: vec![
                ContainerCgroupEntry {
                    name: "missing-stat".into(),
                    cgroup_rel_path: PathBuf::from("kubepods/pod1/missing-stat"),
                    start_time_seconds: Some(1_700_000_000.0),
                },
                ContainerCgroupEntry {
                    name: "bad-stat".into(),
                    cgroup_rel_path: PathBuf::from("kubepods/pod1/bad-stat"),
                    start_time_seconds: Some(1_700_000_000.0),
                },
            ],
        }]);
        let snap = src.snapshot();
        assert!(
            snap.scrape_error,
            "missing/malformed memory.stat must set scrape_error"
        );
        let mut out = String::new();
        encode(&snap, &mut out);
        assert!(out.contains("scrape_error 1\n"));
        // CPU metrics were NOT discarded even though memory failed!
        assert!(out.contains(
            "container_cpu_usage_seconds_total{container=\"missing-stat\",namespace=\"default\",pod=\"badmem\"} 0.25\n"
        ));
        assert!(out.contains(
            "container_cpu_usage_seconds_total{container=\"bad-stat\",namespace=\"default\",pod=\"badmem\"} 0.5\n"
        ));
        // Corrupt working set samples MUST be omitted (never defaulted to inactive_file = 0).
        assert!(!out.contains("container_memory_working_set_bytes"));
        assert!(!out.contains("pod_memory_working_set_bytes"));
    }

    #[test]
    fn unreadable_container_is_kept_with_its_start_time_only() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("cpu.stat"), "usage_usec 1000000\n").unwrap();
        std::fs::write(root.path().join("memory.current"), "8000000\n").unwrap();
        std::fs::write(root.path().join("memory.stat"), "inactive_file 0\n").unwrap();
        let app = root.path().join("kubepods/pod1/app");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(app.join("cpu.stat"), "usage_usec 250000\n").unwrap();
        std::fs::write(app.join("memory.current"), "4096\n").unwrap();
        std::fs::write(app.join("memory.stat"), "inactive_file 0\n").unwrap();
        // The sidecar's cgroup is gone (or unreadable): BOTH reads fail.
        let src = CgroupV2StatsSource::new(root.path()).with_pods(vec![PodCgroupEntry {
            namespace: "default".into(),
            name: "web".into(),
            cgroup_rel_path: None,
            containers: vec![
                ContainerCgroupEntry {
                    name: "app".into(),
                    cgroup_rel_path: PathBuf::from("kubepods/pod1/app"),
                    start_time_seconds: Some(1_700_000_000.0),
                },
                ContainerCgroupEntry {
                    name: "sidecar".into(),
                    cgroup_rel_path: PathBuf::from("kubepods/pod1/sidecar"),
                    start_time_seconds: Some(1_700_000_001.0),
                },
            ],
        }]);
        let snap = src.snapshot();
        assert!(snap.scrape_error);
        // The sidecar is still in the snapshot: no CPU, no memory, its
        // name and start time intact.
        assert_eq!(snap.containers.len(), 2, "{:?}", snap.containers);
        let side = snap
            .containers
            .iter()
            .find(|c| c.container == "sidecar")
            .unwrap();
        assert!(side.cpu_usage_seconds.is_none());
        assert_eq!(side.memory_working_set_bytes, None);
        assert_eq!(
            side.start_time_seconds.to_bits(),
            1_700_000_001.0f64.to_bits()
        );
        let mut out = String::new();
        encode(&snap, &mut out);
        assert!(out.contains("scrape_error 1\n"));
        assert!(out.contains(
            "container_start_time_seconds{container=\"sidecar\",namespace=\"default\",pod=\"web\"} 1700000001\n"
        ));
        assert!(!out.contains("container_cpu_usage_seconds_total{container=\"sidecar\""));
        assert!(!out.contains("container_memory_working_set_bytes{container=\"sidecar\""));
        assert!(out.contains(
            "container_cpu_usage_seconds_total{container=\"app\",namespace=\"default\",pod=\"web\"} 0.25\n"
        ));
    }

    #[test]
    fn large_memory_stat_spills_cleanly_from_stack_to_heap() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("memory.current"), "10000\n").unwrap();
        let mut big_stat = String::new();
        for i in 0..300 {
            use core::fmt::Write as _;
            writeln!(big_stat, "padding_field_{i:03} 1234567890").unwrap();
        }
        big_stat.push_str("inactive_file 2500\n");
        assert!(big_stat.len() > SMALL_FILE_STACK_BUF);
        std::fs::write(dir.path().join("memory.stat"), &big_stat).unwrap();
        let (cur, inact) = read_cgroup_v2_memory(dir.path()).unwrap();
        assert_eq!((cur, inact), (10_000, 2_500));
    }
}
