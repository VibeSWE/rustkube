//! Dedicated cAdvisor-compatible `/metrics/cadvisor` collector and Prometheus
//! exposition encoder backed by Linux cgroup v2 and `/proc/<pid>`.
//!
//! Collection is strictly on-demand (lazy): expensive `/proc/<pid>/fd`,
//! `/proc/<pid>/status`, `/proc/<pid>/limits`, and extended cgroup v2 files
//! (`cpu.stat`, `cpu.max`, `cpu.weight`, `memory.current`, `memory.stat`,
//! `memory.peak`, `memory.events`, `memory.max`, `memory.low`,
//! `memory.swap.current`, `memory.swap.max`, `io.stat`, `pids.current`,
//! `pids.max`, `cgroup.procs`) are read ONLY when `/metrics/cadvisor` is
//! scraped, never during `/metrics/resource` or `/stats/summary`.

use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rk_metrics::{MetricType, MetricsEncoder};

use crate::stats::{
    parse_kv_u64, read_cgroup_v2_cpu, read_cgroup_v2_memory,
    read_cgroup_v2_root_memory_stat_working_set, read_proc_meminfo_working_set,
    read_small_text_with,
};

/// Default CFS CPU period in microseconds (`100ms`, matching Linux / kubelet).
pub const DEFAULT_CPU_PERIOD_US: u64 = 100_000;

/// Minimum cgroup v1-scale CPU shares (upstream kubelet `cm.MinShares`).
pub const MIN_CPU_SHARES: u64 = 2;

/// Maximum cgroup v1-scale CPU shares.
pub const MAX_CPU_SHARES: u64 = 262_144;

/// Upper bound on PIDs scanned per container cgroup to bound per-scrape work.
const MAX_PIDS_PER_CONTAINER: usize = 4096;

/// Upper bound on `/proc/<pid>/fd` directory entries scanned per PID.
const MAX_FDS_PER_PID: usize = 65_536;

/// Host memory page size in bytes for rounding memory limits down to page
/// boundaries (4 KiB on x86_64/arm64/riscv64, 64 KiB on powerpc64).
#[must_use]
pub const fn host_page_size() -> u64 {
    if cfg!(target_arch = "powerpc64") {
        65_536
    } else {
        4_096
    }
}

/// Round `bytes` down to a multiple of `page_size` (must be power of two;
/// non-zero fallback returns `bytes` unchanged).
#[must_use]
pub const fn round_down_to_page_size(bytes: u64, page_size: u64) -> u64 {
    if page_size == 0 {
        return bytes;
    }
    (bytes / page_size) * page_size
}

/// Convert cgroup v2 `cpu.weight` (`1..=10000`) to Kubernetes / cgroup v1
/// `cpu.shares` (`2..=262144`), the exact inverse of
/// `opencontainers/cgroups.ConvertCPUSharesToCgroupV2Value` (and
/// `rustkube_rt::cgroup::cpu_shares_to_weight`):
/// * `weight <= 1` → `2` (`MinShares`, BestEffort / minimal pods)
/// * `weight == 100` → `1024` (1 full CPU)
/// * `weight >= 10000` → `262144`
#[must_use]
pub fn cpu_weight_to_shares(weight: u64) -> u64 {
    if weight <= 1 {
        return MIN_CPU_SHARES;
    }
    if weight >= 10_000 {
        return MAX_CPU_SHARES;
    }
    // Forward formula: log10(w) = (l^2 + 125*l) / 612 - 7/34, l = log2(shares).
    // Solving the quadratic for l >= 1:
    //   l = (-125 + sqrt(16129 + 2448 * log10(w))) / 2
    #[allow(clippy::cast_precision_loss)]
    let y = (weight as f64).log10();
    let l = (-125.0 + (16_129.0 + 2_448.0 * y).sqrt()) / 2.0;
    let raw = 2.0_f64.powf(l).round();
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let shares = if raw.is_finite() && raw >= 2.0 {
        raw as u64
    } else {
        MIN_CPU_SHARES
    };
    shares.clamp(MIN_CPU_SHARES, MAX_CPU_SHARES)
}

/// Convert Kubernetes milliCPU to CFS `cpu.shares` (`MilliCPUToShares`), with
/// floor [`MIN_CPU_SHARES`] (`2`) when `milli_cpu == 0`.
#[must_use]
pub const fn milli_cpu_to_shares(milli_cpu: u64) -> u64 {
    let shares = milli_cpu.saturating_mul(1024) / 1000;
    if shares < MIN_CPU_SHARES {
        MIN_CPU_SHARES
    } else if shares > MAX_CPU_SHARES {
        MAX_CPU_SHARES
    } else {
        shares
    }
}

/// Block I/O statistics for one device from cgroup v2 `io.stat`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CadvisorBlkioDevice {
    /// Device label (e.g. `"/dev/sda"`, `"8:0"`, or `""` when zero/unspecified).
    pub device: String,
    /// Block device major number.
    pub major: u64,
    /// Block device minor number.
    pub minor: u64,
    /// Cumulative bytes read (`rbytes`).
    pub read_bytes: u64,
    /// Cumulative bytes written (`wbytes`).
    pub write_bytes: u64,
    /// Cumulative read operations (`rios`).
    pub read_ops: u64,
    /// Cumulative write operations (`wios`).
    pub write_ops: u64,
}

/// Full cAdvisor statistics for one container.
#[derive(Debug, Clone, PartialEq)]
pub struct CadvisorContainerStats {
    /// Canonical cgroup path with leading `/` (e.g. `"/rustkube/pod-<uid>/ctr-<id>"`).
    pub id: String,
    /// Runtime container name / ID (`name` label).
    pub name: String,
    /// Container image (`image` label).
    pub image: String,
    /// Pod namespace (`namespace` label).
    pub namespace: String,
    /// Pod name (`pod` label).
    pub pod: String,
    /// Container name (`container` label).
    pub container: String,

    /// Container start time in Unix epoch seconds (`container_start_time_seconds`).
    pub start_time_seconds: f64,
    /// Last observation timestamp in Unix epoch seconds (`container_last_seen`).
    pub last_seen_seconds: f64,

    /// Cumulative total CPU time in seconds (`cpu.stat` `usage_usec / 1e6`).
    pub cpu_usage_seconds_total: f64,
    /// Cumulative user CPU time in seconds (`cpu.stat` `user_usec / 1e6`).
    pub cpu_user_seconds_total: f64,
    /// Cumulative system CPU time in seconds (`cpu.stat` `system_usec / 1e6`).
    pub cpu_system_seconds_total: f64,
    /// CFS enforcement periods (`cpu.stat` `nr_periods`).
    pub cpu_cfs_periods_total: Option<u64>,
    /// CFS throttled periods (`cpu.stat` `nr_throttled`).
    pub cpu_cfs_throttled_periods_total: Option<u64>,
    /// Cumulative throttled CPU time in seconds (`cpu.stat` `throttled_usec / 1e6`).
    pub cpu_cfs_throttled_seconds_total: Option<f64>,

    /// Configured CFS CPU period in microseconds (`cpu.max` period, default `100000`).
    pub spec_cpu_period: u64,
    /// Configured CPU shares (`cpu.weight` mapped to v1 shares; `2` for BestEffort).
    pub spec_cpu_shares: u64,
    /// Configured CFS CPU quota in microseconds (`None` when unlimited/`max`).
    pub spec_cpu_quota: Option<u64>,

    /// Current memory usage in bytes (`memory.current`).
    pub memory_usage_bytes: u64,
    /// Working set in bytes (`memory.current - inactive_file`).
    pub memory_working_set_bytes: u64,
    /// Resident anonymous memory in bytes (`memory.stat` `anon`).
    pub memory_rss_bytes: u64,
    /// Page cache memory in bytes (`memory.stat` `file`).
    pub memory_cache_bytes: u64,
    /// Memory-mapped file bytes (`memory.stat` `file_mapped`).
    pub memory_mapped_file_bytes: u64,
    /// Peak memory usage in bytes (`memory.peak`, fallback `memory.current`).
    pub memory_max_usage_bytes: u64,
    /// Swap usage in bytes (`memory.swap.current`).
    pub memory_swap_bytes: u64,
    /// Memory allocation failure count (cgroup v1 compat; `0` on cgroup v2).
    pub memory_failcnt: u64,
    /// Number of times memory exceeded `memory.high` (`memory.events` `high`).
    pub memory_events_high_total: u64,
    /// Number of times memory hit `memory.max` (`memory.events` `max`).
    pub memory_events_max_total: u64,
    /// Number of OOM kills in the cgroup (`memory.events` `oom_kill`).
    pub oom_events_total: u64,
    /// Minor + major page faults (`memory.stat` `pgfault`).
    pub pgfault: u64,
    /// Major page faults (`memory.stat` `pgmajfault`).
    pub pgmajfault: u64,

    /// Page-aligned memory limit in bytes (`memory.max`, `0` if unlimited).
    pub spec_memory_limit_bytes: u64,
    /// Soft memory reservation in bytes (`memory.low`, `0` if unset).
    pub spec_memory_reservation_limit_bytes: u64,
    /// Swap limit in bytes (`memory.swap.max`, `0` if disabled/unlimited).
    pub spec_memory_swap_limit_bytes: u64,

    /// Number of processes in the container (`cgroup.procs` count).
    pub processes: u64,
    /// Number of threads across all processes (`/proc/<pid>/status` `Threads`).
    pub threads: u64,
    /// Maximum allowed threads/PIDs (`pids.max`, `0` when `"max"`/unlimited).
    pub threads_max: u64,
    /// Open file descriptors across all processes (`/proc/<pid>/fd` count).
    pub file_descriptors: u64,
    /// Open sockets across all processes (`/proc/<pid>/fd` targets starting with `socket:[`).
    pub sockets: u64,
    /// Soft `RLIMIT_NOFILE` limit (`/proc/<pid>/limits` `Max open files`).
    pub ulimit_max_open_files_soft: u64,

    /// Per-device block I/O stats from `io.stat`.
    pub blkio: Vec<CadvisorBlkioDevice>,
    /// Container writable filesystem / log usage in bytes.
    pub fs_usage_bytes: u64,
}

/// Complete `/metrics/cadvisor` snapshot collected on demand.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CadvisorSnapshot {
    /// Node-level cumulative CPU usage in seconds (emitted with `id="/"`).
    pub node_cpu_usage_seconds: Option<f64>,
    /// Node-level working set in bytes (emitted with `id="/"`).
    pub node_memory_working_set_bytes: Option<u64>,
    /// Per-container cAdvisor stats (deterministically ordered).
    pub containers: Vec<CadvisorContainerStats>,
}

/// On-demand source of `/metrics/cadvisor` snapshots (invoked on a blocking thread
/// only when `/metrics/cadvisor` is scraped).
pub trait CadvisorStatsSource: Send + Sync + 'static {
    /// Collect a fresh cAdvisor snapshot.
    fn cadvisor_snapshot(&self) -> CadvisorSnapshot;
}

/// Static [`CadvisorStatsSource`] returning a fixed snapshot (for tests).
#[derive(Debug, Clone, Default)]
pub struct StaticCadvisorSource {
    snapshot: CadvisorSnapshot,
}

impl StaticCadvisorSource {
    /// Wrap a fixed snapshot.
    #[must_use]
    pub const fn new(snapshot: CadvisorSnapshot) -> Self {
        Self { snapshot }
    }
}

impl CadvisorStatsSource for StaticCadvisorSource {
    fn cadvisor_snapshot(&self) -> CadvisorSnapshot {
        self.snapshot.clone()
    }
}

/// Input descriptor for collecting one live container from cgroup v2 + `/proc`.
#[derive(Debug, Clone, PartialEq)]
pub struct CadvisorContainerTarget {
    /// Pod namespace.
    pub namespace: String,
    /// Pod name.
    pub pod: String,
    /// Container name.
    pub container: String,
    /// Runtime container ID (`name` label).
    pub runtime_id: String,
    /// Container image (`image` label).
    pub image: String,
    /// Relative path of the container cgroup under the cgroup v2 root.
    pub cgroup_rel_path: PathBuf,
    /// Container start time in Unix seconds (falls back to cgroup dir mtime if `None`).
    pub start_time_seconds: Option<f64>,
    /// Pod spec `resources.requests.cpu` in millicores (fallback when `cpu.weight` absent).
    pub spec_cpu_request_milli: u64,
    /// Pod spec `resources.limits.memory` in bytes (fallback when `memory.max` absent).
    pub spec_memory_limit_bytes: u64,
    /// Measured container filesystem/log bytes (optional; `0` when unknown).
    pub fs_usage_bytes: u64,
}

/// Parsed cgroup v2 `cpu.stat` fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CgroupV2CpuStat {
    /// Total CPU usage in microseconds (`usage_usec`).
    pub usage_usec: u64,
    /// User CPU time in microseconds (`user_usec`).
    pub user_usec: u64,
    /// System CPU time in microseconds (`system_usec`).
    pub system_usec: u64,
    /// Number of CFS periods (`nr_periods`), if present.
    pub nr_periods: Option<u64>,
    /// Number of throttled periods (`nr_throttled`), if present.
    pub nr_throttled: Option<u64>,
    /// Throttled time in microseconds (`throttled_usec`), if present.
    pub throttled_usec: Option<u64>,
}

/// Parsed cgroup v2 `memory.stat` fields needed for cAdvisor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CgroupV2MemoryStat {
    /// Anonymous memory (`anon`).
    pub anon: u64,
    /// File-backed page cache (`file`).
    pub file: u64,
    /// Mapped file bytes (`file_mapped`).
    pub file_mapped: u64,
    /// Inactive file-backed pages (`inactive_file`).
    pub inactive_file: u64,
    /// Total page faults (`pgfault`).
    pub pgfault: u64,
    /// Major page faults (`pgmajfault`).
    pub pgmajfault: u64,
}

/// Parsed cgroup v2 `memory.events` counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CgroupV2MemoryEvents {
    /// Exceeded `memory.high` count (`high`).
    pub high: u64,
    /// Hit `memory.max` count (`max`).
    pub max: u64,
    /// OOM killer invocations (`oom`).
    pub oom: u64,
    /// Processes killed by OOM (`oom_kill`).
    pub oom_kill: u64,
}

/// Parsed `/proc/<pid>` aggregate statistics across all PIDs in a container cgroup.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcPidAggregate {
    /// Number of processes listed in `cgroup.procs`.
    pub processes: u64,
    /// Sum of `Threads:` across `/proc/<pid>/status` (`None` if no status readable).
    pub threads: Option<u64>,
    /// Total open file descriptors across `/proc/<pid>/fd`.
    pub file_descriptors: u64,
    /// Total open sockets (`/proc/<pid>/fd` symlinks to `socket:[...]`).
    pub sockets: u64,
    /// Soft `Max open files` ulimit from `/proc/<pid>/limits` of the first readable PID.
    pub ulimit_max_open_files_soft: Option<u64>,
}

fn usec_to_seconds(usec: u64) -> f64 {
    #[allow(clippy::cast_precision_loss)]
    {
        (usec as f64) / 1_000_000.0
    }
}

/// Current Unix epoch time in seconds as `f64`.
#[must_use]
pub fn unix_now_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// Parse cgroup v2 `cpu.stat` text.
#[must_use]
pub fn parse_cpu_stat(text: &str) -> CgroupV2CpuStat {
    CgroupV2CpuStat {
        usage_usec: parse_kv_u64(text, "usage_usec").unwrap_or(0),
        user_usec: parse_kv_u64(text, "user_usec").unwrap_or(0),
        system_usec: parse_kv_u64(text, "system_usec").unwrap_or(0),
        nr_periods: parse_kv_u64(text, "nr_periods"),
        nr_throttled: parse_kv_u64(text, "nr_throttled"),
        throttled_usec: parse_kv_u64(text, "throttled_usec"),
    }
}

/// Parse cgroup v2 `cpu.max` (`"<quota|max> <period>"`) into `(quota_opt, period_us)`.
#[must_use]
pub fn parse_cpu_max(text: &str) -> (Option<u64>, u64) {
    let mut parts = text.split_whitespace();
    let quota = match parts.next() {
        Some("max") | None => None,
        Some(q) => q.parse::<u64>().ok().filter(|&v| v > 0),
    };
    let period = parts
        .next()
        .and_then(|p| p.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_CPU_PERIOD_US);
    (quota, period)
}

/// Parse a cgroup v2 `"max"` or integer file (`memory.max`, `memory.low`,
/// `memory.swap.max`, `pids.max`). Returns `Some(0)` for `"max"`.
#[must_use]
pub fn parse_cgroup_limit_or_max(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    if trimmed == "max" {
        return Some(0);
    }
    trimmed.parse::<u64>().ok()
}

/// Parse cgroup v2 `memory.stat` text.
#[must_use]
pub fn parse_memory_stat(text: &str) -> CgroupV2MemoryStat {
    CgroupV2MemoryStat {
        anon: parse_kv_u64(text, "anon").unwrap_or(0),
        file: parse_kv_u64(text, "file").unwrap_or(0),
        file_mapped: parse_kv_u64(text, "file_mapped").unwrap_or(0),
        inactive_file: parse_kv_u64(text, "inactive_file").unwrap_or(0),
        pgfault: parse_kv_u64(text, "pgfault").unwrap_or(0),
        pgmajfault: parse_kv_u64(text, "pgmajfault").unwrap_or(0),
    }
}

/// Parse cgroup v2 `memory.events` text.
#[must_use]
pub fn parse_memory_events(text: &str) -> CgroupV2MemoryEvents {
    CgroupV2MemoryEvents {
        high: parse_kv_u64(text, "high").unwrap_or(0),
        max: parse_kv_u64(text, "max").unwrap_or(0),
        oom: parse_kv_u64(text, "oom").unwrap_or(0),
        oom_kill: parse_kv_u64(text, "oom_kill").unwrap_or(0),
    }
}

/// Parse cgroup v2 `io.stat` lines (`<maj>:<min> rbytes=... wbytes=... rios=... wios=...`).
#[must_use]
pub fn parse_io_stat(text: &str) -> Vec<CadvisorBlkioDevice> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(dev_id) = parts.next() else {
            continue;
        };
        let Some((maj_s, min_s)) = dev_id.split_once(':') else {
            continue;
        };
        let (Ok(major), Ok(minor)) = (maj_s.parse::<u64>(), min_s.parse::<u64>()) else {
            continue;
        };
        let mut dev = CadvisorBlkioDevice {
            device: resolve_block_device_name(major, minor),
            major,
            minor,
            ..CadvisorBlkioDevice::default()
        };
        for kv in parts {
            let Some((k, v)) = kv.split_once('=') else {
                continue;
            };
            let Ok(n) = v.parse::<u64>() else {
                continue;
            };
            match k {
                "rbytes" => dev.read_bytes = n,
                "wbytes" => dev.write_bytes = n,
                "rios" => dev.read_ops = n,
                "wios" => dev.write_ops = n,
                _ => {}
            }
        }
        out.push(dev);
    }
    out
}

fn resolve_block_device_name(major: u64, minor: u64) -> String {
    let sys_link = PathBuf::from(format!("/sys/dev/block/{major}:{minor}"));
    if let Ok(target) = std::fs::read_link(sys_link) {
        if let Some(name) = target.file_name().and_then(|s| s.to_str()) {
            if !name.is_empty() {
                return format!("/dev/{name}");
            }
        }
    }
    format!("{major}:{minor}")
}

/// Parse `Threads:\t<N>` from `/proc/<pid>/status`.
#[must_use]
pub fn parse_proc_status_threads(text: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Threads:") {
            return rest.trim().parse::<u64>().ok();
        }
    }
    None
}

/// Parse soft limit for `Max open files` from `/proc/<pid>/limits`.
#[must_use]
pub fn parse_proc_limits_nofile_soft(text: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Max open files") {
            let soft = rest.split_whitespace().next()?;
            if soft == "unlimited" {
                return Some(0);
            }
            return soft.parse::<u64>().ok();
        }
    }
    None
}

/// Parse PIDs from cgroup v2 `cgroup.procs` (capped at [`MAX_PIDS_PER_CONTAINER`]).
#[must_use]
pub fn parse_cgroup_procs(text: &str) -> Vec<u32> {
    let mut pids = Vec::new();
    for line in text.lines() {
        if pids.len() >= MAX_PIDS_PER_CONTAINER {
            break;
        }
        if let Ok(pid) = line.trim().parse::<u32>() {
            if pid > 0 {
                pids.push(pid);
            }
        }
    }
    pids
}

/// Collect FD, socket, thread, and `RLIMIT_NOFILE` counts for `pids` under
/// `proc_root` (normally `/proc`). Processes that exit mid-scrape are skipped.
#[must_use]
pub fn collect_proc_pids(proc_root: &Path, pids: &[u32]) -> ProcPidAggregate {
    let mut agg = ProcPidAggregate {
        processes: u64::try_from(pids.len()).unwrap_or(u64::MAX),
        ..ProcPidAggregate::default()
    };
    let mut thread_sum = 0u64;
    let mut any_threads = false;
    for &pid in pids {
        let pid_dir = proc_root.join(pid.to_string());
        if let Ok(entries) = std::fs::read_dir(pid_dir.join("fd")) {
            for entry in entries.flatten().take(MAX_FDS_PER_PID) {
                agg.file_descriptors = agg.file_descriptors.saturating_add(1);
                if let Ok(target) = std::fs::read_link(entry.path()) {
                    if target.to_string_lossy().starts_with("socket:[") {
                        agg.sockets = agg.sockets.saturating_add(1);
                    }
                }
            }
        }
        if let Ok(Some(t)) = read_small_text_with(&pid_dir.join("status"), |s| {
            Ok(parse_proc_status_threads(s))
        }) {
            thread_sum = thread_sum.saturating_add(t);
            any_threads = true;
        }
        if agg.ulimit_max_open_files_soft.is_none() {
            if let Ok(Some(soft)) = read_small_text_with(&pid_dir.join("limits"), |s| {
                Ok(parse_proc_limits_nofile_soft(s))
            }) {
                agg.ulimit_max_open_files_soft = Some(soft);
            }
        }
    }
    if any_threads {
        agg.threads = Some(thread_sum);
    }
    agg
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

fn canonical_cgroup_id(rel: &Path) -> String {
    let s = rel.to_string_lossy();
    let trimmed = s.trim_start_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        format!("/{trimmed}")
    }
}

struct ContainerMemoryFields {
    current: u64,
    stat: CgroupV2MemoryStat,
    peak: u64,
    events: CgroupV2MemoryEvents,
    swap: u64,
    limit: u64,
    reservation: u64,
    swap_limit: u64,
}

fn read_container_memory_fields(
    cdir: &Path,
    spec_memory_limit_bytes: u64,
    page: u64,
) -> ContainerMemoryFields {
    let current = read_small_text_with(&cdir.join("memory.current"), |s| {
        Ok(s.trim().parse::<u64>().ok())
    })
    .ok()
    .flatten()
    .unwrap_or(0);
    let stat = read_small_text_with(&cdir.join("memory.stat"), |s| Ok(parse_memory_stat(s)))
        .unwrap_or_default();
    let peak = read_small_text_with(&cdir.join("memory.peak"), |s| {
        Ok(s.trim().parse::<u64>().ok())
    })
    .ok()
    .flatten()
    .unwrap_or(current);
    let events = read_small_text_with(&cdir.join("memory.events"), |s| Ok(parse_memory_events(s)))
        .unwrap_or_default();
    let swap = read_small_text_with(&cdir.join("memory.swap.current"), |s| {
        Ok(s.trim().parse::<u64>().ok())
    })
    .ok()
    .flatten()
    .unwrap_or(0);
    let limit = read_small_text_with(&cdir.join("memory.max"), |s| {
        Ok(parse_cgroup_limit_or_max(s))
    })
    .ok()
    .flatten()
    .map_or_else(
        || round_down_to_page_size(spec_memory_limit_bytes, page),
        |n| round_down_to_page_size(n, page),
    );
    let reservation = read_small_text_with(&cdir.join("memory.low"), |s| {
        Ok(parse_cgroup_limit_or_max(s))
    })
    .ok()
    .flatten()
    .unwrap_or(0);
    let swap_limit = read_small_text_with(&cdir.join("memory.swap.max"), |s| {
        Ok(parse_cgroup_limit_or_max(s))
    })
    .ok()
    .flatten()
    .map_or(0, |n| round_down_to_page_size(n, page));

    ContainerMemoryFields {
        current,
        stat,
        peak,
        events,
        swap,
        limit,
        reservation,
        swap_limit,
    }
}

/// Collect a single container's cAdvisor metrics from cgroup v2 (`cgroup_root`
/// + `target.cgroup_rel_path`) and `proc_root` (typically `/proc`).
#[must_use]
pub fn collect_container_cgroup(
    cgroup_root: &Path,
    proc_root: &Path,
    target: &CadvisorContainerTarget,
    scraped_at_unix_seconds: f64,
) -> CadvisorContainerStats {
    let cdir = cgroup_root.join(&target.cgroup_rel_path);
    let page = host_page_size();

    let cpu_stat =
        read_small_text_with(&cdir.join("cpu.stat"), |s| Ok(parse_cpu_stat(s))).unwrap_or_default();
    let (spec_cpu_quota, spec_cpu_period) =
        read_small_text_with(&cdir.join("cpu.max"), |s| Ok(parse_cpu_max(s)))
            .unwrap_or((None, DEFAULT_CPU_PERIOD_US));
    let spec_cpu_shares = read_small_text_with(&cdir.join("cpu.weight"), |s| {
        Ok(s.trim().parse::<u64>().ok().map(cpu_weight_to_shares))
    })
    .ok()
    .flatten()
    .unwrap_or_else(|| milli_cpu_to_shares(target.spec_cpu_request_milli));

    let mem = read_container_memory_fields(&cdir, target.spec_memory_limit_bytes, page);

    let pids = read_small_text_with(&cdir.join("cgroup.procs"), |s| Ok(parse_cgroup_procs(s)))
        .unwrap_or_default();
    let proc_agg = collect_proc_pids(proc_root, &pids);
    let pids_current = read_small_text_with(&cdir.join("pids.current"), |s| {
        Ok(s.trim().parse::<u64>().ok())
    })
    .ok()
    .flatten();
    let threads_max =
        read_small_text_with(&cdir.join("pids.max"), |s| Ok(parse_cgroup_limit_or_max(s)))
            .ok()
            .flatten()
            .unwrap_or(0);

    let threads = proc_agg
        .threads
        .or(pids_current)
        .unwrap_or(proc_agg.processes);
    let blkio =
        read_small_text_with(&cdir.join("io.stat"), |s| Ok(parse_io_stat(s))).unwrap_or_default();
    let start_time_seconds = target
        .start_time_seconds
        .filter(|&s| s > 0.0)
        .unwrap_or_else(|| dir_start_time_seconds(&cdir));

    CadvisorContainerStats {
        id: canonical_cgroup_id(&target.cgroup_rel_path),
        name: target.runtime_id.clone(),
        image: target.image.clone(),
        namespace: target.namespace.clone(),
        pod: target.pod.clone(),
        container: target.container.clone(),
        start_time_seconds,
        last_seen_seconds: scraped_at_unix_seconds,
        cpu_usage_seconds_total: usec_to_seconds(cpu_stat.usage_usec),
        cpu_user_seconds_total: usec_to_seconds(cpu_stat.user_usec),
        cpu_system_seconds_total: usec_to_seconds(cpu_stat.system_usec),
        cpu_cfs_periods_total: cpu_stat.nr_periods,
        cpu_cfs_throttled_periods_total: cpu_stat.nr_throttled,
        cpu_cfs_throttled_seconds_total: cpu_stat.throttled_usec.map(usec_to_seconds),
        spec_cpu_period,
        spec_cpu_shares,
        spec_cpu_quota,
        memory_usage_bytes: mem.current,
        memory_working_set_bytes: mem.current.saturating_sub(mem.stat.inactive_file),
        memory_rss_bytes: mem.stat.anon,
        memory_cache_bytes: mem.stat.file,
        memory_mapped_file_bytes: mem.stat.file_mapped,
        memory_max_usage_bytes: mem.peak,
        memory_swap_bytes: mem.swap,
        memory_failcnt: 0,
        memory_events_high_total: mem.events.high,
        memory_events_max_total: mem.events.max,
        oom_events_total: mem.events.oom_kill,
        pgfault: mem.stat.pgfault,
        pgmajfault: mem.stat.pgmajfault,
        spec_memory_limit_bytes: mem.limit,
        spec_memory_reservation_limit_bytes: mem.reservation,
        spec_memory_swap_limit_bytes: mem.swap_limit,
        processes: proc_agg.processes,
        threads,
        threads_max,
        file_descriptors: proc_agg.file_descriptors,
        sockets: proc_agg.sockets,
        ulimit_max_open_files_soft: proc_agg.ulimit_max_open_files_soft.unwrap_or(0),
        blkio,
        fs_usage_bytes: target.fs_usage_bytes,
    }
}

/// Read root node CPU seconds and memory working set for the cAdvisor `/` series.
#[must_use]
pub fn read_node_root_stats(
    cgroup_root: &Path,
    proc_meminfo_path: &Path,
) -> (Option<f64>, Option<u64>) {
    let cpu = read_cgroup_v2_cpu(cgroup_root).ok().map(usec_to_seconds);
    let mem = match read_cgroup_v2_memory(cgroup_root) {
        Ok((cur, inact)) => Some(cur.saturating_sub(inact)),
        Err(e)
            if e.kind() == io::ErrorKind::NotFound
                && !cgroup_root.join("memory.current").exists() =>
        {
            match read_cgroup_v2_root_memory_stat_working_set(cgroup_root) {
                Ok(ws) => Some(ws),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    read_proc_meminfo_working_set(proc_meminfo_path).ok()
                }
                Err(_) => None,
            }
        }
        Err(_) => None,
    };
    (cpu, mem)
}

/// Encode a full [`CadvisorSnapshot`] into Prometheus text exposition format
/// 0.0.4 (`/metrics/cadvisor`).
pub fn encode(snapshot: &CadvisorSnapshot, out: &mut String) {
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

        encode_blkio_and_fs(mw, &snapshot.containers)?;
        encode_cpu(mw, snapshot)?;
        encode_lifecycle_and_procs(mw, &snapshot.containers)?;
        encode_memory(mw, snapshot)?;
        encode_spec(mw, &snapshot.containers)?;
        Ok(())
    });
}

fn base_labels(c: &CadvisorContainerStats) -> [(&'static str, &str); 6] {
    [
        ("container", c.container.as_str()),
        ("id", c.id.as_str()),
        ("image", c.image.as_str()),
        ("name", c.name.as_str()),
        ("namespace", c.namespace.as_str()),
        ("pod", c.pod.as_str()),
    ]
}

fn as_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn encode_blkio_and_fs<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    containers: &[CadvisorContainerStats],
) -> Result<(), S::Error> {
    if containers.is_empty() {
        return Ok(());
    }

    mw.write_header(
        "container_blkio_device_usage_total",
        "Blkio Device bytes usage",
        MetricType::Counter,
    )?;
    for c in containers {
        if c.blkio.is_empty() {
            mw.write_counter_sample(
                "container_blkio_device_usage_total",
                &[
                    ("container", &c.container),
                    ("device", ""),
                    ("id", &c.id),
                    ("image", &c.image),
                    ("major", "0"),
                    ("minor", "0"),
                    ("name", &c.name),
                    ("namespace", &c.namespace),
                    ("operation", "Total"),
                    ("pod", &c.pod),
                ],
                0,
            )?;
        } else {
            for dev in &c.blkio {
                let maj = dev.major.to_string();
                let min = dev.minor.to_string();
                let total = dev.read_bytes.saturating_add(dev.write_bytes);
                for (op, val) in [
                    ("Read", dev.read_bytes),
                    ("Total", total),
                    ("Write", dev.write_bytes),
                ] {
                    mw.write_counter_sample(
                        "container_blkio_device_usage_total",
                        &[
                            ("container", &c.container),
                            ("device", &dev.device),
                            ("id", &c.id),
                            ("image", &c.image),
                            ("major", &maj),
                            ("minor", &min),
                            ("name", &c.name),
                            ("namespace", &c.namespace),
                            ("operation", op),
                            ("pod", &c.pod),
                        ],
                        val,
                    )?;
                }
            }
        }
    }

    encode_fs_counter(
        mw,
        containers,
        "container_fs_reads_bytes_total",
        "Cumulative count of bytes read",
        |d| d.read_bytes,
    )?;
    encode_fs_counter(
        mw,
        containers,
        "container_fs_reads_total",
        "Cumulative count of reads completed",
        |d| d.read_ops,
    )?;

    mw.write_header(
        "container_fs_usage_bytes",
        "Number of bytes that are consumed by the container on this filesystem.",
        MetricType::Gauge,
    )?;
    for c in containers {
        let dev = c.blkio.first().map_or("", |d| d.device.as_str());
        mw.write_gauge_sample(
            "container_fs_usage_bytes",
            &[
                ("container", &c.container),
                ("device", dev),
                ("id", &c.id),
                ("image", &c.image),
                ("name", &c.name),
                ("namespace", &c.namespace),
                ("pod", &c.pod),
            ],
            as_i64(c.fs_usage_bytes),
        )?;
    }

    encode_fs_counter(
        mw,
        containers,
        "container_fs_writes_bytes_total",
        "Cumulative count of bytes written",
        |d| d.write_bytes,
    )?;
    encode_fs_counter(
        mw,
        containers,
        "container_fs_writes_total",
        "Cumulative count of writes completed",
        |d| d.write_ops,
    )?;
    Ok(())
}

fn encode_fs_counter<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    containers: &[CadvisorContainerStats],
    name: &str,
    help: &str,
    field: impl Fn(&CadvisorBlkioDevice) -> u64,
) -> Result<(), S::Error> {
    mw.write_header(name, help, MetricType::Counter)?;
    for c in containers {
        if c.blkio.is_empty() {
            mw.write_counter_sample(
                name,
                &[
                    ("container", &c.container),
                    ("device", ""),
                    ("id", &c.id),
                    ("image", &c.image),
                    ("name", &c.name),
                    ("namespace", &c.namespace),
                    ("pod", &c.pod),
                ],
                0,
            )?;
        } else {
            for dev in &c.blkio {
                mw.write_counter_sample(
                    name,
                    &[
                        ("container", &c.container),
                        ("device", &dev.device),
                        ("id", &c.id),
                        ("image", &c.image),
                        ("name", &c.name),
                        ("namespace", &c.namespace),
                        ("pod", &c.pod),
                    ],
                    field(dev),
                )?;
            }
        }
    }
    Ok(())
}

fn encode_cpu<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    snapshot: &CadvisorSnapshot,
) -> Result<(), S::Error> {
    let containers = &snapshot.containers;

    if containers.iter().any(|c| c.cpu_cfs_periods_total.is_some()) {
        mw.write_header(
            "container_cpu_cfs_periods_total",
            "Number of elapsed enforcement period intervals.",
            MetricType::Counter,
        )?;
        for c in containers {
            if let Some(v) = c.cpu_cfs_periods_total {
                mw.write_counter_sample("container_cpu_cfs_periods_total", &base_labels(c), v)?;
            }
        }
    }
    if containers
        .iter()
        .any(|c| c.cpu_cfs_throttled_periods_total.is_some())
    {
        mw.write_header(
            "container_cpu_cfs_throttled_periods_total",
            "Number of throttled period intervals.",
            MetricType::Counter,
        )?;
        for c in containers {
            if let Some(v) = c.cpu_cfs_throttled_periods_total {
                mw.write_counter_sample(
                    "container_cpu_cfs_throttled_periods_total",
                    &base_labels(c),
                    v,
                )?;
            }
        }
    }
    if containers
        .iter()
        .any(|c| c.cpu_cfs_throttled_seconds_total.is_some())
    {
        mw.write_header(
            "container_cpu_cfs_throttled_seconds_total",
            "Total time duration the container has been throttled.",
            MetricType::Counter,
        )?;
        for c in containers {
            if let Some(v) = c.cpu_cfs_throttled_seconds_total {
                mw.write_float_gauge_sample(
                    "container_cpu_cfs_throttled_seconds_total",
                    &base_labels(c),
                    v,
                )?;
            }
        }
    }

    if !containers.is_empty() {
        mw.write_header(
            "container_cpu_system_seconds_total",
            "Cumulative system cpu time consumed in seconds.",
            MetricType::Counter,
        )?;
        for c in containers {
            mw.write_float_gauge_sample(
                "container_cpu_system_seconds_total",
                &base_labels(c),
                c.cpu_system_seconds_total,
            )?;
        }
    }

    if snapshot.node_cpu_usage_seconds.is_some() || !containers.is_empty() {
        mw.write_header(
            "container_cpu_usage_seconds_total",
            "Cumulative cpu time consumed in seconds.",
            MetricType::Counter,
        )?;
        if let Some(cpu) = snapshot.node_cpu_usage_seconds {
            mw.write_float_gauge_sample(
                "container_cpu_usage_seconds_total",
                &[
                    ("container", ""),
                    ("id", "/"),
                    ("image", ""),
                    ("name", ""),
                    ("namespace", ""),
                    ("pod", ""),
                ],
                cpu,
            )?;
        }
        for c in containers {
            mw.write_float_gauge_sample(
                "container_cpu_usage_seconds_total",
                &base_labels(c),
                c.cpu_usage_seconds_total,
            )?;
        }
    }

    if !containers.is_empty() {
        mw.write_header(
            "container_cpu_user_seconds_total",
            "Cumulative user cpu time consumed in seconds.",
            MetricType::Counter,
        )?;
        for c in containers {
            mw.write_float_gauge_sample(
                "container_cpu_user_seconds_total",
                &base_labels(c),
                c.cpu_user_seconds_total,
            )?;
        }
    }
    Ok(())
}

fn encode_lifecycle_and_procs<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    containers: &[CadvisorContainerStats],
) -> Result<(), S::Error> {
    if containers.is_empty() {
        return Ok(());
    }

    mw.write_header(
        "container_file_descriptors",
        "Number of open file descriptors for the container.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_file_descriptors",
            &base_labels(c),
            as_i64(c.file_descriptors),
        )?;
    }

    mw.write_header(
        "container_last_seen",
        "Last time a container was seen by the exporter",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_float_gauge_sample("container_last_seen", &base_labels(c), c.last_seen_seconds)?;
    }

    mw.write_header(
        "container_processes",
        "Number of processes running inside the container.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample("container_processes", &base_labels(c), as_i64(c.processes))?;
    }

    mw.write_header(
        "container_sockets",
        "Number of open sockets for the container.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample("container_sockets", &base_labels(c), as_i64(c.sockets))?;
    }

    mw.write_header(
        "container_start_time_seconds",
        "Start time of the container since unix epoch in seconds.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_float_gauge_sample(
            "container_start_time_seconds",
            &base_labels(c),
            c.start_time_seconds,
        )?;
    }

    mw.write_header(
        "container_threads",
        "Number of threads running inside the container",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample("container_threads", &base_labels(c), as_i64(c.threads))?;
    }

    mw.write_header(
        "container_threads_max",
        "Maximum number of threads allowed inside the container, infinity if value is zero",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_threads_max",
            &base_labels(c),
            as_i64(c.threads_max),
        )?;
    }

    mw.write_header(
        "container_ulimits_soft",
        "Soft ulimit values for the container root process. Unlimited if -1, except priority and nice",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_ulimits_soft",
            &[
                ("container", &c.container),
                ("id", &c.id),
                ("image", &c.image),
                ("name", &c.name),
                ("namespace", &c.namespace),
                ("pod", &c.pod),
                ("ulimit", "max_open_files"),
            ],
            as_i64(c.ulimit_max_open_files_soft),
        )?;
    }
    Ok(())
}

fn encode_memory<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    snapshot: &CadvisorSnapshot,
) -> Result<(), S::Error> {
    if !snapshot.containers.is_empty() {
        encode_memory_events_and_failures(mw, &snapshot.containers)?;
        encode_memory_sizes(mw, &snapshot.containers)?;
    }
    encode_memory_working_set_and_oom(mw, snapshot)
}

fn encode_memory_events_and_failures<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    containers: &[CadvisorContainerStats],
) -> Result<(), S::Error> {
    mw.write_header(
        "container_memory_cache",
        "Number of bytes of page cache memory.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_memory_cache",
            &base_labels(c),
            as_i64(c.memory_cache_bytes),
        )?;
    }

    mw.write_header(
        "container_memory_events_high_total",
        "Number of times the container memory usage exceeded the high threshold",
        MetricType::Counter,
    )?;
    for c in containers {
        mw.write_counter_sample(
            "container_memory_events_high_total",
            &base_labels(c),
            c.memory_events_high_total,
        )?;
    }

    mw.write_header(
        "container_memory_events_max_total",
        "Number of times the container memory usage exceeded the max threshold",
        MetricType::Counter,
    )?;
    for c in containers {
        mw.write_counter_sample(
            "container_memory_events_max_total",
            &base_labels(c),
            c.memory_events_max_total,
        )?;
    }

    mw.write_header(
        "container_memory_failcnt",
        "Number of memory usage hits limits",
        MetricType::Counter,
    )?;
    for c in containers {
        mw.write_counter_sample(
            "container_memory_failcnt",
            &base_labels(c),
            c.memory_failcnt,
        )?;
    }

    mw.write_header(
        "container_memory_failures_total",
        "Cumulative count of memory allocation failures.",
        MetricType::Counter,
    )?;
    for c in containers {
        for (failure_type, val) in [("pgfault", c.pgfault), ("pgmajfault", c.pgmajfault)] {
            for scope in ["container", "hierarchy"] {
                mw.write_counter_sample(
                    "container_memory_failures_total",
                    &[
                        ("container", &c.container),
                        ("failure_type", failure_type),
                        ("id", &c.id),
                        ("image", &c.image),
                        ("name", &c.name),
                        ("namespace", &c.namespace),
                        ("pod", &c.pod),
                        ("scope", scope),
                    ],
                    val,
                )?;
            }
        }
    }
    Ok(())
}

fn encode_memory_sizes<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    containers: &[CadvisorContainerStats],
) -> Result<(), S::Error> {
    mw.write_header(
        "container_memory_mapped_file",
        "Size of memory mapped files in bytes.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_memory_mapped_file",
            &base_labels(c),
            as_i64(c.memory_mapped_file_bytes),
        )?;
    }

    mw.write_header(
        "container_memory_max_usage_bytes",
        "Maximum memory usage recorded in bytes",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_memory_max_usage_bytes",
            &base_labels(c),
            as_i64(c.memory_max_usage_bytes),
        )?;
    }

    mw.write_header(
        "container_memory_rss",
        "Size of RSS in bytes.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_memory_rss",
            &base_labels(c),
            as_i64(c.memory_rss_bytes),
        )?;
    }

    mw.write_header(
        "container_memory_swap",
        "Container swap usage in bytes.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_memory_swap",
            &base_labels(c),
            as_i64(c.memory_swap_bytes),
        )?;
    }

    mw.write_header(
        "container_memory_usage_bytes",
        "Current memory usage in bytes, including all memory regardless of when it was accessed",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_memory_usage_bytes",
            &base_labels(c),
            as_i64(c.memory_usage_bytes),
        )?;
    }
    Ok(())
}

fn encode_memory_working_set_and_oom<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    snapshot: &CadvisorSnapshot,
) -> Result<(), S::Error> {
    let containers = &snapshot.containers;
    if snapshot.node_memory_working_set_bytes.is_some() || !containers.is_empty() {
        mw.write_header(
            "container_memory_working_set_bytes",
            "Current working set in bytes.",
            MetricType::Gauge,
        )?;
        if let Some(mem) = snapshot.node_memory_working_set_bytes {
            mw.write_gauge_sample(
                "container_memory_working_set_bytes",
                &[
                    ("container", ""),
                    ("id", "/"),
                    ("image", ""),
                    ("name", ""),
                    ("namespace", ""),
                    ("pod", ""),
                ],
                as_i64(mem),
            )?;
        }
        for c in containers {
            mw.write_gauge_sample(
                "container_memory_working_set_bytes",
                &base_labels(c),
                as_i64(c.memory_working_set_bytes),
            )?;
        }
    }

    if !containers.is_empty() {
        mw.write_header(
            "container_oom_events_total",
            "Count of out of memory events observed for the container",
            MetricType::Counter,
        )?;
        for c in containers {
            mw.write_counter_sample(
                "container_oom_events_total",
                &base_labels(c),
                c.oom_events_total,
            )?;
        }
    }
    Ok(())
}

fn encode_spec<S: rk_metrics::FlushSink>(
    mw: &mut rk_metrics::MetricWriter<'_, S>,
    containers: &[CadvisorContainerStats],
) -> Result<(), S::Error> {
    if containers.is_empty() {
        return Ok(());
    }

    mw.write_header(
        "container_spec_cpu_period",
        "CPU period of the container.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_spec_cpu_period",
            &base_labels(c),
            as_i64(c.spec_cpu_period),
        )?;
    }

    if containers.iter().any(|c| c.spec_cpu_quota.is_some()) {
        mw.write_header(
            "container_spec_cpu_quota",
            "CPU quota of the container.",
            MetricType::Gauge,
        )?;
        for c in containers {
            if let Some(q) = c.spec_cpu_quota {
                mw.write_gauge_sample("container_spec_cpu_quota", &base_labels(c), as_i64(q))?;
            }
        }
    }

    mw.write_header(
        "container_spec_cpu_shares",
        "CPU share of the container.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_spec_cpu_shares",
            &base_labels(c),
            as_i64(c.spec_cpu_shares),
        )?;
    }

    mw.write_header(
        "container_spec_memory_limit_bytes",
        "Memory limit for the container.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_spec_memory_limit_bytes",
            &base_labels(c),
            as_i64(c.spec_memory_limit_bytes),
        )?;
    }

    mw.write_header(
        "container_spec_memory_reservation_limit_bytes",
        "Memory reservation limit for the container.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_spec_memory_reservation_limit_bytes",
            &base_labels(c),
            as_i64(c.spec_memory_reservation_limit_bytes),
        )?;
    }

    mw.write_header(
        "container_spec_memory_swap_limit_bytes",
        "Memory swap limit for the container.",
        MetricType::Gauge,
    )?;
    for c in containers {
        mw.write_gauge_sample(
            "container_spec_memory_swap_limit_bytes",
            &base_labels(c),
            as_i64(c.spec_memory_swap_limit_bytes),
        )?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// Minimal Prometheus text exposition parser for validating every sample,
    /// label set, and numeric value against upstream `container_metrics_test.go`.
    #[derive(Debug)]
    struct ParsedSample {
        labels: BTreeMap<String, String>,
        value: f64,
    }

    fn parse_prometheus(text: &str) -> BTreeMap<String, Vec<ParsedSample>> {
        let mut out: BTreeMap<String, Vec<ParsedSample>> = BTreeMap::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (metric_part, val_str) = if let Some(brace_end) = line.rfind('}') {
                let (m, rest) = line.split_at(brace_end + 1);
                (m, rest.trim())
            } else {
                let mut sp = line.split_whitespace();
                (sp.next().unwrap(), sp.next().unwrap())
            };
            let value = val_str
                .parse::<f64>()
                .unwrap_or_else(|e| panic!("invalid float {val_str:?} on line {line:?}: {e}"));
            assert!(!value.is_nan(), "NaN sample on line {line:?}");
            let (name, labels) = if let Some((n, raw_labels)) = metric_part.split_once('{') {
                let raw_labels = raw_labels.trim_end_matches('}');
                let mut map = BTreeMap::new();
                for pair in raw_labels.split(',') {
                    if pair.is_empty() {
                        continue;
                    }
                    let (k, v) = pair.split_once('=').unwrap();
                    let unquoted = v.trim_matches('"').to_owned();
                    map.insert(k.to_owned(), unquoted);
                }
                (n.to_owned(), map)
            } else {
                (metric_part.to_owned(), BTreeMap::new())
            };
            out.entry(name)
                .or_default()
                .push(ParsedSample { labels, value });
        }
        out
    }

    #[test]
    fn cpu_weight_and_page_rounding_invariants() {
        assert_eq!(cpu_weight_to_shares(0), 2);
        assert_eq!(cpu_weight_to_shares(1), 2);
        assert_eq!(cpu_weight_to_shares(100), 1024);
        assert_eq!(cpu_weight_to_shares(10_000), 262_144);
        assert_eq!(cpu_weight_to_shares(99_999), 262_144);
        assert_eq!(milli_cpu_to_shares(0), 2);
        assert_eq!(milli_cpu_to_shares(1), 2);
        assert_eq!(milli_cpu_to_shares(1000), 1024);

        // 80M rounded down to 4K page boundary matches upstream container_metrics_test.go:84
        assert_eq!(round_down_to_page_size(80_000_000, 4096), 79_998_976);
        assert_eq!(round_down_to_page_size(80_000_000, 65536), 79_953_920);
        assert_eq!(round_down_to_page_size(0, 4096), 0);
    }

    #[test]
    fn collects_real_proc_self_fd_socket_threads_and_ulimits() {
        // Create an open UDP socket so /proc/self/fd has at least one `socket:[...]` target.
        let _sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let pid = std::process::id();
        let agg = collect_proc_pids(Path::new("/proc"), &[pid]);
        assert_eq!(agg.processes, 1);
        assert!(
            agg.file_descriptors >= 4,
            "expected >=4 fds for self, got {}",
            agg.file_descriptors
        );
        assert!(
            agg.sockets >= 1,
            "expected >=1 open socket for self, got {}",
            agg.sockets
        );
        assert!(
            agg.threads.unwrap_or(0) >= 1,
            "expected >=1 thread for self, got {:?}",
            agg.threads
        );
        let soft = agg
            .ulimit_max_open_files_soft
            .expect("Max open files soft limit");
        assert!(
            soft <= 1_073_741_816,
            "ulimit soft {soft} out of Linux bounds"
        );
    }

    struct FixtureSpec<'a> {
        ns: &'a str,
        pod: &'a str,
        pid: u32,
        now: f64,
        cpu_us: u64,
        rbytes: u64,
        wbytes: u64,
    }

    fn write_container_fixture(
        cg_root: &Path,
        proc_root: &Path,
        spec: &FixtureSpec<'_>,
    ) -> CadvisorContainerTarget {
        let &FixtureSpec {
            ns,
            pod,
            pid,
            now,
            cpu_us,
            rbytes,
            wbytes,
        } = spec;
        let rel = PathBuf::from(format!("rustkube/pod-{pod}/ctr-busybox-{pid}"));
        let cdir = cg_root.join(&rel);
        std::fs::create_dir_all(&cdir).unwrap();
        std::fs::write(
            cdir.join("cpu.stat"),
            format!(
                "usage_usec {cpu_us}\nuser_usec {}\nsystem_usec {}\nnr_periods 10\nnr_throttled 0\nthrottled_usec 0\n",
                cpu_us * 3 / 4,
                cpu_us / 4,
            ),
        )
        .unwrap();
        std::fs::write(cdir.join("cpu.max"), "max 100000\n").unwrap();
        std::fs::write(cdir.join("cpu.weight"), "1\n").unwrap();
        std::fs::write(cdir.join("memory.current"), "2097152\n").unwrap();
        std::fs::write(
            cdir.join("memory.stat"),
            "anon 1048576\nfile 524288\nfile_mapped 65536\ninactive_file 131072\npgfault 420\npgmajfault 2\n",
        )
        .unwrap();
        std::fs::write(cdir.join("memory.peak"), "3145728\n").unwrap();
        std::fs::write(
            cdir.join("memory.events"),
            "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n",
        )
        .unwrap();
        std::fs::write(cdir.join("memory.max"), "80000000\n").unwrap();
        std::fs::write(cdir.join("memory.low"), "0\n").unwrap();
        std::fs::write(cdir.join("memory.swap.current"), "0\n").unwrap();
        std::fs::write(cdir.join("memory.swap.max"), "0\n").unwrap();
        std::fs::write(
            cdir.join("io.stat"),
            format!("8:0 rbytes={rbytes} wbytes={wbytes} rios=2 wios=3 dbytes=0 dios=0\n"),
        )
        .unwrap();
        std::fs::write(cdir.join("pids.current"), "2\n").unwrap();
        std::fs::write(cdir.join("pids.max"), "max\n").unwrap();
        std::fs::write(cdir.join("cgroup.procs"), format!("{pid}\n")).unwrap();

        let pdir = proc_root.join(pid.to_string());
        std::fs::create_dir_all(pdir.join("fd")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink("/dev/null", pdir.join("fd/0")).unwrap();
            symlink("pipe:[111]", pdir.join("fd/1")).unwrap();
            symlink("socket:[222]", pdir.join("fd/3")).unwrap();
        }
        std::fs::write(pdir.join("status"), "Name:\tsh\nThreads:\t2\n").unwrap();
        std::fs::write(
            pdir.join("limits"),
            "Limit                     Soft Limit           Hard Limit           Units     \n\
             Max open files            1048576              1048576              files     \n",
        )
        .unwrap();

        CadvisorContainerTarget {
            namespace: ns.to_owned(),
            pod: pod.to_owned(),
            container: "busybox-container".to_owned(),
            runtime_id: format!("busybox-{pid}"),
            image: "registry.k8s.io/e2e-test-images/busybox:1.36.1-1".to_owned(),
            cgroup_rel_path: rel,
            start_time_seconds: Some(now - 5.0),
            spec_cpu_request_milli: 0,
            spec_memory_limit_bytes: 80_000_000,
            fs_usage_bytes: 16_384,
        }
    }

    fn assert_upstream_bounds(parsed: &BTreeMap<String, Vec<ParsedSample>>, ns: &str, now: f64) {
        const KB: f64 = 1024.0;
        const MB: f64 = 1024.0 * 1024.0;
        let required_bounds: &[(&str, f64, f64)] = &[
            ("container_blkio_device_usage_total", 0.0, 10_000_000.0),
            ("container_cpu_system_seconds_total", 0.0, 100.0),
            ("container_cpu_usage_seconds_total", 0.0, 100.0),
            ("container_cpu_user_seconds_total", 0.0, 100.0),
            ("container_file_descriptors", 0.0, 100.0),
            ("container_fs_reads_bytes_total", 0.0, 10_000_000.0),
            ("container_fs_reads_total", 0.0, 100.0),
            ("container_fs_usage_bytes", 0.0, 1_000_000.0),
            ("container_fs_writes_bytes_total", 0.0, 1_000_000.0),
            ("container_fs_writes_total", 0.0, 200.0),
            ("container_last_seen", now - 60.0, now + 120.0),
            ("container_memory_cache", 0.0, 10.0 * MB),
            ("container_memory_events_high_total", 0.0, 100.0),
            ("container_memory_events_max_total", 0.0, 100.0),
            ("container_memory_failcnt", 0.0, 0.0),
            ("container_memory_failures_total", 0.0, 1_000_000.0),
            ("container_memory_mapped_file", 0.0, 10_000_000.0),
            ("container_memory_max_usage_bytes", 0.0, 80.0 * MB),
            ("container_memory_rss", 10.0 * KB, 80.0 * MB),
            ("container_memory_swap", 0.0, 0.0),
            ("container_memory_usage_bytes", 10.0 * KB, 80.0 * MB),
            ("container_memory_working_set_bytes", 10.0 * KB, 80.0 * MB),
            ("container_oom_events_total", 0.0, 0.0),
            ("container_processes", 0.0, 10.0),
            ("container_sockets", 0.0, 10.0),
            ("container_spec_cpu_period", 100_000.0, 100_000.0),
            ("container_spec_cpu_shares", 2.0, 2.0),
            (
                "container_spec_memory_limit_bytes",
                79_953_920.0,
                79_998_976.0,
            ),
            ("container_spec_memory_reservation_limit_bytes", 0.0, 0.0),
            ("container_spec_memory_swap_limit_bytes", 0.0, 80.0 * MB),
            ("container_start_time_seconds", now - 60.0, now + 120.0),
            ("container_threads", 0.0, 10.0),
            ("container_threads_max", 0.0, 100_000.0),
            ("container_ulimits_soft", 0.0, 1_073_741_816.0),
        ];

        for &(metric, lo, hi) in required_bounds {
            let samples = parsed
                .get(metric)
                .unwrap_or_else(|| panic!("missing required cAdvisor metric {metric}"));
            for pod in ["stats-busybox-0", "stats-busybox-1"] {
                let matching: Vec<&ParsedSample> = samples
                    .iter()
                    .filter(|s| {
                        s.labels.get("namespace").map(String::as_str) == Some(ns)
                            && s.labels.get("pod").map(String::as_str) == Some(pod)
                            && s.labels.get("container").map(String::as_str)
                                == Some("busybox-container")
                    })
                    .collect();
                assert!(
                    !matching.is_empty(),
                    "metric {metric} missing sample for {ns}::{pod}::busybox-container"
                );
                for s in matching {
                    assert!(
                        s.value >= lo && s.value <= hi,
                        "metric {metric} for {pod} = {} outside [{lo}, {hi}]",
                        s.value
                    );
                    for req_label in ["id", "image", "name", "namespace", "pod", "container"] {
                        assert!(
                            s.labels.contains_key(req_label),
                            "metric {metric} missing label {req_label}"
                        );
                    }
                }
            }
        }
    }

    /// Validates EVERY single metric name, label set, and numeric bound from
    /// upstream `test/e2e_node/container_metrics_test.go:53-137`, including
    /// repeated monotonic scrapes.
    #[test]
    fn encodes_all_upstream_container_metrics_within_exact_bounds_and_monotonic() {
        let dir = tempfile::tempdir().unwrap();
        let cg_root = dir.path().join("cgroup");
        let proc_root = dir.path().join("proc");
        std::fs::create_dir_all(&cg_root).unwrap();
        std::fs::write(cg_root.join("cpu.stat"), "usage_usec 5000000\n").unwrap();
        std::fs::write(cg_root.join("memory.current"), "104857600\n").unwrap();
        std::fs::write(cg_root.join("memory.stat"), "inactive_file 4194304\n").unwrap();

        let ns = "container-metrics-1234";
        let now = unix_now_seconds();
        let t0 = write_container_fixture(
            &cg_root,
            &proc_root,
            &FixtureSpec {
                ns,
                pod: "stats-busybox-0",
                pid: 1001,
                now,
                cpu_us: 250_000,
                rbytes: 8192,
                wbytes: 8192,
            },
        );
        let t1 = write_container_fixture(
            &cg_root,
            &proc_root,
            &FixtureSpec {
                ns,
                pod: "stats-busybox-1",
                pid: 1002,
                now,
                cpu_us: 300_000,
                rbytes: 4096,
                wbytes: 8192,
            },
        );

        let scrape = |targets: &[CadvisorContainerTarget], ts: f64| {
            let (node_cpu, node_mem) = read_node_root_stats(&cg_root, Path::new("/proc/meminfo"));
            let snap = CadvisorSnapshot {
                node_cpu_usage_seconds: node_cpu,
                node_memory_working_set_bytes: node_mem,
                containers: targets
                    .iter()
                    .map(|t| collect_container_cgroup(&cg_root, &proc_root, t, ts))
                    .collect(),
            };
            let mut text = String::new();
            encode(&snap, &mut text);
            parse_prometheus(&text)
        };

        let first = scrape(&[t0.clone(), t1.clone()], now);
        assert_upstream_bounds(&first, ns, now);

        let c0 = cg_root.join(&t0.cgroup_rel_path);
        std::fs::write(
            c0.join("cpu.stat"),
            "usage_usec 400000\nuser_usec 300000\nsystem_usec 100000\nnr_periods 12\nnr_throttled 1\nthrottled_usec 5000\n",
        )
        .unwrap();
        std::fs::write(
            c0.join("io.stat"),
            "8:0 rbytes=16384 wbytes=16384 rios=4 wios=5 dbytes=0 dios=0\n",
        )
        .unwrap();
        let second = scrape(&[t0, t1], now + 15.0);
        assert_upstream_bounds(&second, ns, now);

        let val_of = |m: &BTreeMap<String, Vec<ParsedSample>>, metric: &str, pod: &str| -> f64 {
            m[metric]
                .iter()
                .find(|s| s.labels.get("pod").map(String::as_str) == Some(pod))
                .unwrap()
                .value
        };
        for counter in [
            "container_cpu_usage_seconds_total",
            "container_cpu_user_seconds_total",
            "container_cpu_system_seconds_total",
            "container_fs_reads_bytes_total",
            "container_fs_writes_bytes_total",
            "container_fs_reads_total",
            "container_fs_writes_total",
        ] {
            let v1 = val_of(&first, counter, "stats-busybox-0");
            let v2 = val_of(&second, counter, "stats-busybox-0");
            assert!(
                v2 >= v1,
                "counter {counter} regressed across scrapes: {v1} -> {v2}"
            );
        }
        assert!(
            val_of(&second, "container_last_seen", "stats-busybox-0")
                > val_of(&first, "container_last_seen", "stats-busybox-0")
        );
    }
}
