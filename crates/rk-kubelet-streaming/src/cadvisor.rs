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
#[derive(Debug, Clone, Default, PartialEq)]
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

/// Node-level filesystem capacity, inode, and block-I/O stats emitted on `id="/"`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CadvisorFsDeviceStats {
    /// Block device label (e.g. `"/dev/sda1"`, `"/dev/nvme0n1p1"`).
    pub device: String,
    /// Total filesystem capacity in bytes (`statvfs` `f_blocks * f_frsize`).
    pub limit_bytes: u64,
    /// Used filesystem bytes (`statvfs` `(f_blocks - f_bfree) * f_frsize`).
    pub usage_bytes: u64,
    /// Total inodes (`statvfs` `f_files`).
    pub inodes_total: u64,
    /// Free inodes (`statvfs` `f_ffree`).
    pub inodes_free: u64,
    /// Cumulative completed reads (`/proc/diskstats` field 1).
    pub reads_total: u64,
    /// Cumulative merged reads (`/proc/diskstats` field 2).
    pub reads_merged_total: u64,
    /// Cumulative sectors read (`/proc/diskstats` field 3).
    pub sector_reads_total: u64,
    /// Cumulative seconds spent reading (`/proc/diskstats` field 4 / 1000.0).
    pub read_seconds_total: f64,
    /// Cumulative completed writes (`/proc/diskstats` field 5).
    pub writes_total: u64,
    /// Cumulative merged writes (`/proc/diskstats` field 6).
    pub writes_merged_total: u64,
    /// Cumulative sectors written (`/proc/diskstats` field 7).
    pub sector_writes_total: u64,
    /// Cumulative seconds spent writing (`/proc/diskstats` field 8 / 1000.0).
    pub write_seconds_total: f64,
    /// I/Os currently in progress (`/proc/diskstats` field 9).
    pub io_current: u64,
    /// Cumulative seconds spent doing I/Os (`/proc/diskstats` field 10 / 1000.0).
    pub io_time_seconds_total: f64,
    /// Cumulative weighted seconds spent doing I/Os (`/proc/diskstats` field 11 / 1000.0).
    pub io_time_weighted_seconds_total: f64,
}

/// Network interface statistics parsed from `/proc/net/dev` or `/proc/<pid>/net/dev`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CadvisorNetInterfaceStats {
    /// Network interface name (e.g. `"eth0"`, `"ens5"`).
    pub interface: String,
    /// Cumulative received bytes (`rx_bytes`).
    pub receive_bytes_total: u64,
    /// Cumulative received packets (`rx_packets`).
    pub receive_packets_total: u64,
    /// Cumulative receive errors (`rx_errs`).
    pub receive_errors_total: u64,
    /// Cumulative dropped receive packets (`rx_drop`).
    pub receive_packets_dropped_total: u64,
    /// Cumulative transmitted bytes (`tx_bytes`).
    pub transmit_bytes_total: u64,
    /// Cumulative transmitted packets (`tx_packets`).
    pub transmit_packets_total: u64,
    /// Cumulative transmit errors (`tx_errs`).
    pub transmit_errors_total: u64,
    /// Cumulative dropped transmit packets (`tx_drop`).
    pub transmit_packets_dropped_total: u64,
}

/// Per-pod sandbox (`container="POD"`) network statistics from `/proc/<pid>/net/dev`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CadvisorPodNetworkStats {
    /// Canonical pod cgroup path with leading `/` (e.g. `"/rustkube/pod-<uid>"`).
    pub id: String,
    /// Pod runtime / sandbox name (`name` label).
    pub name: String,
    /// Sandbox image (`image` label).
    pub image: String,
    /// Pod namespace (`namespace` label).
    pub namespace: String,
    /// Pod name (`pod` label).
    pub pod: String,
    /// Container label (upstream cAdvisor uses `"POD"` for pod-level network metrics).
    pub container: String,
    /// Non-loopback network interfaces inside the pod network namespace.
    pub interfaces: Vec<CadvisorNetInterfaceStats>,
}

/// Complete `/metrics/cadvisor` snapshot collected on demand.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CadvisorSnapshot {
    /// Node-level cumulative CPU usage in seconds (emitted with `id="/"`).
    pub node_cpu_usage_seconds: Option<f64>,
    /// Node-level working set in bytes (emitted with `id="/"`).
    pub node_memory_working_set_bytes: Option<u64>,
    /// Node-level filesystem capacity, inode, and block-I/O stats (emitted with `id="/"`).
    pub node_fs: Vec<CadvisorFsDeviceStats>,
    /// Node-level network interface stats (emitted with `id="/"`).
    pub node_network: Vec<CadvisorNetInterfaceStats>,
    /// Per-pod sandbox (`container="POD"`) network interface stats.
    pub pod_network: Vec<CadvisorPodNetworkStats>,
    /// Per-container cAdvisor stats (deterministically ordered).
    pub containers: Vec<CadvisorContainerStats>,
}

/// On-demand source of `/metrics/cadvisor` snapshots (invoked on a blocking thread
/// only when `/metrics/cadvisor` is scraped).
pub trait CadvisorStatsSource: Send + Sync + 'static {
    /// Collect a fresh cAdvisor snapshot.
    fn cadvisor_snapshot(&self) -> CadvisorSnapshot;

    /// The `/metrics/cadvisor` exposition text.
    ///
    /// # Errors
    /// A source outside this process could not be read; the scrape fails.
    fn cadvisor_text(&self) -> io::Result<String> {
        let mut out = String::new();
        encode(&self.cadvisor_snapshot(), &mut out);
        Ok(out)
    }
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

/// Parsed Linux `/proc/diskstats` line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcDiskStatEntry {
    /// Block device major number.
    pub major: u64,
    /// Block device minor number.
    pub minor: u64,
    /// Kernel block device name (e.g. `"sda1"`, `"nvme0n1p1"`).
    pub name: String,
    /// Completed reads (field 1).
    pub reads_total: u64,
    /// Merged reads (field 2).
    pub reads_merged_total: u64,
    /// Sectors read (field 3).
    pub sector_reads_total: u64,
    /// Milliseconds spent reading (field 4).
    pub read_time_ms: u64,
    /// Completed writes (field 5).
    pub writes_total: u64,
    /// Merged writes (field 6).
    pub writes_merged_total: u64,
    /// Sectors written (field 7).
    pub sector_writes_total: u64,
    /// Milliseconds spent writing (field 8).
    pub write_time_ms: u64,
    /// I/Os currently in progress (field 9).
    pub io_current: u64,
    /// Milliseconds spent doing I/Os (field 10).
    pub io_time_ms: u64,
    /// Weighted milliseconds spent doing I/Os (field 11).
    pub io_time_weighted_ms: u64,
}

fn ms_to_seconds(ms: u64) -> f64 {
    #[allow(clippy::cast_precision_loss)]
    {
        (ms as f64) / 1_000.0
    }
}

/// Parse `/proc/net/dev` or `/proc/<pid>/net/dev` text into sorted interface stats.
///
/// Loopback (`"lo"`) is skipped unless `include_loopback` is `true`, matching
/// upstream cAdvisor's container/pod network collector.
#[must_use]
pub fn parse_proc_net_dev(text: &str, include_loopback: bool) -> Vec<CadvisorNetInterfaceStats> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((iface_raw, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface_raw.trim();
        if iface.is_empty()
            || iface.contains(' ')
            || iface.contains('|')
            || (!include_loopback && iface == "lo")
        {
            continue;
        }
        let mut fields = [0u64; 12];
        let mut count = 0usize;
        let mut ok = true;
        for tok in rest.split_whitespace().take(12) {
            let Ok(v) = tok.parse::<u64>() else {
                ok = false;
                break;
            };
            if let Some(slot) = fields.get_mut(count) {
                *slot = v;
            }
            count += 1;
        }
        if !ok || count < 12 {
            continue;
        }
        let [
            receive_bytes_total,
            receive_packets_total,
            receive_errors_total,
            receive_packets_dropped_total,
            _,
            _,
            _,
            _,
            transmit_bytes_total,
            transmit_packets_total,
            transmit_errors_total,
            transmit_packets_dropped_total,
        ] = fields;
        out.push(CadvisorNetInterfaceStats {
            interface: iface.to_owned(),
            receive_bytes_total,
            receive_packets_total,
            receive_errors_total,
            receive_packets_dropped_total,
            transmit_bytes_total,
            transmit_packets_total,
            transmit_errors_total,
            transmit_packets_dropped_total,
        });
    }
    out.sort_by(|a, b| a.interface.cmp(&b.interface));
    out
}

/// Read network interface statistics from `net_dev_path` (`/proc/net/dev`).
///
/// Excludes `"lo"` when any non-loopback interface exists; falls back to
/// including `"lo"` only when `fallback_loopback` is `true` and no non-loopback
/// interfaces are present.
#[must_use]
pub fn read_proc_net_dev(
    net_dev_path: &Path,
    fallback_loopback: bool,
) -> Vec<CadvisorNetInterfaceStats> {
    read_small_text_with(net_dev_path, |text| {
        let mut ifaces = parse_proc_net_dev(text, false);
        if ifaces.is_empty() && fallback_loopback {
            ifaces = parse_proc_net_dev(text, true);
        }
        Ok(ifaces)
    })
    .unwrap_or_default()
}

/// Read non-loopback network interface stats for a pod from `/proc/<pid>/net/dev`.
#[must_use]
pub fn read_proc_pid_net_dev(proc_root: &Path, pid: u32) -> Vec<CadvisorNetInterfaceStats> {
    let path = proc_root.join(pid.to_string()).join("net/dev");
    read_proc_net_dev(&path, false)
}

/// Return the first positive PID listed in `<cgroup_dir>/cgroup.procs`, if any.
#[must_use]
pub fn read_cgroup_first_pid(cgroup_dir: &Path) -> Option<u32> {
    read_small_text_with(&cgroup_dir.join("cgroup.procs"), |text| {
        for line in text.lines() {
            if let Ok(pid) = line.trim().parse::<u32>() {
                if pid > 0 {
                    return Ok(Some(pid));
                }
            }
        }
        Ok(None)
    })
    .ok()
    .flatten()
}

/// Parse Linux `/proc/diskstats` text.
#[must_use]
pub fn parse_proc_diskstats(text: &str) -> Vec<ProcDiskStatEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(maj_s), Some(min_s), Some(name)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let (Ok(major), Ok(minor)) = (maj_s.parse::<u64>(), min_s.parse::<u64>()) else {
            continue;
        };
        let mut nums = [0u64; 11];
        let mut count = 0usize;
        let mut ok = true;
        for tok in parts.take(11) {
            let Ok(v) = tok.parse::<u64>() else {
                ok = false;
                break;
            };
            if let Some(slot) = nums.get_mut(count) {
                *slot = v;
            }
            count += 1;
        }
        if !ok || count < 11 {
            continue;
        }
        let [
            reads_total,
            reads_merged_total,
            sector_reads_total,
            read_time_ms,
            writes_total,
            writes_merged_total,
            sector_writes_total,
            write_time_ms,
            io_current,
            io_time_ms,
            io_time_weighted_ms,
        ] = nums;
        out.push(ProcDiskStatEntry {
            major,
            minor,
            name: name.to_owned(),
            reads_total,
            reads_merged_total,
            sector_reads_total,
            read_time_ms,
            writes_total,
            writes_merged_total,
            sector_writes_total,
            write_time_ms,
            io_current,
            io_time_ms,
            io_time_weighted_ms,
        });
    }
    out
}

/// Extract the block device path (e.g. `"/dev/nvme0n1p1"`) mounted at `"/"`
/// from `/proc/mounts` text.
#[must_use]
pub fn parse_root_mount_device(mounts_text: &str) -> Option<String> {
    let mut found = None;
    for line in mounts_text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(src), Some(target)) = (parts.next(), parts.next()) else {
            continue;
        };
        if target == "/" && src.starts_with("/dev/") {
            found = Some(src.to_owned());
        }
    }
    found
}

fn match_diskstat<'a>(
    entries: &'a [ProcDiskStatEntry],
    dev_maj_min: Option<(u64, u64)>,
    mount_device: Option<&str>,
) -> Option<&'a ProcDiskStatEntry> {
    if let Some((maj, min)) = dev_maj_min {
        if let Some(e) = entries.iter().find(|e| e.major == maj && e.minor == min) {
            return Some(e);
        }
    }
    if let Some(dev_path) = mount_device {
        let candidates = [
            std::fs::read_link(dev_path).ok(),
            Some(PathBuf::from(dev_path)),
        ];
        for cand in candidates.into_iter().flatten() {
            if let Some(name) = cand.file_name().and_then(|s| s.to_str()) {
                if let Some(e) = entries.iter().find(|e| e.name == name) {
                    return Some(e);
                }
            }
        }
    }
    entries
        .iter()
        .find(|e| !e.name.starts_with("loop") && !e.name.starts_with("ram"))
        .or_else(|| entries.first())
}

/// Read node-level root filesystem capacity, inode counts, and `/proc/diskstats`
/// I/O counters for `fs_path` (normally `"/"`).
#[must_use]
pub fn read_node_fs_stats(proc_root: &Path, fs_path: &Path) -> Option<CadvisorFsDeviceStats> {
    let vfs = rustix::fs::statvfs(fs_path).ok()?;
    let unit = if vfs.f_frsize == 0 {
        vfs.f_bsize
    } else {
        vfs.f_frsize
    };
    let limit_bytes = vfs.f_blocks.saturating_mul(unit);
    let usage_bytes = vfs
        .f_blocks
        .saturating_sub(vfs.f_bfree)
        .saturating_mul(unit);
    let inodes_total = vfs.f_files;
    let inodes_free = vfs.f_ffree;

    let dev_maj_min = rustix::fs::stat(fs_path).ok().map(|st| {
        (
            u64::from(rustix::fs::major(st.st_dev)),
            u64::from(rustix::fs::minor(st.st_dev)),
        )
    });
    let mount_device = read_small_text_with(&proc_root.join("mounts"), |s| {
        Ok(parse_root_mount_device(s))
    })
    .ok()
    .flatten();
    let diskstats = read_small_text_with(&proc_root.join("diskstats"), |s| {
        Ok(parse_proc_diskstats(s))
    })
    .unwrap_or_default();

    let matched = match_diskstat(&diskstats, dev_maj_min, mount_device.as_deref());
    let device = matched
        .map(|d| format!("/dev/{}", d.name))
        .or(mount_device)
        .unwrap_or_else(|| "/dev/root".to_owned());

    let (
        reads_total,
        reads_merged_total,
        sector_reads_total,
        read_seconds_total,
        writes_total,
        writes_merged_total,
        sector_writes_total,
        write_seconds_total,
        io_current,
        io_time_seconds_total,
        io_time_weighted_seconds_total,
    ) = matched.map_or((0, 0, 0, 0.0, 0, 0, 0, 0.0, 0, 0.0, 0.0), |d| {
        (
            d.reads_total,
            d.reads_merged_total,
            d.sector_reads_total,
            ms_to_seconds(d.read_time_ms),
            d.writes_total,
            d.writes_merged_total,
            d.sector_writes_total,
            ms_to_seconds(d.write_time_ms),
            d.io_current,
            ms_to_seconds(d.io_time_ms),
            ms_to_seconds(d.io_time_weighted_ms),
        )
    });

    Some(CadvisorFsDeviceStats {
        device,
        limit_bytes,
        usage_bytes,
        inodes_total,
        inodes_free,
        reads_total,
        reads_merged_total,
        sector_reads_total,
        read_seconds_total,
        writes_total,
        writes_merged_total,
        sector_writes_total,
        write_seconds_total,
        io_current,
        io_time_seconds_total,
        io_time_weighted_seconds_total,
    })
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

mod encode;
pub use encode::encode;

mod families;
pub use families::{MetricDescription, MetricFamily, MetricSample, families, pod_catalog, render};

#[cfg(test)]
mod tests;
