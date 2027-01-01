//! Kubelet `GET /stats/summary`: the upstream `stats/v1alpha1` `Summary`
//! (`k8s.io/kubelet/pkg/apis/stats/v1alpha1`) that the OpenTelemetry
//! collector's `kubeletstats` receiver, `metrics-server` (pre-0.6) and
//! `kubectl get --raw /api/v1/nodes/{node}/proxy/stats/summary` read.
//!
//! * [`Summary`] and its parts mirror the upstream Go structs field for field;
//!   [`encode_summary`] writes the upstream JSON (camelCase names,
//!   `"ephemeral-storage"` and `"process_stats"` exactly as upstream tags them,
//!   optional fields omitted, `metav1.Time` as RFC 3339 seconds `…Z`, a zero
//!   start time as `null`). `?only_cpu_and_memory=true` keeps only
//!   `nodeName` / `startTime` / `cpu` / `memory` (upstream `GetCPUAndMemoryStats`).
//! * [`SummaryCollector`] fills it from the live host: cgroup v2 `cpu.stat`,
//!   `memory.current` / `memory.stat` / `memory.max` (node at the cgroup root,
//!   pods and containers at their leaves, `systemContainers` as the `system`
//!   submodule finds them), `/proc/net/dev` (node; pods through
//!   `/proc/<pid>/net/dev` of a process verified to be in the pod),
//!   `fstatvfs` (node `fs`, `runtime.imageFs` / `containerFs`, container
//!   `rootfs` / `logs`, volumes), bounded disk-usage walks (container logs,
//!   pod volumes, then container writable layers, see the `writable`
//!   submodule),
//!   `/proc/stat` `btime`, `kernel.pid_max` / `kernel.threads-max` and
//!   `/proc/loadavg` (`rlimit`). `usageNanoCores` is the rate between two
//!   collections at least [`MIN_RATE_WINDOW`] apart (the first collection of a
//!   counter has none, like upstream's CRI stats provider); counter resets
//!   restart the window, readings older than the recorded one are ignored.
//! * Authorization is upstream's `nodes/stats` (see [`crate::auth`]).
//!
//! # Confinement and bounds
//!
//! Pod directories are named by API objects, so nothing below a trusted root
//! is ever resolved by pathname: the roots ([`HostPaths`]) are pinned as
//! directory fds, every directory below is opened with
//! `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` relative to a verified fd,
//! entries are examined with `fstatat(AT_SYMLINK_NOFOLLOW)`, every opened
//! directory's `(st_dev, st_ino)` must match what was examined (no symlink,
//! swap or mount crossing), and `fstatvfs` runs on the opened fd. A pod's
//! network is read through a pinned `/proc/<pid>` fd only after that fd's
//! `cgroup` proves the process is in the pod.
//!
//! One request ([`CollectCtx`]) is bounded in time (its deadline, checked
//! between pods and inside walks) and work ([`MAX_REQUEST_FS_ENTRIES`] across
//! all walks; [`MAX_DU_ENTRIES`] / [`MAX_DU_DEPTH`] per walk; at most
//! [`MAX_LAYER_WALK_TIME`] for all writable layers; every file read capped),
//! `only_cpu_and_memory` skips all filesystem and network work, and
//! the encoded body is capped at [`MAX_SUMMARY_BYTES`]. A reading that cannot
//! be taken is omitted, never guessed.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};

use crate::route::{Query, is_dns1123_label};
use crate::stats::{ResourceSnapshot, parse_kv_u64};

mod encode;
#[cfg(test)]
mod parity_tests;
mod psi;
mod system;
mod writable;

#[cfg(test)]
use encode::{Capped, encode_pod};
pub use encode::{encode_summary, encode_summary_within, write_rfc3339};
pub use psi::{IoStats, PsiData, PsiStats, parse_psi_stats};
use psi::{read_psi_file, read_root_psi};
pub use system::{SYSTEM_CONTAINER_KUBELET, SYSTEM_CONTAINER_PODS, SYSTEM_CONTAINER_RUNTIME};
use system::{SystemCgroups, SystemRaw, cgroup_created};
pub use writable::MAX_LAYER_WALK_TIME;
use writable::add_writable_layers;

/// Shortest interval between two CPU readings used for `usageNanoCores`.
pub const MIN_RATE_WINDOW: Duration = Duration::from_secs(1);
/// Most directory entries one disk-usage walk visits; a larger tree reports no
/// `usedBytes` (never an undercount).
pub const MAX_DU_ENTRIES: usize = 16 * 1024;
/// Deepest directory level one disk-usage walk descends.
pub const MAX_DU_DEPTH: usize = 32;
/// Upstream `network.DefaultInterfaceName`.
pub const DEFAULT_INTERFACE: &str = "eth0";
/// cAdvisor's ignored host interface prefixes (`container/libcontainer`
/// `isIgnoredDevice`): never node network interfaces.
pub const IGNORED_NODE_INTERFACE_PREFIXES: [&str; 4] = ["lo", "veth", "docker", "nerdctl"];
/// Kernel `USER_HZ` (`/proc/stat` tick unit; 100 on every Linux ABI).
const USER_HZ: u64 = 100;

// -----------------------------------------------------------------------------
// stats/v1alpha1 types
// -----------------------------------------------------------------------------

/// Upstream `Summary`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Summary {
    /// `node`.
    pub node: NodeStats,
    /// `pods` (always present, `[]` when empty).
    pub pods: Vec<PodStats>,
}

/// Upstream `NodeStats`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NodeStats {
    /// `nodeName`.
    pub node_name: String,
    /// `systemContainers` (omitted when empty).
    pub system_containers: Vec<ContainerStats>,
    /// `startTime` (Unix seconds; `null` when unknown).
    pub start_time: Option<i64>,
    /// `cpu`.
    pub cpu: Option<CpuStats>,
    /// `memory`.
    pub memory: Option<MemoryStats>,
    /// `io` (I/O PSI stats; `KubeletPSI`).
    pub io: Option<IoStats>,
    /// `network`.
    pub network: Option<NetworkStats>,
    /// `fs` (the kubelet root directory's filesystem).
    pub fs: Option<FsStats>,
    /// `runtime`.
    pub runtime: Option<RuntimeStats>,
    /// `rlimit`.
    pub rlimit: Option<RlimitStats>,
}

/// Upstream `RuntimeStats`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeStats {
    /// `imageFs`.
    pub image_fs: Option<FsStats>,
    /// `containerFs`: the filesystem of the containers' writable layers. Its
    /// usage is the filesystem's, like `imageFs`.
    pub container_fs: Option<FsStats>,
}

/// Upstream `RlimitStats`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RlimitStats {
    /// `time`.
    pub time: i64,
    /// `maxpid` (`/proc/sys/kernel/pid_max`).
    pub max_pid: Option<u64>,
    /// `curproc` (scheduling entities, like upstream's `sysinfo.Procs`).
    pub cur_proc: Option<u64>,
}

/// Upstream `PodReference`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PodReference {
    /// `name`.
    pub name: String,
    /// `namespace`.
    pub namespace: String,
    /// `uid`.
    pub uid: String,
}

/// Upstream `PodStats`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PodStats {
    /// `podRef`.
    pub pod_ref: PodReference,
    /// `startTime` (Unix seconds; `null` when unknown).
    pub start_time: Option<i64>,
    /// `containers` (always present).
    pub containers: Vec<ContainerStats>,
    /// `cpu`.
    pub cpu: Option<CpuStats>,
    /// `memory`.
    pub memory: Option<MemoryStats>,
    /// `io` (I/O PSI stats; `KubeletPSI`).
    pub io: Option<IoStats>,
    /// `network`.
    pub network: Option<NetworkStats>,
    /// `volume` (omitted when empty).
    pub volume: Vec<VolumeStats>,
    /// `ephemeral-storage`.
    pub ephemeral_storage: Option<FsStats>,
    /// `process_stats`.
    pub process_count: Option<u64>,
}

/// Upstream `ContainerStats`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ContainerStats {
    /// `name`.
    pub name: String,
    /// `startTime` (Unix seconds; `null` when unknown).
    pub start_time: Option<i64>,
    /// `cpu`.
    pub cpu: Option<CpuStats>,
    /// `memory`.
    pub memory: Option<MemoryStats>,
    /// `io` (I/O PSI stats; `KubeletPSI`).
    pub io: Option<IoStats>,
    /// `rootfs`.
    pub rootfs: Option<FsStats>,
    /// `logs`.
    pub logs: Option<FsStats>,
}

/// Upstream `CPUStats`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct CpuStats {
    /// `time`.
    pub time: i64,
    /// `usageNanoCores`.
    pub usage_nano_cores: Option<u64>,
    /// `usageCoreNanoSeconds`.
    pub usage_core_nano_seconds: Option<u64>,
    /// `psi` (`KubeletPSI`).
    pub psi: Option<PsiStats>,
}

/// Upstream `MemoryStats`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct MemoryStats {
    /// `time`.
    pub time: i64,
    /// `availableBytes` (only with a memory limit / node capacity).
    pub available_bytes: Option<u64>,
    /// `usageBytes`.
    pub usage_bytes: Option<u64>,
    /// `workingSetBytes`.
    pub working_set_bytes: Option<u64>,
    /// `rssBytes`.
    pub rss_bytes: Option<u64>,
    /// `pageFaults`.
    pub page_faults: Option<u64>,
    /// `majorPageFaults`.
    pub major_page_faults: Option<u64>,
    /// `psi` (`KubeletPSI`).
    pub psi: Option<PsiStats>,
}

/// Upstream `InterfaceStats`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InterfaceStats {
    /// `name`.
    pub name: String,
    /// `rxBytes`.
    pub rx_bytes: Option<u64>,
    /// `rxErrors`.
    pub rx_errors: Option<u64>,
    /// `txBytes`.
    pub tx_bytes: Option<u64>,
    /// `txErrors`.
    pub tx_errors: Option<u64>,
}

/// Upstream `NetworkStats`: the default interface inline plus every interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkStats {
    /// `time`.
    pub time: i64,
    /// Inline default interface (`name`, `rxBytes`, …).
    pub default: InterfaceStats,
    /// `interfaces`.
    pub interfaces: Vec<InterfaceStats>,
}

/// Upstream `FsStats`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FsStats {
    /// `time`.
    pub time: i64,
    /// `availableBytes`.
    pub available_bytes: Option<u64>,
    /// `capacityBytes`.
    pub capacity_bytes: Option<u64>,
    /// `usedBytes`.
    pub used_bytes: Option<u64>,
    /// `inodesFree`.
    pub inodes_free: Option<u64>,
    /// `inodes`.
    pub inodes: Option<u64>,
    /// `inodesUsed`.
    pub inodes_used: Option<u64>,
}

/// Upstream `VolumeStats` (`FsStats` inline plus `name`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VolumeStats {
    /// `name`.
    pub name: String,
    /// Inline `FsStats`.
    pub fs: FsStats,
}

// -----------------------------------------------------------------------------
// Request options and the source seam
// -----------------------------------------------------------------------------

/// `/stats/summary` query options.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SummaryOptions {
    /// `only_cpu_and_memory=true`: node and pods carry only `startTime`, `cpu`
    /// and `memory` (upstream `GetCPUAndMemoryStats`).
    pub only_cpu_and_memory: bool,
}

impl SummaryOptions {
    /// Options of a request with only a query string (`GET`, or a `POST`
    /// without a form body): see [`Self::from_query_and_form`].
    #[must_use]
    pub fn from_query(query: &Query) -> Self {
        Self::from_query_and_form(query, None)
    }

    /// Upstream v1.37.3 `handleSummary` parsing: `Request.ParseForm()` merges
    /// an `application/x-www-form-urlencoded` `POST` body (`form`) with the
    /// query string, and `only_cpu_and_memory` is on only when the merged form
    /// holds exactly one value and that value is the literal `true` (no
    /// `strconv.ParseBool`: `1`, `True`, … are off; a repeated key is off).
    #[must_use]
    pub fn from_query_and_form(query: &Query, form: Option<&Query>) -> Self {
        const KEY: &str = "only_cpu_and_memory";
        let mut values = form
            .into_iter()
            .flat_map(|f| f.get_all(KEY))
            .chain(query.get_all(KEY));
        let only = matches!((values.next(), values.next()), (Some("true"), None));
        Self {
            only_cpu_and_memory: only,
        }
    }
}

/// Hard ceiling of one encoded `/stats/summary` response body.
pub const MAX_SUMMARY_BYTES: usize = 16 * 1024 * 1024;
/// Request-wide budget of directory entries: every disk-usage walk and
/// volume listing of one request draws from it, so the total filesystem work
/// of a request is bounded whatever the pod count (a walk that runs out
/// reports no `usedBytes`).
pub const MAX_REQUEST_FS_ENTRIES: usize = 256 * 1024;
/// Most volume directories of one pod reported.
pub const MAX_POD_VOLUMES: usize = 256;
/// Largest small cgroupfs / procfs file read (`cpu.stat`, `memory.stat`,
/// `/proc/<pid>/cgroup`, `/proc/meminfo`, …).
pub const MAX_SMALL_FILE_BYTES: usize = 64 * 1024;
/// Largest `/proc/stat`, `/proc/net/dev` or `cgroup.procs` read.
pub const MAX_LARGE_FILE_BYTES: usize = 1024 * 1024;
/// Most processes of a pod probed for its network namespace.
const MAX_NETNS_PROBES: usize = 8;
/// Directory entries between two deadline checks inside a walk.
const DEADLINE_CHECK_EVERY: usize = 64;

/// Why a `/stats/summary` collection or encoding stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SummaryError {
    /// The request deadline passed (the server answers `503`).
    DeadlineExceeded,
    /// The encoded response would exceed its byte ceiling (`500`).
    TooLarge,
    /// Another process that holds the data could not be read (`503`).
    Unavailable,
}

impl core::fmt::Display for SummaryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::DeadlineExceeded => "stats summary collection timed out",
            Self::TooLarge => "stats summary response exceeds its size limit",
            Self::Unavailable => "stats source unavailable",
        })
    }
}

impl std::error::Error for SummaryError {}

/// One request's collection context: its [`SummaryOptions`], its deadline
/// (checked between pods and periodically inside walks, so a timed-out
/// collection stops and releases its permit) and the request-wide
/// [`MAX_REQUEST_FS_ENTRIES`] budget. Single-threaded (`!Sync`): it lives on
/// the request's blocking thread.
#[derive(Debug)]
pub struct CollectCtx {
    opts: SummaryOptions,
    deadline: Instant,
    budget: Cell<usize>,
    used: Cell<usize>,
    /// Successful deadline checks left before the context counts as
    /// expired ([`Self::expire_after_checks`]); `None` = wall clock only.
    checks_left: Cell<Option<usize>>,
}

impl CollectCtx {
    /// A context with the default [`MAX_REQUEST_FS_ENTRIES`] budget.
    #[must_use]
    pub fn new(opts: SummaryOptions, deadline: Instant) -> Self {
        Self::with_budget(opts, deadline, MAX_REQUEST_FS_ENTRIES)
    }

    /// A context with an explicit filesystem-entry budget.
    #[must_use]
    pub fn with_budget(opts: SummaryOptions, deadline: Instant, fs_entries: usize) -> Self {
        Self {
            opts,
            deadline,
            budget: Cell::new(fs_entries),
            used: Cell::new(0),
            checks_left: Cell::new(None),
        }
    }

    /// Deterministic expiry for tests: after `checks` successful
    /// [`Self::check`] calls the context counts as past its deadline (in
    /// addition to the wall clock), so a test can expire a collection at an
    /// exact point, e.g. in the middle of a container loop.
    #[must_use]
    pub fn expire_after_checks(self, checks: usize) -> Self {
        self.checks_left.set(Some(checks));
        self
    }

    /// The request options.
    #[must_use]
    pub fn opts(&self) -> SummaryOptions {
        self.opts
    }

    /// Directory entries consumed so far.
    #[must_use]
    pub fn fs_entries_used(&self) -> usize {
        self.used.get()
    }

    /// `Err` once the deadline has passed.
    ///
    /// # Errors
    /// [`SummaryError::DeadlineExceeded`].
    pub fn check(&self) -> Result<(), SummaryError> {
        if Instant::now() >= self.deadline {
            return Err(SummaryError::DeadlineExceeded);
        }
        match self.checks_left.get() {
            Some(0) => Err(SummaryError::DeadlineExceeded),
            Some(n) => {
                self.checks_left.set(Some(n - 1));
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// When optional work that may take `limit` must stop: after `limit`, or
    /// after half of the time left before the deadline when that is less, so
    /// that work alone never expires the request.
    fn soft_deadline(&self, limit: Duration) -> Instant {
        let now = Instant::now();
        now + limit.min(self.deadline.saturating_duration_since(now) / 2)
    }

    /// Draw one directory entry from the budget (`false` once exhausted).
    fn take_entry(&self) -> bool {
        let left = self.budget.get();
        if left == 0 {
            return false;
        }
        self.budget.set(left - 1);
        self.used.set(self.used.get().saturating_add(1));
        true
    }
}

/// Source of `/stats/summary` (invoked on a blocking thread).
pub trait SummarySource: Send + Sync + 'static {
    /// A fresh summary of the node serving as `node_name`, collected within
    /// `ctx` (its options, deadline and budget).
    ///
    /// # Errors
    /// [`SummaryError::DeadlineExceeded`] when `ctx`'s deadline passes.
    fn summary(&self, node_name: &str, ctx: &CollectCtx) -> Result<Summary, SummaryError>;
}

/// Current wall-clock time in Unix seconds.
#[must_use]
pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn secs_to_ns(secs: f64) -> Option<u64> {
    if !secs.is_finite() || secs < 0.0 {
        return None;
    }
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let ns = (secs * 1e9).round().min(u64::MAX as f64) as u64;
    Some(ns)
}

fn secs_to_unix(secs: f64) -> Option<i64> {
    if !secs.is_finite() || secs <= 0.0 {
        return None;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
    let s = secs.floor().min(i64::MAX as f64) as i64;
    Some(s)
}

impl Summary {
    /// The minimal summary a `/metrics/resource` snapshot supports (CPU
    /// counters, working sets, container start times; no rates, filesystems
    /// or networks): what [`crate::KubeletServer`] serves when no
    /// [`SummarySource`] is configured.
    #[must_use]
    pub fn from_snapshot(node_name: &str, snap: &ResourceSnapshot, now: i64) -> Self {
        let cpu = |secs: Option<f64>| {
            secs.and_then(secs_to_ns).map(|ns| CpuStats {
                time: now,
                usage_nano_cores: None,
                usage_core_nano_seconds: Some(ns),
                psi: None,
            })
        };
        let mem = |ws: Option<u64>| {
            ws.map(|ws| MemoryStats {
                time: now,
                working_set_bytes: Some(ws),
                ..MemoryStats::default()
            })
        };
        let mut pods: BTreeMap<(&str, &str), PodStats> = BTreeMap::new();
        for p in &snap.pods {
            pods.insert(
                (p.namespace.as_str(), p.pod.as_str()),
                PodStats {
                    pod_ref: PodReference {
                        name: p.pod.clone(),
                        namespace: p.namespace.clone(),
                        uid: String::new(),
                    },
                    cpu: cpu(p.cpu_usage_seconds),
                    memory: mem(p.memory_working_set_bytes),
                    ..PodStats::default()
                },
            );
        }
        for c in &snap.containers {
            let pod = pods
                .entry((c.namespace.as_str(), c.pod.as_str()))
                .or_insert_with(|| PodStats {
                    pod_ref: PodReference {
                        name: c.pod.clone(),
                        namespace: c.namespace.clone(),
                        uid: String::new(),
                    },
                    ..PodStats::default()
                });
            pod.containers.push(ContainerStats {
                name: c.container.clone(),
                start_time: secs_to_unix(c.start_time_seconds),
                cpu: cpu(c.cpu_usage_seconds),
                memory: mem(c.memory_working_set_bytes),
                ..ContainerStats::default()
            });
        }
        Self {
            node: NodeStats {
                node_name: node_name.to_owned(),
                cpu: cpu(snap.node_cpu_usage_seconds),
                memory: mem(snap.node_memory_working_set_bytes),
                ..NodeStats::default()
            },
            pods: pods.into_values().collect(),
        }
    }
}

// -----------------------------------------------------------------------------
// Host readers
// -----------------------------------------------------------------------------

/// Cgroup v2 memory detail of one cgroup.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryDetail {
    /// `memory.current` (or root `anon + file`).
    pub usage: u64,
    /// `usage - inactive_file`, clamped at 0.
    pub working_set: u64,
    /// `memory.stat` `anon`.
    pub rss: Option<u64>,
    /// `memory.stat` `pgfault`.
    pub page_faults: Option<u64>,
    /// `memory.stat` `pgmajfault`.
    pub major_page_faults: Option<u64>,
    /// `memory.max` when it is a number (`max` = unlimited).
    pub limit: Option<u64>,
}

impl MemoryDetail {
    fn stats(&self, time: i64, capacity: Option<u64>, psi: Option<PsiStats>) -> MemoryStats {
        MemoryStats {
            time,
            available_bytes: self
                .limit
                .or(capacity)
                .map(|l| l.saturating_sub(self.working_set)),
            usage_bytes: Some(self.usage),
            working_set_bytes: Some(self.working_set),
            rss_bytes: self.rss,
            page_faults: self.page_faults,
            major_page_faults: self.major_page_faults,
            psi,
        }
    }
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// All of `reader` as UTF-8, refusing more than `max` bytes (`InvalidData`)
/// instead of buffering an unbounded file.
fn read_capped(reader: impl io::Read, max: usize) -> io::Result<String> {
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    let mut buf = Vec::new();
    reader.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max {
        return Err(invalid("file exceeds its read limit"));
    }
    String::from_utf8(buf).map_err(|_e| invalid("file is not UTF-8"))
}

/// The file at `path` (cgroupfs), at most `max` bytes.
fn read_path_capped(path: &Path, max: usize) -> io::Result<String> {
    read_capped(std::fs::File::open(path)?, max)
}

/// The file `rel` under the directory `dir` (never following a final
/// symlink), at most `max` bytes.
fn read_at(dir: BorrowedFd<'_>, rel: &str, max: usize) -> Option<String> {
    let fd = rustix::fs::openat(
        dir,
        rel,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .ok()?;
    read_capped(std::fs::File::from(fd), max).ok()
}

/// Memory detail of a non-root cgroup v2 directory.
///
/// # Errors
/// Missing, oversized or malformed `memory.current` / `memory.stat`
/// (`inactive_file`).
pub fn read_cgroup_memory_detail(dir: &Path) -> io::Result<MemoryDetail> {
    let usage = read_path_capped(&dir.join("memory.current"), MAX_SMALL_FILE_BYTES)?
        .trim()
        .parse::<u64>()
        .map_err(|_e| invalid("invalid memory.current"))?;
    let stat = read_path_capped(&dir.join("memory.stat"), MAX_SMALL_FILE_BYTES)?;
    let inactive =
        parse_kv_u64(&stat, "inactive_file").ok_or_else(|| invalid("memory.stat inactive_file"))?;
    let limit = read_path_capped(&dir.join("memory.max"), MAX_SMALL_FILE_BYTES)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    Ok(MemoryDetail {
        usage,
        working_set: usage.saturating_sub(inactive),
        rss: parse_kv_u64(&stat, "anon"),
        page_faults: parse_kv_u64(&stat, "pgfault"),
        major_page_faults: parse_kv_u64(&stat, "pgmajfault"),
        limit,
    })
}

/// `/proc/meminfo` value of `key` in bytes.
fn meminfo_bytes(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        let (k, rest) = l.split_once(':')?;
        if k.trim() != key {
            return None;
        }
        let mut parts = rest.split_whitespace();
        let v = parts.next()?.parse::<u64>().ok()?;
        match parts.next() {
            Some("kB") => v.checked_mul(1024),
            None => Some(v),
            _ => None,
        }
    })
}

/// Node (cgroup v2 root) memory detail like runc + cAdvisor: root
/// `memory.stat` `anon + file` as usage (or the `/proc/meminfo`
/// equivalents), `inactive_file` subtracted for the working set, page faults
/// from `memory.stat` or `/proc/vmstat`.
fn read_root_memory_detail(root: &Path, proc: Option<BorrowedFd<'_>>) -> Option<MemoryDetail> {
    let proc_file = |name: &str| proc.and_then(|p| read_at(p, name, MAX_SMALL_FILE_BYTES));
    let vmstat = || proc_file("vmstat").unwrap_or_default();
    match read_path_capped(&root.join("memory.stat"), MAX_SMALL_FILE_BYTES) {
        Ok(stat) => {
            let f = |k: &str| parse_kv_u64(&stat, k);
            let (anon, file, inactive) = (f("anon")?, f("file")?, f("inactive_file")?);
            let usage = anon.saturating_add(file);
            let (pg, pgmaj) = match (f("pgfault"), f("pgmajfault")) {
                (Some(a), Some(b)) => (Some(a), Some(b)),
                _ => {
                    let v = vmstat();
                    (parse_kv_u64(&v, "pgfault"), parse_kv_u64(&v, "pgmajfault"))
                }
            };
            Some(MemoryDetail {
                usage,
                working_set: usage.saturating_sub(inactive),
                rss: Some(anon),
                page_faults: pg,
                major_page_faults: pgmaj,
                limit: None,
            })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mi = proc_file("meminfo")?;
            let g = |k: &str| meminfo_bytes(&mi, k);
            let anon = g("AnonPages")?;
            let file = g("Buffers")?
                .saturating_add(g("Cached")?)
                .saturating_add(g("SwapCached").unwrap_or(0));
            let usage = anon.saturating_add(file);
            let v = vmstat();
            Some(MemoryDetail {
                usage,
                working_set: usage.saturating_sub(g("Inactive(file)")?),
                rss: Some(anon),
                page_faults: parse_kv_u64(&v, "pgfault"),
                major_page_faults: parse_kv_u64(&v, "pgmajfault"),
                limit: None,
            })
        }
        Err(_) => None,
    }
}

/// Every interface of a `/proc/net/dev` text (header lines skipped).
#[must_use]
pub fn parse_net_dev(text: &str) -> Vec<InterfaceStats> {
    text.lines()
        .filter_map(|line| {
            let (name, rest) = line.split_once(':')?;
            let name = name.trim();
            if name.is_empty() || name.contains(' ') || name.contains('|') {
                return None;
            }
            let f: Vec<u64> = rest
                .split_whitespace()
                .map(str::parse)
                .collect::<Result<_, _>>()
                .ok()?;
            Some(InterfaceStats {
                name: name.to_owned(),
                rx_bytes: f.first().copied(),
                rx_errors: f.get(2).copied(),
                tx_bytes: f.get(8).copied(),
                tx_errors: f.get(10).copied(),
            })
        })
        .collect()
}

/// Pod [`NetworkStats`] of `ifaces` (sorted by name): the default interface is
/// [`DEFAULT_INTERFACE`] when present, else the busiest one (most bytes), so
/// the inline fields consumers read (`kubeletstats` reads only them by
/// default) describe the real uplink.
#[must_use]
pub fn network_stats(mut ifaces: Vec<InterfaceStats>, time: i64) -> Option<NetworkStats> {
    if ifaces.is_empty() {
        return None;
    }
    ifaces.sort_by(|a, b| a.name.cmp(&b.name));
    let total = |i: &InterfaceStats| {
        i.rx_bytes
            .unwrap_or(0)
            .saturating_add(i.tx_bytes.unwrap_or(0))
    };
    let default = ifaces
        .iter()
        .find(|i| i.name == DEFAULT_INTERFACE)
        .or_else(|| ifaces.iter().max_by_key(|i| total(i)))
        .cloned()
        .unwrap_or_default();
    Some(NetworkStats {
        time,
        default,
        interfaces: ifaces,
    })
}

/// Node [`NetworkStats`] of `ifaces`. Like upstream
/// `cadvisorInfoToNetworkStats`, only [`DEFAULT_INTERFACE`] fills the inline
/// fields: on a host without it they stay empty (`"name":""`, no counters) and
/// the uplink is found in `interfaces`.
fn node_network_stats(ifaces: Vec<InterfaceStats>, time: i64) -> Option<NetworkStats> {
    let mut net = network_stats(ifaces, time)?;
    if net.default.name != DEFAULT_INTERFACE {
        net.default = InterfaceStats::default();
    }
    Some(net)
}

/// `fstatvfs` of the already-opened directory `dir` as [`FsStats`]
/// (filesystem-wide usage; the path is never resolved again).
#[must_use]
pub fn fstatvfs_stats(dir: BorrowedFd<'_>, time: i64) -> Option<FsStats> {
    let s = rustix::fs::fstatvfs(dir).ok()?;
    let unit = if s.f_frsize == 0 {
        s.f_bsize
    } else {
        s.f_frsize
    };
    let bytes = |blocks: u64| blocks.checked_mul(unit);
    Some(FsStats {
        time,
        available_bytes: bytes(s.f_bavail),
        capacity_bytes: bytes(s.f_blocks),
        used_bytes: bytes(s.f_blocks.saturating_sub(s.f_bfree)),
        inodes_free: Some(s.f_ffree),
        inodes: Some(s.f_files),
        inodes_used: Some(s.f_files.saturating_sub(s.f_ffree)),
    })
}

// -----------------------------------------------------------------------------
// FD-confined filesystem access
// -----------------------------------------------------------------------------

/// `openat` flags of every directory below a trusted root: never a symlink,
/// always a directory, never inherited.
fn confined_dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// Pin the trusted, operator-configured root `path` (the kubelet pods
/// directory, the CRI log root, `/proc`, a filesystem probe directory) as a
/// directory fd; everything below it is reached only relative to this fd.
fn open_trusted_root(path: &Path) -> Option<OwnedFd> {
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()
}

fn is_component(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && !s.contains('/') && !s.contains('\0')
}

/// Open the directory `parts` (one path component each) beneath `root`, one
/// `openat(O_DIRECTORY | O_NOFOLLOW)` per component: a symlink, `..` or a
/// non-directory anywhere refuses (`None`), so the result is always inside
/// `root`'s tree.
fn open_beneath(root: BorrowedFd<'_>, parts: &[&str]) -> Option<OwnedFd> {
    let mut cur: Option<OwnedFd> = None;
    for part in parts {
        if !is_component(part) {
            return None;
        }
        let parent = cur.as_ref().map_or(root, AsFd::as_fd);
        cur = Some(rustix::fs::openat(parent, *part, confined_dir_flags(), Mode::empty()).ok()?);
    }
    cur
}

// `st_dev` / `st_ino` / `st_blocks` widths differ per architecture.
#[allow(clippy::useless_conversion)]
fn dev_ino(st: &rustix::fs::Stat) -> (u64, u64) {
    (u64::from(st.st_dev), u64::from(st.st_ino))
}

#[allow(clippy::useless_conversion, clippy::unnecessary_fallible_conversions)]
fn allocated_bytes(st: &rustix::fs::Stat) -> u64 {
    u64::try_from(st.st_blocks).unwrap_or(0).saturating_mul(512)
}

/// Disk usage of one tree: allocated bytes and inodes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskUsage {
    /// Allocated bytes (`st_blocks × 512`), like `du`.
    pub bytes: u64,
    /// Inodes (files, directories, links) in the tree, hard links once.
    pub inodes: u64,
}

/// One bounded, fd-confined disk-usage walk.
struct Walk<'a> {
    ctx: &'a CollectCtx,
    dev: u64,
    seen: BTreeSet<u64>,
    entries: usize,
    max_entries: usize,
    /// Give the reading up (not the request) once this has passed.
    until: Option<Instant>,
    usage: DiskUsage,
}

impl Walk<'_> {
    /// Add the tree below the open directory `dir`; `Ok(false)` gives the
    /// reading up (unreadable, a bound reached, the tree changed under us).
    fn dir(&mut self, dir: BorrowedFd<'_>, depth: usize) -> Result<bool, SummaryError> {
        let Ok(listing) = Dir::read_from(dir) else {
            return Ok(false);
        };
        for entry in listing {
            let Ok(entry) = entry else {
                return Ok(false);
            };
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            self.entries += 1;
            if self.entries > self.max_entries || !self.ctx.take_entry() {
                return Ok(false);
            }
            if self.entries.is_multiple_of(DEADLINE_CHECK_EVERY) {
                self.ctx.check()?;
                if self.until.is_some_and(|t| Instant::now() >= t) {
                    return Ok(false);
                }
            }
            let st = match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => st,
                // Removed since the listing (a rotated log): not usage.
                Err(e) if e == rustix::io::Errno::NOENT => continue,
                Err(_) => return Ok(false),
            };
            let id = dev_ino(&st);
            if id.0 != self.dev {
                // A mount below the tree: not this tree's usage.
                continue;
            }
            #[allow(clippy::useless_conversion)]
            let nlink = u64::from(st.st_nlink);
            if nlink > 1 && !self.seen.insert(id.1) {
                // Another hard link to an inode already counted.
                continue;
            }
            self.usage.bytes = self.usage.bytes.saturating_add(allocated_bytes(&st));
            self.usage.inodes = self.usage.inodes.saturating_add(1);
            if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
                continue;
            }
            if depth + 1 > MAX_DU_DEPTH {
                return Ok(false);
            }
            let sub = match rustix::fs::openat(dir, name, confined_dir_flags(), Mode::empty()) {
                Ok(fd) => fd,
                Err(e) if e == rustix::io::Errno::NOENT => continue,
                Err(_) => return Ok(false),
            };
            // The directory opened must be the one stat'ed (no swap for a
            // symlink, another directory or a new mount in between).
            if rustix::fs::fstat(&sub).map(|s| dev_ino(&s)) != Ok(id) {
                return Ok(false);
            }
            if !self.dir(sub.as_fd(), depth + 1)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Disk usage of the tree below the open directory `dir` without following
/// symlinks or leaving its filesystem (`st_dev` of every entry and every
/// opened directory checked), counting each inode once; `Ok(None)` when
/// unreadable or larger than `max_entries` entries / [`MAX_DU_DEPTH`] levels
/// or `ctx`'s request budget (never a silent undercount).
///
/// # Errors
/// [`SummaryError::DeadlineExceeded`].
pub fn du_fd(
    dir: BorrowedFd<'_>,
    max_entries: usize,
    ctx: &CollectCtx,
) -> Result<Option<DiskUsage>, SummaryError> {
    du_fd_until(dir, max_entries, None, ctx)
}

/// [`du_fd`] that also gives the reading up (`Ok(None)`) once `until` has
/// passed.
fn du_fd_until(
    dir: BorrowedFd<'_>,
    max_entries: usize,
    until: Option<Instant>,
    ctx: &CollectCtx,
) -> Result<Option<DiskUsage>, SummaryError> {
    ctx.check()?;
    let Ok(st) = rustix::fs::fstat(dir) else {
        return Ok(None);
    };
    let id = dev_ino(&st);
    let mut seen = BTreeSet::new();
    #[allow(clippy::useless_conversion)]
    if u64::from(st.st_nlink) > 1 {
        seen.insert(id.1);
    }
    let mut walk = Walk {
        ctx,
        dev: id.0,
        seen,
        entries: 0,
        max_entries,
        until,
        usage: DiskUsage {
            bytes: allocated_bytes(&st),
            inodes: 1,
        },
    };
    Ok(walk.dir(dir, 0)?.then_some(walk.usage))
}

/// [`du_fd`] of the directory at `root` (not followed when it is a symlink),
/// with a fresh request budget and no deadline to speak of.
#[must_use]
pub fn bounded_du(root: &Path, max_entries: usize) -> Option<DiskUsage> {
    let fd = rustix::fs::open(root, confined_dir_flags(), Mode::empty()).ok()?;
    let ctx = CollectCtx::new(
        SummaryOptions::default(),
        Instant::now() + Duration::from_secs(3_600),
    );
    du_fd(fd.as_fd(), max_entries, &ctx).ok().flatten()
}

/// `btime` (boot time, Unix seconds) of a `/proc/stat` text.
#[must_use]
pub fn proc_stat_btime(text: &str) -> Option<i64> {
    text.lines()
        .find_map(|l| l.strip_prefix("btime "))
        .and_then(|v| v.trim().parse().ok())
}

/// Busy CPU time of `/proc/stat`'s aggregate `cpu` line in nanoseconds
/// (`user nice system irq softirq steal`).
#[must_use]
pub fn proc_stat_busy_ns(text: &str) -> Option<u64> {
    let line = text.lines().find(|l| l.starts_with("cpu "))?;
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
    ticks.checked_mul(1_000_000_000 / USER_HZ)
}

/// The total of `/proc/loadavg`'s `running/total` field.
#[must_use]
pub fn loadavg_total_tasks(text: &str) -> Option<u64> {
    text.split_whitespace()
        .nth(3)?
        .split_once('/')?
        .1
        .parse()
        .ok()
}

/// The cgroup v2 path (`0::<path>`) of a `/proc/<pid>/cgroup` text.
#[must_use]
pub fn proc_cgroup_v2_path(text: &str) -> Option<&str> {
    text.lines().find_map(|l| l.strip_prefix("0::"))
}

/// Upstream `rlimit.maxpid`: `kernel.pid_max`, lowered to `kernel.threads-max`
/// when that is smaller (either alone when only one is readable).
#[must_use]
pub fn max_pid(pid_max: Option<u64>, threads_max: Option<u64>) -> Option<u64> {
    match (pid_max, threads_max) {
        (Some(p), Some(t)) => Some(p.min(t)),
        (p, t) => p.or(t),
    }
}

fn read_cpu_ns(dir: &Path) -> Option<u64> {
    let text = read_path_capped(&dir.join("cpu.stat"), MAX_SMALL_FILE_BYTES).ok()?;
    parse_kv_u64(&text, "usage_usec")?.checked_mul(1_000)
}

fn cgroup_pids(dir: &Path) -> Option<Vec<u32>> {
    read_path_capped(&dir.join("cgroup.procs"), MAX_LARGE_FILE_BYTES)
        .ok()
        .map(|s| s.lines().filter_map(|l| l.trim().parse().ok()).collect())
}

/// `/<rel>` of a cgroup path relative to the cgroup root (as
/// `/proc/<pid>/cgroup` spells it), or `None` for anything but plain
/// components.
fn cgroup_abs_name(rel: &Path) -> Option<String> {
    let mut out = String::new();
    for c in rel.components() {
        let Component::Normal(part) = c else {
            return None;
        };
        out.push('/');
        out.push_str(part.to_str()?);
    }
    (!out.is_empty()).then_some(out)
}

/// The network of the pod whose container cgroups are `cgroups` (each
/// `(cgroup name as /proc/<pid>/cgroup spells it, its pids)`): for up to
/// [`MAX_NETNS_PROBES`] pids, `/proc/<pid>` is pinned as a directory fd, its
/// `cgroup` (read through that fd) must still name the container's cgroup or
/// one below it, and `net/dev` is then read through the SAME fd — a pid that
/// exited and was reused by another process fails the check (or reads `ESRCH`
/// through the stale fd), so another pod's or the host's network is never
/// reported. No verified process: no network.
fn pod_network(
    proc: BorrowedFd<'_>,
    cgroups: &[(String, Vec<u32>)],
    now: i64,
) -> Option<NetworkStats> {
    let candidates = cgroups
        .iter()
        .flat_map(|(cg, pids)| pids.iter().map(move |pid| (cg.as_str(), *pid)))
        .take(MAX_NETNS_PROBES);
    for (cg, pid) in candidates {
        let Ok(pid_dir) = rustix::fs::openat(
            proc,
            pid.to_string().as_str(),
            confined_dir_flags(),
            Mode::empty(),
        ) else {
            continue;
        };
        let Some(cgroup_text) = read_at(pid_dir.as_fd(), "cgroup", MAX_SMALL_FILE_BYTES) else {
            continue;
        };
        let in_pod = proc_cgroup_v2_path(&cgroup_text).is_some_and(|p| {
            p.strip_prefix(cg)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        });
        if !in_pod {
            continue;
        }
        let Some(text) = read_at(pid_dir.as_fd(), "net/dev", MAX_LARGE_FILE_BYTES) else {
            continue;
        };
        let ifaces = parse_net_dev(&text)
            .into_iter()
            .filter(|i| i.name != "lo")
            .collect();
        return network_stats(ifaces, now);
    }
    None
}

// -----------------------------------------------------------------------------
// Collector
// -----------------------------------------------------------------------------

/// Where the collector reads the host. Every directory here is a trusted,
/// operator-configured root: it is opened once per request and everything
/// below it (pod log directories, volume directories, `/proc/<pid>`) is
/// reached only through `openat` relative to that pinned fd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPaths {
    /// cgroup v2 mount (`/sys/fs/cgroup`).
    pub cgroup_root: PathBuf,
    /// `procfs` mount (`/proc`).
    pub proc_root: PathBuf,
    /// Directory whose filesystem is the node `fs` (the kubelet root dir).
    pub node_fs: Option<PathBuf>,
    /// Directory whose filesystem is `runtime.imageFs` (and `containerFs` /
    /// container `rootfs` while [`Self::writable_layers`] does not exist).
    pub image_fs: Option<PathBuf>,
    /// CRI log root: container logs at `<ns>_<pod>_<uid>/<container>/`.
    pub log_root: Option<PathBuf>,
    /// Kubelet pods directory: volumes at `<uid>/volumes/<name>/`.
    pub pods_dir: Option<PathBuf>,
    /// The runtime's container directories: writable layers at
    /// `<runtime container id>/upper/`. Its filesystem is
    /// `runtime.containerFs` and container `rootfs`.
    pub writable_layers: Option<PathBuf>,
    /// The kubelet's process: its cgroup is the `kubelet` system container.
    pub kubelet_pid: Option<u32>,
    /// The runtime's API socket: the cgroup of the process listening on it is
    /// the `runtime` system container.
    pub runtime_socket: Option<PathBuf>,
    /// The cgroup holding every pod's cgroup, relative to
    /// [`Self::cgroup_root`]: the `pods` system container.
    pub pods_cgroup: Option<PathBuf>,
}

impl HostPaths {
    /// Production paths: `cgroup_root`, `/proc`, this process as the kubelet,
    /// no filesystems, logs, volumes, writable layers, runtime or pod parent.
    #[must_use]
    pub fn new(cgroup_root: impl Into<PathBuf>) -> Self {
        Self {
            cgroup_root: cgroup_root.into(),
            proc_root: PathBuf::from("/proc"),
            node_fs: None,
            image_fs: None,
            log_root: None,
            pods_dir: None,
            writable_layers: None,
            kubelet_pid: Some(std::process::id()),
            runtime_socket: None,
            pods_cgroup: None,
        }
    }
}

/// How a container's CPU / memory usage is obtained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerUsage {
    /// Its cgroup v2 leaf, relative to [`HostPaths::cgroup_root`].
    Cgroup(PathBuf),
    /// A synthetic reading (a fake runtime): cumulative CPU and working set.
    Synthetic {
        /// Cumulative CPU nanoseconds.
        cpu_ns: u64,
        /// Working set bytes.
        memory_bytes: u64,
    },
    /// No reading (the container's cgroup is unknown).
    Unknown,
}

/// One container of a [`SummaryPod`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryContainer {
    /// Container name (its CRI log directory is
    /// `<log root>/<ns>_<pod>_<uid>/<name>`).
    pub name: String,
    /// Start time (Unix seconds).
    pub start_time: Option<i64>,
    /// Usage source.
    pub usage: ContainerUsage,
    /// The runtime's id of the container, naming its directory below
    /// [`HostPaths::writable_layers`]; `None` when it has no writable layer to
    /// measure.
    pub runtime_id: Option<String>,
}

/// One pod of the node inventory handed to [`SummaryCollector::collect`]
/// (pure data: the collector itself finds the pod's log and volume
/// directories, fd-confined, below [`HostPaths::log_root`] /
/// [`HostPaths::pods_dir`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryPod {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// `metadata.uid`.
    pub uid: String,
    /// `status.startTime` (Unix seconds).
    pub start_time: Option<i64>,
    /// Pod-level cgroup (relative to the cgroup root); `None` sums containers.
    pub cgroup_rel_path: Option<PathBuf>,
    /// The pod's memory limit (upstream `PodLimits`: only when every container
    /// has one). `availableBytes` counts from it unless the pod's own cgroup
    /// has a `memory.max`.
    pub memory_limit: Option<u64>,
    /// Names of the volumes whose usage upstream meters (its plugin has a
    /// metrics provider). Any other directory below `volumes/` is not
    /// reported.
    pub metered_volumes: Vec<String>,
    /// Running containers.
    pub containers: Vec<SummaryContainer>,
}

#[derive(Debug, Clone, Copy)]
struct RatePoint {
    /// Rate baseline: the reading `usageNanoCores` is measured from.
    at: Instant,
    cum_ns: u64,
    rate: Option<u64>,
    /// Last observation (any scrape that saw this key), kept apart from the
    /// baseline: inside the [`MIN_RATE_WINDOW`] the baseline stays put while
    /// `seen` advances, so an older overlapping scrape can tell the key was
    /// observed after it.
    seen: Instant,
}

/// `(new point, usageNanoCores)` for a cumulative reading `cum_ns` at `now`
/// given the previous point. A reading no newer than the last observation
/// (an overlapping scrape that read before the one already recorded) never
/// moves the point: it neither resets the window nor regresses the rate.
fn nano_cores(prev: Option<RatePoint>, cum_ns: u64, now: Instant) -> (RatePoint, Option<u64>) {
    match prev {
        Some(p) if now <= p.seen => (p, p.rate),
        Some(p) if cum_ns >= p.cum_ns => {
            let dt = now.saturating_duration_since(p.at);
            if dt < MIN_RATE_WINDOW {
                return (RatePoint { seen: now, ..p }, p.rate);
            }
            let rate = u128::from(cum_ns - p.cum_ns) * 1_000_000_000 / dt.as_nanos().max(1);
            let rate = u64::try_from(rate).unwrap_or(u64::MAX);
            (
                RatePoint {
                    at: now,
                    cum_ns,
                    rate: Some(rate),
                    seen: now,
                },
                Some(rate),
            )
        }
        _ => (
            RatePoint {
                at: now,
                cum_ns,
                rate: None,
                seen: now,
            },
            None,
        ),
    }
}

/// Raw (pre-rate) CPU, memory and PSI reading of one node / pod / container.
#[derive(Debug, Clone, Copy, Default)]
struct Raw {
    cpu_ns: Option<u64>,
    mem: Option<MemoryDetail>,
    cpu_psi: Option<PsiStats>,
    mem_psi: Option<PsiStats>,
    io_psi: Option<PsiStats>,
}

impl Raw {
    fn add(&mut self, other: Self) {
        self.cpu_ns = match (self.cpu_ns, other.cpu_ns) {
            (Some(a), Some(b)) => Some(a.saturating_add(b)),
            (a, b) => a.or(b),
        };
        self.mem = match (self.mem, other.mem) {
            (Some(a), Some(b)) => Some(MemoryDetail {
                usage: a.usage.saturating_add(b.usage),
                working_set: a.working_set.saturating_add(b.working_set),
                rss: a.rss.zip(b.rss).map(|(x, y)| x.saturating_add(y)),
                page_faults: a
                    .page_faults
                    .zip(b.page_faults)
                    .map(|(x, y)| x.saturating_add(y)),
                major_page_faults: a
                    .major_page_faults
                    .zip(b.major_page_faults)
                    .map(|(x, y)| x.saturating_add(y)),
                limit: None,
            }),
            (a, b) => a.or(b),
        };
    }
}

/// The trusted roots of one request, pinned as directory fds.
struct Roots {
    proc: Option<OwnedFd>,
    logs: Option<OwnedFd>,
    pods: Option<OwnedFd>,
    layers: Option<OwnedFd>,
    node_fs: Option<FsStats>,
    image_fs: Option<FsStats>,
    container_fs: Option<FsStats>,
}

impl Roots {
    fn proc(&self) -> Option<BorrowedFd<'_>> {
        self.proc.as_ref().map(AsFd::as_fd)
    }

    fn proc_text(&self, rel: &str, max: usize) -> Option<String> {
        self.proc().and_then(|p| read_at(p, rel, max))
    }
}

/// Ephemeral-storage accumulator of one pod (`None` once a part is unknown).
#[derive(Debug, Clone, Copy)]
struct Ephemeral {
    bytes: Option<u64>,
    inodes: Option<u64>,
}

impl Ephemeral {
    fn add(&mut self, du: Option<DiskUsage>) {
        match du {
            Some(d) => {
                self.bytes = self.bytes.map(|u| u.saturating_add(d.bytes));
                self.inodes = self.inodes.map(|u| u.saturating_add(d.inodes));
            }
            None => {
                self.bytes = None;
                self.inodes = None;
            }
        }
    }
}

/// Live `/stats/summary` collector over cgroup v2, procfs and `fstatvfs`,
/// keeping the previous CPU readings for `usageNanoCores`.
#[derive(Debug)]
pub struct SummaryCollector {
    paths: HostPaths,
    rates: Mutex<BTreeMap<String, RatePoint>>,
    system: SystemCgroups,
    /// Unix seconds: the `kubelet` system container's start time.
    created: i64,
}

impl SummaryCollector {
    /// A collector reading `paths`.
    #[must_use]
    pub fn new(paths: HostPaths) -> Self {
        Self {
            paths,
            rates: Mutex::new(BTreeMap::new()),
            system: SystemCgroups::default(),
            created: unix_now(),
        }
    }

    fn abs(&self, rel: &Path) -> PathBuf {
        self.paths.cgroup_root.join(rel)
    }

    fn read_cgroup(&self, rel: &Path, read_io: bool) -> Raw {
        let dir = self.abs(rel);
        Raw {
            cpu_ns: read_cpu_ns(&dir),
            mem: read_cgroup_memory_detail(&dir).ok(),
            cpu_psi: read_psi_file(&dir.join("cpu.pressure")),
            mem_psi: read_psi_file(&dir.join("memory.pressure")),
            io_psi: read_io
                .then(|| read_psi_file(&dir.join("io.pressure")))
                .flatten(),
        }
    }

    fn container_raw(&self, usage: &ContainerUsage, read_io: bool) -> Raw {
        match usage {
            ContainerUsage::Cgroup(rel) => self.read_cgroup(rel, read_io),
            ContainerUsage::Synthetic {
                cpu_ns,
                memory_bytes,
            } => Raw {
                cpu_ns: Some(*cpu_ns),
                mem: Some(MemoryDetail {
                    usage: *memory_bytes,
                    working_set: *memory_bytes,
                    ..MemoryDetail::default()
                }),
                ..Raw::default()
            },
            ContainerUsage::Unknown => Raw::default(),
        }
    }

    fn open_roots(&self, opts: SummaryOptions, now: i64) -> Roots {
        let proc = open_trusted_root(&self.paths.proc_root);
        if opts.only_cpu_and_memory {
            return Roots {
                proc,
                logs: None,
                pods: None,
                layers: None,
                node_fs: None,
                image_fs: None,
                container_fs: None,
            };
        }
        let fs_of = |p: &Option<PathBuf>| {
            p.as_deref()
                .and_then(open_trusted_root)
                .and_then(|fd| fstatvfs_stats(fd.as_fd(), now))
        };
        let layers = self
            .paths
            .writable_layers
            .as_deref()
            .and_then(open_trusted_root);
        let image_fs = fs_of(&self.paths.image_fs);
        Roots {
            proc,
            logs: self.paths.log_root.as_deref().and_then(open_trusted_root),
            pods: self.paths.pods_dir.as_deref().and_then(open_trusted_root),
            node_fs: fs_of(&self.paths.node_fs),
            image_fs,
            // Unless told otherwise the layers share the images' filesystem
            // (upstream's CRI provider reports one for both, too).
            container_fs: layers
                .as_ref()
                .and_then(|fd| fstatvfs_stats(fd.as_fd(), now))
                .or(image_fs),
            layers,
        }
    }

    /// The system containers' readings ([`system`]); `node` is the cgroup
    /// root's, already taken.
    fn system_raws(
        &self,
        roots: &Roots,
        node: &Raw,
        boot: Option<i64>,
        ctx: &CollectCtx,
    ) -> Result<Vec<SystemRaw>, SummaryError> {
        let read_io = !ctx.opts().only_cpu_and_memory;
        let found = self.system.find(&self.paths, roots.proc(), ctx)?;
        Ok(found
            .into_iter()
            .map(|c| {
                let root = c.rel.as_os_str().is_empty();
                SystemRaw {
                    name: c.name,
                    start_time: if c.name == SYSTEM_CONTAINER_KUBELET {
                        Some(self.created)
                    } else if root {
                        boot
                    } else {
                        cgroup_created(&self.abs(&c.rel), boot)
                    },
                    raw: if root {
                        *node
                    } else {
                        self.read_cgroup(&c.rel, read_io)
                    },
                    node_limited: root || c.name == SYSTEM_CONTAINER_PODS,
                }
            })
            .filter(|c| c.raw.cpu_ns.is_some() || c.raw.mem.is_some())
            .collect())
    }

    /// Collect the node and `pods` now, within `ctx`.
    ///
    /// # Errors
    /// [`SummaryError::DeadlineExceeded`].
    pub fn collect(
        &self,
        node_name: &str,
        pods: &[SummaryPod],
        ctx: &CollectCtx,
    ) -> Result<Summary, SummaryError> {
        self.collect_at(node_name, pods, ctx, unix_now(), Instant::now())
    }

    /// Collect at an explicit wall-clock second and monotonic instant.
    ///
    /// `ctx.opts().only_cpu_and_memory` skips every filesystem walk, `statvfs`
    /// and network / process read (only CPU and memory are collected); the
    /// deadline is checked between pods and inside walks.
    ///
    /// # Errors
    /// [`SummaryError::DeadlineExceeded`].
    #[allow(clippy::too_many_lines)]
    pub fn collect_at(
        &self,
        node_name: &str,
        pods: &[SummaryPod],
        ctx: &CollectCtx,
        now: i64,
        mono: Instant,
    ) -> Result<Summary, SummaryError> {
        ctx.check()?;
        let opts = ctx.opts();
        let roots = self.open_roots(opts, now);

        let read_io = !opts.only_cpu_and_memory;
        // 1. Raw readings, without holding the rate lock (file I/O).
        let node_raw = Raw {
            cpu_ns: read_cpu_ns(&self.paths.cgroup_root).or_else(|| {
                roots
                    .proc_text("stat", MAX_LARGE_FILE_BYTES)
                    .as_deref()
                    .and_then(proc_stat_busy_ns)
            }),
            mem: read_root_memory_detail(&self.paths.cgroup_root, roots.proc()),
            cpu_psi: read_root_psi(&self.paths.cgroup_root, roots.proc(), "cpu"),
            mem_psi: read_root_psi(&self.paths.cgroup_root, roots.proc(), "memory"),
            io_psi: read_io
                .then(|| read_root_psi(&self.paths.cgroup_root, roots.proc(), "io"))
                .flatten(),
        };
        let boot = roots
            .proc_text("stat", MAX_LARGE_FILE_BYTES)
            .as_deref()
            .and_then(proc_stat_btime);
        let system = self.system_raws(&roots, &node_raw, boot, ctx)?;
        let mut pod_raws: Vec<(Raw, Vec<Raw>)> = Vec::with_capacity(pods.len());
        for p in pods {
            ctx.check()?;
            let mut ctrs: Vec<Raw> = Vec::with_capacity(p.containers.len());
            for c in &p.containers {
                ctx.check()?;
                ctrs.push(self.container_raw(&c.usage, read_io));
            }
            let mut pod = match &p.cgroup_rel_path {
                Some(rel) => self.read_cgroup(rel, read_io),
                None => Raw::default(),
            };
            if pod.cpu_ns.is_none() || pod.mem.is_none() {
                let mut sum = Raw::default();
                for c in &ctrs {
                    sum.add(*c);
                }
                pod.cpu_ns = pod.cpu_ns.or(sum.cpu_ns);
                pod.mem = pod.mem.or(sum.mem);
            }
            pod_raws.push((pod, ctrs));
        }

        // 2. Rates (brief lock). Keys not seen this round are dropped unless
        //    a newer overlapping scrape observed them (`seen`, not the rate
        //    baseline, which stays put inside the window).
        let system_keys: Vec<String> = system.iter().map(|c| format!("sys/{}", c.name)).collect();
        let mut system_rates: Vec<Option<u64>> = Vec::with_capacity(system.len());
        let rate_slots = 1 + pods.iter().map(|p| 1 + p.containers.len()).sum::<usize>();
        let mut rates: Vec<Option<u64>> = Vec::with_capacity(rate_slots);
        {
            let mut guard = self.rates.lock().unwrap_or_else(PoisonError::into_inner);
            let mut prev = core::mem::take(&mut *guard);
            let mut next = BTreeMap::new();
            let mut step = |key: String, cum: Option<u64>| -> Option<u64> {
                let cum = cum?;
                let (point, rate) = nano_cores(prev.remove(&key), cum, mono);
                next.insert(key, point);
                rate
            };
            rates.push(step(String::from("node"), node_raw.cpu_ns));
            for (key, c) in system_keys.into_iter().zip(&system) {
                system_rates.push(step(key, c.raw.cpu_ns));
            }
            for (p, (pod, ctrs)) in pods.iter().zip(&pod_raws) {
                rates.push(step(
                    format!("pod/{}/{}/{}", p.namespace, p.name, p.uid),
                    pod.cpu_ns,
                ));
                for (c, raw) in p.containers.iter().zip(ctrs) {
                    rates.push(step(
                        format!("ctr/{}/{}/{}/{}", p.namespace, p.name, p.uid, c.name),
                        raw.cpu_ns,
                    ));
                }
            }
            next.extend(prev.into_iter().filter(|(_, p)| p.seen > mono));
            *guard = next;
        }
        let cpu = |rate: Option<u64>, raw: &Raw| {
            raw.cpu_ns.map(|ns| CpuStats {
                time: now,
                usage_nano_cores: rate,
                usage_core_nano_seconds: Some(ns),
                psi: raw.cpu_psi,
            })
        };

        // 3. Assemble.
        let capacity = roots
            .proc_text("meminfo", MAX_SMALL_FILE_BYTES)
            .as_deref()
            .and_then(|m| meminfo_bytes(m, "MemTotal"));
        let mut rate_pos = 1usize;
        let mut node = NodeStats {
            node_name: node_name.to_owned(),
            system_containers: system
                .iter()
                .zip(system_rates)
                .map(|(c, rate)| c.stats(now, capacity, rate))
                .collect(),
            start_time: boot,
            cpu: cpu(rates.first().copied().flatten(), &node_raw),
            memory: node_raw
                .mem
                .map(|m| m.stats(now, capacity, node_raw.mem_psi)),
            io: node_raw.io_psi.map(|psi| IoStats {
                time: now,
                psi: Some(psi),
            }),
            ..NodeStats::default()
        };
        if !opts.only_cpu_and_memory {
            let small = |rel: &str| {
                roots
                    .proc_text(rel, MAX_SMALL_FILE_BYTES)
                    .and_then(|s| s.trim().parse::<u64>().ok())
            };
            node.network = roots
                .proc_text("net/dev", MAX_LARGE_FILE_BYTES)
                .and_then(|t| {
                    let ifaces = parse_net_dev(&t)
                        .into_iter()
                        .filter(|i| {
                            !IGNORED_NODE_INTERFACE_PREFIXES
                                .iter()
                                .any(|p| i.name.starts_with(p))
                        })
                        .collect();
                    node_network_stats(ifaces, now)
                });
            node.fs = roots.node_fs;
            node.runtime = roots.container_fs.map(|f| RuntimeStats {
                image_fs: roots.image_fs,
                container_fs: Some(f),
            });
            node.rlimit = Some(RlimitStats {
                time: now,
                max_pid: max_pid(small("sys/kernel/pid_max"), small("sys/kernel/threads-max")),
                cur_proc: roots
                    .proc_text("loadavg", MAX_SMALL_FILE_BYTES)
                    .as_deref()
                    .and_then(loadavg_total_tasks),
            });
        }

        let mut out: Vec<PodStats> = Vec::with_capacity(pods.len());
        for (p, (pod, ctrs)) in pods.iter().zip(&pod_raws) {
            ctx.check()?;
            let pod_rate = rates.get(rate_pos).copied().flatten();
            rate_pos += 1;
            let ctr_rates = rates.get(rate_pos..rate_pos + ctrs.len()).unwrap_or(&[]);
            rate_pos += ctrs.len();
            out.push(self.pod_stats(p, pod, ctrs, pod_rate, ctr_rates, now, &roots, ctx)?);
        }
        // Last, so the layers never take the budget from logs and volumes.
        if let Some(layers) = &roots.layers {
            add_writable_layers(layers.as_fd(), pods, &mut out, ctx)?;
        }
        out.sort_by(|a, b| {
            (&a.pod_ref.namespace, &a.pod_ref.name).cmp(&(&b.pod_ref.namespace, &b.pod_ref.name))
        });
        ctx.check()?;
        Ok(Summary { node, pods: out })
    }

    /// The container's log directory `<ns>_<pod>_<uid>/<container>` below the
    /// pinned log root, as `logs` [`FsStats`] (`fstatvfs` of the opened
    /// directory plus its bounded walk).
    fn container_logs(
        p: &SummaryPod,
        c: &SummaryContainer,
        roots: &Roots,
        now: i64,
        ctx: &CollectCtx,
        eph: &mut Ephemeral,
    ) -> Result<Option<FsStats>, SummaryError> {
        let Some(logs) = roots.logs.as_ref() else {
            return Ok(None);
        };
        let pod_dir = format!("{}_{}_{}", p.namespace, p.name, p.uid);
        let Some(dir) = open_beneath(logs.as_fd(), &[pod_dir.as_str(), c.name.as_str()]) else {
            return Ok(None);
        };
        let du = du_fd(dir.as_fd(), MAX_DU_ENTRIES, ctx)?;
        eph.add(du);
        let Some(base) = fstatvfs_stats(dir.as_fd(), now).or(roots.node_fs) else {
            return Ok(None);
        };
        Ok(Some(FsStats {
            used_bytes: du.map(|d| d.bytes),
            inodes_used: du.map(|d| d.inodes),
            ..base
        }))
    }

    /// The pod's volume directories `<uid>/volumes/<name>` below the pinned
    /// pods directory: names that are DNS-1123 labels and among
    /// [`SummaryPod::metered_volumes`], real directories (never symlinks),
    /// sorted, at most [`MAX_POD_VOLUMES`]. A volume on its own
    /// mount (tmpfs, a PV) reports its filesystem's usage; one on the kubelet
    /// filesystem a bounded walk (counted into `eph`).
    fn pod_volumes(
        p: &SummaryPod,
        roots: &Roots,
        now: i64,
        ctx: &CollectCtx,
        eph: &mut Ephemeral,
    ) -> Result<Vec<VolumeStats>, SummaryError> {
        let Some(pods) = roots.pods.as_ref() else {
            return Ok(Vec::new());
        };
        let Some(vols) = open_beneath(pods.as_fd(), &[p.uid.as_str(), "volumes"]) else {
            return Ok(Vec::new());
        };
        let Ok(parent_dev) = rustix::fs::fstat(&vols).map(|s| dev_ino(&s).0) else {
            return Ok(Vec::new());
        };
        let Ok(listing) = Dir::read_from(&vols) else {
            return Ok(Vec::new());
        };
        let mut names: Vec<String> = Vec::new();
        let mut complete = true;
        for (scanned, entry) in listing.enumerate() {
            // Every DEADLINE_CHECK_EVERY raw entries, filtered ones included.
            if scanned % DEADLINE_CHECK_EVERY == DEADLINE_CHECK_EVERY - 1 {
                ctx.check()?;
            }
            let Ok(entry) = entry else {
                complete = false;
                break;
            };
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            if names.len() >= MAX_POD_VOLUMES || !ctx.take_entry() {
                complete = false;
                break;
            }
            if entry.file_type() != FileType::Directory && entry.file_type() != FileType::Unknown {
                continue;
            }
            let Ok(name) = name.to_str() else {
                continue;
            };
            if is_dns1123_label(name) && p.metered_volumes.iter().any(|v| v == name) {
                names.push(name.to_owned());
            }
        }
        if !complete {
            // Volumes left unlisted: the pod total would be an undercount.
            eph.add(None);
        }
        names.sort();
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            ctx.check()?;
            // The directory opened must be the one listed and examined
            // (`fstatat(AT_SYMLINK_NOFOLLOW)`), exactly like the walk.
            let Ok(listed) = rustix::fs::statat(&vols, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            else {
                continue;
            };
            if FileType::from_raw_mode(listed.st_mode) != FileType::Directory {
                continue;
            }
            let Some(dir) = open_beneath(vols.as_fd(), &[name.as_str()]) else {
                continue;
            };
            let Ok(opened) = rustix::fs::fstat(&dir).map(|s| dev_ino(&s)) else {
                continue;
            };
            if opened != dev_ino(&listed) {
                continue;
            }
            let own_dev = opened.0;
            let Some(fs) = fstatvfs_stats(dir.as_fd(), now) else {
                continue;
            };
            let (used, inodes_used) = if own_dev == parent_dev {
                let du = du_fd(dir.as_fd(), MAX_DU_ENTRIES, ctx)?;
                eph.add(du);
                (du.map(|d| d.bytes), du.map(|d| d.inodes))
            } else {
                // Its own mount (tmpfs, a PV): filesystem-wide usage.
                (fs.used_bytes, fs.inodes_used)
            };
            out.push(VolumeStats {
                name,
                fs: FsStats {
                    used_bytes: used,
                    inodes_used,
                    ..fs
                },
            });
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn pod_stats(
        &self,
        p: &SummaryPod,
        pod: &Raw,
        ctrs: &[Raw],
        pod_rate: Option<u64>,
        ctr_rates: &[Option<u64>],
        now: i64,
        roots: &Roots,
        ctx: &CollectCtx,
    ) -> Result<PodStats, SummaryError> {
        let full = !ctx.opts().only_cpu_and_memory;
        let cpu = |rate: Option<u64>, raw: &Raw| {
            raw.cpu_ns.map(|ns| CpuStats {
                time: now,
                usage_nano_cores: rate,
                usage_core_nano_seconds: Some(ns),
                psi: raw.cpu_psi,
            })
        };
        let io = |raw: &Raw| {
            full.then_some(raw.io_psi).flatten().map(|psi| IoStats {
                time: now,
                psi: Some(psi),
            })
        };
        let mut eph = Ephemeral {
            bytes: Some(0),
            inodes: Some(0),
        };
        let mut pids_total: Option<u64> = None;
        let mut cgroups: Vec<(String, Vec<u32>)> = Vec::new();
        let mut containers = Vec::with_capacity(p.containers.len());
        for (idx, (c, raw)) in p.containers.iter().zip(ctrs).enumerate() {
            // Every container, whether or not it has a log directory.
            ctx.check()?;
            let mut logs = None;
            if full {
                if let ContainerUsage::Cgroup(rel) = &c.usage {
                    if let Some(pids) = cgroup_pids(&self.abs(rel)) {
                        let n = u64::try_from(pids.len()).unwrap_or(u64::MAX);
                        pids_total = Some(pids_total.unwrap_or(0).saturating_add(n));
                        if let Some(name) = cgroup_abs_name(rel) {
                            cgroups.push((name, pids));
                        }
                    }
                }
                logs = Self::container_logs(p, c, roots, now, ctx, &mut eph)?;
            }
            let ctr_rate = ctr_rates.get(idx).copied().flatten();
            containers.push(ContainerStats {
                name: c.name.clone(),
                start_time: c.start_time,
                cpu: cpu(ctr_rate, raw),
                memory: raw.mem.map(|m| m.stats(now, None, raw.mem_psi)),
                io: io(raw),
                // The filesystem's figures; [`add_writable_layers`] fills in
                // the layer's own usage.
                rootfs: roots.container_fs.map(|f| FsStats {
                    used_bytes: None,
                    inodes_used: None,
                    ..f
                }),
                logs,
            });
        }
        let (volume, network) = if full {
            let volume = Self::pod_volumes(p, roots, now, ctx, &mut eph)?;
            let network = roots.proc().and_then(|pr| pod_network(pr, &cgroups, now));
            (volume, network)
        } else {
            (Vec::new(), None)
        };
        Ok(PodStats {
            pod_ref: PodReference {
                name: p.name.clone(),
                namespace: p.namespace.clone(),
                uid: p.uid.clone(),
            },
            start_time: p.start_time,
            containers,
            cpu: cpu(pod_rate, pod),
            memory: pod.mem.map(|m| m.stats(now, p.memory_limit, pod.mem_psi)),
            io: io(pod),
            network,
            volume,
            ephemeral_storage: roots.node_fs.map(|f| FsStats {
                used_bytes: eph.bytes,
                inodes_used: eph.inodes,
                ..f
            }),
            process_count: pids_total.filter(|n| *n > 0),
        })
    }
}

/// [`SummarySource`] over a fixed inventory (tests, simple embedders).
#[derive(Debug)]
pub struct StaticInventorySummary {
    collector: SummaryCollector,
    pods: Vec<SummaryPod>,
}

impl StaticInventorySummary {
    /// Collect `pods` through a [`SummaryCollector`] over `paths`.
    #[must_use]
    pub fn new(paths: HostPaths, pods: Vec<SummaryPod>) -> Self {
        Self {
            collector: SummaryCollector::new(paths),
            pods,
        }
    }
}

impl SummarySource for StaticInventorySummary {
    fn summary(&self, node_name: &str, ctx: &CollectCtx) -> Result<Summary, SummaryError> {
        self.collector.collect(node_name, &self.pods, ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats::{ContainerResourceStats, PodResourceStats};

    pub(super) fn write(dir: &Path, file: &str, body: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(file), body).unwrap();
    }

    pub(super) fn cgroup(dir: &Path, usec: u64, cur: u64, stat: &str, max: &str) {
        write(dir, "cpu.stat", &format!("usage_usec {usec}\n"));
        write(dir, "memory.current", &format!("{cur}\n"));
        write(dir, "memory.stat", stat);
        write(dir, "memory.max", max);
    }

    /// A request context with a generous deadline.
    pub(super) fn ctx() -> CollectCtx {
        ctx_with(SummaryOptions::default())
    }

    pub(super) fn ctx_with(opts: SummaryOptions) -> CollectCtx {
        CollectCtx::new(opts, Instant::now() + Duration::from_secs(600))
    }

    pub(super) const ONLY: SummaryOptions = SummaryOptions {
        only_cpu_and_memory: true,
    };

    pub(super) const NET_DEV: &str = "Inter-|   Receive                                                |  Transmit\n \
         face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    \
         lo:     100       1    0    0    0     0          0         0      100       1    0    0    0     0       0          0\n  \
         eth0:    5000      50    1    0    0     0          0         0     7000      70    2    0    0     0       0          0\n\
         vethab12:  999     9    0    0    0     0          0         0      999       9    0    0    0     0       0          0\n";

    /// A fixture host: cgroup root + one pod (two containers, one with a
    /// limit), procfs texts (pid 4242 in container `a`'s cgroup), a log dir
    /// and a volume.
    pub(super) struct Fixture {
        pub(super) td: tempfile::TempDir,
        pub(super) paths: HostPaths,
        pub(super) pods: Vec<SummaryPod>,
    }

    pub(super) fn fixture() -> Fixture {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("cg");
        let proc_root = td.path().join("proc");
        write(&root, "cpu.stat", "usage_usec 9000000\n");
        write(
            &root,
            "memory.stat",
            "anon 3000\nfile 5000\ninactive_file 1000\npgfault 77\npgmajfault 7\n",
        );
        let pod_dir = root.join("rk/pod-u1");
        cgroup(
            &pod_dir,
            3_000_000,
            400,
            "anon 100\ninactive_file 50\npgfault 10\npgmajfault 1\n",
            "max\n",
        );
        cgroup(
            &pod_dir.join("ctr-a"),
            2_000_000,
            300,
            "anon 80\ninactive_file 20\npgfault 6\npgmajfault 1\n",
            "1000\n",
        );
        write(&pod_dir.join("ctr-a"), "cgroup.procs", "4242\n4243\n");
        cgroup(
            &pod_dir.join("ctr-b"),
            1_000_000,
            100,
            "anon 20\ninactive_file 30\npgfault 4\npgmajfault 0\n",
            "max\n",
        );
        write(
            &proc_root,
            "stat",
            "cpu  1 2 3 4 5 6 7 8 0 0\nbtime 1700000000\n",
        );
        write(&proc_root, "meminfo", "MemTotal:  16 kB\n");
        write(&proc_root.join("net"), "dev", NET_DEV);
        write(&proc_root.join("4242/net"), "dev", NET_DEV);
        write(&proc_root.join("4242"), "cgroup", "0::/rk/pod-u1/ctr-a\n");
        write(&proc_root.join("sys/kernel"), "pid_max", "4194304\n");
        write(&proc_root.join("sys/kernel"), "threads-max", "123456\n");
        write(&proc_root, "loadavg", "0.10 0.20 0.30 3/456 789\n");
        write(
            &td.path().join("logs/ns_web_u1/a"),
            "0.log",
            &"x".repeat(10_000),
        );
        write(
            &td.path().join("kubelet/pods/u1/volumes/cache"),
            "data",
            &"y".repeat(5_000),
        );
        let paths = HostPaths {
            cgroup_root: root,
            proc_root,
            node_fs: Some(td.path().join("kubelet")),
            image_fs: Some(td.path().to_path_buf()),
            log_root: Some(td.path().join("logs")),
            pods_dir: Some(td.path().join("kubelet/pods")),
            writable_layers: None,
            kubelet_pid: None,
            runtime_socket: None,
            pods_cgroup: None,
        };
        let pods = vec![SummaryPod {
            namespace: "ns".into(),
            name: "web".into(),
            uid: "u1".into(),
            start_time: Some(1_700_000_100),
            cgroup_rel_path: Some(PathBuf::from("rk/pod-u1")),
            memory_limit: None,
            metered_volumes: vec!["cache".into(), "evil".into()],
            containers: vec![
                SummaryContainer {
                    name: "a".into(),
                    start_time: Some(1_700_000_101),
                    usage: ContainerUsage::Cgroup(PathBuf::from("rk/pod-u1/ctr-a")),
                    runtime_id: None,
                },
                SummaryContainer {
                    name: "b".into(),
                    start_time: None,
                    usage: ContainerUsage::Cgroup(PathBuf::from("rk/pod-u1/ctr-b")),
                    runtime_id: None,
                },
            ],
        }];
        Fixture { td, paths, pods }
    }

    #[test]
    fn rfc3339_matches_metav1_time() {
        let mut s = String::new();
        write_rfc3339(&mut s, 0);
        assert_eq!(s, "1970-01-01T00:00:00Z");
        s.clear();
        write_rfc3339(&mut s, 1_700_000_000);
        assert_eq!(s, "2023-11-14T22:13:20Z");
        s.clear();
        write_rfc3339(&mut s, 951_782_400); // leap day 2000-02-29
        assert_eq!(s, "2000-02-29T00:00:00Z");
        s.clear();
        write_rfc3339(&mut s, 1_798_761_599);
        assert_eq!(s, "2026-12-31T23:59:59Z");
    }

    #[test]
    fn net_dev_parsing_and_default_interface() {
        let all = parse_net_dev(NET_DEV);
        assert_eq!(
            all.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
            ["lo", "eth0", "vethab12"]
        );
        let eth0 = all.get(1).unwrap();
        assert_eq!(
            (eth0.rx_bytes, eth0.rx_errors, eth0.tx_bytes, eth0.tx_errors),
            (Some(5000), Some(1), Some(7000), Some(2))
        );
        let net = network_stats(all, 5).unwrap();
        assert_eq!(net.default.name, "eth0");
        // No eth0: the busiest interface is the inline default.
        let ifaces = vec![
            InterfaceStats {
                name: "enp1s0".into(),
                rx_bytes: Some(10),
                tx_bytes: Some(10),
                ..InterfaceStats::default()
            },
            InterfaceStats {
                name: "wlan0".into(),
                rx_bytes: Some(1),
                tx_bytes: Some(1),
                ..InterfaceStats::default()
            },
        ];
        assert_eq!(network_stats(ifaces, 5).unwrap().default.name, "enp1s0");
        assert!(network_stats(Vec::new(), 5).is_none());
    }

    #[test]
    fn proc_helpers() {
        assert_eq!(
            proc_stat_btime("cpu 1\nbtime 1700000000\n"),
            Some(1_700_000_000)
        );
        // 1+2+3+6+7+8 = 27 ticks = 0.27 s.
        assert_eq!(
            proc_stat_busy_ns("cpu  1 2 3 4 5 6 7 8 0 0\n"),
            Some(270_000_000)
        );
        assert_eq!(loadavg_total_tasks("0.1 0.2 0.3 3/456 789\n"), Some(456));
        assert_eq!(loadavg_total_tasks("garbage"), None);
        assert_eq!(
            proc_cgroup_v2_path("12:pids:/x\n0::/kubepods/pod-1/ctr\n"),
            Some("/kubepods/pod-1/ctr")
        );
        assert_eq!(proc_cgroup_v2_path("1:name=systemd:/\n"), None);
        assert_eq!(max_pid(Some(4_194_304), Some(123_456)), Some(123_456));
        assert_eq!(max_pid(Some(32_768), Some(123_456)), Some(32_768));
        assert_eq!(max_pid(None, Some(7)), Some(7));
        assert_eq!(max_pid(Some(9), None), Some(9));
        assert_eq!(max_pid(None, None), None);
    }

    #[test]
    fn capped_reads_refuse_oversized_files() {
        let td = tempfile::tempdir().unwrap();
        write(td.path(), "big", &"1".repeat(100));
        assert_eq!(
            read_path_capped(&td.path().join("big"), 100).unwrap().len(),
            100
        );
        assert_eq!(
            read_path_capped(&td.path().join("big"), 99)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let fd = open_trusted_root(td.path()).unwrap();
        assert!(read_at(fd.as_fd(), "big", 99).is_none());
        assert_eq!(read_at(fd.as_fd(), "big", 100).unwrap().len(), 100);
    }

    #[test]
    fn rate_window_counter_reset_and_stale_readings() {
        let t0 = Instant::now();
        let (p0, r0) = nano_cores(None, 1_000_000_000, t0);
        assert_eq!(r0, None, "no rate on a first reading");
        // 0.5 s later: below the window, no rate yet and the point is kept.
        let (p1, r1) = nano_cores(Some(p0), 1_100_000_000, t0 + Duration::from_millis(500));
        assert_eq!((r1, p1.cum_ns, p1.at), (None, 1_000_000_000, t0));
        assert_eq!(
            p1.seen,
            t0 + Duration::from_millis(500),
            "observation advances"
        );
        // 2 s after t0, 0.5 core-seconds more: 250 millicores.
        let (p2, r2) = nano_cores(Some(p1), 1_500_000_000, t0 + Duration::from_secs(2));
        assert_eq!(r2, Some(250_000_000));
        // Below the window again: the last rate is repeated.
        let (_p, r3) = nano_cores(Some(p2), 1_500_000_001, t0 + Duration::from_millis(2_100));
        assert_eq!(r3, Some(250_000_000));
        // A counter reset (restart) restarts the window.
        let (_p, r4) = nano_cores(Some(p2), 10, t0 + Duration::from_secs(5));
        assert_eq!(r4, None);
        // An overlapping scrape that read BEFORE the recorded point (a
        // smaller counter at an older instant) is not a reset: the point
        // and rate stay.
        let (p5, r5) = nano_cores(Some(p2), 1_200_000_000, t0 + Duration::from_secs(1));
        assert_eq!(r5, Some(250_000_000));
        assert_eq!((p5.at, p5.cum_ns), (p2.at, p2.cum_ns));
    }

    #[test]
    fn stale_scrape_neither_resets_nor_prunes_newer_rates() {
        let fx = fixture();
        let c = SummaryCollector::new(fx.paths.clone());
        let t0 = Instant::now();
        let _ = c
            .collect_at("n1", &fx.pods, &ctx(), 1_800_000_000, t0)
            .unwrap();
        write(&fx.paths.cgroup_root, "cpu.stat", "usage_usec 10000000\n");
        let s = c
            .collect_at(
                "n1",
                &fx.pods,
                &ctx(),
                1_800_000_002,
                t0 + Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(s.node.cpu.unwrap().usage_nano_cores, Some(500_000_000));
        // A scrape that started at t0+1s (older than the recorded t0+2s) with
        // an empty inventory finishes late: it reports the recorded rate and
        // keeps the newer pod / container points.
        write(&fx.paths.cgroup_root, "cpu.stat", "usage_usec 9500000\n");
        let late = c
            .collect_at(
                "n1",
                &[],
                &ctx(),
                1_800_000_001,
                t0 + Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(late.node.cpu.unwrap().usage_nano_cores, Some(500_000_000));
        assert_eq!(
            c.rates.lock().unwrap().len(),
            4,
            "node + pod + 2 containers"
        );
    }

    /// The volume listing checks the deadline while it scans, even when every
    /// entry is filtered out (no name ever reaches the per-volume loop).
    #[test]
    fn volume_listing_checks_the_deadline_while_filtering() {
        let td = tempfile::tempdir().unwrap();
        let vols = td.path().join("u1/volumes");
        for i in 0..(DEADLINE_CHECK_EVERY * 2) {
            write(&vols, &format!("not-a-dir-{i}"), "x");
        }
        let roots = Roots {
            proc: None,
            logs: None,
            pods: open_trusted_root(td.path()),
            layers: None,
            node_fs: None,
            image_fs: None,
            container_fs: None,
        };
        let pod = SummaryPod {
            namespace: "ns".into(),
            name: "p".into(),
            uid: "u1".into(),
            start_time: None,
            cgroup_rel_path: None,
            memory_limit: None,
            metered_volumes: Vec::new(),
            containers: Vec::new(),
        };
        let mut eph = Ephemeral {
            bytes: Some(0),
            inodes: Some(0),
        };
        assert_eq!(
            SummaryCollector::pod_volumes(&pod, &roots, 0, &ctx(), &mut eph).unwrap(),
            Vec::new()
        );
        let expired = CollectCtx::new(SummaryOptions::default(), Instant::now());
        assert_eq!(
            SummaryCollector::pod_volumes(&pod, &roots, 0, &expired, &mut eph),
            Err(SummaryError::DeadlineExceeded)
        );
    }

    /// Inside the rate window the baseline stays put but the observation
    /// advances: an older overlapping scrape (started before that
    /// observation) must not prune the keys, so the baseline survives.
    #[test]
    fn older_scrape_keeps_keys_observed_inside_the_window() {
        let fx = fixture();
        let c = SummaryCollector::new(fx.paths.clone());
        let t0 = Instant::now();
        let _ = c
            .collect_at("n1", &fx.pods, &ctx(), 1_800_000_000, t0)
            .unwrap();
        let _ = c
            .collect_at(
                "n1",
                &fx.pods,
                &ctx(),
                1_800_000_000,
                t0 + Duration::from_millis(500),
            )
            .unwrap();
        let _ = c
            .collect_at(
                "n1",
                &[],
                &ctx(),
                1_800_000_000,
                t0 + Duration::from_millis(300),
            )
            .unwrap();
        assert_eq!(c.rates.lock().unwrap().len(), 4, "pod history kept");
        // +0.4 core-seconds over the 2 s since the t0 baseline: 200 millicores.
        write(
            &fx.paths.cgroup_root.join("rk/pod-u1/ctr-a"),
            "cpu.stat",
            "usage_usec 2400000\n",
        );
        let s = c
            .collect_at(
                "n1",
                &fx.pods,
                &ctx(),
                1_800_000_002,
                t0 + Duration::from_secs(2),
            )
            .unwrap();
        let a = s.pods.first().unwrap().containers.first().unwrap();
        assert_eq!(a.cpu.unwrap().usage_nano_cores, Some(200_000_000));
    }

    #[test]
    fn bounded_du_counts_blocks_and_refuses_oversized_trees() {
        let td = tempfile::tempdir().unwrap();
        for i in 0..5 {
            write(&td.path().join("d"), &format!("f{i}"), &"z".repeat(8_192));
        }
        let du = bounded_du(td.path(), 100).unwrap();
        assert_eq!(du.inodes, 7, "root + d + 5 files");
        assert!(du.bytes >= 5 * 8_192, "{du:?}");
        assert_eq!(
            bounded_du(td.path(), 3),
            None,
            "truncated walks report nothing"
        );
        assert_eq!(bounded_du(&td.path().join("missing"), 100), None);
    }

    #[test]
    fn bounded_du_counts_hard_links_once() {
        let td = tempfile::tempdir().unwrap();
        write(td.path(), "f", &"h".repeat(64 * 1024));
        let single = bounded_du(td.path(), 100).unwrap();
        for i in 0..3 {
            std::fs::hard_link(td.path().join("f"), td.path().join(format!("l{i}"))).unwrap();
        }
        let linked = bounded_du(td.path(), 100).unwrap();
        assert_eq!(linked.inodes, single.inodes, "hard links are one inode");
        assert!(
            linked.bytes < single.bytes + 64 * 1024,
            "hard links counted once: {single:?} vs {linked:?}"
        );
    }

    /// Symlinks never lead a walk, a log directory or a volume out of its
    /// trusted root: a symlinked log / volume directory is not reported, a
    /// symlink inside a tree counts as itself, and a symlinked walk root is
    /// refused.
    #[test]
    fn symlinks_never_escape_the_trusted_roots() {
        let fx = fixture();
        let outside = fx.td.path().join("outside");
        write(&outside, "secret", &"s".repeat(256 * 1024));
        let outside_du = bounded_du(&outside, 100).unwrap();
        assert!(outside_du.bytes >= 256 * 1024);

        // A symlink inside a log directory is one small inode, not its target.
        let logs = fx.td.path().join("logs/ns_web_u1/a");
        std::os::unix::fs::symlink(&outside, logs.join("escape")).unwrap();
        let in_tree = bounded_du(&logs, 100).unwrap();
        assert_eq!(in_tree.inodes, 3, "dir + 0.log + the link itself");
        assert!(in_tree.bytes < outside_du.bytes, "{in_tree:?}");
        // A symlinked walk root is refused outright.
        let link_root = fx.td.path().join("link-root");
        std::os::unix::fs::symlink(&outside, &link_root).unwrap();
        assert_eq!(bounded_du(&link_root, 100), None);

        // Container `b`'s log directory and the pod's `evil` volume are
        // symlinks to `outside`; a symlinked `volumes` directory of a second
        // pod points there too.
        std::os::unix::fs::symlink(&outside, fx.td.path().join("logs/ns_web_u1/b")).unwrap();
        std::os::unix::fs::symlink(&outside, fx.td.path().join("kubelet/pods/u1/volumes/evil"))
            .unwrap();
        std::fs::create_dir_all(fx.td.path().join("kubelet/pods/u2")).unwrap();
        std::os::unix::fs::symlink(&outside, fx.td.path().join("kubelet/pods/u2/volumes")).unwrap();
        // A `..` uid never climbs out of the pods directory.
        let mut pods = fx.pods.clone();
        pods.push(SummaryPod {
            namespace: "ns".into(),
            name: "two".into(),
            uid: "u2".into(),
            start_time: None,
            cgroup_rel_path: None,
            memory_limit: None,
            metered_volumes: Vec::new(),
            containers: Vec::new(),
        });
        pods.push(SummaryPod {
            namespace: "ns".into(),
            name: "dots".into(),
            uid: "..".into(),
            start_time: None,
            cgroup_rel_path: None,
            memory_limit: None,
            metered_volumes: Vec::new(),
            containers: Vec::new(),
        });
        let c = SummaryCollector::new(fx.paths);
        let s = c
            .collect_at("n1", &pods, &ctx(), 1_800_000_000, Instant::now())
            .unwrap();
        let web = s.pods.iter().find(|p| p.pod_ref.name == "web").unwrap();
        let b = web.containers.get(1).unwrap();
        assert!(b.logs.is_none(), "symlinked log dir reported: {b:?}");
        assert_eq!(
            web.volume
                .iter()
                .map(|v| v.name.as_str())
                .collect::<Vec<_>>(),
            ["cache"],
            "symlinked volume reported"
        );
        let eph = web.ephemeral_storage.unwrap().used_bytes.unwrap();
        assert!(eph < outside_du.bytes, "outside bytes counted: {eph}");
        for other in ["two", "dots"] {
            let p = s.pods.iter().find(|p| p.pod_ref.name == other).unwrap();
            assert!(p.volume.is_empty(), "{other}: {:?}", p.volume);
        }
    }

    /// A pid listed in a container's `cgroup.procs` whose `/proc/<pid>/cgroup`
    /// no longer names that cgroup (exited, pid reused by another pod or the
    /// host) never supplies the pod network.
    #[test]
    fn pod_network_requires_the_process_in_the_pod_cgroup() {
        let fx = fixture();
        let c = SummaryCollector::new(fx.paths.clone());
        let pod_net = |c: &SummaryCollector| {
            let s = c
                .collect_at("n1", &fx.pods, &ctx(), 1_800_000_000, Instant::now())
                .unwrap();
            s.pods.first().unwrap().network.clone()
        };
        assert_eq!(pod_net(&c).unwrap().default.name, "eth0");
        // Reused by a process of another pod: rejected.
        write(
            &fx.paths.proc_root.join("4242"),
            "cgroup",
            "0::/rk/pod-u9/ctr-a\n",
        );
        assert!(pod_net(&c).is_none());
        // A sibling cgroup sharing the prefix is not "below" it.
        write(
            &fx.paths.proc_root.join("4242"),
            "cgroup",
            "0::/rk/pod-u1/ctr-ab\n",
        );
        assert!(pod_net(&c).is_none());
        // A host process: rejected.
        write(&fx.paths.proc_root.join("4242"), "cgroup", "0::/\n");
        assert!(pod_net(&c).is_none());
        // The next listed pid is in the container's cgroup (one level below):
        // accepted.
        write(&fx.paths.proc_root.join("4243/net"), "dev", NET_DEV);
        write(
            &fx.paths.proc_root.join("4243"),
            "cgroup",
            "0::/rk/pod-u1/ctr-a/sub\n",
        );
        assert_eq!(pod_net(&c).unwrap().default.name, "eth0");
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn collector_reads_node_pods_containers_and_rates() {
        let fx = fixture();
        let c = SummaryCollector::new(fx.paths.clone());
        let t0 = Instant::now();
        let s = c
            .collect_at("n1", &fx.pods, &ctx(), 1_800_000_000, t0)
            .unwrap();
        let node = &s.node;
        assert_eq!(node.node_name, "n1");
        assert_eq!(node.start_time, Some(1_700_000_000));
        let cpu = node.cpu.unwrap();
        assert_eq!(cpu.usage_core_nano_seconds, Some(9_000_000_000));
        assert_eq!(cpu.usage_nano_cores, None, "first collection has no rate");
        let mem = node.memory.unwrap();
        assert_eq!(mem.usage_bytes, Some(8000));
        assert_eq!(mem.working_set_bytes, Some(7000));
        assert_eq!(mem.rss_bytes, Some(3000));
        assert_eq!(
            (mem.page_faults, mem.major_page_faults),
            (Some(77), Some(7))
        );
        assert_eq!(mem.available_bytes, Some(16 * 1024 - 7000));
        let net = node.network.as_ref().unwrap();
        assert_eq!(net.default.name, "eth0");
        assert_eq!(
            net.interfaces
                .iter()
                .map(|i| i.name.as_str())
                .collect::<Vec<_>>(),
            ["eth0"],
            "lo and veth* are not node interfaces"
        );
        let fs = node.fs.unwrap();
        assert!(fs.capacity_bytes.unwrap() > 0 && fs.available_bytes.is_some());
        assert!(node.runtime.as_ref().unwrap().image_fs.is_some());
        let rl = node.rlimit.unwrap();
        assert_eq!(
            (rl.max_pid, rl.cur_proc),
            (Some(123_456), Some(456)),
            "maxpid = min(pid_max, threads-max)"
        );

        let pod = s.pods.first().unwrap();
        assert_eq!(pod.pod_ref.uid, "u1");
        assert_eq!(pod.start_time, Some(1_700_000_100));
        assert_eq!(
            pod.cpu.unwrap().usage_core_nano_seconds,
            Some(3_000_000_000)
        );
        let pm = pod.memory.unwrap();
        assert_eq!(
            (pm.usage_bytes, pm.working_set_bytes, pm.available_bytes),
            (Some(400), Some(350), None)
        );
        assert_eq!(pod.process_count, Some(2));
        assert_eq!(pod.network.as_ref().unwrap().default.name, "eth0");
        let a = pod.containers.first().unwrap();
        let am = a.memory.unwrap();
        assert_eq!(
            (am.working_set_bytes, am.available_bytes, am.rss_bytes),
            (Some(280), Some(720), Some(80))
        );
        let logs = a.logs.unwrap();
        assert!(logs.used_bytes.unwrap() >= 10_000, "{logs:?}");
        assert!(a.rootfs.unwrap().used_bytes.is_none());
        assert!(
            pod.containers.get(1).unwrap().logs.is_none(),
            "b has no log dir"
        );
        let vol = pod.volume.first().unwrap();
        assert_eq!(vol.name, "cache");
        assert!(vol.fs.used_bytes.unwrap() >= 5_000);
        let eph = pod.ephemeral_storage.unwrap();
        assert!(eph.used_bytes.unwrap() >= 15_000, "logs + volume: {eph:?}");

        // Two seconds later, 1 core-second more on the node: 500 millicores;
        // container a +0.2 s: 100 millicores.
        write(&fx.paths.cgroup_root, "cpu.stat", "usage_usec 10000000\n");
        write(
            &fx.paths.cgroup_root.join("rk/pod-u1/ctr-a"),
            "cpu.stat",
            "usage_usec 2200000\n",
        );
        let s = c
            .collect_at(
                "n1",
                &fx.pods,
                &ctx(),
                1_800_000_002,
                t0 + Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(s.node.cpu.unwrap().usage_nano_cores, Some(500_000_000));
        let a = s.pods.first().unwrap().containers.first().unwrap();
        assert_eq!(a.cpu.unwrap().usage_nano_cores, Some(100_000_000));
        // A pod that disappears drops its rate state.
        let s = c
            .collect_at(
                "n1",
                &[],
                &ctx(),
                1_800_000_004,
                t0 + Duration::from_secs(4),
            )
            .unwrap();
        assert!(s.pods.is_empty());
        assert_eq!(c.rates.lock().unwrap().len(), 1, "only the node remains");
    }

    /// `only_cpu_and_memory` does no filesystem walk, `statvfs`, network or
    /// process read at all (not merely omitting them from the JSON), and
    /// still computes rates.
    #[test]
    fn only_cpu_and_memory_skips_all_disk_and_network_work() {
        let fx = fixture();
        let c = SummaryCollector::new(fx.paths.clone());
        let full = ctx();
        let _ = c
            .collect_at("n1", &fx.pods, &full, 1_800_000_000, Instant::now())
            .unwrap();
        assert!(full.fs_entries_used() > 0, "a full collection walks");

        let only = ctx_with(ONLY);
        let s = c
            .collect_at(
                "n1",
                &fx.pods,
                &only,
                1_800_000_002,
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(only.fs_entries_used(), 0, "no directory entry visited");
        let n = &s.node;
        assert!(n.network.is_none() && n.fs.is_none() && n.runtime.is_none() && n.rlimit.is_none());
        assert!(
            n.cpu.unwrap().usage_nano_cores.is_some(),
            "rates still kept"
        );
        let p = s.pods.first().unwrap();
        assert!(p.network.is_none() && p.volume.is_empty() && p.ephemeral_storage.is_none());
        assert!(p.process_count.is_none());
        for ctr in &p.containers {
            assert!(ctr.logs.is_none() && ctr.rootfs.is_none(), "{ctr:?}");
            assert!(ctr.cpu.is_some() && ctr.memory.is_some());
        }
    }

    /// An expired deadline stops the collection (and the walk inside it)
    /// instead of finishing it.
    #[test]
    fn deadline_cancels_collection_and_walks() {
        let fx = fixture();
        let c = SummaryCollector::new(fx.paths.clone());
        let expired = CollectCtx::new(SummaryOptions::default(), Instant::now());
        assert_eq!(
            c.collect_at("n1", &fx.pods, &expired, 1_800_000_000, Instant::now()),
            Err(SummaryError::DeadlineExceeded)
        );
        // A walk checks the deadline up front and every DEADLINE_CHECK_EVERY
        // entries.
        let td = tempfile::tempdir().unwrap();
        for i in 0..(DEADLINE_CHECK_EVERY * 2) {
            write(td.path(), &format!("f{i}"), "x");
        }
        let fd = open_trusted_root(td.path()).unwrap();
        let live = ctx();
        assert!(du_fd(fd.as_fd(), 1_000, &live).unwrap().is_some());
        let expired = CollectCtx::new(SummaryOptions::default(), Instant::now());
        assert_eq!(
            du_fd(fd.as_fd(), 1_000, &expired),
            Err(SummaryError::DeadlineExceeded)
        );
    }

    /// A deadline that passes in the MIDDLE of a container loop (after the
    /// pod-level checks succeeded) stops the collection there: first in the
    /// raw CPU / memory loop, then in the per-container assembly loop.
    #[test]
    fn deadline_expiring_mid_container_loop_stops_collection() {
        let fx = fixture();
        let c = SummaryCollector::new(fx.paths.clone());
        // cpu+memory only (no walks): checks are start, pod, ctr a, ctr b
        // (raw loop), pod (assembly), ctr a, ctr b (assembly), end = 8.
        let run = |checks: usize| {
            let ctx = ctx_with(ONLY).expire_after_checks(checks);
            c.collect_at("n1", &fx.pods, &ctx, 1_800_000_000, Instant::now())
        };
        assert!(run(8).is_ok(), "8 checks complete the collection");
        // 3 checks: start + pod + ctr a pass, ctr b (raw loop) fails.
        assert_eq!(run(3), Err(SummaryError::DeadlineExceeded));
        // 6 checks: the raw loop and the pod assembly check pass, ctr b of the
        // assembly loop fails.
        assert_eq!(run(6), Err(SummaryError::DeadlineExceeded));
        for n in 0..8 {
            assert_eq!(run(n), Err(SummaryError::DeadlineExceeded), "{n} checks");
        }
    }

    /// Every walk of one request draws from one shared entry budget.
    #[test]
    fn request_budget_is_shared_across_walks() {
        let fx = fixture();
        let c = SummaryCollector::new(fx.paths.clone());
        let tight = CollectCtx::with_budget(
            SummaryOptions::default(),
            Instant::now() + Duration::from_secs(600),
            1,
        );
        let s = c
            .collect_at("n1", &fx.pods, &tight, 1_800_000_000, Instant::now())
            .unwrap();
        let p = s.pods.first().unwrap();
        let a = p.containers.first().unwrap();
        assert!(a.logs.unwrap().used_bytes.is_some(), "the first walk fits");
        assert!(p.volume.is_empty(), "the log walk spent the shared budget");
        assert_eq!(
            p.ephemeral_storage.unwrap().used_bytes,
            None,
            "an unlisted volume is never an undercount"
        );
        assert_eq!(tight.fs_entries_used(), 1);

        let empty = CollectCtx::with_budget(
            SummaryOptions::default(),
            Instant::now() + Duration::from_secs(600),
            0,
        );
        let s = c
            .collect_at("n1", &fx.pods, &empty, 1_800_000_000, Instant::now())
            .unwrap();
        let a = s.pods.first().unwrap().containers.first().unwrap();
        assert_eq!(a.logs.unwrap().used_bytes, None, "log walk out of budget");
        assert!(
            a.logs.unwrap().capacity_bytes.is_some(),
            "fstatvfs still reported"
        );
    }

    #[test]
    fn synthetic_usage_and_pod_sum_without_pod_cgroup() {
        let td = tempfile::tempdir().unwrap();
        let mut paths = HostPaths::new(td.path().join("none"));
        paths.proc_root = td.path().join("noproc");
        let c = SummaryCollector::new(paths);
        let mk = |cpu_ns| SummaryPod {
            namespace: "ns".into(),
            name: "fake".into(),
            uid: "u".into(),
            start_time: None,
            cgroup_rel_path: None,
            memory_limit: None,
            metered_volumes: Vec::new(),
            containers: vec![
                SummaryContainer {
                    name: "x".into(),
                    start_time: Some(10),
                    usage: ContainerUsage::Synthetic {
                        cpu_ns,
                        memory_bytes: 64,
                    },
                    runtime_id: None,
                },
                SummaryContainer {
                    name: "y".into(),
                    start_time: Some(10),
                    usage: ContainerUsage::Unknown,
                    runtime_id: None,
                },
            ],
        };
        let t0 = Instant::now();
        let s = c
            .collect_at("n", &[mk(1_000_000_000)], &ctx(), 100, t0)
            .unwrap();
        assert!(s.node.cpu.is_none() && s.node.memory.is_none());
        let p = s.pods.first().unwrap();
        assert_eq!(p.memory.unwrap().working_set_bytes, Some(64));
        assert!(p.containers.get(1).unwrap().cpu.is_none());
        let s = c
            .collect_at(
                "n",
                &[mk(1_250_000_000)],
                &ctx(),
                101,
                t0 + Duration::from_secs(1),
            )
            .unwrap();
        let p = s.pods.first().unwrap();
        assert_eq!(p.cpu.unwrap().usage_nano_cores, Some(250_000_000));
        assert!(p.ephemeral_storage.is_none() && p.network.is_none());
        let mut out = String::new();
        encode_summary(&s, SummaryOptions::default(), &mut out).unwrap();
        assert!(out.contains("\"startTime\":null"), "{out}");
    }

    /// The JSON field names the OTel `kubeletstats` receiver
    /// (`receiver/kubeletstatsreceiver/internal/kubelet`) and metrics-server
    /// read, in upstream `stats/v1alpha1` spelling.
    #[test]
    fn json_schema_parity_with_stats_v1alpha1() {
        let fx = fixture();
        let c = SummaryCollector::new(fx.paths.clone());
        let t0 = Instant::now();
        let _first = c
            .collect_at("n1", &fx.pods, &ctx(), 1_800_000_000, t0)
            .unwrap();
        let s = c
            .collect_at(
                "n1",
                &fx.pods,
                &ctx(),
                1_800_000_002,
                t0 + Duration::from_secs(2),
            )
            .unwrap();
        let mut out = String::new();
        encode_summary(&s, SummaryOptions::default(), &mut out).unwrap();
        assert!(out.starts_with("{\"node\":{\"nodeName\":\"n1\",\"startTime\":\"2023-11-14T22:13:20Z\",\"cpu\":{\"time\":\"2027-01-15T08:00:02Z\",\"usageNanoCores\":0,\"usageCoreNanoSeconds\":9000000000},"), "{out}");
        for needle in [
            "\"memory\":{\"time\":\"2027-01-15T08:00:02Z\",\"availableBytes\":9384,\"usageBytes\":8000,\"workingSetBytes\":7000,\"rssBytes\":3000,\"pageFaults\":77,\"majorPageFaults\":7}",
            "\"network\":{\"time\":\"2027-01-15T08:00:02Z\",\"name\":\"eth0\",\"rxBytes\":5000,\"rxErrors\":1,\"txBytes\":7000,\"txErrors\":2,\"interfaces\":[{\"name\":\"eth0\",\"rxBytes\":5000,\"rxErrors\":1,\"txBytes\":7000,\"txErrors\":2}]}",
            "\"fs\":{\"time\":\"2027-01-15T08:00:02Z\",\"availableBytes\":",
            "\"runtime\":{\"imageFs\":{\"time\":",
            "\"rlimit\":{\"time\":\"2027-01-15T08:00:02Z\",\"maxpid\":123456,\"curproc\":456}",
            "\"pods\":[{\"podRef\":{\"name\":\"web\",\"namespace\":\"ns\",\"uid\":\"u1\"},\"startTime\":\"2023-11-14T22:15:00Z\",\"containers\":[{\"name\":\"a\",\"startTime\":\"2023-11-14T22:15:01Z\",\"cpu\":{",
            "\"rootfs\":{\"time\":",
            "\"logs\":{\"time\":",
            "\"volume\":[{\"time\":",
            "\"name\":\"cache\"}]",
            "\"ephemeral-storage\":{\"time\":",
            "\"process_stats\":{\"process_count\":2}",
            "{\"name\":\"b\",\"startTime\":null,",
        ] {
            assert!(out.contains(needle), "missing {needle} in {out}");
        }
        assert!(out.ends_with("}]}"), "{out}");

        // only_cpu_and_memory: no network / fs / runtime / rlimit / volume /
        // ephemeral-storage / rootfs / logs.
        encode_summary(&s, ONLY, &mut out).unwrap();
        for gone in [
            "network",
            "\"fs\"",
            "runtime",
            "rlimit",
            "volume",
            "ephemeral",
            "rootfs",
            "logs",
            "process_stats",
        ] {
            assert!(!out.contains(gone), "{gone} in {out}");
        }
        assert!(out.contains("\"workingSetBytes\":7000"));
    }

    #[test]
    fn empty_summary_and_escaping() {
        let s = Summary {
            node: NodeStats {
                node_name: "a\"b<c>\u{1}".into(),
                ..NodeStats::default()
            },
            pods: Vec::new(),
        };
        let mut out = String::new();
        encode_summary(&s, SummaryOptions::default(), &mut out).unwrap();
        assert_eq!(
            out,
            "{\"node\":{\"nodeName\":\"a\\\"b\\u003cc\\u003e\\u0001\",\"startTime\":null},\"pods\":[]}"
        );
    }

    /// The encoder stops at its byte ceiling (and leaves no partial body).
    #[test]
    fn encoder_enforces_the_byte_ceiling() {
        let pod = |i: usize| PodStats {
            pod_ref: PodReference {
                name: format!("pod-{i}"),
                namespace: "ns".into(),
                uid: format!("uid-{i}"),
            },
            ..PodStats::default()
        };
        let s = Summary {
            node: NodeStats {
                node_name: "n".into(),
                ..NodeStats::default()
            },
            pods: (0..100).map(pod).collect(),
        };
        let mut out = String::new();
        encode_summary(&s, SummaryOptions::default(), &mut out).unwrap();
        let full = out.len();
        assert!(full > 1_000, "{full}");
        encode_summary_within(&s, SummaryOptions::default(), &mut out, full).unwrap();
        assert_eq!(out.len(), full, "exactly at the ceiling is fine");
        assert_eq!(
            encode_summary_within(&s, SummaryOptions::default(), &mut out, full - 1),
            Err(SummaryError::TooLarge)
        );
        assert!(out.is_empty(), "no partial body");
        assert_eq!(
            encode_summary_within(&s, SummaryOptions::default(), &mut out, 10),
            Err(SummaryError::TooLarge),
            "stops right after the node"
        );
        const { assert!(MAX_SUMMARY_BYTES >= 16 * 1024 * 1024) };
    }

    /// One oversized pod (a huge escaped name) never grows the buffer past
    /// the ceiling: the cap holds on every append, inside the string escaper
    /// too.
    #[test]
    fn encoder_ceiling_holds_inside_a_single_pod() {
        let huge = PodStats {
            pod_ref: PodReference {
                name: "<".repeat(200_000),
                namespace: "ns".into(),
                uid: "u".into(),
            },
            ..PodStats::default()
        };
        let mut sink = Capped {
            buf: String::new(),
            max: 4_096,
            over: false,
        };
        encode_pod(&mut sink, &huge, SummaryOptions::default());
        assert!(sink.over);
        assert!(sink.buf.len() <= 4_096, "{}", sink.buf.len());
        sink.push_str("more");
        assert!(sink.buf.len() <= 4_096, "nothing appended once over");

        let s = Summary {
            node: NodeStats {
                node_name: "n".into(),
                ..NodeStats::default()
            },
            pods: vec![huge],
        };
        let mut out = String::new();
        assert_eq!(
            encode_summary_within(&s, SummaryOptions::default(), &mut out, 100_000),
            Err(SummaryError::TooLarge)
        );
        assert!(out.is_empty());
        // 200 000 `<` escape to 1.2 MB: fits the real ceiling.
        encode_summary(&s, SummaryOptions::default(), &mut out).unwrap();
        assert!(out.len() > 1_200_000);
    }

    #[test]
    fn options_follow_upstream_handle_summary() {
        let q = |s: &str| Query::parse(s).unwrap();
        let opts = |s: &str| SummaryOptions::from_query(&q(s)).only_cpu_and_memory;
        assert!(opts("only_cpu_and_memory=true"));
        // Literal `true` only (upstream compares the string, no ParseBool).
        for off in ["1", "t", "T", "True", "TRUE", "nope"] {
            assert!(!opts(&format!("only_cpu_and_memory={off}")), "{off}");
        }
        assert!(!opts("only_cpu_and_memory=true&only_cpu_and_memory=true"));
        assert!(!opts(""));
        // A form-encoded POST body counts, merged with the query string.
        let with_form = |query: &str, form: &str| {
            SummaryOptions::from_query_and_form(&q(query), Some(&q(form))).only_cpu_and_memory
        };
        assert!(with_form("", "only_cpu_and_memory=true"));
        assert!(with_form("other=1", "only_cpu_and_memory=true"));
        assert!(!with_form("", "only_cpu_and_memory=1"));
        assert!(
            !with_form("only_cpu_and_memory=true", "only_cpu_and_memory=true"),
            "two values (body + query) are not exactly one"
        );
        assert!(!with_form(
            "only_cpu_and_memory=true",
            "only_cpu_and_memory=false"
        ));
    }

    #[test]
    fn from_snapshot_keeps_counters_and_start_times() {
        let snap = ResourceSnapshot {
            node_cpu_usage_seconds: Some(2.5),
            node_memory_working_set_bytes: Some(100),
            pods: vec![PodResourceStats {
                namespace: "ns".into(),
                pod: "p".into(),
                cpu_usage_seconds: Some(0.5),
                memory_working_set_bytes: Some(10),
            }],
            containers: vec![ContainerResourceStats {
                namespace: "ns".into(),
                pod: "p".into(),
                container: "c".into(),
                cpu_usage_seconds: None,
                memory_working_set_bytes: Some(10),
                start_time_seconds: 1_700_000_000.0,
            }],
            scrape_error: true,
        };
        let s = Summary::from_snapshot("n", &snap, 1_700_000_005);
        assert_eq!(
            s.node.cpu.unwrap().usage_core_nano_seconds,
            Some(2_500_000_000)
        );
        let p = s.pods.first().unwrap();
        assert_eq!(p.cpu.unwrap().usage_core_nano_seconds, Some(500_000_000));
        let c = p.containers.first().unwrap();
        assert_eq!(c.start_time, Some(1_700_000_000));
        assert!(c.cpu.is_none());
    }

    fn psi_fixture() -> Fixture {
        let f = fixture();
        let cpu_p = "some avg10=1.25 avg60=0.50 avg300=0.10 total=42000\n\
                     full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
        let mem_p = "some avg10=0.40 avg60=0.20 avg300=0.05 total=9001\n\
                     full avg10=0.30 avg60=0.15 avg300=0.02 total=7002\n";
        let io_p = "some avg10=2.50 avg60=1.00 avg300=0.25 total=55555\n\
                    full avg10=1.75 avg60=0.75 avg300=0.12 total=44444\n";
        // Node falls back to `/proc/pressure/*` when cgroup root lacks `*.pressure`.
        write(&f.paths.proc_root.join("pressure"), "cpu", cpu_p);
        write(&f.paths.proc_root.join("pressure"), "memory", mem_p);
        write(&f.paths.proc_root.join("pressure"), "io", io_p);
        // Pod and container `a` read cgroup v2 `*.pressure`.
        let pod_dir = f.paths.cgroup_root.join("rk/pod-u1");
        write(&pod_dir, "cpu.pressure", cpu_p);
        write(&pod_dir, "memory.pressure", mem_p);
        write(&pod_dir, "io.pressure", io_p);
        let ctr_a = pod_dir.join("ctr-a");
        write(&ctr_a, "cpu.pressure", cpu_p);
        write(&ctr_a, "memory.pressure", mem_p);
        write(&ctr_a, "io.pressure", io_p);
        f
    }

    #[test]
    fn collect_and_encode_psi_across_node_pod_and_container() {
        let f = psi_fixture();
        let col = SummaryCollector::new(f.paths.clone());
        let summary = col
            .collect_at("node-psi", &f.pods, &ctx(), 1_700_000_200, Instant::now())
            .unwrap();

        assert_eq!(
            summary.node.cpu.unwrap().psi.unwrap().some,
            PsiData {
                total: 42_000,
                avg10: 1.25,
                avg60: 0.5,
                avg300: 0.1,
            }
        );
        assert_eq!(summary.node.memory.unwrap().psi.unwrap().full.total, 7_002);
        let node_io = summary.node.io.unwrap();
        assert_eq!(node_io.time, 1_700_000_200);
        assert_eq!(node_io.psi.unwrap().some.avg10, 2.5);
        assert_eq!(node_io.psi.unwrap().full.total, 44_444);

        let pod = summary.pods.first().unwrap();
        assert_eq!(pod.cpu.unwrap().psi.unwrap().some.avg10, 1.25);
        assert_eq!(pod.memory.unwrap().psi.unwrap().full.total, 7_002);
        assert_eq!(pod.io.unwrap().psi.unwrap().some.total, 55_555);

        let a = pod.containers.iter().find(|c| c.name == "a").unwrap();
        let b = pod.containers.iter().find(|c| c.name == "b").unwrap();
        assert_eq!(a.cpu.unwrap().psi.unwrap().some.total, 42_000);
        assert_eq!(a.memory.unwrap().psi.unwrap().full.total, 7_002);
        assert_eq!(a.io.unwrap().psi.unwrap().full.avg10, 1.75);
        assert!(b.cpu.unwrap().psi.is_none());
        assert!(b.memory.unwrap().psi.is_none());
        assert!(b.io.is_none());

        let mut json_out = String::new();
        encode_summary(&summary, SummaryOptions::default(), &mut json_out).unwrap();
        assert!(
            json_out.contains(
                r#""psi":{"full":{"total":0,"avg10":0,"avg60":0,"avg300":0},"some":{"total":42000,"avg10":1.25,"avg60":0.5,"avg300":0.1}}"#
            ),
            "{json_out}"
        );
        assert!(
            json_out.contains(
                r#""io":{"time":"2023-11-14T22:16:40Z","psi":{"full":{"total":44444,"avg10":1.75,"avg60":0.75,"avg300":0.12},"some":{"total":55555,"avg10":2.5,"avg60":1,"avg300":0.25}}}"#
            ),
            "{json_out}"
        );
    }

    #[test]
    fn psi_respects_only_cpu_and_memory_and_skips_container_rollup() {
        let mut f = psi_fixture();
        let col = SummaryCollector::new(f.paths.clone());
        let t0 = Instant::now();

        let only_summary = col
            .collect_at("node-psi", &f.pods, &ctx_with(ONLY), 1_700_000_200, t0)
            .unwrap();
        assert_eq!(
            only_summary.node.cpu.unwrap().psi.unwrap().some.total,
            42_000
        );
        assert_eq!(
            only_summary
                .pods
                .first()
                .unwrap()
                .memory
                .unwrap()
                .psi
                .unwrap()
                .full
                .total,
            7_002
        );
        assert!(only_summary.node.io.is_none());
        assert!(only_summary.pods.first().unwrap().io.is_none());
        let mut json_out = String::new();
        encode_summary(&only_summary, ONLY, &mut json_out).unwrap();
        assert!(json_out.contains(r#""psi":{"full""#), "{json_out}");
        assert!(!json_out.contains(r#""io":{"#), "{json_out}");

        // When pod cgroup is unknown, container PSI is NOT summed to pod (upstream parity).
        f.pods.first_mut().unwrap().cgroup_rel_path = None;
        let s_no_cg = col
            .collect_at("node-psi", &f.pods, &ctx(), 1_700_000_200, t0)
            .unwrap();
        let pod_no_cg = s_no_cg.pods.first().unwrap();
        assert!(pod_no_cg.cpu.unwrap().psi.is_none());
        assert!(pod_no_cg.memory.unwrap().psi.is_none());
        assert!(pod_no_cg.io.is_none());
        assert!(
            pod_no_cg
                .containers
                .first()
                .unwrap()
                .cpu
                .unwrap()
                .psi
                .is_some()
        );
    }
}
