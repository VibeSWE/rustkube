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
//!   pods and containers at their leaves), `/proc/net/dev` (node; pods through
//!   `/proc/<pid>/net/dev` of a process in the pod), `statvfs` (node `fs`,
//!   `runtime.imageFs`, container `rootfs` / `logs`, volumes), bounded
//!   disk-usage walks (container logs, pod volumes), `/proc/stat` `btime`,
//!   `/proc/sys/kernel/pid_max` and `/proc/loadavg` (`rlimit`).
//!   `usageNanoCores` is the rate between two collections at least
//!   [`MIN_RATE_WINDOW`] apart (the first collection of a counter has none,
//!   like upstream's CRI stats provider); counter resets restart the window.
//! * Authorization is upstream's `nodes/stats` (see [`crate::auth`]).
//!
//! Every walk is bounded ([`MAX_DU_ENTRIES`], [`MAX_DU_DEPTH`], one
//! filesystem); a reading that cannot be taken is omitted, never guessed.

use core::fmt::Write as _;
use std::collections::BTreeMap;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::route::Query;
use crate::stats::{ResourceSnapshot, parse_kv_u64};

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
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    /// `node`.
    pub node: NodeStats,
    /// `pods` (always present, `[]` when empty).
    pub pods: Vec<PodStats>,
}

/// Upstream `NodeStats`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeStats {
    /// `nodeName`.
    pub node_name: String,
    /// `startTime` (Unix seconds; `null` when unknown).
    pub start_time: Option<i64>,
    /// `cpu`.
    pub cpu: Option<CpuStats>,
    /// `memory`.
    pub memory: Option<MemoryStats>,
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
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContainerStats {
    /// `name`.
    pub name: String,
    /// `startTime` (Unix seconds; `null` when unknown).
    pub start_time: Option<i64>,
    /// `cpu`.
    pub cpu: Option<CpuStats>,
    /// `memory`.
    pub memory: Option<MemoryStats>,
    /// `rootfs`.
    pub rootfs: Option<FsStats>,
    /// `logs`.
    pub logs: Option<FsStats>,
}

/// Upstream `CPUStats`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuStats {
    /// `time`.
    pub time: i64,
    /// `usageNanoCores`.
    pub usage_nano_cores: Option<u64>,
    /// `usageCoreNanoSeconds`.
    pub usage_core_nano_seconds: Option<u64>,
}

/// Upstream `MemoryStats`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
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
    /// Upstream parsing: a single `only_cpu_and_memory` value through
    /// `strconv.ParseBool`; anything unparseable (or repeated) is `false`.
    #[must_use]
    pub fn from_query(query: &Query) -> Self {
        let mut values = query.get_all("only_cpu_and_memory");
        let only = match (values.next(), values.next()) {
            (Some(v), None) => matches!(v, "1" | "t" | "T" | "true" | "True" | "TRUE"),
            _ => false,
        };
        Self {
            only_cpu_and_memory: only,
        }
    }
}

/// Source of `/stats/summary` (invoked on a blocking thread).
pub trait SummarySource: Send + Sync + 'static {
    /// A fresh summary of the node serving as `node_name`.
    fn summary(&self, node_name: &str) -> Summary;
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
// JSON encoding
// -----------------------------------------------------------------------------

/// `secs` (Unix) as RFC 3339 UTC seconds, `2006-01-02T15:04:05Z` (how
/// `metav1.Time` marshals).
pub fn write_rfc3339(out: &mut String, secs: i64) {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    // Howard Hinnant's `civil_from_days`.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let _w = write!(
        out,
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        sod / 3_600,
        sod % 3_600 / 60,
        sod % 60
    );
}

fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // Go's encoding/json escapes these for HTML safety; so do we.
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            c if u32::from(c) < 0x20 => {
                let _w = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// A JSON object being written: keys in call order, commas managed.
struct Obj<'a> {
    out: &'a mut String,
    first: bool,
}

impl<'a> Obj<'a> {
    fn open(out: &'a mut String) -> Self {
        out.push('{');
        Self { out, first: true }
    }

    fn key(&mut self, k: &str) -> &mut String {
        if !self.first {
            self.out.push(',');
        }
        self.first = false;
        self.out.push('"');
        self.out.push_str(k);
        self.out.push_str("\":");
        &mut *self.out
    }

    fn string(&mut self, k: &str, v: &str) {
        write_json_str(self.key(k), v);
    }

    fn time(&mut self, k: &str, v: Option<i64>) {
        let out = self.key(k);
        match v {
            Some(s) => {
                out.push('"');
                write_rfc3339(out, s);
                out.push('"');
            }
            None => out.push_str("null"),
        }
    }

    fn u64(&mut self, k: &str, v: Option<u64>) {
        if let Some(v) = v {
            let _w = write!(self.key(k), "{v}");
        }
    }

    fn close(self) {
        self.out.push('}');
    }
}

fn encode_cpu(o: &mut Obj<'_>, k: &str, cpu: Option<&CpuStats>) {
    let Some(c) = cpu else { return };
    let mut j = Obj::open(o.key(k));
    j.time("time", Some(c.time));
    j.u64("usageNanoCores", c.usage_nano_cores);
    j.u64("usageCoreNanoSeconds", c.usage_core_nano_seconds);
    j.close();
}

fn encode_memory(o: &mut Obj<'_>, k: &str, mem: Option<&MemoryStats>) {
    let Some(m) = mem else { return };
    let mut j = Obj::open(o.key(k));
    j.time("time", Some(m.time));
    j.u64("availableBytes", m.available_bytes);
    j.u64("usageBytes", m.usage_bytes);
    j.u64("workingSetBytes", m.working_set_bytes);
    j.u64("rssBytes", m.rss_bytes);
    j.u64("pageFaults", m.page_faults);
    j.u64("majorPageFaults", m.major_page_faults);
    j.close();
}

fn encode_fs_fields(j: &mut Obj<'_>, f: &FsStats) {
    j.time("time", Some(f.time));
    j.u64("availableBytes", f.available_bytes);
    j.u64("capacityBytes", f.capacity_bytes);
    j.u64("usedBytes", f.used_bytes);
    j.u64("inodesFree", f.inodes_free);
    j.u64("inodes", f.inodes);
    j.u64("inodesUsed", f.inodes_used);
}

fn encode_fs(o: &mut Obj<'_>, k: &str, fs: Option<&FsStats>) {
    let Some(f) = fs else { return };
    let mut j = Obj::open(o.key(k));
    encode_fs_fields(&mut j, f);
    j.close();
}

fn encode_iface_fields(j: &mut Obj<'_>, i: &InterfaceStats) {
    j.string("name", &i.name);
    j.u64("rxBytes", i.rx_bytes);
    j.u64("rxErrors", i.rx_errors);
    j.u64("txBytes", i.tx_bytes);
    j.u64("txErrors", i.tx_errors);
}

fn encode_network(o: &mut Obj<'_>, net: Option<&NetworkStats>) {
    let Some(n) = net else { return };
    let mut j = Obj::open(o.key("network"));
    j.time("time", Some(n.time));
    encode_iface_fields(&mut j, &n.default);
    if !n.interfaces.is_empty() {
        let out = j.key("interfaces");
        out.push('[');
        for (i, iface) in n.interfaces.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let mut e = Obj::open(out);
            encode_iface_fields(&mut e, iface);
            e.close();
        }
        out.push(']');
    }
    j.close();
}

fn encode_container(out: &mut String, c: &ContainerStats, opts: SummaryOptions) {
    let mut j = Obj::open(out);
    j.string("name", &c.name);
    j.time("startTime", c.start_time);
    encode_cpu(&mut j, "cpu", c.cpu.as_ref());
    encode_memory(&mut j, "memory", c.memory.as_ref());
    if !opts.only_cpu_and_memory {
        encode_fs(&mut j, "rootfs", c.rootfs.as_ref());
        encode_fs(&mut j, "logs", c.logs.as_ref());
    }
    j.close();
}

fn encode_pod(out: &mut String, p: &PodStats, opts: SummaryOptions) {
    let mut j = Obj::open(out);
    {
        let mut r = Obj::open(j.key("podRef"));
        r.string("name", &p.pod_ref.name);
        r.string("namespace", &p.pod_ref.namespace);
        r.string("uid", &p.pod_ref.uid);
        r.close();
    }
    j.time("startTime", p.start_time);
    {
        let out = j.key("containers");
        out.push('[');
        for (i, c) in p.containers.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            encode_container(out, c, opts);
        }
        out.push(']');
    }
    encode_cpu(&mut j, "cpu", p.cpu.as_ref());
    encode_memory(&mut j, "memory", p.memory.as_ref());
    if !opts.only_cpu_and_memory {
        encode_network(&mut j, p.network.as_ref());
        if !p.volume.is_empty() {
            let out = j.key("volume");
            out.push('[');
            for (i, v) in p.volume.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let mut e = Obj::open(out);
                encode_fs_fields(&mut e, &v.fs);
                e.string("name", &v.name);
                e.close();
            }
            out.push(']');
        }
        encode_fs(&mut j, "ephemeral-storage", p.ephemeral_storage.as_ref());
        if let Some(n) = p.process_count {
            let mut ps = Obj::open(j.key("process_stats"));
            ps.u64("process_count", Some(n));
            ps.close();
        }
    }
    j.close();
}

fn encode_node(out: &mut String, n: &NodeStats, opts: SummaryOptions) {
    let mut j = Obj::open(out);
    j.string("nodeName", &n.node_name);
    j.time("startTime", n.start_time);
    encode_cpu(&mut j, "cpu", n.cpu.as_ref());
    encode_memory(&mut j, "memory", n.memory.as_ref());
    if !opts.only_cpu_and_memory {
        encode_network(&mut j, n.network.as_ref());
        encode_fs(&mut j, "fs", n.fs.as_ref());
        if let Some(rt) = &n.runtime {
            let mut r = Obj::open(j.key("runtime"));
            encode_fs(&mut r, "imageFs", rt.image_fs.as_ref());
            r.close();
        }
        if let Some(rl) = &n.rlimit {
            let mut r = Obj::open(j.key("rlimit"));
            r.time("time", Some(rl.time));
            r.u64("maxpid", rl.max_pid);
            r.u64("curproc", rl.cur_proc);
            r.close();
        }
    }
    j.close();
}

/// Encode `summary` as upstream `stats/v1alpha1` JSON into `out` (cleared first).
pub fn encode_summary(summary: &Summary, opts: SummaryOptions, out: &mut String) {
    out.clear();
    let mut j = Obj::open(out);
    encode_node(j.key("node"), &summary.node, opts);
    let pods = j.key("pods");
    pods.push('[');
    for (i, p) in summary.pods.iter().enumerate() {
        if i > 0 {
            pods.push(',');
        }
        encode_pod(pods, p, opts);
    }
    pods.push(']');
    j.close();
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
    fn stats(&self, time: i64, capacity: Option<u64>) -> MemoryStats {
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
        }
    }
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Memory detail of a non-root cgroup v2 directory.
///
/// # Errors
/// Missing or malformed `memory.current` / `memory.stat` (`inactive_file`).
pub fn read_cgroup_memory_detail(dir: &Path) -> io::Result<MemoryDetail> {
    let usage = std::fs::read_to_string(dir.join("memory.current"))?
        .trim()
        .parse::<u64>()
        .map_err(|_e| invalid("invalid memory.current"))?;
    let stat = std::fs::read_to_string(dir.join("memory.stat"))?;
    let inactive =
        parse_kv_u64(&stat, "inactive_file").ok_or_else(|| invalid("memory.stat inactive_file"))?;
    let limit = std::fs::read_to_string(dir.join("memory.max"))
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
fn read_root_memory_detail(root: &Path, proc_root: &Path) -> io::Result<MemoryDetail> {
    let vmstat = || std::fs::read_to_string(proc_root.join("vmstat")).unwrap_or_default();
    match std::fs::read_to_string(root.join("memory.stat")) {
        Ok(stat) => {
            let f = |k: &str| parse_kv_u64(&stat, k).ok_or_else(|| invalid("root memory.stat"));
            let (anon, file, inactive) = (f("anon")?, f("file")?, f("inactive_file")?);
            let usage = anon.saturating_add(file);
            let (pg, pgmaj) = match (
                parse_kv_u64(&stat, "pgfault"),
                parse_kv_u64(&stat, "pgmajfault"),
            ) {
                (Some(a), Some(b)) => (Some(a), Some(b)),
                _ => {
                    let v = vmstat();
                    (parse_kv_u64(&v, "pgfault"), parse_kv_u64(&v, "pgmajfault"))
                }
            };
            Ok(MemoryDetail {
                usage,
                working_set: usage.saturating_sub(inactive),
                rss: Some(anon),
                page_faults: pg,
                major_page_faults: pgmaj,
                limit: None,
            })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mi = std::fs::read_to_string(proc_root.join("meminfo"))?;
            let g = |k: &str| meminfo_bytes(&mi, k).ok_or_else(|| invalid("/proc/meminfo"));
            let anon = g("AnonPages")?;
            let file = g("Buffers")?
                .saturating_add(g("Cached")?)
                .saturating_add(meminfo_bytes(&mi, "SwapCached").unwrap_or(0));
            let usage = anon.saturating_add(file);
            let v = vmstat();
            Ok(MemoryDetail {
                usage,
                working_set: usage.saturating_sub(g("Inactive(file)")?),
                rss: Some(anon),
                page_faults: parse_kv_u64(&v, "pgfault"),
                major_page_faults: parse_kv_u64(&v, "pgmajfault"),
                limit: None,
            })
        }
        Err(e) => Err(e),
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

/// [`NetworkStats`] of `ifaces` (sorted by name): the default interface is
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

/// `statvfs` of `path` as [`FsStats`] (filesystem-wide usage).
#[must_use]
pub fn statvfs_stats(path: &Path, time: i64) -> Option<FsStats> {
    let s = rustix::fs::statvfs(path).ok()?;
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

/// Disk usage of one tree: allocated bytes and inodes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskUsage {
    /// Allocated bytes (`st_blocks × 512`), like `du`.
    pub bytes: u64,
    /// Inodes (files, directories, links) in the tree.
    pub inodes: u64,
}

/// Disk usage of the tree at `root` without following symlinks or leaving its
/// filesystem; `None` when unreadable or larger than `max_entries` entries /
/// [`MAX_DU_DEPTH`] levels (never a silent undercount).
#[must_use]
pub fn bounded_du(root: &Path, max_entries: usize) -> Option<DiskUsage> {
    let meta = std::fs::symlink_metadata(root).ok()?;
    let dev = meta.dev();
    let mut usage = DiskUsage {
        bytes: meta.blocks().saturating_mul(512),
        inodes: 1,
    };
    if !meta.is_dir() {
        return Some(usage);
    }
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut seen = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        for entry in std::fs::read_dir(&dir).ok()? {
            let entry = entry.ok()?;
            seen += 1;
            if seen > max_entries {
                return None;
            }
            let m = entry.metadata().ok()?;
            if m.dev() != dev {
                // A mount below the tree: not this tree's usage.
                continue;
            }
            usage.bytes = usage.bytes.saturating_add(m.blocks().saturating_mul(512));
            usage.inodes = usage.inodes.saturating_add(1);
            if m.is_dir() {
                if depth + 1 > MAX_DU_DEPTH {
                    return None;
                }
                stack.push((entry.path(), depth + 1));
            }
        }
    }
    Some(usage)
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

fn read_cpu_ns(dir: &Path) -> Option<u64> {
    crate::stats::read_cgroup_v2_cpu(dir)
        .ok()
        .and_then(|usec| usec.checked_mul(1_000))
}

fn cgroup_pids(dir: &Path) -> Vec<u32> {
    std::fs::read_to_string(dir.join("cgroup.procs"))
        .map(|s| s.lines().filter_map(|l| l.trim().parse().ok()).collect())
        .unwrap_or_default()
}

// -----------------------------------------------------------------------------
// Collector
// -----------------------------------------------------------------------------

/// Where the collector reads the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPaths {
    /// cgroup v2 mount (`/sys/fs/cgroup`).
    pub cgroup_root: PathBuf,
    /// `procfs` mount (`/proc`).
    pub proc_root: PathBuf,
    /// Directory whose filesystem is the node `fs` (the kubelet root dir).
    pub node_fs: Option<PathBuf>,
    /// Directory whose filesystem is `runtime.imageFs` and container `rootfs`.
    pub image_fs: Option<PathBuf>,
}

impl HostPaths {
    /// Production paths: `/sys/fs/cgroup`, `/proc`, no filesystems.
    #[must_use]
    pub fn new(cgroup_root: impl Into<PathBuf>) -> Self {
        Self {
            cgroup_root: cgroup_root.into(),
            proc_root: PathBuf::from("/proc"),
            node_fs: None,
            image_fs: None,
        }
    }
}

/// How a container's CPU / memory usage is obtained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerUsage {
    /// Its cgroup v2 leaf, relative to [`HostPaths::cgroup_root`] (or absolute).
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
    /// Container name.
    pub name: String,
    /// Start time (Unix seconds).
    pub start_time: Option<i64>,
    /// Usage source.
    pub usage: ContainerUsage,
    /// Its CRI log directory (`<logs>/<ns>_<pod>_<uid>/<container>`).
    pub log_dir: Option<PathBuf>,
}

/// One pod of the node inventory handed to [`SummaryCollector::collect`].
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
    /// Running containers.
    pub containers: Vec<SummaryContainer>,
    /// Kubelet volume directories (`name`, path).
    pub volumes: Vec<(String, PathBuf)>,
}

#[derive(Debug, Clone, Copy)]
struct RatePoint {
    at: Instant,
    cum_ns: u64,
    rate: Option<u64>,
}

/// `(new point, usageNanoCores)` for a cumulative reading `cum_ns` at `now`
/// given the previous point.
fn nano_cores(prev: Option<RatePoint>, cum_ns: u64, now: Instant) -> (RatePoint, Option<u64>) {
    match prev {
        Some(p) if cum_ns >= p.cum_ns => {
            let dt = now.saturating_duration_since(p.at);
            if dt < MIN_RATE_WINDOW {
                return (p, p.rate);
            }
            let rate = u128::from(cum_ns - p.cum_ns) * 1_000_000_000 / dt.as_nanos().max(1);
            let rate = u64::try_from(rate).unwrap_or(u64::MAX);
            (
                RatePoint {
                    at: now,
                    cum_ns,
                    rate: Some(rate),
                },
                Some(rate),
            )
        }
        _ => (
            RatePoint {
                at: now,
                cum_ns,
                rate: None,
            },
            None,
        ),
    }
}

/// Raw (pre-rate) CPU + memory reading of one node / pod / container.
#[derive(Debug, Clone, Copy, Default)]
struct Raw {
    cpu_ns: Option<u64>,
    mem: Option<MemoryDetail>,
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

/// Live `/stats/summary` collector over cgroup v2, procfs and `statvfs`,
/// keeping the previous CPU readings for `usageNanoCores`.
#[derive(Debug)]
pub struct SummaryCollector {
    paths: HostPaths,
    rates: Mutex<BTreeMap<String, RatePoint>>,
}

impl SummaryCollector {
    /// A collector reading `paths`.
    #[must_use]
    pub fn new(paths: HostPaths) -> Self {
        Self {
            paths,
            rates: Mutex::new(BTreeMap::new()),
        }
    }

    fn abs(&self, rel: &Path) -> PathBuf {
        self.paths.cgroup_root.join(rel)
    }

    fn read_cgroup(&self, rel: &Path) -> Raw {
        let dir = self.abs(rel);
        Raw {
            cpu_ns: read_cpu_ns(&dir),
            mem: read_cgroup_memory_detail(&dir).ok(),
        }
    }

    fn proc_text(&self, rel: &str) -> Option<String> {
        std::fs::read_to_string(self.paths.proc_root.join(rel)).ok()
    }

    /// Collect the node and `pods` now.
    #[must_use]
    pub fn collect(&self, node_name: &str, pods: &[SummaryPod]) -> Summary {
        self.collect_at(node_name, pods, unix_now(), Instant::now())
    }

    /// Collect at an explicit wall-clock second and monotonic instant.
    #[must_use]
    pub fn collect_at(
        &self,
        node_name: &str,
        pods: &[SummaryPod],
        now: i64,
        mono: Instant,
    ) -> Summary {
        // 1. Raw readings, without holding the rate lock (file I/O).
        let node_raw = Raw {
            cpu_ns: read_cpu_ns(&self.paths.cgroup_root).or_else(|| {
                self.proc_text("stat")
                    .as_deref()
                    .and_then(proc_stat_busy_ns)
            }),
            mem: read_root_memory_detail(&self.paths.cgroup_root, &self.paths.proc_root).ok(),
        };
        let mut pod_raws: Vec<(Raw, Vec<Raw>)> = Vec::with_capacity(pods.len());
        for p in pods {
            let ctrs: Vec<Raw> = p
                .containers
                .iter()
                .map(|c| match &c.usage {
                    ContainerUsage::Cgroup(rel) => self.read_cgroup(rel),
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
                    },
                    ContainerUsage::Unknown => Raw::default(),
                })
                .collect();
            let mut pod = match &p.cgroup_rel_path {
                Some(rel) => self.read_cgroup(rel),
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

        // 2. Rates (brief lock; keys not seen this round are dropped).
        let mut rate_of: BTreeMap<String, Option<u64>> = BTreeMap::new();
        {
            let mut guard = self.rates.lock().unwrap_or_else(PoisonError::into_inner);
            let mut prev = core::mem::take(&mut *guard);
            let mut next = BTreeMap::new();
            let mut step = |key: String, cum: Option<u64>| {
                if let Some(cum) = cum {
                    let (point, rate) = nano_cores(prev.remove(&key), cum, mono);
                    next.insert(key.clone(), point);
                    rate_of.insert(key, rate);
                }
            };
            step(String::from("node"), node_raw.cpu_ns);
            for (p, (pod, ctrs)) in pods.iter().zip(&pod_raws) {
                step(
                    format!("pod/{}/{}/{}", p.namespace, p.name, p.uid),
                    pod.cpu_ns,
                );
                for (c, raw) in p.containers.iter().zip(ctrs) {
                    step(
                        format!("ctr/{}/{}/{}/{}", p.namespace, p.name, p.uid, c.name),
                        raw.cpu_ns,
                    );
                }
            }
            *guard = next;
        }
        let cpu = |key: &str, raw: &Raw| {
            raw.cpu_ns.map(|ns| CpuStats {
                time: now,
                usage_nano_cores: rate_of.get(key).copied().flatten(),
                usage_core_nano_seconds: Some(ns),
            })
        };

        // 3. Assemble.
        let node_fs = self
            .paths
            .node_fs
            .as_deref()
            .and_then(|p| statvfs_stats(p, now));
        let image_fs = self
            .paths
            .image_fs
            .as_deref()
            .and_then(|p| statvfs_stats(p, now));
        let capacity = self
            .proc_text("meminfo")
            .as_deref()
            .and_then(|m| meminfo_bytes(m, "MemTotal"));
        let node = NodeStats {
            node_name: node_name.to_owned(),
            start_time: self.proc_text("stat").as_deref().and_then(proc_stat_btime),
            cpu: cpu("node", &node_raw),
            memory: node_raw.mem.map(|m| m.stats(now, capacity)),
            network: self.proc_text("net/dev").and_then(|t| {
                let ifaces = parse_net_dev(&t)
                    .into_iter()
                    .filter(|i| {
                        !IGNORED_NODE_INTERFACE_PREFIXES
                            .iter()
                            .any(|p| i.name.starts_with(p))
                    })
                    .collect();
                network_stats(ifaces, now)
            }),
            fs: node_fs,
            runtime: image_fs.map(|f| RuntimeStats { image_fs: Some(f) }),
            rlimit: Some(RlimitStats {
                time: now,
                max_pid: self
                    .proc_text("sys/kernel/pid_max")
                    .and_then(|s| s.trim().parse().ok()),
                cur_proc: self
                    .proc_text("loadavg")
                    .as_deref()
                    .and_then(loadavg_total_tasks),
            }),
        };

        let mut out: Vec<PodStats> = pods
            .iter()
            .zip(&pod_raws)
            .map(|(p, (pod, ctrs))| self.pod_stats(p, pod, ctrs, now, node_fs, image_fs, &cpu))
            .collect();
        out.sort_by(|a, b| {
            (&a.pod_ref.namespace, &a.pod_ref.name).cmp(&(&b.pod_ref.namespace, &b.pod_ref.name))
        });
        Summary { node, pods: out }
    }

    #[allow(clippy::too_many_arguments)]
    fn pod_stats(
        &self,
        p: &SummaryPod,
        pod: &Raw,
        ctrs: &[Raw],
        now: i64,
        node_fs: Option<FsStats>,
        image_fs: Option<FsStats>,
        cpu: &dyn Fn(&str, &Raw) -> Option<CpuStats>,
    ) -> PodStats {
        let pod_key = format!("pod/{}/{}/{}", p.namespace, p.name, p.uid);
        let mut ephemeral_used = Some(0u64);
        let mut ephemeral_inodes = Some(0u64);
        let mut add_used = |du: Option<DiskUsage>| match du {
            Some(d) => {
                ephemeral_used = ephemeral_used.map(|u| u.saturating_add(d.bytes));
                ephemeral_inodes = ephemeral_inodes.map(|u| u.saturating_add(d.inodes));
            }
            None => {
                ephemeral_used = None;
                ephemeral_inodes = None;
            }
        };
        let mut pids = 0u64;
        let mut netns_pid: Option<u32> = None;
        let mut containers = Vec::with_capacity(p.containers.len());
        for (c, raw) in p.containers.iter().zip(ctrs) {
            if let ContainerUsage::Cgroup(rel) = &c.usage {
                let ps = cgroup_pids(&self.abs(rel));
                pids = pids.saturating_add(u64::try_from(ps.len()).unwrap_or(u64::MAX));
                netns_pid = netns_pid.or_else(|| ps.first().copied());
            }
            let logs = c.log_dir.as_deref().and_then(|dir| {
                let du = bounded_du(dir, MAX_DU_ENTRIES);
                add_used(du);
                let base = statvfs_stats(dir, now).or(node_fs)?;
                Some(FsStats {
                    used_bytes: du.map(|d| d.bytes),
                    inodes_used: du.map(|d| d.inodes),
                    ..base
                })
            });
            let key = format!("ctr/{}/{}/{}/{}", p.namespace, p.name, p.uid, c.name);
            containers.push(ContainerStats {
                name: c.name.clone(),
                start_time: c.start_time,
                cpu: cpu(&key, raw),
                memory: raw.mem.map(|m| m.stats(now, None)),
                // The writable layer's own usage is not metered: capacity /
                // availability / inodes of the image filesystem only.
                rootfs: image_fs.map(|f| FsStats {
                    used_bytes: None,
                    inodes_used: None,
                    ..f
                }),
                logs,
            });
        }
        let mut volume = Vec::with_capacity(p.volumes.len());
        for (name, dir) in &p.volumes {
            let Some(fs) = statvfs_stats(dir, now) else {
                continue;
            };
            let parent_dev = dir
                .parent()
                .and_then(|d| std::fs::metadata(d).ok())
                .map(|m| m.dev());
            let own_dev = std::fs::metadata(dir).ok().map(|m| m.dev());
            let (used, inodes_used) = if own_dev.is_some() && own_dev != parent_dev {
                // Its own mount (tmpfs, a PV): filesystem-wide usage.
                (fs.used_bytes, fs.inodes_used)
            } else {
                let du = bounded_du(dir, MAX_DU_ENTRIES);
                add_used(du);
                (du.map(|d| d.bytes), du.map(|d| d.inodes))
            };
            volume.push(VolumeStats {
                name: name.clone(),
                fs: FsStats {
                    used_bytes: used,
                    inodes_used,
                    ..fs
                },
            });
        }
        let network = netns_pid.and_then(|pid| {
            let text = self.proc_text(&format!("{pid}/net/dev"))?;
            let ifaces = parse_net_dev(&text)
                .into_iter()
                .filter(|i| i.name != "lo")
                .collect();
            network_stats(ifaces, now)
        });
        PodStats {
            pod_ref: PodReference {
                name: p.name.clone(),
                namespace: p.namespace.clone(),
                uid: p.uid.clone(),
            },
            start_time: p.start_time,
            containers,
            cpu: cpu(&pod_key, pod),
            memory: pod.mem.map(|m| m.stats(now, None)),
            network,
            volume,
            ephemeral_storage: node_fs.map(|f| FsStats {
                used_bytes: ephemeral_used,
                inodes_used: ephemeral_inodes,
                ..f
            }),
            process_count: (pids > 0).then_some(pids),
        }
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
    fn summary(&self, node_name: &str) -> Summary {
        self.collector.collect(node_name, &self.pods)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats::{ContainerResourceStats, PodResourceStats};

    fn write(dir: &Path, file: &str, body: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(file), body).unwrap();
    }

    fn cgroup(dir: &Path, usec: u64, cur: u64, stat: &str, max: &str) {
        write(dir, "cpu.stat", &format!("usage_usec {usec}\n"));
        write(dir, "memory.current", &format!("{cur}\n"));
        write(dir, "memory.stat", stat);
        write(dir, "memory.max", max);
    }

    const NET_DEV: &str = "Inter-|   Receive                                                |  Transmit\n \
         face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    \
         lo:     100       1    0    0    0     0          0         0      100       1    0    0    0     0       0          0\n  \
         eth0:    5000      50    1    0    0     0          0         0     7000      70    2    0    0     0       0          0\n\
         vethab12:  999     9    0    0    0     0          0         0      999       9    0    0    0     0       0          0\n";

    /// A fixture host: cgroup root + one pod (two containers, one with a
    /// limit), procfs texts, a log dir and a volume.
    struct Fixture {
        _td: tempfile::TempDir,
        paths: HostPaths,
        pods: Vec<SummaryPod>,
    }

    fn fixture() -> Fixture {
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
        write(&proc_root.join("sys/kernel"), "pid_max", "4194304\n");
        write(&proc_root, "loadavg", "0.10 0.20 0.30 3/456 789\n");
        let logs = td.path().join("logs/ns_web_u1/a");
        write(&logs, "0.log", &"x".repeat(10_000));
        let vol = td.path().join("kubelet/pods/u1/volumes/cache");
        write(&vol, "data", &"y".repeat(5_000));
        let paths = HostPaths {
            cgroup_root: root,
            proc_root,
            node_fs: Some(td.path().join("kubelet")),
            image_fs: Some(td.path().to_path_buf()),
        };
        let pods = vec![SummaryPod {
            namespace: "ns".into(),
            name: "web".into(),
            uid: "u1".into(),
            start_time: Some(1_700_000_100),
            cgroup_rel_path: Some(PathBuf::from("rk/pod-u1")),
            containers: vec![
                SummaryContainer {
                    name: "a".into(),
                    start_time: Some(1_700_000_101),
                    usage: ContainerUsage::Cgroup(PathBuf::from("rk/pod-u1/ctr-a")),
                    log_dir: Some(logs),
                },
                SummaryContainer {
                    name: "b".into(),
                    start_time: None,
                    usage: ContainerUsage::Cgroup(PathBuf::from("rk/pod-u1/ctr-b")),
                    log_dir: None,
                },
            ],
            volumes: vec![("cache".into(), vol)],
        }];
        Fixture {
            _td: td,
            paths,
            pods,
        }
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
    }

    #[test]
    fn rate_window_and_counter_reset() {
        let t0 = Instant::now();
        let (p0, r0) = nano_cores(None, 1_000_000_000, t0);
        assert_eq!(r0, None, "no rate on a first reading");
        // 0.5 s later: below the window, no rate yet and the point is kept.
        let (p1, r1) = nano_cores(Some(p0), 1_100_000_000, t0 + Duration::from_millis(500));
        assert_eq!((r1, p1.cum_ns), (None, 1_000_000_000));
        // 2 s after t0, 0.5 core-seconds more: 250 millicores.
        let (p2, r2) = nano_cores(Some(p1), 1_500_000_000, t0 + Duration::from_secs(2));
        assert_eq!(r2, Some(250_000_000));
        // Below the window again: the last rate is repeated.
        let (_p, r3) = nano_cores(Some(p2), 1_500_000_001, t0 + Duration::from_millis(2_100));
        assert_eq!(r3, Some(250_000_000));
        // A counter reset (restart) restarts the window.
        let (_p, r4) = nano_cores(Some(p2), 10, t0 + Duration::from_secs(5));
        assert_eq!(r4, None);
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
    fn collector_reads_node_pods_containers_and_rates() {
        let fx = fixture();
        let c = SummaryCollector::new(fx.paths.clone());
        let t0 = Instant::now();
        let s = c.collect_at("n1", &fx.pods, 1_800_000_000, t0);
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
        assert_eq!((rl.max_pid, rl.cur_proc), (Some(4_194_304), Some(456)));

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
        let s = c.collect_at("n1", &fx.pods, 1_800_000_002, t0 + Duration::from_secs(2));
        assert_eq!(s.node.cpu.unwrap().usage_nano_cores, Some(500_000_000));
        let a = s.pods.first().unwrap().containers.first().unwrap();
        assert_eq!(a.cpu.unwrap().usage_nano_cores, Some(100_000_000));
        // A pod that disappears drops its rate state.
        let s = c.collect_at("n1", &[], 1_800_000_004, t0 + Duration::from_secs(4));
        assert!(s.pods.is_empty());
        assert_eq!(c.rates.lock().unwrap().len(), 1, "only the node remains");
    }

    #[test]
    fn synthetic_usage_and_pod_sum_without_pod_cgroup() {
        let td = tempfile::tempdir().unwrap();
        let c = SummaryCollector::new(HostPaths {
            cgroup_root: td.path().join("none"),
            proc_root: td.path().join("noproc"),
            node_fs: None,
            image_fs: None,
        });
        let mk = |cpu_ns| SummaryPod {
            namespace: "ns".into(),
            name: "fake".into(),
            uid: "u".into(),
            start_time: None,
            cgroup_rel_path: None,
            containers: vec![
                SummaryContainer {
                    name: "x".into(),
                    start_time: Some(10),
                    usage: ContainerUsage::Synthetic {
                        cpu_ns,
                        memory_bytes: 64,
                    },
                    log_dir: None,
                },
                SummaryContainer {
                    name: "y".into(),
                    start_time: Some(10),
                    usage: ContainerUsage::Unknown,
                    log_dir: None,
                },
            ],
            volumes: Vec::new(),
        };
        let t0 = Instant::now();
        let s = c.collect_at("n", &[mk(1_000_000_000)], 100, t0);
        assert!(s.node.cpu.is_none() && s.node.memory.is_none());
        let p = s.pods.first().unwrap();
        assert_eq!(p.memory.unwrap().working_set_bytes, Some(64));
        assert!(p.containers.get(1).unwrap().cpu.is_none());
        let s = c.collect_at("n", &[mk(1_250_000_000)], 101, t0 + Duration::from_secs(1));
        let p = s.pods.first().unwrap();
        assert_eq!(p.cpu.unwrap().usage_nano_cores, Some(250_000_000));
        assert!(p.ephemeral_storage.is_none() && p.network.is_none());
        let mut out = String::new();
        encode_summary(&s, SummaryOptions::default(), &mut out);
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
        let _first = c.collect_at("n1", &fx.pods, 1_800_000_000, t0);
        let s = c.collect_at("n1", &fx.pods, 1_800_000_002, t0 + Duration::from_secs(2));
        let mut out = String::new();
        encode_summary(&s, SummaryOptions::default(), &mut out);
        assert!(out.starts_with("{\"node\":{\"nodeName\":\"n1\",\"startTime\":\"2023-11-14T22:13:20Z\",\"cpu\":{\"time\":\"2027-01-15T08:00:02Z\",\"usageNanoCores\":0,\"usageCoreNanoSeconds\":9000000000},"), "{out}");
        for needle in [
            "\"memory\":{\"time\":\"2027-01-15T08:00:02Z\",\"availableBytes\":9384,\"usageBytes\":8000,\"workingSetBytes\":7000,\"rssBytes\":3000,\"pageFaults\":77,\"majorPageFaults\":7}",
            "\"network\":{\"time\":\"2027-01-15T08:00:02Z\",\"name\":\"eth0\",\"rxBytes\":5000,\"rxErrors\":1,\"txBytes\":7000,\"txErrors\":2,\"interfaces\":[{\"name\":\"eth0\",\"rxBytes\":5000,\"rxErrors\":1,\"txBytes\":7000,\"txErrors\":2}]}",
            "\"fs\":{\"time\":\"2027-01-15T08:00:02Z\",\"availableBytes\":",
            "\"runtime\":{\"imageFs\":{\"time\":",
            "\"rlimit\":{\"time\":\"2027-01-15T08:00:02Z\",\"maxpid\":4194304,\"curproc\":456}",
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
        encode_summary(
            &s,
            SummaryOptions {
                only_cpu_and_memory: true,
            },
            &mut out,
        );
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
        encode_summary(&s, SummaryOptions::default(), &mut out);
        assert_eq!(
            out,
            "{\"node\":{\"nodeName\":\"a\\\"b\\u003cc\\u003e\\u0001\",\"startTime\":null},\"pods\":[]}"
        );
    }

    #[test]
    fn options_follow_upstream_parse_bool() {
        let opts = |q: &str| SummaryOptions::from_query(&Query::parse(q).unwrap());
        assert!(opts("only_cpu_and_memory=true").only_cpu_and_memory);
        assert!(opts("only_cpu_and_memory=1").only_cpu_and_memory);
        assert!(!opts("only_cpu_and_memory=nope").only_cpu_and_memory);
        assert!(!opts("only_cpu_and_memory=true&only_cpu_and_memory=true").only_cpu_and_memory);
        assert!(!opts("").only_cpu_and_memory);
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
}
