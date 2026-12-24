//! `rustkube scheduler`: `rk-scheduler` as a **secondary scheduler** of an
//! existing cluster (e.g. K3s) plus a read-only **shadow mode**
//! (build-graph node `dogfood-scheduler-on-k3s`).
//!
//! ```text
//! rustkube scheduler --kubeconfig PATH [--context NAME] [--scheduler-name rustkube]
//!                    [--shadow-default-scheduler] [--shadow-only] [--report PATH] …
//! ```
//!
//! * **Secondary profile**: pods with `spec.schedulerName: <--scheduler-name>`
//!   (default `rustkube`) are scheduled and bound. The only writes ever made
//!   are `pods/binding`, `core/v1` `Events` and the `pods/status`
//!   `PodScheduled=False` patch — all for those opted-in pods.
//!   `--scheduler-name default-scheduler` is refused so the process can
//!   never compete with the cluster's own kube-scheduler.
//! * **Shadow mode** (`--shadow-default-scheduler`,
//!   `--shadow-scheduler-name NAME`): pending pods of those profiles are
//!   evaluated against the scheduler's snapshot WITHOUT being assumed,
//!   bound, patched or reported (see [`rk_scheduler::shadow`]); every pick is
//!   re-checked by the independent feasibility oracle
//!   ([`rk_scheduler::node_admits`]) and later compared with the binding the
//!   shadowed scheduler actually made. `--shadow-only` disables the
//!   secondary profile entirely: the process is then strictly read-only
//!   (`get` / `list` / `watch` only).
//! * **Volumes** (`--volume-binding on|decline`, default `on`): `on` runs
//!   the real `VolumeBinding` / `NodeVolumeLimits` plugins (watching PVCs,
//!   PVs, StorageClasses, CSINodes, CSIDrivers, CSIStorageCapacities and
//!   VolumeAttachments), so neither a binding nor a shadow pick can violate
//!   a PV's node affinity (e.g. a local PV pinned to one node). `decline`
//!   is for API servers that do not serve `storage.k8s.io`: every pod that
//!   references a claim is refused (own pods: `Unschedulable`, never bound;
//!   shadowed pods: verdict `declined`). Claims are never ignored.
//!
//! # Output
//!
//! * stderr: one JSON object per line for `started`, `synced`, each shadow
//!   decision / comparison, each own-pod outcome (`--quiet` keeps only
//!   `started` / `synced` / errors).
//! * `--report PATH`: the JSON report, atomically rewritten every
//!   `--report-interval-secs` (`"phase":"running"`) and once at exit
//!   (`"phase":"final"`).
//! * stdout: the final report as exactly one JSON line.
//!
//! The report carries the scheduler counters ([`RunStats`], including the
//! event-loop `wakeups`), the shadow counters with `feasiblePpm`, and the
//! process RSS (`VmRSS` / `VmHWM`), thread count and context switches summed
//! over every thread (`/proc/self/task/*/status`) — the OS-level wakeups.
//!
//! # Exit codes
//!
//! `0` clean stop (SIGTERM / SIGINT / `--duration-secs`) with every shadow
//! pick feasible; `1` runtime failure (kubeconfig, client, informers);
//! `2` usage error; [`EXIT_INFEASIBLE`] (`6`) at least one shadow pick was
//! rejected by the oracle (unless `--no-fail-on-infeasible`). The report's
//! `ok` is `true` exactly when the exit code is `0`, and `exitCode` repeats
//! it.

use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rk_client_remote::{RemoteClient, RemoteClientConfig};
use rk_informer::ShutdownController;
use rk_scheduler::{
    DEFAULT_SCHEDULER_NAME, RunStats, Scheduler, SchedulerEvent, SchedulerOptions,
    ShadowComparison, ShadowDecision, ShadowNodeState, ShadowOptions,
};
use tokio::sync::{mpsc, watch};

use crate::json;

/// Usage of `rustkube scheduler`.
pub const USAGE: &str = "\
usage: rustkube scheduler (--kubeconfig <PATH> [--context <NAME>] | --in-cluster) [OPTIONS]

Runs rk-scheduler against an existing cluster as a secondary scheduler and/or
a read-only shadow of another scheduler (dogfood-scheduler-on-k3s).

options:
  --kubeconfig <PATH>             kubeconfig of the target cluster
  --context <NAME>                kubeconfig context (default: current-context)
  --in-cluster                    use the pod's ServiceAccount instead of a kubeconfig
  --scheduler-name <NAME>         profile scheduled and bound (default: rustkube);
                                  `default-scheduler` is refused
  --shadow-default-scheduler      shadow pods of `default-scheduler` (read-only)
  --shadow-scheduler-name <NAME>  shadow pods of NAME as well (repeatable)
  --shadow-only                   never schedule: strictly read-only shadow mode
  --report <PATH>                 write the JSON report here (atomic, periodic)
  --report-interval-secs <N>      periodic report interval (default: 10)
  --duration-secs <N>             stop cleanly after N seconds (default: until signal)
  --no-default-spread             skip system-default topology spread (and its
                                  services/replicasets/... watches)
  --volume-binding <on|decline>   on (default): VolumeBinding plugin over PVCs, PVs
                                  and storage.k8s.io; decline: refuse every pod with
                                  volume claims (servers without storage.k8s.io)
  --no-fail-on-infeasible         exit 0 even if a shadow pick was infeasible
  --quiet                         do not log per-pod decisions on stderr
  -h, --help                      show this help

exit codes: 0 ok, 1 runtime failure, 2 usage, 6 infeasible shadow decision
";

/// Exit code when at least one shadow decision was infeasible.
pub const EXIT_INFEASIBLE: u8 = 6;
/// Exit code of a runtime failure.
pub const EXIT_RUNTIME: u8 = 1;
/// Default `--scheduler-name`.
pub const DEFAULT_PROFILE: &str = "rustkube";
/// Default `--report-interval-secs`.
pub const DEFAULT_REPORT_INTERVAL: Duration = Duration::from_secs(10);
/// Recent shadow decisions kept for the report.
const MAX_SAMPLES: usize = 32;
/// Infeasible shadow decisions kept for the report.
const MAX_VIOLATIONS: usize = 64;
/// Own-pod bindings kept for the report.
const MAX_BOUND: usize = 256;
/// Observer channel capacity (events beyond it are dropped and counted).
const EVENT_CAPACITY: usize = 8192;
/// Tokio worker threads.
const WORKER_THREADS: usize = 2;
/// Cap of Tokio's blocking pool (only DNS / file reads use it).
const BLOCKING_THREADS: usize = 4;

/// Parsed `rustkube scheduler` configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedulerCliConfig {
    /// `--kubeconfig` (`None` with `--in-cluster`).
    pub kubeconfig: Option<PathBuf>,
    /// `--context`.
    pub context: Option<String>,
    /// `--in-cluster`.
    pub in_cluster: bool,
    /// `--scheduler-name`.
    pub scheduler_name: String,
    /// Shadowed profiles (deduplicated, in flag order).
    pub shadow_names: Vec<String>,
    /// `--shadow-only`.
    pub shadow_only: bool,
    /// `--report`.
    pub report: Option<PathBuf>,
    /// `--report-interval-secs`.
    pub report_interval: Duration,
    /// `--duration-secs`.
    pub duration: Option<Duration>,
    /// `false` with `--no-default-spread`.
    pub default_spread: bool,
    /// `--volume-binding on` (default `true`); `false` = `decline`.
    pub volume_binding: bool,
    /// `false` with `--no-fail-on-infeasible`.
    pub fail_on_infeasible: bool,
    /// `--quiet`.
    pub quiet: bool,
}

impl SchedulerCliConfig {
    /// `shadow-only`, `secondary+shadow` or `secondary`.
    #[must_use]
    pub fn mode(&self) -> &'static str {
        match (self.shadow_only, self.shadow_names.is_empty()) {
            (true, _) => "shadow-only",
            (false, false) => "secondary+shadow",
            (false, true) => "secondary",
        }
    }

    /// The `rk-scheduler` options this configuration runs with.
    #[must_use]
    pub fn scheduler_options(&self) -> SchedulerOptions {
        SchedulerOptions {
            scheduler_name: self.scheduler_name.clone(),
            default_spread: self.default_spread,
            volume_binding: self
                .volume_binding
                .then(rk_scheduler::VolumeBindingOptions::default),
            decline_volume_claims: !self.volume_binding,
            shadow: (!self.shadow_names.is_empty()).then(|| ShadowOptions {
                scheduler_names: self.shadow_names.clone(),
                shadow_only: self.shadow_only,
            }),
            ..SchedulerOptions::default()
        }
    }
}

/// Parsed command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchedulerCommand {
    /// `--help`.
    Help,
    /// Run.
    Run(Box<SchedulerCliConfig>),
}

/// `true` for a DNS-1123 subdomain-ish profile name (what kube-scheduler
/// accepts for `schedulerName`).
fn valid_profile(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && !name.starts_with(['-', '.'])
        && !name.ends_with(['-', '.'])
}

fn parse_secs(flag: &str, v: &str, min: u64) -> Result<Duration, String> {
    match v.parse::<u64>() {
        Ok(n) if n >= min && n <= 31 * 24 * 3600 => Ok(Duration::from_secs(n)),
        _ => Err(format!(
            "{flag} must be an integer number of seconds in {min}..=2678400"
        )),
    }
}

/// Parses `rustkube scheduler` arguments (after the subcommand).
///
/// # Errors
///
/// A usage message.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn parse_args(args: &[String]) -> Result<SchedulerCommand, String> {
    let mut kubeconfig = None;
    let mut context = None;
    let mut in_cluster = false;
    let mut scheduler_name = None;
    let mut shadow_names: Vec<String> = Vec::new();
    let mut shadow_only = false;
    let mut report = None;
    let mut report_interval = DEFAULT_REPORT_INTERVAL;
    let mut duration = None;
    let mut default_spread = true;
    let mut volume_binding = true;
    let mut fail_on_infeasible = true;
    let mut quiet = false;
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        i += 1;
        let (flag, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v.to_owned())),
            _ => (arg.as_str(), None),
        };
        let switch = match flag {
            "-h" | "--help" => return Ok(SchedulerCommand::Help),
            "--in-cluster" => Some(&mut in_cluster),
            "--shadow-only" => Some(&mut shadow_only),
            "--quiet" => Some(&mut quiet),
            _ => None,
        };
        if let Some(b) = switch {
            if inline.is_some() {
                return Err(format!("{flag} takes no value"));
            }
            *b = true;
            continue;
        }
        match flag {
            "--shadow-default-scheduler" | "--no-default-spread" | "--no-fail-on-infeasible" => {
                if inline.is_some() {
                    return Err(format!("{flag} takes no value"));
                }
                match flag {
                    "--shadow-default-scheduler" => {
                        shadow_names.push(DEFAULT_SCHEDULER_NAME.to_owned());
                    }
                    "--no-default-spread" => default_spread = false,
                    _ => fail_on_infeasible = false,
                }
                continue;
            }
            _ => {}
        }
        let value = match inline {
            Some(v) => v,
            None => match args.get(i) {
                Some(v) if !v.starts_with("--") => {
                    i += 1;
                    v.clone()
                }
                _ => return Err(format!("missing value for {flag}")),
            },
        };
        match flag {
            "--kubeconfig" if !value.is_empty() => kubeconfig = Some(PathBuf::from(value)),
            "--context" if !value.is_empty() => context = Some(value),
            "--scheduler-name" => scheduler_name = Some(value),
            "--shadow-scheduler-name" => shadow_names.push(value),
            "--report" if !value.is_empty() => report = Some(PathBuf::from(value)),
            "--report-interval-secs" => report_interval = parse_secs(flag, &value, 1)?,
            "--duration-secs" => duration = Some(parse_secs(flag, &value, 1)?),
            "--volume-binding" => {
                volume_binding = match value.as_str() {
                    "on" => true,
                    "decline" => false,
                    _ => return Err("--volume-binding must be `on` or `decline`".to_owned()),
                };
            }
            "--kubeconfig" | "--context" | "--report" => {
                return Err(format!("{flag} must not be empty"));
            }
            _ => return Err(format!("unknown option {flag}")),
        }
    }
    match (&kubeconfig, in_cluster) {
        (Some(_), true) => return Err("--kubeconfig excludes --in-cluster".to_owned()),
        (None, false) => return Err("one of --kubeconfig or --in-cluster is required".to_owned()),
        _ => {}
    }
    if in_cluster && context.is_some() {
        return Err("--context requires --kubeconfig".to_owned());
    }
    let scheduler_name = scheduler_name.unwrap_or_else(|| DEFAULT_PROFILE.to_owned());
    if !valid_profile(&scheduler_name) {
        return Err(format!(
            "--scheduler-name {scheduler_name:?} is not a valid profile name"
        ));
    }
    if scheduler_name == DEFAULT_SCHEDULER_NAME {
        return Err(
            "--scheduler-name default-scheduler is refused: rustkube scheduler must never \
             compete with the cluster's own kube-scheduler"
                .to_owned(),
        );
    }
    let mut dedup: Vec<String> = Vec::with_capacity(shadow_names.len());
    for n in shadow_names {
        if !valid_profile(&n) {
            return Err(format!(
                "--shadow-scheduler-name {n:?} is not a valid profile name"
            ));
        }
        if !dedup.contains(&n) {
            dedup.push(n);
        }
    }
    if shadow_only && dedup.is_empty() {
        return Err(
            "--shadow-only requires --shadow-default-scheduler or --shadow-scheduler-name"
                .to_owned(),
        );
    }
    if !shadow_only && dedup.contains(&scheduler_name) {
        return Err(format!(
            "cannot both schedule and shadow profile {scheduler_name:?} (use --shadow-only)"
        ));
    }
    Ok(SchedulerCommand::Run(Box::new(SchedulerCliConfig {
        kubeconfig,
        context,
        in_cluster,
        scheduler_name,
        shadow_names: dedup,
        shadow_only,
        report,
        report_interval,
        duration,
        default_spread,
        volume_binding,
        fail_on_infeasible,
        quiet,
    })))
}

// ============================================================================
// Process metrics (/proc)
// ============================================================================

/// Process RSS / thread / context-switch sample.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcStats {
    /// `VmRSS` (KiB).
    pub rss_kib: u64,
    /// `VmHWM`: peak RSS (KiB).
    pub peak_rss_kib: u64,
    /// `Threads`.
    pub threads: u64,
    /// `voluntary_ctxt_switches` summed over the threads sampled.
    pub voluntary_ctxt_switches: u64,
    /// `nonvoluntary_ctxt_switches` summed over the threads sampled.
    pub nonvoluntary_ctxt_switches: u64,
}

fn status_field(line: &str, key: &str) -> Option<u64> {
    let rest = line.strip_prefix(key)?.strip_prefix(':')?;
    rest.split_whitespace().next()?.parse().ok()
}

/// Parses a `/proc/<pid>/status` (or `/proc/<pid>/task/<tid>/status`) text.
#[must_use]
pub fn parse_proc_status(text: &str) -> ProcStats {
    let mut s = ProcStats::default();
    for line in text.lines() {
        if let Some(v) = status_field(line, "VmRSS") {
            s.rss_kib = v;
        } else if let Some(v) = status_field(line, "VmHWM") {
            s.peak_rss_kib = v;
        } else if let Some(v) = status_field(line, "Threads") {
            s.threads = v;
        } else if let Some(v) = status_field(line, "voluntary_ctxt_switches") {
            s.voluntary_ctxt_switches = v;
        } else if let Some(v) = status_field(line, "nonvoluntary_ctxt_switches") {
            s.nonvoluntary_ctxt_switches = v;
        }
    }
    s
}

/// Samples this process: memory and threads from `/proc/self/status`,
/// context switches summed over `/proc/self/task/*/status` (falling back to
/// the main thread's). All zero where `/proc` is unavailable.
#[must_use]
pub fn sample_process() -> ProcStats {
    let mut s = std::fs::read_to_string("/proc/self/status")
        .map(|t| parse_proc_status(&t))
        .unwrap_or_default();
    if let Ok(dir) = std::fs::read_dir("/proc/self/task") {
        let (mut vol, mut nonvol, mut any) = (0u64, 0u64, false);
        for e in dir.flatten() {
            if let Ok(t) = std::fs::read_to_string(e.path().join("status")) {
                let t = parse_proc_status(&t);
                vol = vol.saturating_add(t.voluntary_ctxt_switches);
                nonvol = nonvol.saturating_add(t.nonvoluntary_ctxt_switches);
                any = true;
            }
        }
        if any {
            s.voluntary_ctxt_switches = vol;
            s.nonvoluntary_ctxt_switches = nonvol;
        }
    }
    s
}

// ============================================================================
// Report
// ============================================================================

/// Everything the JSON report is rendered from.
#[derive(Clone, Debug, Default)]
pub struct ReportState {
    /// Caches synced and the core seeded.
    pub synced: bool,
    /// Latest scheduler counters.
    pub stats: RunStats,
    /// Latest process sample.
    pub process: ProcStats,
    /// Highest `VmRSS` sampled.
    pub sampled_peak_rss_kib: u64,
    /// Shadow decisions received by the observer.
    pub observed_decisions: u64,
    /// Most recent shadow decisions (at most 32).
    pub samples: VecDeque<ShadowDecision>,
    /// Infeasible shadow decisions (at most 64).
    pub violations: Vec<ShadowDecision>,
    /// Comparisons where the shadowed scheduler chose another node / a pod
    /// the shadow found unschedulable (at most 64).
    pub mismatches: Vec<ShadowComparison>,
    /// Own pods bound (`pod`, `node`; at most 256).
    pub bound: Vec<(String, String)>,
    /// Runtime failure message.
    pub error: Option<String>,
    /// Why the run stopped (`signal`, `duration`, `error`); `None` while
    /// running.
    pub stop_reason: Option<&'static str>,
}

impl ReportState {
    /// Records one observer event.
    pub fn observe(&mut self, ev: &SchedulerEvent) {
        match ev {
            SchedulerEvent::ShadowEvaluated(d) => {
                self.observed_decisions += 1;
                if d.verdict.label() == "infeasible" && self.violations.len() < MAX_VIOLATIONS {
                    self.violations.push(d.clone());
                }
                if self.samples.len() == MAX_SAMPLES {
                    self.samples.pop_front();
                }
                self.samples.push_back(d.clone());
            }
            SchedulerEvent::ShadowCompared(c) => {
                if c.shadow_node.as_deref() != Some(c.actual_node.as_str())
                    && self.mismatches.len() < MAX_VIOLATIONS
                {
                    self.mismatches.push(c.clone());
                }
            }
            SchedulerEvent::Bound { pod, node } if self.bound.len() < MAX_BOUND => {
                self.bound.push((pod.clone(), node.clone()));
            }
            _ => {}
        }
    }

    /// Takes a process sample.
    pub fn sample(&mut self) {
        self.process = sample_process();
        self.sampled_peak_rss_kib = self.sampled_peak_rss_kib.max(self.process.rss_kib);
    }

    /// Exit code implied by this state.
    #[must_use]
    pub fn exit_code(&self, cfg: &SchedulerCliConfig) -> u8 {
        if self.error.is_some() {
            EXIT_RUNTIME
        } else if cfg.fail_on_infeasible && !self.stats.shadow.all_feasible() {
            EXIT_INFEASIBLE
        } else {
            0
        }
    }
}

fn opt_str(v: Option<&str>) -> String {
    v.map_or_else(|| "null".to_owned(), json::string)
}

fn milli_map_json(m: &std::collections::BTreeMap<String, i128>) -> String {
    m.iter()
        .fold(json::Obj::new(), |o, (k, v)| o.raw(k, &v.to_string()))
        .finish()
}

/// The decision-time state of the picked node (`nodeState`): what the
/// gate's external oracle re-checks the pick against (never a later
/// cluster snapshot). Quantities are milli-units.
#[must_use]
pub fn node_state_json(n: &ShadowNodeState) -> String {
    let labels = n
        .labels
        .iter()
        .fold(json::Obj::new(), |o, (k, v)| o.str(k, v))
        .finish();
    let taints = json::array(n.taints.iter().map(|(k, v, e)| {
        json::Obj::new()
            .str("key", k)
            .str("value", v)
            .str("effect", e)
            .finish()
    }));
    let ports = json::array(n.host_ports.iter().map(|(proto, ip, port)| {
        json::Obj::new()
            .str("protocol", proto)
            .str("hostIP", ip)
            .raw("hostPort", &port.to_string())
            .finish()
    }));
    json::Obj::new()
        .raw("labels", &labels)
        .raw("taints", &taints)
        .bool("unschedulable", n.unschedulable)
        .raw("allocatableMilli", &milli_map_json(&n.allocatable))
        .raw("requestedMilli", &milli_map_json(&n.requested))
        .num("pods", n.pods)
        .raw("hostPorts", &ports)
        .finish()
}

/// One shadow decision as a JSON object.
#[must_use]
pub fn decision_json(d: &ShadowDecision) -> String {
    let node_state = d
        .node_state
        .as_deref()
        .map_or_else(|| "null".to_owned(), node_state_json);
    json::Obj::new()
        .str("pod", &d.pod)
        .str("uid", &d.uid)
        .str("schedulerName", &d.scheduler_name)
        .raw("node", &opt_str(d.node.as_deref()))
        .str("verdict", d.verdict.label())
        .str("message", d.verdict.message())
        .num("evaluatedNodes", u64::from(d.evaluated_nodes))
        .num("feasibleNodes", u64::from(d.feasible_nodes))
        .raw("nodeState", &node_state)
        .finish()
}

fn comparison_json(c: &ShadowComparison) -> String {
    json::Obj::new()
        .str("pod", &c.pod)
        .raw("shadowNode", &opt_str(c.shadow_node.as_deref()))
        .str("actualNode", &c.actual_node)
        .bool(
            "agree",
            c.shadow_node.as_deref() == Some(c.actual_node.as_str()),
        )
        .finish()
}

fn stats_json(s: &RunStats) -> String {
    json::Obj::new()
        .num("cycles", s.cycles)
        .num("bound", s.bound)
        .num("bindFailures", s.bind_failures)
        .num("bindUnknown", s.bind_unknown)
        .num("assumeExpirations", s.assume_expirations)
        .num("staleBindResults", s.stale_bind_results)
        .num("unschedulable", s.unschedulable)
        .num("schedulingErrors", s.scheduling_errors)
        .num("statusPatches", s.status_patches)
        .num("statusPatchFailures", s.status_patch_failures)
        .num("eventFailures", s.event_failures)
        .num("obsoleteReports", s.obsolete_reports)
        .num("timerFires", s.backoff_timer_fires)
        .num("informerEvents", s.informer_events)
        .num("peakInFlightReports", s.peak_in_flight_reports)
        .num("wakeups", s.wakeups)
        .finish()
}

/// Renders the JSON report (one line, no trailing newline).
#[must_use]
pub fn render_report(
    cfg: &SchedulerCliConfig,
    st: &ReportState,
    phase: &str,
    uptime: Duration,
) -> String {
    let code = st.exit_code(cfg);
    let sh = &st.stats.shadow;
    let shadow = json::Obj::new()
        .bool("enabled", !cfg.shadow_names.is_empty())
        .num("evaluated", sh.evaluated)
        .num("feasible", sh.feasible)
        .num("infeasible", sh.infeasible)
        .num("unschedulable", sh.unschedulable)
        .num("errors", sh.errors)
        .num("declined", sh.declined)
        .num("agreed", sh.agreed)
        .num("disagreed", sh.disagreed)
        .num("missed", sh.missed)
        .num("feasiblePpm", sh.feasible_ppm())
        .bool("allFeasible", sh.all_feasible())
        .num("observedDecisions", st.observed_decisions)
        .num(
            "droppedDecisions",
            sh.evaluated.saturating_sub(st.observed_decisions),
        )
        .finish();
    let p = &st.process;
    let process = json::Obj::new()
        .num("pid", u64::from(std::process::id()))
        .num("rssKiB", p.rss_kib)
        .num("peakRssKiB", p.peak_rss_kib)
        .num("sampledPeakRssKiB", st.sampled_peak_rss_kib)
        .num("threads", p.threads)
        .num("voluntaryCtxtSwitches", p.voluntary_ctxt_switches)
        .num("nonvoluntaryCtxtSwitches", p.nonvoluntary_ctxt_switches)
        .finish();
    let error = st.error.as_deref().map_or_else(
        || "null".to_owned(),
        |m| json::Obj::new().str("message", m).finish(),
    );
    let bound = json::array(
        st.bound
            .iter()
            .map(|(pod, node)| json::Obj::new().str("pod", pod).str("node", node).finish()),
    );
    json::Obj::new()
        .bool("ok", code == 0)
        .str("command", "scheduler")
        .str("phase", phase)
        .num("exitCode", u64::from(code))
        .str("version", env!("CARGO_PKG_VERSION"))
        .str("schedulerName", &cfg.scheduler_name)
        .str("mode", cfg.mode())
        .raw(
            "shadowSchedulerNames",
            &json::array(cfg.shadow_names.iter().map(|n| json::string(n))),
        )
        .bool("synced", st.synced)
        .num(
            "uptimeMs",
            u64::try_from(uptime.as_millis()).unwrap_or(u64::MAX),
        )
        .raw("stopReason", &opt_str(st.stop_reason))
        .raw("error", &error)
        .raw("stats", &stats_json(&st.stats))
        .raw("shadow", &shadow)
        .raw("process", &process)
        .raw(
            "samples",
            &json::array(st.samples.iter().map(decision_json)),
        )
        .raw(
            "violations",
            &json::array(st.violations.iter().map(decision_json)),
        )
        .raw(
            "mismatches",
            &json::array(st.mismatches.iter().map(comparison_json)),
        )
        .raw("boundPods", &bound)
        .finish()
}

/// Atomically replaces `path` with `body` + `\n` (fresh `O_EXCL` temp file
/// in the same directory, `fsync`, `rename`).
///
/// # Errors
///
/// Any I/O error.
pub fn write_report_file(path: &Path, body: &str) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("report.json");
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    if let Err(e) = std::fs::remove_file(&tmp) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(e);
        }
    }
    let res = write_and_rename(&tmp, path, body);
    if res.is_err() {
        drop(std::fs::remove_file(&tmp));
    }
    res
}

fn write_and_rename(tmp: &Path, path: &Path, body: &str) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp)?;
    f.write_all(body.as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    std::fs::rename(tmp, path)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// One stderr log line for `ev` (`None` when not logged).
#[must_use]
pub fn event_line(ev: &SchedulerEvent) -> Option<String> {
    let line = match ev {
        SchedulerEvent::ShadowEvaluated(d) => {
            let mut s = String::from("{\"event\":\"shadow\",");
            let body = decision_json(d);
            s.push_str(body.get(1..).unwrap_or_default());
            s
        }
        SchedulerEvent::ShadowCompared(c) => {
            let mut s = String::from("{\"event\":\"shadow-compare\",");
            let body = comparison_json(c);
            s.push_str(body.get(1..).unwrap_or_default());
            s
        }
        SchedulerEvent::Bound { pod, node } => json::Obj::new()
            .str("event", "bound")
            .str("pod", pod)
            .str("node", node)
            .finish(),
        SchedulerEvent::Preempted {
            pod,
            nominated_node,
            victims,
        } => json::Obj::new()
            .str("event", "preempted")
            .str("pod", pod)
            .str("nominatedNode", nominated_node)
            .num("victims", victims.len() as u64)
            .finish(),
        SchedulerEvent::PreemptionCancelled { pod } => json::Obj::new()
            .str("event", "preemption-cancelled")
            .str("pod", pod)
            .finish(),
        SchedulerEvent::ResizeEvaluated { pod } => json::Obj::new()
            .str("event", "resize-evaluated")
            .str("pod", pod)
            .finish(),
        SchedulerEvent::BindFailed { pod, message }
        | SchedulerEvent::BindUnknown { pod, message }
        | SchedulerEvent::PreemptionFailed { pod, message }
        | SchedulerEvent::Unschedulable { pod, message }
        | SchedulerEvent::SchedulingError { pod, message }
        | SchedulerEvent::ReportFailed { pod, message } => {
            let kind = match ev {
                SchedulerEvent::BindFailed { .. } => "bind-failed",
                SchedulerEvent::BindUnknown { .. } => "bind-unknown",
                SchedulerEvent::PreemptionFailed { .. } => "preemption-failed",
                SchedulerEvent::Unschedulable { .. } => "unschedulable",
                SchedulerEvent::SchedulingError { .. } => "scheduling-error",
                _ => "report-failed",
            };
            json::Obj::new()
                .str("event", kind)
                .str("pod", pod)
                .str("message", message)
                .finish()
        }
        SchedulerEvent::ReportObsolete { .. } => return None,
    };
    Some(line)
}

// ============================================================================
// Run
// ============================================================================

fn build_client(cfg: &SchedulerCliConfig) -> Result<RemoteClient, String> {
    let rc = match (&cfg.kubeconfig, &cfg.context) {
        (Some(p), Some(c)) => RemoteClientConfig::from_kubeconfig_file_with_context(p, c),
        (Some(p), None) => RemoteClientConfig::from_kubeconfig_file(p),
        (None, _) => RemoteClientConfig::in_cluster(),
    }
    .map_err(|e| format!("client configuration: {e}"))?;
    let ua = concat!("rustkube-scheduler/", env!("CARGO_PKG_VERSION"));
    RemoteClient::from_config(rc.with_user_agent(ua)).map_err(|e| format!("client: {e}"))
}

/// SIGTERM / SIGINT, installed before anything else runs (so a signal sent
/// right after the `started` line is never fatal).
struct Signals {
    #[cfg(unix)]
    term: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    int: Option<tokio::signal::unix::Signal>,
}

impl Signals {
    fn install() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            Self {
                term: signal(SignalKind::terminate()).ok(),
                int: signal(SignalKind::interrupt()).ok(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    /// Resolves on the next SIGTERM / SIGINT (cancel safe).
    async fn recv(&mut self) {
        #[cfg(unix)]
        {
            async fn one(s: &mut Option<tokio::signal::unix::Signal>) {
                match s {
                    Some(s) => {
                        s.recv().await;
                    }
                    None => std::future::pending().await,
                }
            }
            tokio::select! {
                () = one(&mut self.term) => {}
                () = one(&mut self.int) => {}
            }
        }
        #[cfg(not(unix))]
        {
            drop(tokio::signal::ctrl_c().await);
        }
    }
}

fn log_line(err: &mut dyn Write, line: &str) {
    drop(writeln!(err, "{line}"));
    drop(err.flush());
}

/// Runs `rustkube scheduler` on `args` (after the subcommand); returns the
/// exit code.
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let cfg = match parse_args(args) {
        Ok(SchedulerCommand::Help) => return crate::help(out, USAGE),
        Ok(SchedulerCommand::Run(cfg)) => *cfg,
        Err(msg) => return crate::usage(err, &msg, USAGE),
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(WORKER_THREADS)
        .max_blocking_threads(BLOCKING_THREADS)
        .thread_name("rk-scheduler")
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            log_line(err, &format!("rustkube scheduler: tokio runtime: {e}"));
            return EXIT_RUNTIME;
        }
    };
    rt.block_on(Box::pin(run_async(&cfg, out, err)))
}

async fn run_async(cfg: &SchedulerCliConfig, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let started = Instant::now();
    let mut signals = Signals::install();
    let mut st = ReportState::default();
    let start_line = json::Obj::new()
        .str("event", "started")
        .str("schedulerName", &cfg.scheduler_name)
        .str("mode", cfg.mode())
        .num("pid", u64::from(std::process::id()))
        .finish();
    log_line(err, &start_line);
    let client = match build_client(cfg) {
        Ok(c) => c,
        Err(e) => return finish(cfg, &mut st, out, err, started, Some(e)),
    };
    let (ev_tx, mut ev_rx) = mpsc::channel(EVENT_CAPACITY);
    let (live_tx, mut live_rx) = watch::channel(RunStats::default());
    let sched = match Scheduler::new(
        rustkube_server_single::NodeClient::Remote(client),
        cfg.scheduler_options(),
    ) {
        Ok(s) => s.with_observer(ev_tx).with_live_stats(live_tx),
        Err(e) => return finish(cfg, &mut st, out, err, started, Some(e.to_string())),
    };
    let ctl = ShutdownController::new();
    let signal = ctl.signal();
    let mut task = tokio::spawn(async move { sched.run(signal).await });
    let mut tick = tokio::time::interval(cfg.report_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let deadline = cfg.duration.map(|d| tokio::time::Instant::now() + d);
    let mut live_open = true;
    let result = loop {
        tokio::select! {
            res = &mut task => break res,
            Some(ev) = ev_rx.recv() => {
                st.observe(&ev);
                if !cfg.quiet {
                    if let Some(line) = event_line(&ev) {
                        log_line(err, &line);
                    }
                }
            }
            r = live_rx.changed(), if live_open && !st.synced => {
                if r.is_ok() {
                    st.synced = true;
                    st.stats = *live_rx.borrow_and_update();
                    log_line(err, r#"{"event":"synced"}"#);
                    write_periodic(cfg, &mut st, err, started);
                } else {
                    // The scheduler stopped before syncing; its result follows.
                    live_open = false;
                }
            }
            _ = tick.tick() => {
                st.stats = *live_rx.borrow();
                write_periodic(cfg, &mut st, err, started);
            }
            () = signals.recv(), if st.stop_reason.is_none() => {
                st.stop_reason = Some("signal");
                ctl.shutdown();
            }
            () = sleep_until(deadline), if deadline.is_some() && st.stop_reason.is_none() => {
                st.stop_reason = Some("duration");
                ctl.shutdown();
            }
        }
    };
    while let Ok(ev) = ev_rx.try_recv() {
        st.observe(&ev);
        if !cfg.quiet {
            if let Some(line) = event_line(&ev) {
                log_line(err, &line);
            }
        }
    }
    let error = match result {
        Ok(Ok(stats)) => {
            st.stats = stats;
            None
        }
        Ok(Err(e)) => Some(format!("scheduler: {e}")),
        Err(e) => Some(format!("scheduler task: {e}")),
    };
    finish(cfg, &mut st, out, err, started, error)
}

async fn sleep_until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending().await,
    }
}

fn write_periodic(
    cfg: &SchedulerCliConfig,
    st: &mut ReportState,
    err: &mut dyn Write,
    started: Instant,
) {
    let Some(path) = cfg.report.as_deref() else {
        return;
    };
    st.sample();
    let body = render_report(cfg, st, "running", started.elapsed());
    if let Err(e) = write_report_file(path, &body) {
        let line = format!("report {}: {e}", path.display());
        log_line(
            err,
            &json::Obj::new()
                .str("event", "report-error")
                .str("message", &line)
                .finish(),
        );
    }
}

fn finish(
    cfg: &SchedulerCliConfig,
    st: &mut ReportState,
    out: &mut dyn Write,
    err: &mut dyn Write,
    started: Instant,
    error: Option<String>,
) -> u8 {
    if let Some(e) = error {
        log_line(
            err,
            &json::Obj::new()
                .str("event", "error")
                .str("message", &e)
                .finish(),
        );
        st.error = Some(e);
        st.stop_reason = Some("error");
    }
    st.sample();
    let body = render_report(cfg, st, "final", started.elapsed());
    let mut code = st.exit_code(cfg);
    if let Some(path) = cfg.report.as_deref() {
        if let Err(e) = write_report_file(path, &body) {
            log_line(
                err,
                &json::Obj::new()
                    .str("event", "report-error")
                    .str("message", &format!("report {}: {e}", path.display()))
                    .finish(),
            );
            // A missing final report must never look like success.
            if code == 0 {
                code = EXIT_RUNTIME;
            }
        }
    }
    drop(writeln!(out, "{body}"));
    drop(out.flush());
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_scheduler::{ShadowStats, ShadowVerdict};

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    fn cfg(a: &[&str]) -> SchedulerCliConfig {
        match parse_args(&args(a)) {
            Ok(SchedulerCommand::Run(c)) => *c,
            other => panic!("{a:?}: {other:?}"),
        }
    }

    #[test]
    fn parses_modes_and_rejects_unsafe_combinations() {
        let c = cfg(&["--kubeconfig", "kc", "--shadow-default-scheduler"]);
        assert_eq!(c.scheduler_name, "rustkube");
        assert_eq!(c.shadow_names, ["default-scheduler"]);
        assert_eq!(c.mode(), "secondary+shadow");
        let o = c.scheduler_options();
        assert!(o.validate().is_ok());
        assert_eq!(o.shadow.unwrap().scheduler_names, ["default-scheduler"]);
        let c = cfg(&[
            "--kubeconfig=kc",
            "--context=ctx",
            "--shadow-only",
            "--shadow-default-scheduler",
            "--shadow-scheduler-name",
            "default-scheduler",
            "--report",
            "r.json",
            "--report-interval-secs=2",
            "--duration-secs",
            "5",
            "--no-default-spread",
            "--no-fail-on-infeasible",
            "--quiet",
        ]);
        assert_eq!(c.mode(), "shadow-only");
        assert_eq!(c.shadow_names.len(), 1, "deduplicated");
        assert_eq!(c.report_interval, Duration::from_secs(2));
        assert_eq!(c.duration, Some(Duration::from_secs(5)));
        assert!(!c.default_spread && !c.fail_on_infeasible && c.quiet);
        assert_eq!(cfg(&["--in-cluster"]).mode(), "secondary");
        // Volumes: the real VolumeBinding plugin by default; `decline`
        // refuses claim pods. Claims are never silently ignored.
        let on = cfg(&["--in-cluster"]).scheduler_options();
        assert!(on.volume_binding.is_some() && !on.decline_volume_claims);
        let decline = cfg(&["--in-cluster", "--volume-binding=decline"]).scheduler_options();
        assert!(decline.volume_binding.is_none() && decline.decline_volume_claims);
        assert!(decline.validate().is_ok());
        let bad_cases: &[&[&str]] = &[
            &[],
            &["--kubeconfig", "kc", "--in-cluster"],
            &["--in-cluster", "--context", "x"],
            &[
                "--kubeconfig",
                "kc",
                "--scheduler-name",
                "default-scheduler",
            ],
            &["--kubeconfig", "kc", "--scheduler-name", "Bad_Name"],
            &["--kubeconfig", "kc", "--shadow-only"],
            &["--kubeconfig", "kc", "--shadow-scheduler-name", "rustkube"],
            &["--kubeconfig"],
            &["--kubeconfig", "--shadow-only"],
            &["--kubeconfig", "kc", "--report-interval-secs", "0"],
            &["--kubeconfig", "kc", "--duration-secs", "x"],
            &["--kubeconfig", "kc", "--shadow-only=yes"],
            &["--kubeconfig", "kc", "--bogus"],
            &["--kubeconfig", "kc", "--volume-binding", "off"],
            &["--kubeconfig", "kc", "--volume-binding"],
        ];
        for bad in bad_cases {
            assert!(parse_args(&args(bad)).is_err(), "{bad:?} accepted");
        }
        assert_eq!(parse_args(&args(&["-h"])), Ok(SchedulerCommand::Help));
    }

    #[test]
    fn parses_proc_status_fields() {
        let t = "Name:\trustkube\nVmHWM:\t   20480 kB\nVmRSS:\t   10240 kB\nThreads:\t4\n\
                 voluntary_ctxt_switches:\t17\nnonvoluntary_ctxt_switches:\t3\n";
        assert_eq!(
            parse_proc_status(t),
            ProcStats {
                rss_kib: 10_240,
                peak_rss_kib: 20_480,
                threads: 4,
                voluntary_ctxt_switches: 17,
                nonvoluntary_ctxt_switches: 3,
            }
        );
        assert_eq!(
            parse_proc_status("garbage\nVmRSS: x kB"),
            ProcStats::default()
        );
        #[cfg(target_os = "linux")]
        {
            let s = sample_process();
            assert!(
                s.rss_kib > 0 && s.peak_rss_kib >= s.rss_kib && s.threads >= 1,
                "{s:?}"
            );
        }
    }

    fn decision(pod: &str, verdict: ShadowVerdict) -> ShadowDecision {
        ShadowDecision {
            pod: pod.to_owned(),
            uid: "u".to_owned(),
            scheduler_name: "default-scheduler".to_owned(),
            node: Some("n1".to_owned()),
            evaluated_nodes: 3,
            feasible_nodes: 2,
            verdict,
            node_state: None,
        }
    }

    #[test]
    fn report_ok_agrees_with_exit_code() {
        let c = cfg(&["--kubeconfig", "kc", "--shadow-default-scheduler"]);
        let mut st = ReportState::default();
        st.observe(&SchedulerEvent::ShadowEvaluated(decision(
            "ns/a",
            ShadowVerdict::Feasible,
        )));
        st.observe(&SchedulerEvent::Bound {
            pod: "ns/r".into(),
            node: "n1".into(),
        });
        st.stats.shadow = ShadowStats {
            evaluated: 1,
            feasible: 1,
            ..ShadowStats::default()
        };
        st.stats.wakeups = 9;
        let r = render_report(&c, &st, "final", Duration::from_millis(1500));
        assert_eq!(st.exit_code(&c), 0);
        assert!(
            r.starts_with(r#"{"ok":true,"command":"scheduler","phase":"final","exitCode":0,"#),
            "{r}"
        );
        assert!(
            r.contains(r#""feasiblePpm":1000000,"allFeasible":true"#),
            "{r}"
        );
        assert!(r.contains(r#""wakeups":9"#), "{r}");
        assert!(
            r.contains(r#""boundPods":[{"pod":"ns/r","node":"n1"}]"#),
            "{r}"
        );
        assert!(r.contains(r#""uptimeMs":1500"#), "{r}");
        // One infeasible pick: exit 6 and ok=false, unless disabled.
        let bad = decision(
            "ns/b",
            ShadowVerdict::Infeasible("TaintToleration: x".into()),
        );
        st.observe(&SchedulerEvent::ShadowEvaluated(bad));
        st.stats.shadow.evaluated = 2;
        st.stats.shadow.infeasible = 1;
        assert_eq!(st.exit_code(&c), EXIT_INFEASIBLE);
        let r = render_report(&c, &st, "final", Duration::ZERO);
        assert!(
            r.starts_with(r#"{"ok":false,"command":"scheduler","phase":"final","exitCode":6,"#),
            "{r}"
        );
        assert!(r.contains(r#""feasiblePpm":500000"#), "{r}");
        assert!(r.contains(r#""violations":[{"pod":"ns/b""#), "{r}");
        let lenient = cfg(&[
            "--kubeconfig",
            "kc",
            "--shadow-default-scheduler",
            "--no-fail-on-infeasible",
        ]);
        assert_eq!(st.exit_code(&lenient), 0);
        st.error = Some("boom".into());
        assert_eq!(st.exit_code(&lenient), EXIT_RUNTIME);
        let r = render_report(&lenient, &st, "final", Duration::ZERO);
        assert!(
            r.contains(r#""exitCode":1,"#) && r.contains(r#""error":{"message":"boom"}"#),
            "{r}"
        );
    }

    #[test]
    fn event_lines_are_single_json_objects() {
        let d = decision("ns/a", ShadowVerdict::Unschedulable("0/1 nodes".into()));
        let l = event_line(&SchedulerEvent::ShadowEvaluated(d)).unwrap();
        assert!(l.starts_with(r#"{"event":"shadow","pod":"ns/a","#), "{l}");
        assert!(
            l.contains(r#""verdict":"unschedulable","message":"0/1 nodes""#),
            "{l}"
        );
        let c = ShadowComparison {
            pod: "ns/a".into(),
            shadow_node: None,
            actual_node: "n2".into(),
        };
        let l = event_line(&SchedulerEvent::ShadowCompared(c)).unwrap();
        assert_eq!(
            l,
            r#"{"event":"shadow-compare","pod":"ns/a","shadowNode":null,"actualNode":"n2","agree":false}"#
        );
        let l = event_line(&SchedulerEvent::ResizeEvaluated { pod: "ns/a".into() }).unwrap();
        assert_eq!(l, r#"{"event":"resize-evaluated","pod":"ns/a"}"#);
        assert!(event_line(&SchedulerEvent::ReportObsolete { pod: "x".into() }).is_none());
    }

    /// A pick carries the decision-time node state the gate re-checks.
    #[test]
    fn decision_json_carries_decision_time_node_state() {
        let mut d = decision("ns/a", ShadowVerdict::Feasible);
        let l = decision_json(&d);
        assert!(l.ends_with(r#""feasibleNodes":2,"nodeState":null}"#), "{l}");
        d.node_state = Some(Box::new(ShadowNodeState {
            labels: [("zone".to_owned(), "a".to_owned())].into_iter().collect(),
            taints: vec![("k".into(), "v".into(), "NoSchedule".into())],
            unschedulable: false,
            allocatable: [("cpu".to_owned(), 4000_i128), ("pods".to_owned(), 110_000)]
                .into_iter()
                .collect(),
            requested: [("cpu".to_owned(), 3900_i128)].into_iter().collect(),
            pods: 1,
            host_ports: vec![("TCP".into(), "0.0.0.0".into(), 8080)],
        }));
        let l = decision_json(&d);
        assert!(
            l.ends_with(
                r#""nodeState":{"labels":{"zone":"a"},"taints":[{"key":"k","value":"v","effect":"NoSchedule"}],"unschedulable":false,"allocatableMilli":{"cpu":4000,"pods":110000},"requestedMilli":{"cpu":3900},"pods":1,"hostPorts":[{"protocol":"TCP","hostIP":"0.0.0.0","hostPort":8080}]}}"#
            ),
            "{l}"
        );
        let declined = decision("ns/b", ShadowVerdict::Declined("claims".into()));
        assert!(decision_json(&declined).contains(r#""verdict":"declined","message":"claims""#));
    }

    #[test]
    fn report_file_is_replaced_atomically() {
        let dir = std::env::temp_dir().join(format!("rk-sched-report-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("r.json");
        write_report_file(&p, "{\"a\":1}").unwrap();
        write_report_file(&p, "{\"a\":2}").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "{\"a\":2}\n");
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "no temp file left: {names:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
