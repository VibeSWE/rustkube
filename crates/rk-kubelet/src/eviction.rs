//! Node-pressure eviction: a port of upstream `pkg/kubelet/eviction`
//! (`eviction_manager.go` `synchronize` / `Admit`, `helpers.go` threshold
//! bookkeeping and the `rankMemoryPressure` / `rankPIDPressure` /
//! `rankDiskPressureFunc` orderings).
//!
//! Every [`EvictionConfig::monitoring_interval`] the manager takes a
//! [`Summary`] from the node's [`SummaryProvider`] and
//!
//! 1. finds the thresholds that are met (plus the ones previously met whose
//!    `minReclaim` is not yet satisfied);
//! 2. derives the node conditions (`MemoryPressure`, `DiskPressure`,
//!    `PIDPressure`); a condition stays reported for
//!    [`EvictionConfig::pressure_transition_period`] after it was last
//!    observed, so it never flaps;
//! 3. once a threshold has been met for its whole grace period (zero for a
//!    hard threshold), ranks the active pods for the starved resource and
//!    evicts **at most one** — hard thresholds with a 1 s grace period, soft
//!    ones with `min(maxPodGracePeriod, terminationGracePeriodSeconds)`.
//!
//! State invariants:
//!
//! * time only comes from the `now` handed to [`EvictionManager::synchronize`]
//!   (the kubelet's injected clock): the logic is deterministic under test;
//! * critical pods (static / mirror / priority ≥ system-cluster-critical)
//!   are never evicted and always admitted;
//! * an eviction is a *request* to the pod's own worker
//!   ([`EvictionManager::take_request`]): only that worker ever kills the
//!   pod's containers, with the pod's normal teardown (cgroup, network,
//!   volumes), and reports `phase: Failed`, `reason: Evicted` and the
//!   `DisruptionTarget` condition;
//! * while a pressure condition is reported, new pods are rejected
//!   ([`EvictionManager::admit`]) exactly as upstream (under memory pressure
//!   only `BestEffort` pods that do not tolerate the taint).

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use rk_api_core::core_v1 as v1;
use rk_api_meta::Quantity;
use rk_api_meta::wellknown::Format;

use crate::allocation::{Rejection, pod_requests};
use crate::error::{ErrorKind, Result, err};

/// Eviction reason (`status.reason` and event reason).
pub const REASON: &str = "Evicted";
/// Upstream `immediateEvictionGracePeriodSeconds`.
pub const IMMEDIATE_GRACE: Duration = Duration::from_secs(1);
/// Upstream `scheduling.SystemCriticalPriority`.
pub const SYSTEM_CRITICAL_PRIORITY: i32 = 2_000_000_000;
/// Upstream `podCleanupTimeout`.
pub const POD_CLEANUP_TIMEOUT: Duration = Duration::from_secs(30);

/// An eviction signal.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Signal {
    /// `memory.available`.
    MemoryAvailable,
    /// `nodefs.available`.
    NodeFsAvailable,
    /// `nodefs.inodesFree`.
    NodeFsInodesFree,
    /// `imagefs.available`.
    ImageFsAvailable,
    /// `imagefs.inodesFree`.
    ImageFsInodesFree,
    /// `pid.available`.
    PidAvailable,
}

/// A node pressure condition.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Pressure {
    /// `MemoryPressure`.
    Memory,
    /// `DiskPressure`.
    Disk,
    /// `PIDPressure`.
    Pid,
}

impl Pressure {
    /// Node condition type.
    #[must_use]
    pub const fn condition(self) -> &'static str {
        match self {
            Self::Memory => "MemoryPressure",
            Self::Disk => "DiskPressure",
            Self::Pid => "PIDPressure",
        }
    }
}

impl Signal {
    /// Every signal.
    pub const ALL: [Self; 6] = [
        Self::MemoryAvailable,
        Self::NodeFsAvailable,
        Self::NodeFsInodesFree,
        Self::ImageFsAvailable,
        Self::ImageFsInodesFree,
        Self::PidAvailable,
    ];

    /// Upstream signal name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemoryAvailable => "memory.available",
            Self::NodeFsAvailable => "nodefs.available",
            Self::NodeFsInodesFree => "nodefs.inodesFree",
            Self::ImageFsAvailable => "imagefs.available",
            Self::ImageFsInodesFree => "imagefs.inodesFree",
            Self::PidAvailable => "pid.available",
        }
    }

    /// Upstream `signalToResource`: the resource reclaimed by evicting.
    #[must_use]
    pub const fn resource(self) -> &'static str {
        match self {
            Self::MemoryAvailable => "memory",
            Self::NodeFsAvailable | Self::ImageFsAvailable => "ephemeral-storage",
            Self::NodeFsInodesFree | Self::ImageFsInodesFree => "inodes",
            Self::PidAvailable => "pids",
        }
    }

    /// Upstream `signalToNodeCondition`.
    #[must_use]
    pub const fn pressure(self) -> Pressure {
        match self {
            Self::MemoryAvailable => Pressure::Memory,
            Self::PidAvailable => Pressure::Pid,
            _ => Pressure::Disk,
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|x| x.name() == s)
    }
}

/// A threshold value: an absolute quantity or a share of capacity.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ThresholdValue {
    /// Bytes / inodes / pids.
    Quantity(i64),
    /// Fraction of capacity (`10%` = `0.1`).
    Percentage(f32),
}

impl ThresholdValue {
    /// Upstream `GetThresholdQuantity`.
    #[must_use]
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_precision_loss,
        reason = "upstream computes float32(capacity) * percentage the same way"
    )]
    pub fn quantity(self, capacity: i64) -> i64 {
        match self {
            Self::Quantity(q) => q,
            Self::Percentage(p) => (capacity as f32 * p) as i64,
        }
    }

    fn parse_threshold(sig: Signal, s: &str) -> Result<Option<Self>> {
        if let Some(p) = s.strip_suffix('%') {
            let v: f32 = p.parse().map_err(|e| {
                err(
                    ErrorKind::Invalid,
                    format!(
                        "invalid eviction percentage threshold for {}: {s:?}: {e}",
                        sig.name()
                    ),
                )
            })?;
            if !v.is_finite() || v < 0.0 {
                return Err(err(
                    ErrorKind::Invalid,
                    format!(
                        "eviction percentage threshold {} must be >= 0%: {s}",
                        sig.name()
                    ),
                ));
            }
            if v > 100.0 {
                return Err(err(
                    ErrorKind::Invalid,
                    format!(
                        "eviction percentage threshold {} must be <= 100%: {s}",
                        sig.name()
                    ),
                ));
            }
            if !(v > 0.0 && v < 100.0) {
                return Ok(None);
            }
            return Ok(Some(Self::Percentage(v / 100.0)));
        }
        let q = Quantity::parse(s).map_err(|e| {
            err(
                ErrorKind::Invalid,
                format!("invalid eviction value for {}: {s:?}: {e}", sig.name()),
            )
        })?;
        let Some(bytes) = q.as_bytes_i64() else {
            return Err(err(
                ErrorKind::Invalid,
                format!("invalid eviction value for {}: {s:?}", sig.name()),
            ));
        };
        if bytes <= 0 {
            return Err(err(
                ErrorKind::Invalid,
                format!("eviction threshold {} must be positive: {s}", sig.name()),
            ));
        }
        Ok(Some(Self::Quantity(bytes)))
    }

    fn parse_min_reclaim(sig: Signal, s: &str) -> Result<Self> {
        if let Some(p) = s.strip_suffix('%') {
            let v: f32 = p.parse().map_err(|e| {
                err(
                    ErrorKind::Invalid,
                    format!(
                        "invalid eviction percentage minimum reclaim for {}: {s:?}: {e}",
                        sig.name()
                    ),
                )
            })?;
            if !v.is_finite() || v <= 0.0 {
                return Err(err(
                    ErrorKind::Invalid,
                    format!(
                        "eviction percentage minimum reclaim {} must be positive: {s}",
                        sig.name()
                    ),
                ));
            }
            return Ok(Self::Percentage(v / 100.0));
        }
        let q = Quantity::parse(s).map_err(|e| {
            err(
                ErrorKind::Invalid,
                format!(
                    "invalid eviction minimum reclaim for {}: {s:?}: {e}",
                    sig.name()
                ),
            )
        })?;
        let Some(bytes) = q.as_bytes_i64() else {
            return Err(err(
                ErrorKind::Invalid,
                format!("invalid eviction minimum reclaim for {}: {s:?}", sig.name()),
            ));
        };
        if bytes < 0 {
            return Err(err(
                ErrorKind::Invalid,
                format!(
                    "negative eviction minimum reclaim specified for {}",
                    sig.name()
                ),
            ));
        }
        Ok(Self::Quantity(bytes))
    }
}

/// One eviction threshold (`<signal><<value>`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Threshold {
    /// Signal.
    pub signal: Signal,
    /// The signal is under pressure when `available < value`.
    pub value: ThresholdValue,
    /// Soft threshold grace period (`ZERO` = hard threshold).
    pub grace: Duration,
    /// `evictionMinimumReclaim` for the signal.
    pub min_reclaim: Option<ThresholdValue>,
}

impl Threshold {
    /// Upstream `isHardEvictionThreshold`.
    #[must_use]
    pub fn is_hard(&self) -> bool {
        self.grace.is_zero()
    }
}

/// Default PSI `some avg10` percentage at which a met **soft** threshold
/// accelerates immediately (bypasses the remaining soft grace period).
pub const DEFAULT_PSI_ACCELERATE_SOME_AVG10: f32 = 20.0;

/// Linux PSI (`/proc/pressure/{memory,io}`) eviction gate configuration.
///
/// RustKube design contract (see `docs/architecture/07-kubelet-and-container-runtime.md`
/// and `docs/architecture/tracks/07-kubelet-and-container-runtime/fable-5.2.md` §4 item 5,
/// *"PSI triggers only shorten the reaction time"*):
///
/// * **When PSI is unavailable** (`Summary::psi` is `None`, or the signal's
///   resource reading is `None`): both rules below are inactive and the
///   eviction manager behaves identically to upstream Kubernetes v1.37.3
///   threshold logic.
/// * **Soft-threshold reaction-time shortening** (`accelerate_memory_some_avg10`,
///   `accelerate_io_some_avg10`): when a **soft** threshold is met and the
///   corresponding kernel PSI `some avg10` percentage is `>=` the configured
///   trigger (default `Some(20.0)` for both memory and I/O), the soft
///   threshold's remaining grace period is bypassed immediately (eviction still
///   uses the soft pod grace period). On an unstalled node (`avg10 < 20%`),
///   soft thresholds wait their full upstream grace period. Setting `None`
///   disables acceleration.
/// * **Optional PSI floor gate** (`min_memory_some_avg10`,
///   `min_io_some_avg10`): when `Some(min)` and the corresponding kernel PSI
///   `some avg10` is `Some(v)` with `v < min`, eviction for that threshold is
///   suppressed while the node pressure condition is still reported (so
///   admission and node taints remain upstream-compatible). Default: `None`
///   (upstream-compatible: availability thresholds alone suffice when no floor
///   is configured).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PsiConfig {
    /// Soft-threshold grace acceleration for `memory.available` (`some avg10` %, `0.0..=100.0`).
    pub accelerate_memory_some_avg10: Option<f32>,
    /// Soft-threshold grace acceleration for disk (`nodefs.*`/`imagefs.*`) via `io` `some avg10` %.
    pub accelerate_io_some_avg10: Option<f32>,
    /// Optional minimum `memory` `some avg10` % required before evicting on `memory.available`.
    pub min_memory_some_avg10: Option<f32>,
    /// Optional minimum `io` `some avg10` % required before evicting on disk thresholds.
    pub min_io_some_avg10: Option<f32>,
}

impl Default for PsiConfig {
    fn default() -> Self {
        Self {
            accelerate_memory_some_avg10: Some(DEFAULT_PSI_ACCELERATE_SOME_AVG10),
            accelerate_io_some_avg10: Some(DEFAULT_PSI_ACCELERATE_SOME_AVG10),
            min_memory_some_avg10: None,
            min_io_some_avg10: None,
        }
    }
}

impl PsiConfig {
    fn signal_psi(signal: Signal, psi: Option<Psi>) -> Option<f32> {
        let p = psi?;
        match signal {
            Signal::MemoryAvailable => p.memory_some_avg10,
            Signal::NodeFsAvailable
            | Signal::NodeFsInodesFree
            | Signal::ImageFsAvailable
            | Signal::ImageFsInodesFree => p.io_some_avg10,
            Signal::PidAvailable => None,
        }
    }

    fn accelerates(&self, signal: Signal, psi: Option<Psi>) -> bool {
        let gate = match signal {
            Signal::MemoryAvailable => self.accelerate_memory_some_avg10,
            Signal::NodeFsAvailable
            | Signal::NodeFsInodesFree
            | Signal::ImageFsAvailable
            | Signal::ImageFsInodesFree => self.accelerate_io_some_avg10,
            Signal::PidAvailable => None,
        };
        match (gate, Self::signal_psi(signal, psi)) {
            (Some(threshold), Some(observed)) => observed >= threshold,
            _ => false,
        }
    }

    fn allows_eviction(&self, signal: Signal, psi: Option<Psi>) -> bool {
        let floor = match signal {
            Signal::MemoryAvailable => self.min_memory_some_avg10,
            Signal::NodeFsAvailable
            | Signal::NodeFsInodesFree
            | Signal::ImageFsAvailable
            | Signal::ImageFsInodesFree => self.min_io_some_avg10,
            Signal::PidAvailable => None,
        };
        match (floor, Self::signal_psi(signal, psi)) {
            (Some(min), Some(observed)) => observed >= min,
            _ => true,
        }
    }
}

fn parse_psi_expr(expr: &str, flag: &str) -> Result<Vec<(&'static str, Option<f32>)>> {
    let trimmed = expr.trim();
    if trimmed.eq_ignore_ascii_case("off") || trimmed.eq_ignore_ascii_case("none") {
        return Ok(vec![("memory", None), ("io", None)]);
    }
    let mut out = Vec::new();
    for part in expr.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let bad = || err(ErrorKind::Invalid, format!("invalid {flag} entry {part:?}"));
        let (res, val) = part.split_once('=').ok_or_else(bad)?;
        let key = match res.trim() {
            "memory" => "memory",
            "io" => "io",
            _ => return Err(bad()),
        };
        let v_str = val.trim().trim_end_matches('%');
        if v_str.eq_ignore_ascii_case("off") || v_str.eq_ignore_ascii_case("none") {
            out.push((key, None));
            continue;
        }
        let v: f32 = v_str.parse().map_err(|e| {
            err(
                ErrorKind::Invalid,
                format!("invalid {flag} entry {part:?}: {e}"),
            )
        })?;
        if !v.is_finite() || !(0.0..=100.0).contains(&v) {
            return Err(bad());
        }
        out.push((key, if v > 0.0 { Some(v) } else { None }));
    }
    Ok(out)
}

/// Eviction configuration (the `eviction*` kubelet configuration fields).
#[derive(Clone, Debug, PartialEq)]
pub struct EvictionConfig {
    /// Hard and soft thresholds.
    pub thresholds: Vec<Threshold>,
    /// `evictionPressureTransitionPeriod` (default 5 m).
    pub pressure_transition_period: Duration,
    /// `evictionMaxPodGracePeriod` seconds (default 0).
    pub max_pod_grace_period: i64,
    /// Housekeeping interval (upstream `evictionMonitoringPeriod`, 10 s).
    pub monitoring_interval: Duration,
    /// Linux PSI gate settings (appended for mechanical merge).
    pub psi: PsiConfig,
}

impl Default for EvictionConfig {
    /// Upstream `DefaultEvictionHard` (Linux).
    fn default() -> Self {
        let hard = "memory.available<100Mi,nodefs.available<10%,nodefs.inodesFree<5%,\
                    imagefs.available<15%,imagefs.inodesFree<5%";
        Self {
            thresholds: parse_thresholds(hard, "", "", "").unwrap_or_default(),
            pressure_transition_period: Duration::from_secs(300),
            max_pod_grace_period: 0,
            monitoring_interval: Duration::from_secs(10),
            psi: PsiConfig::default(),
        }
    }
}

/// Raw kubelet `--eviction-*` flag values, in the kubelet's own syntax.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EvictionFlags {
    /// `--eviction-hard` (`None` = upstream defaults; `Some` replaces them).
    pub hard: Option<String>,
    /// `--eviction-soft`.
    pub soft: String,
    /// `--eviction-soft-grace-period`.
    pub soft_grace_period: String,
    /// `--eviction-minimum-reclaim`.
    pub minimum_reclaim: String,
    /// `--eviction-pressure-transition-period` (Go duration).
    pub pressure_transition_period: Option<String>,
    /// `--eviction-max-pod-grace-period` (seconds).
    pub max_pod_grace_period: Option<i64>,
    /// Housekeeping interval (Go duration; upstream's is a fixed 10 s).
    pub monitoring_interval: Option<String>,
    /// `--eviction-psi-accelerate` (`memory=20,io=20`, `0`/`off` disables).
    pub psi_accelerate: Option<String>,
    /// `--eviction-psi-min` (`memory=10,io=10`, `0`/`off` disables).
    pub psi_min: Option<String>,
}

impl EvictionFlags {
    /// Records one `--eviction-*` flag; `false` when `flag` is none of them.
    /// [`Self::build`] checks every value but the pod grace period's.
    ///
    /// # Errors
    /// A malformed or negative `--eviction-max-pod-grace-period`.
    pub fn apply(&mut self, flag: &str, value: &str) -> Result<bool> {
        match flag {
            "--eviction-hard" => self.hard = Some(value.to_owned()),
            "--eviction-soft" => value.clone_into(&mut self.soft),
            "--eviction-soft-grace-period" => value.clone_into(&mut self.soft_grace_period),
            "--eviction-minimum-reclaim" => value.clone_into(&mut self.minimum_reclaim),
            "--eviction-pressure-transition-period" => {
                self.pressure_transition_period = Some(value.to_owned());
            }
            "--eviction-max-pod-grace-period" => {
                let secs = value.parse::<i64>().ok().filter(|s| *s >= 0);
                self.max_pod_grace_period =
                    Some(secs.ok_or_else(|| {
                        err(ErrorKind::Invalid, format!("invalid {flag} {value:?}"))
                    })?);
            }
            "--eviction-monitoring-period" => self.monitoring_interval = Some(value.to_owned()),
            "--eviction-psi-accelerate" => self.psi_accelerate = Some(value.to_owned()),
            "--eviction-psi-min" => self.psi_min = Some(value.to_owned()),
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// The configuration these flags describe.
    ///
    /// # Errors
    /// See [`parse_thresholds`]; malformed or zero durations.
    pub fn build(&self) -> Result<EvictionConfig> {
        let mut cfg = EvictionConfig::default();
        let duration = |what: &str, s: &str| {
            parse_go_duration(s)
                .filter(|d| !d.is_zero())
                .ok_or_else(|| err(ErrorKind::Invalid, format!("invalid {what} {s:?}")))
        };
        let soft = parse_thresholds(
            "",
            &self.soft,
            &self.soft_grace_period,
            &self.minimum_reclaim,
        )?;
        match &self.hard {
            Some(hard) => {
                cfg.thresholds = parse_thresholds(hard, "", "", &self.minimum_reclaim)?;
            }
            None if !self.minimum_reclaim.is_empty() => {
                // Apply the min-reclaim values to the default hard thresholds.
                for (sig, v) in parse_pairs(&self.minimum_reclaim, '=')? {
                    let v = ThresholdValue::parse_min_reclaim(sig, v)?;
                    for t in cfg.thresholds.iter_mut().filter(|t| t.signal == sig) {
                        t.min_reclaim = Some(v);
                    }
                }
            }
            None => {}
        }
        cfg.thresholds.extend(soft);
        if let Some(p) = &self.pressure_transition_period {
            cfg.pressure_transition_period = duration("eviction pressure transition period", p)?;
        }
        if let Some(g) = self.max_pod_grace_period {
            cfg.max_pod_grace_period = g;
        }
        if let Some(i) = &self.monitoring_interval {
            cfg.monitoring_interval = duration("eviction monitoring period", i)?;
        }
        if let Some(expr) = &self.psi_accelerate {
            for (res, v) in parse_psi_expr(expr, "--eviction-psi-accelerate")? {
                match res {
                    "memory" => cfg.psi.accelerate_memory_some_avg10 = v,
                    "io" => cfg.psi.accelerate_io_some_avg10 = v,
                    _ => {}
                }
            }
        }
        if let Some(expr) = &self.psi_min {
            for (res, v) in parse_psi_expr(expr, "--eviction-psi-min")? {
                match res {
                    "memory" => cfg.psi.min_memory_some_avg10 = v,
                    "io" => cfg.psi.min_io_some_avg10 = v,
                    _ => {}
                }
            }
        }
        Ok(cfg)
    }
}

fn parse_pairs(expr: &str, sep: char) -> Result<Vec<(Signal, &str)>> {
    let mut out = Vec::new();
    for part in expr.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let bad = || {
            err(
                ErrorKind::Invalid,
                format!("invalid eviction expression {part:?}"),
            )
        };
        let (sig, val) = part.split_once(sep).ok_or_else(bad)?;
        out.push((Signal::parse(sig.trim()).ok_or_else(bad)?, val.trim()));
    }
    Ok(out)
}

fn parse_go_duration(s: &str) -> Option<Duration> {
    let mut total = Duration::ZERO;
    let mut rest = s;
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let (num, tail) = rest.split_at(digits);
        let n: f64 = num.parse().ok()?;
        let (unit, len) = if tail.starts_with("ms") {
            (0.001, 2)
        } else if tail.starts_with('s') {
            (1.0, 1)
        } else if tail.starts_with('m') {
            (60.0, 1)
        } else if tail.starts_with('h') {
            (3600.0, 1)
        } else {
            return None;
        };
        total += Duration::try_from_secs_f64(n * unit).ok()?;
        rest = tail.get(len..)?;
    }
    Some(total)
}

/// Parses the kubelet `--eviction-hard`, `--eviction-soft`,
/// `--eviction-soft-grace-period` and `--eviction-minimum-reclaim` syntaxes
/// (upstream `ParseThresholdConfig`).
///
/// # Errors
/// Unknown signals, malformed values, a soft threshold without a grace period.
pub fn parse_thresholds(
    hard: &str,
    soft: &str,
    soft_grace: &str,
    min_reclaim: &str,
) -> Result<Vec<Threshold>> {
    let mut reclaim = BTreeMap::new();
    for (sig, v) in parse_pairs(min_reclaim, '=')? {
        reclaim.insert(sig, ThresholdValue::parse_min_reclaim(sig, v)?);
    }
    let mut grace = BTreeMap::new();
    for (sig, v) in parse_pairs(soft_grace, '=')? {
        let d = parse_go_duration(v)
            .ok_or_else(|| err(ErrorKind::Invalid, format!("invalid grace period {v:?}")))?;
        grace.insert(sig, d);
    }
    let mut out = Vec::new();
    for (sig, v) in parse_pairs(hard, '<')? {
        let Some(val) = ThresholdValue::parse_threshold(sig, v)? else {
            continue;
        };
        out.push(Threshold {
            signal: sig,
            value: val,
            grace: Duration::ZERO,
            min_reclaim: reclaim.get(&sig).copied(),
        });
    }
    for (sig, v) in parse_pairs(soft, '<')? {
        // Upstream `parseThresholdStatement` ignores 0% and 100% before soft
        // grace period validation, so disabled soft thresholds need no grace.
        let Some(val) = ThresholdValue::parse_threshold(sig, v)? else {
            continue;
        };
        let g = grace
            .get(&sig)
            .copied()
            .filter(|g| !g.is_zero())
            .ok_or_else(|| {
                err(
                    ErrorKind::Invalid,
                    format!(
                        "grace period must be specified for the soft eviction threshold {}",
                        sig.name()
                    ),
                )
            })?;
        out.push(Threshold {
            signal: sig,
            value: val,
            grace: g,
            min_reclaim: reclaim.get(&sig).copied(),
        });
    }
    Ok(out)
}

/// One observed signal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Available amount.
    pub available: i64,
    /// Total capacity.
    pub capacity: i64,
    /// When the underlying stat was sampled (`None` = now).
    pub time: Option<SystemTime>,
}

/// Usage of one pod.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PodUsage {
    /// Memory working set (bytes).
    pub memory_working_set: u64,
    /// Local ephemeral storage (bytes), when the provider accounts it.
    pub disk_bytes: Option<u64>,
    /// Inodes used, when the provider accounts them.
    pub inodes: Option<u64>,
    /// Process count.
    pub processes: u64,
    /// Memory working set per container.
    pub containers: Vec<(String, u64)>,
    /// `true` when `memory_working_set` was not sampled (e.g. disk-only stats
    /// on an external runtime without a pinned cgroup root).
    pub memory_missing: bool,
    /// `true` when `processes` was not sampled.
    pub processes_missing: bool,
}

/// Linux pressure-stall information (`/proc/pressure/*`, `some avg10` in
/// percent). Consumed by [`EvictionManager`] according to [`PsiConfig`];
/// when a resource's PSI reading is `None` (unavailable on the kernel), the
/// manager falls back to exact upstream v1.37.3 threshold semantics.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Psi {
    /// `memory` `some avg10` (`None` when `/proc/pressure/memory` is unavailable).
    pub memory_some_avg10: Option<f32>,
    /// `io` `some avg10` (`None` when `/proc/pressure/io` is unavailable).
    pub io_some_avg10: Option<f32>,
    /// `cpu` `some avg10` (`None` when `/proc/pressure/cpu` is unavailable).
    pub cpu_some_avg10: Option<f32>,
}

/// One stats sample (upstream `statsapi.Summary`, reduced to what eviction reads).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Summary {
    /// Node-level signal observations.
    pub observations: BTreeMap<Signal, Observation>,
    /// Usage by pod, keyed `<namespace>/<name>`.
    pub pods: HashMap<String, PodUsage>,
    /// PSI, when available.
    pub psi: Option<Psi>,
}

/// Source of [`Summary`] samples (called on a blocking thread).
pub trait SummaryProvider: Send + Sync + 'static {
    /// Takes a fresh sample.
    ///
    /// # Errors
    /// The stats could not be read (the eviction pass is skipped).
    fn summary(&self) -> Result<Summary>;

    /// Usage of one pod that [`Self::summary`] did not already report
    /// (sources that read per-pod cgroups need the pod to find them).
    fn pod_usage(&self, _pod: &v1::Pod) -> Option<PodUsage> {
        None
    }

    /// `true` when `imagefs` resides on a separate filesystem device from
    /// `nodefs` (upstream `DiskInfoProvider::HasDedicatedImageFs`).
    /// When `false` (shared filesystem), both `nodefs.*` and `imagefs.*`
    /// pressure run dead-container + unused-image reclamation.
    fn dedicated_image_fs(&self) -> bool {
        false
    }
}

/// Populates [`Summary::pods`] with [`SummaryProvider::pod_usage`] for every
/// pod in `pods` that `summary` does not already cover.
pub fn populate_pod_usage<P: AsPod>(
    provider: &dyn SummaryProvider,
    summary: &mut Summary,
    pods: &[P],
) {
    for p in pods {
        if let Entry::Vacant(slot) = summary.pods.entry(pod_key(p.pod())) {
            if let Some(u) = provider.pod_usage(p.pod()) {
                slot.insert(u);
            }
        }
    }
}

/// One full sample: [`SummaryProvider::summary`] completed with
/// [`SummaryProvider::pod_usage`] of every pod in `pods` it did not cover.
///
/// # Errors
/// See [`SummaryProvider::summary`].
pub fn sample<P: AsPod>(provider: &dyn SummaryProvider, pods: &[P]) -> Result<Summary> {
    let mut s = provider.summary()?;
    populate_pod_usage(provider, &mut s, pods);
    Ok(s)
}

/// Trusted ingestion channel of a pod (upstream `pkg/kubelet/config/config.go`
/// `source` assignment). Never derived from caller-supplied
/// `metadata.annotations`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum PodSource {
    /// Ingested from the Kubernetes API server watch/informer.
    #[default]
    Api,
    /// Ingested from a local static-pod manifest (file / HTTP config channel).
    Static,
    /// A kubelet-created mirror pod for a local static pod.
    Mirror,
}

/// A pod paired with its trusted ingestion [`PodSource`].
#[derive(Clone, Debug)]
pub struct SourcedPod<P> {
    /// The pod object.
    pub pod: P,
    /// Trusted ingestion channel assigned by the kubelet.
    pub source: PodSource,
}

/// Anything that holds a pod (lets the ranking work on `Arc<Pod>` and on
/// the kubelet's typed API objects alike).
pub trait AsPod {
    /// The pod.
    fn pod(&self) -> &v1::Pod;
    /// Trusted ingestion source of this pod (defaults to [`PodSource::Api`]).
    fn source(&self) -> PodSource {
        PodSource::Api
    }
}

impl AsPod for Arc<v1::Pod> {
    fn pod(&self) -> &v1::Pod {
        self
    }
}

impl AsPod for Arc<crate::api::PodObj> {
    fn pod(&self) -> &v1::Pod {
        &self.0
    }
}

impl<P: AsPod> AsPod for SourcedPod<P> {
    fn pod(&self) -> &v1::Pod {
        self.pod.pod()
    }

    fn source(&self) -> PodSource {
        self.source
    }
}

/// An eviction handed to the victim's pod worker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvictionRequest {
    /// Victim UID.
    pub uid: String,
    /// `status.message`, event and `DisruptionTarget` message.
    pub message: String,
    /// Grace period override.
    pub grace: Duration,
    /// Signal that triggered the eviction.
    pub signal: Signal,
}

#[derive(Debug, Default)]
struct State {
    /// Index into `config.thresholds` → first time it was observed met.
    first_observed: BTreeMap<usize, SystemTime>,
    last_observed: BTreeMap<Pressure, SystemTime>,
    thresholds_met: Vec<usize>,
    last_observations: BTreeMap<Signal, Observation>,
    conditions: Vec<Pressure>,
    requests: HashMap<String, EvictionRequest>,
}

/// See the module documentation.
pub struct EvictionManager {
    config: EvictionConfig,
    state: Mutex<State>,
    provider: Mutex<Option<Arc<dyn SummaryProvider>>>,
}

impl core::fmt::Debug for EvictionManager {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EvictionManager")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

fn pod_key(p: &v1::Pod) -> String {
    format!("{}/{}", p.metadata.namespace, p.metadata.name)
}

/// Upstream `kubelettypes.IsCriticalPod` for an API-ingested pod (checks
/// priority only; caller-supplied `kubernetes.io/config.{source,mirror}`
/// annotations are never trusted as proof of static/mirror provenance).
#[must_use]
pub fn is_critical_pod(p: &v1::Pod) -> bool {
    is_critical_pod_with_source(p, PodSource::Api)
}

/// Upstream `kubelettypes.IsCriticalPod` using the trusted ingestion
/// [`PodSource`] assigned by the kubelet's config channel.
#[must_use]
pub fn is_critical_pod_with_source(p: &v1::Pod, source: PodSource) -> bool {
    matches!(source, PodSource::Static | PodSource::Mirror)
        || p.spec
            .priority
            .is_some_and(|x| x >= SYSTEM_CRITICAL_PRIORITY)
}

fn cmp_bool(a: bool, b: bool) -> core::cmp::Ordering {
    // Upstream `cmpBool`: `true` sorts first.
    b.cmp(&a)
}

fn priority(p: &v1::Pod) -> i32 {
    p.spec.priority.unwrap_or(0)
}

/// Upstream `rankMemoryPressure`: `orderedBy(exceedMemoryRequests, priority,
/// memory)` — pods whose working set exceeds their memory request first,
/// then lower priority first, then by how far usage exceeds the request.
/// Pods without stats sort first (upstream `cmpBool(!found, …)`); ties
/// (including two pods both missing stats) continue through `priority` and
/// `memory`.
pub fn rank_memory_pressure<P: AsPod>(pods: &mut [P], s: &Summary) {
    let info = |p: &v1::Pod| {
        let request = pod_requests(p).1;
        s.pods
            .get(&pod_key(p))
            .filter(|u| !u.memory_missing)
            .map(|u| {
                let usage = i64::try_from(u.memory_working_set).unwrap_or(i64::MAX);
                (usage > request, usage.saturating_sub(request))
            })
    };
    pods.sort_by(|a, b| {
        let (pa, pb) = (a.pod(), b.pod());
        let (ia, ib) = (info(pa), info(pb));
        let exceed = match (ia, ib) {
            (Some((ea, _)), Some((eb, _))) => cmp_bool(ea, eb),
            _ => cmp_bool(ia.is_none(), ib.is_none()),
        };
        exceed
            .then_with(|| priority(pa).cmp(&priority(pb)))
            .then_with(|| match (ia, ib) {
                (Some((_, oa)), Some((_, ob))) => ob.cmp(&oa),
                _ => cmp_bool(ia.is_none(), ib.is_none()),
            })
    });
}

/// Upstream `rankPIDPressure`: `orderedBy(priority, process)`.
pub fn rank_pid_pressure<P: AsPod>(pods: &mut [P], s: &Summary) {
    let procs = |p: &v1::Pod| {
        s.pods
            .get(&pod_key(p))
            .filter(|u| !u.processes_missing)
            .map(|u| u.processes)
    };
    pods.sort_by(|a, b| {
        let (a, b) = (a.pod(), b.pod());
        priority(a)
            .cmp(&priority(b))
            .then_with(|| match (procs(a), procs(b)) {
                (Some(pa), Some(pb)) => pb.cmp(&pa),
                (a, b) => cmp_bool(a.is_none(), b.is_none()),
            })
    });
}

/// Pod ephemeral-storage request (pod-level when set, else container + init sum/max).
fn pod_ephemeral_storage_request(p: &v1::Pod) -> i64 {
    let get = |r: &v1::ResourceRequirements| {
        r.requests
            .as_ref()
            .and_then(|m| m.get("ephemeral-storage"))
            .and_then(Quantity::as_bytes_i64)
            .unwrap_or(0)
    };
    if let Some(pod_res) = p.spec.resources.as_deref() {
        let pod_req = get(pod_res);
        if pod_req > 0 {
            return pod_req;
        }
    }
    let app_sum = p
        .spec
        .containers
        .iter()
        .flatten()
        .map(|c| get(&c.resources))
        .fold(0i64, i64::saturating_add);
    let mut sidecar_sum = 0i64;
    let mut max_init = 0i64;
    for c in &p.spec.init_containers {
        let req = get(&c.resources);
        if crate::status::is_sidecar(c) {
            sidecar_sum = sidecar_sum.saturating_add(req);
            max_init = max_init.max(sidecar_sum);
        } else {
            max_init = max_init.max(sidecar_sum.saturating_add(req));
        }
    }
    app_sum.saturating_add(sidecar_sum).max(max_init)
}

/// Pod ephemeral-storage limit: upstream `resourcehelper.PodLimits`
/// (`AggregateContainerLimits`): app containers plus restartable sidecars,
/// maxed against each regular init container and its preceding sidecars.
fn pod_ephemeral_storage_limit(p: &v1::Pod) -> Option<i64> {
    let get = |r: &v1::ResourceRequirements| {
        r.limits
            .as_ref()
            .and_then(|m| m.get("ephemeral-storage"))
            .and_then(Quantity::as_bytes_i64)
    };
    let add = |dst: &mut Option<i64>, v: Option<i64>| {
        if let Some(v) = v {
            *dst = Some(dst.unwrap_or(0).saturating_add(v));
        }
    };
    let max = |dst: &mut Option<i64>, v: Option<i64>| {
        if let Some(v) = v {
            *dst = Some(dst.map_or(v, |cur| cur.max(v)));
        }
    };
    let mut total = None;
    for c in p.spec.containers.iter().flatten() {
        add(&mut total, get(&c.resources));
    }
    let mut sidecars = None;
    let mut inits = None;
    for c in &p.spec.init_containers {
        let own = get(&c.resources);
        if crate::status::is_sidecar(c) {
            add(&mut total, own);
            add(&mut sidecars, own);
            max(&mut inits, sidecars);
        } else {
            let mut tmp = own;
            add(&mut tmp, sidecars);
            max(&mut inits, tmp);
        }
    }
    max(&mut total, inits);
    total
}

/// Upstream `rankDiskPressureFunc`: `orderedBy(exceedDiskRequests, priority,
/// disk)`; `inodes` ranks by inode usage (no request to compare with).
/// Missing disk/inode samples are treated as absent (never substituted with
/// zero), and ties fall through to `priority`.
pub fn rank_disk_pressure<P: AsPod>(pods: &mut [P], s: &Summary, inodes: bool) {
    let info = |p: &v1::Pod| {
        let u = s.pods.get(&pod_key(p))?;
        let used = if inodes { u.inodes? } else { u.disk_bytes? };
        let used = i64::try_from(used).unwrap_or(i64::MAX);
        let req = if inodes {
            0
        } else {
            pod_ephemeral_storage_request(p)
        };
        Some((used > req, used.saturating_sub(req)))
    };
    pods.sort_by(|a, b| {
        let (pa, pb) = (a.pod(), b.pod());
        let (ia, ib) = (info(pa), info(pb));
        let exceed = match (ia, ib) {
            (Some((ea, _)), Some((eb, _))) => cmp_bool(ea, eb),
            _ => cmp_bool(ia.is_none(), ib.is_none()),
        };
        exceed
            .then_with(|| priority(pa).cmp(&priority(pb)))
            .then_with(|| match (ia, ib) {
                (Some((_, oa)), Some((_, ob))) => ob.cmp(&oa),
                _ => cmp_bool(ia.is_none(), ib.is_none()),
            })
    });
}

fn format_quantity(signal: Signal, v: i64) -> String {
    let fmt = match signal.resource() {
        "memory" | "ephemeral-storage" => Format::BinarySI,
        _ => Format::DecimalSI,
    };
    let q = Quantity::new(v, fmt);
    if q.as_str().is_empty() {
        "0".to_owned()
    } else {
        q.as_str().to_owned()
    }
}

/// Upstream `evictionMessage` (without the event annotations).
fn eviction_message(
    t: &Threshold,
    obs: Option<&Observation>,
    pod: &v1::Pod,
    s: &Summary,
) -> String {
    let resource = t.signal.resource();
    let mut m = format!("The node was low on resource: {resource}. ");
    if let Some(o) = obs {
        {
            let piece = format!(
                "Threshold quantity: {}, available: {}. ",
                format_quantity(t.signal, t.value.quantity(o.capacity)),
                format_quantity(t.signal, o.available),
            );
            m.push_str(&piece);
        }
    }
    if resource != "memory" {
        return m;
    }
    let Some(usage) = s.pods.get(&pod_key(pod)) else {
        return m;
    };
    let specs = pod
        .spec
        .containers
        .iter()
        .flatten()
        .chain(&pod.spec.init_containers);
    for c in specs {
        let Some((_, used)) = usage.containers.iter().find(|(n, _)| *n == c.name) else {
            continue;
        };
        let req = c.resources.requests.as_ref().and_then(|r| r.get("memory"));
        let req_bytes = req.and_then(Quantity::as_bytes_i64).unwrap_or(0);
        let used = i64::try_from(*used).unwrap_or(i64::MAX);
        if used > req_bytes {
            {
                let piece = format!(
                    "Container {} was using {}, request is {}, has larger consumption of memory. ",
                    c.name,
                    format_quantity(t.signal, used),
                    req.map_or("0", |q| if q.as_str().is_empty() {
                        "0"
                    } else {
                        q.as_str()
                    }),
                );
                m.push_str(&piece);
            }
        }
    }
    m
}

fn tolerates_memory_pressure(p: &v1::Pod) -> bool {
    p.spec.tolerations.iter().any(|t| {
        let effect_ok = t.effect.is_empty() || t.effect == "NoSchedule";
        let key_ok = t.key.is_empty() || t.key == "node.kubernetes.io/memory-pressure";
        let op_ok = match t.operator.as_str() {
            "Exists" => true,
            "" | "Equal" => !t.key.is_empty() && t.value.is_empty(),
            _ => false,
        };
        effect_ok && key_ok && op_ok
    })
}

impl EvictionManager {
    /// New manager (inactive until a [`SummaryProvider`] is set).
    #[must_use]
    pub fn new(config: EvictionConfig) -> Self {
        Self {
            config,
            state: Mutex::new(State::default()),
            provider: Mutex::new(None),
        }
    }

    /// Configuration.
    #[must_use]
    pub fn config(&self) -> &EvictionConfig {
        &self.config
    }

    /// Installs the stats source; the kubelet's eviction loop starts using
    /// it on its next tick.
    pub fn set_provider(&self, p: Arc<dyn SummaryProvider>) {
        *self.provider.lock().unwrap_or_else(PoisonError::into_inner) = Some(p);
    }

    /// The installed stats source.
    #[must_use]
    pub fn provider(&self) -> Option<Arc<dyn SummaryProvider>> {
        self.provider
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Node conditions currently reported (upstream `m.nodeConditions`).
    #[must_use]
    pub fn conditions(&self) -> Vec<Pressure> {
        self.lock().conditions.clone()
    }

    /// Upstream `Admit`: rejects new API-ingested pods while the node is under
    /// pressure.
    ///
    /// # Errors
    /// The rejection (`reason: Evicted`).
    pub fn admit(&self, pod: &v1::Pod) -> core::result::Result<(), Rejection> {
        self.admit_with_source(pod, PodSource::Api)
    }

    /// Upstream `Admit` using the trusted ingestion [`PodSource`].
    ///
    /// # Errors
    /// The rejection (`reason: Evicted`).
    pub fn admit_with_source(
        &self,
        pod: &v1::Pod,
        source: PodSource,
    ) -> core::result::Result<(), Rejection> {
        let conds = self.conditions();
        if conds.is_empty() || is_critical_pod_with_source(pod, source) {
            return Ok(());
        }
        if conds == [Pressure::Memory]
            && (rk_api_core::validation::get_pod_qos(pod) != "BestEffort"
                || tolerates_memory_pressure(pod))
        {
            return Ok(());
        }
        let names: Vec<&str> = conds.iter().map(|c| c.condition()).collect();
        Err(Rejection {
            reason: REASON.to_owned(),
            message: format!("The node had condition: [{}]. ", names.join(" ")),
        })
    }

    /// Peeks at the pending eviction of pod `uid` without removing it
    /// (lets the worker checkpoint the decision before consuming it).
    #[must_use]
    pub fn peek_request(&self, uid: &str) -> Option<EvictionRequest> {
        self.lock().requests.get(uid).cloned()
    }

    /// Takes the pending eviction of pod `uid` (called by its worker).
    #[must_use]
    pub fn take_request(&self, uid: &str) -> Option<EvictionRequest> {
        self.lock().requests.remove(uid)
    }

    /// Upstream `thresholdsMet`.
    fn met(&self, candidates: &[usize], s: &Summary, min_reclaim: bool) -> Vec<usize> {
        let mut out = Vec::new();
        for &i in candidates {
            let Some(t) = self.config.thresholds.get(i) else {
                continue;
            };
            let Some(o) = s.observations.get(&t.signal) else {
                continue;
            };
            let mut q = t.value.quantity(o.capacity);
            if let (true, Some(r)) = (min_reclaim, t.min_reclaim) {
                q = q.saturating_add(r.quantity(o.capacity));
            }
            if q > o.available {
                out.push(i);
            }
        }
        out
    }

    /// Phase 1 of [`Self::synchronize`]: evaluates thresholds, updates node
    /// pressure conditions and applies [`PsiConfig`], returning the single
    /// highest-priority threshold that requires reclamation (if any).
    #[must_use]
    pub fn evaluate(&self, now: SystemTime, s: &Summary) -> Option<Threshold> {
        let cfg = &self.config;
        let since = |t: SystemTime| now.duration_since(t).unwrap_or(Duration::ZERO);
        let all: Vec<usize> = (0..cfg.thresholds.len()).collect();
        let mut st = self.lock();

        let mut thresholds = self.met(&all, s, false);
        for i in self.met(&st.thresholds_met, s, true) {
            if !thresholds.contains(&i) {
                thresholds.push(i);
            }
        }
        // thresholdsFirstObservedAt
        let first: BTreeMap<usize, SystemTime> = thresholds
            .iter()
            .map(|i| (*i, st.first_observed.get(i).copied().unwrap_or(now)))
            .collect();
        // nodeConditions + nodeConditionsLastObservedAt + ...ObservedSince
        for i in &thresholds {
            if let Some(t) = cfg.thresholds.get(*i) {
                st.last_observed.insert(t.signal.pressure(), now);
            }
        }
        let conditions: Vec<Pressure> = st
            .last_observed
            .iter()
            .filter(|(_, at)| since(**at) < cfg.pressure_transition_period)
            .map(|(c, _)| *c)
            .collect();
        // thresholdsMetGracePeriod + PSI gate:
        // - `min_*` floor (when configured and PSI is available) gates eviction;
        // - `accelerate_*` (default 20% for soft thresholds when PSI is available)
        //   shortens the soft grace reaction time immediately.
        let mut due: Vec<usize> = first
            .iter()
            .filter(|(i, at)| {
                cfg.thresholds.get(**i).is_some_and(|t| {
                    if !cfg.psi.allows_eviction(t.signal, s.psi) {
                        return false;
                    }
                    since(**at) >= t.grace || (!t.is_hard() && cfg.psi.accelerates(t.signal, s.psi))
                })
            })
            .map(|(i, _)| *i)
            .collect();
        st.conditions = conditions;
        st.first_observed = first;
        st.thresholds_met.clone_from(&due);
        // thresholdsUpdatedStats
        due.retain(|i| {
            let Some(t) = cfg.thresholds.get(*i) else {
                return false;
            };
            let Some(o) = s.observations.get(&t.signal) else {
                return false;
            };
            match (
                st.last_observations.get(&t.signal).and_then(|l| l.time),
                o.time,
            ) {
                (Some(last), Some(cur)) => cur > last,
                _ => true,
            }
        });
        st.last_observations.clone_from(&s.observations);
        // byEvictionPriority: memory is reclaimed first.
        due.sort_by_key(|i| {
            cfg.thresholds.get(*i).map(|t| t.signal) != Some(Signal::MemoryAvailable)
        });
        cfg.thresholds.get(*due.first()?).copied()
    }

    /// Upstream `reclaimNodeLevelResources` post-reclaim check: returns `true`
    /// when a fresh sample taken after node-level reclamation (dead containers
    /// and unused images) satisfies every threshold including `min_reclaim`,
    /// so no pod needs to be evicted.
    #[must_use]
    pub fn thresholds_resolved_after_reclaim(&self, fresh: &Summary) -> bool {
        let all: Vec<usize> = (0..self.config.thresholds.len()).collect();
        self.met(&all, fresh, true).is_empty()
    }

    /// Upstream `localStorageEviction`: checks each active pod's local
    /// ephemeral-storage limit (sum of container limits) against its observed
    /// disk usage and returns an immediate-grace eviction request for the
    /// first non-critical pod exceeding it. EmptyDir `sizeLimit` and
    /// per-container limits use the same pod usage sample and are covered by
    /// the pod-total limit for single-container pods; the pod limit check runs
    /// independently of node-pressure thresholds.
    #[must_use]
    pub fn select_local_storage_victim<P>(
        &self,
        s: &Summary,
        active: &[P],
    ) -> Option<EvictionRequest>
    where
        P: AsPod,
    {
        for p in active {
            let pod = p.pod();
            if is_critical_pod_with_source(pod, p.source()) {
                continue;
            }
            let Some(limit) = pod_ephemeral_storage_limit(pod) else {
                continue;
            };
            let Some(u) = s.pods.get(&pod_key(pod)) else {
                continue;
            };
            let Some(used) = u.disk_bytes else {
                continue;
            };
            let used = i64::try_from(used).unwrap_or(i64::MAX);
            if used > limit {
                let message = format!(
                    "Pod ephemeral local storage usage exceeds the total limit of containers {}. ",
                    format_quantity(Signal::NodeFsAvailable, limit)
                );
                let req = EvictionRequest {
                    uid: pod.metadata.uid.clone(),
                    message,
                    grace: IMMEDIATE_GRACE,
                    signal: Signal::NodeFsAvailable,
                };
                self.lock().requests.insert(req.uid.clone(), req.clone());
                return Some(req);
            }
        }
        None
    }

    /// Phase 3 of [`Self::synchronize`]: ranks `active` pods for `t.signal`,
    /// selects the first non-critical victim, and queues its [`EvictionRequest`].
    pub fn select_victim<P>(
        &self,
        t: Threshold,
        s: &Summary,
        active: &[P],
    ) -> Option<EvictionRequest>
    where
        P: AsPod + Clone,
    {
        let cfg = &self.config;
        let mut ranked: Vec<P> = active.to_vec();
        match t.signal {
            Signal::MemoryAvailable => rank_memory_pressure(&mut ranked, s),
            Signal::PidAvailable => rank_pid_pressure(&mut ranked, s),
            Signal::NodeFsAvailable | Signal::ImageFsAvailable => {
                rank_disk_pressure(&mut ranked, s, false);
            }
            Signal::NodeFsInodesFree | Signal::ImageFsInodesFree => {
                rank_disk_pressure(&mut ranked, s, true);
            }
        }
        let victim = ranked
            .iter()
            .find(|p| !is_critical_pod_with_source(p.pod(), p.source()))?
            .pod();
        let grace = if t.is_hard() {
            IMMEDIATE_GRACE
        } else {
            let max = cfg.max_pod_grace_period;
            let secs = victim
                .spec
                .termination_grace_period_seconds
                .map_or(max, |g| g.min(max));
            Duration::from_secs(u64::try_from(secs).unwrap_or(0))
        };
        let req = EvictionRequest {
            uid: victim.metadata.uid.clone(),
            message: eviction_message(&t, s.observations.get(&t.signal), victim, s),
            grace,
            signal: t.signal,
        };
        self.lock().requests.insert(req.uid.clone(), req.clone());
        Some(req)
    }

    /// One housekeeping pass (upstream `synchronize`) at `now` over the
    /// `active` (admitted, not terminated) pods. Updates the reported node
    /// conditions and returns the single pod to evict, if any; the request
    /// is also queued for the victim's worker.
    pub fn synchronize<P>(
        &self,
        now: SystemTime,
        s: &Summary,
        active: &[P],
    ) -> Option<EvictionRequest>
    where
        P: AsPod + Clone,
    {
        let t = self.evaluate(now, s)?;
        self.select_victim(t, s, active)
    }

    /// Full housekeeping pass with a node-level reclamation hook (upstream
    /// `reclaimNodeLevelResources`): when a disk threshold is due, calls
    /// `reclaim(t.signal)` which returns `Some(fresh_summary)` if any
    /// node-level reclamation ran and re-sampled. If `fresh_summary` resolves
    /// all thresholds (including `min_reclaim`), returns `None` without
    /// evicting any pod; otherwise ranks pods using `fresh_summary`.
    pub fn synchronize_with_reclaim<P, F>(
        &self,
        now: SystemTime,
        s: &Summary,
        active: &[P],
        reclaim: F,
    ) -> Option<EvictionRequest>
    where
        P: AsPod + Clone,
        F: FnOnce(Signal) -> Option<Summary>,
    {
        let t = self.evaluate(now, s)?;
        if matches!(
            t.signal,
            Signal::NodeFsAvailable
                | Signal::NodeFsInodesFree
                | Signal::ImageFsAvailable
                | Signal::ImageFsInodesFree
        ) {
            if let Some(fresh) = reclaim(t.signal) {
                if self.thresholds_resolved_after_reclaim(&fresh) {
                    return None;
                }
                return self.select_victim(t, &fresh, active);
            }
        }
        self.select_victim(t, s, active)
    }
}

/// Host [`SummaryProvider`]: `/proc/meminfo`, `statvfs` of the kubelet root
/// and image directories, `/proc/sys/kernel/pid_max` + `/proc/loadavg`, and
/// `/proc/pressure/*` when the kernel has PSI. Per-pod usage comes from
/// `pods` (the runtime's pod cgroups).
pub struct HostSummaryProvider {
    proc_root: std::path::PathBuf,
    node_fs: std::path::PathBuf,
    image_fs: Option<std::path::PathBuf>,
    pods: Box<PodUsageFn>,
}

/// Per-pod usage lookup of [`HostSummaryProvider`].
type PodUsageFn = dyn Fn(&v1::Pod) -> Option<PodUsage> + Send + Sync;

impl core::fmt::Debug for HostSummaryProvider {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HostSummaryProvider")
            .field("node_fs", &self.node_fs)
            .field("image_fs", &self.image_fs)
            .finish_non_exhaustive()
    }
}

fn meminfo_kb(text: &str, key: &str) -> Option<i64> {
    let line = text
        .lines()
        .find(|l| l.strip_prefix(key).is_some_and(|r| r.starts_with(':')))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// `memory.available` from `/proc/meminfo` text: capacity minus cAdvisor's
/// working set (`MemTotal − MemFree − Inactive(file)`), i.e.
/// `MemFree + Inactive(file)`.
#[must_use]
pub fn memory_observation(meminfo: &str) -> Option<Observation> {
    let total = meminfo_kb(meminfo, "MemTotal")?;
    let free = meminfo_kb(meminfo, "MemFree")?;
    let inactive = meminfo_kb(meminfo, "Inactive(file)").unwrap_or(0);
    Some(Observation {
        available: free
            .saturating_add(inactive)
            .min(total)
            .saturating_mul(1024),
        capacity: total.saturating_mul(1024),
        time: None,
    })
}

/// `pid.available` from `/proc/sys/kernel/pid_max` and `/proc/loadavg` text.
#[must_use]
pub fn pid_observation(pid_max: &str, loadavg: &str) -> Option<Observation> {
    let max: i64 = pid_max.trim().parse().ok()?;
    let running: i64 = loadavg
        .split_whitespace()
        .nth(3)?
        .split_once('/')?
        .1
        .parse()
        .ok()?;
    Some(Observation {
        available: max.saturating_sub(running),
        capacity: max,
        time: None,
    })
}

/// `some avg10` of one `/proc/pressure/<resource>` file.
#[must_use]
pub fn psi_some_avg10(text: &str) -> Option<f32> {
    let line = text.lines().find(|l| l.starts_with("some "))?;
    line.split_whitespace()
        .find_map(|f| f.strip_prefix("avg10="))?
        .parse()
        .ok()
}

/// Converts raw `statvfs` counters into byte and (when `f_files > 0`) inode
/// observations. Filesystems without a fixed inode table (such as btrfs, which
/// reports `f_files == 0`) omit the inode signal rather than reporting zero.
#[must_use]
pub fn fs_observations_from_statvfs(
    f_bavail: u64,
    f_blocks: u64,
    f_frsize: u64,
    f_ffree: u64,
    f_files: u64,
    image: bool,
) -> ((Signal, Observation), Option<(Signal, Observation)>) {
    let n = |x: u64| i64::try_from(x).unwrap_or(i64::MAX);
    let (bytes_sig, inodes_sig) = if image {
        (Signal::ImageFsAvailable, Signal::ImageFsInodesFree)
    } else {
        (Signal::NodeFsAvailable, Signal::NodeFsInodesFree)
    };
    let bytes = (
        bytes_sig,
        Observation {
            available: n(f_bavail.saturating_mul(f_frsize)),
            capacity: n(f_blocks.saturating_mul(f_frsize)),
            time: None,
        },
    );
    let inodes = (f_files > 0).then(|| {
        (
            inodes_sig,
            Observation {
                available: n(f_ffree),
                capacity: n(f_files),
                time: None,
            },
        )
    });
    (bytes, inodes)
}

impl HostSummaryProvider {
    /// Provider over the real `/proc`, the kubelet root directory (`nodefs`)
    /// and the image store (`imagefs`, passed even when sharing the same
    /// filesystem as `nodefs` so `imagefs.*` thresholds stay active).
    pub fn new(
        node_fs: impl Into<std::path::PathBuf>,
        image_fs: Option<std::path::PathBuf>,
        pods: impl Fn(&v1::Pod) -> Option<PodUsage> + Send + Sync + 'static,
    ) -> Self {
        Self {
            proc_root: "/proc".into(),
            node_fs: node_fs.into(),
            image_fs,
            pods: Box::new(pods),
        }
    }

    /// Overrides the `/proc` root (for unprivileged tests rooted at a temp dir).
    #[must_use]
    pub fn with_proc_root(mut self, proc_root: impl Into<std::path::PathBuf>) -> Self {
        self.proc_root = proc_root.into();
        self
    }

    #[cfg(target_os = "linux")]
    fn fs(&self, path: &std::path::Path, out: &mut BTreeMap<Signal, Observation>, image: bool) {
        let Ok(v) = rk_mount::rustix::fs::statvfs(path) else {
            return;
        };
        let (bytes, inodes) = fs_observations_from_statvfs(
            v.f_bavail, v.f_blocks, v.f_frsize, v.f_ffree, v.f_files, image,
        );
        out.insert(bytes.0, bytes.1);
        if let Some((sig, obs)) = inodes {
            out.insert(sig, obs);
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn fs(&self, _path: &std::path::Path, _out: &mut BTreeMap<Signal, Observation>, _image: bool) {}
}

impl SummaryProvider for HostSummaryProvider {
    fn summary(&self) -> Result<Summary> {
        let read = |rel: &str| std::fs::read_to_string(self.proc_root.join(rel));
        let mut s = Summary::default();
        let meminfo =
            read("meminfo").map_err(|e| err(ErrorKind::Runtime, format!("meminfo: {e}")))?;
        if let Some(o) = memory_observation(&meminfo) {
            s.observations.insert(Signal::MemoryAvailable, o);
        }
        if let (Ok(max), Ok(load)) = (read("sys/kernel/pid_max"), read("loadavg")) {
            if let Some(o) = pid_observation(&max, &load) {
                s.observations.insert(Signal::PidAvailable, o);
            }
        }
        self.fs(&self.node_fs, &mut s.observations, false);
        if let Some(p) = &self.image_fs {
            self.fs(p, &mut s.observations, true);
        }
        let psi = |res: &str| {
            read(&format!("pressure/{res}"))
                .ok()
                .and_then(|t| psi_some_avg10(&t))
        };
        let (memory, io, cpu) = (psi("memory"), psi("io"), psi("cpu"));
        if memory.is_some() || io.is_some() || cpu.is_some() {
            s.psi = Some(Psi {
                memory_some_avg10: memory,
                io_some_avg10: io,
                cpu_some_avg10: cpu,
            });
        }
        Ok(s)
    }

    fn pod_usage(&self, pod: &v1::Pod) -> Option<PodUsage> {
        (self.pods)(pod)
    }

    fn dedicated_image_fs(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let Some(img) = &self.image_fs else {
                return false;
            };
            let dev = |p: &std::path::Path| std::fs::metadata(p).map(|m| m.dev()).ok();
            matches!((dev(&self.node_fs), dev(img)), (Some(a), Some(b)) if a != b)
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    //! Ports of upstream `pkg/kubelet/eviction/helpers_test.go` and
    //! `eviction_manager_test.go` cases (named in each test).
    use std::time::UNIX_EPOCH;

    use super::*;

    const MI: i64 = 1 << 20;
    const GI: i64 = 1 << 30;

    fn q(s: &str) -> Quantity {
        Quantity::parse(s).unwrap()
    }

    /// Upstream `newPod` + `newResourceList`: one container with memory
    /// request / limit (empty string = unset).
    fn pod(name: &str, prio: i32, request: &str, limit: &str) -> Arc<v1::Pod> {
        let mut p = v1::Pod::default();
        p.metadata.name = name.to_owned();
        p.metadata.namespace = "ns".to_owned();
        p.metadata.uid = format!("uid-{name}");
        p.spec.priority = Some(prio);
        let rl = |v: &str| {
            (!v.is_empty()).then(|| {
                BTreeMap::from([("memory".to_owned(), q(v)), ("cpu".to_owned(), q("100m"))])
            })
        };
        p.spec.containers = Some(vec![v1::Container {
            name: "c".to_owned(),
            resources: v1::ResourceRequirements {
                requests: rl(request),
                limits: rl(limit),
                ..v1::ResourceRequirements::default()
            },
            ..v1::Container::default()
        }]);
        Arc::new(p)
    }

    fn usage(s: &mut Summary, p: &v1::Pod, mem: i64) {
        let mem = u64::try_from(mem).unwrap();
        s.pods.insert(
            pod_key(p),
            PodUsage {
                memory_working_set: mem,
                containers: vec![("c".to_owned(), mem)],
                ..PodUsage::default()
            },
        );
    }

    fn names(pods: &[Arc<v1::Pod>]) -> Vec<&str> {
        pods.iter().map(|p| p.metadata.name.as_str()).collect()
    }

    /// Upstream `TestOrderedByExceedsRequestMemory`.
    #[test]
    fn ordered_by_exceeds_request_memory() {
        let below = pod("below-requests", -1, "200Mi", "");
        let exceeds = pod("exceeds-requests", 1, "100Mi", "");
        let mut s = Summary::default();
        usage(&mut s, &below, 199 * MI);
        usage(&mut s, &exceeds, 101 * MI);
        let mut pods = vec![below, exceeds];
        rank_memory_pressure(&mut pods, &s);
        assert_eq!(names(&pods), ["exceeds-requests", "below-requests"]);
    }

    /// Upstream `TestOrderedByPriority`.
    #[test]
    fn ordered_by_priority() {
        let low = pod("low-priority", -134, "", "");
        let medium = pod("medium-priority", 1, "", "");
        let high = pod("high-priority", 12534, "", "");
        let mut s = Summary::default();
        for p in [&low, &medium, &high] {
            usage(&mut s, p, 10 * MI);
        }
        let mut pods = vec![high, medium, low];
        rank_memory_pressure(&mut pods, &s);
        assert_eq!(
            names(&pods),
            ["low-priority", "medium-priority", "high-priority"]
        );
    }

    /// Upstream `TestOrderedByMemory` (`pkg/kubelet/eviction/helpers_test.go` ~1147):
    /// exact upstream fixture and expected order (by usage above the request).
    #[test]
    fn ordered_by_memory() {
        let pods_spec = [
            ("best-effort-high", "", "", 500),
            ("best-effort-low", "", "", 300),
            ("burstable-high", "100Mi", "1Gi", 800),
            ("burstable-low", "100Mi", "1Gi", 300),
            ("guaranteed-high", "1Gi", "1Gi", 800),
            ("guaranteed-low", "1Gi", "1Gi", 200),
        ];
        let mut s = Summary::default();
        let mut pods = Vec::new();
        for (name, req, lim, mem) in pods_spec {
            let p = pod(name, 0, req, lim);
            usage(&mut s, &p, mem * MI);
            pods.push(p);
        }
        rank_memory_pressure(&mut pods, &s);
        // Upstream expected order: burstable-high (+700Mi) before
        // best-effort-high (+500Mi), best-effort-low (+300Mi),
        // burstable-low (+200Mi), guaranteed-high (-200Mi), guaranteed-low (-800Mi).
        assert_eq!(
            names(&pods),
            [
                "burstable-high",
                "best-effort-high",
                "best-effort-low",
                "burstable-low",
                "guaranteed-high",
                "guaranteed-low",
            ]
        );
    }

    /// Upstream `TestOrderedbyPriorityMemory`-style composite: exceeding
    /// requests dominates priority, priority dominates usage.
    #[test]
    fn rank_memory_pressure_orders_by_qos_then_priority_then_usage() {
        let cases = [
            ("guaranteed-high-prio", 1, "1Gi", "1Gi", 900),
            ("burstable-under-request", 0, "500Mi", "1Gi", 400),
            ("burstable-over-high-prio", 1, "100Mi", "1Gi", 800),
            ("burstable-over-low-prio", 0, "100Mi", "1Gi", 200),
            ("best-effort-low-prio", 0, "", "", 50),
            ("best-effort-high-prio", 1, "", "", 500),
        ];
        let mut s = Summary::default();
        let mut pods = Vec::new();
        for (name, prio, req, lim, mem) in cases {
            let p = pod(name, prio, req, lim);
            usage(&mut s, &p, mem * MI);
            pods.push(p);
        }
        rank_memory_pressure(&mut pods, &s);
        assert_eq!(
            names(&pods),
            [
                "burstable-over-low-prio",
                "best-effort-low-prio",
                "burstable-over-high-prio",
                "best-effort-high-prio",
                "burstable-under-request",
                "guaranteed-high-prio",
            ]
        );
    }

    /// Upstream `TestOrderedByPriorityProcess`.
    #[test]
    fn ordered_by_priority_process() {
        let mut s = Summary::default();
        let mut pods = Vec::new();
        for (name, prio, procs) in [
            ("p1", 0, 100u64),
            ("p2", 0, 600),
            ("p3", 1, 900),
            ("p4", -1, 10),
        ] {
            let p = pod(name, prio, "", "");
            s.pods.insert(
                pod_key(&p),
                PodUsage {
                    processes: procs,
                    ..PodUsage::default()
                },
            );
            pods.push(p);
        }
        rank_pid_pressure(&mut pods, &s);
        assert_eq!(names(&pods), ["p4", "p2", "p1", "p3"]);
    }

    /// Upstream `TestParseThresholdConfig` (subset).
    #[test]
    fn parse_threshold_config() {
        let t = parse_thresholds(
            "memory.available<150Mi,nodefs.available<10%",
            "memory.available<300Mi",
            "memory.available=30s",
            "memory.available=0,nodefs.available=5%",
        )
        .unwrap();
        assert_eq!(t.len(), 3);
        assert_eq!(t.first().unwrap().value, ThresholdValue::Quantity(150 * MI));
        assert!(t.first().unwrap().is_hard());
        assert_eq!(t.get(1).unwrap().value, ThresholdValue::Percentage(0.1));
        assert_eq!(
            t.get(1).unwrap().min_reclaim,
            Some(ThresholdValue::Percentage(0.05))
        );
        assert_eq!(t.get(2).unwrap().grace, Duration::from_secs(30));
        // "soft thresholds require a grace period", "invalid signal",
        // "negative value" cases.
        assert!(parse_thresholds("", "memory.available<150Mi", "", "").is_err());
        assert!(parse_thresholds("mem.available<150Mi", "", "", "").is_err());
        assert!(parse_thresholds("memory.available<-150Mi", "", "", "").is_err());
        assert!(parse_thresholds("memory.available<-15%", "", "", "").is_err());
        assert_eq!(parse_go_duration("1m30s"), Some(Duration::from_secs(90)));
        assert_eq!(EvictionConfig::default().thresholds.len(), 5);
    }

    fn mem_summary(available: i64) -> Summary {
        let mut s = Summary::default();
        s.observations.insert(
            Signal::MemoryAvailable,
            Observation {
                available,
                capacity: 4 * GI,
                time: None,
            },
        );
        s
    }

    fn manager(hard: &str, soft: &str, grace: &str, reclaim: &str) -> EvictionManager {
        EvictionManager::new(EvictionConfig {
            thresholds: parse_thresholds(hard, soft, grace, reclaim).unwrap(),
            pressure_transition_period: Duration::from_secs(300),
            max_pod_grace_period: 5,
            monitoring_interval: Duration::from_secs(10),
            psi: PsiConfig::default(),
        })
    }

    /// Upstream `TestMemoryPressure` (eviction_manager_test.go): soft
    /// threshold grace, hard threshold, admission, one eviction per pass,
    /// and the pressure transition period.
    #[test]
    #[allow(
        clippy::cognitive_complexity,
        reason = "one upstream scenario, kept in upstream order"
    )]
    fn memory_pressure() {
        let m = manager(
            "memory.available<1Gi",
            "memory.available<2Gi",
            "memory.available=3m",
            "",
        );
        let t0 = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let cases = [
            ("guaranteed-low-priority-high-usage", 0, "1Gi", "1Gi", 900),
            ("burstable-below-requests", 1, "100Mi", "1Gi", 50),
            ("burstable-above-requests", 1, "100Mi", "1Gi", 400),
            ("best-effort-high-priority-high-usage", 2, "", "", 400),
            ("best-effort-low-priority-low-usage", 0, "", "", 100),
        ];
        let mut pods = Vec::new();
        let mut usage_of = HashMap::new();
        for (name, prio, req, lim, mem) in cases {
            let p = pod(name, prio, req, lim);
            usage_of.insert(pod_key(&p), mem * MI);
            pods.push(p);
        }
        let summary = |available: i64| {
            let mut s = mem_summary(available);
            for p in &pods {
                usage(&mut s, p, *usage_of.get(&pod_key(p)).unwrap());
            }
            s
        };
        let best_effort = pod("best-admit", 0, "", "");
        let burstable = pod("burst-admit", 0, "100Mi", "200Mi");

        // No pressure: nothing evicted, everything admitted.
        assert_eq!(m.synchronize(at(0), &summary(3 * GI), &pods), None);
        assert!(m.conditions().is_empty());
        assert!(m.admit(&best_effort).is_ok());

        // Soft threshold met: pressure is reported at once, but nothing is
        // evicted before the grace period elapsed.
        assert_eq!(m.synchronize(at(60), &summary(1500 * MI), &pods), None);
        assert_eq!(m.conditions(), [Pressure::Memory]);
        // Under memory pressure only BestEffort pods are rejected.
        let r = m.admit(&best_effort).unwrap_err();
        assert_eq!(r.reason, "Evicted");
        assert_eq!(r.message, "The node had condition: [MemoryPressure]. ");
        assert!(m.admit(&burstable).is_ok());
        assert_eq!(m.synchronize(at(120), &summary(1500 * MI), &pods), None);

        // Grace period (3 m) elapsed: one pod is evicted with
        // min(maxPodGracePeriod, terminationGracePeriodSeconds).
        let ev = m
            .synchronize(at(60 + 180), &summary(1500 * MI), &pods)
            .unwrap();
        assert_eq!(ev.uid, "uid-best-effort-low-priority-low-usage");
        assert_eq!(ev.grace, Duration::from_secs(5));
        assert_eq!(m.take_request(&ev.uid), Some(ev.clone()));
        assert_eq!(m.take_request(&ev.uid), None);

        // Pressure relieved: the soft threshold's observation is forgotten…
        assert_eq!(m.synchronize(at(300), &summary(3 * GI), &pods), None);
        // …so a new excursion restarts the grace period.
        assert_eq!(m.synchronize(at(310), &summary(1500 * MI), &pods), None);

        // Hard threshold: immediate eviction with a 1 s grace period, and
        // the message names the starved resource, threshold and usage.
        let ev = m.synchronize(at(320), &summary(500 * MI), &pods).unwrap();
        assert_eq!(ev.uid, "uid-best-effort-low-priority-low-usage");
        assert_eq!(ev.grace, IMMEDIATE_GRACE);
        assert_eq!(
            ev.message,
            "The node was low on resource: memory. Threshold quantity: 1Gi, available: 500Mi. \
             Container c was using 100Mi, request is 0, has larger consumption of memory. "
        );

        // Pressure gone: the condition (and admission rejection) persists
        // for the transition period, then clears. No pod is evicted.
        assert_eq!(m.synchronize(at(330), &summary(3 * GI), &pods), None);
        assert_eq!(m.conditions(), [Pressure::Memory]);
        assert!(m.admit(&best_effort).is_err());
        assert_eq!(m.synchronize(at(320 + 299), &summary(3 * GI), &pods), None);
        assert_eq!(m.conditions(), [Pressure::Memory]);
        assert_eq!(m.synchronize(at(320 + 301), &summary(3 * GI), &pods), None);
        assert!(m.conditions().is_empty());
        assert!(m.admit(&best_effort).is_ok());
    }

    /// Upstream `localStorageEviction` pod ephemeral-storage limit: exceeding
    /// the summed container limit evicts immediately even with no node
    /// pressure threshold met.
    #[test]
    fn ephemeral_storage_limit_evicts_without_node_pressure() {
        let m = manager("memory.available<1Gi", "", "", "");
        let mut p = (*pod("disk-hog", 0, "", "")).clone();
        p.spec.containers.as_mut().unwrap()[0].resources = v1::ResourceRequirements {
            limits: Some(BTreeMap::from([("ephemeral-storage".to_owned(), q("5Mi"))])),
            ..v1::ResourceRequirements::default()
        };
        let p = Arc::new(p);
        let pods = vec![p.clone()];
        let mut s = mem_summary(3 * GI);
        s.pods.insert(
            pod_key(&p),
            PodUsage {
                disk_bytes: Some(6 * 1024 * 1024),
                ..PodUsage::default()
            },
        );
        assert_eq!(m.synchronize(UNIX_EPOCH, &s, &pods), None, "no pressure");
        let req = m
            .select_local_storage_victim(&s, &pods)
            .expect("ephemeral-storage limit exceeded");
        assert_eq!(req.uid, "uid-disk-hog");
        assert_eq!(req.grace, IMMEDIATE_GRACE);
        assert!(
            req.message.contains("5Mi") && req.message.contains("ephemeral local storage"),
            "{}",
            req.message
        );
        assert_eq!(m.take_request(&req.uid), Some(req));

        // Below the limit no request is produced.
        s.pods.get_mut(&pod_key(&p)).unwrap().disk_bytes = Some(4 * 1024 * 1024);
        assert!(m.select_local_storage_victim(&s, &pods).is_none());
    }

    /// Upstream `TestMinReclaim`: after an eviction the threshold stays
    /// "met" until `available >= threshold + minReclaim`.
    #[test]
    fn min_reclaim() {
        let m = manager("memory.available<1Gi", "", "", "memory.available=500Mi");
        let t0 = UNIX_EPOCH + Duration::from_secs(5);
        let p = pod("victim", 0, "", "");
        let pods = vec![p.clone()];
        let summary = |available: i64| {
            let mut s = mem_summary(available);
            usage(&mut s, &p, 100 * MI);
            s
        };
        assert!(m.synchronize(t0, &summary(500 * MI), &pods).is_some());
        // Above the threshold but below threshold + minReclaim: still evicting.
        assert!(
            m.synchronize(t0 + Duration::from_secs(10), &summary(1200 * MI), &pods)
                .is_some()
        );
        // Reclaim satisfied.
        assert!(
            m.synchronize(t0 + Duration::from_secs(20), &summary(2 * GI), &pods)
                .is_none()
        );
    }

    /// Upstream `TestAdmitUnderNodeConditions` + `TestCriticalPodsAreNotEvicted`.
    #[test]
    fn critical_pods_are_never_evicted_and_disk_pressure_rejects_everything() {
        let m = manager("memory.available<1Gi,nodefs.available<1Gi", "", "", "");
        let t0 = UNIX_EPOCH + Duration::from_secs(5);
        let mut critical = (*pod("critical", SYSTEM_CRITICAL_PRIORITY, "", "")).clone();
        critical.spec.priority = Some(SYSTEM_CRITICAL_PRIORITY);
        let static_pod = (*pod("static", 0, "", "")).clone();
        let mirror_pod = (*pod("mirror", 0, "", "")).clone();
        let pods = vec![
            SourcedPod {
                pod: Arc::new(critical.clone()),
                source: PodSource::Api,
            },
            SourcedPod {
                pod: Arc::new(static_pod.clone()),
                source: PodSource::Static,
            },
            SourcedPod {
                pod: Arc::new(mirror_pod.clone()),
                source: PodSource::Mirror,
            },
        ];
        let mut s = mem_summary(100 * MI);
        for p in &pods {
            usage(&mut s, p.pod(), 800 * MI);
        }
        assert_eq!(m.synchronize(t0, &s, &pods), None, "nothing evictable");
        s.observations.insert(
            Signal::NodeFsAvailable,
            Observation {
                available: MI,
                capacity: 100 * GI,
                time: None,
            },
        );
        assert_eq!(m.synchronize(t0, &s, &pods), None);
        assert_eq!(m.conditions(), [Pressure::Memory, Pressure::Disk]);
        // Disk pressure rejects every non-critical pod, whatever its QoS.
        let guaranteed = pod("g", 0, "1Gi", "1Gi");
        let r = m.admit(&guaranteed).unwrap_err();
        assert_eq!(
            r.message,
            "The node had condition: [MemoryPressure DiskPressure]. "
        );
        assert!(m.admit(&critical).is_ok());
        assert!(m.admit_with_source(&static_pod, PodSource::Static).is_ok());
        assert!(m.admit_with_source(&mirror_pod, PodSource::Mirror).is_ok());
        // A BestEffort pod tolerating the memory-pressure taint is admitted
        // under memory pressure alone.
        let m = manager("memory.available<1Gi", "", "", "");
        assert_eq!(m.synchronize(t0, &mem_summary(100 * MI), &pods), None);
        let mut tolerant = (*pod("tolerant", 0, "", "")).clone();
        tolerant.spec.tolerations = vec![v1::Toleration {
            key: "node.kubernetes.io/memory-pressure".to_owned(),
            operator: "Exists".to_owned(),
            effect: "NoSchedule".to_owned(),
            ..v1::Toleration::default()
        }];
        assert!(m.admit(&tolerant).is_ok());
        assert!(m.admit(&pod("intolerant", 0, "", "")).is_err());
    }

    /// Upstream `TestThresholdsUpdatedStats`: a threshold is only acted on
    /// again once its stats were refreshed.
    #[test]
    fn stale_stats_never_evict_twice() {
        let m = manager("memory.available<1Gi", "", "", "");
        let t0 = UNIX_EPOCH + Duration::from_secs(50);
        let p = pod("victim", 0, "", "");
        let pods = vec![p.clone()];
        let mut s = mem_summary(100 * MI);
        usage(&mut s, &p, 100 * MI);
        s.observations
            .get_mut(&Signal::MemoryAvailable)
            .unwrap()
            .time = Some(t0);
        assert!(m.synchronize(t0, &s, &pods).is_some());
        assert!(
            m.synchronize(t0 + Duration::from_secs(10), &s, &pods)
                .is_none(),
            "same sample"
        );
        s.observations
            .get_mut(&Signal::MemoryAvailable)
            .unwrap()
            .time = Some(t0 + Duration::from_secs(15));
        assert!(
            m.synchronize(t0 + Duration::from_secs(20), &s, &pods)
                .is_some()
        );
    }

    /// Upstream `TestPIDPressure` / `TestDiskPressureNodeFs` (signal →
    /// condition and ranking selection); memory is reclaimed first.
    #[test]
    fn pid_and_disk_signals_drive_their_conditions() {
        let m = manager(
            "pid.available<1000,nodefs.inodesFree<5%,memory.available<1Gi",
            "",
            "",
            "",
        );
        let t0 = UNIX_EPOCH + Duration::from_secs(50);
        let (a, b) = (pod("few-procs", 0, "", ""), pod("many-procs", 0, "", ""));
        let pods = vec![a.clone(), b.clone()];
        let mut s = Summary::default();
        s.pods.insert(
            pod_key(&a),
            PodUsage {
                processes: 5,
                inodes: Some(900),
                ..PodUsage::default()
            },
        );
        s.pods.insert(
            pod_key(&b),
            PodUsage {
                processes: 700,
                inodes: Some(10),
                ..PodUsage::default()
            },
        );
        s.observations.insert(
            Signal::PidAvailable,
            Observation {
                available: 10,
                capacity: 32768,
                time: None,
            },
        );
        let ev = m.synchronize(t0, &s, &pods).unwrap();
        assert_eq!(
            (ev.uid.as_str(), ev.signal),
            ("uid-many-procs", Signal::PidAvailable)
        );
        assert_eq!(
            ev.message,
            "The node was low on resource: pids. Threshold quantity: 1k, available: 10. "
        );
        assert_eq!(m.conditions(), [Pressure::Pid]);
        s.observations.clear();
        s.observations.insert(
            Signal::NodeFsInodesFree,
            Observation {
                available: 100,
                capacity: 10_000,
                time: None,
            },
        );
        let ev = m.synchronize(t0, &s, &pods).unwrap();
        assert_eq!(
            (ev.uid.as_str(), ev.signal),
            ("uid-few-procs", Signal::NodeFsInodesFree)
        );
        assert_eq!(m.conditions(), [Pressure::Disk, Pressure::Pid]);
        s.observations.insert(
            Signal::MemoryAvailable,
            Observation {
                available: MI,
                capacity: 4 * GI,
                time: None,
            },
        );
        assert_eq!(
            m.synchronize(t0, &s, &pods).unwrap().signal,
            Signal::MemoryAvailable
        );
    }

    #[test]
    fn host_text_parsers() {
        let meminfo = "MemTotal:       16000000 kB\nMemFree:         1000000 kB\n\
                       MemAvailable:    9000000 kB\nInactive(file):  2000000 kB\n";
        let o = memory_observation(meminfo).unwrap();
        assert_eq!(
            (o.available, o.capacity),
            (3_000_000 * 1024, 16_000_000 * 1024)
        );
        let o = pid_observation("4194304\n", "0.52 0.41 0.30 3/1234 99999\n").unwrap();
        assert_eq!((o.available, o.capacity), (4_194_304 - 1234, 4_194_304));
        let psi = "some avg10=1.50 avg60=0.20 avg300=0.00 total=12345\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=1\n";
        assert_eq!(psi_some_avg10(psi), Some(1.5));
        assert_eq!(psi_some_avg10("garbage"), None);
    }

    #[test]
    fn eviction_flags_build_the_configuration() {
        // No flags: upstream defaults.
        assert_eq!(
            EvictionFlags::default().build().unwrap(),
            EvictionConfig::default()
        );
        let f = EvictionFlags {
            hard: Some("memory.available<1Gi".to_owned()),
            soft: "nodefs.available<20%".to_owned(),
            soft_grace_period: "nodefs.available=1m30s".to_owned(),
            minimum_reclaim: "memory.available=100Mi".to_owned(),
            pressure_transition_period: Some("30s".to_owned()),
            max_pod_grace_period: Some(60),
            monitoring_interval: Some("2s".to_owned()),
            psi_accelerate: Some("memory=30,io=off".to_owned()),
            psi_min: Some("memory=5".to_owned()),
        };
        let c = f.build().unwrap();
        assert_eq!(c.psi.accelerate_memory_some_avg10, Some(30.0));
        assert_eq!(c.psi.accelerate_io_some_avg10, None);
        assert_eq!(c.psi.min_memory_some_avg10, Some(5.0));
        assert_eq!(c.psi.min_io_some_avg10, None);
        // `--eviction-hard` replaces the defaults; soft thresholds are added.
        assert_eq!(c.thresholds.len(), 2);
        let hard = c.thresholds.first().unwrap();
        assert_eq!(
            (hard.signal, hard.grace),
            (Signal::MemoryAvailable, Duration::ZERO)
        );
        assert_eq!(hard.value, ThresholdValue::Quantity(1 << 30));
        assert_eq!(hard.min_reclaim, Some(ThresholdValue::Quantity(100 << 20)));
        let soft = c.thresholds.get(1).unwrap();
        assert_eq!(
            (soft.signal, soft.grace),
            (Signal::NodeFsAvailable, Duration::from_secs(90))
        );
        assert_eq!(c.pressure_transition_period, Duration::from_secs(30));
        assert_eq!(
            (c.max_pod_grace_period, c.monitoring_interval),
            (60, Duration::from_secs(2))
        );
        // Min-reclaim alone applies to the default thresholds.
        let only = EvictionFlags {
            minimum_reclaim: "memory.available=50Mi".to_owned(),
            ..EvictionFlags::default()
        };
        let c = only.build().unwrap();
        let mem = c
            .thresholds
            .iter()
            .find(|t| t.signal == Signal::MemoryAvailable)
            .unwrap();
        assert_eq!(mem.min_reclaim, Some(ThresholdValue::Quantity(50 << 20)));
        // Errors are surfaced, never ignored.
        for bad in [
            EvictionFlags {
                hard: Some("memory.free<1Gi".to_owned()),
                ..EvictionFlags::default()
            },
            EvictionFlags {
                soft: "memory.available<1Gi".to_owned(),
                ..EvictionFlags::default()
            },
            EvictionFlags {
                monitoring_interval: Some("0s".to_owned()),
                ..EvictionFlags::default()
            },
            EvictionFlags {
                pressure_transition_period: Some("soon".to_owned()),
                ..EvictionFlags::default()
            },
        ] {
            assert!(bad.build().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn host_provider_reads_this_machine() {
        let p = HostSummaryProvider::new(std::env::temp_dir(), None, |pod| {
            (pod.metadata.name == "a").then(|| PodUsage {
                memory_working_set: 7,
                ..PodUsage::default()
            })
        });
        let pods = vec![pod("a", 0, "", ""), pod("b", 0, "", "")];
        let s = sample(&p, &pods).unwrap();
        // Per-pod usage is asked for each active pod; unknown pods stay absent.
        assert_eq!(s.pods.len(), 1);
        assert_eq!(s.pods.get("ns/a").map(|u| u.memory_working_set), Some(7));
        let mem = s.observations.get(&Signal::MemoryAvailable).unwrap();
        assert!(mem.capacity > 0 && mem.available <= mem.capacity);
        assert!(s.observations.contains_key(&Signal::NodeFsAvailable));
        assert!(s.observations.contains_key(&Signal::PidAvailable));
    }

    #[test]
    fn finding_11_psi_changes_eviction_decision_at_equal_availability() {
        let m_idle = manager("", "memory.available<2Gi", "memory.available=3m", "");
        let m_stalled = manager("", "memory.available<2Gi", "memory.available=3m", "");
        let m_no_psi = manager("", "memory.available<2Gi", "memory.available=3m", "");
        let t0 = UNIX_EPOCH + Duration::from_secs(100);
        let p = pod("victim", 0, "", "");
        let pods = vec![p.clone()];
        let mut s_idle = mem_summary(1500 * MI);
        usage(&mut s_idle, &p, 500 * MI);
        s_idle.psi = Some(Psi {
            memory_some_avg10: Some(0.0),
            io_some_avg10: Some(0.0),
            cpu_some_avg10: Some(0.0),
        });
        let mut s_stalled = mem_summary(1500 * MI);
        usage(&mut s_stalled, &p, 500 * MI);
        s_stalled.psi = Some(Psi {
            memory_some_avg10: Some(50.0),
            io_some_avg10: Some(0.0),
            cpu_some_avg10: Some(0.0),
        });
        let mut s_no_psi = mem_summary(1500 * MI);
        usage(&mut s_no_psi, &p, 500 * MI);
        s_no_psi.psi = None;

        // Equal availability (1500Mi < 2Gi soft threshold, 0s elapsed < 3m grace):
        // idle PSI waits the grace period; stalled PSI accelerates immediately;
        // unavailable PSI behaves identically to upstream (waits full grace).
        assert_eq!(m_idle.synchronize(t0, &s_idle, &pods), None);
        assert!(
            m_stalled.synchronize(t0, &s_stalled, &pods).is_some(),
            "stalled PSI at identical memory.available must accelerate soft eviction"
        );
        assert_eq!(m_no_psi.synchronize(t0, &s_no_psi, &pods), None);
        assert!(
            m_no_psi
                .synchronize(t0 + Duration::from_secs(180), &s_no_psi, &pods)
                .is_some(),
            "without PSI, soft threshold fires exactly after upstream grace"
        );

        // Optional PSI floor gate (`min_memory_some_avg10`): equal availability
        // under a hard threshold suppresses eviction when PSI is below floor,
        // still reports MemoryPressure, and evicts when PSI meets floor or is None.
        let mut cfg = EvictionConfig {
            thresholds: parse_thresholds("memory.available<1Gi", "", "", "").unwrap(),
            ..EvictionConfig::default()
        };
        cfg.psi.min_memory_some_avg10 = Some(15.0);
        let m_gated = EvictionManager::new(cfg);
        let mut s_low = mem_summary(500 * MI);
        usage(&mut s_low, &p, 500 * MI);
        s_low.psi = Some(Psi {
            memory_some_avg10: Some(2.0),
            ..Psi::default()
        });
        assert_eq!(m_gated.synchronize(t0, &s_low, &pods), None);
        assert_eq!(m_gated.conditions(), [Pressure::Memory]);
        let mut s_high = s_low.clone();
        s_high.psi = Some(Psi {
            memory_some_avg10: Some(20.0),
            ..Psi::default()
        });
        assert!(
            m_gated
                .synchronize(t0 + Duration::from_secs(10), &s_high, &pods)
                .is_some()
        );
        let mut s_missing = s_low;
        s_missing.psi = None;
        assert!(
            m_gated
                .synchronize(t0 + Duration::from_secs(20), &s_missing, &pods)
                .is_some(),
            "unavailable PSI falls back to upstream threshold logic"
        );
    }

    #[test]
    fn finding_18_btrfs_zero_inodes_absent_and_reclaim_prevents_eviction() {
        // btrfs reports f_files == 0: inode signal must be absent, not zero.
        let (bytes, inodes) = fs_observations_from_statvfs(100, 1000, 4096, 0, 0, false);
        assert_eq!(bytes.0, Signal::NodeFsAvailable);
        assert_eq!(bytes.1.available, 409_600);
        assert!(inodes.is_none(), "f_files == 0 must omit inode signal");
        let (img_bytes, img_inodes) = fs_observations_from_statvfs(100, 1000, 4096, 50, 500, true);
        assert_eq!(img_bytes.0, Signal::ImageFsAvailable);
        assert_eq!(img_inodes.unwrap().0, Signal::ImageFsInodesFree);

        // Node-level reclamation runs and re-samples before selecting a victim.
        let m = manager("imagefs.available<15%", "", "", "imagefs.available=5%");
        let t0 = UNIX_EPOCH + Duration::from_secs(100);
        let p = pod("app", 0, "", "");
        let pods = vec![p.clone()];
        let mut s = Summary::default();
        s.observations.insert(
            Signal::ImageFsAvailable,
            Observation {
                available: 10 * GI,
                capacity: 100 * GI,
                time: None,
            },
        );
        s.pods.insert(
            pod_key(&p),
            PodUsage {
                disk_bytes: Some(500 * MI as u64),
                inodes: Some(10),
                ..PodUsage::default()
            },
        );
        let mut reclaimed = false;
        let ev = m.synchronize_with_reclaim(t0, &s, &pods, |sig| {
            assert_eq!(sig, Signal::ImageFsAvailable);
            reclaimed = true;
            let mut fresh = s.clone();
            // Above threshold (15%) + min_reclaim (5%) = 20%: pressure resolved!
            fresh
                .observations
                .get_mut(&Signal::ImageFsAvailable)
                .unwrap()
                .available = 25 * GI;
            Some(fresh)
        });
        assert!(reclaimed, "node-level reclaimer must run");
        assert!(ev.is_none(), "resolved pressure must not evict any pod");

        // When reclamation frees less than threshold + min_reclaim, victim is evicted.
        let ev = m.synchronize_with_reclaim(t0 + Duration::from_secs(10), &s, &pods, |_| {
            let mut fresh = s.clone();
            fresh
                .observations
                .get_mut(&Signal::ImageFsAvailable)
                .unwrap()
                .available = 18 * GI; // above 15% but below 15% + 5% min_reclaim
            Some(fresh)
        });
        assert_eq!(ev.unwrap().uid, "uid-app");

        // Missing disk_bytes on a pod must NOT be substituted with zero:
        // missing stats sort before sampled pods, and two missing-disk pods tie-break by priority.
        let high = pod("high", 100, "", "");
        let low = pod("low", 10, "", "");
        let mut ds = Summary::default();
        ds.pods.insert(
            pod_key(&high),
            PodUsage {
                memory_working_set: 100,
                disk_bytes: None,
                ..PodUsage::default()
            },
        );
        ds.pods.insert(
            pod_key(&low),
            PodUsage {
                memory_working_set: 100,
                disk_bytes: None,
                ..PodUsage::default()
            },
        );
        let mut pair = vec![high, low];
        rank_disk_pressure(&mut pair, &ds, false);
        assert_eq!(names(&pair), ["low", "high"]);
    }

    #[test]
    fn finding_12_threshold_parsing_matches_upstream_rules() {
        // 0% and 100% disable thresholds (even soft without grace period).
        assert!(
            parse_thresholds("memory.available<0%", "memory.available<0%", "", "")
                .unwrap()
                .is_empty()
        );
        assert!(
            parse_thresholds("memory.available<100%", "memory.available<100%", "", "")
                .unwrap()
                .is_empty()
        );
        // >100% is rejected.
        assert!(parse_thresholds("memory.available<150%", "", "", "").is_err());
        // Zero absolute threshold is rejected (must be positive).
        assert!(parse_thresholds("memory.available<0", "", "", "").is_err());
        // Minimum reclaim allows 0 quantity, rejects 0% percentage.
        assert!(parse_thresholds("memory.available<100Mi", "", "", "memory.available=0").is_ok());
        assert!(parse_thresholds("memory.available<100Mi", "", "", "memory.available=0%").is_err());
    }

    #[test]
    fn finding_13_api_pod_cannot_forge_critical_annotations() {
        let mut forged_static = (*pod("forged-static", 0, "", "")).clone();
        forged_static.metadata.annotations = Some(BTreeMap::from([(
            "kubernetes.io/config.source".to_owned(),
            "file".to_owned(),
        )]));
        let mut forged_mirror = (*pod("forged-mirror", 0, "", "")).clone();
        forged_mirror.metadata.annotations = Some(BTreeMap::from([(
            "kubernetes.io/config.mirror".to_owned(),
            "abc".to_owned(),
        )]));
        assert!(!is_critical_pod(&forged_static));
        assert!(!is_critical_pod(&forged_mirror));
        let m = manager("memory.available<1Gi", "", "", "");
        let t0 = UNIX_EPOCH + Duration::from_secs(10);
        let pods = vec![
            Arc::new(forged_static.clone()),
            Arc::new(forged_mirror.clone()),
        ];
        let mut s = mem_summary(100 * MI);
        usage(&mut s, &forged_static, 200 * MI);
        usage(&mut s, &forged_mirror, 100 * MI);
        assert!(
            m.synchronize(t0, &s, &pods).is_some(),
            "forged annotations must not exempt API pod from eviction"
        );
        assert!(
            m.admit(&forged_static).is_err(),
            "forged config.source must not exempt API pod from admission rejection"
        );
        assert!(
            m.admit(&forged_mirror).is_err(),
            "forged config.mirror must not exempt API pod from admission rejection"
        );
    }

    #[test]
    fn finding_14_missing_stats_falls_through_to_priority() {
        let high = pod("high-prio", 100, "", "");
        let low = pod("low-prio", 10, "", "");
        let empty = Summary::default();
        let mut mem_pods = vec![high.clone(), low.clone()];
        rank_memory_pressure(&mut mem_pods, &empty);
        assert_eq!(names(&mem_pods), ["low-prio", "high-prio"]);
        let mut disk_pods = vec![high, low];
        rank_disk_pressure(&mut disk_pods, &empty, false);
        assert_eq!(names(&disk_pods), ["low-prio", "high-prio"]);
    }

    #[test]
    fn finding_15_pressure_admission_uses_shared_pod_qos() {
        let m = manager("memory.available<1Gi", "", "", "");
        let t0 = UNIX_EPOCH + Duration::from_secs(10);
        let _ = m.synchronize(t0, &mem_summary(100 * MI), &Vec::<Arc<v1::Pod>>::new());
        // Pod-level Guaranteed pod (no container-level resources).
        let mut pod_level_g = (*pod("pod-level-g", 0, "", "")).clone();
        pod_level_g.spec.resources = Some(Box::new(v1::ResourceRequirements {
            requests: Some(BTreeMap::from([
                ("cpu".to_owned(), q("100m")),
                ("memory".to_owned(), q("128Mi")),
            ])),
            limits: Some(BTreeMap::from([
                ("cpu".to_owned(), q("100m")),
                ("memory".to_owned(), q("128Mi")),
            ])),
            ..v1::ResourceRequirements::default()
        }));
        assert!(
            m.admit(&pod_level_g).is_ok(),
            "pod-level Guaranteed pod must be admitted under MemoryPressure"
        );
        // Ephemeral-storage-only request is still BestEffort.
        let mut storage_only = (*pod("storage-only", 0, "", "")).clone();
        storage_only.spec.containers.as_mut().unwrap()[0]
            .resources
            .requests = Some(BTreeMap::from([("ephemeral-storage".to_owned(), q("1Gi"))]));
        assert!(
            m.admit(&storage_only).is_err(),
            "ephemeral-storage-only BestEffort pod must be rejected under MemoryPressure"
        );
    }
}
