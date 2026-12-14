//! Graceful node shutdown (KEP-2000, upstream `pkg/kubelet/nodeshutdown`).
//!
//! When the host announces an imminent shutdown (systemd-logind
//! `PrepareForShutdown(true)` while this kubelet holds a *delay* inhibitor
//! lock), the kubelet:
//!
//! 1. reports `Ready=False` ("node is shutting down") and rejects every new
//!    pod at admission (reason `NodeShutdown`);
//! 2. terminates the running pods group by group, lowest priority first
//!    ([`NodeShutdownConfig::groups`]): each pod gets `min(its own grace,
//!    the group's grace)` and the group is waited for at most its grace;
//! 3. marks each terminated pod `Failed` / `Terminated` ("Pod was terminated
//!    in response to imminent node shutdown.") with a `DisruptionTarget`
//!    condition (reason `TerminationByKubelet`);
//! 4. reports [`NodeShutdownPhase::Drained`] and — unless the embedder still
//!    has work to do before the host may go down (a server that owns its
//!    runtime stops it first) — releases the lock.
//!
//! `PrepareForShutdown(false)` (the shutdown was cancelled) undoes 1 and
//! re-takes the lock; pods already terminated stay terminated (upstream).
//!
//! Only that signal starts a shutdown: a kubelet (or server / agent)
//! process that is itself stopped, restarted or replaced never does — the
//! inhibitor lock simply goes away with the process.
//!
//! The host side is behind [`ShutdownSource`]: [`crate::logind`] on Linux,
//! [`ChannelShutdownSource`] in tests. A source that cannot be armed (no
//! logind, no D-Bus — e.g. inside a container) turns the feature off with a
//! Node event; the kubelet keeps running.

use std::any::Any;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{mpsc, watch};

use crate::context::{KubeletEnv, Shared};
use crate::events::{EventTarget, EventType};
use crate::node::NodeHealth;

/// `status.reason` of a pod terminated for a node shutdown.
pub const POD_REASON: &str = "Terminated";
/// `status.message` (and `DisruptionTarget` message) of such a pod.
pub const POD_MESSAGE: &str = "Pod was terminated in response to imminent node shutdown.";
/// Admission rejection reason while the node is shutting down.
pub const ADMIT_REASON: &str = "NodeShutdown";
/// Admission rejection message while the node is shutting down.
pub const ADMIT_MESSAGE: &str = "Pod was rejected as the node is shutting down.";
/// `Ready=False` message while the node is shutting down.
pub const NOT_READY_MESSAGE: &str = "node is shutting down";
/// Node event reason: a shutdown started (or was cancelled).
pub const EVENT_SHUTDOWN: &str = "NodeShutdown";
/// Node event reason: graceful node shutdown is configured but cannot work
/// on this host (it is off).
pub const EVENT_UNAVAILABLE: &str = "NodeShutdownUnavailable";
/// Why the node is being emptied (the [`ShutdownGate`]'s mode).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaveMode {
    /// A host shutdown (`PrepareForShutdown(true)`): `Ready=False`.
    Shutdown,
    /// A drain while staying connected ([`crate::node_drain`]): the node
    /// stays `Ready` and cordons itself.
    Drain,
}

impl LeaveMode {
    /// `status.message` / `DisruptionTarget` message of a pod it terminates.
    #[must_use]
    pub fn pod_message(self) -> &'static str {
        match self {
            Self::Shutdown => POD_MESSAGE,
            Self::Drain => crate::node_drain::POD_MESSAGE,
        }
    }

    /// Admission rejection message while it is in effect.
    #[must_use]
    pub fn admit_message(self) -> &'static str {
        match self {
            Self::Shutdown => ADMIT_MESSAGE,
            Self::Drain => crate::node_drain::ADMIT_MESSAGE,
        }
    }
}

/// Upstream `scheduling.SystemCriticalPriority`: the critical-pods group.
pub const SYSTEM_CRITICAL_PRIORITY: i32 = crate::eviction::SYSTEM_CRITICAL_PRIORITY;

/// rustkube's default `--shutdown-grace-period` (upstream's is 0 = off): a
/// rustkube server only DETACHES from its runtime when it stops, so without
/// a graceful node shutdown a host reboot leaves every pod to systemd's final
/// SIGKILL sweep. 30 s matches the default pod `terminationGracePeriodSeconds`.
pub const DEFAULT_GRACE_PERIOD: Duration = Duration::from_secs(30);

/// One `shutdownGracePeriodByPodPriority` entry: pods whose priority is at
/// least `priority` (and below the next entry's) get at most `grace`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PriorityGrace {
    /// Lower bound (inclusive) of the group's pod priorities.
    pub priority: i32,
    /// Time budget of the whole group.
    pub grace: Duration,
}

/// Graceful node shutdown settings (upstream `shutdownGracePeriod`,
/// `shutdownGracePeriodCriticalPods`, `shutdownGracePeriodByPodPriority`).
/// The default (all zero / empty) is off.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NodeShutdownConfig {
    /// Total delay requested for a shutdown (`0` = off).
    pub grace_period: Duration,
    /// Part of [`Self::grace_period`] reserved for critical pods.
    pub grace_period_critical_pods: Duration,
    /// Explicit priority groups (mutually exclusive with the two durations).
    pub by_pod_priority: Vec<PriorityGrace>,
}

impl NodeShutdownConfig {
    /// `shutdownGracePeriod` + `shutdownGracePeriodCriticalPods`.
    #[must_use]
    pub fn new(grace_period: Duration, grace_period_critical_pods: Duration) -> Self {
        Self {
            grace_period,
            grace_period_critical_pods,
            by_pod_priority: Vec::new(),
        }
    }

    /// rustkube's default: [`DEFAULT_GRACE_PERIOD`], a third of it for
    /// critical pods.
    #[must_use]
    pub fn rustkube_default() -> Self {
        Self::new(DEFAULT_GRACE_PERIOD, DEFAULT_GRACE_PERIOD / 3)
    }

    /// From the `--shutdown-grace-period*` flags: an unset period is
    /// [`DEFAULT_GRACE_PERIOD`] (`0` turns the feature off), an unset
    /// critical share a third of the period (whole seconds); by-priority
    /// groups replace both (which must then be unset or `0`).
    ///
    /// # Errors
    ///
    /// [`Self::validate`].
    pub fn from_flags(
        period: Option<Duration>,
        critical: Option<Duration>,
        by_priority: Option<Vec<PriorityGrace>>,
    ) -> Result<Self, String> {
        let cfg = if let Some(groups) = by_priority {
            Self {
                grace_period: period.unwrap_or_default(),
                grace_period_critical_pods: critical.unwrap_or_default(),
                by_pod_priority: groups,
            }
        } else {
            let p = period.unwrap_or(DEFAULT_GRACE_PERIOD);
            let c = critical.unwrap_or_else(|| Duration::from_secs(p.as_secs() / 3));
            Self::new(p, c)
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Checks the upstream validation rules.
    ///
    /// # Errors
    ///
    /// A human-readable description of the first violated rule.
    pub fn validate(&self) -> Result<(), String> {
        // F-332: the budget (every group's grace, summed) is held as a logind
        // inhibitor delay and added to deadlines; an absurd one is refused
        // here instead of overflowing later.
        let budget = if self.by_pod_priority.is_empty() {
            self.grace_period
        } else {
            sum_graces(&self.by_pod_priority)
        };
        if budget > MAX_SHUTDOWN_BUDGET {
            return Err(format!(
                "shutdown grace budget {}s exceeds the {}s (365 days) maximum",
                budget.as_secs(),
                MAX_SHUTDOWN_BUDGET.as_secs()
            ));
        }
        if !self.by_pod_priority.is_empty() {
            if !self.grace_period.is_zero() || !self.grace_period_critical_pods.is_zero() {
                return Err(
                    "shutdown-grace-period-by-pod-priority excludes shutdown-grace-period and \
                     shutdown-grace-period-critical-pods"
                        .to_owned(),
                );
            }
            let mut seen = std::collections::BTreeSet::new();
            for g in &self.by_pod_priority {
                if !seen.insert(g.priority) {
                    return Err(format!(
                        "shutdown-grace-period-by-pod-priority lists priority {} twice",
                        g.priority
                    ));
                }
            }
            return Ok(());
        }
        if self.grace_period_critical_pods > self.grace_period {
            return Err(format!(
                "shutdown-grace-period-critical-pods ({}s) must not exceed shutdown-grace-period ({}s)",
                self.grace_period_critical_pods.as_secs(),
                self.grace_period.as_secs()
            ));
        }
        Ok(())
    }

    /// The priority groups, ascending by priority (the kill order); empty
    /// when the feature is off. Upstream `migrateConfig`: the two durations
    /// become `{0: period - critical, SystemCritical: critical}`.
    #[must_use]
    pub fn groups(&self) -> Vec<PriorityGrace> {
        let mut groups = if self.by_pod_priority.is_empty() {
            if self.grace_period.is_zero() || self.grace_period_critical_pods > self.grace_period {
                return Vec::new();
            }
            vec![
                PriorityGrace {
                    priority: 0,
                    grace: self.grace_period - self.grace_period_critical_pods,
                },
                PriorityGrace {
                    priority: SYSTEM_CRITICAL_PRIORITY,
                    grace: self.grace_period_critical_pods,
                },
            ]
        } else {
            self.by_pod_priority.clone()
        };
        groups.sort_by_key(|g| g.priority);
        if groups.iter().all(|g| g.grace.is_zero()) {
            return Vec::new();
        }
        groups
    }

    /// Whether a shutdown is handled at all.
    #[must_use]
    pub fn enabled(&self) -> bool {
        !self.groups().is_empty()
    }

    /// The whole budget (sum of the groups): what the host must wait.
    #[must_use]
    pub fn total(&self) -> Duration {
        sum_graces(&self.groups())
    }
}

/// Largest node-shutdown budget accepted (365 days): the sum of every
/// group's grace, which logind holds the host's shutdown for (F-332).
pub const MAX_SHUTDOWN_BUDGET: Duration = Duration::from_secs(365 * 86_400);

/// Saturating sum of the group graces (`Sum for Duration` panics on
/// overflow; the graces are operator flags of any `u64` seconds — F-332).
fn sum_graces(groups: &[PriorityGrace]) -> Duration {
    groups
        .iter()
        .fold(Duration::ZERO, |t, g| t.saturating_add(g.grace))
}

/// Upstream `groupByPriority`: the group with the largest lower bound not
/// above `priority` (pods below every bound join the first group).
#[must_use]
pub fn group_index(groups: &[PriorityGrace], priority: i32) -> usize {
    groups
        .iter()
        .rposition(|g| g.priority <= priority)
        .unwrap_or(0)
}

/// Parses `shutdown-grace-period-by-pod-priority`: comma-separated
/// `<priority>=<seconds>` pairs (e.g. `2000000000=10,100000=20,0=30`).
///
/// # Errors
///
/// A malformed pair.
pub fn parse_by_pod_priority(raw: &str) -> Result<Vec<PriorityGrace>, String> {
    let mut out = Vec::new();
    for part in raw.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let Some((p, s)) = part.split_once('=') else {
            return Err(format!("`{part}`: want <priority>=<seconds>"));
        };
        let priority = p
            .trim()
            .parse::<i32>()
            .map_err(|e| format!("`{part}`: priority: {e}"))?;
        let secs = s
            .trim()
            .trim_end_matches('s')
            .parse::<u64>()
            .map_err(|e| format!("`{part}`: seconds: {e}"))?;
        out.push(PriorityGrace {
            priority,
            grace: Duration::from_secs(secs),
        });
    }
    Ok(out)
}

/// Parses a `--shutdown-grace-period*` duration: bare seconds (`30`) or
/// `<n>h`, `<n>m`, `<n>s` segments (`30s`, `1m30s`).
///
/// # Errors
///
/// A malformed duration.
pub fn parse_grace(raw: &str) -> Result<Duration, String> {
    let bad = || format!("invalid duration {raw:?} (expected e.g. `30s`, `1m30s` or `30`)");
    if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) {
        return raw
            .parse::<u64>()
            .map(Duration::from_secs)
            .map_err(|e| format!("{e}: {}", bad()));
    }
    let mut total = 0_u64;
    let mut digits = String::new();
    for c in raw.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        let unit = match c {
            'h' => 3600,
            'm' => 60,
            's' => 1,
            _ => return Err(bad()),
        };
        let n = digits
            .parse::<u64>()
            .map_err(|e| format!("{e}: {}", bad()))?;
        total = n
            .checked_mul(unit)
            .and_then(|v| total.checked_add(v))
            .ok_or_else(bad)?;
        digits.clear();
    }
    if raw.is_empty() || !digits.is_empty() {
        return Err(bad());
    }
    Ok(Duration::from_secs(total))
}

/// Where the shutdown lifecycle stands (published on [`NodeShutdownHandle`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NodeShutdownPhase {
    /// Arming the source.
    Starting,
    /// Off: the source could not be armed or went away (why).
    Unavailable(String),
    /// Lock held, waiting for a shutdown (source detail, e.g. the delay).
    Armed(String),
    /// A shutdown was announced: pods are being terminated.
    ShuttingDown,
    /// Every pod group was handled.
    Drained,
}

/// The inhibitor lock: whatever keeps the host waiting (the logind fd).
/// Cloned by the embedder so the lock can outlive the kubelet's own stop.
#[derive(Clone, Default)]
pub struct InhibitLock(Arc<Mutex<Option<Box<dyn Any + Send>>>>);

impl fmt::Debug for InhibitLock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InhibitLock")
            .field("held", &self.is_held())
            .finish()
    }
}

impl InhibitLock {
    fn slot(&self) -> std::sync::MutexGuard<'_, Option<Box<dyn Any + Send>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Holds `token` (dropping any previous one).
    pub fn hold(&self, token: Box<dyn Any + Send>) {
        *self.slot() = Some(token);
    }

    /// Releases the lock; `true` when one was held.
    pub fn release(&self) -> bool {
        let token = self.slot().take();
        token.is_some()
    }

    /// Whether a lock is held.
    #[must_use]
    pub fn is_held(&self) -> bool {
        self.slot().is_some()
    }
}

/// A boxed `Send` future.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One host announcement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostEvent {
    /// `PrepareForShutdown(b)`.
    Shutdown(bool),
    /// `PrepareForSleep(b)` (only from sources asked to watch for it): the
    /// node drains ([`crate::node_drain`]) and releases the lock so the host
    /// can suspend; on resume it rejoins and re-takes the lock.
    Sleep(bool),
}

/// The host's shutdown announcements.
pub trait ShutdownSource: Send + 'static {
    /// Subscribes to announcements (first call) and takes a delay lock into
    /// `lock`. `Ok` carries a detail for logs; `Err` turns the feature off.
    fn inhibit<'a>(&'a mut self, lock: &'a InhibitLock) -> BoxFuture<'a, Result<String, String>>;

    /// The next `PrepareForShutdown` value; `None` once the source ended.
    fn next(&mut self) -> BoxFuture<'_, Option<bool>>;

    /// The next announcement, sleep included; `None` once the source ended.
    /// Defaults to [`Self::next`] (a source that does not watch for sleep).
    fn next_event(&mut self) -> BoxFuture<'_, Option<HostEvent>> {
        let next = self.next();
        Box::pin(async move { next.await.map(HostEvent::Shutdown) })
    }
}

/// A [`ShutdownSource`] fed through a channel (tests, simulations).
#[derive(Debug)]
pub struct ChannelShutdownSource {
    rx: mpsc::Receiver<bool>,
    sleep: Option<mpsc::Receiver<bool>>,
    fail: Option<String>,
    inhibits: Arc<AtomicUsize>,
}

impl ChannelShutdownSource {
    /// A source and the sender of its `PrepareForShutdown` values.
    #[must_use]
    pub fn pair() -> (Self, mpsc::Sender<bool>) {
        let (tx, rx) = mpsc::channel(8);
        (
            Self {
                rx,
                sleep: None,
                fail: None,
                inhibits: Arc::new(AtomicUsize::new(0)),
            },
            tx,
        )
    }

    /// A source that cannot be armed (`why`).
    #[must_use]
    pub fn unavailable(why: &str) -> Self {
        let (mut s, _tx) = Self::pair();
        s.fail = Some(why.to_owned());
        s
    }

    /// Also announces sleeps: the sender of its `PrepareForSleep` values.
    #[must_use]
    pub fn with_sleep(mut self) -> (Self, mpsc::Sender<bool>) {
        let (tx, rx) = mpsc::channel(8);
        self.sleep = Some(rx);
        (self, tx)
    }

    /// Counts successful [`ShutdownSource::inhibit`] calls.
    #[must_use]
    pub fn inhibit_count(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.inhibits)
    }
}

impl ShutdownSource for ChannelShutdownSource {
    fn inhibit<'a>(&'a mut self, lock: &'a InhibitLock) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            if let Some(why) = &self.fail {
                return Err(why.clone());
            }
            lock.hold(Box::new(()));
            self.inhibits.fetch_add(1, Ordering::SeqCst);
            Ok("channel".to_owned())
        })
    }

    fn next(&mut self) -> BoxFuture<'_, Option<bool>> {
        Box::pin(self.rx.recv())
    }

    fn next_event(&mut self) -> BoxFuture<'_, Option<HostEvent>> {
        let Self { rx, sleep, .. } = self;
        Box::pin(async move {
            match sleep.as_mut() {
                None => rx.recv().await.map(HostEvent::Shutdown),
                Some(sleep) => tokio::select! {
                    v = rx.recv() => v.map(HostEvent::Shutdown),
                    v = sleep.recv() => v.map(HostEvent::Sleep),
                },
            }
        })
    }
}

/// Watches a running node-shutdown manager (cheap to clone).
#[derive(Clone, Debug)]
pub struct NodeShutdownHandle {
    phase: watch::Receiver<NodeShutdownPhase>,
    lock: InhibitLock,
}

impl NodeShutdownHandle {
    /// The current phase.
    #[must_use]
    pub fn phase(&self) -> NodeShutdownPhase {
        self.phase.borrow().clone()
    }

    /// A shutdown was announced (and not cancelled).
    #[must_use]
    pub fn started(&self) -> bool {
        matches!(
            *self.phase.borrow(),
            NodeShutdownPhase::ShuttingDown | NodeShutdownPhase::Drained
        )
    }

    /// The next phase change; `None` once the manager is gone.
    pub async fn changed(&mut self) -> Option<NodeShutdownPhase> {
        self.phase.changed().await.ok()?;
        Some(self.phase())
    }

    /// Resolves once every pod group was handled (never when the manager
    /// stops first).
    pub async fn drained(&mut self) {
        loop {
            if *self.phase.borrow_and_update() == NodeShutdownPhase::Drained {
                return;
            }
            if self.phase.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    /// The inhibitor lock (release it once the host may go down).
    #[must_use]
    pub fn lock(&self) -> &InhibitLock {
        &self.lock
    }
}

/// Per-kubelet state the pod workers consult: whether new pods are
/// rejected (a host shutdown, or a [`crate::node_drain`] drain; the shutdown
/// wins) and the pending terminations.
///
/// F-212: every drain, whichever source started it (`rustkube agent drain`
/// over the control socket, or a logind `PrepareForSleep(true)` run by the
/// shutdown manager), belongs to the drain generation it read in
/// [`Self::begin_drain`]. A rejoin ([`Self::end_drain`]) bumps the generation
/// under the kills lock BEFORE it reopens admission, so a drain still in
/// flight cannot queue another kill afterwards ([`Self::request_kill`]
/// refuses a stale generation) and stops waiting out its current group.
///
/// F-222: the drain's cordon intent ([`crate::node_drain::CordonSlot`]) is
/// recorded in the same critical section as the drain flag and the
/// generation (cordon in [`Self::begin_drain`], uncordon in
/// [`Self::end_drain`]), so the last cordon intent always matches the last
/// of the two: a drain can never leave a cordon behind a rejoin that already
/// ended it, nor a rejoin uncordon a drain that started after it.
#[derive(Debug, Default)]
pub(crate) struct ShutdownGate {
    shutdown: AtomicBool,
    drain: AtomicBool,
    /// Changed only under the `kills` lock (with `drain` in
    /// [`Self::begin_drain`] / [`Self::end_drain`]).
    drain_gen: AtomicU64,
    /// Woken by every [`Self::end_drain`].
    rejoined: tokio::sync::Notify,
    kills: Mutex<HashMap<String, (Duration, LeaveMode)>>,
}

impl ShutdownGate {
    /// New pods are rejected.
    pub(crate) fn is_active(&self) -> bool {
        self.mode().is_some()
    }

    /// The leave in effect (a shutdown overrides a drain).
    pub(crate) fn mode(&self) -> Option<LeaveMode> {
        if self.shutdown.load(Ordering::SeqCst) {
            Some(LeaveMode::Shutdown)
        } else if self.drain.load(Ordering::SeqCst) {
            Some(LeaveMode::Drain)
        } else {
            None
        }
    }

    /// The admission rejection message in effect.
    pub(crate) fn admit_message(&self) -> &'static str {
        self.mode().map_or(ADMIT_MESSAGE, LeaveMode::admit_message)
    }

    fn kills(&self) -> std::sync::MutexGuard<'_, HashMap<String, (Duration, LeaveMode)>> {
        self.kills.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A host shutdown started (`true`) or was cancelled. A cancel keeps a
    /// drain that was in effect before (and its pending kills).
    pub(crate) fn set_active(&self, v: bool) {
        self.shutdown.store(v, Ordering::SeqCst);
        if !v && !self.drain.load(Ordering::SeqCst) {
            self.kills().clear();
        }
    }

    /// Starts (or keeps) a drain and records its cordon intent on `cordon`:
    /// the drain generation its kills belong to; `None` (nothing changes)
    /// while a host shutdown is in progress.
    pub(crate) fn begin_drain(&self, cordon: &crate::node_drain::CordonSlot) -> Option<u64> {
        if self.shutdown.load(Ordering::SeqCst) {
            return None;
        }
        // Under the kills lock: a concurrent rejoin either precedes this
        // (and the drain gets the new generation with admission closed and
        // the cordon intent set) or follows it (and invalidates the
        // generation returned here, its uncordon intent last).
        let _kills = self.kills();
        self.drain.store(true, Ordering::SeqCst);
        cordon.set(true);
        Some(self.drain_gen.load(Ordering::SeqCst))
    }

    /// Ends a drain and records the uncordon intent on `cordon`: `(was
    /// draining, pending kills dropped)`; `None` (and nothing changes)
    /// while a host shutdown is in progress. Invalidates every drain in
    /// flight before admission reopens.
    pub(crate) fn end_drain(
        &self,
        cordon: &crate::node_drain::CordonSlot,
    ) -> Option<(bool, usize)> {
        if self.shutdown.load(Ordering::SeqCst) {
            return None;
        }
        let mut kills = self.kills();
        self.drain_gen.fetch_add(1, Ordering::SeqCst);
        let was = self.drain.swap(false, Ordering::SeqCst);
        cordon.set(false);
        let dropped = kills.len();
        kills.clear();
        drop(kills);
        self.rejoined.notify_waiters();
        Some((was, dropped))
    }

    /// Whether drain generation `generation` was ended by a rejoin.
    pub(crate) fn superseded(&self, generation: u64) -> bool {
        self.drain_gen.load(Ordering::SeqCst) != generation
    }

    /// Resolves once drain generation `generation` was ended by a rejoin.
    async fn rejoined_since(&self, generation: u64) {
        loop {
            let mut notified = std::pin::pin!(self.rejoined.notified());
            notified.as_mut().enable();
            if self.superseded(generation) {
                return;
            }
            notified.await;
        }
    }

    /// Queues a kill; a drain's kill (`generation: Some`) only while its
    /// generation is current (`false`: refused, the drain was ended by a
    /// rejoin). A host shutdown's kill (`None`) is never refused.
    pub(crate) fn request_kill(
        &self,
        uid: &str,
        grace: Duration,
        mode: LeaveMode,
        generation: Option<u64>,
    ) -> bool {
        let mut kills = self.kills();
        if generation.is_some_and(|g| self.superseded(g)) {
            return false;
        }
        kills.insert(uid.to_owned(), (grace, mode));
        true
    }

    /// The grace (and why) a worker must terminate its pod with, once.
    pub(crate) fn take_kill(&self, uid: &str) -> Option<(Duration, LeaveMode)> {
        self.kills().remove(uid)
    }
}

/// Everything the manager task owns.
pub(crate) struct Manager<E: KubeletEnv> {
    pub(crate) sh: Arc<Shared<E>>,
    pub(crate) health: Arc<NodeHealth>,
    pub(crate) source: Box<dyn ShutdownSource>,
    pub(crate) lock: InhibitLock,
    pub(crate) phase: watch::Sender<NodeShutdownPhase>,
    pub(crate) groups: Vec<PriorityGrace>,
    pub(crate) release_after_drain: bool,
    /// Asleep (drained for a `PrepareForSleep(true)`, lock released):
    /// `Some(whether a drain was already in effect before)`, which keeps the
    /// node drained on resume.
    pub(crate) asleep: Option<bool>,
}

/// A new manager's handle and phase sender.
pub(crate) fn channel(
    lock: &InhibitLock,
) -> (watch::Sender<NodeShutdownPhase>, NodeShutdownHandle) {
    let (tx, rx) = watch::channel(NodeShutdownPhase::Starting);
    (
        tx,
        NodeShutdownHandle {
            phase: rx,
            lock: lock.clone(),
        },
    )
}

impl<E: KubeletEnv> Manager<E> {
    async fn node_event(&mut self, ty: EventType, reason: &str, message: &str) {
        let node = &self.sh.config.node_name;
        self.sh
            .recorder
            .record(&EventTarget::node(node, node), ty, reason, message)
            .await;
    }

    async fn unavailable(&mut self, why: String) {
        self.node_event(
            EventType::Normal,
            EVENT_UNAVAILABLE,
            &format!("graceful node shutdown is off: {why}"),
        )
        .await;
        self.phase.send_replace(NodeShutdownPhase::Unavailable(why));
    }

    /// The manager task: arm, then react to announcements until the source
    /// ends or the kubelet stops (the task is aborted then).
    pub(crate) async fn run(mut self) {
        match self.source.inhibit(&self.lock).await {
            Ok(detail) => {
                self.phase.send_replace(NodeShutdownPhase::Armed(detail));
            }
            Err(why) => return self.unavailable(why).await,
        }
        let mut stop = self.sh.shutdown.clone();
        loop {
            let ev = tokio::select! {
                ev = self.source.next_event() => ev,
                _ = stop.changed() => return,
            };
            match ev {
                None => {
                    self.lock.release();
                    self.shutdown_cleared();
                    return self
                        .unavailable("the shutdown announcement stream ended".to_owned())
                        .await;
                }
                Some(HostEvent::Shutdown(true)) => self.shutdown().await,
                Some(HostEvent::Shutdown(false)) => self.cancel().await,
                Some(HostEvent::Sleep(true)) => self.sleep().await,
                Some(HostEvent::Sleep(false)) => self.wake().await,
            }
        }
    }

    fn shutdown_cleared(&self) {
        self.sh.node_shutdown.set_active(false);
        self.health.set_shutting_down(false);
    }

    async fn shutdown(&mut self) {
        if matches!(
            *self.phase.borrow(),
            NodeShutdownPhase::ShuttingDown | NodeShutdownPhase::Drained
        ) {
            return;
        }
        // Ready=False and admission closed BEFORE any pod is touched.
        self.sh.node_shutdown.set_active(true);
        self.health.set_shutting_down(true);
        self.phase.send_replace(NodeShutdownPhase::ShuttingDown);
        let budget = sum_graces(&self.groups);
        self.node_event(
            EventType::Normal,
            EVENT_SHUTDOWN,
            &format!(
                "Node is shutting down: terminating pods within {}s",
                budget.as_secs()
            ),
        )
        .await;
        drain(&self.sh, &self.groups, LeaveMode::Shutdown, None).await;
        self.phase.send_replace(NodeShutdownPhase::Drained);
        if self.release_after_drain {
            self.lock.release();
        }
    }

    async fn cancel(&mut self) {
        if !matches!(
            *self.phase.borrow(),
            NodeShutdownPhase::ShuttingDown | NodeShutdownPhase::Drained
        ) {
            return;
        }
        self.shutdown_cleared();
        self.node_event(
            EventType::Normal,
            EVENT_SHUTDOWN,
            "Node shutdown was cancelled",
        )
        .await;
        self.rearm().await;
    }

    /// `PrepareForSleep(true)`: drain like [`crate::node_drain`] (the node
    /// stays `Ready` and cordons itself) within the groups' budget, then
    /// release the lock so the host can suspend. Ignored during a shutdown.
    /// A rejoin over the control socket meanwhile ends the drain (F-212:
    /// its later groups queue no kills).
    async fn sleep(&mut self) {
        if self.asleep.is_some()
            || matches!(
                *self.phase.borrow(),
                NodeShutdownPhase::ShuttingDown | NodeShutdownPhase::Drained
            )
        {
            return;
        }
        let kept = self.sh.node_shutdown.mode() == Some(LeaveMode::Drain);
        self.asleep = Some(kept);
        // A refused drain means a shutdown started meanwhile: it drains.
        let drained = crate::node_drain::drain(&self.sh, &self.groups).await;
        self.lock.release();
        let detail = if drained.is_ok_and(|r| r.superseded) {
            // F-222: a rejoin ended the drain; the remaining pods were
            // left running and admission is open.
            "sleeping: drain superseded by a rejoin, lock released for the suspend"
        } else {
            "sleeping: pods drained, lock released for the suspend"
        };
        self.phase
            .send_replace(NodeShutdownPhase::Armed(detail.to_owned()));
    }

    /// `PrepareForSleep(false)`: the host resumed. Rejoin (unless a drain
    /// was already in effect before the sleep) and re-take the lock.
    async fn wake(&mut self) {
        let Some(kept) = self.asleep.take() else {
            return;
        };
        if !kept {
            let _rejoined = crate::node_drain::rejoin(&self.sh).await;
        }
        self.rearm().await;
    }

    /// Re-takes the lock (if it is not held) and publishes the phase.
    async fn rearm(&mut self) {
        let rearmed = if self.lock.is_held() {
            Ok("lock kept".to_owned())
        } else {
            self.source.inhibit(&self.lock).await
        };
        match rearmed {
            Ok(detail) => {
                self.phase.send_replace(NodeShutdownPhase::Armed(detail));
            }
            Err(why) => self.unavailable(why).await,
        }
    }
}

/// Terminates the node's pods ([`crate::manager::shutdown_pods`]: also
/// gated and already-terminating ones) group by group (lowest priority
/// first); each group is waited for at most its grace. Returns how many pods were asked
/// to terminate and how many of them finished in time.
///
/// A drain (`generation: Some`, from [`ShutdownGate::begin_drain`]) stops
/// as soon as a rejoin ends its generation: no later group is queued and
/// the current group is no longer waited for. A host shutdown (`None`) is
/// not ended by a rejoin (which it refuses).
pub(crate) async fn drain<E: KubeletEnv>(
    sh: &Arc<Shared<E>>,
    groups: &[PriorityGrace],
    mode: LeaveMode,
    generation: Option<u64>,
) -> (usize, usize) {
    let mut buckets: Vec<Vec<(String, Duration)>> = vec![Vec::new(); groups.len()];
    for pod in crate::manager::shutdown_pods(sh) {
        let i = group_index(groups, pod.spec.priority.unwrap_or(0));
        let (Some(g), Some(bucket)) = (groups.get(i), buckets.get_mut(i)) else {
            continue;
        };
        // Upstream `nodeshutdown_manager.go:150-159`: the group's grace,
        // capped by the pod's SPEC grace — never by a DELETE's, which the
        // worker folds in on its own (F-349).
        let grace = pod
            .spec
            .termination_grace_period_seconds
            .map_or(g.grace, |s| {
                g.grace
                    .min(Duration::from_secs(u64::try_from(s).unwrap_or(0)))
            });
        bucket.push((pod.metadata.uid.clone(), grace));
    }
    let (mut requested, mut done) = (0, 0);
    for (g, bucket) in groups.iter().zip(&buckets) {
        if bucket.is_empty() {
            continue;
        }
        for (uid, grace) in bucket {
            if !sh.node_shutdown.request_kill(uid, *grace, mode, generation) {
                // Ended by a rejoin (which dropped this group's earlier
                // kills): admission is open again, queue nothing more.
                return (requested, done);
            }
            requested += 1;
            if let Some(w) = sh.registry.waker(uid) {
                w.notify_one();
            }
        }
        let deadline = crate::lifecycle::deadline_in(g.grace);
        for (uid, _) in bucket {
            let cleaned = async {
                let Some(generation) = generation else {
                    sh.registry.wait_cleaned_up(uid).await;
                    return true;
                };
                tokio::select! {
                    () = sh.registry.wait_cleaned_up(uid) => true,
                    () = sh.node_shutdown.rejoined_since(generation) => false,
                }
            };
            match tokio::time::timeout_at(deadline, cleaned).await {
                Ok(true) => done += 1,
                Ok(false) => return (requested, done),
                Err(_) => {}
            }
        }
    }
    (requested, done)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    /// F-332: by-priority graces of any `u64` seconds never overflow the
    /// budget sum (`Sum for Duration` panicked) or the logind delay; an
    /// absurd budget is refused by the shared flag validation (server and
    /// agent both go through `from_flags`).
    #[test]
    fn huge_priority_graces_saturate_and_are_refused() {
        let groups = parse_by_pod_priority("0=18446744073709551615,1000=1").unwrap();
        assert_eq!(sum_graces(&groups), Duration::MAX);
        let err = NodeShutdownConfig::from_flags(None, None, Some(groups.clone())).unwrap_err();
        assert!(err.contains("exceeds"), "{err}");
        let unchecked = NodeShutdownConfig {
            grace_period: Duration::ZERO,
            grace_period_critical_pods: Duration::ZERO,
            by_pod_priority: groups,
        };
        assert_eq!(unchecked.total(), Duration::MAX);
        for g in unchecked.groups() {
            assert!(crate::lifecycle::deadline_in(g.grace) >= tokio::time::Instant::now());
        }
        let near_max = parse_by_pod_priority("0=18446744073709551600").unwrap();
        assert!(NodeShutdownConfig::from_flags(None, None, Some(near_max)).is_err());
        let period = NodeShutdownConfig::from_flags(Some(Duration::MAX), None, None);
        assert!(period.is_err());
        let edge = NodeShutdownConfig::from_flags(Some(MAX_SHUTDOWN_BUDGET), None, None).unwrap();
        assert_eq!(edge.total(), MAX_SHUTDOWN_BUDGET);
    }

    #[test]
    fn two_durations_become_a_regular_and_a_critical_group() {
        let c = NodeShutdownConfig::new(secs(30), secs(10));
        assert_eq!(
            c.groups(),
            vec![
                PriorityGrace {
                    priority: 0,
                    grace: secs(20)
                },
                PriorityGrace {
                    priority: SYSTEM_CRITICAL_PRIORITY,
                    grace: secs(10)
                },
            ]
        );
        assert_eq!(c.total(), secs(30));
        assert!(c.enabled());
        assert!(!NodeShutdownConfig::default().enabled());
        assert!(!NodeShutdownConfig::new(Duration::ZERO, Duration::ZERO).enabled());
    }

    #[test]
    fn flags_default_to_30s_with_a_third_for_critical_pods() {
        let d = NodeShutdownConfig::from_flags(None, None, None).expect("default");
        assert_eq!(d, NodeShutdownConfig::rustkube_default());
        assert_eq!(d, NodeShutdownConfig::new(secs(30), secs(10)));
        let p = NodeShutdownConfig::from_flags(Some(secs(60)), None, None).expect("60");
        assert_eq!(p, NodeShutdownConfig::new(secs(60), secs(20)));
        let off = NodeShutdownConfig::from_flags(Some(Duration::ZERO), None, None).expect("off");
        assert!(!off.enabled());
        assert!(NodeShutdownConfig::from_flags(Some(secs(5)), Some(secs(9)), None).is_err());
        let g = vec![PriorityGrace {
            priority: 0,
            grace: secs(7),
        }];
        let by = NodeShutdownConfig::from_flags(None, None, Some(g.clone())).expect("by");
        assert_eq!((by.total(), by.grace_period), (secs(7), Duration::ZERO));
        assert!(NodeShutdownConfig::from_flags(Some(secs(30)), None, Some(g)).is_err());
    }

    #[test]
    fn validation_follows_upstream() {
        assert!(
            NodeShutdownConfig::new(secs(10), secs(20))
                .validate()
                .is_err()
        );
        assert!(
            NodeShutdownConfig::new(secs(20), secs(20))
                .validate()
                .is_ok()
        );
        let mut c = NodeShutdownConfig::new(secs(20), Duration::ZERO);
        c.by_pod_priority = vec![PriorityGrace {
            priority: 1,
            grace: secs(3),
        }];
        assert!(c.validate().is_err());
        c.grace_period = Duration::ZERO;
        assert!(c.validate().is_ok());
        c.by_pod_priority.push(PriorityGrace {
            priority: 1,
            grace: secs(4),
        });
        assert!(c.validate().is_err());
    }

    #[test]
    fn pods_join_the_highest_group_not_above_their_priority() {
        let groups = parse_by_pod_priority("2000000000=10, 0=30,100000=20s").expect("parse");
        let c = NodeShutdownConfig {
            by_pod_priority: groups,
            ..NodeShutdownConfig::default()
        };
        let g = c.groups();
        assert_eq!(
            g.iter().map(|g| g.priority).collect::<Vec<_>>(),
            vec![0, 100_000, SYSTEM_CRITICAL_PRIORITY]
        );
        assert_eq!(c.total(), secs(60));
        assert_eq!(group_index(&g, -5), 0);
        assert_eq!(group_index(&g, 0), 0);
        assert_eq!(group_index(&g, 99_999), 0);
        assert_eq!(group_index(&g, 100_000), 1);
        assert_eq!(group_index(&g, SYSTEM_CRITICAL_PRIORITY - 1), 1);
        assert_eq!(group_index(&g, i32::MAX), 2);
        assert!(parse_by_pod_priority("x=1").is_err());
        assert_eq!(parse_grace("30").expect("bare"), secs(30));
        assert_eq!(parse_grace("1m30s").expect("mixed"), secs(90));
        assert_eq!(parse_grace("1h").expect("h"), secs(3600));
        for bad in ["", "s", "10x", "5m3", "-1s"] {
            assert!(parse_grace(bad).is_err(), "{bad}");
        }
        assert!(parse_by_pod_priority("1").is_err());
    }

    #[test]
    fn the_lock_is_shared_by_its_clones() {
        let l = InhibitLock::default();
        let c = l.clone();
        assert!(!c.is_held());
        l.hold(Box::new(7_u8));
        assert!(c.is_held());
        assert!(c.release());
        assert!(!l.is_held());
        assert!(!l.release());
    }
}
