//! Periodic time-based MVCC history compaction for any [`KvStore`]: the
//! deterministic planner ([`CompactionTracker`]) and a runtime-agnostic driver
//! loop ([`run_compaction_loop`]) shared by `rk-apiserver` (`ApiServer`,
//! `rustkube-server-single`) and `rk-etcd-shim` (`--auto-compaction-*`, single
//! voter and HA `HaRaftStore` replicas).
//!
//! Mirrors upstream `kube-apiserver` / `etcd` periodic auto-compaction: on each
//! interval tick the loop records a timestamped `(Instant, Revision)` checkpoint
//! sampled from [`KvStore::watch_progress_revision`] and compacts history older
//! than `retention`, never past [`KvStore::watch_progress_revision`].
//!
//! **Bounded lag (F-028, F-037).** When `retention <= interval` (the default:
//! both `5m`) the loop samples every `interval / 4` ([`CompactionConfig::tick_period`])
//! and on each sample compacts to the newest sampled revision that is at least
//! `interval` old. History therefore always spans at least `interval` (the
//! minimum upstream `storage/etcd3/compact.go` keeps by compacting to the
//! previous tick's revision), while any revision is compacted within
//! `1.25 * interval + C` of its write plus a few ticks of timer jitter, whatever
//! the phase of the write against the ticks, where `C` is the duration of one
//! [`KvStore::compact`] that finishes within a tick; the conformance test `API
//! chunking should support continue listing ... compacted away` waits at most
//! `2 * DefaultCompactInterval` for its `410`.
//!
//! **Slow compacts (F-063).** The loop anchors each deadline at the tick's
//! wake-up, before its compact. A compact longer than `tick_period` therefore
//! stretches the tick spacing to `g = max(tick_period, C)` (the following tick
//! starts as soon as it returns, with no burst), and the bound becomes
//! `g + ceil(interval / g) * g + C` (`2 * interval` for `C = interval / 2`). It
//! reduces to `1.25 * interval + C` for `C <= tick_period`. When `retention > interval`,
//! planning is retention-only on `interval` ticks, unchanged (the bound is
//! `retention + interval` plus one tick of sampling jitter).
//!
//! **Durable floor.** Planning is driven by
//! [`KvStore::durable_compacted_revision`], never by the live
//! [`KvStore::compacted_revision`]. After a Raft store restores a newer
//! checkpoint its live floor jumps to the checkpoint head while the replicated
//! floor (the highest committed `Compact` entry) stays lower; a fallback to an
//! older checkpoint + WAL replay then only reproduces the *replicated* floor. The
//! planner therefore keeps proposing `Compact(rev)` until the durable floor covers
//! every revision that aged past `retention`, even when the live floor already
//! does (the Raft stores log such entries).
//!
//! The loop owns no timer: callers supply `sleep_until` (for example
//! `tokio::time::sleep_until`), keeping this Tier-0 crate runtime-free. Idle
//! stores perform zero compaction writes. Failed [`KvStore::compact`] calls are
//! counted, reported to any installed [`CompactionObserver`] and retried on later
//! ticks without terminating the loop. An optional [`CompactionGate`] (an HA
//! replica's "am I the leader" check) keeps sampling on every tick but proposes
//! only while it returns `true`, so a newly elected leader compacts aged history
//! as soon as it takes over.

use core::fmt;
use core::future::Future;
use core::pin::{Pin, pin};
use core::task::Poll;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::{KvStore, Revision, StoreError};

/// Default periodic compaction interval (`5m`, matching upstream
/// `kube-apiserver` `--etcd-compaction-interval`).
pub const DEFAULT_COMPACTION_INTERVAL: Duration = Duration::from_secs(300);

/// Default MVCC history retention window (`5m`, matching upstream
/// `kube-apiserver` / `etcd` auto-compaction retention). Equal to
/// [`DEFAULT_COMPACTION_INTERVAL`], so the default policy runs in bounded-lag mode
/// ([`CompactionTracker::for_config`]): every revision is compacted within `10m`.
pub const DEFAULT_COMPACTION_RETENTION: Duration = Duration::from_secs(300);

/// Samples per `interval` in bounded-lag mode (F-037): ticks every
/// `interval / 4` bound the write-to-compaction lag at `1.25 * interval`.
const BOUNDED_LAG_SAMPLES_PER_INTERVAL: u32 = 4;

/// Maximum `(Instant, Revision)` checkpoints held in [`CompactionTracker`].
///
/// Caps tracker memory to a few kilobytes even for extreme `retention / interval`
/// ratios while maintaining sub-1% retention accuracy.
const MAX_TRACKED_SAMPLES: usize = 256;

/// Upper bound accepted for compaction interval / retention durations (`365d`),
/// preventing `Instant` addition overflow on absurdly large CLI values.
pub const MAX_COMPACTION_DURATION: Duration = Duration::from_secs(365 * 86_400);

/// Periodic time-based MVCC compaction policy.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CompactionConfig {
    /// How often the compactor samples progress and checks for aged history.
    /// [`Duration::ZERO`] disables periodic compaction.
    pub interval: Duration,
    /// Minimum age a revision must reach before compaction may reclaim it
    /// (keeps recent history readable and watchable so active informers do not
    /// immediately receive `410 Gone`).
    pub retention: Duration,
}

const _: () = assert!(core::mem::size_of::<CompactionConfig>() <= 32);

impl Default for CompactionConfig {
    fn default() -> Self {
        Self {
            interval: DEFAULT_COMPACTION_INTERVAL,
            retention: DEFAULT_COMPACTION_RETENTION,
        }
    }
}

impl CompactionConfig {
    /// Constructs a compaction policy with the given interval and retention.
    #[must_use]
    pub const fn new(interval: Duration, retention: Duration) -> Self {
        Self {
            interval,
            retention,
        }
    }

    /// Constructs a disabled compaction policy (`interval == 0`).
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            interval: Duration::ZERO,
            retention: DEFAULT_COMPACTION_RETENTION,
        }
    }

    /// `true` when periodic compaction is active (`interval > 0`).
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        !self.interval.is_zero()
    }

    /// `true` in bounded-lag mode: enabled with `retention <= interval`.
    #[must_use]
    pub const fn is_bounded_lag(self) -> bool {
        self.is_enabled() && self.retention.as_nanos() <= self.interval.as_nanos()
    }

    /// `true` when enabled with `retention < interval` (F-062). The planner
    /// never keeps less than `interval` of history (upstream's minimum, see
    /// [`CompactionTracker::for_config`]), so such a retention would be
    /// silently raised to `interval`: the shipped CLIs reject it as a
    /// configuration error instead of keeping more history than requested.
    #[must_use]
    pub const fn retention_shorter_than_interval(self) -> bool {
        self.is_enabled() && self.retention.as_nanos() < self.interval.as_nanos()
    }

    /// Delay between two compactor ticks (each samples and may compact).
    ///
    /// Bounded-lag mode (F-037): `interval / 4`, rounded up so four ticks always
    /// span at least `interval`. Otherwise `interval`. `interval` is capped at
    /// [`MAX_COMPACTION_DURATION`].
    #[must_use]
    pub fn tick_period(self) -> Duration {
        let interval = self.interval.min(MAX_COMPACTION_DURATION);
        if !self.is_bounded_lag() {
            return interval;
        }
        let nanos = interval
            .as_nanos()
            .div_ceil(u128::from(BOUNDED_LAG_SAMPLES_PER_INTERVAL));
        Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
    }
}

/// Cumulative counters recorded by a periodic compactor.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct CompactionStats {
    /// Periodic ticks evaluated (excluding the initial startup seed sample).
    pub ticks: u64,
    /// Ticks that proposed nothing: no revision had aged past retention above
    /// the durable compaction floor, or the [`CompactionGate`] was closed.
    pub noop_ticks: u64,
    /// Successful `KvStore::compact` calls.
    pub compactions: u64,
    /// Failed `KvStore::compact` calls (retried on subsequent ticks).
    pub errors: u64,
    /// Highest compaction floor confirmed by `KvStore::compact` (`0` before any
    /// successful compaction).
    pub last_compacted_rev: u64,
}

const _: () = assert!(core::mem::size_of::<CompactionStats>() <= 40);

/// Thread-safe live counters updated by [`run_compaction_loop`].
#[derive(Debug, Default)]
pub struct CompactionMetrics {
    ticks: AtomicU64,
    noop_ticks: AtomicU64,
    compactions: AtomicU64,
    errors: AtomicU64,
    last_compacted_rev: AtomicU64,
}

impl CompactionMetrics {
    /// Creates zeroed compaction counters.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ticks: AtomicU64::new(0),
            noop_ticks: AtomicU64::new(0),
            compactions: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            last_compacted_rev: AtomicU64::new(0),
        }
    }

    /// Point-in-time snapshot of all counters.
    #[must_use]
    pub fn snapshot(&self) -> CompactionStats {
        let compactions = self.compactions.load(Ordering::Acquire);
        CompactionStats {
            ticks: self.ticks.load(Ordering::Relaxed),
            noop_ticks: self.noop_ticks.load(Ordering::Relaxed),
            compactions,
            errors: self.errors.load(Ordering::Relaxed),
            last_compacted_rev: self.last_compacted_rev.load(Ordering::Acquire),
        }
    }

    fn record_tick(&self, noop: bool) {
        self.ticks.fetch_add(1, Ordering::Relaxed);
        if noop {
            self.noop_ticks.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn record_compacted(&self, floor: Revision) {
        self.last_compacted_rev
            .fetch_max(floor.get(), Ordering::Release);
        self.compactions.fetch_add(1, Ordering::Release);
    }

    fn record_error(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }
}

/// Outcome of one attempted `KvStore::compact` call (never emitted on no-op
/// ticks).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompactionEvent {
    /// `KvStore::compact` succeeded.
    Compacted {
        /// Revision passed to `KvStore::compact`.
        target: Revision,
        /// Monotonic compaction floor returned by the store.
        floor: Revision,
        /// Elapsed duration of the `KvStore::compact` call.
        duration: Duration,
    },
    /// `KvStore::compact` failed; the aged checkpoint is kept for retry.
    Failed {
        /// Revision passed to `KvStore::compact`.
        target: Revision,
        /// Store error returned by `KvStore::compact`.
        error: StoreError,
        /// Elapsed duration before failure.
        duration: Duration,
    },
}

/// Optional callback invoked after each actual compaction attempt.
pub type CompactionObserver = Arc<dyn Fn(&CompactionEvent) + Send + Sync>;

/// Optional proposal gate consulted on every tick that has an aged target: the
/// loop keeps sampling while it returns `false` but only calls
/// `KvStore::compact` while it returns `true` (e.g. "this HA replica is the Raft
/// leader", so followers never spam `NotLeader` proposals).
pub type CompactionGate = Arc<dyn Fn() -> bool + Send + Sync>;

/// Optional instrumentation and gating for [`run_compaction_loop`].
#[derive(Clone, Default)]
pub struct CompactionHooks {
    /// Shared live counters, updated on every tick and attempt.
    pub metrics: Option<Arc<CompactionMetrics>>,
    /// Callback notified on every completed or failed compaction attempt.
    pub observer: Option<CompactionObserver>,
    /// Proposal gate (see [`CompactionGate`]); `None` always proposes.
    pub gate: Option<CompactionGate>,
}

impl fmt::Debug for CompactionHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompactionHooks")
            .field(
                "metrics",
                &self.metrics.as_deref().map(CompactionMetrics::snapshot),
            )
            .field("observer", &self.observer.is_some())
            .field("gate", &self.gate.is_some())
            .finish()
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct RevisionSample {
    at: Instant,
    rev: Revision,
}

const _: () = assert!(core::mem::size_of::<RevisionSample>() <= 32);

/// Deterministic, bounded-memory time-based compaction planner.
///
/// Maintains a strictly ascending ring of `(Instant, Revision)` checkpoints
/// sampled from [`KvStore::watch_progress_revision`]. Every revision `<= s.rev`
/// was committed at or before `s.at`, so once `now - s.at >= retention` it is
/// safe to compact up to `min(s.rev, current_watch_progress_revision)`.
///
/// The `floor` passed to [`Self::seed`] / [`Self::plan`] must be the store's
/// **durable** floor ([`KvStore::durable_compacted_revision`]): a live floor
/// raised by a checkpoint restore must not suppress the replicated `Compact`
/// entry that makes the compaction survive a fallback to an older checkpoint.
/// The tracked floor never drops below [`Revision::INITIAL`]: no revision exists
/// below it, so compacting there reclaims nothing.
#[derive(Clone, Debug)]
pub struct CompactionTracker {
    retention: Duration,
    min_sample_gap: Duration,
    max_samples: usize,
    samples: VecDeque<RevisionSample>,
    last_compacted: Revision,
}

impl CompactionTracker {
    /// Creates the tracker [`run_compaction_loop`] uses for `config`. In
    /// bounded-lag mode ([`CompactionConfig::is_bounded_lag`]) the minimum age is
    /// `interval`: driven every [`CompactionConfig::tick_period`], each tick
    /// compacts to the newest sample at least `interval` old (see the module
    /// docs). Otherwise it is [`Self::new`]`(retention)`.
    #[must_use]
    pub fn for_config(config: CompactionConfig) -> Self {
        if config.is_bounded_lag() {
            Self::new(config.interval.min(MAX_COMPACTION_DURATION))
        } else {
            Self::new(config.retention)
        }
    }

    /// Creates a new tracker for the given `retention` window.
    #[must_use]
    pub fn new(retention: Duration) -> Self {
        Self::with_max_samples(retention, MAX_TRACKED_SAMPLES)
    }

    /// Creates a tracker with a custom sample ring capacity (minimum 2).
    #[must_use]
    pub fn with_max_samples(retention: Duration, max_samples: usize) -> Self {
        let cap = max_samples.max(2);
        let buckets = u32::try_from(cap / 2).unwrap_or(u32::MAX).max(1);
        Self {
            retention,
            min_sample_gap: retention / buckets,
            max_samples: cap,
            samples: VecDeque::new(),
            last_compacted: Revision::INITIAL,
        }
    }

    /// Number of retained `(Instant, Revision)` checkpoints.
    #[must_use]
    pub fn sample_count(&self) -> usize {
        self.samples.len()
    }

    /// Highest durable compaction floor observed or confirmed so far (never
    /// below [`Revision::INITIAL`]).
    #[must_use]
    pub const fn last_compacted(&self) -> Revision {
        self.last_compacted
    }

    /// Records the initial startup checkpoint so pre-existing history above the
    /// durable floor ages out after `retention` without compacting immediately
    /// on restart — including history the live floor already hides after a
    /// checkpoint restore (`durable_floor < watch_progress <= live floor`).
    pub fn seed(&mut self, now: Instant, watch_progress: Revision, durable_floor: Revision) {
        self.last_compacted = self.last_compacted.max(durable_floor);
        if watch_progress > self.last_compacted {
            self.samples.push_back(RevisionSample {
                at: now,
                rev: watch_progress,
            });
        }
    }

    /// Evaluates one tick at `now`, returning `Some(target)` when history older
    /// than `retention` is ready to compact.
    ///
    /// Guarantees:
    /// * `target <= watch_progress` (never compacts past watch fan-out).
    /// * `target > durable_floor` and `target > last_compacted` (strictly
    ///   monotonic, never issues no-op compactions on an idle store).
    /// * Aged checkpoints stay at the front until [`Self::record_compacted`]
    ///   confirms them, so a failed (or gated) compaction retries automatically.
    /// * The target is the newest checkpoint at least `retention` old, so no
    ///   revision younger than `retention` is ever compacted.
    pub fn plan(
        &mut self,
        now: Instant,
        watch_progress: Revision,
        durable_floor: Revision,
    ) -> Option<Revision> {
        self.last_compacted = self.last_compacted.max(durable_floor);
        let effective_floor = self.last_compacted;

        self.prune_at_or_below(effective_floor);
        self.record_sample(now, watch_progress, effective_floor);

        // Coalesce dominated expired samples at the front while keeping the
        // newest expired checkpoint intact until compaction succeeds.
        while self.samples.len() >= 2
            && self
                .samples
                .get(1)
                .is_some_and(|next| now.saturating_duration_since(next.at) >= self.retention)
        {
            let _dominated = self.samples.pop_front();
        }

        let front = self.samples.front().copied()?;
        if now.saturating_duration_since(front.at) < self.retention {
            return None;
        }

        let target = front.rev.min(watch_progress);
        if target > effective_floor {
            Some(target)
        } else {
            let _stale = self.samples.pop_front();
            self.maybe_shrink();
            None
        }
    }

    /// Confirms that `KvStore::compact` durably reached `floor`, advancing the
    /// monotonic floor and pruning covered checkpoints.
    pub fn record_compacted(&mut self, floor: Revision) {
        self.last_compacted = self.last_compacted.max(floor);
        self.prune_at_or_below(self.last_compacted);
        self.maybe_shrink();
    }

    fn record_sample(&mut self, now: Instant, watch_progress: Revision, effective_floor: Revision) {
        if watch_progress <= effective_floor {
            return;
        }
        let should_record = match self.samples.back() {
            None => true,
            Some(back) => {
                watch_progress > back.rev
                    && now.saturating_duration_since(back.at) >= self.min_sample_gap
            }
        };
        if !should_record {
            return;
        }
        if self.samples.len() >= self.max_samples {
            // Ring at cap: conservatively update the newest slot (delays
            // compaction slightly rather than ever compacting prematurely).
            if let Some(back) = self.samples.back_mut() {
                *back = RevisionSample {
                    at: now,
                    rev: watch_progress,
                };
            }
        } else {
            self.samples.push_back(RevisionSample {
                at: now,
                rev: watch_progress,
            });
        }
    }

    fn prune_at_or_below(&mut self, floor: Revision) {
        while self.samples.front().is_some_and(|s| s.rev <= floor) {
            let _pruned = self.samples.pop_front();
        }
    }

    fn maybe_shrink(&mut self) {
        if self.samples.is_empty() && self.samples.capacity() > 64 {
            self.samples.shrink_to(16);
        }
    }
}

/// Non-generic core state for [`run_compaction_loop`] (keeps the generic async
/// wrapper tiny so LLVM monomorphizes minimal code per store type).
struct CompactionLoopState {
    tracker: CompactionTracker,
    stats: CompactionStats,
    hooks: CompactionHooks,
}

impl CompactionLoopState {
    fn new(config: CompactionConfig, hooks: CompactionHooks) -> Self {
        Self {
            tracker: CompactionTracker::for_config(config),
            stats: CompactionStats::default(),
            hooks,
        }
    }

    fn plan_tick(
        &mut self,
        now: Instant,
        watch_progress: Revision,
        durable_floor: Revision,
    ) -> Option<Revision> {
        let planned = self.tracker.plan(now, watch_progress, durable_floor);
        // A closed gate keeps the aged samples for the next tick (or the next
        // leader term) instead of proposing.
        let target = planned.filter(|_| self.hooks.gate.as_ref().is_none_or(|open| open()));
        self.stats.ticks += 1;
        if target.is_none() {
            self.stats.noop_ticks += 1;
        }
        if let Some(m) = &self.hooks.metrics {
            m.record_tick(target.is_none());
        }
        target
    }

    fn finish_compact(
        &mut self,
        target: Revision,
        res: Result<Revision, StoreError>,
        duration: Duration,
    ) {
        match res {
            Ok(floor) => {
                // Only `target` itself is known to be durably committed: a Raft
                // store answers with its *live* floor, which may already exceed
                // `target` after a checkpoint restore without a replicated entry.
                self.tracker.record_compacted(target.min(floor));
                self.stats.compactions += 1;
                self.stats.last_compacted_rev = self.stats.last_compacted_rev.max(floor.get());
                if let Some(m) = &self.hooks.metrics {
                    m.record_compacted(floor);
                }
                if let Some(obs) = &self.hooks.observer {
                    obs(&CompactionEvent::Compacted {
                        target,
                        floor,
                        duration,
                    });
                }
            }
            Err(error) => {
                self.stats.errors += 1;
                if let Some(m) = &self.hooks.metrics {
                    m.record_error();
                }
                if let Some(obs) = &self.hooks.observer {
                    obs(&CompactionEvent::Failed {
                        target,
                        error,
                        duration,
                    });
                }
            }
        }
    }
}

/// Polls `stop` before `fut` on every wake-up: `None` once `stop` resolved
/// (`fut` is dropped unfinished), `Some(output)` when `fut` completed first.
async fn until_stopped<F, G>(mut stop: Pin<&mut F>, fut: G) -> Option<G::Output>
where
    F: Future<Output = ()>,
    G: Future,
{
    let mut fut = pin!(fut);
    core::future::poll_fn(move |cx| {
        if stop.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        fut.as_mut().poll(cx).map(Some)
    })
    .await
}

/// Runs periodic time-based MVCC compaction over `store` until `stop` resolves.
///
/// `sleep_until(deadline)` must return a future that completes at or after
/// `deadline` (e.g. `tokio::time::sleep_until`). Each tick fires a full
/// [`CompactionConfig::tick_period`] (`interval`, or `interval / 4` in bounded-lag
/// mode) after the previous tick's observed wake-up (not on a fixed
/// `start + k * interval` grid), so a late tick delays the following one by a full
/// interval (no catch-up bursts) and timer jitter never makes an aged
/// checkpoint look younger than `retention`. The deadline is taken from the
/// wake-up *before* the tick's compact: a compact longer than the tick period
/// makes the next tick start as soon as it returns, which adds its duration to
/// the lag bound (module docs, F-063). `stop` is polled first on every
/// wake-up, so shutdown never waits for a tick or an in-flight
/// `KvStore::compact`.
///
/// Returns immediately with zeroed stats if `!config.is_enabled()`.
pub async fn run_compaction_loop<S, F, T, TF>(
    store: &S,
    config: CompactionConfig,
    hooks: CompactionHooks,
    stop: F,
    mut sleep_until: T,
) -> CompactionStats
where
    S: KvStore,
    F: Future<Output = ()>,
    T: FnMut(Instant) -> TF,
    TF: Future<Output = ()>,
{
    let mut state = CompactionLoopState::new(config, hooks);
    if !config.is_enabled() {
        return state.stats;
    }
    let mut stop = pin!(stop);
    let period = config.tick_period();
    let start = Instant::now();
    state.tracker.seed(
        start,
        store.watch_progress_revision(),
        store.durable_compacted_revision(),
    );
    let Some(mut next) = start.checked_add(period) else {
        stop.await;
        return state.stats;
    };
    loop {
        if until_stopped(stop.as_mut(), sleep_until(next))
            .await
            .is_none()
        {
            return state.stats;
        }
        let now = Instant::now();
        let planned = state.plan_tick(
            now,
            store.watch_progress_revision(),
            store.durable_compacted_revision(),
        );
        if let Some(rev) = planned {
            let started = Instant::now();
            let compact = Box::pin(store.compact(rev));
            let Some(res) = until_stopped(stop.as_mut(), compact).await else {
                return state.stats;
            };
            state.finish_compact(rev, res, started.elapsed());
        }
        let Some(deadline) = next_tick_deadline(now, period) else {
            stop.await;
            return state.stats;
        };
        next = deadline;
    }
}

/// Deadline of the tick after one observed at `now`: a full `interval` after
/// the instant this tick's checkpoint was stamped with, never a fixed
/// `start + k * interval` grid (upstream `kube-apiserver`'s compactor likewise
/// waits `time.After(interval)` after each run).
///
/// Checkpoints are stamped with the *observed* wake-up time, which trails the
/// requested deadline by timer jitter. On a fixed grid the gap between two
/// stamps is `interval + jitter_next - jitter_prev`, i.e. slightly *below*
/// `interval` whenever the earlier wake-up was later; with the default
/// `retention == interval` the previous tick's checkpoint then missed the
/// `age >= retention` check by microseconds and compaction slipped a whole
/// interval (lag up to `3 * interval`, past the `2 * interval` the upstream
/// chunking conformance spec allows). Anchoring on `now` makes consecutive
/// stamps at least `interval` apart, so a checkpoint is always aged at the
/// tick `ceil(retention / interval)` ticks later.
fn next_tick_deadline(now: Instant, interval: Duration) -> Option<Instant> {
    now.checked_add(interval)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::INITIAL_REVISION;

    fn rev(offset: u64) -> Revision {
        Revision(INITIAL_REVISION + offset)
    }

    /// Worst write-to-compaction lag observed by [`replay_loop`].
    struct Replay {
        max_lag: Duration,
        compactions: u32,
    }

    /// Replays `run_compaction_loop`'s clock arithmetic (sleep to `deadline`,
    /// wake `jitter` later, stamp + plan at the observed `now`, schedule the
    /// next deadline with `schedule(prev_deadline, now, interval)`) over a
    /// store that commits one write 1 ms after every tick. Asserts that no
    /// compaction ever reclaims a revision younger than `retention` and
    /// returns the worst write-to-compaction lag.
    fn replay_loop(
        interval: Duration,
        retention: Duration,
        jitters: &[Duration],
        ticks: usize,
        schedule: impl Fn(Instant, Instant, Duration) -> Instant,
    ) -> Replay {
        let t0 = Instant::now();
        let mut tracker = CompactionTracker::new(retention);
        // (commit time, revision, compacted at)
        let mut writes: Vec<(Instant, Revision, Option<Instant>)> = vec![(t0, rev(1), None)];
        let mut head = rev(1);
        let mut floor = rev(0);
        tracker.seed(t0, head, floor);
        let mut deadline = t0 + interval;
        let mut compactions = 0;
        for jitter in jitters.iter().cycle().take(ticks) {
            let now = deadline + *jitter;
            if let Some(target) = tracker.plan(now, head, floor) {
                for (committed, r, compacted) in &mut writes {
                    if *r <= target && compacted.is_none() {
                        assert!(
                            now.duration_since(*committed) >= retention,
                            "compacted {r:?} only {:?} after its commit",
                            now.duration_since(*committed),
                        );
                        *compacted = Some(now);
                    }
                }
                tracker.record_compacted(target);
                floor = target;
                compactions += 1;
            }
            head = Revision(head.get() + 1);
            writes.push((now + Duration::from_millis(1), head, None));
            deadline = schedule(deadline, now, interval);
        }
        let max_lag = writes
            .iter()
            .filter_map(|(committed, _, compacted)| compacted.map(|c| c.duration_since(*committed)))
            .max()
            .unwrap_or_default();
        Replay {
            max_lag,
            compactions,
        }
    }

    /// Wake-ups alternately 5 ms and 0 ms late: every other tick wakes
    /// *earlier* relative to its deadline than the tick before it.
    const ALTERNATING_JITTER: [Duration; 2] = [Duration::from_millis(5), Duration::ZERO];

    /// The pre-fix fixed `start + k * interval` grid.
    fn grid_schedule(prev_deadline: Instant, now: Instant, interval: Duration) -> Instant {
        let scheduled = prev_deadline + interval;
        if scheduled > now {
            scheduled
        } else {
            now + interval
        }
    }

    /// Conformance regression (`chunking.go` "continue listing ... compacted
    /// away" waits `2 * DefaultCompactInterval`): with the default
    /// `retention == interval` and jittery wake-ups, every write is compacted
    /// within `2 * interval` (+ jitter) and every tick after the first compacts.
    #[test]
    fn loop_schedule_compacts_within_two_intervals_despite_jitter() {
        let interval = DEFAULT_COMPACTION_INTERVAL;
        let replay = replay_loop(
            interval,
            DEFAULT_COMPACTION_RETENTION,
            &ALTERNATING_JITTER,
            40,
            |_, now, interval| next_tick_deadline(now, interval).expect("in range"),
        );
        // Every tick compacts except the 2nd: the first write lands just after
        // tick 1, so nothing has aged yet at tick 2.
        assert_eq!(replay.compactions, 39, "a tick skipped compaction");
        assert!(
            replay.max_lag <= 2 * interval + Duration::from_millis(10),
            "lag {:?} exceeds 2 x interval",
            replay.max_lag,
        );

        // Retention a non-multiple of the interval: still bounded by
        // `ceil(retention / interval) + 1` intervals.
        let replay = replay_loop(
            Duration::from_secs(60),
            Duration::from_secs(150),
            &ALTERNATING_JITTER,
            60,
            |_, now, interval| next_tick_deadline(now, interval).expect("in range"),
        );
        assert!(
            replay.max_lag <= Duration::from_secs(4 * 60) + Duration::from_millis(10),
            "lag {:?}",
            replay.max_lag,
        );
    }

    /// Documents the bug the scheduler fixes: on a fixed grid the same jitter
    /// makes alternate ticks miss the `age >= retention` check by
    /// milliseconds, so compaction lags up to `3 * interval`.
    #[test]
    fn fixed_grid_schedule_skips_ticks_under_jitter() {
        let interval = DEFAULT_COMPACTION_INTERVAL;
        let replay = replay_loop(
            interval,
            DEFAULT_COMPACTION_RETENTION,
            &ALTERNATING_JITTER,
            40,
            grid_schedule,
        );
        assert!(
            replay.compactions < 30,
            "grid skipped only {} ticks",
            39 - replay.compactions
        );
        assert!(
            replay.max_lag > 2 * interval + Duration::from_secs(60),
            "lag {:?}",
            replay.max_lag,
        );
    }

    #[test]
    fn tracker_idle_store_is_noop() {
        let t0 = Instant::now();
        let mut tracker = CompactionTracker::new(Duration::from_secs(300));
        tracker.seed(t0, rev(0), rev(0));
        assert_eq!(tracker.sample_count(), 0);
        for i in 1..=10u64 {
            let now = t0 + Duration::from_secs(i * 300);
            assert_eq!(tracker.plan(now, rev(0), rev(0)), None);
            assert_eq!(tracker.sample_count(), 0);
        }
    }

    /// A never-compacted Raft store reports a durable floor of `0`
    /// (`NEVER_COMPACTED`) below its empty head `INITIAL_REVISION`: nothing exists
    /// below `INITIAL_REVISION`, so an idle empty store still never compacts.
    #[test]
    fn tracker_never_compacts_at_or_below_initial_revision() {
        let t0 = Instant::now();
        let mut tracker = CompactionTracker::new(Duration::from_secs(60));
        tracker.seed(t0, rev(0), Revision(0));
        assert_eq!(tracker.sample_count(), 0);
        assert_eq!(tracker.last_compacted(), Revision::INITIAL);
        let t5 = t0 + Duration::from_secs(300);
        assert_eq!(tracker.plan(t5, rev(0), Revision(0)), None);
        // The first write above the empty head does age out normally.
        assert_eq!(tracker.plan(t5, rev(1), Revision(0)), None);
        let t7 = t0 + Duration::from_secs(420);
        assert_eq!(tracker.plan(t7, rev(1), Revision(0)), Some(rev(1)));
    }

    #[test]
    fn tracker_compacts_older_than_retention_and_preserves_newer() {
        let t0 = Instant::now();
        let retention = Duration::from_secs(300);
        let mut tracker = CompactionTracker::new(retention);
        tracker.seed(t0, rev(0), rev(0));

        // 1-minute ticks over 10 minutes with 5-minute retention.
        // At minute m, writes have advanced revision to m * 10.
        for m in 1..=5u64 {
            let now = t0 + Duration::from_secs(m * 60);
            // Sample at m=1 is only 4m old at m=5, so nothing compacts yet.
            assert_eq!(tracker.plan(now, rev(m * 10), rev(0)), None, "m={m}");
        }
        assert_eq!(tracker.sample_count(), 5);

        // At m=6, sample (1m, rev(10)) is 5m old -> compacts to rev(10),
        // preserving writes from m=2..=6 (rev(20)..=rev(60)).
        let t6 = t0 + Duration::from_secs(6 * 60);
        let target = tracker.plan(t6, rev(60), rev(0));
        assert_eq!(target, Some(rev(10)));
        tracker.record_compacted(rev(10));

        // At m=7, sample (2m, rev(20)) ages out -> compacts to rev(20).
        let t7 = t0 + Duration::from_secs(7 * 60);
        let target = tracker.plan(t7, rev(70), rev(10));
        assert_eq!(target, Some(rev(20)));
        tracker.record_compacted(rev(20));

        // Cluster goes idle at rev(70); after retention passes from m=7,
        // eventually compacts through rev(70) and then stops emitting work.
        let t13 = t0 + Duration::from_secs(13 * 60);
        let target = tracker.plan(t13, rev(70), rev(20));
        assert_eq!(target, Some(rev(70)));
        tracker.record_compacted(rev(70));
        assert_eq!(tracker.sample_count(), 0);

        let t20 = t0 + Duration::from_secs(20 * 60);
        assert_eq!(tracker.plan(t20, rev(70), rev(70)), None);
    }

    #[test]
    fn tracker_retries_after_transient_error_and_coalesces_expired() {
        let t0 = Instant::now();
        let mut tracker = CompactionTracker::new(Duration::from_secs(300));
        tracker.seed(t0, rev(10), rev(0));

        let t1 = t0 + Duration::from_secs(60);
        assert_eq!(tracker.plan(t1, rev(20), rev(0)), None);

        // At t=5m, rev(10) is eligible, but compact() fails (no record_compacted).
        let t5 = t0 + Duration::from_secs(300);
        assert_eq!(tracker.plan(t5, rev(30), rev(0)), Some(rev(10)));

        // At t=6m, both rev(10) and rev(20) are expired -> coalesces to rev(20).
        let t6 = t0 + Duration::from_secs(360);
        assert_eq!(tracker.plan(t6, rev(40), rev(0)), Some(rev(20)));
        tracker.record_compacted(rev(20));
        assert_eq!(tracker.last_compacted(), rev(20));
    }

    #[test]
    fn tracker_never_exceeds_watch_progress_or_regresses_floor() {
        let t0 = Instant::now();
        let mut tracker = CompactionTracker::new(Duration::from_secs(60));
        tracker.seed(t0, rev(50), rev(10));

        // Even if watch_progress transiently reports a lower revision than an
        // earlier sample, target is strictly clamped to watch_progress.
        let t2 = t0 + Duration::from_secs(120);
        assert_eq!(tracker.plan(t2, rev(30), rev(10)), Some(rev(30)));
        tracker.record_compacted(rev(30));

        // External compaction jumps floor to rev(60); tracker never regresses.
        let t3 = t0 + Duration::from_secs(180);
        assert_eq!(tracker.plan(t3, rev(60), rev(60)), None);
        assert_eq!(tracker.last_compacted(), rev(60));
    }

    #[test]
    fn tracker_zero_retention_compacts_to_safe_head_immediately() {
        let t0 = Instant::now();
        let mut tracker = CompactionTracker::new(Duration::ZERO);
        tracker.seed(t0, rev(0), rev(0));

        let t1 = t0 + Duration::from_secs(1);
        assert_eq!(tracker.plan(t1, rev(15), rev(0)), Some(rev(15)));
        tracker.record_compacted(rev(15));

        // No writes before t2 -> no-op.
        let t2 = t0 + Duration::from_secs(2);
        assert_eq!(tracker.plan(t2, rev(15), rev(15)), None);
    }

    #[test]
    fn tracker_bounds_sample_ring_for_extreme_ratios() {
        let t0 = Instant::now();
        let mut tracker = CompactionTracker::with_max_samples(Duration::from_secs(3600), 16);
        tracker.seed(t0, rev(0), rev(0));
        for i in 1..=1000u64 {
            let now = t0 + Duration::from_secs(i);
            let _ = tracker.plan(now, rev(i), rev(0));
            assert!(
                tracker.sample_count() <= 16,
                "sample ring exceeded cap at i={i}: {}",
                tracker.sample_count()
            );
        }
    }

    /// Drives `tracker` like [`run_compaction_loop`] does: ticks every `period`
    /// after the previous *observed* wake-up, each waking `jitter[k]` late. A
    /// planned compaction takes `cost` (a revision counts as reclaimed when it
    /// returns), and the next tick waits for it: `max(deadline, done)`. One
    /// write commits `phase` after start (before or after the first tick), then
    /// one 1 ms after every tick. Asserts that no compaction ever reclaims a
    /// revision younger than `min_age` and that every write older than `bound` at
    /// the end was compacted; returns the worst write-to-compaction lag.
    fn worst_lag_at(
        mut tracker: CompactionTracker,
        period: Duration,
        jitter: &[Duration],
        phase: Duration,
        min_age: Duration,
        bound: Duration,
        cost: Duration,
    ) -> Duration {
        let t0 = Instant::now();
        tracker.seed(t0, rev(0), rev(0));
        // (commit time, revision, compacted at)
        let mut writes: Vec<(Instant, Revision, Option<Instant>)> =
            vec![(t0 + phase, rev(1), None)];
        let mut floor = rev(0);
        let mut deadline = t0 + period;
        let mut now = t0;
        for j in jitter.iter().cycle().take(120) {
            now = deadline + *j;
            let head = writes
                .iter()
                .filter(|(at, _, _)| *at <= now)
                .map(|(_, r, _)| *r)
                .max()
                .unwrap_or(rev(0));
            let mut done = now;
            if let Some(target) = tracker.plan(now, head, floor) {
                assert!(target <= head, "never past watch progress");
                done = now + cost;
                for (committed, r, compacted) in &mut writes {
                    if *r <= target && compacted.is_none() {
                        assert!(
                            now.duration_since(*committed) >= min_age,
                            "compacted {r:?} only {:?} after its commit",
                            now.duration_since(*committed),
                        );
                        *compacted = Some(done);
                    }
                }
                tracker.record_compacted(target);
                floor = target;
            }
            let next = Revision(u64::try_from(writes.len()).unwrap() + INITIAL_REVISION + 1);
            writes.push((now + Duration::from_millis(1), next, None));
            deadline = next_tick_deadline(now, period).expect("in range").max(done);
        }
        for (committed, r, compacted) in &writes {
            if now.duration_since(*committed) > bound {
                assert!(compacted.is_some(), "{r:?} still not compacted");
            }
        }
        writes
            .iter()
            .filter_map(|(committed, _, compacted)| compacted.map(|c| c.duration_since(*committed)))
            .max()
            .unwrap_or_default()
    }

    /// F-037: at the default policy (`interval == retention == 5m`) ticks run every
    /// `interval / 4` and every revision is compacted within `1.25 * interval` (+
    /// the jitter of five ticks), whatever its phase against the ticks: including
    /// a write right after start (the focused conformance run's start-aligned
    /// phase, which F-028 compacted only after ~`2 * interval`). No revision
    /// younger than `interval` is ever compacted.
    #[test]
    fn bounded_lag_compacts_within_one_and_a_quarter_intervals_at_any_phase() {
        let cfg = CompactionConfig::default();
        let i = cfg.interval;
        let period = cfg.tick_period();
        assert_eq!(period, Duration::from_secs(75));
        let jitter = [
            Duration::from_millis(900),
            Duration::ZERO,
            Duration::from_millis(400),
        ];
        let eps = 5 * Duration::from_millis(900);
        for phase in [
            Duration::from_millis(1),
            period / 2,
            period - Duration::from_millis(1),
            period + Duration::from_millis(1),
        ] {
            let lag = worst_lag_at(
                CompactionTracker::for_config(cfg),
                period,
                &jitter,
                phase,
                i,
                i * 5 / 4 + eps,
                Duration::ZERO,
            );
            assert!(lag <= i * 5 / 4 + eps, "phase {phase:?}: lag {lag:?}");
            assert!(lag >= i, "phase {phase:?}: lag {lag:?}");
        }
        // Scaled down (the same rule at a 2 s interval, millisecond jitter).
        let small = CompactionConfig::new(Duration::from_secs(2), Duration::from_secs(2));
        let jitter_ms = [Duration::from_millis(3), Duration::ZERO];
        let eps = 5 * Duration::from_millis(3);
        let lag = worst_lag_at(
            CompactionTracker::for_config(small),
            small.tick_period(),
            &jitter_ms,
            Duration::from_millis(1),
            small.interval,
            small.interval * 5 / 4 + eps,
            Duration::ZERO,
        );
        assert!(lag <= small.interval * 5 / 4 + eps, "lag {lag:?}");
        // The F-028 schedule (one tick per interval) lags ~2 x interval at the
        // start-aligned phase: the regression F-037 removes.
        let old = worst_lag_at(
            CompactionTracker::new(i),
            i,
            &jitter,
            Duration::from_millis(1),
            i,
            3 * i,
            Duration::ZERO,
        );
        assert!(old > i * 3 / 2, "one-tick-per-interval lag {old:?}");
    }

    /// F-037 negative: a retention below the interval does not shorten history
    /// below `interval` (the upstream minimum), and a sample younger than
    /// `interval` is never a compaction target, even on the quarter ticks.
    #[test]
    fn bounded_lag_never_compacts_anything_younger_than_interval() {
        let t0 = Instant::now();
        let i = Duration::from_secs(300);
        let cfg = CompactionConfig::new(i, Duration::from_secs(1));
        assert!(cfg.is_bounded_lag());
        let mut tracker = CompactionTracker::for_config(cfg);
        tracker.seed(t0, rev(10), rev(0));
        let q = cfg.tick_period();
        assert_eq!(q, Duration::from_secs(75));
        // Quarter ticks: samples rev(20), rev(30), rev(40); nothing is 300 s old yet.
        for (k, r) in [(1u32, 20u64), (2, 30), (3, 40)] {
            assert_eq!(tracker.plan(t0 + q * k, rev(r), rev(0)), None, "k={k}");
        }
        // One nanosecond short of `interval` for the seed: still nothing.
        assert_eq!(
            tracker.plan(t0 + i - Duration::from_nanos(1), rev(45), rev(0)),
            None
        );
        // Exactly `interval`: the seed sample (rev(10)) only, never rev(20+).
        assert_eq!(tracker.plan(t0 + i, rev(50), rev(0)), Some(rev(10)));
        tracker.record_compacted(rev(10));
        assert_eq!(tracker.plan(t0 + i + q, rev(60), rev(10)), Some(rev(20)));
        tracker.record_compacted(rev(20));
        // Retention-only and disabled policies keep their one-interval tick.
        assert_eq!(
            CompactionConfig::new(Duration::from_secs(60), Duration::from_secs(300)).tick_period(),
            Duration::from_secs(60)
        );
        assert_eq!(CompactionConfig::disabled().tick_period(), Duration::ZERO);
        // Rounded up: four ticks always span at least `interval`.
        let odd = CompactionConfig::new(Duration::from_nanos(301), Duration::from_nanos(301));
        assert_eq!(odd.tick_period(), Duration::from_nanos(76));
    }

    /// The documented lag bound for a compact taking `cost` (module docs,
    /// F-063): `g + ceil(interval / g) * g + cost`, `g = max(tick_period, cost)`.
    fn documented_lag_bound(cfg: CompactionConfig, cost: Duration) -> Duration {
        let g = cfg.tick_period().max(cost);
        let ticks = u32::try_from(cfg.interval.as_nanos().div_ceil(g.as_nanos())).unwrap();
        g + g * ticks + cost
    }

    /// F-063: the lag bound accounts for compact time. A compact that finishes
    /// within a tick adds exactly its duration (`1.25 * interval + C`); one
    /// that takes two ticks stretches the tick spacing, so the old
    /// `1.25 * interval` (even `+ C`) claim is exceeded while the documented
    /// bound holds, at every phase. No revision younger than `interval` is
    /// ever compacted, however slow the compact.
    #[test]
    fn bounded_lag_bound_includes_compact_time_even_past_one_tick() {
        let cfg = CompactionConfig::default();
        let i = cfg.interval;
        let period = cfg.tick_period();
        let jitter = [
            Duration::from_millis(900),
            Duration::ZERO,
            Duration::from_millis(400),
        ];
        let eps = 5 * Duration::from_millis(900);
        let phases = [
            Duration::from_millis(1),
            period / 2,
            period - Duration::from_millis(1),
            period + Duration::from_millis(1),
        ];
        let worst = |cost: Duration| {
            let bound = documented_lag_bound(cfg, cost) + eps;
            phases
                .iter()
                .map(|&phase| {
                    worst_lag_at(
                        CompactionTracker::for_config(cfg),
                        period,
                        &jitter,
                        phase,
                        i,
                        bound,
                        cost,
                    )
                })
                .max()
                .unwrap()
        };
        assert_eq!(
            documented_lag_bound(cfg, Duration::ZERO),
            i * 5 / 4,
            "reduces to the F-037 bound"
        );
        // Within a tick: exactly `1.25 * interval + C` (+ jitter).
        let c = Duration::from_secs(30);
        let lag = worst(c);
        assert_eq!(documented_lag_bound(cfg, c), i * 5 / 4 + c);
        assert!(lag <= i * 5 / 4 + c + eps, "C={c:?}: lag {lag:?}");
        assert!(lag > i * 5 / 4, "C={c:?}: compact time is part of the lag");
        // Two ticks per compact: past the old claim, inside the documented one.
        let slow = 2 * period;
        let lag = worst(slow);
        assert_eq!(documented_lag_bound(cfg, slow), 2 * i);
        assert!(lag > i * 5 / 4 + slow, "C={slow:?}: lag {lag:?}");
        assert!(
            lag <= documented_lag_bound(cfg, slow) + eps,
            "C={slow:?}: lag {lag:?}"
        );
    }

    /// F-062: a retention shorter than the interval is flagged (the shipped
    /// CLIs reject it); equal or longer, or a disabled policy, is not.
    #[test]
    fn retention_shorter_than_interval_is_flagged() {
        let m = Duration::from_secs(60);
        assert!(CompactionConfig::new(10 * m, m).retention_shorter_than_interval());
        assert!(CompactionConfig::new(m, Duration::ZERO).retention_shorter_than_interval());
        assert!(!CompactionConfig::new(m, m).retention_shorter_than_interval());
        assert!(
            CompactionConfig::new(m, m - Duration::from_nanos(1)).retention_shorter_than_interval()
        );
        assert!(!CompactionConfig::new(m, 10 * m).retention_shorter_than_interval());
        assert!(!CompactionConfig::default().retention_shorter_than_interval());
        assert!(
            !CompactionConfig::new(Duration::ZERO, m).retention_shorter_than_interval(),
            "disabled"
        );
    }

    /// F-028 negative: bounded-lag mode never compacts past the watch-progress
    /// floor, even when an older sample saw a higher revision.
    #[test]
    fn bounded_lag_never_compacts_past_watch_progress() {
        let t0 = Instant::now();
        let i = Duration::from_secs(300);
        let mut tracker = CompactionTracker::for_config(CompactionConfig::new(i, i));
        tracker.seed(t0, rev(50), rev(0));
        // Watch progress fell behind (a slow watch fan-out): clamp to it.
        assert_eq!(tracker.plan(t0 + i, rev(20), rev(0)), Some(rev(20)));
        tracker.record_compacted(rev(20));
        // Stuck at the floor: nothing to do.
        assert_eq!(tracker.plan(t0 + 2 * i, rev(20), rev(20)), None);
        // Progress resumes: the previous tick saw rev(20) only.
        assert_eq!(tracker.plan(t0 + 3 * i, rev(90), rev(20)), None);
        assert_eq!(tracker.plan(t0 + 4 * i, rev(90), rev(20)), Some(rev(90)));
    }

    /// F-028: a retention longer than the interval, and a disabled policy, keep the
    /// retention-only planner exactly (retention is only an extra floor).
    #[test]
    fn longer_retention_and_disabled_policy_keep_retention_only_planning() {
        let t0 = Instant::now();
        for cfg in [
            CompactionConfig::new(Duration::from_secs(60), Duration::from_secs(300)),
            CompactionConfig::disabled(),
        ] {
            let mut a = CompactionTracker::for_config(cfg);
            let mut b = CompactionTracker::new(cfg.retention);
            a.seed(t0, rev(0), rev(0));
            b.seed(t0, rev(0), rev(0));
            let (mut fa, mut fb) = (rev(0), rev(0));
            for m in 1..=20u64 {
                let now = t0 + Duration::from_secs(m * 60);
                let (pa, pb) = (a.plan(now, rev(m * 10), fa), b.plan(now, rev(m * 10), fb));
                assert_eq!(pa, pb, "{cfg:?} m={m}");
                if let Some(t) = pa {
                    a.record_compacted(t);
                    b.record_compacted(t);
                    (fa, fb) = (t, t);
                }
            }
            // Retention holds: nothing newer than 300 s (disabled: its default) is gone.
            assert!(fa <= rev(160), "{cfg:?} floor {fa:?}");
        }
    }

    /// Astra R1 P1-1: after restoring checkpoint B (head `100`, live floor `100`)
    /// over a replicated floor of `50`, the startup sample at the head must still be
    /// recorded and, once aged, proposed as `Compact(100)` — the live floor is never
    /// consulted, so the replicated floor catches up and an A + WAL replay fallback
    /// reproduces the compaction.
    #[test]
    fn tracker_compacts_restored_head_above_durable_floor_after_retention() {
        let t0 = Instant::now();
        let retention = Duration::from_secs(300);
        let mut tracker = CompactionTracker::new(retention);
        tracker.seed(t0, rev(100), rev(50));
        assert_eq!(
            tracker.sample_count(),
            1,
            "startup sample at the restored head"
        );

        // Idle store: still inside the retention window.
        let t4 = t0 + Duration::from_secs(240);
        assert_eq!(tracker.plan(t4, rev(100), rev(50)), None);

        // Retention elapsed: `Compact(100)` although the live floor is already `100`.
        let t5 = t0 + retention;
        assert_eq!(tracker.plan(t5, rev(100), rev(50)), Some(rev(100)));
        tracker.record_compacted(rev(100));
        assert_eq!(tracker.last_compacted(), rev(100));
        assert_eq!(tracker.sample_count(), 0);

        // Once the durable floor covers the head, the idle store stays quiet.
        let t9 = t0 + Duration::from_secs(540);
        assert_eq!(tracker.plan(t9, rev(100), rev(100)), None);
    }

    // Mutation-testing survivors (cargo-mutants, .github/workflows/mutants.yml).

    #[test]
    fn duration_cap_and_enable_flag() {
        assert_eq!(MAX_COMPACTION_DURATION, Duration::from_secs(31_536_000));
        assert!(!CompactionConfig::disabled().is_enabled());
        assert!(CompactionConfig::new(Duration::from_millis(1), Duration::ZERO).is_enabled());
    }

    #[test]
    fn sample_gap_is_retention_over_half_the_ring() {
        let t = CompactionTracker::with_max_samples(Duration::from_secs(100), 10);
        assert_eq!(t.min_sample_gap, Duration::from_secs(20));
    }

    #[test]
    fn samples_need_both_progress_and_the_minimum_gap() {
        let t0 = Instant::now();
        let mut t = CompactionTracker::with_max_samples(Duration::from_secs(100), 10);
        t.seed(t0, rev(5), rev(0));
        let n = t.sample_count();
        let late = t0 + Duration::from_secs(60);
        // Same revision, long after: no new checkpoint.
        assert_eq!(t.plan(late, rev(5), rev(0)), None);
        assert_eq!(t.sample_count(), n);
        // New revision, but inside the minimum gap: no new checkpoint.
        assert_eq!(t.plan(t0 + Duration::from_secs(1), rev(6), rev(0)), None);
        assert_eq!(t.sample_count(), n);
        // New revision past the gap: recorded.
        assert_eq!(t.plan(late, rev(7), rev(0)), None);
        assert_eq!(t.sample_count(), n + 1);
    }

    #[test]
    fn drained_ring_gives_its_memory_back() {
        let t0 = Instant::now();
        let mut t = CompactionTracker::with_max_samples(Duration::from_secs(1), 1000);
        t.seed(t0, rev(1), rev(0));
        for i in 2..200u64 {
            let _ = t.plan(t0 + Duration::from_millis(10 * i), rev(i), rev(0));
        }
        assert!(t.samples.capacity() > 64, "precondition: the ring grew");
        t.record_compacted(rev(500));
        assert_eq!(t.sample_count(), 0);
        assert!(
            t.samples.capacity() <= 64,
            "capacity {}",
            t.samples.capacity()
        );
    }

    #[test]
    fn loop_state_counts_ticks_and_respects_the_gate() {
        use core::sync::atomic::{AtomicBool, Ordering};
        let open = Arc::new(AtomicBool::new(false));
        let gate_open = Arc::clone(&open);
        let hooks = CompactionHooks {
            gate: Some(Arc::new(move || gate_open.load(Ordering::SeqCst))),
            ..CompactionHooks::default()
        };
        let retention = Duration::from_secs(10);
        let mut st = CompactionLoopState::new(
            CompactionConfig::new(Duration::from_secs(5), retention),
            hooks,
        );
        let t0 = Instant::now();
        st.tracker.seed(t0, rev(10), rev(0));
        let aged = t0 + retention + Duration::from_secs(1);
        // Gate closed: no proposal, but the aged sample is kept.
        assert_eq!(st.plan_tick(aged, rev(20), rev(0)), None);
        assert_eq!((st.stats.ticks, st.stats.noop_ticks), (1, 1));
        open.store(true, Ordering::SeqCst);
        let target = st
            .plan_tick(aged, rev(20), rev(0))
            .expect("aged sample proposes once the gate opens");
        assert_eq!((st.stats.ticks, st.stats.noop_ticks), (2, 1));

        // A Raft store may answer with a live floor above the target: only the
        // target counts as durably compacted, the stats show the live floor.
        st.finish_compact(target, Ok(rev(15)), Duration::ZERO);
        assert_eq!(st.stats.compactions, 1);
        assert_eq!(st.stats.last_compacted_rev, rev(15).get());
        assert_eq!(st.tracker.last_compacted, target.min(rev(15)));
        st.finish_compact(target, Ok(rev(12)), Duration::ZERO);
        assert_eq!(st.stats.compactions, 2);
        assert_eq!(
            st.stats.last_compacted_rev,
            rev(15).get(),
            "max, never regresses"
        );
        st.finish_compact(target, Err(StoreError::Transient("x")), Duration::ZERO);
        assert_eq!((st.stats.compactions, st.stats.errors), (2, 1));
        st.finish_compact(target, Err(StoreError::Transient("y")), Duration::ZERO);
        assert_eq!(st.stats.errors, 2);
    }
}
