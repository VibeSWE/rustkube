//! Periodic time-based MVCC history compaction for any [`KvStore`].
//!
//! Mirrors upstream `kube-apiserver` / `etcd` auto-compaction
//! (`--compaction-interval` / `--compaction-retention`, default `5m` / `5m`):
//! on each interval tick, records a timestamped `(Instant, Revision)`
//! checkpoint sampled from [`KvStore::watch_progress_revision`] and compacts
//! history older than `retention` without ever exceeding
//! [`KvStore::watch_progress_revision`] or regressing below
//! [`KvStore::compacted_revision`].
//!
//! Idle stores perform zero compaction writes. Transient [`StoreError`]
//! responses are counted, reported to any installed [`CompactionObserver`], and
//! retried on subsequent ticks without terminating the background loop.

use core::future::Future;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rk_store_api::{KvStore, Revision, StoreError};
use tokio::sync::watch;
use tokio::time::Instant;

/// Default periodic compaction interval (`5m`, matching upstream
/// `kube-apiserver` `--etcd-compaction-interval`).
pub const DEFAULT_COMPACTION_INTERVAL: Duration = Duration::from_secs(300);

/// Default MVCC history retention window (`5m`, matching upstream
/// `kube-apiserver` / `etcd` auto-compaction retention).
pub const DEFAULT_COMPACTION_RETENTION: Duration = Duration::from_secs(300);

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
}

/// Cumulative counters recorded by a periodic compactor.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct CompactionStats {
    /// Periodic ticks evaluated (excluding the initial startup seed sample).
    pub ticks: u64,
    /// Ticks skipped because no revision had aged past retention above the
    /// current compaction floor.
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

/// Thread-safe live counters updated by [`PeriodicCompactor`] /
/// [`run_compaction_loop`].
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
        CompactionStats {
            ticks: self.ticks.load(Ordering::Relaxed),
            noop_ticks: self.noop_ticks.load(Ordering::Relaxed),
            compactions: self.compactions.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            last_compacted_rev: self.last_compacted_rev.load(Ordering::Relaxed),
        }
    }

    fn record_tick(&self, noop: bool) {
        self.ticks.fetch_add(1, Ordering::Relaxed);
        if noop {
            self.noop_ticks.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn record_compacted(&self, floor: Revision) {
        self.compactions.fetch_add(1, Ordering::Relaxed);
        self.last_compacted_rev
            .fetch_max(floor.get(), Ordering::Relaxed);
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
#[derive(Clone, Debug)]
pub struct CompactionTracker {
    retention: Duration,
    min_sample_gap: Duration,
    max_samples: usize,
    samples: VecDeque<RevisionSample>,
    last_compacted: Revision,
}

impl CompactionTracker {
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
            last_compacted: Revision(0),
        }
    }

    /// Number of retained `(Instant, Revision)` checkpoints.
    #[must_use]
    pub fn sample_count(&self) -> usize {
        self.samples.len()
    }

    /// Highest compaction floor observed or confirmed so far.
    #[must_use]
    pub const fn last_compacted(&self) -> Revision {
        self.last_compacted
    }

    /// Records the initial startup checkpoint so pre-existing uncompacted
    /// history ages out after `retention` without compacting immediately on
    /// restart.
    pub fn seed(&mut self, now: Instant, watch_progress: Revision, floor: Revision) {
        self.last_compacted = self.last_compacted.max(floor);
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
    /// * `target > floor` and `target > last_compacted` (strictly monotonic,
    ///   never issues no-op compactions on an idle store).
    /// * Aged checkpoints stay at the front until [`Self::record_compacted`]
    ///   confirms them, so a transient compaction failure retries automatically.
    pub fn plan(
        &mut self,
        now: Instant,
        watch_progress: Revision,
        floor: Revision,
    ) -> Option<Revision> {
        self.last_compacted = self.last_compacted.max(floor);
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

    /// Confirms that `KvStore::compact` reached `floor`, advancing the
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
    metrics: Option<Arc<CompactionMetrics>>,
    observer: Option<CompactionObserver>,
}

impl CompactionLoopState {
    fn new(
        config: CompactionConfig,
        metrics: Option<Arc<CompactionMetrics>>,
        observer: Option<CompactionObserver>,
    ) -> Self {
        Self {
            tracker: CompactionTracker::new(config.retention),
            stats: CompactionStats::default(),
            metrics,
            observer,
        }
    }

    fn start_ticker(
        &mut self,
        interval: Duration,
        watch_progress: Revision,
        floor: Revision,
    ) -> Option<tokio::time::Interval> {
        let start = Instant::now();
        self.tracker.seed(start, watch_progress, floor);
        let clamped = interval.min(MAX_COMPACTION_DURATION);
        let first_tick = start.checked_add(clamped)?;
        let mut ticker = tokio::time::interval_at(first_tick, clamped);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Some(ticker)
    }

    fn plan_tick(
        &mut self,
        now: Instant,
        watch_progress: Revision,
        floor: Revision,
    ) -> Option<Revision> {
        let target = self.tracker.plan(now, watch_progress, floor);
        self.stats.ticks += 1;
        if target.is_none() {
            self.stats.noop_ticks += 1;
        }
        if let Some(m) = &self.metrics {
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
                self.tracker.record_compacted(floor);
                self.stats.compactions += 1;
                self.stats.last_compacted_rev = self.stats.last_compacted_rev.max(floor.get());
                if let Some(m) = &self.metrics {
                    m.record_compacted(floor);
                }
                if let Some(obs) = &self.observer {
                    obs(&CompactionEvent::Compacted {
                        target,
                        floor,
                        duration,
                    });
                }
            }
            Err(error) => {
                self.stats.errors += 1;
                if let Some(m) = &self.metrics {
                    m.record_error();
                }
                if let Some(obs) = &self.observer {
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

/// Runs periodic time-based MVCC compaction over any borrowed `store: &S`
/// until `stop` resolves.
///
/// Returns immediately with zeroed stats if `!config.is_enabled()`.
pub async fn run_compaction_loop<S: KvStore, F: Future<Output = ()>>(
    store: &S,
    config: CompactionConfig,
    metrics: Option<Arc<CompactionMetrics>>,
    observer: Option<CompactionObserver>,
    stop: F,
) -> CompactionStats {
    let mut state = CompactionLoopState::new(config, metrics, observer);
    if !config.is_enabled() {
        return state.stats;
    }
    let (wp, fl) = (store.watch_progress_revision(), store.compacted_revision());
    let Some(mut ticker) = state.start_ticker(config.interval, wp, fl) else {
        stop.await;
        return state.stats;
    };
    tokio::pin!(stop);
    loop {
        tokio::select! {
            biased;
            () = &mut stop => return state.stats,
            _ = ticker.tick() => {
                let (wp, fl) = (store.watch_progress_revision(), store.compacted_revision());
                let Some(rev) = state.plan_tick(Instant::now(), wp, fl) else { continue };
                let started = Instant::now();
                let res = tokio::select! {
                    biased;
                    () = &mut stop => return state.stats,
                    r = Box::pin(store.compact(rev)) => r,
                };
                state.finish_compact(rev, res, started.elapsed());
            }
        }
    }
}

/// Reusable background MVCC compactor task over any [`KvStore`] (single-node
/// `RaftStore`, HA `HaRaftStore`, in-memory `MvccCacher`, or wrapped stores).
pub struct PeriodicCompactor<S> {
    store: S,
    config: CompactionConfig,
    metrics: Arc<CompactionMetrics>,
    observer: Option<CompactionObserver>,
}

impl<S> core::fmt::Debug for PeriodicCompactor<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PeriodicCompactor")
            .field("config", &self.config)
            .field("stats", &self.metrics.snapshot())
            .field("observer", &self.observer.is_some())
            .finish_non_exhaustive()
    }
}

impl<S: KvStore> PeriodicCompactor<S> {
    /// Creates a new periodic compactor for `store`.
    #[must_use]
    pub fn new(store: S, config: CompactionConfig) -> Self {
        Self {
            store,
            config,
            metrics: Arc::new(CompactionMetrics::new()),
            observer: None,
        }
    }

    /// Attaches a shared [`CompactionMetrics`] handle for live stats inspection.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<CompactionMetrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// Installs an observer callback notified on every completed or failed
    /// compaction attempt.
    #[must_use]
    pub fn with_observer(
        mut self,
        observer: impl Fn(&CompactionEvent) + Send + Sync + 'static,
    ) -> Self {
        self.observer = Some(Arc::new(observer));
        self
    }

    /// Shared live counters handle.
    #[must_use]
    pub fn metrics(&self) -> Arc<CompactionMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Runs periodic compaction until `stop` transitions to `true` (or its
    /// sender is dropped).
    pub async fn run(self, mut stop: watch::Receiver<bool>) -> CompactionStats {
        let stop_fut = async move {
            let _stopped = stop.wait_for(|&flag| flag).await;
        };
        Box::pin(self.run_until(stop_fut)).await
    }

    /// Runs periodic compaction until `stop` resolves.
    pub async fn run_until<F>(self, stop: F) -> CompactionStats
    where
        F: Future<Output = ()>,
    {
        run_compaction_loop(
            &self.store,
            self.config,
            Some(self.metrics),
            self.observer,
            stop,
        )
        .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use core::future::Future;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use rk_mvcc_cacher::{MvccCacher, MvccConfig};
    use rk_store_api::{
        BatchTxnRequest, BatchTxnResponse, INITIAL_REVISION, KvEntry, ListPage, TxnOutcome,
        TxnRequest,
    };

    use super::*;

    fn rev(offset: u64) -> Revision {
        Revision(INITIAL_REVISION + offset)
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

    /// Fault-injecting and watch-progress-gating wrapper around [`MvccCacher`].
    #[derive(Clone)]
    struct TestStore {
        inner: MvccCacher,
        /// When non-zero, clamps `watch_progress_revision()` to this ceiling.
        progress_cap: Arc<AtomicU64>,
        /// Remaining `compact()` calls that fail with `StoreError::Transient`.
        fail_compacts: Arc<AtomicUsize>,
        /// Total `compact()` calls received (including failing ones).
        compact_calls: Arc<AtomicUsize>,
        /// Every target passed to `compact()`.
        compact_targets: Arc<Mutex<Vec<Revision>>>,
    }

    impl TestStore {
        fn new(inner: MvccCacher) -> Self {
            Self {
                inner,
                progress_cap: Arc::new(AtomicU64::new(0)),
                fail_compacts: Arc::new(AtomicUsize::new(0)),
                compact_calls: Arc::new(AtomicUsize::new(0)),
                compact_targets: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl KvStore for TestStore {
        type Watch = <MvccCacher as KvStore>::Watch;

        fn current_revision(&self) -> Revision {
            self.inner.current_revision()
        }

        fn watch_progress_revision(&self) -> Revision {
            let raw = self.inner.watch_progress_revision();
            let cap = self.progress_cap.load(Ordering::Acquire);
            if cap == 0 {
                raw
            } else {
                Revision(raw.get().min(cap))
            }
        }

        fn compacted_revision(&self) -> Revision {
            self.inner.compacted_revision()
        }

        fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
            self.inner.read_index()
        }

        fn get(
            &self,
            key: &[u8],
            at: Option<Revision>,
        ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
            self.inner.get(key, at)
        }

        fn list_page(
            &self,
            prefix: &[u8],
            start_after: Option<&[u8]>,
            limit: usize,
            at: Option<Revision>,
        ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
            self.inner.list_page(prefix, start_after, limit, at)
        }

        fn txn(
            &self,
            req: TxnRequest,
        ) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
            self.inner.txn(req)
        }

        fn batch_txn(
            &self,
            req: BatchTxnRequest,
        ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
            self.inner.batch_txn(req)
        }

        fn compact(
            &self,
            rev: Revision,
        ) -> impl Future<Output = Result<Revision, StoreError>> + Send {
            self.compact_calls.fetch_add(1, Ordering::SeqCst);
            self.compact_targets.lock().unwrap().push(rev);
            let fail = loop {
                let cur = self.fail_compacts.load(Ordering::SeqCst);
                let Some(next) = cur.checked_sub(1) else {
                    break false;
                };
                if self
                    .fail_compacts
                    .compare_exchange(cur, next, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    break true;
                }
            };
            let inner = self.inner.clone();
            async move {
                if fail {
                    return Err(StoreError::Transient("injected compaction failure"));
                }
                inner.compact(rev).await
            }
        }

        fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
            self.inner.subscribe(prefix, from_rev)
        }

        fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
            self.inner.watch_list(prefix)
        }

        fn subscribe_prefixes_from_or_future(
            &self,
            prefixes: &[&[u8]],
            from_rev: Revision,
        ) -> Result<Self::Watch, StoreError> {
            self.inner
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
        }
    }

    #[tokio::test]
    async fn time_based_retention_compacts_old_and_preserves_recent_writes() {
        let mvcc = MvccCacher::new();
        let old_rev = mvcc
            .txn(TxnRequest::put("/k/a", "v1"))
            .await
            .unwrap()
            .committed_rev()
            .unwrap();
        let old_rev_2 = mvcc
            .txn(TxnRequest::put("/k/a", "v2"))
            .await
            .unwrap()
            .committed_rev()
            .unwrap();

        let (stop_tx, stop_rx) = watch::channel(false);
        let cfg = CompactionConfig::new(Duration::from_millis(20), Duration::from_millis(90));
        let compactor = PeriodicCompactor::new(mvcc.clone(), cfg);
        let metrics = compactor.metrics();
        let handle = tokio::spawn(compactor.run(stop_rx));

        // Wait ~55ms (< 90ms retention): old writes must NOT yet be compacted.
        tokio::time::sleep(Duration::from_millis(55)).await;
        assert!(
            mvcc.compacted_revision() <= old_rev,
            "must not compact before retention window elapses (floor={}, old_rev={})",
            mvcc.compacted_revision(),
            old_rev
        );

        // Write a fresh revision right before old writes age out.
        let recent_rev = mvcc
            .txn(TxnRequest::put("/k/a", "v3"))
            .await
            .unwrap()
            .committed_rev()
            .unwrap();

        // Wait until old_rev_2 has aged past 90ms, while recent_rev (< 90ms old) survives.
        let deadline = Instant::now() + Duration::from_millis(250);
        while mvcc.compacted_revision() < old_rev_2 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            mvcc.compacted_revision() >= old_rev_2,
            "old writes must be compacted once aged past retention (floor={}, old_rev_2={})",
            mvcc.compacted_revision(),
            old_rev_2
        );
        // Old revision before floor returns 410 Compacted.
        assert!(matches!(
            mvcc.get(b"/k/a", Some(old_rev)).await,
            Err(StoreError::Compacted { .. })
        ));
        // Recent revision is still readable and watchable!
        let (entry, got_rev) = mvcc.get(b"/k/a", Some(recent_rev)).await.unwrap();
        assert_eq!(got_rev, recent_rev);
        assert_eq!(entry.unwrap().value.as_ref(), b"v3");
        let _watch = mvcc.subscribe(b"/k/", recent_rev).unwrap();

        assert!(metrics.snapshot().compactions >= 1);
        let _sent = stop_tx.send(true);
        let stats = handle.await.unwrap();
        assert!(stats.compactions >= 1);
        assert_eq!(stats.errors, 0);
    }

    #[tokio::test]
    async fn repeated_writes_keep_mvcc_history_bounded() {
        let mvcc = MvccCacher::with_config(MvccConfig {
            ring_max_events: 100_000,
            ring_max_bytes: 64 << 20,
            ..MvccConfig::default()
        });
        let (stop_tx, stop_rx) = watch::channel(false);
        let cfg = CompactionConfig::new(Duration::from_millis(15), Duration::from_millis(30));
        let handle = tokio::spawn(PeriodicCompactor::new(mvcc.clone(), cfg).run(stop_rx));

        let payload = vec![b'x'; 2048];
        let mut total_writes = 0usize;
        for round in 0..8 {
            for i in 0..25 {
                let key = format!("/soak/k-{}", (round * 25 + i) % 10);
                mvcc.txn(TxnRequest::put(key, payload.clone()))
                    .await
                    .unwrap();
                total_writes += 1;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        // Let the final batch age past 30ms retention and compact.
        tokio::time::sleep(Duration::from_millis(90)).await;

        let mvcc_stats = mvcc.stats();
        assert!(
            mvcc_stats.ring_events < total_writes / 2,
            "expected periodic compaction to bound ring_events (got {} out of {} writes)",
            mvcc_stats.ring_events,
            total_writes
        );
        assert_eq!(
            mvcc_stats.ring_events, 0,
            "after quiescing past retention all old deltas should be reclaimed"
        );
        assert_eq!(mvcc_stats.ring_bytes, 0);

        let _sent = stop_tx.send(true);
        let stats = handle.await.unwrap();
        assert!(
            stats.compactions >= 2,
            "expected multiple compaction rounds"
        );
    }

    #[tokio::test]
    async fn respects_watch_progress_and_recovers_from_transient_errors() {
        let mvcc = MvccCacher::new();
        let store = TestStore::new(mvcc.clone());

        let r1 = store
            .txn(TxnRequest::put("/x/1", "a"))
            .await
            .unwrap()
            .committed_rev()
            .unwrap();
        let r2 = store
            .txn(TxnRequest::put("/x/2", "b"))
            .await
            .unwrap()
            .committed_rev()
            .unwrap();
        let r3 = store
            .txn(TxnRequest::put("/x/3", "c"))
            .await
            .unwrap()
            .committed_rev()
            .unwrap();

        // Cap watch_progress_revision() at r1 (< r3) and inject 2 transient errors.
        store.progress_cap.store(r1.get(), Ordering::Release);
        store.fail_compacts.store(2, Ordering::SeqCst);

        let observed = Arc::new(Mutex::new(Vec::new()));
        let obs_clone = Arc::clone(&observed);
        let (stop_tx, stop_rx) = watch::channel(false);
        let cfg = CompactionConfig::new(Duration::from_millis(15), Duration::from_millis(20));
        let compactor = PeriodicCompactor::new(store.clone(), cfg).with_observer(move |ev| {
            obs_clone.lock().unwrap().push(ev.clone());
        });
        let metrics = compactor.metrics();
        let handle = tokio::spawn(compactor.run(stop_rx));

        // Wait for the 2 injected errors plus the subsequent retry at r1.
        let deadline = Instant::now() + Duration::from_millis(400);
        while metrics.snapshot().compactions == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(metrics.snapshot().errors >= 2);
        assert!(metrics.snapshot().compactions >= 1);
        assert_eq!(
            store.compacted_revision(),
            r1,
            "compaction must NEVER advance past watch_progress_revision()={r1} (head={r3})"
        );
        // Every compact() target requested while capped must be <= r1.
        for &t in store.compact_targets.lock().unwrap().iter() {
            assert!(t <= r1, "target {t} exceeded watch_progress_revision {r1}");
        }

        // Lift the watch_progress cap; compactor now advances to r3 (> r2).
        store.progress_cap.store(0, Ordering::Release);
        let deadline = Instant::now() + Duration::from_millis(400);
        while store.compacted_revision() < r3 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(store.compacted_revision(), r3);
        assert!(r2 < r3);

        let _sent = stop_tx.send(true);
        let stats = handle.await.unwrap();
        assert_eq!(stats.errors, 2);
        assert!(stats.compactions >= 2);
        assert_eq!(stats.last_compacted_rev, r3.get());
        let evs = observed.lock().unwrap();
        assert!(
            evs.iter()
                .any(|e| matches!(e, CompactionEvent::Failed { .. }))
        );
        assert!(
            evs.iter()
                .any(|e| matches!(e, CompactionEvent::Compacted { floor, .. } if *floor == r3))
        );
    }

    #[tokio::test]
    async fn empty_idle_store_and_disabled_mode_issue_zero_compactions() {
        let store = TestStore::new(MvccCacher::new());

        // Disabled mode returns immediately.
        let disabled_stats = PeriodicCompactor::new(store.clone(), CompactionConfig::disabled())
            .run_until(core::future::pending())
            .await;
        assert_eq!(disabled_stats, CompactionStats::default());
        assert_eq!(store.compact_calls.load(Ordering::SeqCst), 0);

        // Enabled on empty idle store: multiple ticks, zero compact() calls.
        let (stop_tx, stop_rx) = watch::channel(false);
        let cfg = CompactionConfig::new(Duration::from_millis(15), Duration::from_millis(15));
        let compactor = PeriodicCompactor::new(store.clone(), cfg);
        let metrics = compactor.metrics();
        let handle = tokio::spawn(compactor.run(stop_rx));

        let deadline = Instant::now() + Duration::from_millis(300);
        while metrics.snapshot().ticks < 3 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _sent = stop_tx.send(true);
        let stats = handle.await.unwrap();
        assert!(stats.ticks >= 3);
        assert_eq!(stats.noop_ticks, stats.ticks);
        assert_eq!(stats.compactions, 0);
        assert_eq!(stats.errors, 0);
        assert_eq!(store.compact_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn shutdown_stops_immediately_without_waiting_full_interval() {
        let mvcc = MvccCacher::new();
        let (stop_tx, stop_rx) = watch::channel(false);
        // 1-hour interval; shutdown must wake and exit in milliseconds.
        let cfg = CompactionConfig::new(Duration::from_secs(3600), Duration::from_secs(300));
        let handle = tokio::spawn(PeriodicCompactor::new(mvcc, cfg).run(stop_rx));

        let started = Instant::now();
        tokio::task::yield_now().await;
        let _sent = stop_tx.send(true);
        let stats = tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("compactor must exit promptly on shutdown")
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(stats.compactions, 0);
    }

    #[tokio::test]
    async fn api_server_with_compaction_runs_and_stops_on_shutdown() {
        let mvcc = MvccCacher::new();
        let old_rev = mvcc
            .txn(TxnRequest::put("/registry/configmaps/default/cm1", "v1"))
            .await
            .unwrap()
            .committed_rev()
            .unwrap();
        let pipeline = Arc::new(crate::ApiPipeline::new(mvcc.clone()));
        let server = crate::ApiServer::new(pipeline)
            .with_compaction(CompactionConfig::new(
                Duration::from_millis(15),
                Duration::from_millis(30),
            ))
            .bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_millis(400);
        while mvcc.compacted_revision() < old_rev && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(mvcc.compacted_revision() >= old_rev);
        server.shutdown().await;
    }
}
