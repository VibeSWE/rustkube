//! Core deduplicating FIFO [`WorkQueue<K>`] and RAII [`QueueGuard<K>`].
//!
//! Preserves exact upstream `k8s.io/client-go/util/workqueue` `dirty` +
//! `processing` semantics:
//! * Adding a key already in `dirty` is a no-op (coalesced).
//! * Adding a key currently in `processing` marks it `dirty` WITHOUT pushing
//!   to the ready deque until [`WorkQueue::done`] is called, guaranteeing that
//!   concurrent workers never process the same key simultaneously.
//! * [`QueueGuard<K>`] invokes [`WorkQueue::done`] automatically in [`Drop`],
//!   preventing permanently stuck keys on early `?` returns or panics.

use core::fmt;
use core::hash::Hash;
use core::ops::Deref;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::Notify;

use crate::clock::{QueueClock, QueueInstant};
use crate::error::WorkqueueError;
use crate::metrics::{AtomicQueueStats, QueueMetricsSink, QueueStats};

/// Configuration for a [`WorkQueue`].
#[derive(Clone, Debug, Default)]
pub struct QueueConfig {
    /// Optional queue name (diagnostic label; metrics are wired via [`Self::metrics`]).
    pub name: String,
    /// Injectable monotonic clock used for queue/work duration histograms.
    pub clock: QueueClock,
    /// Optional Prometheus [`QueueMetricsSink`].
    pub metrics: QueueMetricsSink,
}

impl QueueConfig {
    /// Creates a default [`QueueConfig`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the queue name.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the [`QueueClock`].
    #[must_use]
    pub fn with_clock(mut self, clock: QueueClock) -> Self {
        self.clock = clock;
        self
    }

    /// Sets the [`QueueMetricsSink`].
    #[must_use]
    pub fn with_metrics(mut self, metrics: QueueMetricsSink) -> Self {
        self.metrics = metrics;
        self
    }

    /// Registers metrics in the global [`rk_metrics::MetricsRegistry`] using `name`.
    #[must_use]
    pub fn with_global_metrics(mut self, name: impl Into<String>) -> Self {
        let name = name.into();
        self.metrics = QueueMetricsSink::global(&name);
        self.name = name;
        self
    }
}

const SHRINK_THRESHOLD: usize = 256;
const SHRINK_TARGET: usize = 64;

struct QueueState<K> {
    queue: VecDeque<(K, Option<QueueInstant>)>,
    dirty: HashSet<K>,
    processing: HashMap<K, Option<QueueInstant>>,
    shutting_down: bool,
    drain: bool,
    discarded: bool,
}

impl<K> QueueState<K> {
    fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            dirty: HashSet::new(),
            processing: HashMap::new(),
            shutting_down: false,
            drain: false,
            discarded: false,
        }
    }
}

impl<K: Eq + Hash> QueueState<K> {
    #[inline]
    fn shrink_if_empty(&mut self) {
        if self.queue.is_empty() && self.queue.capacity() > SHRINK_THRESHOLD {
            self.queue.shrink_to(SHRINK_TARGET);
        }
        if self.dirty.is_empty() && self.dirty.capacity() > SHRINK_THRESHOLD {
            self.dirty.shrink_to(SHRINK_TARGET);
        }
        if self.processing.is_empty() && self.processing.capacity() > SHRINK_THRESHOLD {
            self.processing.shrink_to(SHRINK_TARGET);
        }
    }
}

enum PopOutcome<K> {
    Item(K, bool),
    Shutdown,
    Empty,
}

pub(crate) struct QueueInner<K> {
    name: String,
    clock: QueueClock,
    metrics: QueueMetricsSink,
    stats: AtomicQueueStats,
    state: Mutex<QueueState<K>>,
    item_notify: Notify,
    drain_notify: Notify,
    shutdown_notify: Notify,
}

/// Deduplicating async FIFO workqueue with `dirty` and `processing` sets.
///
/// Cloning [`WorkQueue<K>`] returns a lightweight handle to the same underlying
/// queue state.
pub struct WorkQueue<K> {
    inner: Arc<QueueInner<K>>,
}

impl<K> Clone for WorkQueue<K> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<K> fmt::Debug for WorkQueue<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (depth, in_flight, shutting_down) = {
            let state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (
                state.queue.len(),
                state.processing.len(),
                state.shutting_down,
            )
        };
        f.debug_struct("WorkQueue")
            .field("name", &self.inner.name)
            .field("depth", &depth)
            .field("in_flight", &in_flight)
            .field("shutting_down", &shutting_down)
            .finish()
    }
}

impl<K> Default for WorkQueue<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<K> WorkQueue<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    /// Constructs a new unnamed [`WorkQueue`] using [`QueueClock::Tokio`].
    #[must_use]
    pub fn new() -> Self {
        Self::from_config(QueueConfig::default())
    }

    /// Constructs a [`WorkQueue`] from an explicit [`QueueConfig`].
    pub fn with_config(config: QueueConfig) -> Result<Self, WorkqueueError> {
        Ok(Self::from_config(config))
    }

    pub(crate) fn from_config(config: QueueConfig) -> Self {
        Self {
            inner: Arc::new(QueueInner {
                name: config.name,
                clock: config.clock,
                metrics: config.metrics,
                stats: AtomicQueueStats::default(),
                state: Mutex::new(QueueState::new()),
                item_notify: Notify::new(),
                drain_notify: Notify::new(),
                shutdown_notify: Notify::new(),
            }),
        }
    }

    /// Marks `item` as needing processing.
    ///
    /// * Ignored once shutdown has started.
    /// * Coalesced (no-op) if `item` is already in the `dirty` set.
    /// * If `item` is currently in `processing`, marks it `dirty` and defers
    ///   enqueueing until [`Self::done`] completes.
    pub fn add(&self, item: K) {
        let notify = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if state.shutting_down {
                return;
            }
            if state.dirty.contains(&item) {
                return;
            }
            self.inner.stats.adds.fetch_add(1, Ordering::Relaxed);
            self.inner.metrics.inc_adds();

            state.dirty.insert(item.clone());
            if state.processing.contains_key(&item) {
                return;
            }
            let queued_at = self
                .inner
                .metrics
                .is_enabled()
                .then(|| self.inner.clock.now());
            state.queue.push_back((item, queued_at));
            self.inner.metrics.set_depth(state.queue.len());
            true
        };
        if notify {
            self.inner.item_notify.notify_one();
        }
    }

    /// Waits asynchronously for the next ready key and returns an RAII
    /// [`QueueGuard<K>`] whose [`Drop`] calls [`Self::done`] automatically.
    ///
    /// Returns `None` once shutdown has been initiated and all remaining queued
    /// items have been drained.
    pub async fn get(&self) -> Option<QueueGuard<K>> {
        self.get_raw().await.map(|item| QueueGuard {
            queue: self.clone(),
            item,
            completed: false,
        })
    }

    /// Attempts to pop a ready key without awaiting, returning an RAII
    /// [`QueueGuard<K>`] if one is immediately available.
    #[must_use]
    pub fn try_get(&self) -> Option<QueueGuard<K>> {
        match self.try_pop() {
            PopOutcome::Item(item, more) => {
                if more {
                    self.inner.item_notify.notify_one();
                }
                Some(QueueGuard {
                    queue: self.clone(),
                    item,
                    completed: false,
                })
            }
            PopOutcome::Shutdown | PopOutcome::Empty => None,
        }
    }

    /// Low-level equivalent of [`Self::get`] returning the raw key `K`.
    ///
    /// Callers MUST invoke [`Self::done`] for every `Some(item)` returned;
    /// prefer [`Self::get`] with [`QueueGuard<K>`] for panic/early-return safety.
    pub async fn get_raw(&self) -> Option<K> {
        loop {
            // Consume Tokio cooperative budget BEFORE popping so a tight loop
            // of synchronous pops/re-enqueues on a single-threaded runtime
            // cannot starve sibling tasks (delay driver, shutdown supervisor)
            // while remaining 100% cancel-safe.
            tokio::task::coop::consume_budget().await;

            let notified = self.inner.item_notify.notified();
            tokio::pin!(notified);
            // Register waiter interest BEFORE locking state to prevent lost wakeups.
            notified.as_mut().enable();

            match self.try_pop() {
                PopOutcome::Item(item, more) => {
                    if more {
                        self.inner.item_notify.notify_one();
                    }
                    return Some(item);
                }
                PopOutcome::Shutdown => return None,
                PopOutcome::Empty => {}
            }

            notified.await;
        }
    }

    fn try_pop(&self) -> PopOutcome<K> {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some((item, queued_at)) = state.queue.pop_front() else {
            return if state.shutting_down {
                PopOutcome::Shutdown
            } else {
                PopOutcome::Empty
            };
        };

        // Every ready-deque key is also in `dirty` (`add` and `done` push only
        // after a `dirty` insert; `shut_down_and_discard` clears both), so the
        // owned `dirty` copy moves into `processing` instead of a fresh clone.
        // Set membership depends only on `Eq`/`Hash`, so dedup is unchanged;
        // the clone fallback keeps it correct even if that invariant breaks.
        let processing_key = state.dirty.take(&item).unwrap_or_else(|| item.clone());
        let started_at = if self.inner.metrics.is_enabled() {
            let now = self.inner.clock.now();
            if let Some(enqueued_at) = queued_at {
                self.inner
                    .metrics
                    .observe_queue_duration(now.saturating_duration_since(enqueued_at));
            }
            Some(now)
        } else {
            None
        };
        state.processing.insert(processing_key, started_at);
        self.inner.stats.gets.fetch_add(1, Ordering::Relaxed);
        self.inner.metrics.set_depth(state.queue.len());

        let more = !state.queue.is_empty();
        if !more {
            state.shrink_if_empty();
        }
        PopOutcome::Item(item, more)
    }

    /// Marks `item` as finished processing.
    ///
    /// If `item` was added again while in `processing` (i.e. present in `dirty`),
    /// it is re-enqueued into the ready deque once and wakes a waiting worker.
    pub fn done(&self, item: &K) {
        let (wake_worker, wake_drain) = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // Remove the owned `processing` entry: if `item` was re-added while
            // processing, that owned key goes straight back on the ready deque.
            let Some((owned, started_at)) = state.processing.remove_entry(item) else {
                return;
            };
            self.inner.stats.dones.fetch_add(1, Ordering::Relaxed);

            let metrics_enabled = self.inner.metrics.is_enabled();
            let mut now_cache: Option<QueueInstant> = None;
            if metrics_enabled {
                if let Some(started_at) = started_at {
                    let now = self.inner.clock.now();
                    now_cache = Some(now);
                    self.inner
                        .metrics
                        .observe_work_duration(now.saturating_duration_since(started_at));
                }
            }

            let res = if state.dirty.contains(item) {
                let queued_at = if metrics_enabled {
                    Some(now_cache.unwrap_or_else(|| self.inner.clock.now()))
                } else {
                    None
                };
                state.queue.push_back((owned, queued_at));
                self.inner.metrics.set_depth(state.queue.len());
                (true, false)
            } else {
                let drained = state.processing.is_empty() && state.queue.is_empty();
                (false, drained)
            };
            if state.processing.is_empty() {
                state.shrink_if_empty();
            }
            res
        };

        if wake_worker {
            self.inner.item_notify.notify_one();
        }
        if wake_drain {
            self.inner.drain_notify.notify_waiters();
        }
    }

    /// Initiates shutdown immediately without waiting for in-flight workers.
    ///
    /// New items passed to [`Self::add`] are ignored. Workers still drain any
    /// already-queued items and then observe `None` from [`Self::get`]. Any
    /// concurrent [`Self::shut_down_with_drain`] call is also unblocked immediately.
    pub fn shut_down(&self) {
        {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.drain = false;
            state.shutting_down = true;
        }
        self.inner.item_notify.notify_waiters();
        self.inner.drain_notify.notify_waiters();
        self.inner.shutdown_notify.notify_waiters();
    }

    /// Initiates immediate abort shutdown and discards all unconsumed queued
    /// backlog so workers waiting on [`Self::get`] observe `None` immediately
    /// without draining remaining ready keys.
    ///
    /// In-flight items checked out via [`QueueGuard`] still complete cleanly
    /// when dropped (without re-enqueueing), and any concurrent
    /// [`Self::shut_down_with_drain`] call is unblocked immediately.
    pub fn shut_down_and_discard(&self) {
        {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.drain = false;
            state.shutting_down = true;
            state.discarded = true;
            state.queue.clear();
            state.dirty.clear();
            state.shrink_if_empty();
            self.inner.metrics.set_depth(0);
        }
        self.inner.item_notify.notify_waiters();
        self.inner.drain_notify.notify_waiters();
        self.inner.shutdown_notify.notify_waiters();
    }

    /// Initiates shutdown and asynchronously waits until every queued and
    /// in-flight (`processing`) item has finished and called [`Self::done`].
    ///
    /// Calling [`Self::shut_down`] or [`Self::shut_down_and_discard`]
    /// concurrently aborts the wait immediately. Once
    /// [`Self::shut_down_and_discard`] has been called, subsequent
    /// [`Self::shut_down_with_drain`] calls return immediately without waiting.
    pub async fn shut_down_with_drain(&self) {
        {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if state.discarded {
                return;
            }
            state.drain = true;
            state.shutting_down = true;
        }
        self.inner.item_notify.notify_waiters();
        self.inner.shutdown_notify.notify_waiters();

        loop {
            let notified = self.inner.drain_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let finished = {
                let state = self
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                state.discarded
                    || !state.drain
                    || (state.processing.is_empty() && state.queue.is_empty())
            };
            if finished {
                return;
            }

            notified.await;
        }
    }

    /// Returns `true` once [`Self::shut_down`] or [`Self::shut_down_with_drain`]
    /// has been called.
    #[must_use]
    pub fn shutting_down(&self) -> bool {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.shutting_down
    }

    /// Waits asynchronously until shutdown has been initiated via
    /// [`Self::shut_down`], [`Self::shut_down_with_drain`], or
    /// [`Self::shut_down_and_discard`].
    pub async fn wait_shut_down(&self) {
        loop {
            let notified = self.inner.shutdown_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.shutting_down() {
                return;
            }
            notified.await;
        }
    }

    /// Current number of items waiting in the ready deque.
    #[must_use]
    pub fn len(&self) -> usize {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.queue.len()
    }

    /// Returns `true` when no items are currently waiting in the ready deque.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of items currently checked out in the `processing` set.
    #[must_use]
    pub fn processing_len(&self) -> usize {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.processing.len()
    }

    /// Configured queue name.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        &self.inner.name
    }

    /// Configured [`QueueClock`].
    #[inline]
    #[must_use]
    pub fn clock(&self) -> &QueueClock {
        &self.inner.clock
    }

    /// Point-in-time [`QueueStats`] snapshot.
    #[must_use]
    pub fn stats(&self) -> QueueStats {
        let (depth, in_flight) = {
            let state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (state.queue.len(), state.processing.len())
        };
        self.inner.stats.snapshot(depth, in_flight, 0)
    }

    pub(crate) fn config_clone(&self) -> QueueConfig {
        QueueConfig {
            name: self.inner.name.clone(),
            clock: self.inner.clock.clone(),
            metrics: self.inner.metrics.clone(),
        }
    }

    pub(crate) fn record_retry(&self) {
        self.inner.stats.retries.fetch_add(1, Ordering::Relaxed);
        self.inner.metrics.inc_retries();
    }

    pub(crate) fn record_dropped_delayed(&self) {
        self.inner
            .stats
            .dropped_delayed
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn stats_with_delayed(&self, delayed: usize) -> QueueStats {
        let (depth, in_flight) = {
            let state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (state.queue.len(), state.processing.len())
        };
        self.inner.stats.snapshot(depth, in_flight, delayed)
    }
}

/// RAII processing guard returned by [`WorkQueue::get`].
///
/// Guarantees [`WorkQueue::done`] is invoked when the guard is dropped—even if
/// a reconciler returns early via `?` or unwinds on panic.
pub struct QueueGuard<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    queue: WorkQueue<K>,
    item: K,
    completed: bool,
}

impl<K> QueueGuard<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    /// Borrows the dequeued key.
    #[inline]
    #[must_use]
    pub fn key(&self) -> &K {
        &self.item
    }

    /// Explicitly marks the key done immediately (equivalent to dropping the guard).
    #[inline]
    pub fn done(mut self) {
        self.complete();
    }

    fn complete(&mut self) {
        if !self.completed {
            self.completed = true;
            self.queue.done(&self.item);
        }
    }
}

impl<K> Deref for QueueGuard<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    type Target = K;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.item
    }
}

impl<K> fmt::Debug for QueueGuard<K>
where
    K: Eq + Hash + Clone + Send + Sync + fmt::Debug + 'static,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueueGuard")
            .field("item", &self.item)
            .field("completed", &self.completed)
            .finish()
    }
}

impl<K> Drop for QueueGuard<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    fn drop(&mut self) {
        self.complete();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use core::time::Duration;
    use std::sync::Arc;

    use rk_metrics::WorkqueueMetrics;

    use super::*;
    use crate::clock::ManualClock;

    #[test]
    fn post_burst_drain_shrinks_capacities() {
        let q = WorkQueue::<usize>::new();
        let burst = 1_000usize;
        for i in 0..burst {
            q.add(i);
        }
        {
            let state = q.inner.state.lock().unwrap();
            assert!(state.queue.capacity() > SHRINK_THRESHOLD);
            assert!(state.dirty.capacity() > SHRINK_THRESHOLD);
        }

        let mut guards = Vec::with_capacity(burst);
        while let Some(guard) = q.try_get() {
            guards.push(guard);
        }
        assert_eq!(guards.len(), burst);
        {
            let state = q.inner.state.lock().unwrap();
            assert!(state.queue.is_empty());
            assert!(state.dirty.is_empty());
            assert!(
                state.queue.capacity() <= SHRINK_THRESHOLD,
                "queue capacity should shrink after drain, got {}",
                state.queue.capacity()
            );
            assert!(
                state.dirty.capacity() <= SHRINK_THRESHOLD,
                "dirty capacity should shrink after drain, got {}",
                state.dirty.capacity()
            );
            assert!(state.processing.capacity() > SHRINK_THRESHOLD);
        }

        drop(guards);
        {
            let state = q.inner.state.lock().unwrap();
            assert!(state.processing.is_empty());
            assert!(
                state.processing.capacity() <= SHRINK_THRESHOLD,
                "processing capacity should shrink after drain, got {}",
                state.processing.capacity()
            );
        }

        // Queue continues functioning normally after shrinking.
        q.add(42);
        let g = q.try_get().expect("post-shrink pop");
        assert_eq!(*g, 42);
        g.done();
        assert!(q.is_empty());
        assert_eq!(q.processing_len(), 0);
    }

    #[test]
    fn shut_down_and_discard_shrinks_queue_and_dirty() {
        let q = WorkQueue::<usize>::new();
        for i in 0..1_000usize {
            q.add(i);
        }
        {
            let state = q.inner.state.lock().unwrap();
            assert!(state.queue.capacity() > SHRINK_THRESHOLD);
            assert!(state.dirty.capacity() > SHRINK_THRESHOLD);
        }

        q.shut_down_and_discard();
        let state = q.inner.state.lock().unwrap();
        assert!(state.queue.is_empty());
        assert!(state.dirty.is_empty());
        assert!(state.queue.capacity() <= SHRINK_THRESHOLD);
        assert!(state.dirty.capacity() <= SHRINK_THRESHOLD);
    }

    #[test]
    fn metrics_accuracy_queue_and_work_duration_including_redirty() {
        let clock = ManualClock::paused();
        let registry = Arc::new(WorkqueueMetrics::new());
        let sink = QueueMetricsSink::with_registry(Arc::clone(&registry), "unit_queue");
        let cfg = QueueConfig::new()
            .with_name("unit_queue")
            .with_clock(QueueClock::Manual(Arc::clone(&clock)))
            .with_metrics(sink);
        let q = WorkQueue::<&'static str>::with_config(cfg).expect("queue");
        let handle = registry.register_queue("unit_queue").expect("series");

        // Initial add -> wait 25ms in queue -> dequeue.
        q.add("default/pod-a");
        assert_eq!(registry.adds_total.get_by_id(handle.adds).unwrap().get(), 1);
        assert_eq!(registry.depth.get_by_id(handle.depth).unwrap().get(), 1);

        clock.advance(Duration::from_millis(25));
        let g1 = q.try_get().expect("first pop");
        assert_eq!(*g1, "default/pod-a");
        assert_eq!(registry.depth.get_by_id(handle.depth).unwrap().get(), 0);
        let qd1 = registry
            .queue_duration_seconds
            .get_by_id(handle.queue_duration)
            .unwrap()
            .snapshot();
        assert_eq!(qd1.count, 1);
        assert_eq!(qd1.sum_fixed, 25_000_000);

        // Re-dirty while processing (coalesced second add) -> work 75ms -> done.
        q.add("default/pod-a");
        q.add("default/pod-a");
        assert_eq!(registry.adds_total.get_by_id(handle.adds).unwrap().get(), 2);
        assert_eq!(registry.depth.get_by_id(handle.depth).unwrap().get(), 0);

        clock.advance(Duration::from_millis(75));
        g1.done();
        assert_eq!(registry.depth.get_by_id(handle.depth).unwrap().get(), 1);
        let wd1 = registry
            .work_duration_seconds
            .get_by_id(handle.work_duration)
            .unwrap()
            .snapshot();
        assert_eq!(wd1.count, 1);
        assert_eq!(wd1.sum_fixed, 75_000_000);

        // Re-enqueued item waits 40ms in queue, then works 60ms.
        clock.advance(Duration::from_millis(40));
        let g2 = q.try_get().expect("re-enqueued pop");
        assert_eq!(*g2, "default/pod-a");
        assert_eq!(registry.depth.get_by_id(handle.depth).unwrap().get(), 0);
        let qd2 = registry
            .queue_duration_seconds
            .get_by_id(handle.queue_duration)
            .unwrap()
            .snapshot();
        assert_eq!(qd2.count, 2);
        assert_eq!(qd2.sum_fixed, 65_000_000);

        clock.advance(Duration::from_millis(60));
        g2.done();
        let wd2 = registry
            .work_duration_seconds
            .get_by_id(handle.work_duration)
            .unwrap()
            .snapshot();
        assert_eq!(wd2.count, 2);
        assert_eq!(wd2.sum_fixed, 135_000_000);
        assert_eq!(registry.depth.get_by_id(handle.depth).unwrap().get(), 0);
    }

    #[test]
    fn metrics_disabled_stores_no_timestamps() {
        let clock = ManualClock::paused();
        let q_disabled = WorkQueue::<&'static str>::with_config(
            QueueConfig::new().with_clock(QueueClock::Manual(clock)),
        )
        .expect("disabled queue");
        q_disabled.add("k");
        {
            let state = q_disabled.inner.state.lock().unwrap();
            assert_eq!(state.queue.front().map(|(_, ts)| *ts), Some(None));
        }
        let gd = q_disabled.try_get().expect("pop");
        {
            let state = q_disabled.inner.state.lock().unwrap();
            assert_eq!(state.processing.get("k"), Some(&None));
        }
        gd.done();
        let stats = q_disabled.stats();
        assert_eq!(stats.adds, 1);
        assert_eq!(stats.gets, 1);
        assert_eq!(stats.dones, 1);
        assert_eq!(stats.depth, 0);
        assert_eq!(stats.in_flight, 0);
    }
}
