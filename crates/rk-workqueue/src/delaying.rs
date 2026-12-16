//! Min-heap [`DelayingQueue<K>`] with a single shared wakeup task and bounded
//! capacity.
//!
//! Replaces per-item timer spawns and O(D) scans with one `BinaryHeap` deadline
//! wheel per queue:
//! * Deduplicates pending delayed keys by keeping only the **earliest**
//!   deadline per key (matching upstream `client-go/util/workqueue/delaying_queue.go`).
//! * Enforces a bounded `max_delayed` capacity so runaway requeues cannot OOM
//!   the process.
//! * Uses an injectable [`QueueClock`] (`Tokio` or `Manual`) so delayed items
//!   fire deterministically in tests without wall-clock sleeps.

use core::cmp::Ordering as CmpOrdering;
use core::fmt;
use core::hash::Hash;
use core::time::Duration;
use std::collections::{BinaryHeap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use tokio::sync::Notify;

use crate::clock::{QueueClock, QueueInstant};
use crate::error::WorkqueueError;
use crate::metrics::{QueueMetricsSink, QueueStats};
use crate::queue::{QueueConfig, QueueGuard, WorkQueue};

/// Default upper bound on distinct delayed keys waiting in the deadline heap.
pub const DEFAULT_MAX_DELAYED: usize = 100_000;

const SHRINK_THRESHOLD: usize = 256;
const SHRINK_TARGET: usize = 64;
const READY_BUF_MAX_BYTES: usize = 64 * 1024;

/// Configuration for a [`DelayingQueue`].
#[derive(Clone, Debug)]
pub struct DelayingQueueConfig {
    /// Underlying FIFO workqueue configuration.
    pub queue: QueueConfig,
    /// Maximum distinct delayed keys permitted in the min-heap (`>= 1`).
    pub max_delayed: usize,
}

impl Default for DelayingQueueConfig {
    fn default() -> Self {
        Self {
            queue: QueueConfig::default(),
            max_delayed: DEFAULT_MAX_DELAYED,
        }
    }
}

impl DelayingQueueConfig {
    /// Creates a default [`DelayingQueueConfig`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the queue name.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.queue.name = name.into();
        self
    }

    /// Sets the [`QueueClock`].
    #[must_use]
    pub fn with_clock(mut self, clock: QueueClock) -> Self {
        self.queue.clock = clock;
        self
    }

    /// Sets the [`QueueMetricsSink`].
    #[must_use]
    pub fn with_metrics(mut self, metrics: QueueMetricsSink) -> Self {
        self.queue.metrics = metrics;
        self
    }

    /// Sets the maximum distinct delayed entries allowed (`>= 1`).
    #[must_use]
    pub const fn with_max_delayed(mut self, max_delayed: usize) -> Self {
        self.max_delayed = max_delayed;
        self
    }

    /// Validates configuration invariants.
    pub fn validate(&self) -> Result<(), WorkqueueError> {
        if self.max_delayed == 0 {
            return Err(WorkqueueError::invalid_config("max_delayed must be >= 1"));
        }
        Ok(())
    }
}

struct HeapEntry<K> {
    ready_at: QueueInstant,
    seq: u64,
    key: K,
}

impl<K> PartialEq for HeapEntry<K> {
    fn eq(&self, other: &Self) -> bool {
        self.ready_at == other.ready_at && self.seq == other.seq
    }
}

impl<K> Eq for HeapEntry<K> {}

impl<K> PartialOrd for HeapEntry<K> {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl<K> Ord for HeapEntry<K> {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        // Reverse order so `BinaryHeap` acts as a min-heap by `(ready_at, seq)`.
        other
            .ready_at
            .cmp(&self.ready_at)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

struct DelayState<K> {
    heap: BinaryHeap<HeapEntry<K>>,
    entries: HashMap<K, (QueueInstant, u64)>,
    next_seq: u64,
    stopped: bool,
}

impl<K: Eq + Hash + Clone> DelayState<K> {
    fn new() -> Self {
        Self {
            heap: BinaryHeap::new(),
            entries: HashMap::new(),
            next_seq: 0,
            stopped: false,
        }
    }

    fn shrink_if_empty(&mut self) {
        if self.entries.is_empty() && self.heap.is_empty() {
            if self.heap.capacity() > SHRINK_THRESHOLD {
                self.heap.shrink_to(SHRINK_TARGET);
            }
            if self.entries.capacity() > SHRINK_THRESHOLD {
                self.entries.shrink_to(SHRINK_TARGET);
            }
        }
    }

    fn peek_live_deadline(&mut self) -> Option<QueueInstant> {
        while let Some(top) = self.heap.peek() {
            let is_live = self
                .entries
                .get(&top.key)
                .is_some_and(|&(dl, seq)| dl == top.ready_at && seq == top.seq);
            if is_live {
                return Some(top.ready_at);
            }
            self.heap.pop();
        }
        self.shrink_if_empty();
        None
    }

    fn compact_if_sparse(&mut self) {
        let threshold = self.entries.len().saturating_mul(2).max(64);
        if self.heap.len() <= threshold {
            return;
        }
        let mut rebuilt = BinaryHeap::new();
        for (key, &(ready_at, seq)) in &self.entries {
            rebuilt.push(HeapEntry {
                ready_at,
                seq,
                key: key.clone(),
            });
        }
        self.heap = rebuilt;
    }

    fn drain_ready(&mut self, now: QueueInstant, out: &mut Vec<K>) -> Option<QueueInstant> {
        while let Some(top) = self.heap.peek() {
            let is_live = self
                .entries
                .get(&top.key)
                .is_some_and(|&(dl, seq)| dl == top.ready_at && seq == top.seq);
            if !is_live {
                self.heap.pop();
                continue;
            }
            if top.ready_at > now {
                return Some(top.ready_at);
            }
            if let Some(entry) = self.heap.pop() {
                self.entries.remove(&entry.key);
                out.push(entry.key);
            }
        }
        self.shrink_if_empty();
        None
    }
}

struct DelayInner<K> {
    queue: WorkQueue<K>,
    clock: QueueClock,
    max_delayed: usize,
    state: Mutex<DelayState<K>>,
    wakeup: Arc<Notify>,
    capacity_notify: Notify,
    driver_exited_notify: Arc<Notify>,
    driver_started: AtomicBool,
}

impl<K> Drop for DelayInner<K> {
    fn drop(&mut self) {
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.stopped = true;
            state.heap.clear();
            state.entries.clear();
        }
        self.wakeup.notify_waiters();
        self.capacity_notify.notify_waiters();
        self.driver_exited_notify.notify_waiters();
    }
}

/// Async workqueue supporting delayed insertion backed by a single min-heap
/// wakeup task.
pub struct DelayingQueue<K> {
    inner: Arc<DelayInner<K>>,
}

impl<K> Clone for DelayingQueue<K> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<K> fmt::Debug for DelayingQueue<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let delayed = {
            let state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.entries.len()
        };
        f.debug_struct("DelayingQueue")
            .field("queue", &self.inner.queue)
            .field("delayed", &delayed)
            .field("max_delayed", &self.inner.max_delayed)
            .finish()
    }
}

impl<K> Default for DelayingQueue<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<K> DelayingQueue<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    /// Constructs a new [`DelayingQueue`] with default settings.
    #[must_use]
    pub fn new() -> Self {
        Self::from_validated(DelayingQueueConfig::default())
    }

    /// Constructs a [`DelayingQueue`] with explicit [`DelayingQueueConfig`].
    pub fn with_config(config: DelayingQueueConfig) -> Result<Self, WorkqueueError> {
        config.validate()?;
        Ok(Self::from_validated(config))
    }

    fn from_validated(config: DelayingQueueConfig) -> Self {
        let clock = config.queue.clock.clone();
        let queue = WorkQueue::from_config(config.queue);
        Self {
            inner: Arc::new(DelayInner {
                queue,
                clock,
                max_delayed: config.max_delayed,
                state: Mutex::new(DelayState::new()),
                wakeup: Arc::new(Notify::new()),
                capacity_notify: Notify::new(),
                driver_exited_notify: Arc::new(Notify::new()),
                driver_started: AtomicBool::new(false),
            }),
        }
    }

    fn ensure_driver_started(&self) {
        if self.inner.driver_started.load(Ordering::Acquire) {
            return;
        }
        if self.inner.queue.shutting_down() {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if !self.inner.driver_started.swap(true, Ordering::AcqRel) {
            let weak = Arc::downgrade(&self.inner);
            let exit_guard = DriverExitGuard {
                weak: Weak::clone(&weak),
            };
            let wakeup = Arc::clone(&self.inner.wakeup);
            handle.spawn(run_delay_loop(weak, wakeup, exit_guard));
        }
    }

    /// Immediately marks `item` as needing processing (delegates to [`WorkQueue::add`]).
    #[inline]
    pub fn add(&self, item: K) {
        self.inner.queue.add(item);
    }

    /// Schedules `item` to be added to the underlying queue after `delay`.
    ///
    /// * Zero delay enqueues immediately without touching the heap.
    /// * If `item` already has a pending delayed entry, keeps only the earliest
    ///   deadline.
    /// * If the bounded `max_delayed` cap is reached, increments
    ///   `stats().dropped_delayed` and drops the delayed insertion (use
    ///   [`Self::try_add_after`] to handle capacity errors explicitly).
    pub fn add_after(&self, item: K, delay: Duration) {
        let _res = self.try_add_after(item, delay);
    }

    /// Fallible variant of [`Self::add_after`] returning
    /// [`WorkqueueErrorKind::CapacityExceeded`](crate::WorkqueueErrorKind::CapacityExceeded)
    /// when `max_delayed` is full or
    /// [`WorkqueueErrorKind::ShuttingDown`](crate::WorkqueueErrorKind::ShuttingDown)
    /// when shutdown has begun.
    pub fn try_add_after(&self, item: K, delay: Duration) -> Result<(), WorkqueueError> {
        if delay.is_zero() {
            if self.inner.queue.shutting_down() {
                return Err(WorkqueueError::shutting_down());
            }
            self.inner.queue.record_retry();
            self.inner.queue.add(item);
            return Ok(());
        }
        self.try_add_after_with(item, |_, heap_full| (!heap_full).then_some(delay))
    }

    /// Atomically checks shutdown and bounded delayed-heap capacity before
    /// invoking `compute_delay(&item, heap_full)`.
    ///
    /// When `heap_full` is `true`, callers such as [`crate::RateLimitingQueue`]
    /// may still return `Some(Duration::ZERO)` to bypass the full delay heap
    /// and enqueue straight into the ready queue, or `None` to reject without
    /// mutating rate-limiter state.
    pub(crate) fn try_add_after_with<F>(
        &self,
        item: K,
        compute_delay: F,
    ) -> Result<(), WorkqueueError>
    where
        F: FnOnce(&K, bool) -> Option<Duration>,
    {
        if self.inner.queue.shutting_down() {
            return Err(WorkqueueError::shutting_down());
        }

        let (immediate, wake) = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if state.stopped || self.inner.queue.shutting_down() {
                return Err(WorkqueueError::shutting_down());
            }

            let s = &mut *state;
            let already_tracked = s.entries.contains_key(&item);
            let heap_full = !already_tracked && s.entries.len() >= self.inner.max_delayed;
            let Some(delay) = compute_delay(&item, heap_full) else {
                self.inner.queue.record_dropped_delayed();
                return Err(WorkqueueError::capacity_exceeded(self.inner.max_delayed));
            };

            if delay.is_zero() {
                (Some(item), false)
            } else {
                if heap_full {
                    self.inner.queue.record_dropped_delayed();
                    return Err(WorkqueueError::capacity_exceeded(self.inner.max_delayed));
                }
                let ready_at = self.inner.clock.add_now(delay);
                let prev_earliest = s.peek_live_deadline();
                let wake = if let Some(existing) = s.entries.get_mut(&item) {
                    if ready_at < existing.0 {
                        s.next_seq = s.next_seq.wrapping_add(1);
                        let seq = s.next_seq;
                        *existing = (ready_at, seq);
                        s.heap.push(HeapEntry {
                            ready_at,
                            seq,
                            key: item,
                        });
                        s.compact_if_sparse();
                        prev_earliest.is_none_or(|dl| ready_at < dl)
                    } else {
                        false
                    }
                } else {
                    s.next_seq = s.next_seq.wrapping_add(1);
                    let seq = s.next_seq;
                    s.entries.insert(item.clone(), (ready_at, seq));
                    s.heap.push(HeapEntry {
                        ready_at,
                        seq,
                        key: item,
                    });
                    prev_earliest.is_none_or(|dl| ready_at < dl)
                };
                (None, wake)
            }
        };

        self.inner.queue.record_retry();
        if let Some(key) = immediate {
            self.inner.queue.add(key);
            return Ok(());
        }

        self.ensure_driver_started();
        if wake {
            self.inner.wakeup.notify_one();
        }
        Ok(())
    }

    /// Manually drains any delayed entries whose deadlines have elapsed into
    /// the ready queue, returning the number of keys moved.
    pub fn flush_ready(&self) -> usize {
        let mut ready = Vec::new();
        {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if state.stopped {
                return 0;
            }
            let now = self.inner.clock.now();
            let _next = state.drain_ready(now, &mut ready);
        }
        let count = ready.len();
        for key in ready {
            self.inner.queue.add(key);
        }
        if count > 0 {
            self.inner.capacity_notify.notify_waiters();
        }
        count
    }

    /// Waits asynchronously until at least one slot opens in the bounded
    /// delay heap OR the queue begins shutting down.
    pub async fn wait_for_delay_capacity(&self) {
        loop {
            let notified = self.inner.capacity_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let driver_exited = self.inner.driver_exited_notify.notified();
            tokio::pin!(driver_exited);
            driver_exited.as_mut().enable();

            self.ensure_driver_started();

            let ready = {
                let state = self
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                state.stopped
                    || self.inner.queue.shutting_down()
                    || state.entries.len() < self.inner.max_delayed
            };
            if ready {
                return;
            }
            tokio::select! {
                biased;
                () = self.inner.queue.wait_shut_down() => return,
                () = notified => {}
                () = driver_exited => {}
            }
        }
    }

    /// Waits for the next ready item and returns its RAII [`QueueGuard<K>`].
    ///
    /// Lazily starts (or restarts on a surviving runtime if a previous driver
    /// exited) the background delay driver.
    pub async fn get(&self) -> Option<QueueGuard<K>> {
        loop {
            if self.inner.queue.shutting_down() {
                return self.inner.queue.get().await;
            }
            let driver_exited = self.inner.driver_exited_notify.notified();
            tokio::pin!(driver_exited);
            driver_exited.as_mut().enable();

            self.ensure_driver_started();

            tokio::select! {
                biased;
                item = self.inner.queue.get() => return item,
                () = driver_exited => {}
            }
        }
    }

    /// Non-blocking pop returning an RAII [`QueueGuard<K>`] if available.
    #[must_use]
    pub fn try_get(&self) -> Option<QueueGuard<K>> {
        self.ensure_driver_started();
        self.inner.queue.try_get()
    }

    /// Low-level dequeue requiring a matching [`Self::done`] call.
    pub async fn get_raw(&self) -> Option<K> {
        loop {
            if self.inner.queue.shutting_down() {
                return self.inner.queue.get_raw().await;
            }
            let driver_exited = self.inner.driver_exited_notify.notified();
            tokio::pin!(driver_exited);
            driver_exited.as_mut().enable();

            self.ensure_driver_started();

            tokio::select! {
                biased;
                item = self.inner.queue.get_raw() => return item,
                () = driver_exited => {}
            }
        }
    }

    /// Marks `item` finished processing.
    #[inline]
    pub fn done(&self, item: &K) {
        self.inner.queue.done(item);
    }

    /// Stops the delaying loop and shuts down the underlying queue immediately.
    pub fn shut_down(&self) {
        self.stop_delay_loop();
        self.inner.queue.shut_down();
    }

    /// Stops the delaying loop, discards all delayed and unconsumed ready keys,
    /// and shuts down the underlying queue immediately.
    pub fn shut_down_and_discard(&self) {
        self.stop_delay_loop();
        self.inner.queue.shut_down_and_discard();
    }

    /// Constructs a brand-new, active [`DelayingQueue`] with the same
    /// configuration (`name`, `clock`, `metrics`, `max_delayed`) and empty
    /// state. Used when a controller restarts for a new leadership term.
    #[must_use]
    pub fn fresh_clone(&self) -> Self {
        Self::from_validated(DelayingQueueConfig {
            queue: self.inner.queue.config_clone(),
            max_delayed: self.inner.max_delayed,
        })
    }

    /// Stops accepting new delayed entries and drains all ready + in-flight items.
    pub async fn shut_down_with_drain(&self) {
        self.stop_delay_loop();
        self.inner.queue.shut_down_with_drain().await;
    }

    fn stop_delay_loop(&self) {
        {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.stopped = true;
            state.heap.clear();
            state.entries.clear();
            state.shrink_if_empty();
        }
        self.inner.wakeup.notify_waiters();
        self.inner.capacity_notify.notify_waiters();
    }

    /// Returns `true` if shutdown has started.
    #[inline]
    #[must_use]
    pub fn shutting_down(&self) -> bool {
        self.inner.queue.shutting_down()
    }

    /// Current ready queue length.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.queue.len()
    }

    /// Returns `true` when the ready queue is empty.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.queue.is_empty()
    }

    /// Current number of distinct keys waiting in the delay heap.
    #[must_use]
    pub fn delayed_len(&self) -> usize {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.entries.len()
    }

    /// Current number of in-flight (`processing`) items.
    #[inline]
    #[must_use]
    pub fn processing_len(&self) -> usize {
        self.inner.queue.processing_len()
    }

    /// Borrows the underlying [`WorkQueue<K>`].
    #[inline]
    #[must_use]
    pub fn workqueue(&self) -> &WorkQueue<K> {
        &self.inner.queue
    }

    /// Configured [`QueueClock`].
    #[inline]
    #[must_use]
    pub fn clock(&self) -> &QueueClock {
        &self.inner.clock
    }

    /// Point-in-time [`QueueStats`] snapshot including delayed heap count.
    #[must_use]
    pub fn stats(&self) -> QueueStats {
        let delayed = self.delayed_len();
        self.inner.queue.stats_with_delayed(delayed)
    }
}

struct DriverExitGuard<K> {
    weak: Weak<DelayInner<K>>,
}

impl<K> Drop for DriverExitGuard<K> {
    fn drop(&mut self) {
        if let Some(inner) = self.weak.upgrade() {
            inner.driver_started.store(false, Ordering::Release);
            inner.capacity_notify.notify_waiters();
            inner.driver_exited_notify.notify_waiters();
        }
    }
}

#[inline]
fn shrink_ready_buf<K>(ready_buf: &mut Vec<K>) {
    if ready_buf.capacity() > SHRINK_THRESHOLD
        || ready_buf
            .capacity()
            .saturating_mul(core::mem::size_of::<K>())
            > READY_BUF_MAX_BYTES
    {
        *ready_buf = Vec::new();
    }
}

async fn run_delay_loop<K>(
    weak: Weak<DelayInner<K>>,
    wakeup: Arc<Notify>,
    _exit_guard: DriverExitGuard<K>,
) where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    let mut ready_buf: Vec<K> = Vec::new();
    loop {
        let notified = wakeup.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let Some(inner) = weak.upgrade() else {
            return;
        };

        ready_buf.clear();
        let next_deadline = {
            let mut state = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.stopped || inner.queue.shutting_down() {
                return;
            }
            let now = inner.clock.now();
            state.drain_ready(now, &mut ready_buf)
        };

        let drained_any = !ready_buf.is_empty();
        for key in ready_buf.drain(..) {
            inner.queue.add(key);
        }
        shrink_ready_buf(&mut ready_buf);
        if drained_any {
            inner.capacity_notify.notify_waiters();
        }

        let queue = inner.queue.clone();
        if let Some(deadline) = next_deadline {
            let clock = inner.clock.clone();
            drop(inner);
            tokio::select! {
                biased;
                () = queue.wait_shut_down() => return,
                () = &mut notified => {}
                () = clock.sleep_until(deadline) => {}
            }
        } else {
            drop(inner);
            tokio::select! {
                biased;
                () = queue.wait_shut_down() => return,
                () = notified => {}
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use core::time::Duration;
    use std::sync::Arc;

    use super::*;
    use crate::clock::ManualClock;

    #[test]
    fn post_burst_delay_drain_shrinks_heap_and_entries() {
        let clock = ManualClock::paused();
        let cfg = DelayingQueueConfig::new().with_clock(QueueClock::Manual(Arc::clone(&clock)));
        let q = DelayingQueue::<usize>::with_config(cfg).expect("delaying queue");

        let burst = 1_000usize;
        for i in 0..burst {
            q.try_add_after(i, Duration::from_millis(10))
                .expect("schedule");
        }
        {
            let state = q.inner.state.lock().unwrap();
            assert!(state.heap.capacity() > SHRINK_THRESHOLD);
            assert!(state.entries.capacity() > SHRINK_THRESHOLD);
        }

        clock.advance(Duration::from_millis(10));
        let moved = q.flush_ready();
        assert_eq!(moved, burst);
        {
            let state = q.inner.state.lock().unwrap();
            assert!(state.heap.is_empty());
            assert!(state.entries.is_empty());
            assert!(
                state.heap.capacity() <= SHRINK_THRESHOLD,
                "heap capacity should shrink after drain, got {}",
                state.heap.capacity()
            );
            assert!(
                state.entries.capacity() <= SHRINK_THRESHOLD,
                "entries capacity should shrink after drain, got {}",
                state.entries.capacity()
            );
        }

        // Subsequent delayed schedules continue working normally.
        q.try_add_after(9_999, Duration::from_millis(5))
            .expect("post-shrink schedule");
        assert_eq!(q.delayed_len(), 1);
        clock.advance(Duration::from_millis(5));
        assert_eq!(q.flush_ready(), 1);
    }

    #[test]
    fn shrink_ready_buf_reclaims_post_burst_capacity() {
        let mut small_buf: Vec<usize> = Vec::with_capacity(64);
        let steady_cap = small_buf.capacity();
        shrink_ready_buf(&mut small_buf);
        assert_eq!(small_buf.capacity(), steady_cap);

        let mut burst_buf: Vec<usize> = Vec::with_capacity(1_024);
        assert!(burst_buf.capacity() > SHRINK_THRESHOLD);
        shrink_ready_buf(&mut burst_buf);
        assert_eq!(burst_buf.capacity(), 0);

        // Large element type exceeding 64 KiB even when item count <= 256.
        let mut wide_buf: Vec<[u8; 1024]> = Vec::with_capacity(100);
        assert!(wide_buf.capacity() <= SHRINK_THRESHOLD);
        assert!(wide_buf.capacity() * core::mem::size_of::<[u8; 1024]>() > READY_BUF_MAX_BYTES);
        shrink_ready_buf(&mut wide_buf);
        assert_eq!(wide_buf.capacity(), 0);
    }

    #[tokio::test]
    async fn delay_loop_post_burst_drains_and_shrinks() {
        let clock = ManualClock::paused();
        let cfg = DelayingQueueConfig::new().with_clock(QueueClock::Manual(Arc::clone(&clock)));
        let q = DelayingQueue::<usize>::with_config(cfg).expect("delaying queue");

        let burst = 600usize;
        for i in 0..burst {
            q.try_add_after(i, Duration::from_millis(20))
                .expect("schedule");
        }
        {
            let state = q.inner.state.lock().unwrap();
            assert!(state.heap.capacity() > SHRINK_THRESHOLD);
            assert!(state.entries.capacity() > SHRINK_THRESHOLD);
        }

        // Advance clock and consume all items via the background delay loop.
        clock.advance(Duration::from_millis(20));
        for _ in 0..burst {
            let guard = tokio::time::timeout(Duration::from_secs(2), q.get())
                .await
                .expect("timeout")
                .expect("item");
            guard.done();
        }

        {
            let state = q.inner.state.lock().unwrap();
            assert!(state.heap.is_empty());
            assert!(state.entries.is_empty());
            assert!(state.heap.capacity() <= SHRINK_THRESHOLD);
            assert!(state.entries.capacity() <= SHRINK_THRESHOLD);
        }
        q.shut_down();
    }
}
