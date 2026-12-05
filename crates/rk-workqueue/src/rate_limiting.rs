//! [`RateLimitingQueue<K>`] combining [`DelayingQueue<K>`] and [`RateLimiter<K>`].

use core::fmt;
use core::hash::Hash;
use core::time::Duration;
use std::sync::Arc;

use crate::clock::QueueClock;
use crate::delaying::{DelayingQueue, DelayingQueueConfig};
use crate::error::WorkqueueError;
use crate::metrics::QueueStats;
use crate::queue::{QueueGuard, WorkQueue};
use crate::rate_limiter::RateLimiter;

/// Rate-limited, deduplicating async controller workqueue matching upstream
/// `client-go/util/workqueue.TypedRateLimitingInterface`.
pub struct RateLimitingQueue<K> {
    delaying: DelayingQueue<K>,
    limiter: Arc<RateLimiter<K>>,
}

impl<K> Clone for RateLimitingQueue<K> {
    fn clone(&self) -> Self {
        Self {
            delaying: self.delaying.clone(),
            limiter: Arc::clone(&self.limiter),
        }
    }
}

impl<K> fmt::Debug for RateLimitingQueue<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RateLimitingQueue")
            .field("delaying", &self.delaying)
            .field("limiter", &self.limiter)
            .finish()
    }
}

impl<K> RateLimitingQueue<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    /// Constructs a [`RateLimitingQueue`] with an explicit [`RateLimiter<K>`]
    /// and default [`DelayingQueueConfig`].
    #[must_use]
    pub fn new(limiter: RateLimiter<K>) -> Self {
        Self {
            delaying: DelayingQueue::new(),
            limiter: Arc::new(limiter),
        }
    }

    /// Constructs a [`RateLimitingQueue`] using upstream's
    /// [`RateLimiter::default_controller`] (`MaxOf(Exponential(5ms..1000s),
    /// Bucket(10 qps, burst 100))`).
    #[must_use]
    pub fn default_controller() -> Self {
        Self::new(RateLimiter::default_controller())
    }

    /// Constructs a [`RateLimitingQueue`] with explicit [`RateLimiter<K>`] and
    /// [`DelayingQueueConfig`].
    pub fn with_config(
        limiter: RateLimiter<K>,
        config: DelayingQueueConfig,
    ) -> Result<Self, WorkqueueError> {
        let delaying = DelayingQueue::with_config(config)?;
        Ok(Self {
            delaying,
            limiter: Arc::new(limiter),
        })
    }

    /// Immediately adds `item` to the ready queue.
    #[inline]
    pub fn add(&self, item: K) {
        self.delaying.add(item);
    }

    /// Schedules `item` after an explicit `delay`.
    #[inline]
    pub fn add_after(&self, item: K, delay: Duration) {
        self.delaying.add_after(item, delay);
    }

    /// Fallible variant of [`Self::add_after`].
    #[inline]
    pub fn try_add_after(&self, item: K, delay: Duration) -> Result<(), WorkqueueError> {
        self.delaying.try_add_after(item, delay)
    }

    /// Schedules `item` after the delay computed by the attached [`RateLimiter`].
    pub fn add_rate_limited(&self, item: K) {
        let _res = self.try_add_rate_limited(item);
    }

    /// Fallible variant of [`Self::add_rate_limited`].
    ///
    /// When the rate limiter yields `Duration::ZERO`, enqueues straight into
    /// the ready queue even when the bounded delay heap is full. When a
    /// non-zero delay is rejected due to a full delay heap, leaves the
    /// attached [`RateLimiter`] state untouched so failure counts never inflate.
    pub fn try_add_rate_limited(&self, item: K) -> Result<(), WorkqueueError> {
        self.delaying.try_add_after_with(item, |k, heap_full| {
            if heap_full {
                self.limiter.try_when_zero(k).then_some(Duration::ZERO)
            } else {
                Some(self.limiter.when(k))
            }
        })
    }

    /// Waits asynchronously until at least one slot opens in the bounded
    /// delay heap OR the queue begins shutting down.
    pub async fn wait_for_delay_capacity(&self) {
        self.delaying.wait_for_delay_capacity().await;
    }

    /// Clears retry/backoff history for `item` in the attached [`RateLimiter`].
    ///
    /// Does not mark `item` done; callers still rely on [`QueueGuard`] drop or
    /// [`Self::done`].
    #[inline]
    pub fn forget(&self, item: &K) {
        self.limiter.forget(item);
    }

    /// Number of times `item` has been rate-limited since the last [`Self::forget`].
    #[inline]
    #[must_use]
    pub fn num_requeues(&self, item: &K) -> usize {
        self.limiter.num_requeues(item)
    }

    /// Waits for the next ready item and returns its RAII [`QueueGuard<K>`].
    pub async fn get(&self) -> Option<QueueGuard<K>> {
        self.delaying.get().await
    }

    /// Non-blocking pop returning an RAII [`QueueGuard<K>`] if available.
    #[must_use]
    pub fn try_get(&self) -> Option<QueueGuard<K>> {
        self.delaying.try_get()
    }

    /// Low-level dequeue requiring a matching [`Self::done`] call.
    pub async fn get_raw(&self) -> Option<K> {
        self.delaying.get_raw().await
    }

    /// Marks `item` finished processing.
    #[inline]
    pub fn done(&self, item: &K) {
        self.delaying.done(item);
    }

    /// Manually flushes any due delayed items into the ready queue.
    #[inline]
    pub fn flush_ready(&self) -> usize {
        self.delaying.flush_ready()
    }

    /// Initiates immediate shutdown without waiting for in-flight workers.
    #[inline]
    pub fn shut_down(&self) {
        self.delaying.shut_down();
    }

    /// Initiates immediate abort shutdown and discards all delayed and
    /// unconsumed ready keys.
    #[inline]
    pub fn shut_down_and_discard(&self) {
        self.delaying.shut_down_and_discard();
    }

    /// Constructs a fresh active [`RateLimitingQueue`] with identical queue
    /// and rate-limiter configuration and reset state (used across leadership terms).
    #[must_use]
    pub fn fresh_clone(&self) -> Self {
        Self {
            delaying: self.delaying.fresh_clone(),
            limiter: Arc::new(self.limiter.clone_fresh()),
        }
    }

    /// Initiates shutdown and waits for all queued + in-flight items to drain.
    pub async fn shut_down_with_drain(&self) {
        self.delaying.shut_down_with_drain().await;
    }

    /// Returns `true` once shutdown has been initiated.
    #[inline]
    #[must_use]
    pub fn shutting_down(&self) -> bool {
        self.delaying.shutting_down()
    }

    /// Current ready queue length.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.delaying.len()
    }

    /// Returns `true` when the ready queue is empty.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.delaying.is_empty()
    }

    /// Current number of keys waiting in the delaying min-heap.
    #[inline]
    #[must_use]
    pub fn delayed_len(&self) -> usize {
        self.delaying.delayed_len()
    }

    /// Current number of in-flight (`processing`) items.
    #[inline]
    #[must_use]
    pub fn processing_len(&self) -> usize {
        self.delaying.processing_len()
    }

    /// Borrows the underlying [`DelayingQueue<K>`].
    #[inline]
    #[must_use]
    pub fn delaying_queue(&self) -> &DelayingQueue<K> {
        &self.delaying
    }

    /// Borrows the underlying [`WorkQueue<K>`].
    #[inline]
    #[must_use]
    pub fn workqueue(&self) -> &WorkQueue<K> {
        self.delaying.workqueue()
    }

    /// Configured [`QueueClock`].
    #[inline]
    #[must_use]
    pub fn clock(&self) -> &QueueClock {
        self.delaying.clock()
    }

    /// Point-in-time [`QueueStats`] snapshot.
    #[inline]
    #[must_use]
    pub fn stats(&self) -> QueueStats {
        self.delaying.stats()
    }
}
