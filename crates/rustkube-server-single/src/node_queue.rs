//! F-326 D21-D24: the node controller's ONE work queue, with upstream's
//! shape (`client-go/util/workqueue` as the v1.37.3 node IPAM controller
//! uses it, `pkg/controller/nodeipam/ipam/range_allocator.go`): Node names
//! are the keys, deduplicated while queued ([`DelayingQueue`]); a failed
//! key is retried after a per-key exponential backoff
//! ([`NodeQueue::add_rate_limited`]) whose ABSOLUTE deadline survives every
//! later trigger; success forgets the key's backoff history
//! ([`NodeQueue::forget`]).
//!
//! Every trigger only enqueues ([`NodeQueue::enqueue`]): Node events, a
//! freed block, a settled write and the periodic pass. A key in backoff
//! keeps its deadline: a trigger never runs it early, so a Node whose own
//! failure freed a block (a refused write) can never wake itself, and
//! unrelated traffic can never postpone it (D21/D22). Nodes that only wait
//! for a free block are tracked apart ([`NodeQueue::wait_for_block`]) and
//! are requeued whenever one may have been freed (D23).

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};

use rk_workqueue::{DelayingQueue, QueueGuard, RateLimiter};
use tokio::time::Instant;

/// First per-Node retry delay.
pub(crate) const RETRY_INITIAL: Duration = Duration::from_secs(1);
/// Longest per-Node retry delay.
pub(crate) const RETRY_MAX: Duration = Duration::from_secs(30);

/// See the module docs.
pub(crate) struct NodeQueue {
    queue: DelayingQueue<String>,
    limiter: RateLimiter<String>,
    /// The absolute retry deadline of every Node in backoff.
    backoff: BTreeMap<String, Instant>,
    /// Nodes that need a block and found none free.
    waiters: BTreeSet<String>,
}

impl NodeQueue {
    /// An empty queue with a `RETRY_INITIAL..RETRY_MAX` per-key backoff.
    pub(crate) fn new() -> Self {
        Self::with_backoff(RETRY_INITIAL, RETRY_MAX)
    }

    /// An empty queue with a `base..max` per-key exponential backoff
    /// (falling back to the default bounds if they are invalid).
    pub(crate) fn with_backoff(base: Duration, max: Duration) -> Self {
        let limiter = RateLimiter::exponential(base, max)
            .or_else(|_invalid| RateLimiter::exponential(RETRY_INITIAL, RETRY_MAX))
            .unwrap_or_else(|_invalid| RateLimiter::fast_slow(RETRY_INITIAL, RETRY_MAX, 1));
        Self {
            queue: DelayingQueue::new(),
            limiter,
            backoff: BTreeMap::new(),
            waiters: BTreeSet::new(),
        }
    }

    /// `true` while `key`'s retry deadline is still ahead.
    fn backing_off(&self, key: &str) -> bool {
        self.backoff
            .get(key)
            .is_some_and(|deadline| *deadline > Instant::now())
    }

    /// Queues `key` now, unless it is in backoff (it then runs at its
    /// deadline, never earlier).
    pub(crate) fn enqueue(&mut self, key: String) {
        if !self.backing_off(&key) {
            self.queue.add(key);
        }
    }

    /// Queues every key of `keys` ([`Self::enqueue`]).
    pub(crate) fn enqueue_all(&mut self, keys: impl IntoIterator<Item = String>) {
        for key in keys {
            self.enqueue(key);
        }
    }

    /// Retries `key` after its next exponential delay. A deadline already
    /// pending is kept as it is (never pushed back, never brought forward).
    pub(crate) fn add_rate_limited(&mut self, key: String) {
        self.waiters.remove(&key);
        if self.backing_off(&key) {
            return;
        }
        let delay = self.limiter.when(&key);
        self.backoff.insert(key.clone(), Instant::now() + delay);
        self.queue.add_after(key, delay);
    }

    /// `key` succeeded (or is gone): its backoff history is dropped.
    pub(crate) fn forget(&mut self, key: &str) {
        let key = key.to_owned();
        self.limiter.forget(&key);
        self.backoff.remove(&key);
        self.waiters.remove(&key);
    }

    /// `key` needs a block and none is free: it is requeued by
    /// [`Self::wake_waiters`] (its backoff history is dropped).
    pub(crate) fn wait_for_block(&mut self, key: &str) {
        self.forget(key);
        self.waiters.insert(key.to_owned());
    }

    /// A block may have been freed: queues every waiting Node and every
    /// key of `lacking` (Nodes naming no range), except those in backoff.
    pub(crate) fn wake_waiters(&mut self, lacking: impl IntoIterator<Item = String>) {
        let waiting: Vec<String> = self.waiters.iter().cloned().collect();
        self.enqueue_all(waiting);
        self.enqueue_all(lacking);
    }

    /// The next due key (`None` once shut down). A key popped before its
    /// deadline (queued before it failed) is skipped: its delayed entry
    /// brings it back at the deadline.
    pub(crate) async fn next(&mut self) -> Option<QueueGuard<String>> {
        loop {
            let item = self.queue.get().await?;
            if self.backing_off(&item) {
                continue;
            }
            self.backoff.remove(&*item);
            return Some(item);
        }
    }

    /// Stops the queue (pending keys are dropped).
    pub(crate) fn shut_down(&self) {
        self.queue.shut_down_and_discard();
    }

    /// `true` while `key` waits for a free block (tests).
    #[cfg(test)]
    pub(crate) fn is_waiting(&self, key: &str) -> bool {
        self.waiters.contains(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn take(q: &mut NodeQueue) -> Option<String> {
        q.next().await.map(|g| g.clone())
    }

    /// D21/D22: a wake-up never runs a key in backoff early: it runs at its
    /// absolute deadline; the next failure doubles; success forgets.
    #[tokio::test(start_paused = true)]
    async fn a_key_in_backoff_is_never_woken_early_by_a_freed_block() {
        let mut q = NodeQueue::new();
        q.enqueue("a".to_owned());
        assert_eq!(take(&mut q).await.as_deref(), Some("a"));
        q.add_rate_limited("a".to_owned());
        let start = Instant::now();
        for _ in 0..5 {
            tokio::time::advance(Duration::from_millis(150)).await;
            q.wake_waiters(["a".to_owned()]);
        }
        assert_eq!(take(&mut q).await.as_deref(), Some("a"));
        let waited = start.elapsed();
        assert!(
            waited >= RETRY_INITIAL && waited < RETRY_INITIAL + Duration::from_millis(50),
            "{waited:?}"
        );
        q.add_rate_limited("a".to_owned());
        let start = Instant::now();
        let _again = take(&mut q).await;
        assert!(
            start.elapsed() >= RETRY_INITIAL * 2,
            "{:?}",
            start.elapsed()
        );
        q.forget("a");
        q.add_rate_limited("a".to_owned());
        let start = Instant::now();
        let _again = take(&mut q).await;
        assert!(start.elapsed() < RETRY_INITIAL * 2, "{:?}", start.elapsed());
    }

    /// D28: as upstream, an ordinary event during backoff runs the key now
    /// (processing is idempotent) and its delayed entry still fires.
    #[tokio::test(start_paused = true)]
    async fn an_event_during_backoff_runs_now_and_the_retry_still_fires() {
        let mut q = NodeQueue::new();
        q.add_rate_limited("a".to_owned());
        let start = Instant::now();
        q.enqueue("a".to_owned());
        assert_eq!(take(&mut q).await.as_deref(), Some("a"));
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(take(&mut q).await.as_deref(), Some("a"));
        assert!(start.elapsed() >= RETRY_INITIAL, "{:?}", start.elapsed());
    }

    /// F-326 D28 (audit proof): an event at the deadline queues the key
    /// before the delay driver delivered its old entry, and that run fails
    /// again. The next retry still comes: the old entry is delivered and
    /// run, never dropped as early. Real time on one thread: the driver
    /// cannot run while this test holds the thread.
    #[tokio::test]
    async fn d28_a_failure_at_the_deadline_never_loses_the_next_retry() {
        let mut q = NodeQueue::with_backoff(Duration::from_millis(20), Duration::from_secs(1));
        q.add_rate_limited("w".to_owned());
        std::thread::sleep(Duration::from_millis(60));
        q.enqueue("w".to_owned());
        let first = q.next().await.expect("queued by the event");
        assert_eq!(first.as_str(), "w");
        q.add_rate_limited("w".to_owned());
        drop(first);
        let again = tokio::time::timeout(Duration::from_secs(2), take(&mut q)).await;
        assert_eq!(
            again.ok().flatten().as_deref(),
            Some("w"),
            "the retry after a failure at the deadline was lost"
        );
    }

    /// D23: a waiter is requeued when a block may be free; a key that
    /// fails leaves the waiters.
    #[tokio::test(start_paused = true)]
    async fn waiters_are_requeued_on_a_release() {
        let mut q = NodeQueue::new();
        q.wait_for_block("b");
        assert!(q.is_waiting("b"));
        q.wake_waiters(Vec::new());
        assert_eq!(take(&mut q).await.as_deref(), Some("b"));
        q.add_rate_limited("b".to_owned());
        assert!(!q.is_waiting("b"));
    }
}
