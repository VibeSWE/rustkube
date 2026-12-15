//! F-326 D21-D24/D28: the node controller's ONE work queue, with upstream's
//! shape and semantics (`client-go/util/workqueue` as the v1.37.3 node IPAM
//! controller uses it, `pkg/controller/nodeipam/ipam/range_allocator.go`):
//! Node names are the keys, deduplicated while queued ([`DelayingQueue`]);
//! a failed key is retried after a per-key exponential backoff
//! ([`NodeQueue::add_rate_limited`], upstream `AddRateLimited`), whose
//! delayed entry always enqueues the key when it fires (no timer is ever
//! discarded: D28); success forgets the key's failure count
//! ([`NodeQueue::forget`], upstream `Forget`).
//!
//! Processing is idempotent, so an ordinary trigger ([`NodeQueue::enqueue`]:
//! a Node event, the periodic pass) queues a key even during its backoff,
//! as upstream. The one exception is ours: a block freed elsewhere wakes
//! the Nodes waiting for one ([`NodeQueue::wake_waiters`], D23), but never
//! a Node in backoff, so a Node whose own refused write freed a block can
//! never wake itself into a hot loop (D21). Unrelated traffic never
//! postpones a retry (D22): a delayed entry keeps its earliest deadline.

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
    /// The retry deadline of every Node in backoff, until it is next
    /// taken: [`NodeQueue::wake_waiters`] skips it before the deadline,
    /// and [`NodeQueue::requeue_overdue`] queues it after (a delayed
    /// insertion the queue refused is never lost).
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
        Self::with_queue(DelayingQueue::new(), base, max)
    }

    fn with_queue(queue: DelayingQueue<String>, base: Duration, max: Duration) -> Self {
        let limiter = RateLimiter::exponential(base, max)
            .or_else(|_invalid| RateLimiter::exponential(RETRY_INITIAL, RETRY_MAX))
            .unwrap_or_else(|_invalid| RateLimiter::fast_slow(RETRY_INITIAL, RETRY_MAX, 1));
        Self {
            queue,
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

    /// Queues `key` now (upstream `Add`: deduplicated while queued; a key
    /// in backoff runs now too, its delayed entry stays armed).
    pub(crate) fn enqueue(&mut self, key: String) {
        self.queue.add(key);
    }

    /// Queues every key of `keys` ([`Self::enqueue`]).
    pub(crate) fn enqueue_all(&mut self, keys: impl IntoIterator<Item = String>) {
        for key in keys {
            self.enqueue(key);
        }
    }

    /// Upstream `AddRateLimited`: counts a failure of `key` and queues it
    /// after its next exponential delay (an earlier delayed entry still
    /// pending is kept: it fires first, and its run reschedules on failure).
    pub(crate) fn add_rate_limited(&mut self, key: String) {
        self.waiters.remove(&key);
        let delay = self.limiter.when(&key);
        let deadline = Instant::now() + delay;
        self.backoff
            .entry(key.clone())
            .and_modify(|d| *d = (*d).max(deadline))
            .or_insert(deadline);
        // A refused insertion (a full delay heap) is recovered by
        // `requeue_overdue` once the deadline passes.
        let _refused = self.queue.try_add_after(key, delay);
    }

    /// `key` succeeded (or is gone): its failure count is dropped.
    pub(crate) fn forget(&mut self, key: &str) {
        let key = key.to_owned();
        self.limiter.forget(&key);
        self.backoff.remove(&key);
        self.waiters.remove(&key);
    }

    /// `key` needs a block and none is free: it is requeued by
    /// [`Self::wake_waiters`] (its failure count is dropped).
    pub(crate) fn wait_for_block(&mut self, key: &str) {
        self.forget(key);
        self.waiters.insert(key.to_owned());
    }

    /// A block may have been freed: queues every waiting Node and every
    /// key of `lacking` (Nodes naming no range), except those in backoff
    /// (they run at their deadline: D21).
    pub(crate) fn wake_waiters(&mut self, lacking: impl IntoIterator<Item = String>) {
        let woken: Vec<String> = self
            .waiters
            .iter()
            .cloned()
            .chain(lacking)
            .filter(|k| !self.backing_off(k))
            .collect();
        self.enqueue_all(woken);
    }

    /// The periodic pass: queues every key whose retry deadline passed
    /// without it being taken (D28: a retry is never lost, even if its
    /// delayed insertion was refused).
    pub(crate) fn requeue_overdue(&mut self) {
        let now = Instant::now();
        let overdue: Vec<String> = self
            .backoff
            .iter()
            .filter(|(_, deadline)| **deadline <= now)
            .map(|(k, _)| k.clone())
            .collect();
        self.enqueue_all(overdue);
    }

    /// The next queued key (`None` once shut down), whatever queued it: a
    /// delayed entry, an event or a wake-up. Its run is idempotent.
    pub(crate) async fn next(&mut self) -> Option<QueueGuard<String>> {
        let item = self.queue.get().await?;
        self.backoff.remove(&*item);
        Some(item)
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

/// F-326 D32: the `resourceVersion`s the node controller's own successful
/// Node writes (fences, assignments, spec passes) returned, per Node. The
/// informer event carrying exactly one of them is that write coming back:
/// it neither runs the Node now nor clears its backoff, so a failing Node
/// whose fence succeeds cannot retrigger itself past its backoff. Every
/// other event keeps upstream `Add` semantics. An event forgets the Node's
/// revisions up to its own (a later revision supersedes them); at most
/// [`SELF_WRITES_PER_NODE`] are kept per Node.
#[derive(Debug, Default)]
pub(crate) struct SelfWrites {
    by_node: BTreeMap<String, BTreeSet<u64>>,
}

/// Most self-written revisions remembered per Node ([`SelfWrites`]).
const SELF_WRITES_PER_NODE: usize = 8;

impl SelfWrites {
    /// Records the revisions `node`'s writes returned (non-numeric ones
    /// are never matched, so they are not kept).
    pub(crate) fn record(&mut self, node: &str, rvs: impl IntoIterator<Item = String>) {
        for rv in rvs {
            let Ok(rv) = rv.parse::<u64>() else {
                continue;
            };
            let set = self.by_node.entry(node.to_owned()).or_default();
            set.insert(rv);
            while set.len() > SELF_WRITES_PER_NODE {
                set.pop_first();
            }
        }
    }

    /// `true` when revision `rv` of `node` is one of its own writes (then
    /// forgotten, with every older one).
    pub(crate) fn is_own(&mut self, node: &str, rv: &str) -> bool {
        let Ok(rv) = rv.parse::<u64>() else {
            return false;
        };
        let Some(set) = self.by_node.get_mut(node) else {
            return false;
        };
        let own = set.contains(&rv);
        set.retain(|r| *r > rv);
        if set.is_empty() {
            self.by_node.remove(node);
        }
        own
    }

    /// `node` is gone: its revisions are dropped.
    pub(crate) fn forget(&mut self, node: &str) {
        self.by_node.remove(node);
    }
}

#[cfg(test)]
mod tests {
    use rk_workqueue::DelayingQueueConfig;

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

    /// D28: a delayed insertion the queue refuses (a full delay heap) is
    /// queued by the periodic pass once its deadline passed.
    #[tokio::test(start_paused = true)]
    async fn a_refused_delayed_insertion_is_requeued_once_overdue() {
        let full = DelayingQueue::with_config(DelayingQueueConfig::new().with_max_delayed(1))
            .expect("valid config");
        let mut q = NodeQueue::with_queue(full, RETRY_INITIAL, RETRY_MAX);
        q.add_rate_limited("a".to_owned());
        q.add_rate_limited("b".to_owned());
        assert_eq!(take(&mut q).await.as_deref(), Some("a"));
        q.requeue_overdue();
        let b = tokio::time::timeout(Duration::from_secs(60), take(&mut q)).await;
        assert_eq!(b.ok().flatten().as_deref(), Some("b"));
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

    /// D32: only the exact revision a write returned is the controller's
    /// own; a newer event supersedes older ones, a deletion forgets them.
    #[test]
    fn self_writes_match_only_revisions_this_controller_wrote() {
        let mut w = SelfWrites::default();
        w.record("a", ["10".to_owned(), "12".to_owned(), "x".to_owned()]);
        assert!(!w.is_own("a", "11"), "an external revision runs the Node");
        assert!(!w.is_own("b", "12"), "another Node's");
        assert!(w.is_own("a", "12"));
        assert!(!w.is_own("a", "10"), "superseded by revision 12");
        w.record("a", (20..40).map(|r| r.to_string()));
        assert!(!w.is_own("a", "20"), "only the newest are kept");
        assert!(w.is_own("a", "39"));
        w.record("a", ["50".to_owned()]);
        w.forget("a");
        assert!(!w.is_own("a", "50"), "a deletion forgets the Node");
    }
}
