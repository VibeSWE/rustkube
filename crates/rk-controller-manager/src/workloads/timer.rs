//! [`DeadlineTimer`]: per-controller time-based wakeups measured on the
//! injected [`RuntimeClock`].
//!
//! The controller workqueue's `RequeueAfter` delays run on the Tokio clock,
//! so a controller whose deadlines are defined by the manager's
//! [`RuntimeClock`] (node-monitor grace periods, `tolerationSeconds`
//! evictions, `activeDeadlineSeconds`, `ttlSecondsAfterFinished`, PDB
//! `disruptedPods` expiry, `minReadySeconds` availability) schedules them
//! here instead: ONE background task per controller sleeps on the
//! `RuntimeClock` until the earliest pending deadline and then enqueues the
//! due keys. With [`RuntimeClock::Manual`] every deadline fires exactly when
//! the test advances the clock past it — no real sleeps, no flakes.
//!
//! Memory is bounded by the number of distinct keys (one entry per key; a
//! re-schedule keeps the EARLIER deadline), entries are removed when they
//! fire or are [`DeadlineTimer::forget`]-ed, and the task exits once the
//! owning reconciler (the last [`DeadlineTimer`] handle) is dropped.

use core::hash::Hash;
use core::time::Duration;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use rk_controller_runtime::{RuntimeClock, RuntimeInstant};
use tokio::sync::Notify;

struct Shared<K> {
    clock: RuntimeClock,
    pending: Mutex<HashMap<K, RuntimeInstant>>,
    notify: Arc<Notify>,
}

impl<K> Drop for Shared<K> {
    fn drop(&mut self) {
        // Wake the timer task so it observes that every handle is gone.
        self.notify.notify_one();
    }
}

/// Shared handle to a controller's clock-driven wakeup schedule.
pub struct DeadlineTimer<K> {
    shared: Arc<Shared<K>>,
}

impl<K> Clone for DeadlineTimer<K> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<K> core::fmt::Debug for DeadlineTimer<K> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let n = self
            .shared
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("DeadlineTimer")
            .field("pending", &n)
            .finish_non_exhaustive()
    }
}

impl<K> DeadlineTimer<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    /// Creates an idle timer measuring deadlines on `clock`.
    #[must_use]
    pub fn new(clock: RuntimeClock) -> Self {
        Self {
            shared: Arc::new(Shared {
                clock,
                pending: Mutex::new(HashMap::new()),
                notify: Arc::new(Notify::new()),
            }),
        }
    }

    /// The clock deadlines are measured on.
    #[must_use]
    pub fn clock(&self) -> &RuntimeClock {
        &self.shared.clock
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<K, RuntimeInstant>> {
        self.shared
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Wakes `key` once `after` has elapsed on the clock (keeping an earlier
    /// pending deadline for the same key).
    pub fn schedule_after(&self, key: K, after: Duration) {
        let at = self.shared.clock.now_monotonic().saturating_add(after);
        let changed = {
            let mut pending = self.lock();
            match pending.get_mut(&key) {
                Some(cur) if *cur <= at => false,
                Some(cur) => {
                    *cur = at;
                    true
                }
                None => {
                    pending.insert(key, at);
                    true
                }
            }
        };
        if changed {
            self.shared.notify.notify_one();
        }
    }

    /// [`Self::schedule_after`] for a borrowed key: the key is cloned only
    /// when it is newly inserted. Re-arming an already pending key (the
    /// steady state of a per-sync wakeup: the earlier deadline is kept, or
    /// moved earlier in place) never clones it.
    pub fn schedule_after_ref(&self, key: &K, after: Duration) {
        let at = self.shared.clock.now_monotonic().saturating_add(after);
        self.schedule_at_ref(key, at);
    }

    /// Preserve an absolute deadline across asynchronous work.
    pub(super) fn schedule_at_ref(&self, key: &K, at: RuntimeInstant) {
        let changed = {
            let mut pending = self.lock();
            match pending.get_mut(key) {
                Some(cur) if *cur <= at => false,
                Some(cur) => {
                    *cur = at;
                    true
                }
                None => {
                    pending.insert(key.clone(), at);
                    true
                }
            }
        };
        if changed {
            self.shared.notify.notify_one();
        }
    }

    /// Drops `key`'s pending wakeup.
    pub fn forget(&self, key: &K) {
        self.lock().remove(key);
    }

    /// Number of keys with a pending wakeup.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.lock().len()
    }

    /// Removes every key due at `now`, appending it to `due` (reused across
    /// wakeups so the timer task allocates no `Vec` per fire), and returns the
    /// earliest remaining deadline.
    fn take_due(&self, due: &mut Vec<K>) -> Option<RuntimeInstant> {
        let now = self.shared.clock.now_monotonic();
        let mut pending = self.lock();
        let mut next: Option<RuntimeInstant> = None;
        pending.retain(|k, at| {
            if *at <= now {
                due.push(k.clone());
                false
            } else {
                next = Some(next.map_or(*at, |n| n.min(*at)));
                true
            }
        });
        next
    }

    /// Spawns the background task delivering due keys to `enqueue`.
    ///
    /// The task holds only a weak reference to the schedule: it exits as
    /// soon as every [`DeadlineTimer`] handle has been dropped. Must be
    /// called within a Tokio runtime.
    pub fn spawn(&self, enqueue: impl Fn(K) + Send + Sync + 'static) {
        let weak = Arc::downgrade(&self.shared);
        let notify = Arc::clone(&self.shared.notify);
        let clock = self.shared.clock.clone();
        tokio::spawn(run_timer(weak, notify, clock, enqueue));
    }
}

/// Capacity above which the reused due-key buffer is dropped after a fire.
const MAX_RETAINED_DUE: usize = 1024;

async fn run_timer<K, F>(
    weak: Weak<Shared<K>>,
    notify: Arc<Notify>,
    clock: RuntimeClock,
    enqueue: F,
) where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    F: Fn(K) + Send + Sync + 'static,
{
    let mut due = Vec::new();
    loop {
        let Some(shared) = weak.upgrade() else {
            return;
        };
        let next = DeadlineTimer { shared }.take_due(&mut due);
        for key in due.drain(..) {
            enqueue(key);
        }
        // Template 4: a burst of due keys must not pin its capacity for the
        // controller's life.
        if due.capacity() > MAX_RETAINED_DUE {
            due = Vec::new();
        }
        match next {
            Some(at) => {
                tokio::select! {
                    () = clock.sleep_until(at) => {}
                    () = notify.notified() => {}
                }
            }
            None => notify.notified().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_controller_runtime::ManualRuntimeClock;

    #[tokio::test]
    async fn fires_exactly_when_the_manual_clock_reaches_the_deadline() {
        let clock = ManualRuntimeClock::paused();
        let timer: DeadlineTimer<u32> =
            DeadlineTimer::new(RuntimeClock::Manual(Arc::clone(&clock)));
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        timer.spawn(move |k| {
            let _sent = tx.try_send(k).is_ok();
        });
        timer.schedule_after(1, Duration::from_secs(10));
        timer.schedule_after(2, Duration::from_secs(5));
        // A later re-schedule keeps the earlier deadline.
        timer.schedule_after(2, Duration::from_secs(50));
        tokio::task::yield_now().await;
        clock.advance(Duration::from_secs(4));
        tokio::task::yield_now().await;
        assert!(rx.try_recv().is_err());
        clock.advance(Duration::from_secs(1));
        assert_eq!(rx.recv().await, Some(2));
        clock.advance(Duration::from_secs(5));
        assert_eq!(rx.recv().await, Some(1));
        assert_eq!(timer.pending(), 0);
        timer.schedule_after(3, Duration::ZERO);
        assert_eq!(rx.recv().await, Some(3));
        timer.schedule_after(4, Duration::from_secs(1));
        timer.forget(&4);
        clock.advance(Duration::from_secs(2));
        tokio::task::yield_now().await;
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn elapsed_deadline_is_due_even_if_registered_late() {
        let clock = ManualRuntimeClock::paused();
        let runtime = RuntimeClock::Manual(Arc::clone(&clock));
        let at = runtime
            .now_monotonic()
            .saturating_add(Duration::from_secs(1));
        let timer = DeadlineTimer::new(runtime);
        clock.advance(Duration::from_secs(2));
        timer.schedule_at_ref(&42, at);
        let mut due = Vec::new();
        assert_eq!(timer.take_due(&mut due), None);
        assert_eq!(due, [42]);
    }

    /// `schedule_after_ref` keeps exactly the deadlines `schedule_after`
    /// keeps (insert, keep-earlier, move-earlier), step by step.
    #[test]
    fn schedule_after_ref_matches_schedule_after() {
        fn deadlines(t: &DeadlineTimer<String>) -> Vec<(String, RuntimeInstant)> {
            let mut v: Vec<(String, RuntimeInstant)> =
                t.lock().iter().map(|(k, at)| (k.clone(), *at)).collect();
            v.sort();
            v
        }
        let clock = ManualRuntimeClock::paused();
        let by_value: DeadlineTimer<String> =
            DeadlineTimer::new(RuntimeClock::Manual(Arc::clone(&clock)));
        let by_ref: DeadlineTimer<String> =
            DeadlineTimer::new(RuntimeClock::Manual(Arc::clone(&clock)));
        let steps: [(&str, u64); 7] = [
            ("a", 10),
            ("b", 5),
            ("a", 50),
            ("a", 3),
            ("c", 0),
            ("b", 5),
            ("b", 4),
        ];
        for (key, secs) in steps {
            by_value.schedule_after(key.to_owned(), Duration::from_secs(secs));
            by_ref.schedule_after_ref(&key.to_owned(), Duration::from_secs(secs));
            assert_eq!(
                deadlines(&by_value),
                deadlines(&by_ref),
                "after {key}+{secs}s"
            );
            clock.advance(Duration::from_secs(1));
        }
        assert_eq!(by_ref.pending(), 3);
    }

    #[tokio::test]
    async fn task_exits_when_the_last_handle_drops() {
        let timer: DeadlineTimer<u8> = DeadlineTimer::new(RuntimeClock::System);
        let weak = Arc::downgrade(&timer.shared);
        timer.spawn(|_| {});
        drop(timer);
        tokio::task::yield_now().await;
        assert!(weak.upgrade().is_none());
    }
}
