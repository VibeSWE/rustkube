//! [`ControllerExpectations`] TTL tracking matching upstream Kubernetes
//! `pkg/controller/controller_utils.go`.
//!
//! Prevents controllers (e.g. `ReplicaSet`, `DaemonSet`, `Job`) from
//! over-creating or over-deleting child objects before their shared informer
//! cache observes the API writes they just issued—eliminating periodic resync
//! hacks and artificial cooldown sleeps (Track 06 §2.2).

use core::fmt;
use core::hash::Hash;
use core::time::Duration;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use rk_informer::ObjectKey;

use crate::clock::{RuntimeClock, RuntimeInstant};
use crate::error::ControllerError;

/// Upstream Kubernetes `ExpectationsTimeout` (`5m`).
///
/// If a controller's expected adds/dels are not observed within this monotonic
/// window (e.g. due to dropped watch events or API rejections before informer
/// updates), expectations expire so reconciliation self-heals automatically.
pub const DEFAULT_EXPECTATIONS_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Point-in-time snapshot of one controller key's pending expectations.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ExpectationSnapshot {
    /// Remaining expected creations (`<= 0` when fulfilled).
    pub adds: i64,
    /// Remaining expected deletions (`<= 0` when fulfilled).
    pub dels: i64,
    /// `true` when `adds <= 0 && dels <= 0`.
    pub fulfilled: bool,
    /// `true` when monotonic age `>= ttl`.
    pub expired: bool,
}

#[derive(Copy, Clone, Debug)]
struct ControlleeExpectations {
    add: i64,
    del: i64,
    timestamp: RuntimeInstant,
}

impl ControlleeExpectations {
    #[inline]
    fn fulfilled(&self) -> bool {
        self.add <= 0 && self.del <= 0
    }

    #[inline]
    fn is_expired(&self, now: RuntimeInstant, ttl: Duration) -> bool {
        now.saturating_duration_since(self.timestamp) >= ttl
    }
}

/// Periodic sweep cadence (number of [`ControllerExpectations::set_expectations`]
/// writes between full expired/fulfilled entry sweeps).
const EXPECTATIONS_SWEEP_INTERVAL: usize = 64;

const SHRINK_THRESHOLD: usize = 256;
const SHRINK_TARGET: usize = 64;

struct ExpectationsState<K> {
    store: HashMap<K, ControlleeExpectations>,
    ops_since_sweep: usize,
}

impl<K> ExpectationsState<K> {
    fn new() -> Self {
        Self {
            store: HashMap::new(),
            ops_since_sweep: 0,
        }
    }
}

impl<K: Eq + Hash> ExpectationsState<K> {
    #[inline]
    fn shrink_if_empty(&mut self) {
        if self.store.is_empty() && self.store.capacity() > SHRINK_THRESHOLD {
            self.store.shrink_to(SHRINK_TARGET);
        }
    }
}

struct ExpectationsInner<K> {
    ttl: Duration,
    clock: RuntimeClock,
    state: Mutex<ExpectationsState<K>>,
}

/// Tracks pending creation and deletion expectations per controller key with
/// monotonic TTL expiry (`DEFAULT_EXPECTATIONS_TIMEOUT = 5m`).
///
/// Defaults to `K = ObjectKey` (`namespace/name` via [`rk_informer::ObjectKey`]),
/// and also supports arbitrary hashable key types (such as `String`).
pub struct ControllerExpectations<K = ObjectKey> {
    inner: Arc<ExpectationsInner<K>>,
}

impl<K> Clone for ControllerExpectations<K> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<K> fmt::Debug for ControllerExpectations<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .store
            .len();
        f.debug_struct("ControllerExpectations")
            .field("ttl", &self.inner.ttl)
            .field("clock", &self.inner.clock)
            .field("tracked_keys", &len)
            .finish()
    }
}

impl<K: Eq + Hash + Clone> Default for ControllerExpectations<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Eq + Hash + Clone> ControllerExpectations<K> {
    /// Creates a new [`ControllerExpectations`] store with
    /// [`DEFAULT_EXPECTATIONS_TIMEOUT`] (`5m`) and [`RuntimeClock::System`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(ExpectationsInner {
                ttl: DEFAULT_EXPECTATIONS_TIMEOUT,
                clock: RuntimeClock::System,
                state: Mutex::new(ExpectationsState::new()),
            }),
        }
    }

    /// Creates a [`ControllerExpectations`] store with explicit `ttl` (`> 0`)
    /// and injectable [`RuntimeClock`].
    pub fn with_ttl(ttl: Duration, clock: RuntimeClock) -> Result<Self, ControllerError> {
        if ttl.is_zero() {
            return Err(ControllerError::invalid_config(
                "ControllerExpectations ttl must be non-zero",
            ));
        }
        Ok(Self {
            inner: Arc::new(ExpectationsInner {
                ttl,
                clock,
                state: Mutex::new(ExpectationsState::new()),
            }),
        })
    }

    /// Records `adds` expected creations (and `0` expected deletions) for
    /// `controller_key`, resetting its monotonic TTL timestamp.
    pub fn expect_creations(&self, controller_key: K, adds: usize) {
        let adds_i64 = i64::try_from(adds).unwrap_or(i64::MAX);
        self.set_expectations(controller_key, adds_i64, 0);
    }

    /// Records `dels` expected deletions (and `0` expected creations) for
    /// `controller_key`, resetting its monotonic TTL timestamp.
    pub fn expect_deletions(&self, controller_key: K, dels: usize) {
        let dels_i64 = i64::try_from(dels).unwrap_or(i64::MAX);
        self.set_expectations(controller_key, 0, dels_i64);
    }

    /// Explicitly sets both `adds` and `dels` expectations for `controller_key`.
    ///
    /// Already-fulfilled entries (`adds <= 0 && dels <= 0`) are removed rather
    /// than retained, and abandoned expired entries are swept periodically so
    /// memory remains bounded over long controller lifetimes.
    pub fn set_expectations(&self, controller_key: K, adds: i64, dels: i64) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = self.inner.clock.now_monotonic();
        state.ops_since_sweep = state.ops_since_sweep.saturating_add(1);
        if state.ops_since_sweep >= EXPECTATIONS_SWEEP_INTERVAL {
            state.ops_since_sweep = 0;
            let ttl = self.inner.ttl;
            state
                .store
                .retain(|_, e| !e.fulfilled() && !e.is_expired(now, ttl));
            state.shrink_if_empty();
        }

        let entry = ControlleeExpectations {
            add: adds,
            del: dels,
            timestamp: now,
        };
        if entry.fulfilled() {
            state.store.remove(&controller_key);
            state.shrink_if_empty();
        } else {
            state.store.insert(controller_key, entry);
        }
    }

    /// Decrements expected creations for `controller_key` by `1` when an
    /// informer observes a newly created child object.
    #[inline]
    pub fn creation_observed(&self, controller_key: &K) {
        self.lower_expectations(controller_key, 1, 0);
    }

    /// Decrements expected deletions for `controller_key` by `1` when an
    /// informer observes a deleted child object.
    #[inline]
    pub fn deletion_observed(&self, controller_key: &K) {
        self.lower_expectations(controller_key, 0, 1);
    }

    /// Lowers pending expectations for `controller_key` by `(adds, dels)`.
    ///
    /// Automatically removes the entry once fulfilled (`adds <= 0 && dels <= 0`)
    /// so completed keys never accumulate unboundedly. Matches upstream
    /// `LowerExpectations`: a no-op if `controller_key` has no active entry.
    pub fn lower_expectations(&self, controller_key: &K, adds: i64, dels: i64) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let remove = if let Some(entry) = state.store.get_mut(controller_key) {
            entry.add = entry.add.saturating_sub(adds);
            entry.del = entry.del.saturating_sub(dels);
            entry.fulfilled()
        } else {
            false
        };
        if remove {
            state.store.remove(controller_key);
            state.shrink_if_empty();
        }
    }

    /// Returns `true` if `controller_key` is ready to reconcile:
    /// * no entry exists, OR
    /// * expectations are fulfilled (`adds <= 0 && dels <= 0`), OR
    /// * expectations have expired (`elapsed >= ttl` on the local monotonic clock).
    ///
    /// Automatically evicts fulfilled or expired entries so stale keys do not
    /// linger in memory.
    #[must_use]
    pub fn satisfied_expectations(&self, controller_key: &K) -> bool {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // The clock (a mutex for `RuntimeClock::Manual`) is only sampled when
        // an unfulfilled entry exists: the common no-entry reconcile path and
        // fulfilled entries never need it.
        let satisfied = match state.store.get(controller_key) {
            None => return true,
            Some(entry) => {
                entry.fulfilled()
                    || entry.is_expired(self.inner.clock.now_monotonic(), self.inner.ttl)
            }
        };
        if satisfied {
            state.store.remove(controller_key);
            state.shrink_if_empty();
        }
        satisfied
    }

    /// Inspects the current expectations snapshot for `controller_key`, if present.
    #[must_use]
    pub fn get_expectations(&self, controller_key: &K) -> Option<ExpectationSnapshot> {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state
            .store
            .get(controller_key)
            .map(|entry| ExpectationSnapshot {
                adds: entry.add,
                dels: entry.del,
                fulfilled: entry.fulfilled(),
                expired: entry.is_expired(self.inner.clock.now_monotonic(), self.inner.ttl),
            })
    }

    /// Time left before `controller_key`'s pending expectations expire,
    /// measured from the timestamp recorded when they were SET (never a
    /// fresh full TTL): `None` when nothing is pending (no entry, or already
    /// fulfilled), `Some(Duration::ZERO)` once they have expired.
    #[must_use]
    pub fn remaining_ttl(&self, controller_key: &K) -> Option<Duration> {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = state.store.get(controller_key)?;
        if entry.fulfilled() {
            return None;
        }
        let elapsed = self
            .inner
            .clock
            .now_monotonic()
            .saturating_duration_since(entry.timestamp);
        Some(self.inner.ttl.saturating_sub(elapsed))
    }

    /// Explicitly removes all fulfilled or expired expectation entries and
    /// returns the number of keys evicted.
    pub fn sweep_expired(&self) -> usize {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = self.inner.clock.now_monotonic();
        let ttl = self.inner.ttl;
        let before = state.store.len();
        state
            .store
            .retain(|_, e| !e.fulfilled() && !e.is_expired(now, ttl));
        state.shrink_if_empty();
        state.ops_since_sweep = 0;
        before.saturating_sub(state.store.len())
    }

    /// Deletes any expectations entry tracked for `controller_key` (e.g. when
    /// the owning controller object is deleted).
    pub fn delete_expectations(&self, controller_key: &K) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.store.remove(controller_key);
        state.shrink_if_empty();
    }

    /// Removes all tracked expectations (used on leader-term teardown).
    pub fn clear(&self) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.store.clear();
        state.shrink_if_empty();
        state.ops_since_sweep = 0;
    }

    /// Number of controller keys currently tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .store
            .len()
    }

    /// Returns `true` when no controller keys are tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Configured expectation expiry TTL.
    #[inline]
    #[must_use]
    pub fn ttl(&self) -> Duration {
        self.inner.ttl
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use core::time::Duration;
    use std::sync::Arc;

    use super::*;
    use crate::clock::ManualRuntimeClock;

    #[test]
    fn delete_expectations_shrinks_store_after_burst() {
        let exp = ControllerExpectations::<usize>::new();
        let burst = 1_000usize;
        for i in 0..burst {
            exp.expect_creations(i, 1);
        }
        {
            let state = exp.inner.state.lock().unwrap();
            assert!(state.store.capacity() > SHRINK_THRESHOLD);
        }

        for i in 0..burst {
            exp.delete_expectations(&i);
        }
        {
            let state = exp.inner.state.lock().unwrap();
            assert!(state.store.is_empty());
            assert!(
                state.store.capacity() <= SHRINK_THRESHOLD,
                "expectations store should shrink after delete drain, got {}",
                state.store.capacity()
            );
        }
    }

    #[test]
    fn sweep_expired_and_lower_expectations_shrink_store_after_burst() {
        let clock = ManualRuntimeClock::paused();
        let exp = ControllerExpectations::<usize>::with_ttl(
            Duration::from_secs(30),
            RuntimeClock::Manual(Arc::clone(&clock)),
        )
        .expect("expectations");

        let burst = 1_000usize;
        for i in 0..burst {
            exp.expect_creations(i, 1);
        }
        assert!(exp.inner.state.lock().unwrap().store.capacity() > SHRINK_THRESHOLD);

        clock.advance(Duration::from_secs(30));
        let evicted = exp.sweep_expired();
        assert_eq!(evicted, burst);
        {
            let state = exp.inner.state.lock().unwrap();
            assert!(state.store.is_empty());
            assert!(state.store.capacity() <= SHRINK_THRESHOLD);
        }

        // Fulfilling all entries via `lower_expectations` also shrinks the store.
        for i in 0..burst {
            exp.expect_creations(i, 1);
        }
        assert!(exp.inner.state.lock().unwrap().store.capacity() > SHRINK_THRESHOLD);
        for i in 0..burst {
            exp.creation_observed(&i);
        }
        {
            let state = exp.inner.state.lock().unwrap();
            assert!(state.store.is_empty());
            assert!(state.store.capacity() <= SHRINK_THRESHOLD);
        }
    }

    #[test]
    fn clear_shrinks_store_after_burst() {
        let exp = ControllerExpectations::<usize>::new();
        for i in 0..1_000usize {
            exp.expect_deletions(i, 2);
        }
        assert!(exp.inner.state.lock().unwrap().store.capacity() > SHRINK_THRESHOLD);

        exp.clear();
        let state = exp.inner.state.lock().unwrap();
        assert!(state.store.is_empty());
        assert!(state.store.capacity() <= SHRINK_THRESHOLD);
    }
}
