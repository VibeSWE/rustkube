//! Static-enum composable [`RateLimiter<K>`] matching upstream
//! `k8s.io/client-go/util/workqueue/default_rate_limiters.go`.
//!
//! Uses static enum dispatch (zero per-item `&dyn Trait` vtable calls) with
//! injectable [`QueueClock`] for deterministic token-bucket testing.

use core::fmt;
use core::hash::Hash;
use core::time::Duration;
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use crate::clock::{QueueClock, QueueInstant};
use crate::error::WorkqueueError;

/// Upstream `DefaultTypedControllerRateLimiter` exponential base delay (`5ms`).
pub const DEFAULT_EXP_BASE_DELAY: Duration = Duration::from_millis(5);
/// Upstream `DefaultTypedControllerRateLimiter` exponential max delay (`1000s`).
pub const DEFAULT_EXP_MAX_DELAY: Duration = Duration::from_secs(1_000);
/// Upstream `DefaultTypedControllerRateLimiter` overall token-bucket QPS (`10.0`).
pub const DEFAULT_BUCKET_QPS: f64 = 10.0;
/// Upstream `DefaultTypedControllerRateLimiter` overall token-bucket burst (`100`).
pub const DEFAULT_BUCKET_BURST: u32 = 100;
/// Maximum wait duration returned by [`BucketRateLimiter::when`] (`365d`),
/// preventing tiny positive QPS values from overflowing monotonic `Instant` math.
pub const MAX_BUCKET_WAIT: Duration = Duration::from_secs(365 * 86_400);

const SHRINK_THRESHOLD: usize = 256;
const SHRINK_TARGET: usize = 64;

#[inline]
fn shrink_failures_if_empty<K: Eq + Hash>(failures: &mut HashMap<K, u32>) {
    if failures.is_empty() && failures.capacity() > SHRINK_THRESHOLD {
        failures.shrink_to(SHRINK_TARGET);
    }
}

/// Per-item exponential failure backoff limiter (`base_delay * 2^failures`,
/// clamped to `max_delay`).
pub struct ItemExponentialFailureRateLimiter<K> {
    base_delay: Duration,
    max_delay: Duration,
    failures: Mutex<HashMap<K, u32>>,
}

impl<K> fmt::Debug for ItemExponentialFailureRateLimiter<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tracked = self
            .failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("ItemExponentialFailureRateLimiter")
            .field("base_delay", &self.base_delay)
            .field("max_delay", &self.max_delay)
            .field("tracked_items", &tracked)
            .finish()
    }
}

impl<K: Eq + Hash + Clone> ItemExponentialFailureRateLimiter<K> {
    /// Creates an exponential backoff limiter (`base_delay` ..= `max_delay`).
    pub fn new(base_delay: Duration, max_delay: Duration) -> Result<Self, WorkqueueError> {
        if max_delay < base_delay {
            return Err(WorkqueueError::invalid_config(
                "exponential rate limiter max_delay must be >= base_delay",
            ));
        }
        Ok(Self {
            base_delay,
            max_delay,
            failures: Mutex::new(HashMap::new()),
        })
    }

    /// Computes the next failure delay for `item` and increments its failure count.
    #[must_use]
    pub fn when(&self, item: &K) -> Duration {
        let exp = {
            let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
            bump_failures(&mut failures, item).unwrap_or(0)
        };
        compute_exponential_delay(self.base_delay, self.max_delay, exp)
    }

    /// Clears failure history for `item`.
    pub fn forget(&self, item: &K) {
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        failures.remove(item);
        shrink_failures_if_empty(&mut failures);
    }

    /// Number of consecutive requeues recorded for `item` since the last [`Self::forget`].
    #[must_use]
    pub fn num_requeues(&self, item: &K) -> usize {
        let failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        usize::try_from(failures.get(item).copied().unwrap_or(0)).unwrap_or(usize::MAX)
    }

    /// Creates a fresh limiter with the same `base_delay`/`max_delay` and empty failure state.
    #[must_use]
    pub fn clone_fresh(&self) -> Self {
        Self {
            base_delay: self.base_delay,
            max_delay: self.max_delay,
            failures: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn peek_is_zero(&self) -> bool {
        self.base_delay.is_zero() || self.max_delay.is_zero()
    }

    pub(crate) fn try_when_zero(&self, item: &K) -> Option<Option<u32>> {
        if !self.peek_is_zero() {
            return None;
        }
        Some(self.record_one_with_prev(item))
    }

    pub(crate) fn record_one_with_prev(&self, item: &K) -> Option<u32> {
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        bump_failures(&mut failures, item)
    }

    pub(crate) fn rollback(&self, item: &K, prev: Option<u32>) {
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        match prev {
            Some(v) => {
                failures.insert(item.clone(), v);
            }
            None => {
                failures.remove(item);
                shrink_failures_if_empty(&mut failures);
            }
        }
    }
}

/// Increments `item`'s failure count (an untracked item starts at `1`),
/// saturating at `u32::MAX`, and returns the previous count (`None` when
/// untracked).
///
/// Looks the key up first so `item` is copied only on its first failure, not
/// on every retry (`entry(item.clone())` copied it every call).
fn bump_failures<K: Eq + Hash + Clone>(failures: &mut HashMap<K, u32>, item: &K) -> Option<u32> {
    if let Some(count) = failures.get_mut(item) {
        let prev = *count;
        *count = prev.saturating_add(1);
        return Some(prev);
    }
    failures.insert(item.clone(), 1);
    None
}

fn compute_exponential_delay(base_delay: Duration, max_delay: Duration, exp: u32) -> Duration {
    if base_delay.is_zero() || max_delay.is_zero() {
        return Duration::ZERO;
    }
    let base_nanos = base_delay.as_nanos();
    let max_nanos = max_delay.as_nanos();
    if exp >= 64 {
        return max_delay;
    }
    let factor = 1u128 << exp;
    let scaled = base_nanos.saturating_mul(factor).min(max_nanos);
    duration_from_nanos_sat(scaled)
}

fn duration_from_nanos_sat(nanos: u128) -> Duration {
    let secs = nanos / 1_000_000_000;
    let sub_nanos = u32::try_from(nanos % 1_000_000_000).unwrap_or(0);
    match u64::try_from(secs) {
        Ok(s) => Duration::new(s, sub_nanos),
        Err(_) => Duration::MAX,
    }
}

struct BucketState {
    tokens: f64,
    last: QueueInstant,
}

/// Overall token-bucket rate limiter matching Go's `golang.org/x/time/rate.Limiter`
/// `Reserve().Delay()` semantics with an injectable [`QueueClock`].
pub struct BucketRateLimiter {
    qps: f64,
    burst: f64,
    clock: QueueClock,
    state: Mutex<BucketState>,
}

impl fmt::Debug for BucketRateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BucketRateLimiter")
            .field("qps", &self.qps)
            .field("burst", &self.burst)
            .field("clock", &self.clock)
            .finish()
    }
}

impl BucketRateLimiter {
    /// Creates a token-bucket limiter with refill rate `qps` tokens/sec and
    /// capacity `burst` using [`QueueClock::Tokio`].
    pub fn new(qps: f64, burst: u32) -> Result<Self, WorkqueueError> {
        Self::with_clock(qps, burst, QueueClock::Tokio)
    }

    /// Creates a token-bucket limiter with an explicit [`QueueClock`].
    pub fn with_clock(qps: f64, burst: u32, clock: QueueClock) -> Result<Self, WorkqueueError> {
        if !qps.is_finite() || qps <= 0.0 {
            return Err(WorkqueueError::invalid_config(
                "bucket rate limiter qps must be finite and > 0",
            ));
        }
        if burst == 0 {
            return Err(WorkqueueError::invalid_config(
                "bucket rate limiter burst must be >= 1",
            ));
        }
        let burst_f = f64::from(burst);
        let now = clock.now();
        Ok(Self {
            qps,
            burst: burst_f,
            clock,
            state: Mutex::new(BucketState {
                tokens: burst_f,
                last: now,
            }),
        })
    }

    fn delay_for_remaining(&self, remaining: f64) -> Duration {
        if remaining >= 0.0 {
            Duration::ZERO
        } else {
            let wait_secs = (-remaining) / self.qps;
            if !wait_secs.is_finite() || wait_secs >= MAX_BUCKET_WAIT.as_secs_f64() {
                MAX_BUCKET_WAIT
            } else {
                Duration::try_from_secs_f64(wait_secs).unwrap_or(MAX_BUCKET_WAIT)
            }
        }
    }

    /// Reserves one token and returns the delay until that token is available.
    ///
    /// Samples the monotonic clock while holding the bucket lock so concurrent
    /// callers can never move `last` backwards or double-refill, and clamps
    /// extreme waits to [`MAX_BUCKET_WAIT`] so tiny positive QPS values cannot
    /// overflow `Instant + Duration`.
    #[must_use]
    pub fn when(&self) -> Duration {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.now();
        let elapsed_secs = now.saturating_duration_since(state.last).as_secs_f64();
        let refilled = (state.tokens + elapsed_secs * self.qps).min(self.burst);
        if now > state.last {
            state.last = now;
        }
        let remaining = refilled - 1.0;
        state.tokens = remaining;

        self.delay_for_remaining(remaining)
    }

    /// Creates a fresh token bucket with the same `qps`, `burst`, and `clock`,
    /// initialized to a full burst at the current clock reading.
    #[must_use]
    pub fn clone_fresh(&self) -> Self {
        let now = self.clock.now();
        Self {
            qps: self.qps,
            burst: self.burst,
            clock: self.clock.clone(),
            state: Mutex::new(BucketState {
                tokens: self.burst,
                last: now,
            }),
        }
    }

    pub(crate) fn peek_is_zero(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.now();
        let elapsed_secs = now.saturating_duration_since(state.last).as_secs_f64();
        let refilled = (state.tokens + elapsed_secs * self.qps).min(self.burst);
        self.delay_for_remaining(refilled - 1.0).is_zero()
    }

    /// Consumes a token and returns `true` iff the effective wait computed by
    /// [`Self::when`] is `Duration::ZERO`. Leaves token balance untouched and
    /// returns `false` when a non-zero wait would be required.
    pub(crate) fn try_when_zero(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.now();
        let elapsed_secs = now.saturating_duration_since(state.last).as_secs_f64();
        let refilled = (state.tokens + elapsed_secs * self.qps).min(self.burst);
        if now > state.last {
            state.last = now;
            state.tokens = refilled;
        }
        let remaining = refilled - 1.0;
        if self.delay_for_remaining(remaining).is_zero() {
            state.tokens = remaining;
            true
        } else {
            false
        }
    }

    pub(crate) fn rollback_one(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.tokens = (state.tokens + 1.0).min(self.burst);
    }
}

/// Per-item fast/slow limiter: retries at `fast_delay` for the first
/// `max_fast_attempts` attempts, then switches to `slow_delay`.
pub struct ItemFastSlowRateLimiter<K> {
    fast_delay: Duration,
    slow_delay: Duration,
    max_fast_attempts: u32,
    failures: Mutex<HashMap<K, u32>>,
}

impl<K> fmt::Debug for ItemFastSlowRateLimiter<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tracked = self
            .failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("ItemFastSlowRateLimiter")
            .field("fast_delay", &self.fast_delay)
            .field("slow_delay", &self.slow_delay)
            .field("max_fast_attempts", &self.max_fast_attempts)
            .field("tracked_items", &tracked)
            .finish()
    }
}

impl<K: Eq + Hash + Clone> ItemFastSlowRateLimiter<K> {
    /// Creates a fast/slow per-item rate limiter.
    #[must_use]
    pub fn new(fast_delay: Duration, slow_delay: Duration, max_fast_attempts: u32) -> Self {
        Self {
            fast_delay,
            slow_delay,
            max_fast_attempts,
            failures: Mutex::new(HashMap::new()),
        }
    }

    /// Computes the next failure delay for `item` and increments its attempt count.
    #[must_use]
    pub fn when(&self, item: &K) -> Duration {
        let count = {
            let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
            bump_failures(&mut failures, item)
                .unwrap_or(0)
                .saturating_add(1)
        };
        if count <= self.max_fast_attempts {
            self.fast_delay
        } else {
            self.slow_delay
        }
    }

    /// Clears failure history for `item`.
    pub fn forget(&self, item: &K) {
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        failures.remove(item);
        shrink_failures_if_empty(&mut failures);
    }

    /// Number of consecutive requeues recorded for `item`.
    #[must_use]
    pub fn num_requeues(&self, item: &K) -> usize {
        let failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        usize::try_from(failures.get(item).copied().unwrap_or(0)).unwrap_or(usize::MAX)
    }

    /// Creates a fresh fast/slow limiter with identical parameters and empty state.
    #[must_use]
    pub fn clone_fresh(&self) -> Self {
        Self::new(self.fast_delay, self.slow_delay, self.max_fast_attempts)
    }

    pub(crate) fn peek_is_zero(&self, item: &K) -> bool {
        let failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        let next = failures.get(item).copied().unwrap_or(0).saturating_add(1);
        if next <= self.max_fast_attempts {
            self.fast_delay.is_zero()
        } else {
            self.slow_delay.is_zero()
        }
    }

    pub(crate) fn try_when_zero(&self, item: &K) -> Option<Option<u32>> {
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        let prev = failures.get(item).copied();
        let next = prev.unwrap_or(0).saturating_add(1);
        let delay = if next <= self.max_fast_attempts {
            self.fast_delay
        } else {
            self.slow_delay
        };
        if !delay.is_zero() {
            return None;
        }
        // Same lock, so this stores `next` and returns `prev` exactly as
        // `insert(item.clone(), next)` did, copying the key only if untracked.
        Some(bump_failures(&mut failures, item))
    }

    pub(crate) fn record_one_with_prev(&self, item: &K) -> Option<u32> {
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        bump_failures(&mut failures, item)
    }

    pub(crate) fn rollback(&self, item: &K, prev: Option<u32>) {
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        match prev {
            Some(v) => {
                failures.insert(item.clone(), v);
            }
            None => {
                failures.remove(item);
                shrink_failures_if_empty(&mut failures);
            }
        }
    }
}

/// Composite rate limiter that evaluates every child limiter and returns the
/// maximum delay, serializing composite admission, rollback, [`Self::forget`],
/// and [`Self::num_requeues`] so concurrent `forget` calls can never interleave
/// with multi-child rollback and resurrect forgotten failure history.
pub struct MaxOfRateLimiter<K> {
    limiters: Vec<RateLimiter<K>>,
    gate: Mutex<()>,
}

impl<K> fmt::Debug for MaxOfRateLimiter<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MaxOfRateLimiter")
            .field("limiters", &self.limiters)
            .finish()
    }
}

impl<K: Eq + Hash + Clone> MaxOfRateLimiter<K> {
    /// Creates a composite `MaxOf` limiter over `limiters`.
    #[must_use]
    pub fn new(limiters: Vec<RateLimiter<K>>) -> Self {
        Self {
            limiters,
            gate: Mutex::new(()),
        }
    }

    /// Evaluates every child limiter under the composite lock and returns the maximum delay.
    #[must_use]
    pub fn when(&self, item: &K) -> Duration {
        let _guard = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        let mut best = Duration::ZERO;
        for lim in &self.limiters {
            let delay = lim.when(item);
            if delay > best {
                best = delay;
            }
        }
        best
    }

    /// Clears failure history for `item` across all child limiters atomically.
    pub fn forget(&self, item: &K) {
        let _guard = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        for lim in &self.limiters {
            lim.forget(item);
        }
    }

    /// Returns the maximum consecutive requeue count tracked for `item` across children.
    #[must_use]
    pub fn num_requeues(&self, item: &K) -> usize {
        let _guard = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        let mut best = 0usize;
        for lim in &self.limiters {
            let n = lim.num_requeues(item);
            if n > best {
                best = n;
            }
        }
        best
    }

    /// Creates a fresh composite limiter preserving child configurations with reset state.
    #[must_use]
    pub fn clone_fresh(&self) -> Self {
        let _guard = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        Self::new(self.limiters.iter().map(RateLimiter::clone_fresh).collect())
    }

    pub(crate) fn peek_is_zero(&self, item: &K) -> bool {
        let _guard = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        self.limiters.iter().all(|l| l.peek_is_zero(item))
    }

    fn try_when_zero_with_undo<'a>(&'a self, item: &K, undo: &mut Vec<LimiterUndo<'a, K>>) -> bool {
        let _guard = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.limiters.iter().all(|l| l.peek_is_zero(item)) {
            return false;
        }
        let saved = undo.len();
        for lim in &self.limiters {
            if !lim.try_when_zero_with_undo(item, undo) {
                while undo.len() > saved {
                    if let Some(entry) = undo.pop() {
                        entry.apply(item);
                    }
                }
                return false;
            }
        }
        true
    }

    fn commit_any_with_undo<'a>(&'a self, item: &K, undo: &mut Vec<LimiterUndo<'a, K>>) {
        let _guard = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        for lim in &self.limiters {
            lim.commit_any_with_undo(item, undo);
        }
    }
}

/// Composable static-enum rate limiter matching `client-go`'s
/// `TypedRateLimiter[T]`.
pub enum RateLimiter<K> {
    /// Per-item exponential backoff (`base_delay * 2^failures`).
    Exponential(ItemExponentialFailureRateLimiter<K>),
    /// Overall token bucket (`qps`, `burst`).
    Bucket(BucketRateLimiter),
    /// Per-item fast/slow limiter.
    FastSlow(ItemFastSlowRateLimiter<K>),
    /// Evaluates every child limiter and returns the maximum delay.
    MaxOf(MaxOfRateLimiter<K>),
    /// Caps an inner limiter's returned delay at `max_delay`.
    WithMaxWait {
        /// Underlying rate limiter.
        inner: Box<RateLimiter<K>>,
        /// Upper bound on returned delay.
        max_delay: Duration,
    },
}

impl<K> fmt::Debug for RateLimiter<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exponential(lim) => f.debug_tuple("Exponential").field(lim).finish(),
            Self::Bucket(lim) => f.debug_tuple("Bucket").field(lim).finish(),
            Self::FastSlow(lim) => f.debug_tuple("FastSlow").field(lim).finish(),
            Self::MaxOf(lims) => f.debug_tuple("MaxOf").field(lims).finish(),
            Self::WithMaxWait { inner, max_delay } => f
                .debug_struct("WithMaxWait")
                .field("inner", inner)
                .field("max_delay", max_delay)
                .finish(),
        }
    }
}

impl<K: Eq + Hash + Clone> RateLimiter<K> {
    /// Upstream `DefaultTypedControllerRateLimiter`:
    /// `MaxOf(Exponential(5ms..1000s), Bucket(10 qps, burst 100))` on [`QueueClock::Tokio`].
    #[must_use]
    pub fn default_controller() -> Self {
        Self::default_controller_with_clock(QueueClock::Tokio)
    }

    /// Upstream `DefaultTypedControllerRateLimiter` with an injectable [`QueueClock`].
    #[must_use]
    pub fn default_controller_with_clock(clock: QueueClock) -> Self {
        let exp = ItemExponentialFailureRateLimiter {
            base_delay: DEFAULT_EXP_BASE_DELAY,
            max_delay: DEFAULT_EXP_MAX_DELAY,
            failures: Mutex::new(HashMap::new()),
        };
        let now = clock.now();
        let bucket = BucketRateLimiter {
            qps: DEFAULT_BUCKET_QPS,
            burst: f64::from(DEFAULT_BUCKET_BURST),
            clock,
            state: Mutex::new(BucketState {
                tokens: f64::from(DEFAULT_BUCKET_BURST),
                last: now,
            }),
        };
        Self::MaxOf(MaxOfRateLimiter::new(vec![
            Self::Exponential(exp),
            Self::Bucket(bucket),
        ]))
    }

    /// Constructs an [`Self::Exponential`] limiter.
    pub fn exponential(base_delay: Duration, max_delay: Duration) -> Result<Self, WorkqueueError> {
        Ok(Self::Exponential(ItemExponentialFailureRateLimiter::new(
            base_delay, max_delay,
        )?))
    }

    /// Constructs a [`Self::Bucket`] limiter on [`QueueClock::Tokio`].
    pub fn bucket(qps: f64, burst: u32) -> Result<Self, WorkqueueError> {
        Ok(Self::Bucket(BucketRateLimiter::new(qps, burst)?))
    }

    /// Constructs a [`Self::Bucket`] limiter with an explicit [`QueueClock`].
    pub fn bucket_with_clock(
        qps: f64,
        burst: u32,
        clock: QueueClock,
    ) -> Result<Self, WorkqueueError> {
        Ok(Self::Bucket(BucketRateLimiter::with_clock(
            qps, burst, clock,
        )?))
    }

    /// Constructs an [`Self::FastSlow`] limiter.
    #[must_use]
    pub fn fast_slow(fast_delay: Duration, slow_delay: Duration, max_fast_attempts: u32) -> Self {
        Self::FastSlow(ItemFastSlowRateLimiter::new(
            fast_delay,
            slow_delay,
            max_fast_attempts,
        ))
    }

    /// Constructs a [`Self::MaxOf`] composite limiter.
    #[must_use]
    pub fn max_of(limiters: Vec<Self>) -> Self {
        Self::MaxOf(MaxOfRateLimiter::new(limiters))
    }

    /// Wraps `self` in [`Self::WithMaxWait`] capping returned delays at `max_delay`.
    #[must_use]
    pub fn with_max_wait(self, max_delay: Duration) -> Self {
        Self::WithMaxWait {
            inner: Box::new(self),
            max_delay,
        }
    }

    /// Returns how long `item` should wait before being re-enqueued.
    #[must_use]
    pub fn when(&self, item: &K) -> Duration {
        match self {
            Self::Exponential(lim) => lim.when(item),
            Self::Bucket(lim) => lim.when(),
            Self::FastSlow(lim) => lim.when(item),
            Self::MaxOf(lim) => lim.when(item),
            Self::WithMaxWait { inner, max_delay } => inner.when(item).min(*max_delay),
        }
    }

    /// Clears retry state for `item` across all child limiters.
    pub fn forget(&self, item: &K) {
        match self {
            Self::Exponential(lim) => lim.forget(item),
            Self::Bucket(_) => {}
            Self::FastSlow(lim) => lim.forget(item),
            Self::MaxOf(lim) => lim.forget(item),
            Self::WithMaxWait { inner, .. } => inner.forget(item),
        }
    }

    /// Returns the number of consecutive requeues tracked for `item`.
    #[must_use]
    pub fn num_requeues(&self, item: &K) -> usize {
        match self {
            Self::Exponential(lim) => lim.num_requeues(item),
            Self::Bucket(_) => 0,
            Self::FastSlow(lim) => lim.num_requeues(item),
            Self::MaxOf(lim) => lim.num_requeues(item),
            Self::WithMaxWait { inner, .. } => inner.num_requeues(item),
        }
    }

    /// Creates a fresh [`RateLimiter`] preserving configuration with reset state.
    #[must_use]
    pub fn clone_fresh(&self) -> Self {
        match self {
            Self::Exponential(lim) => Self::Exponential(lim.clone_fresh()),
            Self::Bucket(lim) => Self::Bucket(lim.clone_fresh()),
            Self::FastSlow(lim) => Self::FastSlow(lim.clone_fresh()),
            Self::MaxOf(lim) => Self::MaxOf(lim.clone_fresh()),
            Self::WithMaxWait { inner, max_delay } => Self::WithMaxWait {
                inner: Box::new(inner.clone_fresh()),
                max_delay: *max_delay,
            },
        }
    }

    /// Commits a rate-limit check and returns `true` ONLY if the effective delay
    /// for `item` is `Duration::ZERO`. If the delay would be non-zero, rolls back
    /// any child state so rejected enqueues never inflate failure counters or
    /// leak bucket tokens.
    pub(crate) fn try_when_zero(&self, item: &K) -> bool {
        let mut undo = Vec::new();
        if self.try_when_zero_with_undo(item, &mut undo) {
            true
        } else {
            rollback_all(item, &mut undo);
            false
        }
    }

    fn peek_is_zero(&self, item: &K) -> bool {
        match self {
            Self::Exponential(lim) => lim.peek_is_zero(),
            Self::Bucket(lim) => lim.peek_is_zero(),
            Self::FastSlow(lim) => lim.peek_is_zero(item),
            Self::MaxOf(lim) => lim.peek_is_zero(item),
            Self::WithMaxWait { inner, max_delay } => {
                max_delay.is_zero() || inner.peek_is_zero(item)
            }
        }
    }

    fn try_when_zero_with_undo<'a>(&'a self, item: &K, undo: &mut Vec<LimiterUndo<'a, K>>) -> bool {
        match self {
            Self::Exponential(lim) => {
                if let Some(prev) = lim.try_when_zero(item) {
                    undo.push(LimiterUndo::Exponential(lim, prev));
                    true
                } else {
                    false
                }
            }
            Self::Bucket(lim) => {
                if lim.try_when_zero() {
                    undo.push(LimiterUndo::Bucket(lim));
                    true
                } else {
                    false
                }
            }
            Self::FastSlow(lim) => {
                if let Some(prev) = lim.try_when_zero(item) {
                    undo.push(LimiterUndo::FastSlow(lim, prev));
                    true
                } else {
                    false
                }
            }
            Self::MaxOf(lim) => lim.try_when_zero_with_undo(item, undo),
            Self::WithMaxWait { inner, max_delay } => {
                if max_delay.is_zero() {
                    inner.commit_any_with_undo(item, undo);
                    true
                } else {
                    inner.try_when_zero_with_undo(item, undo)
                }
            }
        }
    }

    fn commit_any_with_undo<'a>(&'a self, item: &K, undo: &mut Vec<LimiterUndo<'a, K>>) {
        match self {
            Self::Exponential(lim) => {
                let prev = lim.record_one_with_prev(item);
                undo.push(LimiterUndo::Exponential(lim, prev));
            }
            Self::Bucket(lim) => {
                let _delay = lim.when();
                undo.push(LimiterUndo::Bucket(lim));
            }
            Self::FastSlow(lim) => {
                let prev = lim.record_one_with_prev(item);
                undo.push(LimiterUndo::FastSlow(lim, prev));
            }
            Self::MaxOf(lim) => lim.commit_any_with_undo(item, undo),
            Self::WithMaxWait { inner, .. } => {
                inner.commit_any_with_undo(item, undo);
            }
        }
    }
}

enum LimiterUndo<'a, K> {
    Exponential(&'a ItemExponentialFailureRateLimiter<K>, Option<u32>),
    Bucket(&'a BucketRateLimiter),
    FastSlow(&'a ItemFastSlowRateLimiter<K>, Option<u32>),
}

impl<K: Eq + Hash + Clone> LimiterUndo<'_, K> {
    fn apply(self, item: &K) {
        match self {
            Self::Exponential(lim, prev) => lim.rollback(item, prev),
            Self::Bucket(lim) => lim.rollback_one(),
            Self::FastSlow(lim, prev) => lim.rollback(item, prev),
        }
    }
}

fn rollback_all<K: Eq + Hash + Clone>(item: &K, undo: &mut Vec<LimiterUndo<'_, K>>) {
    while let Some(entry) = undo.pop() {
        entry.apply(item);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use core::time::Duration;

    use super::*;

    #[test]
    fn exponential_limiter_forget_shrinks_after_burst() {
        let lim = ItemExponentialFailureRateLimiter::<usize>::new(
            Duration::from_millis(5),
            Duration::from_secs(10),
        )
        .expect("limiter");
        let burst = 1_000usize;
        for i in 0..burst {
            assert_eq!(lim.when(&i), Duration::from_millis(5));
        }
        {
            let failures = lim.failures.lock().unwrap();
            assert!(failures.capacity() > SHRINK_THRESHOLD);
        }

        for i in 0..burst {
            lim.forget(&i);
        }
        {
            let failures = lim.failures.lock().unwrap();
            assert!(failures.is_empty());
            assert!(
                failures.capacity() <= SHRINK_THRESHOLD,
                "exponential failures map should shrink after draining, got {}",
                failures.capacity()
            );
        }

        assert_eq!(lim.when(&1), Duration::from_millis(5));
        assert_eq!(lim.when(&1), Duration::from_millis(10));
    }

    #[test]
    fn fast_slow_limiter_forget_shrinks_after_burst() {
        let lim = ItemFastSlowRateLimiter::<usize>::new(
            Duration::from_millis(5),
            Duration::from_secs(1),
            2,
        );
        let burst = 1_000usize;
        for i in 0..burst {
            assert_eq!(lim.when(&i), Duration::from_millis(5));
        }
        {
            let failures = lim.failures.lock().unwrap();
            assert!(failures.capacity() > SHRINK_THRESHOLD);
        }

        for i in 0..burst {
            lim.forget(&i);
        }
        {
            let failures = lim.failures.lock().unwrap();
            assert!(failures.is_empty());
            assert!(
                failures.capacity() <= SHRINK_THRESHOLD,
                "fast/slow failures map should shrink after draining, got {}",
                failures.capacity()
            );
        }

        assert_eq!(lim.when(&1), Duration::from_millis(5));
        assert_eq!(lim.when(&1), Duration::from_millis(5));
        assert_eq!(lim.when(&1), Duration::from_secs(1));
    }

    #[test]
    fn steady_state_below_threshold_does_not_shrink() {
        let lim = ItemExponentialFailureRateLimiter::<usize>::new(
            Duration::from_millis(5),
            Duration::from_secs(10),
        )
        .expect("limiter");
        for i in 0..120usize {
            assert_eq!(lim.when(&i), Duration::from_millis(5));
        }
        let cap_before = lim.failures.lock().unwrap().capacity();
        assert!(cap_before > SHRINK_TARGET && cap_before <= SHRINK_THRESHOLD);

        for i in 0..120usize {
            lim.forget(&i);
        }
        let mut failures = lim.failures.lock().unwrap();
        assert!(failures.is_empty());
        // `HashMap::clear()` is a no-op when `is_empty()`, leaving SwissTable
        // tombstones from earlier `remove()` calls subtracted from `capacity()`.
        // Inserting one entry (no reallocation: `growth_left >= 104`) before
        // `clear()` resets all control bytes in place so `capacity()` reflects
        // the underlying bucket allocation deterministically across hash seeds.
        failures.insert(0, 1);
        failures.clear();
        assert_eq!(failures.capacity(), cap_before);
    }
}
