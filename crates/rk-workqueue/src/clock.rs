//! Injectable monotonic [`QueueClock`] for deterministic delaying-queue and
//! token-bucket tests without wall-clock sleeps.
//!
//! Uses static enum dispatch ([`QueueClock::Tokio`] vs [`QueueClock::Manual`])
//! so production queues hit Tokio's timer wheel directly while unit and
//! property tests advance virtual time instantaneously.

use core::fmt;
use core::time::Duration;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::oneshot;

/// Pluggable monotonic clock backend for [`crate::WorkQueue`],
/// [`crate::DelayingQueue`], and [`crate::BucketRateLimiter`].
#[derive(Clone, Default)]
pub enum QueueClock {
    /// Production Tokio monotonic clock (`tokio::time::Instant` + `sleep_until`).
    #[default]
    Tokio,
    /// Deterministic virtual clock for tests.
    Manual(Arc<ManualClock>),
}

impl fmt::Debug for QueueClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tokio => f.write_str("QueueClock::Tokio"),
            Self::Manual(_) => f.write_str("QueueClock::Manual(..)"),
        }
    }
}

/// Monotonic timestamp produced by a [`QueueClock`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum QueueInstant {
    /// Production Tokio instant.
    Tokio(tokio::time::Instant),
    /// Virtual monotonic duration since epoch `0`.
    Manual(Duration),
}

const _: () = assert!(core::mem::size_of::<QueueInstant>() <= 24);

impl QueueInstant {
    /// Returns `self + delta`, saturating monotonically to the largest
    /// representable instant on overflow (guaranteeing
    /// `self.saturating_add(d1) <= self.saturating_add(d2)` for all `d1 <= d2`
    /// up to `Duration::MAX`).
    #[must_use]
    pub fn saturating_add(self, delta: Duration) -> Self {
        match self {
            Self::Tokio(inst) => {
                let added = inst
                    .checked_add(delta)
                    .unwrap_or_else(|| max_representable_instant(inst));
                Self::Tokio(added)
            }
            Self::Manual(d) => Self::Manual(d.saturating_add(delta)),
        }
    }

    /// Elapsed monotonic duration from `earlier` to `self` (`Duration::ZERO` if
    /// `self < earlier` or backends differ).
    #[must_use]
    pub fn saturating_duration_since(self, earlier: Self) -> Duration {
        match (self, earlier) {
            (Self::Tokio(later), Self::Tokio(prev)) => later.saturating_duration_since(prev),
            (Self::Manual(later), Self::Manual(prev)) => later.saturating_sub(prev),
            _ => Duration::ZERO,
        }
    }
}

#[cold]
#[inline(never)]
fn max_representable_instant(inst: tokio::time::Instant) -> tokio::time::Instant {
    let mut lo: u64 = 0;
    let mut hi: u64 = u64::MAX;
    let mut best_secs: u64 = 0;
    let mut best = inst;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        if let Some(candidate) = inst.checked_add(Duration::from_secs(mid)) {
            best_secs = mid;
            best = candidate;
            if mid == u64::MAX {
                break;
            }
            lo = mid + 1;
        } else {
            if mid == 0 {
                break;
            }
            hi = mid - 1;
        }
    }

    let mut nlo: u32 = 0;
    let mut nhi: u32 = 999_999_999;
    while nlo <= nhi {
        let nmid = nlo + (nhi - nlo) / 2;
        if let Some(candidate) = inst.checked_add(Duration::new(best_secs, nmid)) {
            best = candidate;
            nlo = nmid + 1;
        } else {
            if nmid == 0 {
                break;
            }
            nhi = nmid - 1;
        }
    }
    best
}

/// Maximum single `tokio::time::sleep_until` step (`365d`), keeping every
/// Tokio timer registration well below Tokio's internal millisecond-rounding
/// (`+999_999 ns`) overflow ceiling and timer-wheel horizon while preserving
/// strict monotonicity of [`QueueInstant::saturating_add`] up to `Duration::MAX`.
const MAX_TOKIO_TIMER_STEP: Duration = Duration::from_secs(365 * 86_400);

async fn tokio_sleep_until_bounded(deadline: tokio::time::Instant) {
    loop {
        let now = tokio::time::Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            return;
        }
        let step = remaining.min(MAX_TOKIO_TIMER_STEP);
        if let Some(target) = now.checked_add(step) {
            tokio::time::sleep_until(target).await;
        } else {
            tokio::time::sleep(step).await;
        }
    }
}

impl QueueClock {
    /// Current monotonic instant.
    #[must_use]
    pub fn now(&self) -> QueueInstant {
        match self {
            Self::Tokio => QueueInstant::Tokio(tokio::time::Instant::now()),
            Self::Manual(clock) => QueueInstant::Manual(clock.now()),
        }
    }

    /// Returns `self.now() + delta`, saturating on overflow.
    #[must_use]
    pub fn add_now(&self, delta: Duration) -> QueueInstant {
        self.now().saturating_add(delta)
    }

    /// Elapsed monotonic duration since `earlier`.
    #[must_use]
    pub fn elapsed_since(&self, earlier: QueueInstant) -> Duration {
        self.now().saturating_duration_since(earlier)
    }

    /// Sleeps until `deadline` using the active clock backend.
    pub async fn sleep_until(&self, deadline: QueueInstant) {
        match (self, deadline) {
            (Self::Tokio, QueueInstant::Tokio(dl)) => tokio_sleep_until_bounded(dl).await,
            (Self::Manual(clock), QueueInstant::Manual(dl)) => clock.sleep_until(dl).await,
            _ => {}
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum ManualMode {
    Paused,
    Instant,
}

struct ManualClockState {
    mode: ManualMode,
    now: Duration,
    waiters: Vec<(Duration, oneshot::Sender<()>)>,
}

/// Deterministic virtual monotonic clock supporting both paused step-control
/// and instant auto-advance modes.
pub struct ManualClock {
    state: Mutex<ManualClockState>,
}

impl fmt::Debug for ManualClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (now, waiter_count) = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            (guard.now, guard.waiters.len())
        };
        f.debug_struct("ManualClock")
            .field("now", &now)
            .field("waiter_count", &waiter_count)
            .finish()
    }
}

impl ManualClock {
    /// Creates a paused virtual clock: sleepers wait until [`Self::advance`]
    /// moves virtual time to or past their deadline.
    #[must_use]
    pub fn paused() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ManualClockState {
                mode: ManualMode::Paused,
                now: Duration::ZERO,
                waiters: Vec::new(),
            }),
        })
    }

    /// Creates an auto-advancing virtual clock: sleeping immediately advances
    /// virtual time to the requested deadline and yields once.
    #[must_use]
    pub fn instant() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ManualClockState {
                mode: ManualMode::Instant,
                now: Duration::ZERO,
                waiters: Vec::new(),
            }),
        })
    }

    /// Current virtual monotonic time.
    #[must_use]
    pub fn now(&self) -> Duration {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.now
    }

    /// Number of live parked sleepers waiting for time to advance.
    #[must_use]
    pub fn pending_waiters(&self) -> usize {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.waiters.retain(|(_, tx)| !tx.is_closed());
        guard.waiters.len()
    }

    /// Advances virtual time by `delta` and wakes every sleeper whose deadline
    /// has been reached (`deadline <= now`).
    pub fn advance(&self, delta: Duration) {
        let mut ready = Vec::new();
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.now = guard.now.saturating_add(delta);
            let now = guard.now;
            let mut remaining = Vec::new();
            for (deadline, tx) in guard.waiters.drain(..) {
                if deadline <= now {
                    ready.push(tx);
                } else if !tx.is_closed() {
                    remaining.push((deadline, tx));
                }
            }
            guard.waiters = remaining;
        }
        for tx in ready {
            let _sent = tx.send(()).is_ok();
        }
    }

    async fn sleep_until(&self, deadline: Duration) {
        let maybe_rx = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.waiters.retain(|(_, tx)| !tx.is_closed());
            if deadline <= guard.now {
                return;
            }
            match guard.mode {
                ManualMode::Instant => {
                    guard.now = deadline;
                    None
                }
                ManualMode::Paused => {
                    let (tx, rx) = oneshot::channel();
                    guard.waiters.push((deadline, tx));
                    Some(rx)
                }
            }
        };
        match maybe_rx {
            Some(rx) => {
                drop(rx.await);
            }
            None => {
                tokio::task::yield_now().await;
            }
        }
    }
}
