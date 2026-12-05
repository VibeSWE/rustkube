//! Injectable dual monotonic + wall [`RuntimeClock`] for deterministic
//! expectations TTL and leader-election fencing tests.
//!
//! Leader-election expiry and write-gate step-down use **strictly** the local
//! monotonic clock ([`RuntimeClock::now_monotonic`]), while `Lease` spec
//! `acquireTime` and `renewTime` fields use [`RuntimeClock::now_wall_micro`].
//! [`ManualRuntimeClock`] decouples the two clocks so fault-injection tests can
//! inject arbitrary NTP wall-clock jumps and prove zero split-brain impact.

use core::fmt;
use core::time::Duration;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use rk_api_meta::MicroTime;
use tokio::sync::oneshot;

/// Pluggable monotonic + wall clock backend for `rk-controller-runtime`.
#[derive(Clone, Default)]
pub enum RuntimeClock {
    /// Production Tokio monotonic clock + OS wall clock (`SystemTime::now`).
    #[default]
    System,
    /// Deterministic virtual clock with independent monotonic and wall times.
    Manual(Arc<ManualRuntimeClock>),
}

impl fmt::Debug for RuntimeClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::System => f.write_str("RuntimeClock::System"),
            Self::Manual(_) => f.write_str("RuntimeClock::Manual(..)"),
        }
    }
}

/// Monotonic timestamp produced by a [`RuntimeClock`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum RuntimeInstant {
    /// Production Tokio monotonic instant.
    System(tokio::time::Instant),
    /// Deterministic virtual monotonic duration since clock start.
    Manual(Duration),
}

const _: () = assert!(core::mem::size_of::<RuntimeInstant>() <= 24);

impl RuntimeInstant {
    /// Returns `self + delta`, saturating monotonically to the largest
    /// representable instant on overflow (guaranteeing
    /// `self.saturating_add(d1) <= self.saturating_add(d2)` for all `d1 <= d2`
    /// up to `Duration::MAX`).
    #[must_use]
    pub fn saturating_add(self, delta: Duration) -> Self {
        match self {
            Self::System(inst) => {
                let added = inst
                    .checked_add(delta)
                    .unwrap_or_else(|| max_representable_instant(inst));
                Self::System(added)
            }
            Self::Manual(d) => Self::Manual(d.saturating_add(delta)),
        }
    }

    /// Elapsed monotonic duration from `earlier` to `self` (`Duration::ZERO` if
    /// `self < earlier` or backends differ).
    #[must_use]
    pub fn saturating_duration_since(self, earlier: Self) -> Duration {
        match (self, earlier) {
            (Self::System(later), Self::System(prev)) => later.saturating_duration_since(prev),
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
/// strict monotonicity of [`RuntimeInstant::saturating_add`] up to `Duration::MAX`.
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

impl RuntimeClock {
    /// Current local monotonic timestamp (immune to NTP wall-clock jumps).
    #[must_use]
    pub fn now_monotonic(&self) -> RuntimeInstant {
        match self {
            Self::System => RuntimeInstant::System(tokio::time::Instant::now()),
            Self::Manual(clock) => RuntimeInstant::Manual(clock.now_monotonic()),
        }
    }

    /// Current wall-clock timestamp formatted as `metav1.MicroTime` (truncated
    /// to microseconds for wire parity with `coordination.k8s.io/v1/Lease`).
    #[must_use]
    pub fn now_wall_micro(&self) -> MicroTime {
        match self {
            Self::System => system_time_to_micro(SystemTime::now()),
            Self::Manual(clock) => clock.now_wall_micro(),
        }
    }

    /// Sleeps for `duration` on the monotonic clock.
    pub async fn sleep(&self, duration: Duration) {
        if duration.is_zero() {
            return;
        }
        let deadline = self.now_monotonic().saturating_add(duration);
        self.sleep_until(deadline).await;
    }

    /// Sleeps until monotonic `deadline`.
    pub async fn sleep_until(&self, deadline: RuntimeInstant) {
        match (self, deadline) {
            (Self::System, RuntimeInstant::System(dl)) => tokio_sleep_until_bounded(dl).await,
            (Self::Manual(clock), RuntimeInstant::Manual(dl)) => clock.sleep_until(dl).await,
            _ => {}
        }
    }
}

fn system_time_to_micro(t: SystemTime) -> MicroTime {
    let time = rk_api_meta::Time::from_system_time(t);
    MicroTime::from(time).truncate_to_micros()
}

struct ManualRuntimeClockState {
    mono: Duration,
    wall_unix_nanos: i128,
    waiters: Vec<(Duration, oneshot::Sender<()>)>,
}

/// Deterministic virtual clock with decoupled monotonic and wall clocks.
pub struct ManualRuntimeClock {
    state: Mutex<ManualRuntimeClockState>,
}

impl fmt::Debug for ManualRuntimeClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (mono, wall_unix_nanos, waiters) = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            (guard.mono, guard.wall_unix_nanos, guard.waiters.len())
        };
        f.debug_struct("ManualRuntimeClock")
            .field("mono", &mono)
            .field("wall_unix_nanos", &wall_unix_nanos)
            .field("waiters", &waiters)
            .finish()
    }
}

impl ManualRuntimeClock {
    /// Creates a paused virtual clock starting at monotonic `0` and Unix epoch
    /// `2026-01-01T00:00:00Z` (`1_767_225_600s`).
    #[must_use]
    pub fn paused() -> Arc<Self> {
        Self::with_offsets(Duration::ZERO, 1_767_225_600)
    }

    /// Creates a paused virtual clock with explicit starting monotonic offset
    /// and wall-clock Unix seconds.
    #[must_use]
    pub fn with_offsets(mono_start: Duration, wall_unix_secs: i64) -> Arc<Self> {
        let wall_unix_nanos = i128::from(wall_unix_secs).saturating_mul(1_000_000_000);
        Arc::new(Self {
            state: Mutex::new(ManualRuntimeClockState {
                mono: mono_start,
                wall_unix_nanos,
                waiters: Vec::new(),
            }),
        })
    }

    /// Current virtual monotonic duration.
    #[must_use]
    pub fn now_monotonic(&self) -> Duration {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.mono
    }

    /// Current virtual wall clock as `metav1.MicroTime` (microsecond-truncated).
    #[must_use]
    pub fn now_wall_micro(&self) -> MicroTime {
        let wall_ns = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.wall_unix_nanos
        };
        let secs = i64::try_from(wall_ns.div_euclid(1_000_000_000)).unwrap_or(0);
        let nanos = i64::try_from(wall_ns.rem_euclid(1_000_000_000)).unwrap_or(0);
        MicroTime::from_unix(secs, nanos).truncate_to_micros()
    }

    /// Current virtual wall clock as [`SystemTime`] (best-effort).
    #[must_use]
    pub fn now_wall_system(&self) -> SystemTime {
        let micro = self.now_wall_micro();
        rk_api_meta::Time::from(micro)
            .to_system_time()
            .unwrap_or(UNIX_EPOCH)
    }

    /// Advances BOTH the monotonic clock and wall clock by `delta`, waking all
    /// sleepers whose monotonic deadline has been reached.
    pub fn advance(&self, delta: Duration) {
        let mut ready = Vec::new();
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.mono = guard.mono.saturating_add(delta);
            let delta_ns = i128::try_from(delta.as_nanos()).unwrap_or(i128::MAX);
            guard.wall_unix_nanos = guard.wall_unix_nanos.saturating_add(delta_ns);
            let now = guard.mono;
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

    /// Injects an NTP wall-clock step (`delta_secs` may be positive or negative)
    /// WITHOUT changing the local monotonic clock.
    pub fn jump_wall_secs(&self, delta_secs: i64) {
        let delta_ns = i128::from(delta_secs).saturating_mul(1_000_000_000);
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.wall_unix_nanos = guard.wall_unix_nanos.saturating_add(delta_ns);
    }

    /// Number of currently parked live sleepers.
    #[must_use]
    pub fn pending_waiters(&self) -> usize {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.waiters.retain(|(_, tx)| !tx.is_closed());
        guard.waiters.len()
    }

    async fn sleep_until(&self, deadline: Duration) {
        let maybe_rx = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.waiters.retain(|(_, tx)| !tx.is_closed());
            if deadline <= guard.mono {
                return;
            }
            let (tx, rx) = oneshot::channel();
            guard.waiters.push((deadline, tx));
            Some(rx)
        };
        if let Some(rx) = maybe_rx {
            drop(rx.await);
        }
    }
}
