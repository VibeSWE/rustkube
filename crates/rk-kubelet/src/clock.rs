//! Injectable wall clock. Monotonic waits always use `tokio::time`, so tests
//! drive the whole kubelet deterministically with a paused Tokio clock; the
//! wall clock used for API timestamps (`renewTime`, `startedAt`, conditions)
//! is this trait so it can follow the same virtual time.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

/// Wall-clock source for API timestamps.
pub trait Clock: Send + Sync + 'static {
    /// Current wall-clock time.
    fn now(&self) -> SystemTime;
}

/// Production clock (`SystemTime::now()`).
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// Wall clock that follows `tokio::time` (virtual under `tokio::time::pause`):
/// `base_wall + (tokio::Instant::now() - base_instant)`.
#[derive(Clone, Copy, Debug)]
pub struct TokioClock {
    base_wall: SystemTime,
    base: tokio::time::Instant,
}

impl TokioClock {
    /// Anchors the clock at `base_wall` *now*.
    #[must_use]
    pub fn new(base_wall: SystemTime) -> Self {
        Self {
            base_wall,
            base: tokio::time::Instant::now(),
        }
    }
}

impl Clock for TokioClock {
    fn now(&self) -> SystemTime {
        self.base_wall + tokio::time::Instant::now().saturating_duration_since(self.base)
    }
}

/// Fully manual wall clock (advanced explicitly by tests).
#[derive(Clone, Debug)]
pub struct ManualClock(Arc<Mutex<SystemTime>>);

impl ManualClock {
    /// Starts at `t`.
    #[must_use]
    pub fn new(t: SystemTime) -> Self {
        Self(Arc::new(Mutex::new(t)))
    }

    /// Advances by `d`.
    pub fn advance(&self, d: Duration) {
        let mut g = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *g += d;
    }

    /// Sets the time.
    pub fn set(&self, t: SystemTime) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = t;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl core::fmt::Debug for dyn Clock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Clock")
    }
}

/// Shared clock handle.
pub type SharedClock = Arc<dyn Clock>;
