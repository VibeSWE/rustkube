//! `SimClock`: deterministic monotonic + wall clock with injectable NTP skew/jumps.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use rk_store_api::Clock;

/// Nanoseconds per logical scheduler tick used by the harness conventions.
pub const TICK_NS: u64 = 1_000_000;

#[derive(Debug)]
struct ClockState {
    mono_ns: AtomicU64,
    /// wall = mono + offset (signed, may move backwards on an NTP step).
    wall_offset_ns: AtomicI64,
    /// Drift in parts per million applied to wall time on every advance.
    drift_ppm: AtomicI64,
}

/// Shared simulated clock handle (clones observe the same time).
#[derive(Clone, Debug)]
pub struct SimClock {
    state: Arc<ClockState>,
}

impl SimClock {
    /// New clock: monotonic time `mono_start_ns`, wall time `wall_start_ns`.
    pub fn new(mono_start_ns: u64, wall_start_ns: u64) -> Self {
        SimClock {
            state: Arc::new(ClockState {
                mono_ns: AtomicU64::new(mono_start_ns),
                wall_offset_ns: AtomicI64::new(
                    wall_start_ns
                        .cast_signed()
                        .wrapping_sub(mono_start_ns.cast_signed()),
                ),
                drift_ppm: AtomicI64::new(0),
            }),
        }
    }

    /// Advance monotonic (and wall, plus drift) time by `ns`.
    pub fn advance(&self, ns: u64) {
        self.state.mono_ns.fetch_add(ns, Ordering::SeqCst);
        let drift = self.state.drift_ppm.load(Ordering::SeqCst);
        if drift != 0 {
            let raw = i128::from(ns) * i128::from(drift) / 1_000_000;
            let extra = i64::try_from(raw).unwrap_or(if raw < 0 { i64::MIN } else { i64::MAX });
            self.state.wall_offset_ns.fetch_add(extra, Ordering::SeqCst);
        }
    }

    /// Advance by `ticks` logical ticks ([`TICK_NS`] each).
    pub fn advance_ticks(&self, ticks: u64) {
        self.advance(ticks * TICK_NS);
    }

    /// NTP step: move wall time by `delta_ns` (may be negative). Monotonic time is untouched.
    pub fn jump_wall(&self, delta_ns: i64) {
        self.state
            .wall_offset_ns
            .fetch_add(delta_ns, Ordering::SeqCst);
    }

    /// Set wall-clock frequency error (slew/skew) in ppm.
    pub fn set_drift_ppm(&self, ppm: i64) {
        self.state.drift_ppm.store(ppm, Ordering::SeqCst);
    }
}

impl Clock for SimClock {
    fn now_monotonic_ns(&self) -> u64 {
        self.state.mono_ns.load(Ordering::SeqCst)
    }

    fn now_wall_ns(&self) -> u64 {
        let mono = self.state.mono_ns.load(Ordering::SeqCst).cast_signed();
        u64::try_from(mono + self.state.wall_offset_ns.load(Ordering::SeqCst)).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wall_jumps_do_not_move_monotonic() {
        let c = SimClock::new(0, 1_700_000_000_000_000_000);
        c.advance_ticks(5);
        let (m, w) = (c.now_monotonic_ns(), c.now_wall_ns());
        c.jump_wall(-3_600_000_000_000);
        assert_eq!(c.now_monotonic_ns(), m);
        assert_eq!(c.now_wall_ns(), w - 3_600_000_000_000);
        c.set_drift_ppm(500);
        c.advance(1_000_000_000);
        assert_eq!(c.now_wall_ns(), w - 3_600_000_000_000 + 1_000_500_000);
    }
}
