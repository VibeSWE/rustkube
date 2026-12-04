//! Deterministic backoff, pluggable [`InformerClock`], and structured shutdown
//! signaling.
//!
//! Uses static enum dispatch ([`InformerClock::Tokio`] vs [`InformerClock::Manual`])
//! so production reflectors use Tokio timers directly while unit/property tests
//! run instantaneously with zero real wall-clock sleeps and deterministic backoff
//! / resync scheduling.

use core::fmt;
use core::time::Duration;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::{oneshot, watch};

use crate::error::InformerError;

/// Exponential backoff configuration with bounded deterministic jitter.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct BackoffConfig {
    /// Delay before the first retry attempt (e.g. `100ms`).
    pub initial: Duration,
    /// Upper cap on exponential growth (e.g. `30s`).
    pub max: Duration,
    /// Fixed-point growth factor scaled by 100 (e.g. `200` = `2.0x`).
    pub multiplier_x100: u32,
    /// Symmetric jitter percentage in `0..=100` (e.g. `20` = ±20%).
    pub jitter_percent: u8,
    /// Deterministic PRNG seed for jitter calculation.
    pub seed: u64,
}

const _: () = assert!(core::mem::size_of::<BackoffConfig>() <= 48);

impl Default for BackoffConfig {
    fn default() -> Self {
        Self {
            initial: Duration::from_millis(100),
            max: Duration::from_secs(30),
            multiplier_x100: 200,
            jitter_percent: 20,
            seed: 0x9e37_79b9_7f4a_7c15,
        }
    }
}

impl BackoffConfig {
    /// Validates that backoff bounds and parameters are well-formed.
    pub fn validate(&self) -> Result<(), InformerError> {
        if self.initial.is_zero() {
            return Err(InformerError::invalid_config(
                "backoff initial duration must be non-zero",
            ));
        }
        if self.max < self.initial {
            return Err(InformerError::invalid_config(
                "backoff max duration must be >= initial duration",
            ));
        }
        if self.multiplier_x100 < 100 {
            return Err(InformerError::invalid_config(
                "backoff multiplier_x100 must be >= 100 (1.0x)",
            ));
        }
        if self.jitter_percent > 100 {
            return Err(InformerError::invalid_config(
                "backoff jitter_percent must be <= 100",
            ));
        }
        Ok(())
    }

    /// Creates a new stateful [`BackoffState`] driven by this configuration.
    #[must_use]
    pub const fn state(self) -> BackoffState {
        BackoffState {
            cfg: self,
            current_nanos: self.initial.as_nanos(),
            prng_state: if self.seed == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                self.seed
            },
            attempts: 0,
        }
    }
}

/// Stateful exponential backoff calculator with SplitMix64 jitter.
#[derive(Copy, Clone, Debug)]
pub struct BackoffState {
    cfg: BackoffConfig,
    current_nanos: u128,
    prng_state: u64,
    attempts: u32,
}

impl BackoffState {
    /// Computes the next retry delay, respecting an optional server-supplied
    /// `Retry-After` hint (in seconds), and advances the exponential state.
    #[must_use]
    pub fn next_delay(&mut self, retry_after_seconds: Option<u32>) -> Duration {
        let max_nanos = self.cfg.max.as_nanos();
        let base_nanos = self.current_nanos.min(max_nanos);

        // Advance exponential state for the next failure, saturating at `max`.
        let next_nanos = base_nanos
            .saturating_mul(u128::from(self.cfg.multiplier_x100))
            .checked_div(100)
            .unwrap_or(max_nanos)
            .min(max_nanos);
        self.current_nanos = next_nanos;
        self.attempts = self.attempts.saturating_add(1);

        let jittered = self.apply_jitter(base_nanos);
        let computed = duration_from_nanos_sat(jittered);

        match retry_after_seconds {
            Some(secs) if secs > 0 => computed.max(Duration::from_secs(u64::from(secs))),
            _ => computed,
        }
    }

    /// Resets the backoff back to `initial` after a healthy sync or stream progress.
    pub fn reset(&mut self) {
        self.current_nanos = self.cfg.initial.as_nanos();
        self.attempts = 0;
    }

    /// Number of consecutive retry delays issued since the last [`Self::reset`].
    #[inline]
    #[must_use]
    pub const fn attempts(&self) -> u32 {
        self.attempts
    }

    fn apply_jitter(&mut self, base_nanos: u128) -> u128 {
        if self.cfg.jitter_percent == 0 || base_nanos == 0 {
            return base_nanos;
        }
        let max_delta = base_nanos
            .saturating_mul(u128::from(self.cfg.jitter_percent))
            .checked_div(100)
            .unwrap_or(0);
        if max_delta == 0 {
            return base_nanos;
        }
        // Uniform offset in `[0, 2 * max_delta]`, centered around `base_nanos`.
        let span = max_delta.saturating_mul(2).saturating_add(1);
        let rand = u128::from(self.next_u64());
        let offset = rand % span;
        let low = base_nanos.saturating_sub(max_delta);
        low.saturating_add(offset).max(1)
    }

    fn next_u64(&mut self) -> u64 {
        // SplitMix64 mixing step (deterministic, zero external crate dependencies).
        self.prng_state = self.prng_state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.prng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

fn duration_from_nanos_sat(nanos: u128) -> Duration {
    let secs = nanos / 1_000_000_000;
    let sub_nanos = u32::try_from(nanos % 1_000_000_000).unwrap_or(0);
    match u64::try_from(secs) {
        Ok(s) => Duration::new(s, sub_nanos),
        Err(_) => Duration::MAX,
    }
}

/// Pluggable timer source for reflector backoff and periodic resync ticks.
#[derive(Clone, Default)]
pub enum InformerClock {
    /// Production Tokio timer (`tokio::time::sleep`).
    #[default]
    Tokio,
    /// Deterministic virtual clock for fast tests without wall-clock sleeps.
    Manual(Arc<ManualClock>),
}

impl fmt::Debug for InformerClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tokio => f.write_str("InformerClock::Tokio"),
            Self::Manual(_) => f.write_str("InformerClock::Manual(..)"),
        }
    }
}

/// Monotonic timestamp tied to an [`InformerClock`] backend.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum ClockInstant {
    Tokio(tokio::time::Instant),
    Manual(Duration),
}

impl InformerClock {
    /// Current monotonic instant on this clock backend.
    #[must_use]
    pub(crate) fn now(&self) -> ClockInstant {
        match self {
            Self::Tokio => ClockInstant::Tokio(tokio::time::Instant::now()),
            Self::Manual(clock) => ClockInstant::Manual(clock.now()),
        }
    }

    /// Returns `now() + delta` on this clock backend.
    #[must_use]
    pub(crate) fn add_now(&self, delta: Duration) -> ClockInstant {
        match self {
            Self::Tokio => {
                let now = tokio::time::Instant::now();
                ClockInstant::Tokio(now.checked_add(delta).unwrap_or(now))
            }
            Self::Manual(clock) => ClockInstant::Manual(clock.now().saturating_add(delta)),
        }
    }

    /// Elapsed duration since `earlier` on this clock backend.
    #[must_use]
    pub(crate) fn elapsed_since(&self, earlier: ClockInstant) -> Duration {
        match (self, earlier) {
            (Self::Tokio, ClockInstant::Tokio(start)) => {
                tokio::time::Instant::now().saturating_duration_since(start)
            }
            (Self::Manual(clock), ClockInstant::Manual(start)) => clock.now().saturating_sub(start),
            _ => Duration::ZERO,
        }
    }

    /// Remaining duration until `deadline` (`Duration::ZERO` if already due).
    #[must_use]
    pub(crate) fn remaining_until(&self, deadline: ClockInstant) -> Duration {
        match (self, deadline) {
            (Self::Tokio, ClockInstant::Tokio(dl)) => {
                dl.saturating_duration_since(tokio::time::Instant::now())
            }
            (Self::Manual(clock), ClockInstant::Manual(dl)) => dl.saturating_sub(clock.now()),
            _ => Duration::ZERO,
        }
    }

    /// Sleeps for `duration` using the active clock backend.
    pub async fn sleep(&self, duration: Duration) {
        if duration.is_zero() {
            return;
        }
        match self {
            Self::Tokio => tokio::time::sleep(duration).await,
            Self::Manual(clock) => clock.sleep(duration).await,
        }
    }

    /// Sleeps until `deadline` using the active clock backend.
    pub(crate) async fn sleep_until(&self, deadline: ClockInstant) {
        match (self, deadline) {
            (Self::Tokio, ClockInstant::Tokio(dl)) => tokio::time::sleep_until(dl).await,
            (Self::Manual(clock), ClockInstant::Manual(dl)) => clock.sleep_until(dl).await,
            _ => {}
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum ManualClockMode {
    Instant,
    Paused,
}

struct ManualClockState {
    mode: ManualClockMode,
    now: Duration,
    sleeps: Vec<Duration>,
    waiters: Vec<(Duration, oneshot::Sender<()>)>,
}

/// Deterministic virtual clock supporting both instant auto-advance and
/// step-controlled paused modes.
pub struct ManualClock {
    state: Mutex<ManualClockState>,
}

impl fmt::Debug for ManualClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (now, sleep_count, waiter_count) = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            (guard.now, guard.sleeps.len(), guard.waiters.len())
        };
        f.debug_struct("ManualClock")
            .field("now", &now)
            .field("sleep_count", &sleep_count)
            .field("waiter_count", &waiter_count)
            .finish()
    }
}

impl ManualClock {
    /// Creates an auto-advancing virtual clock: every [`InformerClock::sleep`]
    /// records its duration, advances virtual time, yields once, and completes
    /// immediately (ideal for backoff & relist tests).
    #[must_use]
    pub fn instant() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ManualClockState {
                mode: ManualClockMode::Instant,
                now: Duration::ZERO,
                sleeps: Vec::new(),
                waiters: Vec::new(),
            }),
        })
    }

    /// Creates a paused virtual clock: [`InformerClock::sleep`] waits until
    /// [`Self::advance`] moves virtual time past the sleep deadline (ideal for
    /// deterministic periodic resync tests).
    #[must_use]
    pub fn paused() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ManualClockState {
                mode: ManualClockMode::Paused,
                now: Duration::ZERO,
                sleeps: Vec::new(),
                waiters: Vec::new(),
            }),
        })
    }

    /// Current virtual elapsed time.
    #[must_use]
    pub fn now(&self) -> Duration {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.now
    }

    /// Snapshot of all sleep durations requested from this clock in order.
    #[must_use]
    pub fn recorded_sleeps(&self) -> Vec<Duration> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.sleeps.clone()
    }

    /// Number of currently parked live sleepers in paused mode.
    #[must_use]
    pub fn pending_waiters(&self) -> usize {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.waiters.retain(|(_, tx)| !tx.is_closed());
        guard.waiters.len()
    }

    /// Advances virtual time by `delta` and wakes all sleepers whose deadlines
    /// have been reached.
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
                } else {
                    remaining.push((deadline, tx));
                }
            }
            guard.waiters = remaining;
        }
        for tx in ready {
            let _sent = tx.send(()).is_ok();
        }
    }

    async fn sleep(&self, duration: Duration) {
        let maybe_rx = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.waiters.retain(|(_, tx)| !tx.is_closed());
            guard.sleeps.push(duration);
            match guard.mode {
                ManualClockMode::Instant => {
                    guard.now = guard.now.saturating_add(duration);
                    None
                }
                ManualClockMode::Paused => {
                    let deadline = guard.now.saturating_add(duration);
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

    async fn sleep_until(&self, deadline: Duration) {
        let maybe_rx = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.waiters.retain(|(_, tx)| !tx.is_closed());
            if deadline <= guard.now {
                return;
            }
            let remaining = deadline.saturating_sub(guard.now);
            guard.sleeps.push(remaining);
            match guard.mode {
                ManualClockMode::Instant => {
                    guard.now = deadline;
                    None
                }
                ManualClockMode::Paused => {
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

/// Owner handle capable of triggering graceful informer or factory shutdown.
#[derive(Clone, Debug)]
pub struct ShutdownController {
    tx: watch::Sender<bool>,
}

impl Default for ShutdownController {
    fn default() -> Self {
        Self::new()
    }
}

impl ShutdownController {
    /// Creates a new [`ShutdownController`] in the running (`false`) state.
    #[must_use]
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self { tx }
    }

    /// Creates a child [`ShutdownSignal`] subscribed to this controller.
    #[must_use]
    pub fn signal(&self) -> ShutdownSignal {
        ShutdownSignal {
            rx: self.tx.subscribe(),
            parent: None,
        }
    }

    /// Creates a [`ShutdownSignal`] triggered by either this controller or `parent`.
    #[must_use]
    pub(crate) fn signal_with_parent(&self, parent: &Self) -> ShutdownSignal {
        ShutdownSignal {
            rx: self.tx.subscribe(),
            parent: Some(parent.tx.subscribe()),
        }
    }

    /// Signals all attached reflectors to stop cleanly.
    pub fn shutdown(&self) {
        self.tx.send_replace(true);
    }

    /// `true` once [`Self::shutdown`] has been triggered.
    #[must_use]
    pub fn is_shutdown(&self) -> bool {
        *self.tx.borrow()
    }
}

/// Cloneable cancellation receiver passed into [`crate::SharedIndexInformer::run`].
#[derive(Clone, Debug)]
pub struct ShutdownSignal {
    rx: watch::Receiver<bool>,
    parent: Option<watch::Receiver<bool>>,
}

impl ShutdownSignal {
    /// `true` if shutdown has already been requested or the controller was dropped.
    #[must_use]
    pub fn is_triggered(&self) -> bool {
        let own = *self.rx.borrow() || self.rx.has_changed().is_err();
        let parent = self
            .parent
            .as_ref()
            .is_some_and(|p| *p.borrow() || p.has_changed().is_err());
        own || parent
    }

    /// Resolves once shutdown is requested (or the controller is dropped).
    pub async fn cancelled(&mut self) {
        if self.is_triggered() {
            return;
        }
        match self.parent.as_mut() {
            None => wait_rx_true(&mut self.rx).await,
            Some(parent_rx) => {
                tokio::select! {
                    biased;
                    () = wait_rx_true(&mut self.rx) => {}
                    () = wait_rx_true(parent_rx) => {}
                }
            }
        }
    }
}

async fn wait_rx_true(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}
