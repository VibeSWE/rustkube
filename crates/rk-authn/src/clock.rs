//! Pluggable [`Clock`] abstraction for deterministic X.509 and JWT validity checks.

use core::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Pluggable wall-clock source used for certificate and token expiration checks.
pub trait Clock: Send + Sync {
    /// Current wall-clock time as whole seconds since the Unix epoch (`1970-01-01T00:00:00Z`).
    fn now_unix_secs(&self) -> i64;

    /// Current wall-clock time as a [`SystemTime`].
    fn now_system_time(&self) -> SystemTime {
        let secs = self.now_unix_secs();
        if secs >= 0 {
            UNIX_EPOCH
                .checked_add(Duration::from_secs(secs.unsigned_abs()))
                .unwrap_or(UNIX_EPOCH)
        } else {
            UNIX_EPOCH
                .checked_sub(Duration::from_secs(secs.unsigned_abs()))
                .unwrap_or(UNIX_EPOCH)
        }
    }
}

/// Real OS wall clock backed by [`SystemTime::now`].
#[derive(Copy, Clone, Debug, Default)]
pub struct SystemClock;

const _: () = assert!(core::mem::size_of::<SystemClock>() == 0);

impl Clock for SystemClock {
    fn now_unix_secs(&self) -> i64 {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
            Err(e) => i64::try_from(e.duration().as_secs()).map_or(i64::MIN, |s| -s),
        }
    }
}

/// Deterministic lock-free test clock backed by a single [`AtomicI64`].
#[derive(Debug)]
pub struct FixedClock {
    now_secs: AtomicI64,
}

const _: () = assert!(core::mem::size_of::<FixedClock>() == 8);

impl FixedClock {
    /// Creates a [`FixedClock`] pinned at `unix_secs`.
    #[must_use]
    pub const fn new(unix_secs: i64) -> Self {
        Self {
            now_secs: AtomicI64::new(unix_secs),
        }
    }

    /// Sets the clock to an exact Unix timestamp in seconds.
    pub fn set(&self, unix_secs: i64) {
        self.now_secs.store(unix_secs, Ordering::SeqCst);
    }

    /// Advances (or rewinds, if negative) the clock by `delta_secs` seconds.
    pub fn advance(&self, delta_secs: i64) -> i64 {
        self.now_secs
            .fetch_add(delta_secs, Ordering::SeqCst)
            .saturating_add(delta_secs)
    }
}

impl Clock for FixedClock {
    fn now_unix_secs(&self) -> i64 {
        self.now_secs.load(Ordering::SeqCst)
    }
}
