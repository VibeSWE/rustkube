//! When a long-lived runtime helper releases the clean executable pages it has
//! touched (F-096).
//!
//! Started from the multicall `rustkube`, the anchor and rt each map the whole
//! ~55 MB executable. Startup alone (the dynamic loader reading the relocation
//! table, init code, the kernel's fault-around) maps megabytes of its clean file
//! pages into each helper, and they stay mapped while the helper idles. Shared
//! with the server, they inflate the helper's PSS. After the server is upgraded
//! underneath a surviving anchor/rt, only the helpers map the old inode's pages,
//! and they pay for all of them. Releasing them (`MADV_DONTNEED` on mappings
//! that hold only clean file pages, see `rustkube_rt::sys::release_clean_exe_pages`)
//! leaves the page cache as it is. Anything still used simply refaults from it.
//!
//! [`TrimSchedule`] is the shared cadence: the first release [`FIRST`] after the
//! event loop starts, so startup is behind it, then at most every [`EVERY`], so
//! code touched by later pod churn is dropped again. It never adds a wakeup to the
//! anchor, whose loop already wakes every few seconds. It adds one per [`EVERY`]
//! to rt.

use std::time::{Duration, Instant};

/// Delay from the start of the event loop to the first release.
pub const FIRST: Duration = Duration::from_secs(30);
/// Interval between later releases.
pub const EVERY: Duration = Duration::from_secs(600);

/// Releases the calling process's clean executable pages; returns the bytes
/// advised. The multicall passes `rustkube_rt::sys::release_clean_exe_pages`,
/// because this crate has no `unsafe`.
pub type ReleaseFn = fn() -> usize;

/// The next due release.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrimSchedule {
    next: Instant,
}

impl TrimSchedule {
    /// A schedule whose first release is [`FIRST`] after `now`.
    #[must_use]
    pub fn new(now: Instant) -> Self {
        Self {
            next: now.checked_add(FIRST).unwrap_or(now),
        }
    }

    /// `true` when a release is due at `now`; it then re-arms [`EVERY`] later.
    pub fn due(&mut self, now: Instant) -> bool {
        if now < self.next {
            return false;
        }
        self.next = now.checked_add(EVERY).unwrap_or(now);
        true
    }

    /// Time from `now` until the next release (zero when due).
    #[must_use]
    pub fn until(&self, now: Instant) -> Duration {
        self.next.saturating_duration_since(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_release_after_startup_then_every_interval() {
        let t0 = Instant::now();
        let mut s = TrimSchedule::new(t0);
        assert_eq!(s.until(t0), FIRST);
        assert!(!s.due(t0));
        assert!(!s.due(t0 + FIRST - Duration::from_millis(1)));
        let t1 = t0 + FIRST + Duration::from_secs(3);
        assert!(s.due(t1), "due once FIRST has passed");
        assert!(!s.due(t1), "re-armed: not due again at the same instant");
        assert_eq!(s.until(t1), EVERY);
        assert!(s.due(t1 + EVERY));
    }
}
