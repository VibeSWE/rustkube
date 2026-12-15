//! Feed health of one reflector: the opt-in relist fallback for a watch
//! that cannot make progress
//! ([`InformerConfig::relist_after_watch_failures`]) and the rate-limited
//! [`FeedHealth`] reports ([`InformerConfig::feed_health`]).

use core::fmt;
use core::time::Duration;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::clock::ClockInstant;
use crate::informer::InformerConfig;

/// A reflector's feed health change, reported through a [`FeedHealthHook`]
/// at most once each per failure episode (an episode ends at the first
/// watch event or bookmark, or at a LIST that was not forced by watch
/// failures).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeedHealth {
    /// Failures spanning at least [`InformerConfig::feed_warn_after`].
    /// Forced relists may have delivered updates during this episode.
    Failing {
        /// LIST and watch errors so far in the episode.
        errors: u64,
        /// Time since the episode's first error.
        failing_for: Duration,
    },
    /// Progress again after a reported [`Self::Failing`].
    Recovered {
        /// LIST and watch errors during the episode.
        errors: u64,
        /// Time from the episode's first error to its recovery.
        failing_for: Duration,
    },
}

/// Receives a reflector's [`FeedHealth`] changes. Called from the reflector
/// task: keep it short and non-blocking (a log line).
#[derive(Clone)]
pub struct FeedHealthHook(Arc<dyn Fn(FeedHealth) + Send + Sync>);

impl FeedHealthHook {
    /// Wraps `f`.
    pub fn new(f: impl Fn(FeedHealth) + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }

    fn report(&self, health: FeedHealth) {
        (self.0)(health);
    }
}

impl fmt::Debug for FeedHealthHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FeedHealthHook(..)")
    }
}

/// Default [`InformerConfig::feed_warn_after`].
pub const DEFAULT_FEED_WARN_AFTER: Duration = Duration::from_secs(60);

#[derive(Debug, Default)]
struct FeedState {
    /// Consecutive non-relist watch failures since the last progress.
    watch_failures: u32,
    /// The watch failed often enough that every further failure relists.
    forced: bool,
    errors: u64,
    failing_since: Option<ClockInstant>,
    warned: bool,
}

/// Per-informer feed health state; idle (one atomic load per progress)
/// while nothing fails.
#[derive(Debug, Default)]
pub(crate) struct FeedTracker {
    failing: AtomicBool,
    state: Mutex<FeedState>,
}

impl FeedTracker {
    fn lock(&self) -> std::sync::MutexGuard<'_, FeedState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records a LIST or watch error; reports [`FeedHealth::Failing`] once
    /// the episode lasted [`InformerConfig::feed_warn_after`].
    pub(crate) fn on_error(&self, cfg: &InformerConfig) {
        self.failing.store(true, Ordering::Relaxed);
        let report = {
            let mut st = self.lock();
            st.errors = st.errors.saturating_add(1);
            let since = *st.failing_since.get_or_insert_with(|| cfg.clock.now());
            let failing_for = cfg.clock.elapsed_since(since);
            let due = !st.warned && failing_for >= cfg.feed_warn_after;
            st.warned |= due;
            due.then_some(FeedHealth::Failing {
                errors: st.errors,
                failing_for,
            })
        };
        if let (Some(health), Some(hook)) = (report, &cfg.feed_health) {
            hook.report(health);
        }
    }

    /// Records a watch that failed without progress (an error other than
    /// `410 Gone`, or an early end); `true` when the reflector should
    /// relist instead of re-opening the watch
    /// ([`InformerConfig::relist_after_watch_failures`]).
    pub(crate) fn on_watch_failure(&self, cfg: &InformerConfig) -> bool {
        self.on_error(cfg);
        let Some(limit) = cfg.relist_after_watch_failures else {
            return false;
        };
        let mut st = self.lock();
        st.watch_failures = st.watch_failures.saturating_add(1);
        if st.forced || st.watch_failures >= limit {
            st.forced = true;
            st.watch_failures = 0;
            return true;
        }
        false
    }

    /// `true` while relists are forced by watch failures: such a LIST is no
    /// recovery and keeps the backoff growing.
    pub(crate) fn relist_forced(&self) -> bool {
        self.failing.load(Ordering::Relaxed) && self.lock().forced
    }

    /// Records progress (a watch event or bookmark, or an unforced LIST);
    /// ends the episode, reporting [`FeedHealth::Recovered`] when it was
    /// reported failing.
    pub(crate) fn on_progress(&self, cfg: &InformerConfig) {
        if !self.failing.load(Ordering::Relaxed) {
            return;
        }
        let report = {
            let mut st = self.lock();
            let ended = core::mem::take(&mut *st);
            self.failing.store(false, Ordering::Relaxed);
            ended.warned.then(|| FeedHealth::Recovered {
                errors: ended.errors,
                failing_for: ended
                    .failing_since
                    .map_or(Duration::ZERO, |s| cfg.clock.elapsed_since(s)),
            })
        };
        if let (Some(health), Some(hook)) = (report, &cfg.feed_health) {
            hook.report(health);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::{InformerClock, ManualClock};

    fn cfg(
        limit: Option<u32>,
    ) -> (
        InformerConfig,
        Arc<ManualClock>,
        Arc<Mutex<Vec<FeedHealth>>>,
    ) {
        let clock = ManualClock::paused();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let mut c = InformerConfig::new()
            .with_clock(InformerClock::Manual(Arc::clone(&clock)))
            .with_feed_health(
                FeedHealthHook::new(move |h| sink.lock().unwrap().push(h)),
                Duration::from_secs(60),
            );
        c.relist_after_watch_failures = limit;
        (c, clock, seen)
    }

    #[test]
    fn relists_after_the_limit_then_on_every_failure_until_progress() {
        let (c, _clock, _) = cfg(Some(3));
        let t = FeedTracker::default();
        assert!(!t.on_watch_failure(&c));
        assert!(!t.on_watch_failure(&c));
        assert!(t.on_watch_failure(&c), "the third failure relists");
        assert!(t.relist_forced());
        assert!(t.on_watch_failure(&c), "forced: every failure relists");
        t.on_progress(&c);
        assert!(!t.relist_forced());
        assert!(!t.on_watch_failure(&c), "progress resets the count");
        let (off, _, _) = cfg(None);
        let t = FeedTracker::default();
        assert!((0..10).all(|_| !t.on_watch_failure(&off)), "opt-in only");
    }

    #[test]
    fn reports_failing_once_after_the_threshold_and_recovered_once() {
        let (c, clock, seen) = cfg(None);
        let t = FeedTracker::default();
        t.on_error(&c);
        clock.advance(Duration::from_secs(59));
        t.on_error(&c);
        assert!(seen.lock().unwrap().is_empty(), "not yet prolonged");
        clock.advance(Duration::from_secs(1));
        t.on_error(&c);
        t.on_error(&c);
        t.on_progress(&c);
        t.on_progress(&c);
        assert_eq!(
            *seen.lock().unwrap(),
            [
                FeedHealth::Failing {
                    errors: 3,
                    failing_for: Duration::from_secs(60)
                },
                FeedHealth::Recovered {
                    errors: 4,
                    failing_for: Duration::from_secs(60)
                },
            ]
        );
        t.on_error(&c);
        t.on_progress(&c);
        assert_eq!(seen.lock().unwrap().len(), 2, "a short episode is quiet");
    }
}
