//! F-326 D37: the ONE node-Lease heartbeat-progress rule.
//!
//! [`RenewProgress`] decides whether a node Lease's `spec.renewTime` is
//! evidence that the Node's kubelet is still renewing. NodeLifecycle, the
//! server's `--no-controllers` health monitor and the scheduler's renewal
//! gate use the same time comparisons. The gate also checks ownership
//! and excludes timestamps previously seen under a foreign owner.
//!
//! - An invalid time (the zero `0001-01-01`, the Unix epoch or earlier) is
//!   never a heartbeat ([`is_valid_heartbeat`]).
//! - A sample from a Lease the Node does not own (an `ineligible` one)
//!   changes nothing: the original baseline is kept.
//! - Progress is a value strictly beyond every value seen so far.
//! - Without a trustworthy baseline, or after a backward jump (a worker
//!   clock stepped back), a value is only a candidate: the next sample
//!   advancing past it is progress. Until the clock passes the highest
//!   value seen, every further advancing sample is progress; a re-read, or
//!   the restoration of the highest value, never is.
//!
//! Times are compared only with each other, never with a local clock.

use rk_api_meta::MicroTime;

/// `true` when `t` can be a heartbeat: after the Unix epoch (the zero
/// `0001-01-01`, the epoch itself and earlier times never are).
#[must_use]
pub const fn is_valid_heartbeat(t: &MicroTime) -> bool {
    t.unix_seconds() > 0
}

/// One node Lease's heartbeat progress (see the module docs).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RenewProgress {
    /// The highest value accepted as progress or as the baseline.
    high: Option<MicroTime>,
    /// A value awaiting a later advancing sample (no baseline, or a
    /// backward jump), or the last such sample credited.
    candidate: Option<MicroTime>,
}

impl RenewProgress {
    /// Progress measured from `baseline` (the `renewTime` when tracking
    /// began); an absent or invalid one is no trustworthy baseline.
    #[must_use]
    pub fn new(baseline: Option<MicroTime>) -> Self {
        Self {
            high: baseline.filter(is_valid_heartbeat),
            candidate: None,
        }
    }

    /// The highest value accepted so far.
    #[must_use]
    pub const fn high(&self) -> Option<MicroTime> {
        self.high
    }

    /// Observes `renew` from a Lease that is `eligible` (owned by this
    /// Node, or by none); `true` when it is heartbeat progress.
    pub fn observe(&mut self, renew: Option<MicroTime>, eligible: bool) -> bool {
        let Some(r) = renew.filter(|r| eligible && is_valid_heartbeat(r)) else {
            return false;
        };
        if self.high.is_some_and(|h| r > h) {
            self.high = Some(r);
            self.candidate = None;
            return true;
        }
        if self.high == Some(r) {
            return false;
        }
        let advanced = self.candidate.is_some_and(|c| r > c);
        if advanced && self.high.is_none() {
            self.high = Some(r);
        }
        self.candidate = Some(r);
        advanced
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(secs: i64) -> Option<MicroTime> {
        Some(MicroTime::from_unix(secs, 0))
    }

    #[test]
    fn invalid_ineligible_equal_and_older_values_are_no_progress() {
        let mut p = RenewProgress::new(t(1_000));
        assert!(!p.observe(t(0), true), "the epoch");
        assert!(
            !p.observe(Some(MicroTime::default()), true),
            "the zero time"
        );
        assert!(!p.observe(None, true));
        assert!(!p.observe(t(1_010), false), "a foreign owner");
        assert!(!p.observe(t(1_000), true), "the baseline restored");
        assert!(!p.observe(t(900), true), "an older saved value");
        assert!(p.observe(t(1_010), true), "real progress");
        assert_eq!(p.high(), t(1_010));
    }

    #[test]
    fn without_a_baseline_the_first_value_is_only_a_candidate() {
        let mut p = RenewProgress::new(t(0));
        assert_eq!(p.high(), None, "the epoch is no baseline");
        assert!(!p.observe(t(500), true));
        assert!(!p.observe(t(500), true), "a re-read");
        assert!(!p.observe(t(400), true), "an older value replaces it");
        assert!(p.observe(t(410), true), "the next advancing sample");
        assert!(p.observe(t(420), true));
        assert!(!p.observe(t(420), true));
    }

    #[test]
    fn a_backward_step_needs_a_second_advancing_sample() {
        let mut p = RenewProgress::new(t(10_000));
        assert!(!p.observe(t(100), true), "a backward jump");
        assert!(p.observe(t(110), true));
        assert!(p.observe(t(120), true), "each corrected renewal counts");
        assert!(!p.observe(t(120), true), "a re-read");
        assert!(!p.observe(t(10_000), true), "the highest value restored");
        assert!(p.observe(t(10_001), true), "past the highest value");
        assert!(!p.observe(t(130), true), "a later backward jump");
    }
}
