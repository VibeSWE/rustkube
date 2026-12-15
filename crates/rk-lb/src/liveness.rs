//! Which nodes are alive, judged from their `kube-node-lease` Leases.
//!
//! A node is alive while this observer has seen its lease's renew marker
//! CHANGE within the timeout, measured on the observer's own monotonic
//! clock. The lease's timestamps are never compared with local time, so
//! clock skew between nodes cannot make a dead node look alive or a live one
//! look dead.
//!
//! A node seen for the first time gets one full timeout of benefit of the
//! doubt (a freshly started controller cannot know how old a lease is), and
//! a marker seen again unchanged never refreshes it.
//!
//! The same rule fences a speaker: it announces only while it has seen its
//! OWN lease advance recently, which proves both that its kubelet heartbeats
//! and that it can reach the API server. It uses half the controller's
//! timeout, so a node cut off from the API server stops announcing before
//! the controller moves its addresses to another node.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
struct Seen {
    marker: String,
    at: Instant,
}

/// Lease-renewal observer.
#[derive(Clone, Debug)]
pub struct Liveness {
    timeout: Duration,
    seen: BTreeMap<String, Seen>,
}

impl Liveness {
    /// An observer declaring a node dead `timeout` after its last observed
    /// renewal.
    #[must_use]
    pub const fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            seen: BTreeMap::new(),
        }
    }

    /// The timeout.
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Records `node`'s current renew marker (for example the lease's
    /// `renewTime`) at `now`. Returns `true` when the marker changed (or the
    /// node is new): only then is the node's clock reset.
    pub fn observe(&mut self, node: &str, marker: &str, now: Instant) -> bool {
        match self.seen.get_mut(node) {
            Some(s) if s.marker == marker => false,
            Some(s) => {
                marker.clone_into(&mut s.marker);
                s.at = now;
                true
            }
            None => {
                self.seen.insert(
                    node.to_owned(),
                    Seen {
                        marker: marker.to_owned(),
                        at: now,
                    },
                );
                true
            }
        }
    }

    /// Forgets `node` (its lease or Node was deleted).
    pub fn forget(&mut self, node: &str) {
        self.seen.remove(node);
    }

    /// `true` while `node`'s last observed change is younger than the
    /// timeout.
    #[must_use]
    pub fn is_alive(&self, node: &str, now: Instant) -> bool {
        self.seen
            .get(node)
            .is_some_and(|s| now.saturating_duration_since(s.at) < self.timeout)
    }

    /// Every node [`Self::is_alive`] at `now`.
    #[must_use]
    pub fn alive(&self, now: Instant) -> BTreeSet<String> {
        self.seen
            .keys()
            .filter(|n| self.is_alive(n, now))
            .cloned()
            .collect()
    }

    /// How long until the next alive node would expire without a renewal
    /// (when to look again), or `None` when no node is alive.
    #[must_use]
    pub fn next_expiry(&self, now: Instant) -> Option<Duration> {
        self.seen
            .values()
            .map(|s| (s.at + self.timeout).saturating_duration_since(now))
            .filter(|d| !d.is_zero())
            .min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unchanged_markers_do_not_refresh() {
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let mut l = Liveness::new(s(10));
        assert!(l.observe("a", "t1", t0));
        assert!(l.is_alive("a", t0 + s(9)));
        assert!(!l.observe("a", "t1", t0 + s(9)));
        assert!(!l.is_alive("a", t0 + s(10)));
        assert!(l.observe("a", "t2", t0 + s(11)));
        assert!(l.is_alive("a", t0 + s(20)));
        assert_eq!(l.next_expiry(t0 + s(20)), Some(s(1)));
        l.forget("a");
        assert!(l.alive(t0 + s(20)).is_empty());
    }
}
