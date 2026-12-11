//! How the cluster makes load-balancer addresses reachable.

use core::fmt;
use std::time::Duration;

/// `--lb-mode`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum LbMode {
    /// No addresses are handed out. Services RustKube already serves (they
    /// carry [`crate::svc::FINALIZER`]) are released and cleaned up, so
    /// turning the feature off never leaves a Service stuck in deletion.
    #[default]
    Off,
    /// Every eligible node's own address is a load-balancer address and
    /// kube-proxy answers on it (k3s ServiceLB style: no pool, no ARP; one
    /// Service per port across the cluster).
    NodeIp,
    /// Addresses come from `--lb-pool`; one node per address answers ARP
    /// (IPv4) and neighbor solicitations (IPv6) for it on the local link,
    /// and another takes over when it fails (MetalLB layer-2 style).
    L2,
}

impl LbMode {
    /// Every mode, in flag order.
    pub const ALL: [Self; 3] = [Self::Off, Self::NodeIp, Self::L2];

    /// The flag spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::NodeIp => "node-ip",
            Self::L2 => "l2",
        }
    }

    /// Parses the flag spelling (also `layer2`, `nodeip`).
    ///
    /// # Errors
    /// An unknown spelling, naming the accepted ones.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "" => Ok(Self::Off),
            "node-ip" | "nodeip" => Ok(Self::NodeIp),
            "l2" | "layer2" => Ok(Self::L2),
            other => Err(format!(
                "unknown load-balancer mode {other:?}: use one of off, node-ip, l2"
            )),
        }
    }

    /// `true` when addresses come from pools.
    #[must_use]
    pub const fn uses_pools(self) -> bool {
        matches!(self, Self::L2)
    }
}

impl fmt::Display for LbMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Default `--lb-failover-timeout`: how long a node's lease may stand still
/// before its layer-2 addresses move.
pub const DEFAULT_FAILOVER_TIMEOUT: Duration = Duration::from_secs(10);
/// Smallest accepted failover timeout: the smallest for which both
/// [`FAILOVER_MARGIN`] and [`RENEW_JITTER_MARGIN`] hold (see
/// [`timing_margins_hold`]). At 4 s both margins were zero: a cut-off node
/// could still be answering when the controller moved its addresses, and a
/// healthy node could fence itself between two renewals.
pub const MIN_FAILOVER_TIMEOUT: Duration = Duration::from_secs(6);
/// Largest accepted failover timeout (upstream's node lease duration).
pub const MAX_FAILOVER_TIMEOUT: Duration = Duration::from_secs(40);

/// The kubelet lease renew interval layer-2 failover needs: a quarter of
/// the failover timeout, so three missed renewals still leave room.
#[must_use]
pub fn lease_renew_interval(failover_timeout: Duration) -> Duration {
    failover_timeout / 4
}

const SPEAKER_TICK_MS: u64 = 500;
/// How often a layer-2 speaker re-plans and reads its own node Lease; each
/// read is also bounded by it (a stalled read counts as no progress).
pub const SPEAKER_TICK: Duration = Duration::from_millis(SPEAKER_TICK_MS);
/// Longest time between two lease reads of a speaker: one [`SPEAKER_TICK`]
/// of sleep plus a read that runs into its [`SPEAKER_TICK`] bound.
pub const SPEAKER_CYCLE_MAX: Duration = Duration::from_millis(2 * SPEAKER_TICK_MS);
/// How long a cut-off node is guaranteed to have stopped answering before
/// the controller (which waits the whole failover timeout) moves its
/// addresses.
pub const FAILOVER_MARGIN: Duration = Duration::from_secs(1);
/// Slack a healthy node's lease renewal may be late by without its speaker
/// fencing itself.
pub const RENEW_JITTER_MARGIN: Duration = Duration::from_millis(500);

/// How long a speaker's own lease may stand still before it stops
/// answering: half the failover timeout.
///
/// One missed kubelet renewal leaves a gap of two renew intervals (T/2), so
/// the speaker may fence itself briefly until the next renewal lands and
/// clients re-learn the address from its gratuitous ARP/NA. That is the
/// fail-safe direction: a short availability blip, never two nodes
/// answering for one address. The controller only moves addresses after
/// the full timeout, so one missed renewal never moves them.
#[must_use]
pub fn speaker_quiet_window(failover_timeout: Duration) -> Duration {
    failover_timeout / 2
}

/// Whether `failover_timeout` keeps both safety margins.
///
/// * **No double answer.** After the last renewal a speaker notices it at
///   most one [`SPEAKER_CYCLE_MAX`] late, waits [`speaker_quiet_window`],
///   and acts on the next read, at most one more cycle later. That must
///   fall at least [`FAILOVER_MARGIN`] before the controller moves the
///   addresses, one failover timeout after the renewal.
/// * **No false fence.** Renewals [`lease_renew_interval`] apart, seen up
///   to one cycle late and [`RENEW_JITTER_MARGIN`] late on top, must still
///   arrive within the quiet window.
#[must_use]
pub fn timing_margins_hold(failover_timeout: Duration) -> bool {
    let window = speaker_quiet_window(failover_timeout);
    let quiet_by = SPEAKER_CYCLE_MAX + window + SPEAKER_CYCLE_MAX;
    let no_double_answer = quiet_by + FAILOVER_MARGIN <= failover_timeout;
    let no_false_fence =
        lease_renew_interval(failover_timeout) + SPEAKER_CYCLE_MAX + RENEW_JITTER_MARGIN <= window;
    no_double_answer && no_false_fence
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spellings_round_trip() {
        for m in LbMode::ALL {
            assert_eq!(LbMode::parse(m.as_str()), Ok(m));
            assert_eq!(m.to_string(), m.as_str());
        }
        assert_eq!(LbMode::parse(" Layer2 "), Ok(LbMode::L2));
        assert!(
            LbMode::parse("bgp")
                .unwrap_err()
                .contains("off, node-ip, l2")
        );
    }

    #[test]
    fn timing_margins_hold_across_the_accepted_range() {
        let lo = u64::try_from(MIN_FAILOVER_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
        let hi = u64::try_from(MAX_FAILOVER_TIMEOUT.as_millis()).unwrap_or(0);
        for ms in (lo..=hi).step_by(10) {
            assert!(
                timing_margins_hold(Duration::from_millis(ms)),
                "{ms} ms breaks a failover safety margin"
            );
        }
        assert!(timing_margins_hold(DEFAULT_FAILOVER_TIMEOUT));
        // The bound is tight: anything shorter than the minimum breaks one.
        assert!(!timing_margins_hold(
            MIN_FAILOVER_TIMEOUT - Duration::from_millis(1)
        ));
        assert!(!timing_margins_hold(Duration::from_secs(4)));
    }

    #[test]
    fn renew_is_a_quarter() {
        assert_eq!(
            lease_renew_interval(DEFAULT_FAILOVER_TIMEOUT),
            Duration::from_millis(2500)
        );
    }
}
