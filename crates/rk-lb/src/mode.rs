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
/// Smallest accepted failover timeout (the kubelet renews every quarter of
/// it; below this the lease writes become noise).
pub const MIN_FAILOVER_TIMEOUT: Duration = Duration::from_secs(4);
/// Largest accepted failover timeout (upstream's node lease duration).
pub const MAX_FAILOVER_TIMEOUT: Duration = Duration::from_secs(40);

/// The kubelet lease renew interval layer-2 failover needs: a quarter of
/// the failover timeout, so three missed renewals still leave room.
#[must_use]
pub fn lease_renew_interval(failover_timeout: Duration) -> Duration {
    failover_timeout / 4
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
    fn renew_is_a_quarter() {
        assert_eq!(
            lease_renew_interval(DEFAULT_FAILOVER_TIMEOUT),
            Duration::from_millis(2500)
        );
    }
}
