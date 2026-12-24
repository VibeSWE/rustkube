//! What the last committed state means for UDP conntrack entries: the
//! upstream cleanup filter, and the Service ports it was built from, so that
//! the next commit can tell which ports were deleted.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use rk_proxy_model::{IpFamily, Protocol, ProxyState, ServicePortRule};

use crate::conntrack::UdpStaleFilter;

/// Upstream `ServicePortName` of one family's UDP port: namespace, Service
/// and port name. The port number is not part of it, so changing it deletes
/// nothing.
type PortName = (bool, Arc<str>, Arc<str>, Arc<str>);

fn port_name(rule: &ServicePortRule) -> PortName {
    (
        rule.id.family == IpFamily::V6,
        Arc::clone(&rule.id.namespace),
        Arc::clone(&rule.id.name),
        Arc::clone(&rule.id.port_name),
    )
}

/// The UDP side of one committed [`ProxyState`].
#[derive(Clone, Debug, Default)]
pub(crate) struct UdpCommitted {
    /// Which conntrack entries are stale ([`UdpStaleFilter::for_state`]).
    pub(crate) filter: UdpStaleFilter,
    /// Every `ip:port` frontend (`ClusterIP`, LoadBalancer VIP, external IP)
    /// of each UDP Service port.
    ports: BTreeMap<PortName, Vec<(IpAddr, u16)>>,
}

impl UdpCommitted {
    pub(crate) fn for_state(state: &ProxyState) -> Self {
        let mut ports: BTreeMap<PortName, Vec<(IpAddr, u16)>> = BTreeMap::new();
        for rule in state.services.values() {
            if rule.id.protocol != Protocol::Udp {
                continue;
            }
            let frontends = std::iter::once(rule.cluster_ip)
                .chain(rule.load_balancer_ips.iter().copied())
                .chain(rule.external_ips.iter().copied())
                .map(|ip| (ip, rule.id.port));
            ports.entry(port_name(rule)).or_default().extend(frontends);
        }
        Self {
            filter: UdpStaleFilter::for_state(state),
            ports,
        }
    }

    /// The `ip:port` frontends of the UDP Service ports that `next` no longer
    /// has (upstream `UpdateServiceMapResult.DeletedServices`,
    /// servicechangetracker.go:193-210): their Service was deleted, or the
    /// port was removed from it. A port that merely changed its number or an
    /// address is not one, so a Service change breaks no existing flow.
    pub(crate) fn deleted_frontends<'a>(
        &'a self,
        next: &'a Self,
    ) -> impl Iterator<Item = (IpAddr, u16)> + 'a {
        self.ports
            .iter()
            .filter(|(name, _)| !next.ports.contains_key(*name))
            .flat_map(|(_, frontends)| frontends.iter().copied())
    }
}
