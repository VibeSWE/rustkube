//! `--lb-mode=node-ip`: a Service's load-balancer addresses are the
//! addresses of the nodes that can serve it (K3s ServiceLB's model, without
//! its helper pods: `rk-proxy` routes `nodeIP:port` itself).
//!
//! Works on any network, including a single node and a Tailscale tailnet,
//! because nothing has to be announced. In exchange the Service port is
//! taken on every node address, so [`PortBook`] gives each `(protocol,
//! port)` to one Service and refuses ports the node itself needs.
//!
//! **Which nodes.** Ready nodes without the upstream
//! `node.kubernetes.io/exclude-from-external-load-balancers` label; with
//! `externalTrafficPolicy: Local` only those running a ready endpoint of the
//! Service. Each contributes its first `ExternalIP` of a family, else its
//! first `InternalIP` (K3s's choice).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rk_api_core::Node;

use crate::ipam::{FamilyPolicy, PortKey, SvcKey};
use crate::pool::Family;
use crate::svc::LABEL_EXCLUDE_NODE;

/// What node-ip planning needs from a Node.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NodeView {
    /// Node name.
    pub name: String,
    /// `Ready=True`.
    pub ready: bool,
    /// Carries the exclude-from-external-load-balancers label.
    pub excluded: bool,
    /// `InternalIP` addresses, in order.
    pub internal: Vec<IpAddr>,
    /// `ExternalIP` addresses, in order.
    pub external: Vec<IpAddr>,
}

impl NodeView {
    /// The view of `node`.
    #[must_use]
    pub fn of(node: &Node) -> Self {
        let addrs = |kind: &str| {
            node.status
                .addresses
                .iter()
                .filter(|a| a.type_ == kind)
                .filter_map(|a| a.address.trim().parse().ok())
                .collect()
        };
        Self {
            name: node.metadata.name.clone(),
            ready: node
                .status
                .conditions
                .iter()
                .any(|c| c.type_ == "Ready" && c.status == "True"),
            excluded: node
                .metadata
                .labels
                .as_ref()
                .is_some_and(|l| l.contains_key(LABEL_EXCLUDE_NODE)),
            internal: addrs("InternalIP"),
            external: addrs("ExternalIP"),
        }
    }

    /// `true` when the node may carry load-balancer traffic.
    #[must_use]
    pub const fn eligible(&self) -> bool {
        self.ready && !self.excluded
    }

    /// The node's address of `family` (ExternalIP first).
    #[must_use]
    pub fn address(&self, family: Family) -> Option<IpAddr> {
        self.external
            .iter()
            .chain(&self.internal)
            .copied()
            .find(|ip| Family::of(*ip) == family)
    }
}

/// The load-balancer addresses of a node-ip Service: the primary family's
/// node addresses first, then (dual-stack) the other family's, each sorted.
/// `local_nodes` is `Some` under `externalTrafficPolicy: Local` (the nodes
/// with a ready endpoint).
#[must_use]
pub fn ingress(
    nodes: &[NodeView],
    families: FamilyPolicy,
    local_nodes: Option<&BTreeSet<String>>,
) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for (family, _) in families.wanted() {
        let mut ips: Vec<IpAddr> = nodes
            .iter()
            .filter(|n| n.eligible())
            .filter(|n| local_nodes.is_none_or(|set| set.contains(&n.name)))
            .filter_map(|n| n.address(family))
            .collect();
        ips.sort_unstable();
        ips.dedup();
        out.extend(ips);
    }
    out
}

/// Why a node-ip Service cannot have its ports.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PortError {
    /// The port is one the nodes themselves use.
    Reserved(PortKey),
    /// Another node-ip Service already has the port.
    Taken {
        /// The port.
        port: PortKey,
        /// Its owner.
        by: SvcKey,
    },
}

impl fmt::Display for PortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reserved(p) => write!(
                f,
                "port {p} is reserved on the node addresses (SSH, the API server, the kubelet or the NodePort range); use another Service port or --lb-mode=l2 with --lb-pool"
            ),
            Self::Taken { port, by } => write!(
                f,
                "port {port} on the node addresses is already used by Service {by}; in node-ip mode each port can serve one Service"
            ),
        }
    }
}

impl std::error::Error for PortError {}

/// Owners of node-address ports in node-ip mode.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PortBook {
    reserved: BTreeSet<PortKey>,
    reserved_ranges: Vec<(u16, u16)>,
    owners: BTreeMap<PortKey, SvcKey>,
}

impl PortBook {
    /// A book refusing `reserved` ports and every port in `reserved_ranges`
    /// (inclusive, any protocol: the NodePort range).
    #[must_use]
    pub fn new(reserved: BTreeSet<PortKey>, reserved_ranges: Vec<(u16, u16)>) -> Self {
        Self {
            reserved,
            reserved_ranges,
            owners: BTreeMap::new(),
        }
    }

    /// `true` when `port` is reserved.
    #[must_use]
    pub fn is_reserved(&self, port: PortKey) -> bool {
        self.reserved.contains(&port)
            || self
                .reserved_ranges
                .iter()
                .any(|(lo, hi)| (*lo..=*hi).contains(&port.port))
    }

    /// Gives `key` exactly `ports` (dropping any it held before), all or
    /// nothing: on error `key` holds no port.
    ///
    /// # Errors
    /// The first reserved or taken port.
    pub fn claim(&mut self, key: &SvcKey, ports: &BTreeSet<PortKey>) -> Result<(), PortError> {
        self.release(key);
        for p in ports {
            if self.is_reserved(*p) {
                return Err(PortError::Reserved(*p));
            }
            if let Some(by) = self.owners.get(p) {
                return Err(PortError::Taken {
                    port: *p,
                    by: by.clone(),
                });
            }
        }
        for p in ports {
            self.owners.insert(*p, key.clone());
        }
        Ok(())
    }

    /// Drops every port `key` holds.
    pub fn release(&mut self, key: &SvcKey) {
        self.owners.retain(|_, k| k != key);
    }

    /// The owner of `port`.
    #[must_use]
    pub fn owner(&self, port: PortKey) -> Option<&SvcKey> {
        self.owners.get(&port)
    }

    /// The ports `key` holds.
    pub fn ports_of<'a>(&'a self, key: &'a SvcKey) -> impl Iterator<Item = PortKey> + 'a {
        self.owners
            .iter()
            .filter(move |(_, k)| *k == key)
            .map(|(p, _)| *p)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::ipam::Protocol;

    fn n(
        name: &str,
        ready: bool,
        excluded: bool,
        internal: &[&str],
        external: &[&str],
    ) -> NodeView {
        NodeView {
            name: name.to_owned(),
            ready,
            excluded,
            internal: internal.iter().map(|s| s.parse().unwrap()).collect(),
            external: external.iter().map(|s| s.parse().unwrap()).collect(),
        }
    }

    #[test]
    fn eligible_nodes_external_first_local_filtered() {
        let nodes = vec![
            n("b", true, false, &["10.0.0.2", "fd00::2"], &[]),
            n("a", true, false, &["10.0.0.1"], &["203.0.113.1"]),
            n("c", false, false, &["10.0.0.3"], &[]),
            n("d", true, true, &["10.0.0.4"], &[]),
        ];
        let v4 = FamilyPolicy::Single(Family::V4);
        let got: Vec<String> = ingress(&nodes, v4, None)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(got, ["10.0.0.2", "203.0.113.1"]);
        let local = BTreeSet::from(["b".to_owned()]);
        assert_eq!(ingress(&nodes, v4, Some(&local)).len(), 1);
        let dual = ingress(&nodes, FamilyPolicy::PreferDual(Family::V6), None);
        assert_eq!(
            dual.first().map(ToString::to_string).as_deref(),
            Some("fd00::2")
        );
        assert_eq!(dual.len(), 3);
    }

    #[test]
    fn port_book_is_all_or_nothing() {
        let tcp = |port| PortKey {
            protocol: Protocol::Tcp,
            port,
        };
        let mut b = PortBook::new([tcp(22)].into(), vec![(30000, 32767)]);
        let (a, c) = (SvcKey::new("ns", "a"), SvcKey::new("ns", "c"));
        b.claim(&a, &[tcp(80), tcp(443)].into()).unwrap();
        assert!(matches!(
            b.claim(&c, &[tcp(8080), tcp(80)].into()),
            Err(PortError::Taken { .. })
        ));
        assert_eq!(b.owner(tcp(8080)), None);
        assert!(matches!(
            b.claim(&c, &[tcp(22)].into()),
            Err(PortError::Reserved(_))
        ));
        assert!(matches!(
            b.claim(&c, &[tcp(30080)].into()),
            Err(PortError::Reserved(_))
        ));
        b.release(&a);
        b.claim(&c, &[tcp(80)].into()).unwrap();
        assert_eq!(b.owner(tcp(80)), Some(&c));
    }
}
