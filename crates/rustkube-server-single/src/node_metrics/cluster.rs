//! F-173: the built-in `metrics.k8s.io` covers every node, not only the
//! server's own.
//!
//! Like upstream metrics-server, each Node's kubelet `/metrics/resource` is a
//! source ([`rk_metrics_api::KubeletHttpsSource`]): dialed at the preferred
//! `status.addresses` entry (the node proxy's order, `InternalIP` first) and
//! `status.daemonEndpoints.kubeletEndpoint.Port`, verified against the
//! cluster CA for that IP. The server's own node keeps its in-process
//! [`super::LocalNodeSource`], matched by node NAME only: a co-hosted agent
//! shares the server's IP and differs only in its port.
//!
//! This module is the pure part: [`plan_targets`] (Nodes → scrape targets),
//! [`SourceSet`] (targets → the engine's source list, rebuilt only when the
//! targets change, unchanged sources reused) and [`ScrapeHealth`] (one log
//! line per node state change, never one per scrape). A node that cannot be
//! scraped — no usable address, a pending serving CSR, unreachable — is
//! simply absent from `metrics.k8s.io`, as upstream: never a request error.
//!
//! Nothing here is persisted: metrics stay memory-only.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use rk_api_core::Node;
use rk_metrics_api::MetricsSource;

/// A shared scrape source.
pub type SourceRef = Arc<dyn MetricsSource>;

/// Kubelet port of a Node that publishes none (upstream's default).
pub const DEFAULT_KUBELET_PORT: u16 = 10250;

/// One remote node's kubelet scrape target.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct KubeletTarget {
    /// Node name (the identity the readings are filed under).
    pub node: String,
    /// Kubelet endpoint.
    pub addr: SocketAddr,
}

/// Returns `true` iff `ip` is a global-unicast address eligible for remote
/// kubelet scraping: rejects loopback, link-local (including cloud metadata
/// `169.254.169.254`), unspecified, multicast, broadcast, and IPv4-mapped IPv6
/// addresses to prevent SSRF via forged `Node.status.addresses`.
#[must_use]
pub fn is_global_unicast_kubelet_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_link_local())
        }
        IpAddr::V6(v6) => {
            if v6.to_ipv4_mapped().is_some() {
                return false;
            }
            let link_local = (v6.segments().first().copied().unwrap_or(0) & 0xffc0) == 0xfe80;
            !(v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() || link_local)
        }
    }
}

fn is_allowed_kubelet_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    if allow_loopback && ip.is_loopback() {
        return true;
    }
    is_global_unicast_kubelet_ip(ip)
}

/// The kubelet endpoint of `node`: the first `preferred` address type with
/// a global-unicast IP address (a `Hostname`-only node or one advertising only
/// loopback / link-local / multicast / unspecified / IPv4-mapped IPv6 addresses
/// has no target), and the published kubelet port, else [`DEFAULT_KUBELET_PORT`].
#[must_use]
pub fn kubelet_target(node: &Node, preferred: &[&str]) -> Option<KubeletTarget> {
    kubelet_target_with_loopback(node, preferred, false)
}

/// Like [`kubelet_target`], with an explicit opt-in (`allow_loopback`) for
/// co-hosted loopback test harnesses (`127.0.0.0/8`, `::1`). Link-local,
/// unspecified, multicast, broadcast, and IPv4-mapped IPv6 addresses are
/// always rejected.
#[must_use]
pub fn kubelet_target_with_loopback(
    node: &Node,
    preferred: &[&str],
    allow_loopback: bool,
) -> Option<KubeletTarget> {
    let addrs = &node.status.addresses;
    let ip = preferred.iter().find_map(|t| {
        addrs.iter().filter(|a| a.type_ == *t).find_map(|a| {
            a.address
                .parse::<IpAddr>()
                .ok()
                .filter(|ip| is_allowed_kubelet_ip(*ip, allow_loopback))
        })
    })?;
    let port = u16::try_from(node.status.daemon_endpoints.kubelet_endpoint.port)
        .ok()
        .filter(|&p| p != 0)
        .unwrap_or(DEFAULT_KUBELET_PORT);
    Some(KubeletTarget {
        node: node.metadata.name.clone(),
        addr: SocketAddr::new(ip, port),
    })
}

/// Scrape targets of every Node except `local` (by name), sorted by node.
#[must_use]
pub fn plan_targets<'a>(
    nodes: impl IntoIterator<Item = &'a Node>,
    local: Option<&str>,
    preferred: &[&str],
) -> Vec<KubeletTarget> {
    plan_targets_with_loopback(nodes, local, preferred, false)
}

/// Like [`plan_targets`], forwarding `allow_loopback` to
/// [`kubelet_target_with_loopback`].
#[must_use]
pub fn plan_targets_with_loopback<'a>(
    nodes: impl IntoIterator<Item = &'a Node>,
    local: Option<&str>,
    preferred: &[&str],
    allow_loopback: bool,
) -> Vec<KubeletTarget> {
    let mut out: Vec<KubeletTarget> = nodes
        .into_iter()
        .filter(|n| !n.metadata.name.is_empty() && Some(n.metadata.name.as_str()) != local)
        .filter_map(|n| kubelet_target_with_loopback(n, preferred, allow_loopback))
        .collect();
    out.sort();
    out.dedup_by(|a, b| a.node == b.node);
    out
}

/// The engine's sources: the optional local one plus one per remote target.
pub struct SourceSet {
    local: Option<SourceRef>,
    remote: BTreeMap<String, (SocketAddr, SourceRef)>,
}

impl core::fmt::Debug for SourceSet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SourceSet")
            .field(
                "local",
                &self.local.as_ref().map(|s| s.node_name().to_owned()),
            )
            .field(
                "remote",
                &self
                    .remote
                    .iter()
                    .map(|(n, (a, _))| (n, a))
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl SourceSet {
    /// A set with only `local` (none on an HA voter without a kubelet).
    #[must_use]
    pub fn new(local: Option<SourceRef>) -> Self {
        Self {
            local,
            remote: BTreeMap::new(),
        }
    }

    /// Applies `plan`: the full source list when it changed anything, else
    /// `None`. A target whose node and address are unchanged keeps its
    /// source (and connector); `make` builds the new ones.
    pub fn update(
        &mut self,
        plan: Vec<KubeletTarget>,
        mut make: impl FnMut(&KubeletTarget) -> SourceRef,
    ) -> Option<Vec<SourceRef>> {
        let unchanged = plan.len() == self.remote.len()
            && plan
                .iter()
                .all(|t| self.remote.get(&t.node).is_some_and(|(a, _)| *a == t.addr));
        if unchanged {
            return None;
        }
        let mut old = core::mem::take(&mut self.remote);
        for t in plan {
            let src = match old.remove(&t.node) {
                Some((addr, src)) if addr == t.addr => src,
                _ => make(&t),
            };
            self.remote.insert(t.node, (t.addr, src));
        }
        Some(self.sources())
    }

    /// Every source: the local one first, then the remote ones by node.
    #[must_use]
    pub fn sources(&self) -> Vec<SourceRef> {
        self.local
            .iter()
            .cloned()
            .chain(self.remote.values().map(|(_, s)| Arc::clone(s)))
            .collect()
    }

    /// Whether `node` has a source.
    #[must_use]
    pub fn covers(&self, node: &str) -> bool {
        self.remote.contains_key(node) || self.local.as_ref().is_some_and(|s| s.node_name() == node)
    }
}

/// A node's scrape state changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HealthChange {
    /// Its scrapes started failing: it is omitted from `metrics.k8s.io`.
    Failing {
        /// Node.
        node: String,
        /// The scrape error that started it.
        error: String,
    },
    /// It scrapes again.
    Recovered {
        /// Node.
        node: String,
    },
}

/// Per-node scrape state, so a failing node is logged once when it starts
/// failing and once when it recovers — not at every (HPA-cadence) scrape.
#[derive(Debug, Default)]
pub struct ScrapeHealth {
    failing: BTreeSet<String>,
}

impl ScrapeHealth {
    /// The state changes since the last call, from the engine's current
    /// per-node errors. A failing node that lost its source (deleted) is
    /// forgotten silently.
    pub fn observe(
        &mut self,
        errors: &BTreeMap<String, String>,
        covered: impl Fn(&str) -> bool,
    ) -> Vec<HealthChange> {
        let mut out = Vec::new();
        for (node, error) in errors {
            if covered(node) && self.failing.insert(node.clone()) {
                out.push(HealthChange::Failing {
                    node: node.clone(),
                    error: error.clone(),
                });
            }
        }
        self.failing.retain(|node| {
            if errors.contains_key(node) && covered(node) {
                return true;
            }
            if covered(node) {
                out.push(HealthChange::Recovered { node: node.clone() });
            }
            false
        });
        out
    }
}

#[cfg(test)]
mod tests;
