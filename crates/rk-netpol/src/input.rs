//! Compiler inputs: the few Pod and Namespace facts NetworkPolicy depends on.

use std::collections::BTreeMap;
use std::net::IpAddr;

use rk_api_core::core_v1::{Namespace, Pod};

/// Label every namespace carries (`kubernetes.io/metadata.name`, set by the
/// apiserver since v1.22); synthesized for namespaces the compiler has not seen.
pub const NAMESPACE_NAME_LABEL: &str = "kubernetes.io/metadata.name";

/// L4 protocol a NetworkPolicy port can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protocol {
    /// `TCP` (the API default).
    Tcp,
    /// `UDP`.
    Udp,
    /// `SCTP`.
    Sctp,
}

impl Protocol {
    /// Parses the API spelling; `None` (absent) defaults to TCP like
    /// `SetDefaults_NetworkPolicyPort`. Unknown spellings return `None`.
    #[must_use]
    pub fn from_api(s: Option<&str>) -> Option<Self> {
        match s {
            None | Some("TCP") => Some(Self::Tcp),
            Some("UDP") => Some(Self::Udp),
            Some("SCTP") => Some(Self::Sctp),
            Some(_) => None,
        }
    }

    /// IANA protocol number (`meta l4proto` in nftables).
    #[must_use]
    pub fn number(self) -> u8 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
            Self::Sctp => 132,
        }
    }
}

/// A named container port (`containers[].ports[].name`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NamedPort {
    /// Port name (IANA_SVC_NAME).
    pub name: String,
    /// Port protocol.
    pub protocol: Protocol,
    /// Container port number.
    pub port: u16,
}

/// The NetworkPolicy-relevant view of one Pod.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PodInfo {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// `spec.nodeName` (empty while unscheduled).
    pub node_name: String,
    /// `metadata.labels`.
    pub labels: BTreeMap<String, String>,
    /// `status.podIPs` (falls back to `status.podIP`).
    pub ips: Vec<IpAddr>,
    /// `spec.hostNetwork`: such pods are never selected or matched as peers,
    /// because their traffic is the node's own traffic (upstream leaves this
    /// undefined; kube-router and Calico both exempt them).
    pub host_network: bool,
    /// Named ports of regular and init containers (sidecars can serve).
    pub named_ports: Vec<NamedPort>,
}

impl PodInfo {
    /// Extracts the policy view; `None` for pods in a terminal phase, whose
    /// IPs may already belong to a new pod.
    #[must_use]
    pub fn from_pod(pod: &Pod) -> Option<Self> {
        if matches!(pod.status.phase.as_str(), "Succeeded" | "Failed") {
            return None;
        }
        let mut ips: Vec<IpAddr> = pod
            .status
            .pod_ips
            .iter()
            .filter_map(|p| p.ip.parse().ok())
            .collect();
        if ips.is_empty() {
            ips.extend(pod.status.pod_ip.parse::<IpAddr>().ok());
        }
        let containers = pod.spec.containers.iter().flatten();
        let mut named_ports: Vec<NamedPort> = containers
            .chain(&pod.spec.init_containers)
            .flat_map(|c| &c.ports)
            .filter(|p| !p.name.is_empty())
            .filter_map(|p| {
                let protocol = if p.protocol.is_empty() {
                    Some(Protocol::Tcp)
                } else {
                    Protocol::from_api(Some(&p.protocol))
                }?;
                Some(NamedPort {
                    name: p.name.clone(),
                    protocol,
                    port: u16::try_from(p.container_port).ok()?,
                })
            })
            .collect();
        named_ports.sort();
        named_ports.dedup();
        Some(Self {
            namespace: pod.metadata.namespace.clone(),
            name: pod.metadata.name.clone(),
            node_name: pod.spec.node_name.clone(),
            labels: pod.metadata.labels.clone().unwrap_or_default(),
            ips,
            host_network: pod.spec.host_network,
            named_ports,
        })
    }

    /// Port number of the named port `name`/`protocol`, if the pod has one.
    #[must_use]
    pub fn resolve_named(&self, name: &str, protocol: Protocol) -> Option<u16> {
        self.named_ports
            .iter()
            .find(|p| p.name == name && p.protocol == protocol)
            .map(|p| p.port)
    }
}

/// The NetworkPolicy-relevant view of one Namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamespaceInfo {
    /// Name.
    pub name: String,
    /// `metadata.labels`.
    pub labels: BTreeMap<String, String>,
}

impl NamespaceInfo {
    /// Extracts the policy view.
    #[must_use]
    pub fn from_namespace(ns: &Namespace) -> Self {
        Self {
            name: ns.metadata.name.clone(),
            labels: ns.metadata.labels.clone().unwrap_or_default(),
        }
    }

    /// A namespace not (yet) in the informer cache: only the name label.
    #[must_use]
    pub fn synthesized(name: &str) -> Self {
        let labels = BTreeMap::from([(NAMESPACE_NAME_LABEL.to_owned(), name.to_owned())]);
        Self {
            name: name.to_owned(),
            labels,
        }
    }
}
