//! Pure dispatch oracle over a compiled [`ProxyState`]: what the generated
//! `nf_tables` ruleset does with the first packet of a new flow.
//!
//! [`dispatch`] mirrors the rules [`crate::ProxyNftApplier`] installs, in hook
//! order:
//!
//! 1. **NAT** (`prerouting`/`output`, priority `-110`, chain `disp_nat_g<N>`):
//!    the exact VIP verdict map (ClusterIP, ExternalIP, LoadBalancer ingress),
//!    then the single-backend VIP map, then the NodePort verdict map, but only
//!    when the destination passes the NodePort guard ([`NodePortGuard`]: not
//!    from the Tailscale interface, not in the Tailscale CGNAT/ULA ranges, and
//!    either in the effective `node_port_addresses` when that list is
//!    configured or `fib daddr type local` otherwise). A VIP that is only in a
//!    reject or drop set is not in the NAT maps, so it does not shadow a NodePort
//!    with the same number. An entry chain applies `loadBalancerSourceRanges`
//!    (`NF_DROP` outside them), then the `externalTrafficPolicy: Local` split
//!    (pod-CIDR and host-local sources to the cluster-wide endpoints, or
//!    `return` when there are none; other sources to node-local endpoints, or
//!    `NF_DROP`), then a DNAT to any endpoint of the selected list (numgen or
//!    a ClientIP affinity hit, which only ever picks a current endpoint). A
//!    `return` leaves the NAT chain, so a later NodePort rule is not tried.
//! 2. **Filter** (`filter_prerouting`/`filter_output`, priority `0`, chain
//!    `disp_filter_g<N>`), on the packet as NAT left it: the VIP and NodePort
//!    drop sets, then the VIP and NodePort reject sets.
//!
//! The integration suite pins this function to the generated rules: it runs a
//! test interpreter over the fake backend's installed ruleset for a matrix of
//! models and packets and requires the same outcome set.
//!

use std::collections::BTreeSet;
use std::net::IpAddr;

use rk_proxy_model::{
    BackendEndpoint, DispatchKey, DispatchTarget, IpCidr, IpFamily, Ipv4Cidr, Ipv6Cidr, Protocol,
    ProxyConfig, ProxyState, ServicePortRule, SessionAffinity, TrafficClass, TrafficPolicy,
};

use crate::conntrack::LocalRouteTable;

/// Host address classification used by `fib daddr type local` and
/// `fib saddr type local`.
pub trait LocalAddrs {
    /// Returns whether `ip` is a local address of this host (`RTN_LOCAL`).
    fn is_local(&self, ip: IpAddr) -> bool;
}

impl LocalAddrs for LocalRouteTable {
    fn is_local(&self, ip: IpAddr) -> bool {
        Self::is_local(self, ip)
    }
}

impl<F: Fn(IpAddr) -> bool> LocalAddrs for F {
    fn is_local(&self, ip: IpAddr) -> bool {
        self(ip)
    }
}

/// The first packet of a new flow, as the dispatch rules see it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Packet {
    /// Source address.
    pub src: IpAddr,
    /// Destination address (its family selects the IPv4 or IPv6 rules).
    pub dst: IpAddr,
    /// Transport protocol.
    pub protocol: Protocol,
    /// Destination port.
    pub dport: u16,
    /// Whether the packet arrived on the Tailscale interface (`iifname`).
    /// Conntrack does not record the input interface, so the UDP judge always
    /// passes `false`: see [`udp_flow_is_served`].
    pub from_tailscale: bool,
}

/// Why the ruleset dropped a packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DropReason {
    /// Outside the frontend's `loadBalancerSourceRanges` (an access restriction).
    SourceRange,
    /// `externalTrafficPolicy: Local` with no endpoint to send the source to.
    NoEndpoints,
}

/// One possible fate of a packet (numgen makes a DNAT nondeterministic).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Outcome {
    /// Translated to this backend and accepted.
    Dnat(BackendEndpoint),
    /// Dropped.
    Drop(DropReason),
    /// Rejected (ICMP unreachable, or a TCP reset).
    Reject,
    /// Neither translated nor dropped: not ours.
    Untouched,
}

/// Result of [`dispatch`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Dispatch {
    /// The dispatch entry that decided the outcome, if any.
    pub frontend: Option<(DispatchKey, DispatchTarget)>,
    /// Every outcome the ruleset can produce for the packet.
    pub outcomes: BTreeSet<Outcome>,
}

/// The guard every NodePort rule applies before its `l4proto . dport` lookup.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NodePortGuard {
    /// Tailscale exclusion (`iifname != <tailscale>` and these destination
    /// ranges), when `exclude_cgnat_from_nodeport` is set.
    pub tailscale_exclusion: Option<(Ipv4Cidr, Ipv6Cidr)>,
    /// `Some(effective addresses)` when `node_port_addresses` is configured
    /// (the rules match the set even when CGNAT filtering emptied it), `None`
    /// for `fib daddr type local`.
    pub addresses: Option<BTreeSet<IpAddr>>,
}

impl NodePortGuard {
    /// Returns the guard the rules compiled from `config` apply.
    #[must_use]
    pub fn of(config: &ProxyConfig) -> Self {
        let tailscale_exclusion = config
            .tailscale
            .exclude_cgnat_from_nodeport
            .then_some((config.tailscale.cgnat_v4, config.tailscale.cgnat_v6));
        let addresses = (!config.node_port_addresses.is_empty())
            .then(|| config.effective_node_port_addresses().into_iter().collect());
        Self {
            tailscale_exclusion,
            addresses,
        }
    }

    /// Returns whether a packet to `dst` passes the guard.
    #[must_use]
    pub fn admits(&self, local: &impl LocalAddrs, dst: IpAddr, from_tailscale: bool) -> bool {
        if let Some((cgnat_v4, cgnat_v6)) = self.tailscale_exclusion {
            let in_cgnat = match dst {
                IpAddr::V4(v4) => cgnat_v4.contains(v4),
                IpAddr::V6(v6) => cgnat_v6.contains(v6),
            };
            if from_tailscale || in_cgnat {
                return false;
            }
        }
        match &self.addresses {
            Some(addresses) => addresses.contains(&dst),
            None => local.is_local(dst),
        }
    }
}

/// How the applier installs one dispatch entry (mirrors
/// `queue_install_dispatch_for_config`).
enum Installed<'a> {
    /// Filter-stage drop set only.
    DropSet,
    /// Filter-stage reject set only.
    RejectSet,
    /// Single-backend VIP map (NAT stage).
    Single(BackendEndpoint),
    /// Verdict-map goto into an entry chain (NAT stage).
    Chain {
        source_ranges: &'a [IpCidr],
        body: Body<'a>,
    },
}

enum Body<'a> {
    Dnat(&'a [BackendEndpoint]),
    LocalSplit {
        cluster_cidrs: Vec<IpCidr>,
        cluster: &'a [BackendEndpoint],
        external: &'a [BackendEndpoint],
    },
}

impl Installed<'_> {
    /// Whether the key is in the filter-stage reject set (a Local split with no
    /// cluster-wide endpoints is in both the verdict map and the reject set).
    fn in_reject_set(&self) -> bool {
        match self {
            Self::RejectSet => true,
            Self::Chain {
                body: Body::LocalSplit { cluster, .. },
                ..
            } => cluster.is_empty(),
            _ => false,
        }
    }
}

fn family_cluster_cidrs(config: &ProxyConfig, family: IpFamily) -> Vec<IpCidr> {
    config
        .cluster_cidrs
        .iter()
        .copied()
        .filter(|c| {
            matches!(
                (family, c),
                (IpFamily::V4, IpCidr::V4(_)) | (IpFamily::V6, IpCidr::V6(_))
            )
        })
        .collect()
}

fn installed<'a>(
    config: &ProxyConfig,
    key: DispatchKey,
    target: &'a DispatchTarget,
    rule: &'a ServicePortRule,
) -> Installed<'a> {
    let cluster_cidrs = family_cluster_cidrs(config, key.family());
    if target.traffic_class == TrafficClass::External
        && rule.external_traffic_policy == TrafficPolicy::Local
    {
        if rule.cluster_endpoints.is_empty()
            && rule.external_endpoints.is_empty()
            && cluster_cidrs.is_empty()
        {
            return Installed::DropSet;
        }
        return Installed::Chain {
            source_ranges: &target.source_ranges,
            body: Body::LocalSplit {
                cluster_cidrs,
                cluster: &rule.cluster_endpoints,
                external: &rule.external_endpoints,
            },
        };
    }
    let endpoints = rule.endpoints_for(target.traffic_class);
    if endpoints.is_empty() {
        return Installed::RejectSet;
    }
    if let [only] = endpoints {
        if matches!(key, DispatchKey::Vip { .. })
            && target.traffic_class == TrafficClass::Internal
            && rule.session_affinity == SessionAffinity::None
            && target.source_ranges.is_empty()
        {
            return Installed::Single(*only);
        }
    }
    Installed::Chain {
        source_ranges: &target.source_ranges,
        body: Body::Dnat(endpoints),
    }
}

/// Result of running an entry chain.
enum ChainResult {
    Terminal(BTreeSet<Outcome>),
    /// `return`: leave the NAT dispatch chain untranslated.
    Return,
}

fn run_chain(
    source_ranges: &[IpCidr],
    body: &Body<'_>,
    local: &impl LocalAddrs,
    src: IpAddr,
) -> ChainResult {
    let dnat_all = |eps: &[BackendEndpoint]| {
        ChainResult::Terminal(eps.iter().map(|&b| Outcome::Dnat(b)).collect())
    };
    if !source_ranges.is_empty() && !source_ranges.iter().any(|c| c.contains(src)) {
        return ChainResult::Terminal(BTreeSet::from([Outcome::Drop(DropReason::SourceRange)]));
    }
    match body {
        Body::Dnat(endpoints) => dnat_all(endpoints),
        Body::LocalSplit {
            cluster_cidrs,
            cluster,
            external,
        } => {
            if cluster_cidrs.iter().any(|c| c.contains(src)) || local.is_local(src) {
                if cluster.is_empty() {
                    ChainResult::Return
                } else {
                    dnat_all(cluster)
                }
            } else if external.is_empty() {
                ChainResult::Terminal(BTreeSet::from([Outcome::Drop(DropReason::NoEndpoints)]))
            } else {
                dnat_all(external)
            }
        }
    }
}

struct Lookup<'a> {
    state: &'a ProxyState,
    guard: NodePortGuard,
}

impl<'a> Lookup<'a> {
    fn entry(&self, key: DispatchKey) -> Option<(&'a DispatchTarget, &'a ServicePortRule)> {
        let map = match key.family() {
            IpFamily::V4 => &self.state.dispatch_v4,
            IpFamily::V6 => &self.state.dispatch_v6,
        };
        let target = map.get(&key)?;
        let rule = self.state.services.get(&target.service)?;
        Some((target, rule))
    }

    /// The VIP key and, when the destination passes the guard, the NodePort key.
    fn keys(&self, local: &impl LocalAddrs, pkt: &Packet) -> (DispatchKey, Option<DispatchKey>) {
        let vip = DispatchKey::Vip {
            ip: pkt.dst,
            protocol: pkt.protocol,
            port: pkt.dport,
        };
        let node_port = self
            .guard
            .admits(local, pkt.dst, pkt.from_tailscale)
            .then_some(DispatchKey::NodePort {
                family: IpFamily::of_ip(pkt.dst),
                protocol: pkt.protocol,
                port: pkt.dport,
            });
        (vip, node_port)
    }

    /// Filter stage: drop sets (VIP, NodePort), then reject sets (VIP, NodePort).
    fn filter(&self, local: &impl LocalAddrs, pkt: &Packet) -> Option<(DispatchKey, Outcome)> {
        let (vip, node_port) = self.keys(local, pkt);
        let candidates = [Some(vip), node_port];
        let config = &self.state.config;
        let installed_at = |key: DispatchKey| {
            self.entry(key)
                .map(|(target, rule)| installed(config, key, target, rule))
        };
        for key in candidates.into_iter().flatten() {
            if matches!(installed_at(key), Some(Installed::DropSet)) {
                return Some((key, Outcome::Drop(DropReason::NoEndpoints)));
            }
        }
        for key in candidates.into_iter().flatten() {
            if installed_at(key).is_some_and(|i| i.in_reject_set()) {
                return Some((key, Outcome::Reject));
            }
        }
        None
    }

    /// NAT stage: the first verdict-map or single-map hit decides.
    fn nat(&self, local: &impl LocalAddrs, pkt: &Packet) -> Option<(DispatchKey, ChainResult)> {
        let (vip, node_port) = self.keys(local, pkt);
        for key in [Some(vip), node_port].into_iter().flatten() {
            let Some((target, rule)) = self.entry(key) else {
                continue;
            };
            match installed(&self.state.config, key, target, rule) {
                Installed::DropSet | Installed::RejectSet => {}
                Installed::Single(only) => {
                    return Some((
                        key,
                        ChainResult::Terminal(BTreeSet::from([Outcome::Dnat(only)])),
                    ));
                }
                Installed::Chain {
                    source_ranges,
                    body,
                } => return Some((key, run_chain(source_ranges, &body, local, pkt.src))),
            }
        }
        None
    }

    fn frontend(&self, key: DispatchKey) -> Option<(DispatchKey, DispatchTarget)> {
        self.entry(key).map(|(target, _)| (key, target.clone()))
    }
}

/// Returns what the ruleset compiled from `state` does with `pkt`, the first
/// packet of a new flow, given the host's local addresses.
#[must_use]
pub fn dispatch(state: &ProxyState, local: &impl LocalAddrs, pkt: &Packet) -> Dispatch {
    let lookup = Lookup {
        state,
        guard: NodePortGuard::of(&state.config),
    };
    match lookup.nat(local, pkt) {
        Some((key, ChainResult::Terminal(nat_outcomes))) => {
            // The filter stage sees each translated packet; a DNAT onto a
            // destination in a drop or reject set does not get through.
            let outcomes = nat_outcomes
                .into_iter()
                .map(|outcome| match outcome {
                    Outcome::Dnat(backend) => {
                        let translated = Packet {
                            dst: backend.ip,
                            dport: backend.port,
                            ..*pkt
                        };
                        lookup
                            .filter(local, &translated)
                            .map_or(outcome, |(_, filtered)| filtered)
                    }
                    other => other,
                })
                .collect();
            Dispatch {
                frontend: lookup.frontend(key),
                outcomes,
            }
        }
        // A `return` leaves the NAT chain untranslated, as does no NAT match.
        Some((_, ChainResult::Return)) | None => match lookup.filter(local, pkt) {
            Some((key, outcome)) => Dispatch {
                frontend: lookup.frontend(key),
                outcomes: BTreeSet::from([outcome]),
            },
            None => Dispatch {
                frontend: None,
                outcomes: BTreeSet::from([Outcome::Untouched]),
            },
        },
    }
}
