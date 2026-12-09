//! The default pod network of a node that uses the server-written CNI
//! config ([`crate::default_cni`]): the server's own node and every
//! `rustkube agent` worker without a user-supplied CNI config.
//!
//! [`run`] watches the Nodes and
//! 1. (workers) waits for its own Node's `spec.podCIDR` (assigned by the
//!    node controller, [`crate::node_ipam`]) and writes the default conflist
//!    over it (ptp + host-local + portmap): until then the kubelet reports
//!    `NetworkReady=false` and the Node stays `NotReady`;
//! 2. (host-gw) keeps one main-table route `<peer podCIDR> via <peer
//!    InternalIP>` per other Node, tagged [`RTPROT_RUSTKUBE`] so only these
//!    routes are ever replaced or deleted ([`diff_routes`]). A peer whose
//!    InternalIP is not on a directly connected subnet ([`on_link`]) gets no
//!    (broken) route; the problem is logged and posted as a Warning Event on
//!    this Node ([`REASON_POD_NETWORK_UNROUTABLE`]): the default pod network
//!    needs all nodes on one L2 segment, otherwise use `--cni-conf-dir` with
//!    a multi-node CNI.
//!
//! 3. (egress) keeps the node's pod masquerade rule ([`crate::pod_masq`]:
//!    pod sources to destinations outside the pod ranges only, so pod ->
//!    pod traffic across nodes keeps its source IP), installed before the
//!    conflist is written.
//!
//! A *route-only peer* (an empty `node_name`: a `--disable-agent` server /
//! HA voter of a cluster with joined workers, [`route_only_peer`]) has no
//! podCIDR, conflist or pods: it only keeps the host-gw routes so the
//! control plane reaches worker pods (webhooks, aggregated APIs, `kubectl
//! port-forward` targets), with the same on-link check (logged, no Event).
//!
//! Every podCIDR is checked against the trusted pod network policy
//! ([`NodeNetworkConfig::pod_network`]: the server's `--pod-cidr` /
//! `--node-cidr-mask-size`, or what a worker reads from
//! `kube-system/rustkube-node-config`) before anything is programmed
//! (F-126): a peer range that is not exactly one node block inside the
//! cluster pod network, or that overlaps another valid peer's (ambiguous
//! owner), gets no route; this node's own range outside the cluster network
//! gets no conflist; the masquerade rule covers the cluster range only. A
//! Node object therefore cannot steer routes to unrelated traffic.
//!
//! F-158: losing that range later (the Node deleted, its podCIDR cleared,
//! a collision with another Node) quiesces new pod allocations on every
//! pass, on workers and the server's embedded node alike
//! ([`ConflistMode`]).
//!
//! A user-supplied CNI config always wins: then this never runs (no config,
//! no routes).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::time::Duration;

use rk_api_core::Node;
use rk_client_api::{Identity, RequestContext, RkClient};
use rk_informer::{
    InformerConfig, OverflowPolicy, SharedInformerFactory, ShutdownSignal, SubscriptionConfig,
};
use rk_kubelet::api::NodeObj;

use crate::config::{Ipv4Cidr, ServerConfig};
use crate::default_cni::{WriteOutcome, conf_dir, remove_owned, render, write_owned};
use crate::log;
use crate::node_ipam::{NodeCidrPolicy, parse_pod_cidr, post_node_event};

/// `rtm_protocol` of the routes this module owns (`ip route ... proto 82`;
/// unused by the well-known routing daemons of `/etc/iproute2/rt_protos`).
pub const RTPROT_RUSTKUBE: u8 = 82;
/// Event reason: a peer's pod CIDR cannot be routed from this node.
pub const REASON_POD_NETWORK_UNROUTABLE: &str = "DefaultPodNetworkUnroutable";
/// Main routing table.
pub const RT_TABLE_MAIN: u32 = 254;
/// Local routing table (this host's own addresses).
pub const RT_TABLE_LOCAL: u32 = 255;
const RTN_UNICAST: u8 = 1;
const RTN_LOCAL: u8 = 2;
const AF_INET: u8 = 2;
/// Re-check routes this often even without a Node change (link changes,
/// routes deleted by hand).
const RESYNC: Duration = Duration::from_secs(30);
const RETRY: Duration = Duration::from_secs(5);

/// One IPv4 kernel route (the fields route reconciliation reads).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostRoute {
    /// Routing table.
    pub table: u32,
    /// `rtm_protocol`.
    pub protocol: u8,
    /// `rtm_type` (`1` unicast, `2` local).
    pub route_type: u8,
    /// Destination network (`None`: default route).
    pub dst: Option<Ipv4Addr>,
    /// Destination prefix length.
    pub dst_len: u8,
    /// Next hop.
    pub gateway: Option<Ipv4Addr>,
    /// Output interface.
    pub oif: Option<u32>,
    /// `RTNH_F_ONLINK`.
    pub onlink: bool,
    /// Preferred source.
    pub prefsrc: Option<Ipv4Addr>,
}

impl HostRoute {
    fn contains(&self, ip: Ipv4Addr) -> bool {
        let net = self.dst.map_or(0, u32::from);
        let mask = if self.dst_len == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(self.dst_len.min(32)))
        };
        u32::from(ip) & mask == net & mask
    }

    /// From a kernel route (IPv4 only).
    #[must_use]
    pub fn from_kernel(r: &rk_cni::KernelRoute) -> Option<Self> {
        if r.family != AF_INET {
            return None;
        }
        let v4 = |ip: Option<IpAddr>| match ip {
            Some(IpAddr::V4(a)) => Some(a),
            _ => None,
        };
        Some(Self {
            table: r.table,
            protocol: r.protocol,
            route_type: r.route_type,
            dst: v4(r.dst),
            dst_len: r.dst_len,
            gateway: v4(r.gateway),
            oif: r.oif,
            onlink: r.flags & rk_cni::overlay::RTNH_F_ONLINK != 0,
            prefsrc: v4(r.prefsrc),
        })
    }
}

/// How this host reaches an address ([`on_link`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OnLink {
    /// On a directly connected subnet: usable as a next hop.
    Direct,
    /// One of this host's own addresses.
    Local,
    /// Only through this router.
    Gateway(Ipv4Addr),
    /// No route at all.
    Unreachable,
}

/// Whether `ip` is a valid host-gw next hop given the host's routes: the
/// longest main-table unicast match must be a connected (gateway-less,
/// non-default) route. Routes tagged `own_protocol` are ignored.
#[must_use]
pub fn on_link(ip: Ipv4Addr, routes: &[HostRoute], own_protocol: u8) -> OnLink {
    if routes.iter().any(|r| {
        r.table == RT_TABLE_LOCAL
            && r.route_type == RTN_LOCAL
            && r.dst == Some(ip)
            && r.dst_len == 32
    }) {
        return OnLink::Local;
    }
    let best = routes
        .iter()
        .filter(|r| {
            r.table == RT_TABLE_MAIN
                && r.route_type == RTN_UNICAST
                && r.protocol != own_protocol
                && r.contains(ip)
        })
        .max_by_key(|r| r.dst_len);
    match best {
        None => OnLink::Unreachable,
        Some(r) => match r.gateway {
            Some(gw) => OnLink::Gateway(gw),
            None if r.dst_len > 0 => OnLink::Direct,
            None => OnLink::Unreachable,
        },
    }
}

/// Another Node as the route reconciler sees it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerNode {
    /// Node name.
    pub name: String,
    /// `spec.podCIDR` (empty: not assigned yet).
    pub pod_cidr: String,
    /// First IPv4 `InternalIP`.
    pub internal_ip: Option<Ipv4Addr>,
}

impl PeerNode {
    /// From a Node object.
    #[must_use]
    pub fn from_node(n: &Node) -> Self {
        let internal_ip = n
            .status
            .addresses
            .iter()
            .filter(|a| a.type_ == "InternalIP")
            .find_map(|a| a.address.parse::<Ipv4Addr>().ok());
        Self {
            name: n.metadata.name.clone(),
            pod_cidr: n.spec.pod_cidr.clone(),
            internal_ip,
        }
    }
}

/// A host-gw route: `dst via via`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct GatewayRoute {
    /// Peer pod CIDR network address.
    pub dst: Ipv4Addr,
    /// Peer pod CIDR prefix length.
    pub dst_len: u8,
    /// Peer `InternalIP`.
    pub via: Ipv4Addr,
}

/// Desired host-gw routes from this node (`own`) to `peers`, plus one
/// `(peer, message)` per peer that cannot be routed. Peers without a
/// podCIDR yet are skipped silently; so is, for a route-only peer (`own`
/// empty, no `own_cidr`), a worker on this very host.
#[must_use]
pub fn desired_routes(
    own: &str,
    own_cidr: Option<Ipv4Cidr>,
    policy: Option<NodeCidrPolicy>,
    peers: &[PeerNode],
    routes: &[HostRoute],
) -> (Vec<GatewayRoute>, Vec<(String, String)>) {
    let mut want = Vec::new();
    let mut problems = Vec::new();
    // Every other peer's valid range: two peers claiming overlapping ranges
    // are both refused (no unambiguous owner).
    let claimed: Vec<(&str, Ipv4Cidr)> = peers
        .iter()
        .filter(|p| p.name != own)
        .filter_map(|p| Some((p.name.as_str(), parse_pod_cidr(&p.pod_cidr)?)))
        .filter(|(_, c)| outside_policy(*c, policy).is_none())
        .collect();
    for p in peers {
        if p.name == own || p.pod_cidr.is_empty() {
            continue;
        }
        let Some(cidr) = parse_pod_cidr(&p.pod_cidr) else {
            problems.push((
                p.name.clone(),
                format!(
                    "peer node {} has spec.podCIDR {:?}, not an IPv4 CIDR: the default pod \
                     network routes IPv4 only",
                    p.name, p.pod_cidr
                ),
            ));
            continue;
        };
        if let Some(why) = outside_policy(cidr, policy) {
            problems.push((
                p.name.clone(),
                format!("peer node {} spec.podCIDR {cidr} {why}: not routed", p.name),
            ));
            continue;
        }
        if let Some((other, _)) = claimed
            .iter()
            .find(|(n, o)| *n != p.name && (o.contains_cidr(cidr) || cidr.contains_cidr(*o)))
        {
            problems.push((
                p.name.clone(),
                format!(
                    "peer node {} spec.podCIDR {cidr} overlaps peer node {other}'s: ambiguous \
                     owner, not routed",
                    p.name
                ),
            ));
            continue;
        }
        if own_cidr.is_some_and(|o| o.contains_cidr(cidr) || cidr.contains_cidr(o)) {
            problems.push((
                p.name.clone(),
                format!(
                    "peer node {} spec.podCIDR {cidr} overlaps this node's podCIDR: not routed",
                    p.name
                ),
            ));
            continue;
        }
        let Some(ip) = p.internal_ip else {
            problems.push((
                p.name.clone(),
                format!(
                    "peer node {} has no IPv4 InternalIP: its pods ({cidr}) are unreachable from \
                     this node",
                    p.name
                ),
            ));
            continue;
        };
        let detail = match on_link(ip, routes, RTPROT_RUSTKUBE) {
            OnLink::Direct => {
                want.push(GatewayRoute {
                    dst: cidr.addr,
                    dst_len: cidr.prefix,
                    via: ip,
                });
                continue;
            }
            // A route-only peer sharing a host with a worker reaches its
            // pods directly.
            OnLink::Local if own.is_empty() => continue,
            OnLink::Local => format!("{ip} is an address of this host"),
            OnLink::Gateway(gw) => format!("{ip} is only reachable through router {gw}"),
            OnLink::Unreachable => format!("there is no route to {ip}"),
        };
        problems.push((
            p.name.clone(),
            format!(
                "default pod network: cannot route peer node {}'s pods ({cidr}): {detail}. The \
                 default pod network (host-gw) needs all nodes on one L2 segment; use \
                 --cni-conf-dir with a multi-node CNI (e.g. an overlay) instead",
                p.name
            ),
        ));
    }
    want.sort_unstable();
    (want, problems)
}

/// F-141: why `node` must not hand out pod addresses from `own_cidr` (its
/// `spec.podCIDR`) on the default network (`None`: it may). It must be
/// exactly one node block of the trusted `policy` and overlap no other
/// Node's podCIDR (valid or not: those addresses may be in use there).
#[must_use]
pub fn own_block_problem(
    node: &str,
    own_cidr: &str,
    policy: Option<NodeCidrPolicy>,
    peers: &[PeerNode],
) -> Option<String> {
    let Some(own) = parse_pod_cidr(own_cidr) else {
        return Some(format!(
            "spec.podCIDR {own_cidr:?} is not an IPv4 CIDR: the default pod network is IPv4 only"
        ));
    };
    if policy.is_none() {
        return Some("no trusted cluster pod network policy".to_owned());
    }
    if let Some(why) = outside_policy(own, policy) {
        return Some(format!("spec.podCIDR {own} {why}"));
    }
    overlap_problem(node, own, peers)
}

/// F-158: [`own_block_problem`] for the server's embedded node
/// ([`ConflistMode::Pinned`]): only the range claimed (and validated) at
/// startup may be handed out, still inside the cluster pod network and
/// overlapping no other Node's podCIDR. A pre-IPAM multi-block claim
/// (F-131) stays allowed, as at startup.
#[must_use]
pub fn pinned_block_problem(
    node: &str,
    own_cidr: &str,
    claim: Option<&str>,
    policy: Option<NodeCidrPolicy>,
    peers: &[PeerNode],
) -> Option<String> {
    let Some(claim) = claim else {
        return Some("the local pod CIDR claim was withheld at startup".to_owned());
    };
    if own_cidr != claim {
        return Some(format!(
            "spec.podCIDR {own_cidr:?} is not the range {claim} this server claimed at startup"
        ));
    }
    let Some(own) = parse_pod_cidr(own_cidr) else {
        return Some(format!("spec.podCIDR {own_cidr:?} is not an IPv4 CIDR"));
    };
    if let Some(p) = policy.filter(|p| !p.cluster.contains_cidr(own)) {
        return Some(format!(
            "spec.podCIDR {own} is outside the cluster pod network {}",
            p.cluster
        ));
    }
    overlap_problem(node, own, peers)
}

/// Other Nodes whose podCIDR (valid or not) overlaps `own`.
fn overlap_problem(node: &str, own: Ipv4Cidr, peers: &[PeerNode]) -> Option<String> {
    let others: Vec<&str> = peers
        .iter()
        .filter(|p| p.name != node)
        .filter(|p| {
            parse_pod_cidr(&p.pod_cidr)
                .is_some_and(|c| c.contains_cidr(own) || own.contains_cidr(c))
        })
        .map(|p| p.name.as_str())
        .collect();
    (!others.is_empty()).then(|| {
        format!(
            "spec.podCIDR {own} overlaps the podCIDR of node(s) {}",
            others.join(", ")
        )
    })
}

/// Why `cidr` is not a node block of `policy` (`None`: it is, or no policy
/// is known).
fn outside_policy(cidr: Ipv4Cidr, policy: Option<NodeCidrPolicy>) -> Option<String> {
    let p = policy?;
    if !p.cluster.contains_cidr(cidr) {
        Some(format!("is outside the cluster pod network {}", p.cluster))
    } else if cidr.prefix != p.mask {
        Some(format!(
            "is not one /{} node block of the cluster pod network {}",
            p.mask, p.cluster
        ))
    } else {
        None
    }
}

/// Kernel changes that make the owned routes equal `desired`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RouteDiff {
    /// Install or replace (`NLM_F_REPLACE` swaps an owned route in place).
    pub install: Vec<GatewayRoute>,
    /// Owned routes to delete (their destination is no longer wanted).
    pub remove: Vec<(Ipv4Addr, u8)>,
    /// Desired routes left alone because a route someone else installed
    /// for that destination points elsewhere: `(wanted, existing via)`.
    pub foreign: Vec<(GatewayRoute, Option<Ipv4Addr>)>,
}

/// Diffs `desired` against the host's main-table IPv4 routes; only routes
/// tagged `own_protocol` are ever replaced or removed. A foreign route to
/// the same destination via the same next hop already satisfies a wish.
#[must_use]
pub fn diff_routes(desired: &[GatewayRoute], routes: &[HostRoute], own_protocol: u8) -> RouteDiff {
    let main = |r: &&HostRoute| r.table == RT_TABLE_MAIN && r.dst.is_some();
    let owned: BTreeMap<(Ipv4Addr, u8), Option<Ipv4Addr>> = routes
        .iter()
        .filter(main)
        .filter(|r| r.protocol == own_protocol)
        .filter_map(|r| Some(((r.dst?, r.dst_len), r.gateway)))
        .collect();
    let foreign: BTreeMap<(Ipv4Addr, u8), Option<Ipv4Addr>> = routes
        .iter()
        .filter(main)
        .filter(|r| r.protocol != own_protocol)
        .filter_map(|r| Some(((r.dst?, r.dst_len), r.gateway)))
        .collect();
    let wanted: BTreeSet<(Ipv4Addr, u8)> = desired.iter().map(|d| (d.dst, d.dst_len)).collect();
    let mut diff = RouteDiff::default();
    for d in desired {
        let key = (d.dst, d.dst_len);
        if owned.get(&key) == Some(&Some(d.via)) {
            continue;
        }
        match foreign.get(&key) {
            Some(gw) if *gw == Some(d.via) && !owned.contains_key(&key) => {}
            Some(gw) if !owned.contains_key(&key) => diff.foreign.push((*d, *gw)),
            _ => diff.install.push(*d),
        }
    }
    diff.remove = owned
        .keys()
        .filter(|k| !wanted.contains(k))
        .copied()
        .collect();
    diff
}

/// Which pod ranges the node's egress masquerade rule covers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Masquerade {
    /// No masquerade rule (route-only peers).
    Off,
    /// The cluster pod CIDR (`--pod-cidr`, known to the server).
    Cluster(Ipv4Cidr),
    /// Every Node's `spec.podCIDR` (workers, which do not know `--pod-cidr`).
    NodePodCidrs,
}

/// Whether a server is a route-only peer of the default pod network:
/// `--disable-agent` (incl. every HA voter) with joined workers, the
/// default network not opted out (`--no-default-cni` / `--cni-conf-dir` /
/// `--disable default-cni`).
#[must_use]
pub fn route_only_peer(cfg: &ServerConfig) -> bool {
    cfg.disable_agent && cfg.agent_join.is_some() && cfg.cni.default_config
}

/// [`NodeNetworkConfig`] of a route-only peer ([`route_only_peer`]).
#[must_use]
pub fn route_only_config(cfg: &ServerConfig) -> NodeNetworkConfig {
    NodeNetworkConfig {
        node_name: String::new(),
        data_dir: cfg.data_dir.clone(),
        conflist: ConflistMode::Off,
        routes: true,
        masquerade: Masquerade::Off,
        pod_network: cfg.node_cidr_policy().ok(),
        component: "rustkube-server",
    }
}

/// [`NodeNetworkConfig`] of the server's embedded node on the default
/// network: `claim` is what startup validated and wrote the conflist over
/// (`None`: withheld, [`ConflistMode::Pinned`]).
#[must_use]
pub fn embedded_config(cfg: &ServerConfig, claim: Option<&str>) -> NodeNetworkConfig {
    NodeNetworkConfig {
        node_name: cfg.node_name.clone(),
        data_dir: cfg.data_dir.clone(),
        conflist: ConflistMode::Pinned(claim.map(str::to_owned)),
        routes: cfg.agent_join.is_some(),
        masquerade: Masquerade::Cluster(cfg.pod_cidr),
        pod_network: cfg.node_cidr_policy().ok(),
        component: "rustkube-server",
    }
}

/// [`NodeNetworkConfig`] of a `rustkube agent` worker on the default
/// network, under the trusted pod network `policy` (F-126/F-140: a Node
/// object can neither widen nor narrow what is masqueraded).
#[must_use]
pub fn worker_config(
    node_name: &str,
    data_dir: PathBuf,
    policy: NodeCidrPolicy,
) -> NodeNetworkConfig {
    NodeNetworkConfig {
        node_name: node_name.to_owned(),
        data_dir,
        conflist: ConflistMode::Follow,
        routes: true,
        masquerade: Masquerade::Cluster(policy.cluster),
        pod_network: Some(policy),
        component: "rustkube-agent",
    }
}

/// What [`run`] does with this node's default conflist.
///
/// F-158: in every mode but [`Self::Off`], EVERY pass quiesces new CNI ADDs
/// (removes our marked conflist, [`remove_owned`]) while this node has no
/// valid range of its own: its Node deleted or `spec.podCIDR` cleared (an
/// empty range), a range outside the trusted policy, or one colliding with
/// another Node's. Running pods keep their addresses and are torn down from
/// the CNI journal's recorded config and the host-local leases, which are
/// never touched. A failed removal is reported and retried every few
/// seconds (never followed by a write).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConflistMode {
    /// Never touched (route-only peers: no Node, no pods).
    Off,
    /// Written over the Node's `spec.podCIDR` whenever it is a valid own
    /// block ([`own_block_problem`]; workers).
    Follow,
    /// The server's embedded node: startup wrote the conflist over this
    /// claim (`None`: withheld); only that exact range is ever (re)written
    /// ([`pinned_block_problem`]), anything else quiesces until a restart
    /// re-claims.
    Pinned(Option<String>),
}

/// What [`run`] does on this node.
#[derive(Clone, Debug)]
pub struct NodeNetworkConfig {
    /// This node's Node name (empty: a route-only peer without a Node).
    pub node_name: String,
    /// Its state root (`<data-dir>/cni/net.d` gets the conflist,
    /// `<data-dir>/cni/ipam` the host-local leases).
    pub data_dir: PathBuf,
    /// What happens to the default conflist ([`ConflistMode`]).
    pub conflist: ConflistMode,
    /// Reconcile host-gw routes to the other Nodes.
    pub routes: bool,
    /// Keep the pod egress masquerade rule ([`crate::pod_masq`]).
    pub masquerade: Masquerade,
    /// The trusted pod network policy every podCIDR must fit (`None`:
    /// unknown, e.g. a `--kubeconfig` worker of another control plane; then
    /// only overlaps are refused).
    pub pod_network: Option<NodeCidrPolicy>,
    /// Event source component.
    pub component: &'static str,
}

/// A request context as `system:node:<name>` (what a node's informer and
/// Events use over an authorizing loopback; a remote mTLS client ignores it).
#[must_use]
pub fn node_context(node_name: &str) -> RequestContext {
    RequestContext::new(
        Identity::node(node_name)
            .unwrap_or_else(|_| Identity::new(format!("system:node:{node_name}"))),
    )
}

/// What one blocking [`apply`] pass did.
#[derive(Debug, Default)]
struct Applied {
    conflist: Option<Result<WriteOutcome, String>>,
    problems: Vec<(String, String)>,
    errors: Vec<String>,
    changed: usize,
    /// F-158: quiescing failed: retry soon (fail closed, never write).
    quiesce_failed: bool,
}

/// The default conflist step of one pass ([`ConflistMode`]): `None` when
/// nothing is reported (mode off, or no range yet and nothing to remove).
fn conflist_pass(
    cfg: &NodeNetworkConfig,
    own_cidr: &str,
    peers: &[PeerNode],
) -> (Option<Result<WriteOutcome, String>>, bool) {
    let problem = match &cfg.conflist {
        ConflistMode::Off => return (None, false),
        _ if own_cidr.is_empty() => {
            Some("this node has no spec.podCIDR (Node deleted or podCIDR cleared)".to_owned())
        }
        ConflistMode::Follow => own_block_problem(&cfg.node_name, own_cidr, cfg.pod_network, peers),
        ConflistMode::Pinned(claim) => pinned_block_problem(
            &cfg.node_name,
            own_cidr,
            claim.as_deref(),
            cfg.pod_network,
            peers,
        ),
    };
    let dir = conf_dir(&cfg.data_dir);
    let Some(why) = problem else {
        let res = write_owned(&dir, &render(&cfg.data_dir, own_cidr)).map_err(|e| e.to_string());
        return (Some(res), false);
    };
    // F-141/F-158: quiesce new allocations until the range is valid again.
    match remove_owned(&dir) {
        Ok(true) => (
            Some(Err(format!(
                "{why}: default CNI config removed, no new pod starts here until it is fixed"
            ))),
            false,
        ),
        // A worker still waiting for its first podCIDR: nothing to report.
        Ok(false) if own_cidr.is_empty() && cfg.conflist == ConflistMode::Follow => (None, false),
        Ok(false) => (Some(Err(format!("{why}: no default CNI config"))), false),
        Err(e) => (
            Some(Err(format!(
                "{why}: removing the default CNI config failed (retrying): {e}"
            ))),
            true,
        ),
    }
}

/// Writes the conflist (when due) and reconciles the routes (blocking:
/// filesystem + netlink).
fn apply(cfg: &NodeNetworkConfig, own_cidr: &str, peers: &[PeerNode]) -> Applied {
    let mut out = Applied::default();
    let own = parse_pod_cidr(own_cidr);
    // Masquerade first: pods started over a new conflist need it.
    let cluster = cfg.pod_network.map(|p| p.cluster);
    let ranges = masquerade_ranges(cfg.masquerade, cluster, peers);
    if !ranges.is_empty() {
        if let Err(e) = crate::pod_masq::ensure(&ranges) {
            out.errors.push(e);
        }
    }
    (out.conflist, out.quiesce_failed) = conflist_pass(cfg, own_cidr, peers);
    if !cfg.routes {
        return out;
    }
    let routes: Vec<HostRoute> = match rk_cni::host_routes::list_host_routes() {
        Ok(r) => r.iter().filter_map(HostRoute::from_kernel).collect(),
        Err(e) => {
            out.errors.push(format!("list routes: {e}"));
            return out;
        }
    };
    let (want, problems) = desired_routes(&cfg.node_name, own, cfg.pod_network, peers, &routes);
    out.problems = problems;
    let diff = diff_routes(&want, &routes, RTPROT_RUSTKUBE);
    for (d, gw) in &diff.foreign {
        out.errors.push(format!(
            "route {}/{} already exists via {} (not installed by rustkube): left alone, so pods \
             behind {} may be unreachable",
            d.dst,
            d.dst_len,
            gw.map_or_else(|| "a device".to_owned(), |g| format!("router {g}")),
            d.via
        ));
    }
    for r in &diff.install {
        match rk_cni::host_routes::replace_ipv4_owned_route(
            r.dst,
            r.dst_len,
            r.via,
            RTPROT_RUSTKUBE,
        ) {
            Ok(()) => out.changed += 1,
            Err(e) => out
                .errors
                .push(format!("route {}/{} via {}: {e}", r.dst, r.dst_len, r.via)),
        }
    }
    for (dst, len) in &diff.remove {
        match rk_cni::host_routes::delete_ipv4_owned_route(*dst, *len, RTPROT_RUSTKUBE) {
            Ok(()) => out.changed += 1,
            Err(e) => out.errors.push(format!("delete route {dst}/{len}: {e}")),
        }
    }
    out
}

/// The pod ranges [`crate::pod_masq`] covers (empty: nothing to install);
/// Node podCIDRs outside a known `cluster` range are never included.
#[must_use]
pub fn masquerade_ranges(
    m: Masquerade,
    cluster: Option<Ipv4Cidr>,
    peers: &[PeerNode],
) -> Vec<Ipv4Cidr> {
    match m {
        Masquerade::Off => Vec::new(),
        Masquerade::Cluster(c) => vec![c],
        Masquerade::NodePodCidrs => peers
            .iter()
            .filter_map(|p| parse_pod_cidr(&p.pod_cidr))
            .filter(|c| cluster.is_none_or(|k| k.contains_cidr(*c)))
            .collect(),
    }
}

/// Dedups log lines / Events across passes.
#[derive(Default)]
struct Reported {
    waiting: bool,
    conflist: Option<String>,
    problems: BTreeSet<(String, String)>,
    errors: BTreeSet<String>,
}

/// Runs the default pod network of `cfg.node_name` until `shutdown`
/// (retrying the Node watch every few seconds while it fails).
pub async fn run<C>(client: C, cfg: NodeNetworkConfig, mut shutdown: ShutdownSignal)
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let ctx = if cfg.node_name.is_empty() {
        RequestContext::new(crate::authz::node_controller_identity())
    } else {
        node_context(&cfg.node_name)
    };
    log::info(
        "node-network",
        "started",
        format!(
            "node={} conflist={:?} routes={} masquerade={:?}",
            log::quote_value(&cfg.node_name),
            cfg.conflist,
            cfg.routes,
            cfg.masquerade
        ),
    );
    let mut reported = Reported::default();
    loop {
        if let Err(e) = Box::pin(watch_once(
            &client,
            &ctx,
            &cfg,
            &mut reported,
            &mut shutdown,
        ))
        .await
        {
            log::warn(
                "node-network",
                "watch_failed",
                format!("error={}", log::quote_value(&e)),
            );
        }
        tokio::select! {
            () = shutdown.cancelled() => break,
            () = tokio::time::sleep(RETRY) => {}
        }
    }
    log::info("node-network", "stopped", "");
}

/// One Node watch: `Ok` on shutdown, `Err` when the watch broke.
#[allow(clippy::cognitive_complexity)]
async fn watch_once<C>(
    client: &C,
    ctx: &RequestContext,
    cfg: &NodeNetworkConfig,
    reported: &mut Reported,
    shutdown: &mut ShutdownSignal,
) -> Result<(), String>
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let factory = SharedInformerFactory::with_default_config(
        client.clone(),
        InformerConfig::new().with_request_context(ctx.clone()),
    );
    let inf = factory
        .informer::<NodeObj>()
        .map_err(|e| format!("node informer: {e}"))?;
    let mut sub = inf
        .subscribe(
            SubscriptionConfig::new(64)
                .with_overflow_policy(OverflowPolicy::Wait)
                .with_initial_snapshot(false),
        )
        .map_err(|e| format!("subscribe nodes: {e}"))?;
    let handle = factory
        .start()
        .map_err(|e| format!("start informer: {e}"))?;
    let synced = tokio::select! {
        () = shutdown.cancelled() => None,
        res = handle.wait_for_cache_sync() => Some(res.is_ok()),
    };
    match synced {
        None => {
            handle.shutdown_and_join().await;
            return Ok(());
        }
        Some(false) => {
            handle.shutdown_and_join().await;
            return Err("node cache sync failed".to_owned());
        }
        Some(true) => {}
    }
    let mut resync = tokio::time::interval_at(tokio::time::Instant::now() + RESYNC, RESYNC);
    resync.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Node heartbeats do not change the projection: only a podCIDR or
    // InternalIP change (or the periodic resync) triggers a pass.
    let mut last: Option<(String, Vec<PeerNode>)> = None;
    let mut force = true;
    // F-158: a failed quiesce is retried soon, not at the next resync.
    let mut retry_quiesce = false;
    let result = loop {
        let mut peers: Vec<PeerNode> = inf
            .lister()
            .snapshot()
            .list_all()
            .iter()
            .map(|n| PeerNode::from_node(&n.0))
            .collect();
        peers.sort_by(|a, b| a.name.cmp(&b.name));
        let own_cidr = peers
            .iter()
            .find(|p| p.name == cfg.node_name)
            .map(|p| p.pod_cidr.clone())
            .unwrap_or_default();
        let unchanged = last
            .as_ref()
            .is_some_and(|(c, p)| *c == own_cidr && *p == peers);
        if force || !unchanged {
            last = Some((own_cidr.clone(), peers.clone()));
            let job_cfg = cfg.clone();
            let job_cidr = own_cidr.clone();
            let applied =
                tokio::task::spawn_blocking(move || apply(&job_cfg, &job_cidr, &peers)).await;
            match applied {
                Ok(a) => {
                    retry_quiesce = a.quiesce_failed;
                    Box::pin(report(client, ctx, cfg, &own_cidr, a, reported)).await;
                }
                Err(e) => {
                    // The pass died: its quiesce may not have run.
                    retry_quiesce = cfg.conflist != ConflistMode::Off;
                    log::warn(
                        "node-network",
                        "apply_failed",
                        format!("error={}", log::quote_value(&e.to_string())),
                    );
                }
            }
        }
        force = false;
        tokio::select! {
            () = shutdown.cancelled() => break Ok(()),
            ev = sub.recv() => if ev.is_none() {
                break Err("node watch closed".to_owned());
            },
            _ = resync.tick() => force = true,
            () = tokio::time::sleep(RETRY), if retry_quiesce => force = true,
        }
    };
    handle.shutdown_and_join().await;
    result
}

/// Logs (and posts Events for) what changed since the last pass.
#[allow(clippy::cognitive_complexity)]
async fn report<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    cfg: &NodeNetworkConfig,
    own_cidr: &str,
    a: Applied,
    reported: &mut Reported,
) {
    let node = log::quote_value(&cfg.node_name);
    if cfg.conflist == ConflistMode::Follow && own_cidr.is_empty() && !reported.waiting {
        reported.waiting = true;
        log::info(
            "node-network",
            "waiting_for_pod_cidr",
            format!("node={node} (assigned by the control plane's node controller)"),
        );
    }
    if let Some(res) = a.conflist {
        let line = match &res {
            Ok(o) => format!("{o:?}"),
            Err(e) => e.clone(),
        };
        if reported.conflist.as_deref() != Some(line.as_str()) {
            match res {
                Ok(o) => log::info(
                    "cni",
                    "default_config",
                    format!(
                        "dir={} outcome={o:?} pod_cidr={own_cidr}",
                        log::quote_value(&conf_dir(&cfg.data_dir).display().to_string())
                    ),
                ),
                Err(e) => log::error(
                    "cni",
                    "default_config_failed",
                    format!("node={node} error={}", log::quote_value(&e)),
                ),
            }
            reported.conflist = Some(line);
        }
    }
    if a.changed > 0 {
        log::info(
            "node-network",
            "routes_synced",
            format!("node={node} changed={}", a.changed),
        );
    }
    let errors: BTreeSet<String> = a.errors.into_iter().collect();
    for e in errors.difference(&reported.errors) {
        log::warn(
            "node-network",
            "network_error",
            format!("node={node} error={}", log::quote_value(e)),
        );
    }
    reported.errors = errors;
    let problems: BTreeSet<(String, String)> = a.problems.into_iter().collect();
    for (peer, msg) in problems.difference(&reported.problems) {
        log::warn(
            "node-network",
            REASON_POD_NETWORK_UNROUTABLE,
            format!(
                "node={node} peer={} message={}",
                log::quote_value(peer),
                log::quote_value(msg)
            ),
        );
        if cfg.node_name.is_empty() {
            continue;
        }
        Box::pin(post_node_event(
            client,
            ctx,
            &cfg.node_name,
            cfg.component,
            REASON_POD_NETWORK_UNROUTABLE,
            msg.clone(),
        ))
        .await;
    }
    reported.problems = problems;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    fn route(table: u32, proto: u8, ty: u8, dst: &str, gw: Option<&str>) -> HostRoute {
        let (net, len) = dst.split_once('/').unwrap_or((dst, "32"));
        HostRoute {
            table,
            protocol: proto,
            route_type: ty,
            dst: (len != "0").then(|| ip(net)),
            dst_len: len.parse().unwrap_or(32),
            gateway: gw.map(ip),
            oif: None,
            onlink: false,
            prefsrc: None,
        }
    }

    /// A host on 192.0.2.10/24 with a default route via 192.0.2.1, a
    /// second NIC on 10.0.0.0/16 and a route to 203.0.113.0/24 via a router.
    fn host() -> Vec<HostRoute> {
        vec![
            route(
                RT_TABLE_MAIN,
                4,
                RTN_UNICAST,
                "0.0.0.0/0",
                Some("192.0.2.1"),
            ),
            route(RT_TABLE_MAIN, 2, RTN_UNICAST, "192.0.2.0/24", None),
            route(RT_TABLE_MAIN, 2, RTN_UNICAST, "10.0.0.0/16", None),
            route(
                RT_TABLE_MAIN,
                4,
                RTN_UNICAST,
                "203.0.113.0/24",
                Some("192.0.2.254"),
            ),
            route(RT_TABLE_LOCAL, 2, RTN_LOCAL, "192.0.2.10/32", None),
            route(RT_TABLE_LOCAL, 2, RTN_LOCAL, "127.0.0.1/32", None),
            // Our own pod route must never make a peer look on-link.
            route(
                RT_TABLE_MAIN,
                RTPROT_RUSTKUBE,
                RTN_UNICAST,
                "203.0.113.128/25",
                Some("192.0.2.11"),
            ),
            // Another table (e.g. a VPN's) is not the main table.
            route(52, 3, RTN_UNICAST, "198.51.100.7/32", None),
        ]
    }

    #[test]
    fn on_link_requires_a_connected_longest_match_in_the_main_table() {
        let rt = host();
        assert_eq!(
            on_link(ip("192.0.2.11"), &rt, RTPROT_RUSTKUBE),
            OnLink::Direct
        );
        assert_eq!(
            on_link(ip("10.0.200.3"), &rt, RTPROT_RUSTKUBE),
            OnLink::Direct
        );
        assert_eq!(
            on_link(ip("192.0.2.10"), &rt, RTPROT_RUSTKUBE),
            OnLink::Local
        );
        assert_eq!(
            on_link(ip("203.0.113.130"), &rt, RTPROT_RUSTKUBE),
            OnLink::Gateway(ip("192.0.2.254"))
        );
        assert_eq!(
            on_link(ip("198.51.100.7"), &rt, RTPROT_RUSTKUBE),
            OnLink::Gateway(ip("192.0.2.1"))
        );
        assert_eq!(
            on_link(ip("8.8.8.8"), &[], RTPROT_RUSTKUBE),
            OnLink::Unreachable
        );
    }

    fn peer(name: &str, cidr: &str, addr: Option<&str>) -> PeerNode {
        PeerNode {
            name: name.to_owned(),
            pod_cidr: cidr.to_owned(),
            internal_ip: addr.map(ip),
        }
    }

    #[test]
    fn desired_routes_skip_self_and_flag_unroutable_peers() {
        let own = parse_pod_cidr("10.244.0.0/24");
        let peers = [
            peer("me", "10.244.0.0/24", Some("192.0.2.10")),
            peer("w1", "10.244.1.0/24", Some("192.0.2.11")),
            peer("w2", "10.244.2.0/24", Some("10.0.3.4")),
            peer("pending", "", Some("192.0.2.12")),
            peer("far", "10.244.3.0/24", Some("203.0.113.9")),
            peer("noip", "10.244.4.0/24", None),
            peer("dup", "10.244.5.0/24", Some("192.0.2.10")),
            peer("v6", "fd00::/64", Some("192.0.2.13")),
            peer("overlap", "10.244.0.0/16", Some("192.0.2.14")),
        ];
        let (want, problems) = desired_routes("me", own, Some(policy()), &peers, &host());
        assert_eq!(
            want,
            vec![
                GatewayRoute {
                    dst: ip("10.244.1.0"),
                    dst_len: 24,
                    via: ip("192.0.2.11")
                },
                GatewayRoute {
                    dst: ip("10.244.2.0"),
                    dst_len: 24,
                    via: ip("10.0.3.4")
                },
            ]
        );
        let flagged: Vec<&str> = problems.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(flagged, ["far", "noip", "dup", "v6", "overlap"]);
        let far = problems
            .first()
            .map(|(_, m)| m.as_str())
            .unwrap_or_default();
        assert!(
            far.contains("one L2 segment") && far.contains("--cni-conf-dir"),
            "{far}"
        );
        assert!(far.contains("router 192.0.2.254"), "{far}");
    }

    #[test]
    fn route_only_peer_routes_every_node_and_installs_them() {
        // A `--disable-agent` voter at 192.0.2.10: no Node of its own, a
        // worker co-located on this host (192.0.2.10) is skipped silently.
        let peers = [
            peer("cp", "10.244.0.0/24", Some("192.0.2.12")),
            peer("w1", "10.244.1.0/24", Some("192.0.2.11")),
            peer("colocated", "10.244.2.0/24", Some("192.0.2.10")),
            peer("far", "10.244.3.0/24", Some("203.0.113.9")),
            peer("pending", "", Some("192.0.2.13")),
        ];
        let rt = host();
        let (want, problems) = desired_routes("", None, Some(policy()), &peers, &rt);
        let gw = |dst: &str, via: &str| GatewayRoute {
            dst: ip(dst),
            dst_len: 24,
            via: ip(via),
        };
        assert_eq!(
            want,
            vec![
                gw("10.244.0.0", "192.0.2.12"),
                gw("10.244.1.0", "192.0.2.11")
            ]
        );
        let flagged: Vec<&str> = problems.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(flagged, ["far"]);
        // `host()` carries a stale owned route (203.0.113.128/25): it is not
        // wanted, so it goes; foreign routes are never touched.
        let d = diff_routes(&want, &rt, RTPROT_RUSTKUBE);
        assert_eq!(d.install, want);
        assert_eq!(d.remove, vec![(ip("203.0.113.128"), 25)], "{d:?}");
        assert!(d.foreign.is_empty(), "{d:?}");
        // Fresh voter (no owned routes yet): both routes installed, nothing
        // else touched.
        let fresh: Vec<HostRoute> = rt
            .iter()
            .filter(|r| r.protocol != RTPROT_RUSTKUBE)
            .cloned()
            .collect();
        let d = diff_routes(&want, &fresh, RTPROT_RUSTKUBE);
        assert_eq!(d.install, want);
        assert!(d.remove.is_empty() && d.foreign.is_empty(), "{d:?}");
        // Worker w1 left: its owned route goes.
        let mut installed = fresh;
        installed.push(route(
            RT_TABLE_MAIN,
            RTPROT_RUSTKUBE,
            RTN_UNICAST,
            "10.244.0.0/24",
            Some("192.0.2.12"),
        ));
        installed.push(route(
            RT_TABLE_MAIN,
            RTPROT_RUSTKUBE,
            RTN_UNICAST,
            "10.244.1.0/24",
            Some("192.0.2.11"),
        ));
        let (want, _) = desired_routes("", None, Some(policy()), &peers[..1], &installed);
        let d = diff_routes(&want, &installed, RTPROT_RUSTKUBE);
        assert!(d.install.is_empty(), "{d:?}");
        assert_eq!(d.remove, vec![(ip("10.244.1.0"), 24)]);
    }

    #[test]
    fn masquerade_ranges_follow_the_mode() {
        let peers = [
            peer("a", "10.244.0.0/24", Some("192.0.2.11")),
            peer("b", "", Some("192.0.2.12")),
            peer("c", "10.244.2.0/24", None),
        ];
        assert!(masquerade_ranges(Masquerade::Off, None, &peers).is_empty());
        let cluster = parse_pod_cidr("10.244.0.0/16").unwrap();
        assert_eq!(
            masquerade_ranges(Masquerade::Cluster(cluster), None, &peers),
            vec![cluster]
        );
        assert_eq!(
            masquerade_ranges(Masquerade::NodePodCidrs, None, &peers),
            vec![
                parse_pod_cidr("10.244.0.0/24").unwrap(),
                parse_pod_cidr("10.244.2.0/24").unwrap()
            ]
        );
        // A Node range outside a known cluster network is never covered.
        let mut rogue = peers.to_vec();
        rogue.push(peer("rogue", "0.0.0.0/0", Some("192.0.2.13")));
        assert_eq!(
            masquerade_ranges(Masquerade::NodePodCidrs, Some(cluster), &rogue),
            vec![
                parse_pod_cidr("10.244.0.0/24").unwrap(),
                parse_pod_cidr("10.244.2.0/24").unwrap()
            ]
        );
    }

    fn policy() -> NodeCidrPolicy {
        NodeCidrPolicy::new(parse_pod_cidr("10.244.0.0/16").unwrap(), 24).unwrap()
    }

    #[test]
    fn only_node_blocks_of_the_cluster_network_with_one_owner_are_routed() {
        let peers = [
            peer("a", "10.244.1.0/24", Some("192.0.2.11")),
            peer("outside", "198.51.100.0/24", Some("192.0.2.12")),
            peer("default", "0.0.0.0/0", Some("192.0.2.13")),
            peer("wide", "10.244.0.0/16", Some("192.0.2.14")),
            peer("dup1", "10.244.7.0/24", Some("192.0.2.15")),
            peer("dup2", "10.244.7.0/24", Some("192.0.2.16")),
        ];
        let (want, problems) = desired_routes("", None, Some(policy()), &peers, &host());
        assert_eq!(
            want,
            vec![GatewayRoute {
                dst: ip("10.244.1.0"),
                dst_len: 24,
                via: ip("192.0.2.11")
            }]
        );
        let flagged: BTreeMap<&str, &str> = problems
            .iter()
            .map(|(p, m)| (p.as_str(), m.as_str()))
            .collect();
        assert_eq!(
            flagged.keys().copied().collect::<Vec<_>>(),
            ["default", "dup1", "dup2", "outside", "wide"]
        );
        assert!(flagged["outside"].contains("outside the cluster pod network 10.244.0.0/16"));
        assert!(flagged["default"].contains("outside the cluster pod network"));
        assert!(flagged["wide"].contains("not one /24 node block"));
        assert!(flagged["dup1"].contains("overlaps peer node dup2's"));
        assert!(flagged["dup2"].contains("overlaps peer node dup1's"));

        // Without a known policy only overlaps are refused: the wide range
        // makes every block inside it ambiguous (fail closed).
        let (want, problems) = desired_routes("", None, None, &peers, &host());
        assert!(want.is_empty(), "{want:?}");
        assert!(
            problems
                .iter()
                .any(|(p, m)| p == "a" && m.contains("ambiguous owner")),
            "{problems:?}"
        );
    }

    #[test]
    fn own_block_problem_gates_the_worker_default_conflist() {
        // F-141: a worker writes its conflist only for one node block of
        // the trusted cluster range that no other Node shares.
        let peers = [
            peer("me", "10.244.1.0/24", None),
            peer("w2", "10.244.2.0/24", None),
            peer("v6", "fd00::/64", None),
        ];
        assert_eq!(
            own_block_problem("me", "10.244.1.0/24", Some(policy()), &peers),
            None
        );
        let p = |cidr: &str, pol: Option<NodeCidrPolicy>| {
            own_block_problem("me", cidr, pol, &peers).unwrap_or_default()
        };
        assert!(p("fd00:1::/64", Some(policy())).contains("not an IPv4 CIDR"));
        assert!(p("10.244.1.0/24", None).contains("no trusted cluster pod network policy"));
        assert!(p("10.245.1.0/24", Some(policy())).contains("outside the cluster pod network"));
        assert!(p("10.244.0.0/16", Some(policy())).contains("not one /24 node block"));
        assert!(p("10.244.1.0/25", Some(policy())).contains("not one /24 node block"));
        assert!(
            p("10.244.2.0/24", Some(policy())).contains("overlaps the podCIDR of node(s) w2"),
            "{}",
            p("10.244.2.0/24", Some(policy()))
        );
    }

    /// The conflist path of a [`conflist_pass`] node under `root`.
    fn conflist_at(root: &std::path::Path) -> PathBuf {
        conf_dir(root).join(crate::default_cni::FILE_NAME)
    }

    fn subnet_of(root: &std::path::Path) -> Option<String> {
        let raw = std::fs::read_to_string(conflist_at(root)).ok()?;
        let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
        v["plugins"][0]["ipam"]["ranges"][0][0]["subnet"]
            .as_str()
            .map(str::to_owned)
    }

    #[test]
    fn worker_quiesces_on_lost_node_cleared_cidr_and_collision_every_pass() {
        // F-158: a RUNNING worker whose Node is deleted, whose podCIDR is
        // cleared, or whose block collides with another Node's stops new
        // CNI ADDs (our conflist removed); the IPAM leases stay.
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let cfg = worker_config("me", tmp.path().to_path_buf(), policy());
        assert_eq!(cfg.conflist, ConflistMode::Follow);
        let lease = tmp.path().join("cni/ipam/rustkube/10.244.1.7");
        std::fs::create_dir_all(lease.parent().unwrap_or(tmp.path()))
            .unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::write(&lease, "ctr").unwrap_or_else(|e| panic!("write: {e}"));
        // Not assigned yet: nothing written, nothing reported.
        let waiting = [peer("w2", "10.244.2.0/24", None)];
        assert_eq!(conflist_pass(&cfg, "", &waiting), (None, false));
        let ok = [
            peer("me", "10.244.1.0/24", None),
            peer("w2", "10.244.2.0/24", None),
        ];
        let valid = |cfg: &NodeNetworkConfig| {
            let (res, failed) = conflist_pass(cfg, "10.244.1.0/24", &ok);
            assert!(matches!(res, Some(Ok(_))) && !failed, "{res:?}");
            assert_eq!(subnet_of(tmp.path()).as_deref(), Some("10.244.1.0/24"));
        };
        let quiesced = |res: Option<Result<WriteOutcome, String>>, failed: bool, why: &str| {
            let msg = res.and_then(Result::err).unwrap_or_default();
            assert!(msg.contains(why) && msg.contains("removed"), "{msg}");
            assert!(!failed);
            assert!(
                !conflist_at(tmp.path()).exists(),
                "{why}: conflist must be gone"
            );
            assert!(lease.exists(), "running pods keep their leases");
        };
        valid(&cfg);
        // The Node deleted (not in the snapshot): an empty range.
        let (res, failed) = conflist_pass(&cfg, "", &waiting);
        quiesced(res, failed, "no spec.podCIDR");
        valid(&cfg);
        // spec.podCIDR cleared.
        let cleared = [peer("me", "", None), peer("w2", "10.244.2.0/24", None)];
        let (res, failed) = conflist_pass(&cfg, "", &cleared);
        quiesced(res, failed, "no spec.podCIDR");
        valid(&cfg);
        // Another Node now claims the same block.
        let dup = [
            peer("me", "10.244.1.0/24", None),
            peer("w2", "10.244.1.0/24", None),
        ];
        let (res, failed) = conflist_pass(&cfg, "10.244.1.0/24", &dup);
        quiesced(res, failed, "overlaps the podCIDR of node(s) w2");
        // Still invalid on the next pass: stays quiesced, reported.
        let (res, failed) = conflist_pass(&cfg, "10.244.1.0/24", &dup);
        assert!(
            res.and_then(Result::err)
                .unwrap_or_default()
                .contains("no default CNI config")
        );
        assert!(!failed && !conflist_at(tmp.path()).exists());
        valid(&cfg);
    }

    #[test]
    fn embedded_node_quiesces_on_lost_claim_and_rewrites_only_its_claim() {
        // F-158: the server's own node (formerly never touched after
        // startup) quiesces on the same losses, and only ever rewrites the
        // range startup claimed.
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let mut sc = ServerConfig::for_tests(tmp.path());
        sc.node_name = "cp".to_owned();
        let claim = "10.244.0.0/24";
        let cfg = embedded_config(&sc, Some(claim));
        assert_eq!(cfg.conflist, ConflistMode::Pinned(Some(claim.to_owned())));
        assert_eq!(cfg.pod_network, sc.node_cidr_policy().ok());
        // What startup wrote (`default_cni::effective`).
        let dir = conf_dir(tmp.path());
        assert_eq!(
            write_owned(&dir, &render(tmp.path(), claim)).ok(),
            Some(WriteOutcome::Written)
        );
        let ok = [peer("cp", claim, None), peer("w1", "10.244.1.0/24", None)];
        let pass = |own: &str, peers: &[PeerNode]| conflist_pass(&cfg, own, peers);
        assert_eq!(pass(claim, &ok), (Some(Ok(WriteOutcome::Unchanged)), false));
        let gone = |(res, failed): (Option<Result<WriteOutcome, String>>, bool), why: &str| {
            let msg = res.and_then(Result::err).unwrap_or_default();
            assert!(msg.contains(why), "{msg}");
            assert!(!failed && !conflist_at(tmp.path()).exists(), "{why}");
        };
        gone(
            pass("", &[peer("w1", "10.244.1.0/24", None)]),
            "no spec.podCIDR",
        );
        assert_eq!(pass(claim, &ok), (Some(Ok(WriteOutcome::Written)), false));
        gone(pass("", &[peer("cp", "", None)]), "no spec.podCIDR");
        assert_eq!(pass(claim, &ok), (Some(Ok(WriteOutcome::Written)), false));
        let dup = [peer("cp", claim, None), peer("w1", claim, None)];
        gone(pass(claim, &dup), "overlaps the podCIDR of node(s) w1");
        let moved = [peer("cp", "10.244.5.0/24", None)];
        gone(pass("10.244.5.0/24", &moved), "claimed at startup");
        assert_eq!(subnet_of(tmp.path()), None);
        // A claim withheld at startup never gets a conflist.
        let withheld = embedded_config(&sc, None);
        let (res, _) = conflist_pass(&withheld, claim, &ok);
        assert!(
            res.and_then(Result::err)
                .unwrap_or_default()
                .contains("withheld")
        );
        assert!(!conflist_at(tmp.path()).exists());
        // F-131: a pre-IPAM multi-block claim keeps working.
        let legacy = embedded_config(&sc, Some("10.244.0.0/16"));
        let only = [peer("cp", "10.244.0.0/16", None)];
        assert_eq!(
            conflist_pass(&legacy, "10.244.0.0/16", &only),
            (Some(Ok(WriteOutcome::Written)), false)
        );
    }

    #[test]
    fn a_failed_quiesce_is_reported_retried_and_never_followed_by_a_write() {
        // F-158: fail closed. The conflist path cannot be read or removed
        // (here: a directory in its place).
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        std::fs::create_dir_all(conflist_at(tmp.path())).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let mut sc = ServerConfig::for_tests(tmp.path());
        sc.node_name = "cp".to_owned();
        for cfg in [
            worker_config("cp", tmp.path().to_path_buf(), policy()),
            embedded_config(&sc, Some("10.244.0.0/24")),
        ] {
            for own in ["", "10.244.0.0/24"] {
                let peers = [peer("cp", own, None), peer("w1", "10.244.0.0/24", None)];
                let (res, failed) = conflist_pass(&cfg, own, &peers);
                let msg = res.and_then(Result::err).unwrap_or_default();
                assert!(failed, "{:?} {own:?}: must retry", cfg.conflist);
                assert!(
                    msg.contains("removing the default CNI config failed"),
                    "{msg}"
                );
                assert!(conflist_at(tmp.path()).is_dir(), "nothing written");
            }
        }
        // Route-only peers never touch it.
        let off = route_only_config(&sc);
        assert_eq!(conflist_pass(&off, "", &[]), (None, false));
    }

    #[test]
    fn route_only_peer_needs_disable_agent_joins_and_the_default_network() {
        let mut c = ServerConfig::for_tests("/tmp/x");
        assert!(!route_only_peer(&c));
        c.disable_agent = true;
        assert!(!route_only_peer(&c));
        c.agent_join = Some(crate::config::AgentJoin::default());
        assert!(route_only_peer(&c));
        let r = route_only_config(&c);
        assert!(r.node_name.is_empty() && r.routes && r.conflist == ConflistMode::Off);
        assert_eq!(r.masquerade, Masquerade::Off);
        c.cni.default_config = false;
        assert!(!route_only_peer(&c));
    }

    #[test]
    fn diff_touches_only_owned_routes_and_respects_foreign_ones() {
        let want = vec![
            GatewayRoute {
                dst: ip("10.244.1.0"),
                dst_len: 24,
                via: ip("192.0.2.11"),
            },
            GatewayRoute {
                dst: ip("10.244.2.0"),
                dst_len: 24,
                via: ip("192.0.2.12"),
            },
            GatewayRoute {
                dst: ip("10.244.3.0"),
                dst_len: 24,
                via: ip("192.0.2.13"),
            },
            GatewayRoute {
                dst: ip("10.244.4.0"),
                dst_len: 24,
                via: ip("192.0.2.14"),
            },
            GatewayRoute {
                dst: ip("10.244.6.0"),
                dst_len: 24,
                via: ip("192.0.2.16"),
            },
        ];
        let o = RTPROT_RUSTKUBE;
        let rt = vec![
            // Up to date.
            route(
                RT_TABLE_MAIN,
                o,
                RTN_UNICAST,
                "10.244.1.0/24",
                Some("192.0.2.11"),
            ),
            // Peer moved: replaced in place.
            route(
                RT_TABLE_MAIN,
                o,
                RTN_UNICAST,
                "10.244.2.0/24",
                Some("192.0.2.99"),
            ),
            // Hand-added equivalent route: satisfied, left alone.
            route(
                RT_TABLE_MAIN,
                3,
                RTN_UNICAST,
                "10.244.3.0/24",
                Some("192.0.2.13"),
            ),
            // Someone else's conflicting route: never replaced.
            route(
                RT_TABLE_MAIN,
                3,
                RTN_UNICAST,
                "10.244.4.0/24",
                Some("192.0.2.200"),
            ),
            // Node gone: removed.
            route(
                RT_TABLE_MAIN,
                o,
                RTN_UNICAST,
                "10.244.5.0/24",
                Some("192.0.2.15"),
            ),
            // Not ours, not wanted: untouched.
            route(
                RT_TABLE_MAIN,
                3,
                RTN_UNICAST,
                "10.99.0.0/24",
                Some("192.0.2.1"),
            ),
            // Ours but another table: ignored.
            route(100, o, RTN_UNICAST, "10.244.7.0/24", Some("192.0.2.17")),
        ];
        let d = diff_routes(&want, &rt, o);
        assert_eq!(
            d.install,
            vec![
                GatewayRoute {
                    dst: ip("10.244.2.0"),
                    dst_len: 24,
                    via: ip("192.0.2.12")
                },
                GatewayRoute {
                    dst: ip("10.244.6.0"),
                    dst_len: 24,
                    via: ip("192.0.2.16")
                },
            ]
        );
        assert_eq!(d.remove, vec![(ip("10.244.5.0"), 24)]);
        assert_eq!(
            d.foreign,
            vec![(
                GatewayRoute {
                    dst: ip("10.244.4.0"),
                    dst_len: 24,
                    via: ip("192.0.2.14")
                },
                Some(ip("192.0.2.200"))
            )]
        );
        // Converged: nothing to do; everything owned and unwanted goes.
        let done = vec![route(
            RT_TABLE_MAIN,
            o,
            RTN_UNICAST,
            "10.244.1.0/24",
            Some("192.0.2.11"),
        )];
        assert_eq!(diff_routes(&want[..1], &done, o), RouteDiff::default());
        assert_eq!(
            diff_routes(&[], &done, o).remove,
            vec![(ip("10.244.1.0"), 24)]
        );
    }

    #[test]
    fn peer_node_reads_the_first_ipv4_internal_ip() {
        let mut n = Node::default();
        n.metadata.name = "w".to_owned();
        n.spec.pod_cidr = "10.244.1.0/24".to_owned();
        n.status.addresses = vec![
            rk_api_core::NodeAddress {
                type_: "Hostname".to_owned(),
                address: "w".to_owned(),
            },
            rk_api_core::NodeAddress {
                type_: "InternalIP".to_owned(),
                address: "fd00::5".to_owned(),
            },
            rk_api_core::NodeAddress {
                type_: "InternalIP".to_owned(),
                address: "192.0.2.11".to_owned(),
            },
        ];
        assert_eq!(
            PeerNode::from_node(&n),
            peer("w", "10.244.1.0/24", Some("192.0.2.11"))
        );
    }
}
