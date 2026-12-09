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
//!    With `--pod-network-backend=vxlan|auto` ([`crate::pod_overlay`]) an
//!    off-link peer (or, with `vxlan`, every peer) that published its vtep
//!    MAC is reached through the VXLAN overlay instead: an onlink route
//!    through the overlay device plus its neighbour / FDB / reply-path
//!    entries; this node publishes its own vtep MAC on its Node.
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
//! A user-supplied CNI config always wins: then this never runs (no config,
//! no routes).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::time::Duration;

use rk_api_core::Node;
use rk_client_api::{Identity, RequestContext, RkClient};
use rk_cni::overlay::MacAddr;
use rk_informer::{
    InformerConfig, OverflowPolicy, SharedInformerFactory, ShutdownSignal, SubscriptionConfig,
};
use rk_kubelet::api::NodeObj;

use crate::config::{Ipv4Cidr, ServerConfig};
use crate::default_cni::{WriteOutcome, conf_dir, remove_owned, render, write_owned};
use crate::log;
use crate::node_ipam::{NodeCidrPolicy, parse_pod_cidr, post_node_event};
use crate::pod_overlay::{
    self, ANNOTATION_BACKEND, ANNOTATION_VTEP_MAC, OverlayPeer, PodNetworkBackend, VxlanSettings,
};

mod overlay;

pub use overlay::{Published, vtep_annotation_patch};
use overlay::{
    apply_overlay_entries, ensure_overlay, plan_overlay_peer, publish_vtep, wants_overlay,
};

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
    /// [`ANNOTATION_VTEP_MAC`] as published.
    pub vtep_mac: Option<String>,
    /// [`ANNOTATION_BACKEND`] as published.
    pub backend: Option<String>,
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
        let annotation = |k: &str| n.metadata.annotations.as_ref()?.get(k).cloned();
        Self {
            name: n.metadata.name.clone(),
            pod_cidr: n.spec.pod_cidr.clone(),
            internal_ip,
            vtep_mac: annotation(ANNOTATION_VTEP_MAC),
            backend: annotation(ANNOTATION_BACKEND),
        }
    }
}

/// A pod route to a peer: `dst via via` (host-gw), or `dst via via dev
/// <overlay> onlink src <own IP>` (overlay).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct GatewayRoute {
    /// Peer pod CIDR network address.
    pub dst: Ipv4Addr,
    /// Peer pod CIDR prefix length.
    pub dst_len: u8,
    /// Peer `InternalIP`.
    pub via: Ipv4Addr,
    /// `None`: host-gw; `Some`: through the overlay device.
    pub onlink: Option<Onlink>,
}

/// The overlay half of a [`GatewayRoute`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Onlink {
    /// Overlay device index.
    pub oif: u32,
    /// Own InternalIP (`src`).
    pub src: Ipv4Addr,
}

/// Every peer's planned connectivity ([`plan_peers`]).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PeerPlan {
    /// Main-table pod routes (host-gw and overlay), sorted.
    pub routes: Vec<GatewayRoute>,
    /// Overlay peers (neighbour / FDB / reply-path entries), sorted.
    pub overlay: Vec<OverlayPeer>,
    /// Peers waiting to publish their vtep MAC.
    pub pending: Vec<String>,
    /// `(peer, message)` per peer that cannot be reached.
    pub problems: Vec<(String, String)>,
}

/// Desired host-gw routes from this node (`own`) to `peers`, plus one
/// `(peer, message)` per peer that cannot be routed (host-gw backend: see
/// [`plan_peers`]).
#[must_use]
pub fn desired_routes(
    own: &str,
    own_cidr: Option<Ipv4Cidr>,
    policy: Option<NodeCidrPolicy>,
    peers: &[PeerNode],
    routes: &[HostRoute],
) -> (Vec<GatewayRoute>, Vec<(String, String)>) {
    let plan = plan_peers(
        own,
        own_cidr,
        policy,
        peers,
        routes,
        PodNetworkBackend::HostGw,
        None,
    );
    (plan.routes, plan.problems)
}

/// Plans every peer from this node (`own`): a host-gw route, an overlay
/// peer (`overlay`: this node's device, `None` when it has none), pending
/// (no vtep MAC published yet) or a problem. Peers without a podCIDR yet are
/// skipped silently; so is, for a route-only peer (`own` empty, no
/// `own_cidr`), a worker on this very host. Every podCIDR must be one node
/// block of `policy` with a single owner (F-126).
#[must_use]
pub fn plan_peers(
    own: &str,
    own_cidr: Option<Ipv4Cidr>,
    policy: Option<NodeCidrPolicy>,
    peers: &[PeerNode],
    routes: &[HostRoute],
    backend: PodNetworkBackend,
    overlay: Option<Onlink>,
) -> PeerPlan {
    let mut plan = PeerPlan::default();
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
        let Some((cidr, ip)) = peer_target(p, own_cidr, policy, &claimed, &mut plan.problems)
        else {
            continue;
        };
        let link = on_link(ip, routes, RTPROT_RUSTKUBE);
        match wants_overlay(backend, link) {
            Some(false) => {
                plan.routes.push(GatewayRoute {
                    dst: cidr.addr,
                    dst_len: cidr.prefix,
                    via: ip,
                    onlink: None,
                });
                continue;
            }
            Some(true) => {
                plan_overlay_peer(&mut plan, p, cidr, ip, backend, overlay);
                continue;
            }
            None => {}
        }
        let detail = match link {
            // A route-only peer sharing a host with a worker reaches its
            // pods directly.
            OnLink::Local if own.is_empty() => continue,
            OnLink::Local => format!("{ip} is an address of this host"),
            OnLink::Gateway(gw) => format!("{ip} is only reachable through router {gw}"),
            OnLink::Unreachable | OnLink::Direct => format!("there is no route to {ip}"),
        };
        plan.problems.push((
            p.name.clone(),
            format!(
                "default pod network: cannot route peer node {}'s pods ({cidr}): {detail}. The \
                 default pod network (host-gw) needs all nodes on one L2 segment; use \
                 --pod-network-backend=auto (VXLAN for off-link peers), or --cni-conf-dir with a \
                 multi-node CNI instead",
                p.name
            ),
        ));
    }
    plan.routes.sort_unstable();
    plan.overlay.sort_unstable();
    plan
}

/// A peer's IPv4 pod CIDR and InternalIP, or a problem.
fn peer_target(
    p: &PeerNode,
    own_cidr: Option<Ipv4Cidr>,
    policy: Option<NodeCidrPolicy>,
    claimed: &[(&str, Ipv4Cidr)],
    problems: &mut Vec<(String, String)>,
) -> Option<(Ipv4Cidr, Ipv4Addr)> {
    let Some(cidr) = parse_pod_cidr(&p.pod_cidr) else {
        problems.push((
            p.name.clone(),
            format!(
                "peer node {} has spec.podCIDR {:?}, not an IPv4 CIDR: the default pod network \
                 routes IPv4 only",
                p.name, p.pod_cidr
            ),
        ));
        return None;
    };
    if let Some(why) = outside_policy(cidr, policy) {
        problems.push((
            p.name.clone(),
            format!("peer node {} spec.podCIDR {cidr} {why}: not routed", p.name),
        ));
        return None;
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
        return None;
    }
    if own_cidr.is_some_and(|o| o.contains_cidr(cidr) || cidr.contains_cidr(o)) {
        problems.push((
            p.name.clone(),
            format!(
                "peer node {} spec.podCIDR {cidr} overlaps this node's podCIDR: not routed",
                p.name
            ),
        ));
        return None;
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
        return None;
    };
    Some((cidr, ip))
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

/// Whether the owned kernel route `r` already is `d`.
fn route_is(d: &GatewayRoute, r: &HostRoute) -> bool {
    r.gateway == Some(d.via)
        && match d.onlink {
            None => !r.onlink,
            Some(o) => r.onlink && r.oif == Some(o.oif) && r.prefsrc == Some(o.src),
        }
}

/// Diffs `desired` against the host's main-table IPv4 routes; only routes
/// tagged `own_protocol` are ever replaced or removed. A foreign host-gw
/// route to the same destination via the same next hop already satisfies a
/// wish; a host-gw route and its overlay twin replace each other in place.
#[must_use]
pub fn diff_routes(desired: &[GatewayRoute], routes: &[HostRoute], own_protocol: u8) -> RouteDiff {
    let main = |r: &&HostRoute| r.table == RT_TABLE_MAIN && r.dst.is_some();
    let owned: BTreeMap<(Ipv4Addr, u8), &HostRoute> = routes
        .iter()
        .filter(main)
        .filter(|r| r.protocol == own_protocol)
        .filter_map(|r| Some(((r.dst?, r.dst_len), r)))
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
        if owned.get(&key).is_some_and(|r| route_is(d, r)) {
            continue;
        }
        match foreign.get(&key) {
            Some(gw) if *gw == Some(d.via) && d.onlink.is_none() && !owned.contains_key(&key) => {}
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
        write_conflist: false,
        routes: true,
        masquerade: Masquerade::Off,
        pod_network: cfg.node_cidr_policy().ok(),
        component: "rustkube-server",
        backend: cfg.pod_overlay.backend,
        vxlan: cfg.pod_overlay.vxlan.clone(),
    }
}

/// What [`run`] does on this node.
#[derive(Clone, Debug)]
pub struct NodeNetworkConfig {
    /// This node's Node name (empty: a route-only peer without a Node).
    pub node_name: String,
    /// Its state root (`<data-dir>/cni/net.d` gets the conflist,
    /// `<data-dir>/cni/ipam` the host-local leases).
    pub data_dir: PathBuf,
    /// Write the default conflist over the Node's podCIDR once assigned
    /// (workers; the server writes its own before its kubelet starts).
    pub write_conflist: bool,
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
    /// `--pod-network-backend`.
    pub backend: PodNetworkBackend,
    /// The overlay device settings (with `vxlan` / `auto`).
    pub vxlan: VxlanSettings,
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
    pending: Vec<String>,
    errors: Vec<String>,
    changed: usize,
    /// This node's vtep MAC once its overlay device is up.
    vtep_mac: Option<MacAddr>,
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
    if cfg.write_conflist && !own_cidr.is_empty() {
        let dir = conf_dir(&cfg.data_dir);
        out.conflist = Some(
            match own_block_problem(&cfg.node_name, own_cidr, cfg.pod_network, peers) {
                // F-141: quiesce new allocations until the range is valid.
                Some(why) => Err(match remove_owned(&dir) {
                    Ok(true) => format!(
                        "{why}: default CNI config removed, no new pod starts here until it is \
                         fixed"
                    ),
                    Ok(false) => format!("{why}: no default CNI config"),
                    Err(e) => format!("{why}: removing the default CNI config failed: {e}"),
                }),
                None => {
                    write_owned(&dir, &render(&cfg.data_dir, own_cidr)).map_err(|e| e.to_string())
                }
            },
        );
    }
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
    let overlay = if cfg.backend.uses_overlay() {
        ensure_overlay(cfg, peers, &routes, &mut out)
    } else {
        None
    };
    let plan = plan_peers(
        &cfg.node_name,
        own,
        cfg.pod_network,
        peers,
        &routes,
        cfg.backend,
        overlay,
    );
    out.problems = plan.problems;
    out.pending = plan.pending;
    if cfg.backend.uses_overlay() {
        // Neighbours and FDB before the routes that need them.
        apply_overlay_entries(cfg, own, overlay, &plan.overlay, &routes, &mut out);
    }
    apply_routes(&plan.routes, &routes, &mut out);
    if !cfg.backend.uses_overlay() {
        let (n, errors) = pod_overlay::teardown(&cfg.vxlan, &routes, RTPROT_RUSTKUBE);
        out.changed += n;
        out.errors.extend(errors);
    }
    out
}

/// Installs / removes the owned main-table pod routes (blocking).
fn apply_routes(want: &[GatewayRoute], routes: &[HostRoute], out: &mut Applied) {
    let diff = diff_routes(want, routes, RTPROT_RUSTKUBE);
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
        let res = match r.onlink {
            None => rk_cni::host_routes::replace_ipv4_owned_route(
                r.dst,
                r.dst_len,
                r.via,
                RTPROT_RUSTKUBE,
            ),
            Some(o) => rk_cni::overlay::replace_ipv4_onlink_route(
                &pod_overlay::pod_route(r.dst, r.dst_len, r.via, o.oif, o.src),
                RTPROT_RUSTKUBE,
            ),
        };
        match res {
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
    pending: BTreeSet<String>,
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
            "node={} conflist={} routes={} masquerade={:?} backend={}",
            log::quote_value(&cfg.node_name),
            cfg.write_conflist,
            cfg.routes,
            cfg.masquerade,
            cfg.backend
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
            let published = peers
                .iter()
                .find(|p| !cfg.node_name.is_empty() && p.name == cfg.node_name)
                .map(|p| (p.vtep_mac.clone(), p.backend.clone()));
            let job_cfg = cfg.clone();
            let job_cidr = own_cidr.clone();
            let applied =
                tokio::task::spawn_blocking(move || apply(&job_cfg, &job_cidr, &peers)).await;
            match applied {
                Ok(a) => {
                    if let Some(published) = published {
                        Box::pin(publish_vtep(client, ctx, cfg, &published, a.vtep_mac)).await;
                    }
                    Box::pin(report(client, ctx, cfg, &own_cidr, a, reported)).await;
                }
                Err(e) => log::warn(
                    "node-network",
                    "apply_failed",
                    format!("error={}", log::quote_value(&e.to_string())),
                ),
            }
        }
        force = false;
        tokio::select! {
            () = shutdown.cancelled() => break Ok(()),
            ev = sub.recv() => if ev.is_none() {
                break Err("node watch closed".to_owned());
            },
            _ = resync.tick() => force = true,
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
    if cfg.write_conflist && own_cidr.is_empty() && !reported.waiting {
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
    let pending: BTreeSet<String> = a.pending.into_iter().collect();
    for peer in pending.difference(&reported.pending) {
        log::info(
            "node-network",
            "overlay_peer_pending",
            format!(
                "node={node} peer={} (no {ANNOTATION_VTEP_MAC} yet: no overlay entries until it \
                 publishes one)",
                log::quote_value(peer)
            ),
        );
    }
    reported.pending = pending;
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
mod tests;
