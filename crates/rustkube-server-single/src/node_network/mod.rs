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
//!    entries; this node publishes its own vtep MAC on its Node. A vxlan
//!    device under its `--vxlan-device` name that RustKube did not create
//!    is left alone and posted once as a Warning Event on this Node
//!    ([`REASON_POD_OVERLAY_DEVICE_NOT_OWNED`], with the `ip link del`
//!    hint).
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
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_api_core::Node;
use rk_client_api::{Identity, RequestContext, RkClient};
use rk_cni::overlay::MacAddr;
use rk_informer::{
    InformerConfig, OverflowPolicy, SharedInformerFactory, ShutdownSignal, SubscriptionConfig,
};
use rk_kubelet::adapters::CniAddGate;
use rk_kubelet::api::NodeObj;

use crate::config::{Ipv4Cidr, ServerConfig};
use crate::default_cni::{WriteOutcome, conf_dir};
use crate::log;
use crate::node_ipam::{NodeCidrPolicy, parse_pod_cidr, post_node_event};
use crate::pod_overlay::{
    self, ANNOTATION_BACKEND, ANNOTATION_VTEP_MAC, OverlayPeer, PodNetworkBackend,
    PodNetworkSettings, VxlanSettings,
};

mod api_servers;
mod conflist;
mod overlay;

pub use api_servers::{ApiServer, ApiServerPlan, plan_api_servers, published_api_servers};
use overlay::{
    DeviceRefusalEvents, apply_overlay_entries, ensure_overlay, flag_mismatches, plan_overlay_peer,
    publish_vtep, report_device_refusal, vxlan_mismatches, wants_overlay,
};
pub use overlay::{Published, vtep_annotation_patch};

mod routes;

pub use routes::{
    GatewayRoute, HostRoute, OnLink, PeerPlan, RouteDiff, desired_routes, diff_routes, on_link,
    plan_peers,
};

/// `rtm_protocol` of the routes this module owns (`ip route ... proto 82`;
/// unused by the well-known routing daemons of `/etc/iproute2/rt_protos`).
pub const RTPROT_RUSTKUBE: u8 = 82;
/// Event reason: a peer's pod CIDR cannot be routed from this node.
pub const REASON_POD_NETWORK_UNROUTABLE: &str = "DefaultPodNetworkUnroutable";
/// Event reason (F-226): this node's `--vxlan-device` name is held by a
/// vxlan device RustKube did not create, so its pod overlay is down.
pub const REASON_POD_OVERLAY_DEVICE_NOT_OWNED: &str = "PodOverlayDeviceNotOwned";
/// Event reason (D 5/7): with `auto` the overlay device came up after the
/// default conflist was written without it (F-197): pods started meanwhile
/// keep the host-gw MTU until they are recreated.
pub const REASON_POD_OVERLAY_MTU_RAISED: &str = "PodOverlayMtuRaised";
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
    /// [`pod_overlay::ANNOTATION_VXLAN`] as published.
    pub vxlan: Option<String>,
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
            vxlan: annotation(pod_overlay::ANNOTATION_VXLAN),
        }
    }
}

/// The overlay half of a [`GatewayRoute`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Onlink {
    /// Overlay device index.
    pub oif: u32,
    /// Own InternalIP (`src`).
    pub src: Ipv4Addr,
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

/// Whether the owned kernel route `r` already is `d`.
fn route_is(d: &GatewayRoute, r: &HostRoute) -> bool {
    r.gateway == Some(d.via)
        && match d.onlink {
            None => !r.onlink,
            Some(o) => r.onlink && r.oif == Some(o.oif) && r.prefsrc == Some(o.src),
        }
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

/// [`NodeNetworkConfig`] of a route-only peer ([`route_only_peer`]). On an
/// overlay backend with a published IPv4 address it carries a fresh
/// [`crate::pod_overlay::VtepAdvert`] for its publisher (F-209); on
/// host-gw (the default) it has none, so its passes never wait on one.
#[must_use]
pub fn route_only_config(cfg: &ServerConfig) -> NodeNetworkConfig {
    let underlay = cfg.kubernetes_endpoint_ip();
    let advert = (cfg.pod_overlay.backend.uses_overlay() && underlay.is_some())
        .then(crate::pod_overlay::VtepAdvert::new);
    NodeNetworkConfig {
        node_name: String::new(),
        data_dir: cfg.data_dir.clone(),
        conflist: ConflistMode::Off,
        routes: true,
        masquerade: Masquerade::Off,
        pod_network: cfg.node_cidr_policy().ok(),
        component: "rustkube-server",
        backend: cfg.pod_overlay.backend,
        vxlan: cfg.pod_overlay.vxlan.clone(),
        add_gate: None,
        // F-209: an IPv4 address (the overlay is IPv4-only), never a guess
        // workers could not see.
        underlay,
        advert,
    }
}

/// F-209: whether `cfg`'s next pass waits for its VTEP publisher's first
/// publish (only a route-only server on an overlay backend ever does).
fn waits_for_publisher(cfg: &NodeNetworkConfig) -> bool {
    cfg.backend.uses_overlay() && cfg.advert.as_ref().is_some_and(|a| !a.published_once())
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
        backend: cfg.pod_overlay.backend,
        vxlan: cfg.pod_overlay.vxlan.clone(),
        add_gate: None,
        underlay: None,
        advert: None,
    }
}

/// [`NodeNetworkConfig`] of a `rustkube agent` worker on the default
/// network, under the trusted pod network `policy` (F-126/F-140: a Node
/// object can neither widen nor narrow what is masqueraded), reaching other
/// Nodes as `overlay` says (`--pod-network-backend`, `--vxlan-*`).
#[must_use]
pub fn worker_config(
    node_name: &str,
    data_dir: PathBuf,
    policy: NodeCidrPolicy,
    overlay: &PodNetworkSettings,
) -> NodeNetworkConfig {
    NodeNetworkConfig {
        node_name: node_name.to_owned(),
        data_dir,
        conflist: ConflistMode::Follow,
        routes: true,
        masquerade: Masquerade::Cluster(policy.cluster),
        pod_network: Some(policy),
        component: "rustkube-agent",
        backend: overlay.backend,
        vxlan: overlay.vxlan.clone(),
        add_gate: None,
        underlay: None,
        advert: None,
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
    /// `--pod-network-backend`.
    pub backend: PodNetworkBackend,
    /// The overlay device settings (with `vxlan` / `auto`).
    pub vxlan: VxlanSettings,
    /// The overlay's local address of a node without a Node (a route-only
    /// API server: the address `default/kubernetes` publishes for it, which
    /// workers take as its VTEP, F-209); `None` for a node with a Node (its
    /// InternalIP).
    pub underlay: Option<Ipv4Addr>,
    /// A route-only HA voter's VTEP advertisement, carried by its apiserver
    /// lease (F-209, [`crate::pod_overlay::VtepAdvert`]): set after every
    /// pass, and no pass runs before its lease reconciler published once.
    pub advert: Option<crate::pod_overlay::VtepAdvert>,
    /// F-158: the kubelet's CNI `ADD` gate, opened after each pass that
    /// left an authoritative default conflist ([`admits_add`]) and closed
    /// after every other pass (withheld or invalid claim, a failed
    /// quiesce, a pending overlay MTU, or a pass that died). `None`: the
    /// kubelet's `ADD`s are not gated by this reconciler.
    pub add_gate: Option<CniAddGate>,
}

impl NodeNetworkConfig {
    /// Gates the kubelet's new CNI `ADD`s on this reconciler's passes.
    #[must_use]
    pub fn with_add_gate(mut self, gate: CniAddGate) -> Self {
        self.add_gate = Some(gate);
        self
    }
}

/// F-158: whether a conflist pass outcome lets new pods be attached: our
/// conflist matches the validated range (written or unchanged), or a
/// conflist we never own is in place. Anything else (no pass, a withheld
/// or quiesced conflist, a failed write or removal) keeps `ADD` closed.
#[must_use]
pub fn admits_add(conflist: Option<&Result<WriteOutcome, String>>) -> bool {
    matches!(
        conflist,
        Some(Ok(WriteOutcome::Written
            | WriteOutcome::Unchanged
            | WriteOutcome::Foreign))
    )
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

/// F-158: opens or closes `cfg`'s CNI `ADD` gate after a pass whose
/// conflist outcome was `conflist` (`None`: no outcome, e.g. the pass died).
fn gate_add_after_pass(cfg: &NodeNetworkConfig, conflist: Option<&Result<WriteOutcome, String>>) {
    if let Some(gate) = &cfg.add_gate {
        gate.set(admits_add(conflist));
    }
}

/// After a pass that died (its blocking task panicked or was cancelled):
/// nothing it did is known, so any VTEP record is withdrawn (F-209) and
/// the CNI `ADD` gate closes, as its quiesce may not have run (F-158).
fn after_dead_pass(cfg: &NodeNetworkConfig) {
    if let Some(adv) = &cfg.advert {
        adv.set_peers(Vec::new());
        adv.set(None);
    }
    gate_add_after_pass(cfg, None);
}

/// Test hook: one host-gw conflist pass of `cfg` over `peers` (this
/// node's range from its own entry) followed by the gate update
/// [`watch_once`] makes; returns the outcome and whether to retry.
#[cfg(test)]
pub(crate) fn conflist_pass_and_gate(
    cfg: &NodeNetworkConfig,
    peers: &[PeerNode],
) -> (Option<Result<WriteOutcome, String>>, bool) {
    let own = peers
        .iter()
        .find(|p| p.name == cfg.node_name)
        .map(|p| p.pod_cidr.clone())
        .unwrap_or_default();
    let (res, failed) =
        conflist::conflist_pass(cfg, &own, peers, crate::default_cni::PodMtu::Default);
    gate_add_after_pass(cfg, res.as_ref());
    (res, failed)
}

/// What one blocking [`apply`] pass did.
#[derive(Debug, Default)]
struct Applied {
    conflist: Option<Result<WriteOutcome, String>>,
    problems: Vec<(String, String)>,
    pending: Vec<String>,
    errors: Vec<String>,
    changed: usize,
    /// F-158: quiescing failed: retry soon (fail closed, never write).
    quiesce_failed: bool,
    /// This node's vtep MAC once its overlay device is up.
    vtep_mac: Option<MacAddr>,
    /// Its overlay device's MTU once it is up (the pods' MTU).
    overlay_mtu: Option<u32>,
    /// F-226: (device, message) when a foreign vxlan device holds our name.
    device_refused: Option<(String, String)>,
    /// F-238: the device plan refused this pass (a link under our name
    /// that is not ours, foreign vxlan or not, or our VNI/port taken).
    device_plan_refused: bool,
    /// F-209: the device is up and its entries and routes were installed
    /// without an error ([`api_servers::advert_record`]).
    overlay_ready: bool,
    /// The overlay device was attempted this pass and is not up (refused or
    /// failed; not set while the Node has no InternalIP yet).
    overlay_failed: bool,
    /// F-248: the InternalIPs of the Nodes this pass planned overlay entries
    /// and a pod route for (installed when [`Self::overlay_ready`]).
    routed_peers: Vec<Ipv4Addr>,
    /// The pod MTU of the conflist this pass kept or wrote (D 5/7).
    conflist_mtu: Option<crate::default_cni::PodMtu>,
}

/// Writes the conflist (when due) and reconciles the routes (blocking:
/// filesystem + netlink).
fn apply(
    cfg: &NodeNetworkConfig,
    own_cidr: &str,
    peers: &[PeerNode],
    api_servers: &[ApiServer],
) -> Applied {
    let mut out = Applied::default();
    let own = parse_pod_cidr(own_cidr);
    // The overlay device before the conflist: its MTU is the pods' MTU,
    // so with vxlan / auto no conflist exists until it is up.
    let routes: Option<Vec<HostRoute>> = if cfg.routes {
        match rk_cni::host_routes::list_host_routes() {
            Ok(r) => Some(r.iter().filter_map(HostRoute::from_kernel).collect()),
            Err(e) => {
                out.errors.push(format!("list routes: {e}"));
                None
            }
        }
    } else {
        None
    };
    let errors_before_overlay = out.errors.len();
    let overlay = match &routes {
        Some(r) if cfg.backend.uses_overlay() => ensure_overlay(cfg, peers, r, &mut out),
        _ => None,
    };
    // Masquerade before the conflist: pods started over a new one need it.
    // F-238: after the device pass, which tells whether our device's name
    // is held by a foreign one (its errors kept out of `overlay_ready`).
    let masq_error = ensure_masquerade(cfg, peers, &out);
    let mtu = conflist::pass_mtu(cfg, out.overlay_mtu, out.overlay_failed);
    (out.conflist, out.quiesce_failed) = conflist::conflist_pass(cfg, own_cidr, peers, mtu);
    out.conflist_mtu = matches!(out.conflist, Some(Ok(_))).then_some(mtu);
    let Some(routes) = routes else {
        out.errors.extend(masq_error);
        return out;
    };
    // A peer on another VNI / UDP port is never reached through the overlay.
    let (planned, mismatched) = vxlan_mismatches(cfg, peers);
    let plan = plan_peers(
        &cfg.node_name,
        own,
        cfg.pod_network,
        &planned,
        &routes,
        cfg.backend,
        overlay,
    );
    out.problems = plan.problems;
    out.pending = plan.pending;
    flag_mismatches(&mut out, mismatched);
    if cfg.backend.uses_overlay() {
        // F-209: API servers without a Node are overlay peers too.
        let mut entries = plan.overlay;
        out.routed_peers = entries.iter().map(|p| p.node_ip).collect();
        let (api_entries, api_problems) =
            plan_api_servers(cfg, api_servers, peers, &routes, overlay);
        entries.extend(api_entries);
        out.problems.extend(api_problems);
        entries.sort_unstable();
        // Neighbours and FDB before the routes that need them.
        apply_overlay_entries(cfg, own, overlay, &entries, &routes, &mut out);
    }
    apply_routes(&plan.routes, &routes, &mut out);
    out.overlay_ready = overlay.is_some() && out.errors.len() == errors_before_overlay;
    out.errors.extend(masq_error);
    if !cfg.backend.uses_overlay() {
        let (n, errors) = pod_overlay::teardown(&cfg.vxlan, &routes, RTPROT_RUSTKUBE);
        out.changed += n;
        out.errors.extend(errors);
    }
    out
}

/// Programs the pod egress masquerade ([`crate::pod_masq`]) for this pass
/// (blocking; `None`: nothing to do, or done).
fn ensure_masquerade(cfg: &NodeNetworkConfig, peers: &[PeerNode], out: &Applied) -> Option<String> {
    let cluster = cfg.pod_network.map(|p| p.cluster);
    let ranges = masquerade_ranges(cfg.masquerade, cluster, peers);
    if ranges.is_empty() {
        return None;
    }
    let masq = crate::pod_masq::ensure(&ranges, masq_overlay_device(cfg, out)).err();
    crate::forward_accept::ensure_logged(&ranges);
    masq
}

/// The device whose pod traffic [`crate::pod_masq`] accepts without
/// masquerading: this node's overlay device (`vxlan` / `auto`), unless the
/// device pass refused it ([`Applied::device_plan_refused`]): a foreign vxlan
/// device holding its name (F-226), or a link of another kind. F-238: that
/// link is not ours and gets none of our routes, so whatever it carries from
/// the pods (another overlay's, or an administrator's) keeps its
/// masquerade; an `oifname` accept would send it out with the pod's source
/// address. (A refusal for our VNI/port taken by another device withholds
/// it too: then no device of ours carries pod traffic either.)
fn masq_overlay_device<'a>(cfg: &'a NodeNetworkConfig, out: &Applied) -> Option<&'a str> {
    (cfg.backend.uses_overlay() && !out.device_plan_refused).then_some(cfg.vxlan.device.as_str())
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
    device_events: DeviceRefusalEvents,
    /// The pod MTU of the last conflist kept or written (D 5/7).
    conflist_mtu: Option<crate::default_cni::PodMtu>,
    /// F-273: the masquerade ranges of the last pass, which
    /// [`spawn_forward_recheck`] keeps the FORWARD jump placed for.
    forward_ranges: Arc<Mutex<Vec<Ipv4Cidr>>>,
}

impl Reported {
    /// Records the ranges a pass over `peers` gave the FORWARD accepts.
    fn note_pass(&self, cfg: &NodeNetworkConfig, peers: &[PeerNode]) {
        let cluster = cfg.pod_network.map(|p| p.cluster);
        *self
            .forward_ranges
            .lock()
            .unwrap_or_else(PoisonError::into_inner) =
            masquerade_ranges(cfg.masquerade, cluster, peers);
    }
}

/// F-273: re-checks the FORWARD jump's place every
/// [`crate::forward_accept::RECHECK`] between full passes (one
/// `iptables -S FORWARD`: no API read, no route pass), for the ranges of the
/// last pass, so a filtering rule appended after the jump (an
/// administrator's, `ufw reload` re-appending its chains) is honoured within
/// seconds rather than at the next [`RESYNC`]. Nothing runs before the first
/// pass (a gated voter touches nothing on the host).
fn spawn_forward_recheck(
    reported: &Reported,
    shutdown: ShutdownSignal,
) -> tokio::task::JoinHandle<()> {
    spawn_recheck_every(
        reported,
        shutdown,
        crate::forward_accept::RECHECK,
        crate::forward_accept::recheck_logged,
    )
}

/// [`spawn_forward_recheck`] with its interval and its blocking `check`
/// as parameters (F-276: the test runs the same wiring with a recorder).
/// `check` sees the ranges [`Reported::note_pass`] recorded last, every
/// `every`, off the runtime; never while they are empty; the task ends on
/// `shutdown`.
fn spawn_recheck_every<F>(
    reported: &Reported,
    mut shutdown: ShutdownSignal,
    every: std::time::Duration,
    check: F,
) -> tokio::task::JoinHandle<()>
where
    F: Fn(&[Ipv4Cidr]) + Clone + Send + 'static,
{
    let ranges = Arc::clone(&reported.forward_ranges);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                _ = tick.tick() => {}
            }
            let now = ranges
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if now.is_empty() {
                continue;
            }
            let check = check.clone();
            let checked = tokio::task::spawn_blocking(move || check(&now)).await;
            if let Err(e) = checked {
                log::warn(
                    "node-network",
                    "forward_recheck_failed",
                    format!("error={}", log::quote_value(&e.to_string())),
                );
            }
        }
    })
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
            "node={} conflist={:?} routes={} masquerade={:?} backend={} overlay_local={}",
            log::quote_value(&cfg.node_name),
            cfg.conflist,
            cfg.routes,
            cfg.masquerade,
            cfg.backend,
            cfg.underlay
                .map_or_else(|| "node-internal-ip".to_owned(), |ip| ip.to_string())
        ),
    );
    let mut reported = Reported::default();
    let recheck = spawn_forward_recheck(&reported, shutdown.clone());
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
    drop(recheck.await);
    log::info("node-network", "stopped", "");
}

/// Strips heavy `Node` fields that [`PeerNode::from_node`] does not read while
/// preserving `metadata.name`, `metadata.resource_version`, `metadata.annotations`
/// (needed for VXLAN VTEP overlay peer metadata), `spec.pod_cidr(s)`, and
/// `status.addresses`.
fn strip_unused_node_fields(node: &mut NodeObj) {
    let n = &mut node.0;
    n.metadata.managed_fields = Vec::new();
    n.metadata.labels = None;
    n.metadata.owner_references = Vec::new();
    n.metadata.finalizers = Vec::new();
    n.status.images = Vec::new();
    n.status.conditions = Vec::new();
    n.status.volumes_in_use = Vec::new();
    n.status.volumes_attached = Vec::new();
    n.status.allocatable = None;
    n.status.capacity = None;
    n.status.daemon_endpoints = rk_api_core::NodeDaemonEndpoints::default();
    n.status.node_info = rk_api_core::NodeSystemInfo::default();
    n.status.config = None;
    n.status.runtime_handlers = Vec::new();
    n.status.features = None;
    n.status.declared_features = Vec::new();
}

/// One Node watch: `Ok` on shutdown, `Err` when the watch broke.
#[allow(clippy::cognitive_complexity)]
#[allow(clippy::too_many_lines)]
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
    let inf_cfg = InformerConfig::new()
        .with_request_context(ctx.clone())
        .with_strip_managed_fields(true);
    let factory = SharedInformerFactory::with_default_config(client.clone(), inf_cfg.clone());
    let inf = factory
        .informer_with_transform::<NodeObj>(inf_cfg, Arc::new(strip_unused_node_fields))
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
    let mut last: Option<(String, Vec<PeerNode>, Vec<ApiServer>)> = None;
    // F-209: the API servers without a Node, re-read every pass (a failed
    // read keeps the previous list).
    let mut api_servers: Vec<ApiServer> = Vec::new();
    let mut force = true;
    // F-158: a failed quiesce is retried soon, not at the next resync.
    let mut retry_quiesce = false;
    // Retry a failed `GET endpoints/default/kubernetes` promptly rather than
    // waiting a full 30 s `RESYNC`.
    let mut retry_api_servers = false;
    // Persistent deadline so a continuous stream of Node informer events cannot
    // reset and starve the 5 s retry timer (or spam failed fetches per event).
    let mut retry_deadline: Option<tokio::time::Instant> = None;
    let mut retry_due = false;
    let result = loop {
        let mut peers: Vec<PeerNode> = inf
            .lister()
            .snapshot()
            .list_all()
            .iter()
            .map(|n| PeerNode::from_node(&n.0))
            .collect();
        peers.sort_by(|a, b| a.name.cmp(&b.name));
        let own = peers.iter().find(|p| p.name == cfg.node_name);
        let own_cidr = own.map(|p| p.pod_cidr.clone()).unwrap_or_default();
        let own_ip = own.and_then(|p| p.internal_ip);
        let nodes_unchanged = last
            .as_ref()
            .is_some_and(|(c, p, _)| *c == own_cidr && *p == peers);
        let wants_api_servers = !cfg.node_name.is_empty() && cfg.backend.uses_overlay();
        // Skip fetching `default/kubernetes` Endpoints on routine Node status
        // heartbeats that did not alter `own_cidr` or `peers`; startup, peer
        // changes, due failed-fetch retries, and the periodic `RESYNC` tick
        // still refresh it.
        if wants_api_servers && (force || !nodes_unchanged || (retry_api_servers && retry_due)) {
            let read = api_servers::fetch_api_servers(client, ctx, cfg, own_ip);
            if let Some(read) = Box::pin(read).await {
                api_servers = read;
                retry_api_servers = false;
            } else {
                retry_api_servers = true;
            }
        }
        let unchanged = nodes_unchanged && last.as_ref().is_some_and(|(_, _, a)| *a == api_servers);
        // F-209: a voter touches nothing on the host before its lease
        // reconciler published once (withdrawing any VTEP record an earlier
        // process left behind), so no worker keeps steering into a device
        // this pass may recreate or remove (retried every few seconds).
        let gated = waits_for_publisher(cfg);
        if !gated && (force || !unchanged) {
            last = Some((own_cidr.clone(), peers.clone(), api_servers.clone()));
            reported.note_pass(cfg, &peers);
            let published = peers
                .iter()
                .find(|p| !cfg.node_name.is_empty() && p.name == cfg.node_name)
                .map(|p| (p.vtep_mac.clone(), p.backend.clone(), p.vxlan.clone()));
            let job_cfg = cfg.clone();
            let job_cidr = own_cidr.clone();
            let job_api = api_servers.clone();
            let applied =
                tokio::task::spawn_blocking(move || apply(&job_cfg, &job_cidr, &peers, &job_api))
                    .await;
            match applied {
                Ok(a) => {
                    gate_add_after_pass(cfg, a.conflist.as_ref());
                    retry_quiesce = a.quiesce_failed;
                    api_servers::advertise(cfg, &a);
                    if let Some(published) = published {
                        Box::pin(publish_vtep(client, ctx, cfg, &published, a.vtep_mac)).await;
                    }
                    Box::pin(report(client, ctx, cfg, &own_cidr, a, reported)).await;
                }
                Err(e) => {
                    after_dead_pass(cfg);
                    retry_quiesce = cfg.conflist != ConflistMode::Off;
                    log::warn(
                        "node-network",
                        "apply_failed",
                        format!("error={}", log::quote_value(&e.to_string())),
                    );
                }
            }
        }
        force = gated;
        retry_due = false;
        let need_retry = retry_quiesce || gated || retry_api_servers;
        if need_retry {
            if retry_deadline.is_none() {
                retry_deadline = Some(tokio::time::Instant::now() + RETRY);
            }
        } else {
            retry_deadline = None;
        }
        let sleep_retry = async {
            match retry_deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break Ok(()),
            () = sleep_retry, if need_retry => {
                force = true;
                retry_due = true;
                retry_deadline = None;
            }
            _ = resync.tick() => {
                force = true;
                retry_due = true;
                retry_deadline = None;
            }
            ev = sub.recv() => {
                if ev.is_none() {
                    break Err("node watch closed".to_owned());
                }
                while sub.try_recv().is_ok() {}
            },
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
    // One Event per peer and problem text; a cleared problem is logged once
    // (a fixed VNI / port mismatch, a peer that left).
    for (peer, _) in reported.problems.difference(&problems) {
        if !problems.iter().any(|(p, _)| p == peer) {
            log::info(
                "node-network",
                "pod_network_routable",
                format!("node={node} peer={}", log::quote_value(peer)),
            );
        }
    }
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
    Box::pin(report_mtu_raised(
        client,
        ctx,
        cfg,
        a.conflist_mtu,
        reported,
    ))
    .await;
    Box::pin(report_device_refusal(
        client,
        ctx,
        &cfg.node_name,
        cfg.component,
        a.device_refused,
        &mut reported.device_events,
    ))
    .await;
}

/// D 5/7: logs and posts the one [`conflist::mtu_raised`] transition.
async fn report_mtu_raised<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    cfg: &NodeNetworkConfig,
    now: Option<crate::default_cni::PodMtu>,
    reported: &mut Reported,
) {
    if let Some(msg) = conflist::mtu_raised(reported.conflist_mtu, now) {
        log::warn(
            "node-network",
            REASON_POD_OVERLAY_MTU_RAISED,
            format!(
                "node={} message={}",
                log::quote_value(&cfg.node_name),
                log::quote_value(&msg)
            ),
        );
        if !cfg.node_name.is_empty() {
            Box::pin(post_node_event(
                client,
                ctx,
                &cfg.node_name,
                cfg.component,
                REASON_POD_OVERLAY_MTU_RAISED,
                msg,
            ))
            .await;
        }
    }
    if now.is_some() {
        reported.conflist_mtu = now;
    }
}

#[cfg(test)]
mod tests;
