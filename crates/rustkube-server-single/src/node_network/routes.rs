//! Route planning of the default pod network (pure): the kernel routes it
//! reads ([`HostRoute`]), the on-link test, the owned gateway routes it
//! wants ([`desired_routes`]) and their diff ([`diff_routes`]); the
//! module root applies them.

use super::*;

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
    pub(super) fn contains(&self, ip: Ipv4Addr) -> bool {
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
/// `own_cidr`), a worker on this very host. Every routed podCIDR must be
/// one node block of `policy` (F-126) that intersects no range any other
/// Node names (F-326 D12).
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
    // OWNERSHIP (F-326 D6/D12): every IPv4 range another peer names (each
    // `spec.podCIDRs` entry and the scalar, agreeing or not, host bits
    // masked), whatever its size: an imported subrange (a `/25`) or a
    // supernet counts as much as a node block. A route DESTINATION is only
    // ever a peer's primary that is exactly one node block of `policy`
    // ([`peer_target`]), and it is not installed while it intersects a
    // range another peer names (no unambiguous owner).
    let claimed: Vec<(&str, Ipv4Cidr)> = peers
        .iter()
        .filter(|p| p.name != own)
        .flat_map(|p| p.claims.iter().map(move |c| (p.name.as_str(), *c)))
        .collect();
    // This node's routed range and every other range it names.
    let mut own_claims: Vec<Ipv4Cidr> = own_cidr.into_iter().collect();
    own_claims.extend(
        peers
            .iter()
            .filter(|p| !own.is_empty() && p.name == own)
            .flat_map(|p| p.claims.iter().copied()),
    );
    for p in peers {
        if p.name == own || p.pod_cidr.is_empty() {
            continue;
        }
        let Some((cidr, ip)) = peer_target(p, &own_claims, policy, &claimed, &mut plan.problems)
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
