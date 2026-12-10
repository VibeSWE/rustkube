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
