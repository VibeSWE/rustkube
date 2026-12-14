//! Pure-Rust UDP conntrack eviction (`NFNL_SUBSYS_CTNETLINK` / `IPCTNL_MSG_CT_DELETE`)
//! for stale Kubernetes UDP Service backends (zero `unsafe`, zero `conntrack` CLI subprocesses).

use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};

use rk_proxy_model::{IpCidr, Ipv4Cidr, Ipv6Cidr, Protocol};
use rustix::fd::OwnedFd;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::sockopt::{self, Timeout};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

use crate::backend::NFNETLINK_RECV_TIMEOUT;
use crate::error::{ERRNO_EAGAIN, ERRNO_ENOENT, NftError, NftErrorKind};
use crate::wire::{
    NFPROTO_IPV4, NFPROTO_IPV6, NLA_F_NESTED, NLA_TYPE_MASK, NLM_F_ACK, NLM_F_DUMP,
    NLM_F_DUMP_INTR, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR, NLMSG_ERROR_MIN_PAYLOAD, NLMSG_HDRLEN,
    RTN_LOCAL, align4, finalize_nlmsg_at, next_seq, nla_iter, push_nfgenmsg, push_nla,
    push_nla_be32, push_nla_u8, push_nlmsghdr,
};

/// `NFNL_SUBSYS_CTNETLINK` (`1`, `uapi/linux/netfilter/nfnetlink.h`).
pub const NFNL_SUBSYS_CTNETLINK: u16 = 1;
/// `IPCTNL_MSG_CT_NEW` (`0`).
pub const IPCTNL_MSG_CT_NEW: u16 = 0;
/// `IPCTNL_MSG_CT_GET` (`1`).
pub const IPCTNL_MSG_CT_GET: u16 = 1;
/// `IPCTNL_MSG_CT_DELETE` (`2`).
pub const IPCTNL_MSG_CT_DELETE: u16 = 2;

// `enum ctattr_type` (`uapi/linux/netfilter/nfnetlink_conntrack.h`).
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_ID: u16 = 12;

// `enum ctattr_tuple`.
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;

// `enum ctattr_ip`.
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;

// `enum ctattr_l4proto`.
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;

/// Composes a `ctnetlink` netlink message type (`(NFNL_SUBSYS_CTNETLINK << 8) | op`).
#[inline]
#[must_use]
pub const fn ct_msg_type(op: u16) -> u16 {
    (NFNL_SUBSYS_CTNETLINK << 8) | op
}

#[inline]
fn cidr_prefix_len(cidr: IpCidr) -> u8 {
    match cidr {
        IpCidr::V4(v4) => v4.prefix_len(),
        IpCidr::V6(v6) => v6.prefix_len(),
    }
}

/// One route entry in Linux `RT_TABLE_LOCAL` (`255`) pairing its destination prefix with
/// Linux `RTA_PRIORITY` metric (`0` when omitted) and whether `rtm_type == RTN_LOCAL`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct LocalRouteEntry {
    /// Destination prefix (`RTA_DST` + `rtm_dst_len`).
    pub prefix: IpCidr,
    /// Linux `RTA_PRIORITY` route metric (`0` when omitted, matching Linux).
    pub metric: u32,
    /// `true` iff `rtm_type == RTN_LOCAL`; `false` for non-local overrides
    /// (`RTN_BROADCAST`, `RTN_UNICAST`, `RTN_BLACKHOLE`, `RTN_UNREACHABLE`, `RTN_PROHIBIT`).
    pub is_local: bool,
}

/// Snapshot of Linux `RT_TABLE_LOCAL` (`255`) IPv4/IPv6 routes discovered via `RTM_GETROUTE`,
/// capturing both `RTN_LOCAL` prefixes and non-`RTN_LOCAL` overrides (e.g. `RTN_BROADCAST`
/// `127.255.255.255/32`, `RTN_UNICAST`, `RTN_BLACKHOLE`, `RTN_UNREACHABLE`, `RTN_PROHIBIT`)
/// together with their `RTA_PRIORITY` route metric in exact kernel dump order so
/// longest-prefix + lowest-metric + first-in-FIB-order lookup matches Linux
/// `fib daddr/saddr type == RTN_LOCAL`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct LocalRouteTable {
    /// Deduplicated `RT_TABLE_LOCAL` route entries `(prefix, metric, is_local)` in exact
    /// kernel netlink dump order (first-seen order preserved for equal-`(prefix_len, metric)`
    /// FIB alias tie breaking), shared via `Arc` so cloning across expanded eviction targets is
    /// an `O(1)` atomic refcount bump with zero per-target deep copies.
    pub entries: Arc<[LocalRouteEntry]>,
}

impl LocalRouteTable {
    /// Constructs a [`LocalRouteTable`] from metric-aware [`LocalRouteEntry`] records,
    /// preserving exact netlink dump order while deduplicating identical `(prefix, metric,
    /// is_local)` entries by first occurrence.
    #[must_use]
    pub fn from_entries(entries: Vec<LocalRouteEntry>) -> Self {
        let mut seen = BTreeSet::new();
        let mut deduped = Vec::with_capacity(entries.len());
        for entry in entries {
            if seen.insert(entry) {
                deduped.push(entry);
            }
        }
        Self {
            entries: Arc::from(deduped),
        }
    }

    /// Returns `true` when `self` and `other` share the exact same backing
    /// `Arc<[LocalRouteEntry]>` allocation.
    #[inline]
    #[must_use]
    pub fn shares_entries_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.entries, &other.entries)
    }

    /// Returns the raw data pointer to the backing `LocalRouteEntry` slice.
    #[inline]
    #[must_use]
    pub fn entries_ptr(&self) -> *const LocalRouteEntry {
        self.entries.as_ptr()
    }

    /// Constructs a canonicalized [`LocalRouteTable`] from metric-`0` `RTN_LOCAL` and
    /// non-`RTN_LOCAL` prefix lists.
    #[must_use]
    pub fn new(local_prefixes: Vec<IpCidr>, non_local_prefixes: Vec<IpCidr>) -> Self {
        let mut entries = Vec::with_capacity(
            local_prefixes
                .len()
                .saturating_add(non_local_prefixes.len()),
        );
        for prefix in local_prefixes {
            entries.push(LocalRouteEntry {
                prefix,
                metric: 0,
                is_local: true,
            });
        }
        for prefix in non_local_prefixes {
            entries.push(LocalRouteEntry {
                prefix,
                metric: 0,
                is_local: false,
            });
        }
        Self::from_entries(entries)
    }

    /// Constructs a [`LocalRouteTable`] containing only metric-`0` `RTN_LOCAL` prefixes and no
    /// non-local overrides.
    #[must_use]
    pub fn from_local_prefixes(local_prefixes: Vec<IpCidr>) -> Self {
        Self::new(local_prefixes, Vec::new())
    }

    /// Returns `true` when `entries` is empty.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the sorted, deduplicated `RTN_LOCAL` destination prefixes in `RT_TABLE_LOCAL`.
    #[must_use]
    pub fn local_prefixes(&self) -> Vec<IpCidr> {
        let mut out: Vec<IpCidr> = self
            .entries
            .iter()
            .filter(|e| e.is_local)
            .map(|e| e.prefix)
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Evaluates Linux `RT_TABLE_LOCAL` longest-prefix, lowest-metric, first-in-FIB-order
    /// lookup for `ip` (matching Linux `fib_trie.c` alias selection):
    /// * `Some(true)` — winning route is `RTN_LOCAL` (longest prefix, then lowest `metric`,
    ///   then earliest entry in netlink dump order).
    /// * `Some(false)` — winning route is non-`RTN_LOCAL` (overrides `RTM_GETADDR` and loopback).
    /// * `None` — `ip` is unspecified/multicast or no route in `RT_TABLE_LOCAL` matches `ip`.
    #[must_use]
    pub fn lookup(&self, ip: IpAddr) -> Option<bool> {
        if ip.is_unspecified() || ip.is_multicast() {
            return None;
        }
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.prefix.contains(ip))
            .max_by_key(|&(idx, e)| {
                (
                    cidr_prefix_len(e.prefix),
                    core::cmp::Reverse(e.metric),
                    core::cmp::Reverse(idx),
                )
            })
            .map(|(_, e)| e.is_local)
    }

    /// Evaluates Linux `RT_TABLE_LOCAL` lookup for `ip`: returns `true` iff `ip` is routable
    /// (not unspecified/multicast) and its winning `RT_TABLE_LOCAL` route (longest prefix,
    /// then lowest `metric`) is `RTN_LOCAL`.
    #[must_use]
    pub fn is_local(&self, ip: IpAddr) -> bool {
        self.lookup(ip) == Some(true)
    }

    /// Evaluates whether `ip` is host-local combining `RT_TABLE_LOCAL` routes with `RTM_GETADDR`
    /// interface addresses: any matching route in `RT_TABLE_LOCAL` (whether `RTN_LOCAL` or an
    /// explicit non-local override such as `unicast 192.0.2.50/32`) takes precedence over
    /// `RTM_GETADDR`, matching Linux `fib daddr/saddr type local`.
    #[must_use]
    pub fn is_local_with_addrs(&self, ip: IpAddr, local_node_ips: &[IpAddr]) -> bool {
        if ip.is_unspecified() || ip.is_multicast() {
            return false;
        }
        match self.lookup(ip) {
            Some(is_local) => is_local,
            None => local_node_ips.contains(&ip),
        }
    }
}

/// Parsed 5-tuple inside a `ctnetlink` `CTA_TUPLE_ORIG` or `CTA_TUPLE_REPLY` attribute.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CtTuple {
    /// Source IP address.
    pub src_ip: IpAddr,
    /// Destination IP address.
    pub dst_ip: IpAddr,
    /// Layer-4 protocol number (`17` for UDP).
    pub proto: u8,
    /// Source L4 port (host byte order).
    pub src_port: u16,
    /// Destination L4 port (host byte order).
    pub dst_port: u16,
}

/// Decoded `IPCTNL_MSG_CT_NEW` conntrack entry returned by a `ctnetlink` dump.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CtEntry {
    /// Netfilter family (`NFPROTO_IPV4` or `NFPROTO_IPV6`).
    pub family: u8,
    /// Original direction tuple (client -> service VIP).
    pub orig: CtTuple,
    /// Reply direction tuple (backend -> client/SNAT).
    pub reply: CtTuple,
    /// Optional kernel conntrack entry ID (`CTA_ID`).
    pub id: Option<u32>,
}

/// Which UDP conntrack entries are stale: upstream
/// `pkg/proxy/conntrack/cleanup.go` `CleanStaleEntries` (Kubernetes v1.37.3)
/// semantics, built from a set of frontends and their serving endpoints.
///
/// RC16FC-07-R8: only `rustkube uninstall` uses it now (with
/// [`crate::kept_table_udp_frontends`]: nothing serves afterwards); the
/// applier's own reconcile judges entries with the dispatch oracle instead
/// (see [`ConntrackCleaner::evict_udp`]).
///
/// * Every UDP `ip:port` frontend (`ClusterIP`, LoadBalancer VIP, external IP;
///   upstream cleanup.go:101-111) maps to the serving endpoints of the Service
///   that owns it (upstream `IsServing()`, cleanup.go:83-86: traffic policy,
///   topology and termination are ignored, so a Service change never breaks an
///   existing flow). A Service without serving endpoints maps to the empty set:
///   every flow to its frontends is stale (cleanup.go:89-97).
/// * Its NodePort maps to the same set, only when that set is not empty
///   (cleanup.go:112-122), matched on the destination port alone.
/// * An entry is stale when its original destination is an `ip:port` frontend
///   whose set lacks the entry's reply source, **or else** when its original
///   destination port is a NodePort whose set lacks it (cleanup.go:139-156,
///   including the fall-through from a frontend that does contain it, R4-2).
///   Deliberately narrower than upstream for a `ClusterIP` frontend
///   ([`Self::add_cluster_ip_frontend`]): its verdict is final, so a flow to a
///   `ClusterIP` on a port that equals another Service's NodePort number keeps
///   its serving backend (verifier `udp_overlap_clusterip_kept`). A `ClusterIP`
///   is never a node address, so no NodePort could have translated a flow to
///   it; an external or LoadBalancer IP can be one and still falls through.
///   The live reconcile needs no local address view for this.
/// * `rustkube uninstall` also gives [`Self::set_node_port_destinations`] the
///   host's local prefixes, so a NodePort there judges only flows to one of
///   them (RC16FC-07-R5-3: another system's DNAT to a remote address on the
///   same port survives; upstream's note at cleanup.go:113-117 wants this).
///
/// One `ip:port` (or NodePort) claimed by several Services keeps the set of the
/// Service the dataplane dispatches it to (`ProxyState` `dispatch_v4/v6`, built
/// first-claimant-wins by `rk-proxy-model`); upstream overwrites in Go map order
/// (cleanup.go:103-121), so the owner is unspecified there.
///
/// R5-7, the upstream limit kept: only CURRENT frontends are judged. A Service
/// deleted while no proxy ran, or a NodePort whose Service has no serving
/// endpoints, has no entry, so a sustained flow to it survives a restart, as
/// with upstream (cleanup.go:67-123); a host reboot clears it.
///
/// [`Self::retire_node_port`] adds a NodePort with no serving set that matches
/// only translated flows to a NodePort destination (`rustkube uninstall`:
/// nothing serves it afterwards).
///
/// RC16FC-07 rollback note: an entry with a NULL NAT binding (`orig` dst = a
/// frontend, `reply` src = that frontend: made by a packet sent while no proxy
/// table translated it, e.g. right after `rustkube uninstall`) is stale for
/// every frontend that has the frontend as no backend, so this reconcile (and
/// upstream kube-proxy's) deletes it on the next sweep; an older release that
/// only evicts removed backends never does (see `rustkube uninstall`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UdpStaleFilter {
    ip_frontends: BTreeMap<(IpAddr, u16), BTreeSet<(IpAddr, u16)>>,
    /// The `ip_frontends` keys that are `ClusterIP`s (a final verdict).
    cluster_ip_frontends: BTreeSet<(IpAddr, u16)>,
    /// Keyed `(is_ipv6, node_port)`.
    node_ports: BTreeMap<(bool, u16), BTreeSet<(IpAddr, u16)>>,
    /// Keyed `(is_ipv6, node_port)`: retired NodePorts (see [`UdpStaleFilter`]).
    retired_node_ports: BTreeSet<(bool, u16)>,
    /// RC16FC-07-R5-3: the destinations a NodePort accepts on (the host's
    /// local addresses, or the configured `node_port_addresses`); a flow to
    /// any other one is not judged by a NodePort. `None`: unrestricted, as
    /// upstream (the live reconcile).
    node_port_dsts: Option<Vec<IpCidr>>,
}

impl UdpStaleFilter {
    /// Maps the UDP frontend `ip:port` to `serving` unless an earlier call
    /// claimed it (first claimant wins, as the dataplane dispatch does).
    pub fn add_ip_frontend(
        &mut self,
        ip: IpAddr,
        port: u16,
        serving: impl IntoIterator<Item = (IpAddr, u16)>,
    ) {
        if let btree_map::Entry::Vacant(v) = self.ip_frontends.entry((ip, port)) {
            v.insert(serving.into_iter().collect());
        }
    }

    /// [`Self::add_ip_frontend`] for a Service's `ClusterIP`: when this call
    /// claims `ip:port`, a flow to it is judged by this frontend alone (see
    /// [`UdpStaleFilter`]).
    pub fn add_cluster_ip_frontend(
        &mut self,
        ip: IpAddr,
        port: u16,
        serving: impl IntoIterator<Item = (IpAddr, u16)>,
    ) {
        if !self.ip_frontends.contains_key(&(ip, port)) {
            self.cluster_ip_frontends.insert((ip, port));
        }
        self.add_ip_frontend(ip, port, serving);
    }

    /// Maps the UDP NodePort of family `is_ipv6` to `serving`, unless `serving`
    /// is empty (upstream cleanup.go:119) or an earlier call claimed it.
    pub fn add_node_port(
        &mut self,
        is_ipv6: bool,
        port: u16,
        serving: impl IntoIterator<Item = (IpAddr, u16)>,
    ) {
        let serving: BTreeSet<(IpAddr, u16)> = serving.into_iter().collect();
        if serving.is_empty() {
            return;
        }
        if let btree_map::Entry::Vacant(v) = self.node_ports.entry((is_ipv6, port)) {
            v.insert(serving);
        }
    }

    /// Marks the UDP NodePort of family `is_ipv6` retired: every flow to that
    /// port whose reply source differs from its original destination (it was
    /// translated) is stale.
    pub fn retire_node_port(&mut self, is_ipv6: bool, port: u16) {
        self.retired_node_ports.insert((is_ipv6, port));
    }

    /// RC16FC-07-R5-3: a NodePort (live or retired) matches only flows whose
    /// original destination is in `dsts` (the host's `RT_TABLE_LOCAL`
    /// `RTN_LOCAL` prefixes), so another system's DNAT to a remote address on
    /// the same port is never judged by it. `rustkube uninstall` sets it; the
    /// live reconcile does not (as upstream, a flow to a node address withdrawn
    /// before a restart is still judged there, R4-3).
    pub fn set_node_port_destinations(&mut self, dsts: Vec<IpCidr>) {
        self.node_port_dsts = Some(dsts);
    }

    /// RC16FC-07-R6-2: the frontends of the family (`is_ipv6`) only.
    #[must_use]
    pub fn for_family(&self, is_ipv6: bool) -> Self {
        Self {
            ip_frontends: self
                .ip_frontends
                .iter()
                .filter(|((ip, _), _)| ip.is_ipv6() == is_ipv6)
                .map(|(k, v)| (*k, v.clone()))
                .collect(),
            cluster_ip_frontends: self
                .cluster_ip_frontends
                .iter()
                .filter(|(ip, _)| ip.is_ipv6() == is_ipv6)
                .copied()
                .collect(),
            node_ports: self
                .node_ports
                .iter()
                .filter(|((v6, _), _)| *v6 == is_ipv6)
                .map(|(k, v)| (*k, v.clone()))
                .collect(),
            retired_node_ports: self
                .retired_node_ports
                .iter()
                .filter(|(v6, _)| *v6 == is_ipv6)
                .copied()
                .collect(),
            node_port_dsts: self.node_port_dsts.clone(),
        }
    }

    /// Whether no frontend is present (a reconcile would delete nothing).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ip_frontends.is_empty()
            && self.node_ports.is_empty()
            && self.retired_node_ports.is_empty()
    }

    /// Whether any frontend of the family (`is_ipv6`) is present.
    #[must_use]
    pub fn has_family(&self, is_ipv6: bool) -> bool {
        self.ip_frontends
            .keys()
            .any(|(ip, _)| ip.is_ipv6() == is_ipv6)
            || self.node_ports.keys().any(|&(v6, _)| v6 == is_ipv6)
            || self.retired_node_ports.iter().any(|&(v6, _)| v6 == is_ipv6)
    }

    /// Whether `entry` is a stale UDP flow (see [`UdpStaleFilter`]).
    #[must_use]
    pub fn is_stale(&self, entry: &CtEntry) -> bool {
        if entry.orig.proto != Protocol::Udp.number() {
            return false;
        }
        let backend = (entry.reply.src_ip, entry.reply.src_port);
        let dst = entry.orig.dst_ip;
        let frontend = (dst, entry.orig.dst_port);
        if let Some(serving) = self.ip_frontends.get(&frontend) {
            if !serving.contains(&backend) {
                return true;
            }
            // Verifier `udp_overlap_clusterip_kept`: a `ClusterIP`'s verdict
            // is final, no fall-through to a NodePort on the same number.
            if self.cluster_ip_frontends.contains(&frontend) {
                return false;
            }
        }
        let node_port = (dst.is_ipv6(), entry.orig.dst_port);
        let np_dst = self
            .node_port_dsts
            .as_ref()
            .map(|dsts| dsts.iter().any(|c| c.contains(dst)));
        if np_dst != Some(false)
            && self
                .node_ports
                .get(&node_port)
                .is_some_and(|serving| !serving.contains(&backend))
        {
            return true;
        }
        np_dst != Some(false)
            && self.retired_node_ports.contains(&node_port)
            && backend != (dst, entry.orig.dst_port)
    }
}

/// RC16FC-07-R6: the state-based revalidation of UDP conntrack entries after a
/// commit (or the first reconcile of an applier): the frontends whose rules
/// changed between the previously committed model and the current one (every
/// exact frontend after an adoption, whose predecessor is unknown), judged
/// against the CURRENT model only.
///
/// * An exact `ip:port` frontend ([`Self::revalidate_ip_frontend`]): an entry
///   to it is stale when its reply source (the translated backend) is not in
///   the current serving set (empty: the frontend no longer exists or nothing
///   serves it), or when its ORIGINAL source is outside the current
///   `loadBalancerSourceRanges` the dataplane enforces for it (empty: any
///   source). A draining but serving backend keeps its entries (R5-2).
/// * A NodePort ([`Self::revalidate_node_port`]), matched by family and
///   destination port only for the backends a possibly-live model served
///   through it (`candidates`): an entry is stale when its reply source is a
///   candidate outside the current serving set. Another system's same-port
///   DNAT (whose backend RustKube never served there) is never judged, so no
///   address discovery is needed (R6-2).
/// * A NodePort never judges an entry to a current exact frontend that the
///   dataplane dispatches ahead of it ([`Self::protect_exact_frontend`]): a
///   `ClusterIP` never, an external or LoadBalancer IP when it serves the
///   entry's backend (that frontend translated it). The global reconcile
///   keeps upstream's fall-through for those IPs ([`UdpStaleFilter`], R4-2).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UdpRevalidation {
    ip_frontends: BTreeMap<(IpAddr, u16), UdpIpFrontendRule>,
    /// Keyed `(is_ipv6, node_port)`.
    node_ports: BTreeMap<(bool, u16), UdpNodePortRule>,
    /// Current exact frontends no NodePort judges: `None` for a `ClusterIP`
    /// (never), else the backends it serves.
    exact_frontends: BTreeMap<(IpAddr, u16), Option<UdpBackends>>,
}

/// UDP backends `(ip, port)`.
type UdpBackends = BTreeSet<(IpAddr, u16)>;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct UdpIpFrontendRule {
    serving: BTreeSet<(IpAddr, u16)>,
    source_ranges: Vec<IpCidr>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct UdpNodePortRule {
    serving: BTreeSet<(IpAddr, u16)>,
    candidates: BTreeSet<(IpAddr, u16)>,
}

impl UdpRevalidation {
    /// Revalidates every entry to `ip:port` against its current `serving`
    /// set and `source_ranges` (both empty for a frontend that is gone).
    pub fn revalidate_ip_frontend(
        &mut self,
        ip: IpAddr,
        port: u16,
        serving: impl IntoIterator<Item = (IpAddr, u16)>,
        source_ranges: &[IpCidr],
    ) {
        self.ip_frontends.insert(
            (ip, port),
            UdpIpFrontendRule {
                serving: serving.into_iter().collect(),
                source_ranges: source_ranges.to_vec(),
            },
        );
    }

    /// Revalidates the entries to NodePort `port` (family `is_ipv6`) whose
    /// backend is one of `candidates` against its current `serving` set.
    pub fn revalidate_node_port(
        &mut self,
        is_ipv6: bool,
        port: u16,
        serving: impl IntoIterator<Item = (IpAddr, u16)>,
        candidates: impl IntoIterator<Item = (IpAddr, u16)>,
    ) {
        self.node_ports.insert(
            (is_ipv6, port),
            UdpNodePortRule {
                serving: serving.into_iter().collect(),
                candidates: candidates.into_iter().collect(),
            },
        );
    }

    /// Marks `ip:port` a current exact frontend: no NodePort judges an entry
    /// to it when it is a `ClusterIP` (`serving` is then ignored), or when it
    /// serves the entry's backend.
    pub fn protect_exact_frontend(
        &mut self,
        ip: IpAddr,
        port: u16,
        cluster_ip: bool,
        serving: impl IntoIterator<Item = (IpAddr, u16)>,
    ) {
        let kept = (!cluster_ip).then(|| serving.into_iter().collect());
        self.exact_frontends.insert((ip, port), kept);
    }

    /// Whether NodePort `port` (family `is_ipv6`) is revalidated.
    #[must_use]
    pub fn judges_node_port(&self, is_ipv6: bool, port: u16) -> bool {
        self.node_ports.contains_key(&(is_ipv6, port))
    }

    /// How many frontends are revalidated.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ip_frontends.len() + self.node_ports.len()
    }

    /// Whether no frontend is revalidated (nothing can be stale).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ip_frontends.is_empty() && self.node_ports.is_empty()
    }

    /// Whether any revalidated frontend is of the family (`is_ipv6`).
    #[must_use]
    pub fn has_family(&self, is_ipv6: bool) -> bool {
        self.ip_frontends
            .keys()
            .any(|(ip, _)| ip.is_ipv6() == is_ipv6)
            || self.node_ports.keys().any(|&(v6, _)| v6 == is_ipv6)
    }

    /// Whether `entry` is a stale UDP flow (see [`UdpRevalidation`]).
    #[must_use]
    pub fn is_stale(&self, entry: &CtEntry) -> bool {
        if entry.orig.proto != Protocol::Udp.number() {
            return false;
        }
        let backend = (entry.reply.src_ip, entry.reply.src_port);
        let frontend = (entry.orig.dst_ip, entry.orig.dst_port);
        if let Some(rule) = self.ip_frontends.get(&frontend) {
            let source_allowed = rule.source_ranges.is_empty()
                || rule
                    .source_ranges
                    .iter()
                    .any(|c| c.contains(entry.orig.src_ip));
            if !source_allowed || !rule.serving.contains(&backend) {
                return true;
            }
        }
        match self.exact_frontends.get(&frontend) {
            Some(None) => return false,
            Some(Some(serving)) if serving.contains(&backend) => return false,
            _ => {}
        }
        self.node_ports
            .get(&(frontend.0.is_ipv6(), frontend.1))
            .is_some_and(|np| np.candidates.contains(&backend) && !np.serving.contains(&backend))
    }
}

/// Abstraction for evicting stale UDP conntrack entries after nftables updates.
pub trait ConntrackCleaner: Send {
    /// RC16FC-07: deletes every live UDP entry `filter` finds stale
    /// ([`UdpStaleFilter::is_stale`]; `rustkube uninstall`).
    ///
    /// Returns the number of conntrack entries evicted.
    fn reconcile_udp(&mut self, filter: &UdpStaleFilter) -> Result<usize, NftError>;

    /// RC16FC-07-R6: deletes every live UDP entry `scope` finds stale
    /// ([`UdpRevalidation::is_stale`]): one dump per family it covers.
    ///
    /// Returns the number of conntrack entries evicted.
    fn revalidate_udp(&mut self, scope: &UdpRevalidation) -> Result<usize, NftError>;

    /// RC16FC-07-R8: one dump of the `ipv6` family's conntrack table, deleting
    /// every UDP entry `stale` selects. Returns the number evicted.
    ///
    /// The applier's UDP reconcile runs through this, with
    /// [`crate::udp_entry_is_stale`] as `stale`, over the
    /// [`crate::UdpScope`] owed since its last successful reconcile:
    ///
    /// * **Scope** (ownership): only a DNATed UDP entry (reply source ≠
    ///   original destination) whose original destination one of this
    ///   proxy's committed or possibly committed models dispatched (an exact
    ///   VIP, or a NodePort whose guard admits the destination), and whose
    ///   backend was an endpoint of that frontend in such a model. Anything
    ///   else — another system's DNAT to a backend we never had, one through
    ///   a remote destination on a NodePort number (R7-3), a socket-LB
    ///   connect, a VIP no model of ours had — is never touched. Also in
    ///   scope: an UNtranslated UDP entry whose original destination is
    ///   exactly a scoped VIP `ip:port` (a NULL-NAT binding made while no
    ///   rule translated it, e.g. during a restart or rollback gap); it is
    ///   deleted when the oracle would now translate, reject or drop such a
    ///   packet, as upstream deletes a service-IP flow whose reply source
    ///   serves nothing. NodePort destinations stay DNAT-only (a host
    ///   listener on a NodePort number is never touched). Three widenings
    ///   keep flows our own rules created in scope:
    ///   * R4-3, route history: a NodePort destination counts as local when
    ///     it was local in ANY route table the applier read since its last
    ///     successful reconcile (starting with the one that reconcile used),
    ///     so a flow through a node address withdrawn before the model change
    ///     is judged. At most [`crate::UDP_ROUTE_HISTORY_CAP`] distinct tables
    ///     are kept; past the cap nothing is dropped, every destination
    ///     counts as having been local instead, until a reconcile succeeds.
    ///   * R4-3 / R5-7, adoption of a kept table: its frontends join the
    ///     scope with the backends of its endpoint maps; its NodePorts match
    ///     the port at ANY destination (its guard and the addresses it
    ///     answered on are not recorded), limited to those backends.
    ///   * R4-4, first commit over a CONCLUSIVELY absent table (a fresh
    ///     host, or a table retired or deleted while flows lived on): no
    ///     inventory names the old backends, so the first target's frontends
    ///     are scoped with ANY backend (NodePorts still behind the current
    ///     guard). A failed owner probe fails the attempt and keeps the
    ///     obligation; it never counts as absent.
    /// * **Verdict**: the [`crate::dispatch()`] oracle under the committed model
    ///   decides, with the CURRENT local routes (as the live rules); the
    ///   entry stays when a new packet with its tuple would reach a frontend
    ///   (not denied by `loadBalancerSourceRanges`) whose service port
    ///   selects the backend or still has it serving. Widening the scope
    ///   widens what is judged, never what a new packet still reaches.
    /// * **Intentional deviation from upstream** (v1.37.3
    ///   `pkg/proxy/conntrack/cleanup.go:112-122,149-155`), towards
    ///   availability: there is no port-only NodePort sweep. Upstream deletes
    ///   every same-port translation to a non-serving backend on any
    ///   destination; the oracle already judges every flow this dataplane
    ///   can own, so the sweep's only extra effect would be deleting other
    ///   systems' DNATs on the same port number.
    /// * **Improvement on upstream (R5-7)**: at adoption the kept table's
    ///   frontends join the scope, so a frontend removed while no proxy ran
    ///   is judged (and retired) too.
    /// * **Limits**: conntrack records no input interface, so an entry is
    ///   judged as not coming from the Tailscale interface (a flow that did,
    ///   to a local non-CGNAT address on a NodePort number, is judged as if
    ///   the NodePort applied); routes are read only when a reconcile is
    ///   attempted, so an address that was local only between two attempts
    ///   is unknown, and a route change alone owes no reconcile (as
    ///   upstream); the kept table does not record the `node_port_addresses`
    ///   it was built with; a kept verdict-map chain whose endpoint maps
    ///   cannot be identified scopes any backend of that frontend (its
    ///   NodePorts then stay behind the current guard). Accepted costs of the
    ///   widenings, each judged once by the oracle and deleted only when a
    ///   new packet would not reach that backend: at adoption, another
    ///   system's same-port translation at any destination to one of the kept
    ///   frontend's backends; over an absent table, another system's
    ///   translation of one of our VIP `ip:port`s, or of a local address on
    ///   one of our NodePort numbers, to any backend (both would already
    ///   collide with our own dispatch).
    ///
    /// The default (a cleaner that cannot do this) fails with
    /// [`NftErrorKind::Unsupported`], so the reconcile stays owed.
    fn evict_udp(
        &mut self,
        ipv6: bool,
        stale: &dyn Fn(&CtEntry) -> bool,
    ) -> Result<usize, NftError> {
        let _ = (ipv6, stale);
        Err(NftError::new(
            NftErrorKind::Unsupported,
            "evict_udp",
            "conntrack cleaner cannot dump and evict UDP entries",
        ))
    }

    /// RC16FC-07-R8: the host's local routes, read in the conntrack table's
    /// network namespace, for the NodePort destination guard and
    /// `fib saddr type local` when judging entries.
    ///
    /// The default fails with [`NftErrorKind::Unsupported`], so the reconcile
    /// stays owed.
    fn local_routes(&mut self) -> Result<LocalRouteTable, NftError> {
        Err(NftError::new(
            NftErrorKind::Unsupported,
            "local_routes",
            "conntrack cleaner cannot read the local routes",
        ))
    }
}

#[derive(Debug, Default)]
struct FakeConntrackInner {
    /// Live entries [`ConntrackCleaner::reconcile_udp`] and
    /// [`ConntrackCleaner::evict_udp`] scan.
    entries: Vec<CtEntry>,
    /// Every successful reconcile request, in order.
    reconciles: Vec<UdpStaleFilter>,
    /// Errors the next reconciles return.
    reconcile_errors: VecDeque<NftError>,
    /// Every successful revalidation request, in order.
    revalidations: Vec<UdpRevalidation>,
    /// Errors the next revalidations return.
    revalidate_errors: VecDeque<NftError>,
    /// Families (`true` = IPv6) of every successful [`ConntrackCleaner::evict_udp`] dump.
    udp_dumps: Vec<bool>,
    /// Errors the next [`ConntrackCleaner::evict_udp`] calls return.
    evict_errors: VecDeque<NftError>,
    /// The table [`ConntrackCleaner::local_routes`] returns.
    local_routes: LocalRouteTable,
    /// Errors the next [`ConntrackCleaner::local_routes`] calls return.
    route_errors: VecDeque<NftError>,
}

/// Recording in-memory [`ConntrackCleaner`] for unit & integration tests.
///
/// Cheaply cloneable so tests can pass one handle to [`crate::ProxyNftApplier`]
/// while seeding live entries, inspecting what is left and the recorded requests, and
/// injecting transient failures from the test harness.
#[derive(Clone, Debug, Default)]
pub struct FakeConntrackCleaner {
    inner: Arc<Mutex<FakeConntrackInner>>,
}

impl FakeConntrackCleaner {
    /// Creates an empty [`FakeConntrackCleaner`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues an error for the next [`ConntrackCleaner::reconcile_udp`] call.
    pub fn inject_reconcile_error(&self, err: NftError) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .reconcile_errors
            .push_back(err);
    }

    /// Seeds a live conntrack entry for [`ConntrackCleaner::reconcile_udp`] to
    /// scan.
    pub fn insert_entry(&self, entry: CtEntry) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .push(entry);
    }

    /// The live entries left (seeded and not reconciled away).
    #[must_use]
    pub fn entries(&self) -> Vec<CtEntry> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .clone()
    }

    /// Every successful reconcile request, in order.
    #[must_use]
    pub fn reconciles(&self) -> Vec<UdpStaleFilter> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .reconciles
            .clone()
    }

    /// Makes the next [`ConntrackCleaner::revalidate_udp`] call fail with `err`.
    pub fn inject_revalidate_error(&self, err: NftError) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .revalidate_errors
            .push_back(err);
    }

    /// Every successful [`ConntrackCleaner::revalidate_udp`] request, in order.
    #[must_use]
    pub fn revalidations(&self) -> Vec<UdpRevalidation> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .revalidations
            .clone()
    }
}

impl FakeConntrackCleaner {
    /// RC16FC-07-R8: [`ConntrackCleaner::local_routes`] reports `addrs` as the
    /// host's only local addresses.
    pub fn set_local_addrs(&self, addrs: &[IpAddr]) {
        let prefixes = addrs
            .iter()
            .filter_map(|&ip| match ip {
                IpAddr::V4(v4) => Ipv4Cidr::new(v4, 32).ok().map(IpCidr::V4),
                IpAddr::V6(v6) => Ipv6Cidr::new(v6, 128).ok().map(IpCidr::V6),
            })
            .collect();
        self.lock().local_routes = LocalRouteTable::from_local_prefixes(prefixes);
    }

    /// RC16FC-07-R8: the next [`ConntrackCleaner::evict_udp`] call fails with `err`.
    pub fn inject_evict_error(&self, err: NftError) {
        self.lock().evict_errors.push_back(err);
    }

    /// RC16FC-07-R8: the next [`ConntrackCleaner::local_routes`] call fails with `err`.
    pub fn inject_route_error(&self, err: NftError) {
        self.lock().route_errors.push_back(err);
    }

    /// RC16FC-07-R8: the family (`true` = IPv6) of every successful
    /// [`ConntrackCleaner::evict_udp`] dump, in order.
    #[must_use]
    pub fn udp_dumps(&self) -> Vec<bool> {
        self.lock().udp_dumps.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FakeConntrackInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ConntrackCleaner for FakeConntrackCleaner {
    fn evict_udp(
        &mut self,
        ipv6: bool,
        stale: &dyn Fn(&CtEntry) -> bool,
    ) -> Result<usize, NftError> {
        let mut guard = self.lock();
        if let Some(err) = guard.evict_errors.pop_front() {
            return Err(err);
        }
        let before = guard.entries.len();
        guard.entries.retain(|e| {
            !(e.orig.proto == Protocol::Udp.number() && e.orig.dst_ip.is_ipv6() == ipv6 && stale(e))
        });
        let n = before - guard.entries.len();
        guard.udp_dumps.push(ipv6);
        Ok(n)
    }

    fn local_routes(&mut self) -> Result<LocalRouteTable, NftError> {
        let mut guard = self.lock();
        if let Some(err) = guard.route_errors.pop_front() {
            return Err(err);
        }
        Ok(guard.local_routes.clone())
    }

    fn reconcile_udp(&mut self, filter: &UdpStaleFilter) -> Result<usize, NftError> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(err) = guard.reconcile_errors.pop_front() {
            return Err(err);
        }
        let before = guard.entries.len();
        guard.entries.retain(|e| !filter.is_stale(e));
        let n = before - guard.entries.len();
        guard.reconciles.push(filter.clone());
        Ok(n)
    }

    fn revalidate_udp(&mut self, scope: &UdpRevalidation) -> Result<usize, NftError> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(err) = guard.revalidate_errors.pop_front() {
            return Err(err);
        }
        let before = guard.entries.len();
        guard.entries.retain(|e| !scope.is_stale(e));
        let n = before - guard.entries.len();
        guard.revalidations.push(scope.clone());
        Ok(n)
    }
}

/// Pure-Rust Linux `AF_NETLINK` `NETLINK_NETFILTER` (`NFNL_SUBSYS_CTNETLINK`)
/// UDP conntrack cleaner (zero `unsafe`, zero `conntrack` CLI subprocesses).
pub struct NetlinkConntrackCleaner {
    sock: OwnedFd,
    /// RC16FC-07-R8: creator of `NETLINK_ROUTE` sockets in the conntrack
    /// table's namespace (`None`: the calling thread's).
    route_opener: Option<crate::backend::RouteSocketOpener>,
}

impl NetlinkConntrackCleaner {
    /// Opens and binds a `NETLINK_NETFILTER` raw socket for `ctnetlink` queries & deletes.
    ///
    /// Binds to the CALLING THREAD's network namespace; a cleaner meant to
    /// follow a [`crate::NetlinkNftBackend`] should come from
    /// [`crate::NftBackend::default_conntrack_cleaner`], which verifies that.
    pub fn open() -> Result<Self, NftError> {
        Self::open_via(Self::new_socket)
    }

    /// Creates the raw (unbound) `NETLINK_NETFILTER` socket [`Self::open`] uses.
    pub(crate) fn new_socket() -> Result<OwnedFd, NftError> {
        rustix::net::socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            Some(rustix::net::netlink::NETFILTER),
        )
        .map_err(|e| NftError::from_os_errno(e, NftErrorKind::Io, "open ctnetlink socket"))
    }

    /// R5 P1-1: like [`Self::open`], but the socket comes from `create`
    /// (e.g. a `socket()` call bracketed by network-namespace checks).
    pub(crate) fn open_via(
        create: impl FnOnce() -> Result<OwnedFd, NftError>,
    ) -> Result<Self, NftError> {
        let sock = create()?;

        sockopt::set_socket_timeout(&sock, Timeout::Recv, Some(NFNETLINK_RECV_TIMEOUT)).map_err(
            |e| NftError::from_os_errno(e, NftErrorKind::Io, "set ctnetlink SO_RCVTIMEO"),
        )?;

        let addr = SocketAddrNetlink::new(0, 0);
        rustix::net::bind(&sock, &addr)
            .map_err(|e| NftError::from_os_errno(e, NftErrorKind::Io, "bind ctnetlink socket"))?;

        Ok(Self {
            sock,
            route_opener: None,
        })
    }

    /// RC16FC-07-R8: [`ConntrackCleaner::local_routes`] reads through
    /// sockets from `opener` (the backend's namespace).
    #[must_use]
    pub(crate) fn with_route_opener(
        mut self,
        opener: Option<crate::backend::RouteSocketOpener>,
    ) -> Self {
        self.route_opener = opener;
        self
    }

    #[cfg(test)]
    pub(crate) fn from_fd(sock: OwnedFd) -> Self {
        Self {
            sock,
            route_opener: None,
        }
    }

    fn send_all(&self, bytes: &[u8], ctx: &str) -> Result<(), NftError> {
        let sent = rustix::net::send(&self.sock, bytes, SendFlags::empty())
            .map_err(|e| NftError::from_os_errno(e, NftErrorKind::Io, ctx))?;
        if sent != bytes.len() {
            return Err(NftError::new(
                NftErrorKind::Io,
                ctx,
                format!("short ctnetlink send: sent {sent} of {} bytes", bytes.len()),
            ));
        }
        Ok(())
    }

    fn dump_family(&self, family: u8) -> Result<Vec<CtEntry>, NftError> {
        let (req, seq) = encode_ct_dump_request(family)?;
        self.send_all(&req, "IPCTNL_MSG_CT_GET dump send")?;

        let mut entries = Vec::new();
        let mut recv_buf = vec![0u8; 65_536];
        loop {
            let (n, _) =
                rustix::net::recv(&self.sock, &mut recv_buf, RecvFlags::empty()).map_err(|e| {
                    NftError::new(
                        NftErrorKind::Io,
                        "IPCTNL_MSG_CT_GET dump recv",
                        e.to_string(),
                    )
                })?;
            if n == 0 {
                return Err(NftError::new(
                    NftErrorKind::Protocol,
                    "IPCTNL_MSG_CT_GET dump recv",
                    "unexpected EOF",
                ));
            }
            let slice = recv_buf.get(..n).unwrap_or(&recv_buf);
            let done = parse_ct_dump_datagram(slice, seq, &mut entries)?;
            if done {
                return Ok(entries);
            }
        }
    }

    fn delete_entry(&self, entry: &CtEntry) -> Result<bool, NftError> {
        let (req, seq) = encode_ct_delete_request(entry)?;
        self.send_all(&req, "IPCTNL_MSG_CT_DELETE send")?;

        let mut recv_buf = vec![0u8; 4096];
        loop {
            let (n, _) =
                rustix::net::recv(&self.sock, &mut recv_buf, RecvFlags::empty()).map_err(|e| {
                    NftError::new(NftErrorKind::Io, "IPCTNL_MSG_CT_DELETE recv", e.to_string())
                })?;
            if n == 0 {
                return Err(NftError::new(
                    NftErrorKind::Protocol,
                    "IPCTNL_MSG_CT_DELETE recv",
                    "unexpected EOF",
                ));
            }
            let slice = recv_buf.get(..n).unwrap_or(&recv_buf);
            if let Some(errno) = parse_ct_delete_ack(slice, seq)? {
                if errno == 0 {
                    return Ok(true);
                }
                if errno.saturating_abs() == ERRNO_ENOENT {
                    // Entry expired concurrently before delete arrived — benign.
                    return Ok(false);
                }
                let pos = errno.saturating_abs();
                let io_err = std::io::Error::from_raw_os_error(pos);
                return Err(NftError::kernel(
                    pos,
                    "IPCTNL_MSG_CT_DELETE",
                    format!("kernel error {errno}: {io_err}"),
                ));
            }
        }
    }
}

impl NetlinkConntrackCleaner {
    /// Deletes every `family` (`NFPROTO_IPV4` / `NFPROTO_IPV6`) entry that
    /// `pred` selects: one dump, then one exact delete per match (entries
    /// with ports: TCP, UDP, SCTP...). Returns how many the kernel removed;
    /// one that expired meanwhile is not counted.
    ///
    /// # Errors
    /// The dump or a delete failed (the deletes before it stand).
    pub fn evict_matching(
        &self,
        family: u8,
        pred: impl Fn(&CtEntry) -> bool,
    ) -> Result<usize, NftError> {
        let mut evicted = 0;
        for entry in self.dump_family(family)?.iter().filter(|e| pred(e)) {
            if self.delete_entry(entry)? {
                evicted += 1;
            }
        }
        Ok(evicted)
    }
}

impl ConntrackCleaner for NetlinkConntrackCleaner {
    fn evict_udp(
        &mut self,
        ipv6: bool,
        stale: &dyn Fn(&CtEntry) -> bool,
    ) -> Result<usize, NftError> {
        let family = if ipv6 { NFPROTO_IPV6 } else { NFPROTO_IPV4 };
        self.evict_matching(family, |e| {
            e.orig.proto == Protocol::Udp.number() && stale(e)
        })
    }

    fn local_routes(&mut self) -> Result<LocalRouteTable, NftError> {
        match &self.route_opener {
            Some(opener) => discover_local_route_table_via(|| opener()),
            None => discover_local_route_table(),
        }
    }

    fn reconcile_udp(&mut self, filter: &UdpStaleFilter) -> Result<usize, NftError> {
        let mut evicted = 0usize;
        for (family, v6) in [(NFPROTO_IPV4, false), (NFPROTO_IPV6, true)] {
            if filter.has_family(v6) {
                evicted += self.evict_matching(family, |e| filter.is_stale(e))?;
            }
        }
        Ok(evicted)
    }

    fn revalidate_udp(&mut self, scope: &UdpRevalidation) -> Result<usize, NftError> {
        let mut evicted = 0usize;
        for (family, v6) in [(NFPROTO_IPV4, false), (NFPROTO_IPV6, true)] {
            if scope.has_family(v6) {
                evicted += self.evict_matching(family, |e| scope.is_stale(e))?;
            }
        }
        Ok(evicted)
    }
}

/// Encodes an `IPCTNL_MSG_CT_GET` (`NLM_F_REQUEST | NLM_F_DUMP`) request for `family`
/// (`NFPROTO_IPV4` or `NFPROTO_IPV6`).
pub fn encode_ct_dump_request(family: u8) -> Result<(Vec<u8>, u32), NftError> {
    let seq = next_seq();
    let mut buf = Vec::with_capacity(24);
    let start = push_nlmsghdr(
        &mut buf,
        ct_msg_type(IPCTNL_MSG_CT_GET),
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
    );
    push_nfgenmsg(&mut buf, family, 0);
    finalize_nlmsg_at(&mut buf, start)?;
    Ok((buf, seq))
}

/// Encodes an `IPCTNL_MSG_CT_DELETE` (`NLM_F_REQUEST | NLM_F_ACK`) request deleting
/// `entry` via its exact `CTA_TUPLE_ORIG` (and optional `CTA_ID`).
pub fn encode_ct_delete_request(entry: &CtEntry) -> Result<(Vec<u8>, u32), NftError> {
    let seq = next_seq();
    let mut buf = Vec::with_capacity(128);
    let start = push_nlmsghdr(
        &mut buf,
        ct_msg_type(IPCTNL_MSG_CT_DELETE),
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
    );
    push_nfgenmsg(&mut buf, entry.family, 0);
    let tuple_bytes = encode_ct_tuple(&entry.orig)?;
    push_nla(&mut buf, CTA_TUPLE_ORIG | NLA_F_NESTED, &tuple_bytes)?;
    if let Some(id) = entry.id {
        push_nla_be32(&mut buf, CTA_ID, id)?;
    }
    finalize_nlmsg_at(&mut buf, start)?;
    Ok((buf, seq))
}

fn encode_ct_tuple(tuple: &CtTuple) -> Result<Vec<u8>, NftError> {
    let mut ip_attrs = Vec::with_capacity(40);
    match (tuple.src_ip, tuple.dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            push_nla(&mut ip_attrs, CTA_IP_V4_SRC, &src.octets())?;
            push_nla(&mut ip_attrs, CTA_IP_V4_DST, &dst.octets())?;
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            push_nla(&mut ip_attrs, CTA_IP_V6_SRC, &src.octets())?;
            push_nla(&mut ip_attrs, CTA_IP_V6_DST, &dst.octets())?;
        }
        _ => {
            return Err(NftError::new(
                NftErrorKind::InvalidInput,
                "encode_ct_tuple",
                "mismatched source/destination IP address families",
            ));
        }
    }

    let mut proto_attrs = Vec::with_capacity(24);
    push_nla_u8(&mut proto_attrs, CTA_PROTO_NUM, tuple.proto)?;
    push_nla(
        &mut proto_attrs,
        CTA_PROTO_SRC_PORT,
        &tuple.src_port.to_be_bytes(),
    )?;
    push_nla(
        &mut proto_attrs,
        CTA_PROTO_DST_PORT,
        &tuple.dst_port.to_be_bytes(),
    )?;

    let mut out = Vec::with_capacity(ip_attrs.len() + proto_attrs.len() + 16);
    push_nla(&mut out, CTA_TUPLE_IP | NLA_F_NESTED, &ip_attrs)?;
    push_nla(&mut out, CTA_TUPLE_PROTO | NLA_F_NESTED, &proto_attrs)?;
    Ok(out)
}

const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const RTA_DST: u16 = 1;
const RTA_PRIORITY: u16 = 6;
const RTA_TABLE: u16 = 15;
const RT_TABLE_LOCAL: u32 = 255;
#[cfg(test)]
const RT_TABLE_COMPAT: u8 = 252;
const RTM_F_CLONED: u32 = 0x200;
const RTMSG_LEN: usize = 12;
const AF_INET_U8: u8 = 2;
const AF_INET6_U8: u8 = 10;

/// R6 P1-2: creates one raw (unbound) `NETLINK_ROUTE` socket in the CALLING
/// THREAD's network namespace.
pub(crate) fn new_route_socket() -> Result<OwnedFd, NftError> {
    // `NETLINK_ROUTE` is protocol 0 (`None` in `rustix::net::socket_with`).
    rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| NftError::from_os_errno(e, NftErrorKind::Io, "open NETLINK_ROUTE"))
}

/// Creates (via `create`), times out and binds one `NETLINK_ROUTE` socket.
fn bind_route_socket(
    create: impl FnOnce() -> Result<OwnedFd, NftError>,
    timeout_ctx: &str,
) -> Result<OwnedFd, NftError> {
    let sock = create()?;

    sockopt::set_socket_timeout(&sock, Timeout::Recv, Some(NFNETLINK_RECV_TIMEOUT))
        .map_err(|e| NftError::from_os_errno(e, NftErrorKind::Io, timeout_ctx))?;

    let addr = SocketAddrNetlink::new(0, 0);
    rustix::net::bind(&sock, &addr)
        .map_err(|e| NftError::from_os_errno(e, NftErrorKind::Io, "bind NETLINK_ROUTE"))?;

    Ok(sock)
}

/// Discovers kernel `RT_TABLE_LOCAL` (`255`) IPv4/IPv6 routes — BOTH `RTN_LOCAL` prefixes AND
/// non-`RTN_LOCAL` overrides (e.g. `RTN_BROADCAST 127.255.255.255/32`, `RTN_UNICAST`,
/// `RTN_BLACKHOLE`, `RTN_UNREACHABLE`, `RTN_PROHIBIT`) — via pure-Rust `NETLINK_ROUTE`
/// `RTM_GETROUTE` (zero `unsafe`), matching Linux longest-prefix `fib daddr/saddr type local`
/// semantics.
///
/// Routes belonging to unrelated routing tables (e.g. table `100` or `RT_TABLE_MAIN`) are ignored.
///
/// Propagates socket errors, `SO_RCVTIMEO` receive timeouts, `NLM_F_DUMP_INTR`, non-zero
/// `NLMSG_ERROR` replies, malformed netlink frames, and premature EOF before `NLMSG_DONE`
/// as `Err` (NEVER silently returning partial or empty routes!).
///
/// Opens its `NETLINK_ROUTE` socket in the CALLING THREAD's network namespace
/// (R6 P1-2: a namespace-pinned backend's
/// [`crate::NftBackend::route_socket_opener`] yields sockets in its own).
pub fn discover_local_route_table() -> Result<LocalRouteTable, NftError> {
    discover_local_route_table_via(new_route_socket)
}

/// R6 P1-2: like [`discover_local_route_table`], but the raw `NETLINK_ROUTE`
/// socket comes from `create` (e.g. a `socket()` call bracketed by the
/// backend's pinned network-namespace checks). Any `create` error (such as a
/// namespace mismatch) is returned before a request is sent.
pub(crate) fn discover_local_route_table_via(
    create: impl FnOnce() -> Result<OwnedFd, NftError>,
) -> Result<LocalRouteTable, NftError> {
    let sock = bind_route_socket(create, "set RTM_GETROUTE SO_RCVTIMEO")?;
    discover_local_route_table_on_fd(&sock)
}

/// Discovers kernel `RT_TABLE_LOCAL` (`255`) `RTN_LOCAL` route prefixes (IPv4 and IPv6) via
/// pure-Rust `NETLINK_ROUTE` `RTM_GETROUTE` (zero `unsafe`), matching route-only local
/// destinations such as `192.0.2.50/32` or `127.0.0.0/8` that nftables `fib daddr/saddr type local`
/// accepts even when not assigned directly to an interface via `RTM_GETADDR`.
///
/// Prefer [`discover_local_route_table`] when evaluating longest-prefix match against more-specific
/// non-`RTN_LOCAL` routes (such as `broadcast 127.255.255.255/32`).
pub fn discover_local_route_prefixes() -> Result<Vec<IpCidr>, NftError> {
    Ok(discover_local_route_table()?.local_prefixes())
}

/// Runs the `RTM_GETROUTE` (`AF_UNSPEC`) dump exchange on an already-bound socket `sock`,
/// returning sorted deduplicated `RT_TABLE_LOCAL` (`255`) metric-aware `RTN_LOCAL` and
/// non-`RTN_LOCAL` route entries in a [`LocalRouteTable`].
pub(crate) fn discover_local_route_table_on_fd(
    sock: &OwnedFd,
) -> Result<LocalRouteTable, NftError> {
    let seq = next_seq();
    let mut req = Vec::with_capacity(32);
    let start = push_nlmsghdr(&mut req, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq);
    // `struct rtmsg` (12 zero bytes: AF_UNSPEC, RT_TABLE_UNSPEC -> dumps IPv4/IPv6 routes;
    // `parse_rtm_getroute_entries_datagram` filters strictly to `RT_TABLE_LOCAL` (`255`)).
    req.extend_from_slice(&[0u8; RTMSG_LEN]);
    finalize_nlmsg_at(&mut req, start)?;

    let sent = rustix::net::send(sock, &req, SendFlags::empty())
        .map_err(|e| NftError::from_os_errno(e, NftErrorKind::Io, "RTM_GETROUTE send"))?;
    if sent != req.len() {
        return Err(NftError::new(
            NftErrorKind::Io,
            "RTM_GETROUTE send",
            format!(
                "short RTM_GETROUTE send: sent {sent} of {} bytes",
                req.len()
            ),
        ));
    }

    let mut entries = Vec::new();
    let mut recv_buf = vec![0u8; 32_768];
    loop {
        let (n, _) = rustix::net::recv(sock, &mut recv_buf, RecvFlags::empty())
            .map_err(|e| NftError::from_os_errno(e, NftErrorKind::Io, "RTM_GETROUTE recv"))?;
        if n == 0 {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                "RTM_GETROUTE recv",
                "unexpected EOF before NLMSG_DONE",
            ));
        }
        let slice = recv_buf.get(..n).unwrap_or(&recv_buf);
        if parse_rtm_getroute_entries_datagram(slice, seq, &mut entries)? {
            return Ok(LocalRouteTable::from_entries(entries));
        }
    }
}

/// Runs the `RTM_GETROUTE` (`AF_UNSPEC`) dump exchange on an already-bound socket `sock`,
/// returning sorted deduplicated `RT_TABLE_LOCAL` (`255`) `RTN_LOCAL` prefixes.
#[cfg(test)]
pub(crate) fn discover_local_route_prefixes_on_fd(sock: &OwnedFd) -> Result<Vec<IpCidr>, NftError> {
    Ok(discover_local_route_table_on_fd(sock)?.local_prefixes())
}

/// Parses one `RTM_GETROUTE` dump datagram, inserting matching `RT_TABLE_LOCAL` (`255`)
/// `RTN_LOCAL` IPv4/IPv6 destination prefixes into `out` and returning `Ok(true)` once
/// `NLMSG_DONE` is observed (or `Err` on malformed framing, `NLM_F_DUMP_INTR`, negative
/// `NLMSG_DONE` status, or non-zero `NLMSG_ERROR`).
pub fn parse_rtm_getroute_datagram(
    buf: &[u8],
    seq: u32,
    out: &mut BTreeSet<IpCidr>,
) -> Result<bool, NftError> {
    let mut entries = Vec::new();
    let done = parse_rtm_getroute_entries_datagram(buf, seq, &mut entries)?;
    for entry in entries {
        if entry.is_local {
            out.insert(entry.prefix);
        }
    }
    Ok(done)
}

/// Parses one `RTM_GETROUTE` dump datagram, separating `RT_TABLE_LOCAL` (`255`) IPv4/IPv6
/// routes into `local_out` (`rtm_type == RTN_LOCAL`) and `non_local_out` (all non-`RTN_LOCAL`
/// routes such as `RTN_BROADCAST`, `RTN_UNICAST`, `RTN_BLACKHOLE`, `RTN_UNREACHABLE`,
/// `RTN_PROHIBIT`), and returning `Ok(true)` once `NLMSG_DONE` is observed.
///
/// Prefer [`parse_rtm_getroute_entries_datagram`] when `RTA_PRIORITY` route metrics and kernel
/// dump order must be preserved for equal-prefix-length tie breaking.
pub fn parse_rtm_getroute_table_datagram(
    buf: &[u8],
    seq: u32,
    local_out: &mut BTreeSet<IpCidr>,
    non_local_out: &mut BTreeSet<IpCidr>,
) -> Result<bool, NftError> {
    let mut entries = Vec::new();
    let done = parse_rtm_getroute_entries_datagram(buf, seq, &mut entries)?;
    for entry in entries {
        if entry.is_local {
            local_out.insert(entry.prefix);
        } else {
            non_local_out.insert(entry.prefix);
        }
    }
    Ok(done)
}

/// Parses one `RTM_GETROUTE` dump datagram, appending all `RT_TABLE_LOCAL` (`255`) IPv4/IPv6
/// routes (excluding TOS-specific IPv4 routes where `rtm_tos != 0`, matching Linux
/// `fib_lookup` with `flowi4_tos = 0`) together with their `RTA_PRIORITY` metrics into `out`
/// in exact netlink dump order, and returning `Ok(true)` once `NLMSG_DONE` is observed.
pub fn parse_rtm_getroute_entries_datagram(
    buf: &[u8],
    seq: u32,
    out: &mut Vec<LocalRouteEntry>,
) -> Result<bool, NftError> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let Some(rest) = buf.get(offset..) else {
            break;
        };
        let Some(&[l0, l1, l2, l3, t0, t1, f0, f1, s0, s1, s2, s3, _, _, _, _]) =
            rest.first_chunk::<NLMSG_HDRLEN>()
        else {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                "RTM_GETROUTE reply",
                "truncated nlmsghdr",
            ));
        };
        let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
        if nl_len < NLMSG_HDRLEN || nl_len > rest.len() {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                "RTM_GETROUTE reply",
                "malformed nlmsg_len",
            ));
        }
        let msg_type = u16::from_ne_bytes([t0, t1]);
        let msg_flags = u16::from_ne_bytes([f0, f1]);
        let msg_seq = u32::from_ne_bytes([s0, s1, s2, s3]);
        if msg_seq == seq {
            if msg_flags & NLM_F_DUMP_INTR != 0 {
                return Err(NftError::kernel(
                    ERRNO_EAGAIN,
                    "RTM_GETROUTE reply",
                    "netlink dump interrupted (NLM_F_DUMP_INTR)",
                ));
            }
            let payload = rest.get(NLMSG_HDRLEN..nl_len).unwrap_or(&[]);
            if msg_type == NLMSG_DONE {
                if let Some(&[e0, e1, e2, e3, ..]) = payload.first_chunk::<4>() {
                    let status = i32::from_ne_bytes([e0, e1, e2, e3]);
                    if status < 0 {
                        let pos = status.saturating_abs();
                        let io_err = std::io::Error::from_raw_os_error(pos);
                        return Err(NftError::kernel(
                            pos,
                            "RTM_GETROUTE reply",
                            format!("NLMSG_DONE kernel error {status}: {io_err}"),
                        ));
                    }
                }
                return Ok(true);
            }
            if msg_type == NLMSG_ERROR {
                let errno = parse_ct_errno(payload, "RTM_GETROUTE reply")?;
                if errno != 0 {
                    let pos = errno.saturating_abs();
                    let io_err = std::io::Error::from_raw_os_error(pos);
                    return Err(NftError::kernel(
                        pos,
                        "RTM_GETROUTE reply",
                        format!("kernel error {errno}: {io_err}"),
                    ));
                }
            } else if msg_type == RTM_NEWROUTE {
                if let Some(entry) = parse_rtmsg_local_table_route(payload) {
                    out.push(entry);
                }
            }
        }
        offset = offset.saturating_add(align4(nl_len));
    }
    Ok(false)
}

fn parse_rtmsg_local_table_route(payload: &[u8]) -> Option<LocalRouteEntry> {
    let &[
        family,
        dst_len,
        src_len,
        rtm_tos,
        rtm_table,
        _protocol,
        _scope,
        rtm_type,
        f0,
        f1,
        f2,
        f3,
    ] = payload.first_chunk::<RTMSG_LEN>()?;
    let rtm_flags = u32::from_ne_bytes([f0, f1, f2, f3]);
    if rtm_type == 0
        || src_len != 0
        || (family == AF_INET_U8 && rtm_tos != 0)
        || (rtm_flags & RTM_F_CLONED) != 0
    {
        return None;
    }
    let attrs = payload.get(RTMSG_LEN..)?;
    let mut dst_ip: Option<IpAddr> = None;
    let mut attr_table: Option<u32> = None;
    let mut metric: u32 = 0;
    for item in nla_iter(attrs) {
        let Ok((kind, val)) = item else {
            return None;
        };
        match kind & NLA_TYPE_MASK {
            RTA_DST => {
                dst_ip = match family {
                    AF_INET_U8 => <[u8; 4]>::try_from(val)
                        .ok()
                        .map(|b| IpAddr::V4(Ipv4Addr::from(b))),
                    AF_INET6_U8 => <[u8; 16]>::try_from(val)
                        .ok()
                        .map(|b| IpAddr::V6(Ipv6Addr::from(b))),
                    _ => None,
                };
            }
            RTA_PRIORITY => {
                let Ok(b4) = <[u8; 4]>::try_from(val) else {
                    return None;
                };
                metric = u32::from_ne_bytes(b4);
            }
            RTA_TABLE => {
                let Ok(b4) = <[u8; 4]>::try_from(val) else {
                    return None;
                };
                attr_table = Some(u32::from_ne_bytes(b4));
            }
            _ => {}
        }
    }
    let effective_table = attr_table.unwrap_or(u32::from(rtm_table));
    if effective_table != RT_TABLE_LOCAL {
        return None;
    }
    let is_local = rtm_type == RTN_LOCAL;
    let cidr = match family {
        AF_INET_U8 => {
            let v4 = match dst_ip {
                Some(IpAddr::V4(v4)) => v4,
                None if dst_len == 0 => Ipv4Addr::UNSPECIFIED,
                _ => return None,
            };
            if is_local && dst_len == 32 && (v4.is_unspecified() || v4.is_multicast()) {
                return None;
            }
            Ipv4Cidr::new(v4, dst_len).ok().map(IpCidr::V4)?
        }
        AF_INET6_U8 => {
            let v6 = match dst_ip {
                Some(IpAddr::V6(v6)) => v6,
                None if dst_len == 0 => Ipv6Addr::UNSPECIFIED,
                _ => return None,
            };
            if is_local && dst_len == 128 && (v6.is_unspecified() || v6.is_multicast()) {
                return None;
            }
            Ipv6Cidr::new(v6, dst_len).ok().map(IpCidr::V6)?
        }
        _ => return None,
    };
    Some(LocalRouteEntry {
        prefix: cidr,
        metric,
        is_local,
    })
}

/// Parses one `IPCTNL_MSG_CT_GET` dump datagram, appending decoded [`CtEntry`] rows to
/// `out` and returning `Ok(true)` once `NLMSG_DONE` is observed.
pub fn parse_ct_dump_datagram(
    buf: &[u8],
    seq: u32,
    out: &mut Vec<CtEntry>,
) -> Result<bool, NftError> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let Some(rest) = buf.get(offset..) else {
            break;
        };
        let Some(&[l0, l1, l2, l3, t0, t1, f0, f1, s0, s1, s2, s3, _, _, _, _]) =
            rest.first_chunk::<NLMSG_HDRLEN>()
        else {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                "ct dump reply",
                "truncated nlmsghdr",
            ));
        };
        let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
        if nl_len < NLMSG_HDRLEN || nl_len > rest.len() {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                "ct dump reply",
                "malformed nlmsg_len",
            ));
        }
        let msg_type = u16::from_ne_bytes([t0, t1]);
        let msg_flags = u16::from_ne_bytes([f0, f1]);
        let msg_seq = u32::from_ne_bytes([s0, s1, s2, s3]);
        if msg_seq == seq {
            if msg_flags & NLM_F_DUMP_INTR != 0 {
                return Err(NftError::kernel(
                    ERRNO_EAGAIN,
                    "ct dump reply",
                    "netlink dump interrupted (NLM_F_DUMP_INTR)",
                ));
            }
            let payload = rest.get(NLMSG_HDRLEN..nl_len).unwrap_or(&[]);
            if msg_type == NLMSG_DONE {
                if let Some(&[e0, e1, e2, e3, ..]) = payload.first_chunk::<4>() {
                    let status = i32::from_ne_bytes([e0, e1, e2, e3]);
                    if status < 0 {
                        let pos = status.saturating_abs();
                        let io_err = std::io::Error::from_raw_os_error(pos);
                        return Err(NftError::kernel(
                            pos,
                            "ct dump reply",
                            format!("NLMSG_DONE kernel error {status}: {io_err}"),
                        ));
                    }
                }
                return Ok(true);
            }
            if msg_type == NLMSG_ERROR {
                let errno = parse_ct_errno(payload, "ct dump reply")?;
                if errno != 0 {
                    let pos = errno.saturating_abs();
                    let io_err = std::io::Error::from_raw_os_error(pos);
                    return Err(NftError::kernel(
                        pos,
                        "ct dump reply",
                        format!("kernel error {errno}: {io_err}"),
                    ));
                }
            } else if msg_type == ct_msg_type(IPCTNL_MSG_CT_NEW) {
                if let Some(entry) = parse_ct_entry_payload(payload)? {
                    out.push(entry);
                }
            }
        }
        offset = offset.saturating_add(align4(nl_len));
    }
    Ok(false)
}

fn parse_ct_delete_ack(buf: &[u8], seq: u32) -> Result<Option<i32>, NftError> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let Some(rest) = buf.get(offset..) else {
            break;
        };
        let Some(&[l0, l1, l2, l3, t0, t1, _, _, s0, s1, s2, s3, _, _, _, _]) =
            rest.first_chunk::<NLMSG_HDRLEN>()
        else {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                "ct delete ack",
                "truncated nlmsghdr",
            ));
        };
        let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
        if nl_len < NLMSG_HDRLEN || nl_len > rest.len() {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                "ct delete ack",
                "malformed nlmsg_len",
            ));
        }
        let msg_type = u16::from_ne_bytes([t0, t1]);
        let msg_seq = u32::from_ne_bytes([s0, s1, s2, s3]);
        if msg_seq == seq && msg_type == NLMSG_ERROR {
            let payload = rest.get(NLMSG_HDRLEN..nl_len).unwrap_or(&[]);
            return Ok(Some(parse_ct_errno(payload, "ct delete ack")?));
        }
        offset = offset.saturating_add(align4(nl_len));
    }
    Ok(None)
}

fn parse_ct_errno(payload: &[u8], ctx: &str) -> Result<i32, NftError> {
    let Some(&[e0, e1, e2, e3, ..]) = payload.first_chunk::<NLMSG_ERROR_MIN_PAYLOAD>() else {
        return Err(NftError::new(
            NftErrorKind::Protocol,
            ctx,
            "truncated NLMSG_ERROR payload",
        ));
    };
    Ok(i32::from_ne_bytes([e0, e1, e2, e3]))
}

fn parse_ct_entry_payload(payload: &[u8]) -> Result<Option<CtEntry>, NftError> {
    let Some(&family) = payload.first() else {
        return Ok(None);
    };
    let Some(attrs) = payload.get(4..) else {
        return Ok(None);
    };
    let mut orig: Option<CtTuple> = None;
    let mut reply: Option<CtTuple> = None;
    let mut id: Option<u32> = None;

    for item in nla_iter(attrs) {
        let (kind, val) = item?;
        match kind & NLA_TYPE_MASK {
            CTA_TUPLE_ORIG => orig = parse_ct_tuple_attrs(val)?,
            CTA_TUPLE_REPLY => reply = parse_ct_tuple_attrs(val)?,
            CTA_ID => {
                if let Ok(b4) = <[u8; 4]>::try_from(val) {
                    id = Some(u32::from_be_bytes(b4));
                }
            }
            _ => {}
        }
    }
    match (orig, reply) {
        (Some(orig), Some(reply)) => Ok(Some(CtEntry {
            family,
            orig,
            reply,
            id,
        })),
        _ => Ok(None),
    }
}

fn parse_ct_tuple_attrs(buf: &[u8]) -> Result<Option<CtTuple>, NftError> {
    let mut src_ip: Option<IpAddr> = None;
    let mut dst_ip: Option<IpAddr> = None;
    let mut proto: Option<u8> = None;
    let mut src_port: Option<u16> = None;
    let mut dst_port: Option<u16> = None;

    for item in nla_iter(buf) {
        let (kind, val) = item?;
        match kind & NLA_TYPE_MASK {
            CTA_TUPLE_IP => {
                for ip_item in nla_iter(val) {
                    let (ip_kind, ip_val) = ip_item?;
                    match ip_kind & NLA_TYPE_MASK {
                        CTA_IP_V4_SRC => {
                            if let Ok(b4) = <[u8; 4]>::try_from(ip_val) {
                                src_ip = Some(IpAddr::V4(Ipv4Addr::from(b4)));
                            }
                        }
                        CTA_IP_V4_DST => {
                            if let Ok(b4) = <[u8; 4]>::try_from(ip_val) {
                                dst_ip = Some(IpAddr::V4(Ipv4Addr::from(b4)));
                            }
                        }
                        CTA_IP_V6_SRC => {
                            if let Ok(b16) = <[u8; 16]>::try_from(ip_val) {
                                src_ip = Some(IpAddr::V6(Ipv6Addr::from(b16)));
                            }
                        }
                        CTA_IP_V6_DST => {
                            if let Ok(b16) = <[u8; 16]>::try_from(ip_val) {
                                dst_ip = Some(IpAddr::V6(Ipv6Addr::from(b16)));
                            }
                        }
                        _ => {}
                    }
                }
            }
            CTA_TUPLE_PROTO => {
                for p_item in nla_iter(val) {
                    let (p_kind, p_val) = p_item?;
                    match p_kind & NLA_TYPE_MASK {
                        CTA_PROTO_NUM => {
                            if let Some(&b) = p_val.first() {
                                proto = Some(b);
                            }
                        }
                        CTA_PROTO_SRC_PORT => {
                            if let Ok(b2) = <[u8; 2]>::try_from(p_val) {
                                src_port = Some(u16::from_be_bytes(b2));
                            }
                        }
                        CTA_PROTO_DST_PORT => {
                            if let Ok(b2) = <[u8; 2]>::try_from(p_val) {
                                dst_port = Some(u16::from_be_bytes(b2));
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    match (src_ip, dst_ip, proto, src_port, dst_port) {
        (Some(src_ip), Some(dst_ip), Some(proto), Some(src_port), Some(dst_port)) => {
            Ok(Some(CtTuple {
                src_ip,
                dst_ip,
                proto,
                src_port,
                dst_port,
            }))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn build_nlmsg_done(seq: u32) -> Vec<u8> {
        let mut buf = Vec::with_capacity(20);
        let start = push_nlmsghdr(&mut buf, NLMSG_DONE, 0, seq);
        buf.extend_from_slice(&0i32.to_ne_bytes());
        finalize_nlmsg_at(&mut buf, start).expect("finalize");
        buf
    }

    fn build_nlmsg_error(seq: u32, errno: i32) -> Vec<u8> {
        let mut buf = Vec::with_capacity(36);
        let start = push_nlmsghdr(&mut buf, NLMSG_ERROR, 0, seq);
        buf.extend_from_slice(&errno.to_ne_bytes());
        buf.extend_from_slice(&[0u8; 16]);
        finalize_nlmsg_at(&mut buf, start).expect("finalize");
        buf
    }

    fn read_req_seq(server: &OwnedFd) -> u32 {
        let mut buf = [0u8; 64];
        let (n, _) = rustix::net::recv(server, &mut buf, RecvFlags::empty()).expect("recv req");
        assert!(n >= NLMSG_HDRLEN);
        let seq_bytes: [u8; 4] = buf
            .get(8..12)
            .and_then(|s| s.try_into().ok())
            .expect("seq slice");
        u32::from_ne_bytes(seq_bytes)
    }

    fn build_ct_new_msg(seq: u32, entry: &CtEntry) -> Vec<u8> {
        let mut buf = Vec::with_capacity(160);
        let start = push_nlmsghdr(&mut buf, ct_msg_type(IPCTNL_MSG_CT_NEW), 0, seq);
        push_nfgenmsg(&mut buf, entry.family, 0);
        let orig_bytes = encode_ct_tuple(&entry.orig).expect("encode orig");
        let reply_bytes = encode_ct_tuple(&entry.reply).expect("encode reply");
        push_nla(&mut buf, CTA_TUPLE_ORIG | NLA_F_NESTED, &orig_bytes).expect("push orig");
        push_nla(&mut buf, CTA_TUPLE_REPLY | NLA_F_NESTED, &reply_bytes).expect("push reply");
        if let Some(id) = entry.id {
            push_nla_be32(&mut buf, CTA_ID, id).expect("push id");
        }
        finalize_nlmsg_at(&mut buf, start).expect("finalize ct new");
        buf
    }

    /// F-237: [`NetlinkConntrackCleaner::evict_matching`] deletes exactly
    /// the entries its predicate selects (TCP here), by their orig tuple.
    #[test]
    fn f237_evict_matching_deletes_only_selected_tcp_flows() {
        let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
        let tcp = Protocol::Tcp.number();
        let flow = |src: IpAddr, dst: IpAddr, reply_src: IpAddr, sport: u16, id: u32| CtEntry {
            family: NFPROTO_IPV4,
            orig: CtTuple {
                src_ip: src,
                dst_ip: dst,
                proto: tcp,
                src_port: sport,
                dst_port: 443,
            },
            reply: CtTuple {
                src_ip: reply_src,
                dst_ip: src,
                proto: tcp,
                src_port: 6443,
                dst_port: sport,
            },
            id: Some(id),
        };
        let pod = v4(10, 244, 1, 5);
        let voter = v4(192, 0, 2, 7);
        // Through the Service VIP (DNAT): selected by its reply source.
        let to_voter = flow(pod, v4(10, 96, 0, 1), voter, 40_001, 1);
        let elsewhere = flow(pod, v4(10, 96, 0, 1), v4(192, 0, 2, 8), 40_002, 2);
        let want = to_voter.orig;

        let (client, server) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("socketpair");
        for s in [&client, &server] {
            sockopt::set_socket_timeout(s, Timeout::Recv, Some(Duration::from_secs(2)))
                .expect("timeout");
        }
        let server_thread = std::thread::spawn(move || {
            let dump_seq = read_req_seq(&server);
            let mut dump = build_ct_new_msg(dump_seq, &to_voter);
            dump.extend_from_slice(&build_ct_new_msg(dump_seq, &elsewhere));
            dump.extend_from_slice(&build_nlmsg_done(dump_seq));
            rustix::net::send(&server, &dump, SendFlags::empty()).expect("send dump");
            let mut buf = [0u8; 256];
            let (n, _) = rustix::net::recv(&server, &mut buf, RecvFlags::empty()).expect("recv");
            let del = buf.get(..n).expect("delete");
            let msg_type = del.get(4..6).and_then(|b| b.try_into().ok());
            let msg_type = u16::from_ne_bytes(msg_type.expect("type"));
            let seq = del.get(8..12).and_then(|b| b.try_into().ok());
            let seq = u32::from_ne_bytes(seq.expect("seq"));
            assert_eq!(msg_type, ct_msg_type(IPCTNL_MSG_CT_DELETE));
            let attrs = del.get(NLMSG_HDRLEN + 4..).expect("attrs");
            let mut orig = None;
            for item in nla_iter(attrs) {
                let (kind, val) = item.expect("nla");
                if kind & NLA_TYPE_MASK == CTA_TUPLE_ORIG {
                    orig = parse_ct_tuple_attrs(val).expect("orig");
                }
            }
            assert_eq!(orig, Some(want), "only the flow to the voter is deleted");
            rustix::net::send(&server, &build_nlmsg_error(seq, 0), SendFlags::empty())
                .expect("ack");
        });
        let cleaner = NetlinkConntrackCleaner::from_fd(client);
        let evicted = cleaner
            .evict_matching(NFPROTO_IPV4, |e| e.reply.src_ip == voter)
            .expect("evict_matching");
        server_thread.join().expect("server thread");
        assert_eq!(evicted, 1);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn r12_p2_1_rtm_getroute_local_prefixes_dump_and_error_handling() {
        let build_rtm_newroute = |seq: u32,
                                  flags: u16,
                                  rtm_type: u8,
                                  rtm_flags: u32,
                                  src_len: u8,
                                  cidr: IpCidr|
         -> Vec<u8> {
            let mut buf = Vec::with_capacity(64);
            let start = push_nlmsghdr(&mut buf, RTM_NEWROUTE, flags, seq);
            let (family, dst_len) = match cidr {
                IpCidr::V4(v4) => (AF_INET_U8, v4.prefix_len()),
                IpCidr::V6(v6) => (AF_INET6_U8, v6.prefix_len()),
            };
            let [f0, f1, f2, f3] = rtm_flags.to_ne_bytes();
            let rtmsg = [
                family, dst_len, src_len, 0, 255, // RT_TABLE_LOCAL
                0, 0, rtm_type, f0, f1, f2, f3,
            ];
            buf.extend_from_slice(&rtmsg);
            match cidr {
                IpCidr::V4(v4) => {
                    push_nla(&mut buf, RTA_DST, &v4.network().octets()).expect("rta dst v4");
                }
                IpCidr::V6(v6) => {
                    push_nla(&mut buf, RTA_DST, &v6.network().octets()).expect("rta dst v6");
                }
            }
            finalize_nlmsg_at(&mut buf, start).expect("finalize route");
            buf
        };

        // 1. Complete dump: keeps IPv4/IPv6 RTN_LOCAL routes; skips unicast/broadcast/cloned/src-scoped.
        {
            let (client, server) = rustix::net::socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .expect("socketpair");
            sockopt::set_socket_timeout(&client, Timeout::Recv, Some(Duration::from_secs(2)))
                .expect("timeout");
            let t = std::thread::spawn(move || {
                let seq = read_req_seq(&server);
                let mut msg = build_rtm_newroute(
                    seq,
                    0,
                    RTN_LOCAL,
                    0,
                    0,
                    IpCidr::parse("192.0.2.50/32").expect("v4 host"),
                );
                msg.extend_from_slice(&build_rtm_newroute(
                    seq,
                    0,
                    RTN_LOCAL,
                    0,
                    0,
                    IpCidr::parse("127.0.0.0/8").expect("v4 loopback prefix"),
                ));
                msg.extend_from_slice(&build_rtm_newroute(
                    seq,
                    0,
                    RTN_LOCAL,
                    0,
                    0,
                    IpCidr::parse("2001:db8::50/128").expect("v6 host"),
                ));
                // Non-RTN_LOCAL (RTN_UNICAST = 1) must be ignored.
                msg.extend_from_slice(&build_rtm_newroute(
                    seq,
                    0,
                    1,
                    0,
                    0,
                    IpCidr::parse("198.51.100.0/24").expect("unicast"),
                ));
                // Cloned route must be ignored.
                msg.extend_from_slice(&build_rtm_newroute(
                    seq,
                    0,
                    RTN_LOCAL,
                    RTM_F_CLONED,
                    0,
                    IpCidr::parse("203.0.113.99/32").expect("cloned"),
                ));
                // Source-scoped route (`src_len != 0`) must be ignored.
                msg.extend_from_slice(&build_rtm_newroute(
                    seq,
                    0,
                    RTN_LOCAL,
                    0,
                    24,
                    IpCidr::parse("203.0.113.100/32").expect("src scoped"),
                ));
                msg.extend_from_slice(&build_nlmsg_done(seq));
                rustix::net::send(&server, &msg, SendFlags::empty()).expect("send routes");
            });
            let prefixes = discover_local_route_prefixes_on_fd(&client).expect("route dump ok");
            t.join().expect("server thread");
            assert_eq!(
                prefixes,
                vec![
                    IpCidr::parse("127.0.0.0/8").expect("c1"),
                    IpCidr::parse("192.0.2.50/32").expect("c2"),
                    IpCidr::parse("2001:db8::50/128").expect("c3"),
                ]
            );
        }

        // 2. NLM_F_DUMP_INTR -> Err(EAGAIN) fail-closed.
        {
            let (client, server) = rustix::net::socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .expect("socketpair");
            sockopt::set_socket_timeout(&client, Timeout::Recv, Some(Duration::from_secs(2)))
                .expect("timeout");
            let t = std::thread::spawn(move || {
                let seq = read_req_seq(&server);
                let mut msg = build_rtm_newroute(
                    seq,
                    NLM_F_DUMP_INTR,
                    RTN_LOCAL,
                    0,
                    0,
                    IpCidr::parse("192.0.2.50/32").expect("v4 host"),
                );
                msg.extend_from_slice(&build_nlmsg_done(seq));
                rustix::net::send(&server, &msg, SendFlags::empty()).expect("send intr");
            });
            let err = discover_local_route_prefixes_on_fd(&client)
                .expect_err("NLM_F_DUMP_INTR must fail closed");
            t.join().expect("server thread");
            assert_eq!(
                err.kind(),
                NftErrorKind::Kernel {
                    errno: ERRNO_EAGAIN
                }
            );
        }

        // 3. Premature EOF before NLMSG_DONE -> Protocol Err fail-closed.
        {
            let (client, server) = rustix::net::socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .expect("socketpair");
            sockopt::set_socket_timeout(&client, Timeout::Recv, Some(Duration::from_secs(2)))
                .expect("timeout");
            let t = std::thread::spawn(move || {
                let seq = read_req_seq(&server);
                let partial = build_rtm_newroute(
                    seq,
                    0,
                    RTN_LOCAL,
                    0,
                    0,
                    IpCidr::parse("192.0.2.50/32").expect("v4 host"),
                );
                rustix::net::send(&server, &partial, SendFlags::empty()).expect("send partial");
            });
            let err = discover_local_route_prefixes_on_fd(&client)
                .expect_err("premature EOF must fail closed");
            t.join().expect("server thread");
            assert_eq!(err.kind(), NftErrorKind::Protocol);
        }

        // 4. Live unprivileged Linux `RTM_GETROUTE` dump returns loopback `RTN_LOCAL` route
        //    covering `127.0.0.2` (confirming real kernel wire encoding & AF_UNSPEC dump).
        let live_prefixes =
            discover_local_route_prefixes().expect("unprivileged live RTM_GETROUTE dump succeeds");
        let loopback_2 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        assert!(
            live_prefixes.iter().any(|cidr| cidr.contains(loopback_2)),
            "live Linux RT_TABLE_LOCAL must cover 127.0.0.2 via 127.0.0.0/8; got={live_prefixes:?}"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn r13_p2_2_rtm_getroute_ignores_non_local_routing_tables() {
        let build_rtm_newroute_table =
            |seq: u32, rtm_table: u8, rta_table: Option<u32>, cidr: IpCidr| -> Vec<u8> {
                let mut buf = Vec::with_capacity(80);
                let start = push_nlmsghdr(&mut buf, RTM_NEWROUTE, 0, seq);
                let (family, dst_len) = match cidr {
                    IpCidr::V4(v4) => (AF_INET_U8, v4.prefix_len()),
                    IpCidr::V6(v6) => (AF_INET6_U8, v6.prefix_len()),
                };
                let rtmsg = [
                    family, dst_len, 0, 0, rtm_table, 0, 0, RTN_LOCAL, 0, 0, 0, 0,
                ];
                buf.extend_from_slice(&rtmsg);
                match cidr {
                    IpCidr::V4(v4) => {
                        push_nla(&mut buf, RTA_DST, &v4.network().octets()).expect("rta dst v4");
                    }
                    IpCidr::V6(v6) => {
                        push_nla(&mut buf, RTA_DST, &v6.network().octets()).expect("rta dst v6");
                    }
                }
                if let Some(tbl) = rta_table {
                    push_nla(&mut buf, RTA_TABLE, &tbl.to_ne_bytes()).expect("rta table");
                }
                finalize_nlmsg_at(&mut buf, start).expect("finalize route");
                buf
            };

        let (client, server) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("socketpair");
        sockopt::set_socket_timeout(&client, Timeout::Recv, Some(Duration::from_secs(2)))
            .expect("timeout");
        let t = std::thread::spawn(move || {
            let seq = read_req_seq(&server);
            // Table 100 via `rtm_table = 100` -> MUST be ignored!
            let mut msg = build_rtm_newroute_table(
                seq,
                100,
                None,
                IpCidr::parse("192.0.2.50/32").expect("t100 u8"),
            );
            // Table 100 via `rtm_table = RT_TABLE_COMPAT` + `RTA_TABLE = 100` -> MUST be ignored!
            msg.extend_from_slice(&build_rtm_newroute_table(
                seq,
                RT_TABLE_COMPAT,
                Some(100),
                IpCidr::parse("192.0.2.51/32").expect("t100 compat"),
            ));
            // `rtm_table = 255` overridden by `RTA_TABLE = 100` -> MUST be ignored!
            msg.extend_from_slice(&build_rtm_newroute_table(
                seq,
                255,
                Some(100),
                IpCidr::parse("192.0.2.52/32").expect("t100 override"),
            ));
            // Real `RT_TABLE_LOCAL` (255) via `rtm_table = 255` -> MUST be accepted!
            msg.extend_from_slice(&build_rtm_newroute_table(
                seq,
                255,
                None,
                IpCidr::parse("192.0.2.60/32").expect("local u8"),
            ));
            // Real `RT_TABLE_LOCAL` (255) via `rtm_table = RT_TABLE_COMPAT` + `RTA_TABLE = 255` -> MUST be accepted!
            msg.extend_from_slice(&build_rtm_newroute_table(
                seq,
                RT_TABLE_COMPAT,
                Some(RT_TABLE_LOCAL),
                IpCidr::parse("192.0.2.61/32").expect("local attr"),
            ));
            // Real `RT_TABLE_LOCAL` prefix `127.0.0.0/8` -> MUST be accepted!
            msg.extend_from_slice(&build_rtm_newroute_table(
                seq,
                255,
                Some(RT_TABLE_LOCAL),
                IpCidr::parse("127.0.0.0/8").expect("loopback"),
            ));
            msg.extend_from_slice(&build_nlmsg_done(seq));
            rustix::net::send(&server, &msg, SendFlags::empty()).expect("send routes");
        });

        let prefixes = discover_local_route_prefixes_on_fd(&client).expect("route dump ok");
        t.join().expect("server thread");
        assert_eq!(
            prefixes,
            vec![
                IpCidr::parse("127.0.0.0/8").expect("c1"),
                IpCidr::parse("192.0.2.60/32").expect("c2"),
                IpCidr::parse("192.0.2.61/32").expect("c3"),
            ],
            "RTN_LOCAL routes in unrelated routing tables (table 100) MUST be ignored"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn r14_p2_1_local_route_table_longest_prefix_excludes_broadcast_and_non_local_overrides() {
        const RTN_UNICAST: u8 = 1;
        const RTN_BROADCAST: u8 = 3;

        // 1. Live unprivileged Linux `RTM_GETROUTE` dump: `127.0.0.2` IS local while
        //    `127.255.255.255` (`broadcast 127.255.255.255/32` in `RT_TABLE_LOCAL`) is NOT!
        let live_table =
            discover_local_route_table().expect("unprivileged live RTM_GETROUTE table dump");
        let lo_host = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        let lo_bcast = IpAddr::V4(Ipv4Addr::new(127, 255, 255, 255));
        assert!(
            live_table.is_local(lo_host),
            "127.0.0.2 must be local via 127.0.0.0/8; got={live_table:?}"
        );
        assert!(
            !live_table.is_local(lo_bcast),
            "broadcast 127.255.255.255/32 in RT_TABLE_LOCAL must NOT be local; got={live_table:?}"
        );

        // 2. Mock `socketpair` RTM_GETROUTE dump        // 2. Mock `socketpair` RTM_GETROUTE dump with `local 127.0.0.0/8` + `broadcast
        //    127.255.255.255/32`, `local 192.0.2.0/24` + `unicast 192.0.2.50/32`, and nested
        //    `local 198.51.100.0/24` + `unicast 198.51.100.0/25` + `local 198.51.100.1/32`.
        let build_route = |seq: u32, rtm_type: u8, rtm_table: u8, cidr: IpCidr| -> Vec<u8> {
            let mut buf = Vec::with_capacity(64);
            let start = push_nlmsghdr(&mut buf, RTM_NEWROUTE, 0, seq);
            let (family, dst_len) = match cidr {
                IpCidr::V4(v4) => (AF_INET_U8, v4.prefix_len()),
                IpCidr::V6(v6) => (AF_INET6_U8, v6.prefix_len()),
            };
            let rtmsg = [family, dst_len, 0, 0, rtm_table, 0, 0, rtm_type, 0, 0, 0, 0];
            buf.extend_from_slice(&rtmsg);
            match cidr {
                IpCidr::V4(v4) => {
                    push_nla(&mut buf, RTA_DST, &v4.network().octets()).expect("rta dst v4");
                }
                IpCidr::V6(v6) => {
                    push_nla(&mut buf, RTA_DST, &v6.network().octets()).expect("rta dst v6");
                }
            }
            finalize_nlmsg_at(&mut buf, start).expect("finalize route");
            buf
        };

        let (client, server) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("socketpair");
        sockopt::set_socket_timeout(&client, Timeout::Recv, Some(Duration::from_secs(2)))
            .expect("timeout");
        let t = std::thread::spawn(move || {
            let seq = read_req_seq(&server);
            let mut msg = build_route(
                seq,
                RTN_LOCAL,
                255,
                IpCidr::parse("127.0.0.0/8").expect("lo"),
            );
            msg.extend_from_slice(&build_route(
                seq,
                RTN_BROADCAST,
                255,
                IpCidr::parse("127.255.255.255/32").expect("lo bcast"),
            ));
            msg.extend_from_slice(&build_route(
                seq,
                RTN_LOCAL,
                255,
                IpCidr::parse("192.0.2.0/24").expect("anyip"),
            ));
            msg.extend_from_slice(&build_route(
                seq,
                RTN_UNICAST,
                255,
                IpCidr::parse("192.0.2.50/32").expect("unicast override"),
            ));
            msg.extend_from_slice(&build_route(
                seq,
                RTN_LOCAL,
                255,
                IpCidr::parse("198.51.100.0/24").expect("nested local"),
            ));
            msg.extend_from_slice(&build_route(
                seq,
                RTN_UNICAST,
                255,
                IpCidr::parse("198.51.100.0/25").expect("nested unicast"),
            ));
            msg.extend_from_slice(&build_route(
                seq,
                RTN_LOCAL,
                255,
                IpCidr::parse("198.51.100.1/32").expect("nested local host"),
            ));
            // Non-local table (254 = RT_TABLE_MAIN) must be ignored completely.
            msg.extend_from_slice(&build_route(
                seq,
                RTN_UNICAST,
                254,
                IpCidr::parse("192.0.2.42/32").expect("main table route"),
            ));
            msg.extend_from_slice(&build_nlmsg_done(seq));
            rustix::net::send(&server, &msg, SendFlags::empty()).expect("send routes");
        });
        let table = discover_local_route_table_on_fd(&client).expect("table dump ok");
        t.join().expect("server thread");

        assert!(table.is_local(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))));
        assert!(!table.is_local(IpAddr::V4(Ipv4Addr::new(127, 255, 255, 255))));
        assert!(table.is_local(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42))));
        assert!(!table.is_local(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50))));
        assert!(table.is_local(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));
        assert!(!table.is_local(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))));
        assert!(table.is_local(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200))));
    }
}
