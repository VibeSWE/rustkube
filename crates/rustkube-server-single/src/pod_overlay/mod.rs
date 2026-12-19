//! VXLAN backend of the default pod network ([`crate::node_network`]):
//! Flannel's kernel `vxlan` mode with Flannel's wire defaults (VNI 1, UDP
//! 8472), selected by `--pod-network-backend=vxlan|auto`.
//!
//! Per node: one `vxlan` device ([`DEFAULT_DEVICE`], no address of its own,
//! `nolearning`, tx checksum offload off, `rp_filter` loose) whose MAC is
//! derived from the node's InternalIP ([`vtep_mac`]) and published on its
//! Node as [`ANNOTATION_VTEP_MAC`]. Per overlay peer (a Node that published
//! its vtep MAC), all owned and diffed every pass:
//!
//! * main-table route `<peer podCIDR> via <peer IP> dev <vxlan> onlink src
//!   <own IP> proto 82` (host traffic leaves with the node address, so the
//!   native NetworkPolicy gate sees an ordinary remote host, never a
//!   pod-range address that is not a pod);
//! * neighbour `<peer IP> lladdr <peer vtep MAC> dev <vxlan> nud permanent`
//!   (the gateway is only an ARP key on the device);
//! * FDB `<peer vtep MAC> dst <peer IP> dev <vxlan> self permanent`;
//! * reply path: route `<peer IP>/32 via <peer IP> dev <vxlan> onlink table
//!   82 proto 82` plus the rule `from <own podCIDR> lookup 82 pref 82`, so a
//!   pod answers a peer *host* through the overlay too (otherwise the answer
//!   leaves on the underlay with a pod source: strict `rp_filter` and cloud
//!   source/destination checks drop it).
//!
//! In `auto` a peer on a directly connected subnet keeps the host-gw route;
//! only off-link peers go through the overlay. `host-gw` removes every
//! overlay entry and the device ([`teardown`]).
//!
//! The device is only ever adopted by name and kind: a non-`vxlan` link of
//! that name, another `vxlan` device on the same UDP port AND VNI (K3s
//! Flannel's `flannel.1` on VNI 1 / 8472, our defaults), or the port bound
//! by something that is no `vxlan` device, is refused with a hint, never
//! taken over ([`port_clash`]). With `vxlan` that refusal stops startup;
//! with `auto` it is reported per peer that needs the overlay, and peers on
//! the same L2 keep their host-gw routes. The kernel shares one UDP socket
//! between `vxlan` devices on different VNIs, so another VNI on the same
//! port is no clash (rc6's rule): the device is created, and a kernel
//! refusal (socket options that differ) is reported with the hint.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use rk_cni::overlay::{
    AF_BRIDGE, FR_ACT_TO_TBL, KernelNeigh, KernelRule, LinkDetails, MAX_IFNAME_LEN, MAX_VNI,
    MacAddr, NUD_PERMANENT, OnlinkRoute, SrcRule, TABLE_MAIN, VxlanSpec,
};

use crate::config::Ipv4Cidr;
use crate::node_network::HostRoute;

mod advert;
mod kernel;

pub use advert::*;
pub use kernel::*;

/// Default overlay device name.
pub const DEFAULT_DEVICE: &str = "rk.vxlan";
/// Default VNI (Flannel's).
pub const DEFAULT_VNI: u32 = 1;
/// Default UDP port (Flannel's; the Linux default 4789 is IANA's).
pub const DEFAULT_PORT: u16 = 8472;
/// Node annotation: the node's vtep MAC (published once its device is up).
pub const ANNOTATION_VTEP_MAC: &str = "rustkube.io/vtep-mac";
/// Node annotation: the node's `--pod-network-backend`.
pub const ANNOTATION_BACKEND: &str = "rustkube.io/pod-network-backend";
/// Node annotation: the node's VXLAN identity, `<vni>/<udp-port>`
/// ([`format_vxlan_id`]); a peer with a different one gets no overlay route.
pub const ANNOTATION_VXLAN: &str = "rustkube.io/vxlan";
/// Routing table of the reply-path routes (and `rtm_protocol` 82's twin).
pub const REPLY_TABLE: u8 = 82;
/// Priority of the reply-path source rule (before `main` at 32766).
pub const REPLY_RULE_PRIORITY: u32 = 82;
/// VXLAN over IPv4 encapsulation overhead.
pub const VXLAN_OVERHEAD: u32 = 50;
/// First two octets of every vtep MAC (locally administered, unicast).
pub const VTEP_MAC_PREFIX: [u8; 2] = [0x0e, 0x6b];
const MIN_MTU: u32 = 576;
const AF_INET: u8 = 2;
const RTN_LOCAL: u8 = 2;
const RT_TABLE_LOCAL: u32 = 255;

/// `--pod-network-backend`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PodNetworkBackend {
    /// One main-table route per peer via its InternalIP: one L2 segment.
    #[default]
    HostGw,
    /// Every peer through the VXLAN overlay.
    Vxlan,
    /// host-gw for directly connected peers, VXLAN for the rest.
    Auto,
}

impl PodNetworkBackend {
    /// The flag value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostGw => "host-gw",
            Self::Vxlan => "vxlan",
            Self::Auto => "auto",
        }
    }

    /// Whether this backend runs the overlay device.
    #[must_use]
    pub const fn uses_overlay(self) -> bool {
        !matches!(self, Self::HostGw)
    }
}

impl fmt::Display for PodNetworkBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PodNetworkBackend {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "host-gw" => Ok(Self::HostGw),
            "vxlan" => Ok(Self::Vxlan),
            "auto" => Ok(Self::Auto),
            other => Err(format!(
                "invalid --pod-network-backend {other:?}: expected auto, host-gw or vxlan"
            )),
        }
    }
}

/// `--pod-network-backend` and the overlay device settings.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PodNetworkSettings {
    /// `--pod-network-backend`.
    pub backend: PodNetworkBackend,
    /// `--vxlan-*`.
    pub vxlan: VxlanSettings,
}

/// `--vxlan-device` / `--vxlan-vni` / `--vxlan-port`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VxlanSettings {
    /// Device name.
    pub device: String,
    /// VXLAN network identifier.
    pub vni: u32,
    /// UDP destination port.
    pub port: u16,
}

impl Default for VxlanSettings {
    fn default() -> Self {
        Self {
            device: DEFAULT_DEVICE.to_owned(),
            vni: DEFAULT_VNI,
            port: DEFAULT_PORT,
        }
    }
}

/// Parses `--vxlan-vni`.
///
/// # Errors
/// A message for a value outside `1..=16777215`.
pub fn parse_vni(value: &str) -> Result<u32, String> {
    match value.parse::<u32>() {
        Ok(v) if (1..=MAX_VNI).contains(&v) => Ok(v),
        _ => Err(format!(
            "invalid --vxlan-vni {value:?}: expected 1..={MAX_VNI}"
        )),
    }
}

/// Parses `--vxlan-port`.
///
/// # Errors
/// A message for a value outside `1..=65535`.
pub fn parse_port(value: &str) -> Result<u16, String> {
    match value.parse::<u16>() {
        Ok(p) if p != 0 => Ok(p),
        _ => Err(format!(
            "invalid --vxlan-port {value:?}: expected 1..=65535"
        )),
    }
}

/// Parses `--vxlan-device`.
///
/// # Errors
/// A message for a name the kernel would refuse.
pub fn parse_device(value: &str) -> Result<String, String> {
    let bad = value.is_empty()
        || value.len() > MAX_IFNAME_LEN
        || value == "."
        || value == ".."
        || value
            .bytes()
            .any(|b| b == b'/' || b == b':' || b == 0 || b.is_ascii_whitespace());
    if bad {
        return Err(format!(
            "invalid --vxlan-device {value:?}: an interface name of 1..={MAX_IFNAME_LEN} bytes \
             without '/', ':' or whitespace"
        ));
    }
    Ok(value.to_owned())
}

/// Applies `--pod-network-backend` / `--vxlan-*` (`None`: not one of them).
pub(crate) fn apply_flag(
    net: &mut PodNetworkSettings,
    flag: &str,
    value: &str,
) -> Option<Result<(), crate::error::ServerError>> {
    let res = match flag {
        "--pod-network-backend" => value.parse().map(|b| net.backend = b),
        "--vxlan-vni" => parse_vni(value).map(|v| net.vxlan.vni = v),
        "--vxlan-port" => parse_port(value).map(|p| net.vxlan.port = p),
        "--vxlan-device" => parse_device(value).map(|d| net.vxlan.device = d),
        _ => return None,
    };
    Some(res.map_err(crate::error::err_config))
}

/// The vtep MAC of the node whose InternalIP is `ip`: [`VTEP_MAC_PREFIX`]
/// then the four address octets (stable across restarts, no state file, and
/// unique per InternalIP).
#[must_use]
pub const fn vtep_mac(ip: Ipv4Addr) -> MacAddr {
    let [a, b, c, d] = ip.octets();
    let [p0, p1] = VTEP_MAC_PREFIX;
    [p0, p1, a, b, c, d]
}

/// `aa:bb:cc:dd:ee:ff`.
#[must_use]
pub fn format_mac(mac: MacAddr) -> String {
    let [a, b, c, d, e, f] = mac;
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

/// Parses `aa:bb:cc:dd:ee:ff` (any case); `None` for anything else, a
/// multicast or an all-zero address.
#[must_use]
pub fn parse_mac(s: &str) -> Option<MacAddr> {
    let mut mac = [0u8; 6];
    let mut parts = s.trim().split(':');
    for slot in &mut mac {
        let part = parts.next()?;
        if part.len() != 2 {
            return None;
        }
        *slot = u8::from_str_radix(part, 16).ok()?;
    }
    if parts.next().is_some() || mac.first().is_some_and(|b| b & 1 == 1) || mac == [0; 6] {
        return None;
    }
    Some(mac)
}

/// The pod MTU over an underlay of `underlay_mtu` (`tailscale0` clamped to
/// 1280 first, as [`rk_cni::mtu`] does).
#[must_use]
pub fn overlay_mtu(underlay_name: &str, underlay_mtu: u32) -> u32 {
    let base = if underlay_name == rk_cni::mtu::TAILSCALE_IFACE {
        underlay_mtu.min(rk_cni::mtu::TAILSCALE_MTU)
    } else {
        underlay_mtu
    };
    base.saturating_sub(VXLAN_OVERHEAD).max(MIN_MTU)
}

/// An overlay peer: the entries this node keeps towards it.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct OverlayPeer {
    /// Peer pod CIDR network address.
    pub dst: Ipv4Addr,
    /// Peer pod CIDR prefix length.
    pub dst_len: u8,
    /// Peer InternalIP (FDB destination and onlink gateway).
    pub node_ip: Ipv4Addr,
    /// Peer vtep MAC.
    pub mac: MacAddr,
    /// Node name.
    pub name: String,
}

/// The overlay device this node wants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceWant<'a> {
    /// Name / VNI / port.
    pub settings: &'a VxlanSettings,
    /// Own InternalIP (`local`).
    pub local: Ipv4Addr,
    /// Index of the device holding `local`.
    pub underlay_index: u32,
    /// Device MTU.
    pub mtu: u32,
}

impl DeviceWant<'_> {
    /// The create request.
    #[must_use]
    pub fn spec(&self) -> VxlanSpec<'_> {
        VxlanSpec {
            name: &self.settings.device,
            vni: self.settings.vni,
            port: self.settings.port,
            local: self.local,
            underlay_index: self.underlay_index,
            mtu: self.mtu,
            mac: vtep_mac(self.local),
        }
    }
}

/// What to do about the overlay device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DevicePlan {
    /// No device of that name: create it.
    Create,
    /// It matches: keep the device with this index.
    Keep(u32),
    /// Ours ([`is_owned_device`]) but stale (address, VNI, port, MTU...):
    /// delete and create.
    Recreate(u32),
    /// Not ours, or the VNI/port is taken: refuse with this message.
    Refuse(String),
    /// A vxlan device under our name that RustKube did not create (F-198):
    /// left alone; refuse with this message, which names the device and
    /// the `ip link del` hint (also posted as a Node Warning Event, F-226).
    RefuseForeign(String),
}

/// [`VTEP_MAC_PREFIX`] as `aa:bb`.
fn format_mac_prefix() -> String {
    let [a, b] = VTEP_MAC_PREFIX;
    format!("{a:02x}:{b:02x}")
}

/// Plans the device against the host's `links`.
#[must_use]
pub fn plan_device(want: &DeviceWant<'_>, links: &[LinkDetails]) -> DevicePlan {
    let s = want.settings;
    if let Some(other) = foreign_on_vni_port(s, links) {
        return DevicePlan::Refuse(foreign_device_message(s, other));
    }
    let Some(link) = links.iter().find(|l| l.name == s.device) else {
        return DevicePlan::Create;
    };
    if link.kind.as_deref() != Some("vxlan") {
        return DevicePlan::Refuse(format!(
            "link {} exists and is not a vxlan device ({}): not ours, left alone; pass another \
             --vxlan-device",
            s.device,
            link.kind.as_deref().unwrap_or("no kind")
        ));
    }
    // F-198: a vxlan device under our name is only ours (kept, or deleted
    // and recreated) with our MAC prefix; an administrator's is left alone.
    if !is_owned_device(link, &s.device) {
        return DevicePlan::RefuseForeign(format!(
            "vxlan device {} exists but was not created by RustKube (its MAC {} lacks our {} \
             prefix): not ours, left alone; delete it with `ip link del {}` if it is a leftover, \
             or pass another --vxlan-device",
            s.device,
            link.mac.map_or_else(|| "none".to_owned(), format_mac),
            format_mac_prefix(),
            s.device
        ));
    }
    let matches = link.vxlan.as_ref().is_some_and(|v| {
        v.vni == Some(s.vni)
            && v.port == Some(s.port)
            && v.local == Some(want.local)
            && v.underlay_index == Some(want.underlay_index)
            && v.learning == Some(false)
    }) && link.mtu == Some(want.mtu)
        && link.mac == Some(vtep_mac(want.local));
    if matches {
        DevicePlan::Keep(link.index)
    } else {
        DevicePlan::Recreate(link.index)
    }
}

fn on_port(link: &LinkDetails, port: u16) -> bool {
    link.kind.as_deref() == Some("vxlan")
        && link.vxlan.as_ref().is_some_and(|v| v.port == Some(port))
}

/// Another `vxlan` device (not ours by name) on our UDP port AND VNI: the
/// kernel would deliver our VNI's packets to one of the two. Another VNI on
/// the same port shares the socket and is no clash.
fn foreign_on_vni_port<'a>(s: &VxlanSettings, links: &'a [LinkDetails]) -> Option<&'a LinkDetails> {
    links.iter().find(|l| {
        l.name != s.device
            && on_port(l, s.port)
            && l.vxlan.as_ref().is_some_and(|v| v.vni == Some(s.vni))
    })
}

fn foreign_device_message(s: &VxlanSettings, other: &LinkDetails) -> String {
    let ours = other.mac.is_some_and(|m| m.starts_with(&VTEP_MAC_PREFIX));
    let whose = if ours {
        format!(
            "an earlier RustKube overlay device (another --vxlan-device): delete it with `ip link \
             del {}`, or",
            other.name
        )
    } else {
        "K3s Flannel's flannel.1? not taking it over:".to_owned()
    };
    format!(
        "vxlan device {} already uses VNI {} on UDP port {} ({whose} pass another --vxlan-vni, \
         e.g. --vxlan-vni 4096, or --vxlan-port, e.g. --vxlan-port 8473, the same on every node), \
         or --pod-network-backend host-gw",
        other.name, s.vni, s.port
    )
}

/// Why this host cannot run our overlay on `s.port`, if it cannot: another
/// `vxlan` device on that port and VNI ([`foreign_on_vni_port`]), or the port `bound`
/// by something that is no `vxlan` device at all. Kernel `vxlan` sockets
/// (ours from a previous run, Flannel's) show up bound without an owner
/// process, so a bound port is a clash only when no `vxlan` device of this
/// host explains it; our own device (by name) never is one.
#[must_use]
pub fn port_clash(
    s: &VxlanSettings,
    links: &[LinkDetails],
    bound: &BTreeSet<u16>,
) -> Option<String> {
    if let Some(other) = foreign_on_vni_port(s, links) {
        return Some(foreign_device_message(s, other));
    }
    let explained = links.iter().any(|l| on_port(l, s.port));
    (bound.contains(&s.port) && !explained).then(|| {
        format!(
            "UDP port {} is already bound on this host by something other than a vxlan device \
             (another overlay?): pass another --vxlan-port (the same on every node), or \
             --pod-network-backend host-gw",
            s.port
        )
    })
}

/// The local UDP ports bound in a `/proc/net/udp` or `/proc/net/udp6` table
/// (`local_address` is `<hex addr>:<hex port>`; the header line is skipped).
#[must_use]
pub fn parse_udp_ports(table: &str) -> BTreeSet<u16> {
    table
        .lines()
        .skip(1)
        .filter_map(|l| l.split_whitespace().nth(1))
        .filter_map(|local| local.rsplit_once(':'))
        .filter_map(|(_, port)| u16::from_str_radix(port, 16).ok())
        .collect()
}

/// [`port_clash`] over `links` and the raw `/proc/net/udp{,6}` tables (the
/// exact path the startup probe takes).
#[must_use]
pub fn clash_from_tables(
    s: &VxlanSettings,
    links: &[LinkDetails],
    tables: &[&str],
) -> Option<String> {
    let bound: BTreeSet<u16> = tables.iter().flat_map(|t| parse_udp_ports(t)).collect();
    port_clash(s, links, &bound)
}

/// Whether `link` is an overlay device this node created (kind `vxlan`, our
/// MAC prefix): the only links [`teardown`] ever deletes.
#[must_use]
pub fn is_owned_device(link: &LinkDetails, device: &str) -> bool {
    link.name == device
        && link.kind.as_deref() == Some("vxlan")
        && link.mac.is_some_and(|m| m.starts_with(&VTEP_MAC_PREFIX))
}

/// The device holding `ip` (its local-table `local` route), if any.
#[must_use]
pub fn underlay_index(ip: Ipv4Addr, routes: &[HostRoute]) -> Option<u32> {
    routes
        .iter()
        .find(|r| {
            r.table == RT_TABLE_LOCAL
                && r.route_type == RTN_LOCAL
                && r.dst == Some(ip)
                && r.dst_len == 32
        })
        .and_then(|r| r.oif)
}

/// The reply-path rule of a node with pod CIDR `own`.
#[must_use]
pub const fn reply_rule(own: Ipv4Cidr) -> SrcRule {
    SrcRule {
        priority: REPLY_RULE_PRIORITY,
        src: own.addr,
        src_len: own.prefix,
        table: REPLY_TABLE,
    }
}

/// The reply-path rule `r` as a [`SrcRule`] when it is one this node
/// added: IPv4, priority [`REPLY_RULE_PRIORITY`], lookup [`REPLY_TABLE`],
/// a plain table action, no destination selector and (where the kernel
/// reports it) rule protocol `protocol`. Every other rule is `None`, even
/// one with the same source prefix, so the reconciler, uninstall and its
/// residue report all classify a rule by the same full identity.
#[must_use]
pub fn owned_rule(r: &KernelRule, protocol: u8) -> Option<SrcRule> {
    let owned = r.family == AF_INET
        && r.table == u32::from(REPLY_TABLE)
        && r.priority == Some(REPLY_RULE_PRIORITY)
        && r.action == FR_ACT_TO_TBL
        && r.dst_len == 0
        // Kernels before 4.17 drop FRA_PROTOCOL: table + priority then decide.
        && r.protocol.is_none_or(|p| p == protocol);
    if !owned {
        return None;
    }
    Some(SrcRule {
        priority: REPLY_RULE_PRIORITY,
        src: r.src?,
        src_len: r.src_len,
        table: REPLY_TABLE,
    })
}

/// Kernel changes that make the overlay entries (other than the main-table
/// pod routes, which [`crate::node_network::diff_routes`] owns) match.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct OverlayDiff {
    /// Neighbours to replace on the device: `(peer IP, vtep MAC)`.
    pub neigh_set: Vec<(Ipv4Addr, MacAddr)>,
    /// Permanent neighbours on the device to delete.
    pub neigh_del: Vec<(Ipv4Addr, MacAddr)>,
    /// FDB entries to replace: `(vtep MAC, peer IP)`.
    pub fdb_set: Vec<(MacAddr, Ipv4Addr)>,
    /// Permanent `self` FDB entries on the device to delete.
    pub fdb_del: Vec<(MacAddr, Ipv4Addr)>,
    /// Reply-table routes to (re)install, one per peer IP.
    pub reply_set: Vec<Ipv4Addr>,
    /// Owned reply-table routes to delete.
    pub reply_del: Vec<(Ipv4Addr, u8)>,
    /// The reply rule to add.
    pub rule_add: Option<SrcRule>,
    /// Owned reply rules to delete.
    pub rule_del: Vec<SrcRule>,
}

impl OverlayDiff {
    /// Nothing to do.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

fn v4(ip: Option<IpAddr>) -> Option<Ipv4Addr> {
    match ip {
        Some(IpAddr::V4(a)) => Some(a),
        _ => None,
    }
}

/// The kernel state [`diff_overlay`] reads.
#[derive(Clone, Copy, Debug, Default)]
pub struct OverlayKernel<'a> {
    /// `AF_INET` neighbours (every device).
    pub neighs: &'a [KernelNeigh],
    /// FDB entries (every device).
    pub fdb: &'a [KernelNeigh],
    /// IPv4 routes (every table).
    pub routes: &'a [HostRoute],
    /// IPv4 policy rules.
    pub rules: &'a [KernelRule],
}

/// Diffs the wanted overlay `peers` (on device `index`; `own`: this node's
/// pod CIDR, `None` for a node without pods: no reply path) against the
/// kernel `k`. Only entries on our own device, routes in [`REPLY_TABLE`]
/// tagged `protocol` and our rule are ever removed. `index == None` (no
/// device): everything owned goes.
#[must_use]
pub fn diff_overlay(
    peers: &[OverlayPeer],
    index: Option<u32>,
    own: Option<Ipv4Cidr>,
    k: &OverlayKernel<'_>,
    protocol: u8,
) -> OverlayDiff {
    let OverlayKernel {
        neighs,
        fdb,
        routes,
        rules,
    } = *k;
    let mut d = OverlayDiff::default();
    let peers: &[OverlayPeer] = if index.is_some() { peers } else { &[] };
    let on_dev = |n: &&KernelNeigh| Some(n.ifindex) == index;
    // Neighbours.
    for p in peers {
        let ok = neighs.iter().filter(on_dev).any(|n| {
            n.family == AF_INET
                && v4(n.dst) == Some(p.node_ip)
                && n.lladdr == Some(p.mac)
                && n.state & NUD_PERMANENT != 0
        });
        if !ok {
            d.neigh_set.push((p.node_ip, p.mac));
        }
    }
    for n in neighs.iter().filter(on_dev) {
        let Some(ip) = v4(n.dst) else { continue };
        if n.family == AF_INET
            && n.state & NUD_PERMANENT != 0
            && !peers.iter().any(|p| p.node_ip == ip)
        {
            d.neigh_del.push((ip, n.lladdr.unwrap_or_default()));
        }
    }
    // FDB.
    for p in peers {
        let ok = fdb.iter().filter(on_dev).any(|n| {
            n.family == AF_BRIDGE && n.lladdr == Some(p.mac) && v4(n.dst) == Some(p.node_ip)
        });
        if !ok {
            d.fdb_set.push((p.mac, p.node_ip));
        }
    }
    for n in fdb.iter().filter(on_dev) {
        let (Some(mac), Some(ip)) = (n.lladdr, v4(n.dst)) else {
            continue;
        };
        if n.family == AF_BRIDGE
            && n.state & NUD_PERMANENT != 0
            && !peers.iter().any(|p| p.mac == mac && p.node_ip == ip)
        {
            d.fdb_del.push((mac, ip));
        }
    }
    // Reply path.
    let reply = own.is_some() && index.is_some();
    let owned_reply: Vec<&HostRoute> = routes
        .iter()
        .filter(|r| r.table == u32::from(REPLY_TABLE) && r.protocol == protocol)
        .collect();
    if reply {
        for p in peers {
            let ok = owned_reply.iter().any(|r| {
                r.dst == Some(p.node_ip)
                    && r.dst_len == 32
                    && r.gateway == Some(p.node_ip)
                    && r.oif == index
            });
            if !ok && !d.reply_set.contains(&p.node_ip) {
                d.reply_set.push(p.node_ip);
            }
        }
    }
    for r in &owned_reply {
        let Some(dst) = r.dst else { continue };
        let wanted = reply && r.dst_len == 32 && peers.iter().any(|p| p.node_ip == dst);
        if !wanted && !d.reply_del.contains(&(dst, r.dst_len)) {
            d.reply_del.push((dst, r.dst_len));
        }
    }
    // Rule.
    let want_rule = own.filter(|_| reply).map(reply_rule);
    let owned_rules: Vec<SrcRule> = rules
        .iter()
        .filter_map(|r| owned_rule(r, protocol))
        .collect();
    if let Some(w) = want_rule {
        if !owned_rules.contains(&w) {
            d.rule_add = Some(w);
        }
    }
    d.rule_del = owned_rules
        .into_iter()
        .filter(|r| Some(*r) != want_rule)
        .collect();
    d
}

/// The onlink main-table route of `peer` through device `oif`, with
/// `src`.
#[must_use]
pub const fn pod_route(
    peer_dst: Ipv4Addr,
    dst_len: u8,
    via: Ipv4Addr,
    oif: u32,
    src: Ipv4Addr,
) -> OnlinkRoute {
    OnlinkRoute {
        dst: peer_dst,
        dst_len,
        gateway: via,
        oif,
        prefsrc: Some(src),
        table: TABLE_MAIN,
    }
}

/// [`ANNOTATION_VXLAN`]'s value: `<vni>/<udp-port>`.
#[must_use]
pub fn format_vxlan_id(vxlan: &VxlanSettings) -> String {
    format!("{}/{}", vxlan.vni, vxlan.port)
}

/// Parses [`ANNOTATION_VXLAN`] into `(vni, port)` (`None`: malformed).
#[must_use]
pub fn parse_vxlan_id(s: &str) -> Option<(u32, u16)> {
    let (vni, port) = s.trim().split_once('/')?;
    Some((parse_vni(vni).ok()?, parse_port(port).ok()?))
}

/// The merge patch publishing (or, `None`, removing) this node's overlay
/// annotations.
#[must_use]
pub fn annotation_patch(
    backend: PodNetworkBackend,
    vxlan: &VxlanSettings,
    mac: Option<MacAddr>,
) -> String {
    match mac {
        Some(m) => format!(
            r#"{{"metadata":{{"annotations":{{"{ANNOTATION_VTEP_MAC}":"{}","{ANNOTATION_BACKEND}":"{}","{ANNOTATION_VXLAN}":"{}"}}}}}}"#,
            format_mac(m),
            backend.as_str(),
            format_vxlan_id(vxlan)
        ),
        None => format!(
            r#"{{"metadata":{{"annotations":{{"{ANNOTATION_VTEP_MAC}":null,"{ANNOTATION_BACKEND}":null,"{ANNOTATION_VXLAN}":null}}}}}}"#
        ),
    }
}

#[cfg(test)]
mod tests;
