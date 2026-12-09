//! `vxlan` link codecs and calls: create the device, bring it up, delete it,
//! and list links with their `vxlan` details.

use std::net::Ipv4Addr;

use rustix::fd::OwnedFd;

use super::{MacAddr, NLM_F_EXCL, index_i32, invalid, mac, request};
use crate::error::CniError;
use crate::netlink::{
    AF_UNSPEC, IFF_UP, IFLA_IFNAME, IFLA_MTU, NLA_TYPE_MASK, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP,
    NLM_F_REQUEST, RTM_GETLINK, RTM_NEWLINK, RouteDumpProgress, finalize_nlmsg, nla_iter,
    open_route_socket, parse_dump, push_nla, push_nlmsghdr, run_dump,
};

const RTM_DELLINK: u16 = 17;
const IFLA_ADDRESS: u16 = 1;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const IFLA_VXLAN_ID: u16 = 1;
const IFLA_VXLAN_LINK: u16 = 3;
const IFLA_VXLAN_LOCAL: u16 = 4;
const IFLA_VXLAN_LEARNING: u16 = 7;
const IFLA_VXLAN_PORT: u16 = 15;
const IFLA_VXLAN_UDP_CSUM: u16 = 18;
/// `IFNAMSIZ - 1`: the longest interface name.
pub const MAX_IFNAME_LEN: usize = 15;
/// Largest VXLAN network identifier (24 bits).
pub const MAX_VNI: u32 = 0x00FF_FFFF;

/// The `vxlan` device to create ([`encode_vxlan_create`]): Flannel's kernel-mode
/// layout with learning and UDP checksums off.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VxlanSpec<'a> {
    /// Device name (at most [`MAX_IFNAME_LEN`] bytes).
    pub name: &'a str,
    /// VXLAN network identifier (`IFLA_VXLAN_ID`, at most [`MAX_VNI`]).
    pub vni: u32,
    /// UDP destination port (`IFLA_VXLAN_PORT`, sent big-endian), never 0.
    pub port: u16,
    /// Outer source address: this node's underlay IP (`IFLA_VXLAN_LOCAL`).
    pub local: Ipv4Addr,
    /// Underlay interface index (`IFLA_VXLAN_LINK`).
    pub underlay_index: u32,
    /// Device MTU (`IFLA_MTU`).
    pub mtu: u32,
    /// The device's (vtep) MAC (`IFLA_ADDRESS`).
    pub mac: MacAddr,
}

/// `vxlan` parameters decoded from a link's `IFLA_INFO_DATA`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VxlanInfo {
    /// `IFLA_VXLAN_ID`.
    pub vni: Option<u32>,
    /// `IFLA_VXLAN_PORT` (host order).
    pub port: Option<u16>,
    /// `IFLA_VXLAN_LOCAL` (IPv4 only).
    pub local: Option<Ipv4Addr>,
    /// `IFLA_VXLAN_LINK`.
    pub underlay_index: Option<u32>,
    /// `IFLA_VXLAN_LEARNING`.
    pub learning: Option<bool>,
}

/// A link decoded from `RTM_NEWLINK`, with its kind and `vxlan` parameters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinkDetails {
    /// Interface index.
    pub index: u32,
    /// `ifi_flags` (bit 0 is `IFF_UP`).
    pub flags: u32,
    /// `IFLA_IFNAME` (lossy UTF-8, without the trailing NUL).
    pub name: String,
    /// `IFLA_MTU`.
    pub mtu: Option<u32>,
    /// `IFLA_ADDRESS` when it is an Ethernet address.
    pub mac: Option<MacAddr>,
    /// `IFLA_INFO_KIND` (`"vxlan"`, `"dummy"`, …); `None` for kind-less links.
    pub kind: Option<String>,
    /// The `vxlan` parameters when `kind` is `"vxlan"`.
    pub vxlan: Option<VxlanInfo>,
}

impl LinkDetails {
    /// `true` when `IFF_UP` is set.
    #[must_use]
    pub const fn is_up(&self) -> bool {
        self.flags & IFF_UP != 0
    }
}

/// `struct ifinfomsg` for `index` with `flags` / `change`.
fn push_ifinfomsg(msg: &mut Vec<u8>, index: i32, flags: u32, change: u32) {
    msg.push(AF_UNSPEC);
    msg.push(0);
    msg.extend_from_slice(&0u16.to_ne_bytes());
    msg.extend_from_slice(&index.to_ne_bytes());
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&change.to_ne_bytes());
}

fn validate_ifname(ctx: &str, name: &str) -> Result<(), CniError> {
    if name.is_empty()
        || name.len() > MAX_IFNAME_LEN
        || name
            .bytes()
            .any(|b| b == b'/' || b == 0 || b.is_ascii_whitespace())
        || name == "."
        || name == ".."
    {
        return Err(invalid(ctx, format!("invalid interface name {name:?}")));
    }
    Ok(())
}

fn nul_terminated(s: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(s.len() + 1);
    v.extend_from_slice(s.as_bytes());
    v.push(0);
    v
}

/// Encode the `RTM_NEWLINK` (`NLM_F_CREATE | NLM_F_EXCL`) request creating `spec`,
/// byte-identical to `ip link add <name> address <mac> mtu <mtu> type vxlan id
/// <vni> local <local> dev <underlay> dstport <port> nolearning noudpcsum`.
///
/// # Errors
/// [`CniError`] for an invalid name, a VNI over [`MAX_VNI`], port 0, or underlay
/// index 0.
pub fn encode_vxlan_create(spec: &VxlanSpec<'_>, seq: u32) -> Result<Vec<u8>, CniError> {
    const CTX: &str = "encode vxlan link";
    validate_ifname(CTX, spec.name)?;
    if spec.vni > MAX_VNI {
        return Err(invalid(CTX, format!("VNI {} > {MAX_VNI}", spec.vni)));
    }
    if spec.port == 0 || spec.underlay_index == 0 {
        return Err(invalid(CTX, "UDP port and underlay index must be non-zero"));
    }
    let mut data = Vec::with_capacity(48);
    push_nla(
        &mut data,
        IFLA_VXLAN_LINK,
        &spec.underlay_index.to_ne_bytes(),
    )?;
    push_nla(&mut data, IFLA_VXLAN_UDP_CSUM, &[0])?;
    push_nla(&mut data, IFLA_VXLAN_ID, &spec.vni.to_ne_bytes())?;
    push_nla(&mut data, IFLA_VXLAN_LOCAL, &spec.local.octets())?;
    push_nla(&mut data, IFLA_VXLAN_LEARNING, &[0])?;
    push_nla(&mut data, IFLA_VXLAN_PORT, &spec.port.to_be_bytes())?;
    let mut info = Vec::with_capacity(64);
    push_nla(&mut info, IFLA_INFO_KIND, b"vxlan\0")?;
    push_nla(&mut info, IFLA_INFO_DATA, &data)?;

    let mut msg = Vec::with_capacity(144);
    push_nlmsghdr(
        &mut msg,
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE,
        seq,
    );
    push_ifinfomsg(&mut msg, 0, 0, 0);
    push_nla(&mut msg, IFLA_ADDRESS, &spec.mac)?;
    push_nla(&mut msg, IFLA_MTU, &spec.mtu.to_ne_bytes())?;
    push_nla(&mut msg, IFLA_IFNAME, &nul_terminated(spec.name))?;
    push_nla(&mut msg, IFLA_LINKINFO, &info)?;
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

/// Encode `ip link set <index> up` (`RTM_NEWLINK`, `ifi_flags = ifi_change = IFF_UP`).
///
/// # Errors
/// [`CniError`] for an index over `i32::MAX`.
pub fn encode_link_up(index: u32, seq: u32) -> Result<Vec<u8>, CniError> {
    let index = index_i32("encode link up", index)?;
    let mut msg = Vec::with_capacity(32);
    push_nlmsghdr(&mut msg, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    push_ifinfomsg(&mut msg, index, IFF_UP, IFF_UP);
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

/// Encode `ip link del <index>` (`RTM_DELLINK`).
///
/// # Errors
/// [`CniError`] for an index over `i32::MAX`.
pub fn encode_link_delete(index: u32, seq: u32) -> Result<Vec<u8>, CniError> {
    let index = index_i32("encode link delete", index)?;
    let mut msg = Vec::with_capacity(32);
    push_nlmsghdr(&mut msg, RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    push_ifinfomsg(&mut msg, index, 0, 0);
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

/// Encode the `RTM_GETLINK` dump request (every link of the namespace).
///
/// # Errors
/// [`CniError`] only on an internal framing error.
pub fn encode_link_dump(seq: u32) -> Result<Vec<u8>, CniError> {
    let mut msg = Vec::with_capacity(32);
    push_nlmsghdr(&mut msg, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, seq);
    push_ifinfomsg(&mut msg, 0, 0, 0);
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

fn word(payload: &[u8]) -> Option<u32> {
    payload.first_chunk::<4>().map(|b| u32::from_ne_bytes(*b))
}

fn c_string(payload: &[u8]) -> String {
    let end = payload
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(payload.len());
    String::from_utf8_lossy(payload.get(..end).unwrap_or(payload)).into_owned()
}

fn parse_vxlan_data(data: &[u8]) -> VxlanInfo {
    let mut info = VxlanInfo::default();
    for (kind, payload) in nla_iter(data) {
        match kind & NLA_TYPE_MASK {
            IFLA_VXLAN_ID => info.vni = word(payload),
            IFLA_VXLAN_LINK => info.underlay_index = word(payload),
            IFLA_VXLAN_LOCAL => {
                info.local = <[u8; 4]>::try_from(payload).ok().map(Ipv4Addr::from);
            }
            IFLA_VXLAN_LEARNING => info.learning = payload.first().map(|&b| b != 0),
            IFLA_VXLAN_PORT => {
                info.port = payload.first_chunk::<2>().map(|b| u16::from_be_bytes(*b));
            }
            _ => {}
        }
    }
    info
}

/// Decode a `struct ifinfomsg` + `IFLA_*` body (`RTM_NEWLINK`), including
/// `IFLA_LINKINFO`. `None` when truncated or the index is not positive.
#[must_use]
pub fn parse_link_details(body: &[u8]) -> Option<LinkDetails> {
    let &[_, _, _, _, i0, i1, i2, i3, f0, f1, f2, f3, _, _, _, _] = body.first_chunk::<16>()?;
    let index = u32::try_from(i32::from_ne_bytes([i0, i1, i2, i3]))
        .ok()
        .filter(|&i| i > 0)?;
    let mut link = LinkDetails {
        index,
        flags: u32::from_ne_bytes([f0, f1, f2, f3]),
        name: String::new(),
        mtu: None,
        mac: None,
        kind: None,
        vxlan: None,
    };
    let mut info_data: Option<&[u8]> = None;
    for (kind, payload) in nla_iter(body.get(16..).unwrap_or(&[])) {
        match kind & NLA_TYPE_MASK {
            IFLA_IFNAME => link.name = c_string(payload),
            IFLA_MTU => link.mtu = word(payload),
            IFLA_ADDRESS => link.mac = mac(payload),
            IFLA_LINKINFO => {
                for (info_kind, info) in nla_iter(payload) {
                    match info_kind & NLA_TYPE_MASK {
                        IFLA_INFO_KIND => link.kind = Some(c_string(info)),
                        IFLA_INFO_DATA => info_data = Some(info),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    if link.kind.as_deref() == Some("vxlan") {
        link.vxlan = Some(parse_vxlan_data(info_data.unwrap_or(&[])));
    }
    Some(link)
}

/// Decode one datagram of the `RTM_GETLINK` dump `seq` into `links`.
///
/// # Errors
/// [`CniError`] for a malformed datagram or a kernel error.
pub fn parse_link_dump(
    buf: &[u8],
    seq: u32,
    links: &mut Vec<LinkDetails>,
) -> Result<RouteDumpProgress, CniError> {
    parse_dump(
        buf,
        seq,
        RTM_NEWLINK,
        "RTM_GETLINK dump",
        links,
        parse_link_details,
    )
}

/// Create the `vxlan` device `spec` (down). Fails with the kernel's error when a
/// link of that name exists, or another `vxlan` device already uses the same
/// VNI and port (`EEXIST`).
///
/// # Errors
/// [`CniError`] on invalid input, a netlink failure or a kernel rejection.
pub fn create_vxlan(spec: &VxlanSpec<'_>) -> Result<(), CniError> {
    request("create vxlan link", |seq| encode_vxlan_create(spec, seq))
}

/// Bring the link `index` up.
///
/// # Errors
/// [`CniError`] on a netlink failure or kernel rejection.
pub fn set_link_up(index: u32) -> Result<(), CniError> {
    request("set link up", |seq| encode_link_up(index, seq))
}

/// Delete the link `index`.
///
/// # Errors
/// [`CniError`] on a netlink failure or kernel rejection.
pub fn delete_link(index: u32) -> Result<(), CniError> {
    request("delete link", |seq| encode_link_delete(index, seq))
}

/// Every link of the caller's network namespace, with kind and `vxlan` details.
///
/// # Errors
/// [`CniError`] on a netlink failure.
pub fn list_links() -> Result<Vec<LinkDetails>, CniError> {
    let sock = open_route_socket()?;
    list_links_on(&sock)
}

fn list_links_on(sock: &OwnedFd) -> Result<Vec<LinkDetails>, CniError> {
    run_dump(sock, "RTM_GETLINK dump", encode_link_dump, parse_link_dump)
}

/// The link named `name`, if any.
///
/// # Errors
/// [`CniError`] on a netlink failure.
pub fn link_by_name(name: &str) -> Result<Option<LinkDetails>, CniError> {
    Ok(list_links()?.into_iter().find(|l| l.name == name))
}

#[cfg(all(test, target_endian = "little"))]
mod tests;
