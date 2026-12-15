//! Neighbour (ARP) and bridge FDB codecs and calls for overlay peers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{MacAddr, index_i32, mac, request};
use crate::error::CniError;
use crate::netlink::{
    AF_INET, NLA_TYPE_MASK, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_REPLACE, NLM_F_REQUEST,
    RouteDumpProgress, finalize_nlmsg, nla_iter, open_route_socket, parse_dump, push_nla,
    push_nlmsghdr, run_dump,
};

const RTM_NEWNEIGH: u16 = 28;
const RTM_DELNEIGH: u16 = 29;
const RTM_GETNEIGH: u16 = 30;
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
/// `AF_BRIDGE`: the address family of FDB entries.
pub const AF_BRIDGE: u8 = 7;
/// `NUD_NOARP`.
pub const NUD_NOARP: u16 = 0x40;
/// `NUD_PERMANENT`.
pub const NUD_PERMANENT: u16 = 0x80;
/// `NTF_SELF`: an FDB entry of the device itself (not of a bridge master).
pub const NTF_SELF: u8 = 0x02;

/// A neighbour or FDB entry decoded from `RTM_NEWNEIGH`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelNeigh {
    /// `ndm_family` (`AF_INET`, `AF_INET6`, or [`AF_BRIDGE`] for FDB entries).
    pub family: u8,
    /// `ndm_ifindex`.
    pub ifindex: u32,
    /// `ndm_state` (`NUD_*`).
    pub state: u16,
    /// `ndm_flags` (`NTF_*`).
    pub flags: u8,
    /// `NDA_DST`: the neighbour IP, or an FDB entry's remote (decoded by length).
    pub dst: Option<IpAddr>,
    /// `NDA_LLADDR` when it is an Ethernet address.
    pub lladdr: Option<MacAddr>,
}

/// Replace (create or update) or delete one entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NeighOp {
    /// `NLM_F_CREATE | NLM_F_REPLACE` (`ip neigh replace` / `bridge fdb replace`).
    Replace,
    /// `RTM_DELNEIGH`.
    Delete,
}

/// Encode the neighbour request `ip neigh replace <dst> lladdr <lladdr> dev
/// <ifindex> nud permanent` ([`NeighOp::Replace`]) or `ip neigh del <dst> dev
/// <ifindex>` ([`NeighOp::Delete`], which ignores `lladdr`).
///
/// # Errors
/// [`CniError`] for an index over `i32::MAX`.
pub fn encode_neigh(
    op: NeighOp,
    ifindex: u32,
    dst: Ipv4Addr,
    lladdr: MacAddr,
    seq: u32,
) -> Result<Vec<u8>, CniError> {
    let mut msg = neigh_header(op, AF_INET, ifindex, NUD_PERMANENT, 0, seq)?;
    push_nla(&mut msg, NDA_DST, &dst.octets())?;
    if op == NeighOp::Replace {
        push_nla(&mut msg, NDA_LLADDR, &lladdr)?;
    }
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

/// Encode the FDB request `bridge fdb replace <mac> dst <dst> dev <ifindex> self
/// permanent` ([`NeighOp::Replace`]) or `bridge fdb del <mac> dst <dst> dev
/// <ifindex> self` ([`NeighOp::Delete`]).
///
/// # Errors
/// [`CniError`] for an index over `i32::MAX`.
pub fn encode_fdb(
    op: NeighOp,
    ifindex: u32,
    lladdr: MacAddr,
    dst: Ipv4Addr,
    seq: u32,
) -> Result<Vec<u8>, CniError> {
    let mut msg = neigh_header(
        op,
        AF_BRIDGE,
        ifindex,
        NUD_NOARP | NUD_PERMANENT,
        NTF_SELF,
        seq,
    )?;
    push_nla(&mut msg, NDA_LLADDR, &lladdr)?;
    push_nla(&mut msg, NDA_DST, &dst.octets())?;
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

fn neigh_header(
    op: NeighOp,
    family: u8,
    ifindex: u32,
    state: u16,
    flags: u8,
    seq: u32,
) -> Result<Vec<u8>, CniError> {
    let index = index_i32("encode neighbour", ifindex)?;
    let (msg_type, nl_flags) = match op {
        NeighOp::Replace => (
            RTM_NEWNEIGH,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE | NLM_F_CREATE,
        ),
        NeighOp::Delete => (RTM_DELNEIGH, NLM_F_REQUEST | NLM_F_ACK),
    };
    let mut msg = Vec::with_capacity(48);
    push_nlmsghdr(&mut msg, msg_type, nl_flags, seq);
    push_ndmsg(&mut msg, family, index, state, flags);
    Ok(msg)
}

/// `struct ndmsg` (12 bytes).
fn push_ndmsg(msg: &mut Vec<u8>, family: u8, ifindex: i32, state: u16, flags: u8) {
    msg.push(family);
    msg.push(0);
    msg.extend_from_slice(&0u16.to_ne_bytes());
    msg.extend_from_slice(&ifindex.to_ne_bytes());
    msg.extend_from_slice(&state.to_ne_bytes());
    msg.push(flags);
    msg.push(0); // ndm_type
}

/// Encode the `RTM_GETNEIGH` dump request for `family` (`AF_INET` neighbours, or
/// [`AF_BRIDGE`] FDB entries); every device's entries come back.
///
/// # Errors
/// [`CniError`] only on an internal framing error.
pub fn encode_neigh_dump(family: u8, seq: u32) -> Result<Vec<u8>, CniError> {
    let mut msg = Vec::with_capacity(28);
    push_nlmsghdr(&mut msg, RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, seq);
    push_ndmsg(&mut msg, family, 0, 0, 0);
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

/// Decode a `struct ndmsg` + `NDA_*` body (`RTM_NEWNEIGH`). `None` when truncated.
#[must_use]
pub fn parse_ndmsg(body: &[u8]) -> Option<KernelNeigh> {
    let &[family, _, _, _, i0, i1, i2, i3, s0, s1, flags, _] = body.first_chunk::<12>()?;
    let mut neigh = KernelNeigh {
        family,
        ifindex: u32::try_from(i32::from_ne_bytes([i0, i1, i2, i3])).unwrap_or(0),
        state: u16::from_ne_bytes([s0, s1]),
        flags,
        dst: None,
        lladdr: None,
    };
    for (kind, payload) in nla_iter(body.get(12..).unwrap_or(&[])) {
        match kind & NLA_TYPE_MASK {
            NDA_DST => neigh.dst = ip_by_len(payload),
            NDA_LLADDR => neigh.lladdr = mac(payload),
            _ => {}
        }
    }
    Some(neigh)
}

fn ip_by_len(payload: &[u8]) -> Option<IpAddr> {
    if let Ok(v4) = <[u8; 4]>::try_from(payload) {
        return Some(IpAddr::V4(Ipv4Addr::from(v4)));
    }
    <[u8; 16]>::try_from(payload)
        .ok()
        .map(|v6| IpAddr::V6(Ipv6Addr::from(v6)))
}

/// Decode one datagram of the `RTM_GETNEIGH` dump `seq` into `neighs`.
///
/// # Errors
/// [`CniError`] for a malformed datagram or a kernel error.
pub fn parse_neigh_dump(
    buf: &[u8],
    seq: u32,
    neighs: &mut Vec<KernelNeigh>,
) -> Result<RouteDumpProgress, CniError> {
    parse_dump(
        buf,
        seq,
        RTM_NEWNEIGH,
        "RTM_GETNEIGH dump",
        neighs,
        parse_ndmsg,
    )
}

/// Every neighbour of `family` (`AF_INET` = 2) or, with `family =`
/// [`AF_BRIDGE`], every FDB entry of the namespace, across all devices.
///
/// # Errors
/// [`CniError`] on a netlink failure.
pub fn list_neighs(family: u8) -> Result<Vec<KernelNeigh>, CniError> {
    let sock = open_route_socket()?;
    run_dump(
        &sock,
        "RTM_GETNEIGH dump",
        |seq| encode_neigh_dump(family, seq),
        parse_neigh_dump,
    )
}

/// Replace or delete the permanent `AF_INET` neighbour `dst` on `ifindex`.
///
/// # Errors
/// [`CniError`] on a netlink failure or kernel rejection.
pub fn apply_neigh(
    op: NeighOp,
    ifindex: u32,
    dst: Ipv4Addr,
    lladdr: MacAddr,
) -> Result<(), CniError> {
    request("apply neighbour", |seq| {
        encode_neigh(op, ifindex, dst, lladdr, seq)
    })
}

/// Replace or delete the permanent `self` FDB entry `lladdr -> dst` on `ifindex`.
///
/// # Errors
/// [`CniError`] on a netlink failure or kernel rejection.
pub fn apply_fdb(
    op: NeighOp,
    ifindex: u32,
    lladdr: MacAddr,
    dst: Ipv4Addr,
) -> Result<(), CniError> {
    request("apply fdb entry", |seq| {
        encode_fdb(op, ifindex, lladdr, dst, seq)
    })
}

#[cfg(all(test, target_endian = "little"))]
mod tests;
