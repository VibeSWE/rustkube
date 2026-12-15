//! On-link route, table-route and source policy-rule codecs and calls.

use std::net::Ipv4Addr;

use super::{NLM_F_EXCL, invalid, request};
use crate::error::CniError;
use crate::netlink::{
    AF_INET, NLA_TYPE_MASK, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_REPLACE, NLM_F_REQUEST,
    RT_SCOPE_NOWHERE, RT_SCOPE_UNIVERSE, RTA_DST, RTA_GATEWAY, RTA_OIF, RTA_PREFSRC, RTM_DELROUTE,
    RTM_NEWROUTE, RTN_UNICAST, RouteDumpProgress, finalize_nlmsg, nla_iter, open_route_socket,
    parse_dump, push_nla, push_nlmsghdr, run_dump,
};

const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;
const FRA_SRC: u16 = 2;
const FRA_PRIORITY: u16 = 6;
const FRA_TABLE: u16 = 15;
const FRA_PROTOCOL: u16 = 21;
/// `FR_ACT_TO_TBL`: a rule that looks a table up.
pub const FR_ACT_TO_TBL: u8 = 1;
/// The main routing table (`rtm_table`).
pub const TABLE_MAIN: u8 = 254;
/// `RTNH_F_ONLINK`: the gateway is on-link on the output device.
pub const RTNH_F_ONLINK: u32 = 4;

/// The route `dst/dst_len via gateway dev oif onlink [src prefsrc]` in the main
/// table ([`encode_ipv4_onlink_route`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OnlinkRoute {
    /// Destination network.
    pub dst: Ipv4Addr,
    /// Destination prefix length (at most 32).
    pub dst_len: u8,
    /// Gateway, on-link on `oif` (never needs to exist as an address).
    pub gateway: Ipv4Addr,
    /// Output interface index.
    pub oif: u32,
    /// Preferred source for host-originated traffic (`RTA_PREFSRC`).
    pub prefsrc: Option<Ipv4Addr>,
    /// Routing table (`rtm_table`, 1..=255; [`TABLE_MAIN`] for the main table).
    pub table: u8,
}

/// An IPv4 source policy rule `from <src>/<src_len> lookup <table> pref
/// <priority>` (`ip rule`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SrcRule {
    /// `FRA_PRIORITY` (`pref`).
    pub priority: u32,
    /// Source network.
    pub src: Ipv4Addr,
    /// Source prefix length (1..=32).
    pub src_len: u8,
    /// Table looked up (1..=255).
    pub table: u8,
}

/// Add or delete a [`SrcRule`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleOp {
    /// `ip rule add` (`NLM_F_CREATE | NLM_F_EXCL`).
    Add,
    /// `ip rule del`.
    Delete,
}

/// One IPv4 policy rule from an `RTM_GETRULE` dump.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KernelRule {
    /// Address family.
    pub family: u8,
    /// Source prefix length.
    pub src_len: u8,
    /// Destination prefix length.
    pub dst_len: u8,
    /// `FR_ACT_*`.
    pub action: u8,
    /// Table (`FRA_TABLE` when present, else the header byte).
    pub table: u32,
    /// `FRA_SRC`.
    pub src: Option<Ipv4Addr>,
    /// `FRA_PRIORITY`.
    pub priority: Option<u32>,
    /// `FRA_PROTOCOL` (kernel >= 4.17).
    pub protocol: Option<u8>,
}

/// Encode `ip route replace <dst>/<len> via <gateway> dev <oif> onlink [src
/// <prefsrc>] [table <table>] proto <protocol>` (`RTM_NEWROUTE`, `NLM_F_CREATE |
/// NLM_F_REPLACE`, `rtm_flags = RTNH_F_ONLINK`).
///
/// # Errors
/// [`CniError`] for a prefix length over 32 or table 0.
pub fn encode_ipv4_onlink_route(
    route: &OnlinkRoute,
    protocol: u8,
    seq: u32,
) -> Result<Vec<u8>, CniError> {
    if route.dst_len > 32 || route.table == 0 {
        return Err(invalid(
            "encode IPv4 onlink route",
            format!("prefix length {} / table {}", route.dst_len, route.table),
        ));
    }
    let mut msg = Vec::with_capacity(64);
    push_nlmsghdr(
        &mut msg,
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE | NLM_F_CREATE,
        seq,
    );
    msg.push(AF_INET);
    msg.push(route.dst_len);
    msg.push(0); // src_len
    msg.push(0); // tos
    msg.push(route.table);
    msg.push(protocol);
    msg.push(RT_SCOPE_UNIVERSE);
    msg.push(RTN_UNICAST);
    msg.extend_from_slice(&RTNH_F_ONLINK.to_ne_bytes());
    push_nla(&mut msg, RTA_DST, &route.dst.octets())?;
    push_nla(&mut msg, RTA_GATEWAY, &route.gateway.octets())?;
    if let Some(src) = route.prefsrc {
        push_nla(&mut msg, RTA_PREFSRC, &src.octets())?;
    }
    push_nla(&mut msg, RTA_OIF, &route.oif.to_ne_bytes())?;
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

/// Encode `ip route del <dst>/<len> table <table> proto <protocol>`
/// (`RTM_DELROUTE`): any scope and type, but only a route tagged `protocol`, so a
/// route someone else installed is never touched (the kernel answers `ESRCH`).
///
/// # Errors
/// [`CniError`] for a prefix length over 32 or table 0.
pub fn encode_ipv4_route_delete(
    table: u8,
    dst: Ipv4Addr,
    dst_len: u8,
    protocol: u8,
    seq: u32,
) -> Result<Vec<u8>, CniError> {
    if dst_len > 32 || table == 0 {
        return Err(invalid(
            "encode IPv4 route delete",
            format!("prefix length {dst_len} / table {table}"),
        ));
    }
    let mut msg = Vec::with_capacity(36);
    push_nlmsghdr(&mut msg, RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, seq);
    msg.push(AF_INET);
    msg.push(dst_len);
    msg.push(0); // src_len
    msg.push(0); // tos
    msg.push(table);
    msg.push(protocol);
    msg.push(RT_SCOPE_NOWHERE);
    msg.push(0); // RTN_UNSPEC
    msg.extend_from_slice(&0u32.to_ne_bytes());
    push_nla(&mut msg, RTA_DST, &dst.octets())?;
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

/// Encode `ip rule add|del from <src>/<len> lookup <table> pref <priority>
/// protocol <protocol>` (`RTM_NEWRULE` with `NLM_F_CREATE | NLM_F_EXCL`, or
/// `RTM_DELRULE`).
///
/// # Errors
/// [`CniError`] for a source prefix of 0 or over 32, or table 0.
pub fn encode_src_rule(
    op: RuleOp,
    rule: &SrcRule,
    protocol: u8,
    seq: u32,
) -> Result<Vec<u8>, CniError> {
    if rule.src_len == 0 || rule.src_len > 32 || rule.table == 0 {
        return Err(invalid(
            "encode IPv4 rule",
            format!("source prefix {} / table {}", rule.src_len, rule.table),
        ));
    }
    let (msg_type, flags, action) = match op {
        RuleOp::Add => (
            RTM_NEWRULE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE,
            FR_ACT_TO_TBL,
        ),
        RuleOp::Delete => (RTM_DELRULE, NLM_F_REQUEST | NLM_F_ACK, 0),
    };
    let mut msg = Vec::with_capacity(52);
    push_nlmsghdr(&mut msg, msg_type, flags, seq);
    // struct fib_rule_hdr
    msg.push(AF_INET);
    msg.push(0); // dst_len
    msg.push(rule.src_len);
    msg.push(0); // tos
    msg.push(rule.table);
    msg.push(0); // res1
    msg.push(0); // res2
    msg.push(action);
    msg.extend_from_slice(&0u32.to_ne_bytes());
    push_nla(&mut msg, FRA_SRC, &rule.src.octets())?;
    push_nla(&mut msg, FRA_PRIORITY, &rule.priority.to_ne_bytes())?;
    push_nla(&mut msg, FRA_PROTOCOL, &[protocol])?;
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

/// Encode the IPv4 `RTM_GETRULE` dump request (`ip -4 rule show`).
///
/// # Errors
/// [`CniError`] only on an internal framing error.
pub fn encode_rule_dump(seq: u32) -> Result<Vec<u8>, CniError> {
    let mut msg = Vec::with_capacity(28);
    push_nlmsghdr(&mut msg, RTM_GETRULE, NLM_F_REQUEST | NLM_F_DUMP, seq);
    msg.push(AF_INET);
    msg.extend_from_slice(&[0; 11]);
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

/// Decode a `struct fib_rule_hdr` + `FRA_*` body (`RTM_NEWRULE`). `None` when
/// truncated.
#[must_use]
pub fn parse_fib_rule(body: &[u8]) -> Option<KernelRule> {
    if body.len() < 12 {
        return None;
    }
    let &[family, dst_len, src_len, _tos, table, _, _, action] = body.first_chunk::<8>()?;
    let mut rule = KernelRule {
        family,
        src_len,
        dst_len,
        action,
        table: u32::from(table),
        ..KernelRule::default()
    };
    for (kind, payload) in nla_iter(body.get(12..).unwrap_or(&[])) {
        match kind & NLA_TYPE_MASK {
            FRA_SRC => {
                rule.src = <[u8; 4]>::try_from(payload).ok().map(Ipv4Addr::from);
            }
            FRA_PRIORITY => rule.priority = u32_ne(payload),
            FRA_TABLE => {
                if let Some(t) = u32_ne(payload) {
                    rule.table = t;
                }
            }
            FRA_PROTOCOL => rule.protocol = payload.first().copied(),
            _ => {}
        }
    }
    Some(rule)
}

fn u32_ne(payload: &[u8]) -> Option<u32> {
    <[u8; 4]>::try_from(payload).ok().map(u32::from_ne_bytes)
}

/// Decode one datagram of the `RTM_GETRULE` dump `seq` into `rules`.
///
/// # Errors
/// [`CniError`] for a malformed datagram or a kernel error.
pub fn parse_rule_dump(
    buf: &[u8],
    seq: u32,
    rules: &mut Vec<KernelRule>,
) -> Result<RouteDumpProgress, CniError> {
    parse_dump(
        buf,
        seq,
        RTM_NEWRULE,
        "RTM_GETRULE dump",
        rules,
        parse_fib_rule,
    )
}

/// Install or replace the main-table onlink route `route` tagged `protocol`.
///
/// # Errors
/// [`CniError`] on invalid input, a netlink failure or kernel rejection.
pub fn replace_ipv4_onlink_route(route: &OnlinkRoute, protocol: u8) -> Result<(), CniError> {
    request("replace owned IPv4 onlink route", |seq| {
        encode_ipv4_onlink_route(route, protocol, seq)
    })
}

/// Delete the IPv4 route `dst/dst_len` from `table` only if it carries
/// `protocol` ([`encode_ipv4_route_delete`]).
///
/// # Errors
/// [`CniError`] on invalid input, a netlink failure or kernel rejection (`ESRCH`:
/// no such owned route).
pub fn delete_ipv4_route(
    table: u8,
    dst: Ipv4Addr,
    dst_len: u8,
    protocol: u8,
) -> Result<(), CniError> {
    request("delete owned IPv4 route", |seq| {
        encode_ipv4_route_delete(table, dst, dst_len, protocol, seq)
    })
}

/// Every IPv4 policy rule of the caller's network namespace.
///
/// # Errors
/// [`CniError`] on a netlink failure.
pub fn list_ipv4_rules() -> Result<Vec<KernelRule>, CniError> {
    let sock = open_route_socket()?;
    run_dump(&sock, "RTM_GETRULE dump", encode_rule_dump, parse_rule_dump)
}

/// Add or delete the source rule `rule` tagged `protocol`.
///
/// # Errors
/// [`CniError`] on invalid input, a netlink failure or kernel rejection
/// (`EEXIST` on a duplicate add, `ENOENT` on a missing delete).
pub fn apply_src_rule(op: RuleOp, rule: &SrcRule, protocol: u8) -> Result<(), CniError> {
    request("apply IPv4 source rule", |seq| {
        encode_src_rule(op, rule, protocol, seq)
    })
}

#[cfg(all(test, target_endian = "little"))]
mod tests;
