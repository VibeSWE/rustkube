//! Minimal, zero-`unsafe`, pure-Rust `NETLINK_ROUTE` client built directly on
//! `rustix::net` (no `rtnetlink` bloat, no `ip` subprocesses).
//!
//! Provides only the kernel operations `rk-cni` needs:
//! 1. Bringing loopback (`lo`) UP inside a newly created sandbox netns.
//! 2. Listing IPv4/IPv6 routes in the current netns (including `RTA_METRICS`/`RTAX_MTU`).
//! 3. Replacing routed/default kernel routes in place with `RTAX_MTU = max_mtu`
//!    (ADR-023: per-route `RTAX_MTU=1280` keeping pod `veth` 1500 + GSO/GRO).

#![deny(clippy::indexing_slicing)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, Ordering};

use rustix::fd::OwnedFd;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

use crate::error::CniError;

// Netlink message header & types (uapi/linux/netlink.h).
const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_MULTI: u16 = 0x0002;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_DUMP_INTR: u16 = 0x0010;
const NLM_F_ROOT: u16 = 0x0100;
const NLM_F_MATCH: u16 = 0x0200;
const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
const NLM_F_REPLACE: u16 = 0x0100;
const NLM_F_CREATE: u16 = 0x0400;

// Standard Linux errno for missing network device (identical across Linux architectures).
const ENODEV: i32 = 19;
const MAX_DUMP_RETRIES: usize = 3;

// rtnetlink message types (uapi/linux/rtnetlink.h).
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;

// Address families.
const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

// Interface flags & attributes.
const IFF_UP: u32 = 1 << 0;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;

// Routing constants.
const RTN_UNICAST: u8 = 1;
const RT_TABLE_MAIN: u8 = 254;
const RT_TABLE_UNSPEC: u8 = 0;

// Route attribute types (uapi/linux/rtnetlink.h).
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_METRICS: u16 = 8;
const RTA_TABLE: u16 = 15;
const NLA_F_NESTED: u16 = 1 << 15;
const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | (1 << 14));

// Route metric sub-attribute (uapi/linux/rtnetlink.h).
const RTAX_MTU: u16 = 2;

static NEXT_SEQ: AtomicU32 = AtomicU32::new(1);

fn next_seq() -> u32 {
    NEXT_SEQ.fetch_add(1, Ordering::Relaxed)
}

const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

/// Summary of a kernel network link decoded from `RTM_NEWLINK`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelLinkInfo {
    /// Interface index (`ifi_index`).
    pub index: u32,
    /// Kernel interface flags (`ifi_flags`, bit 0 is `IFF_UP`).
    pub flags: u32,
    /// Interface MTU (`IFLA_MTU`), if reported by the kernel.
    pub mtu: Option<u32>,
}

impl KernelLinkInfo {
    /// Returns `true` when `IFF_UP` is set on this interface.
    #[inline]
    pub const fn is_up(&self) -> bool {
        (self.flags & IFF_UP) != 0
    }
}

/// Query `RTM_GETLINK` for `ifname` in the caller's current network namespace.
pub(crate) fn get_link_info(ifname: &str) -> Result<Option<KernelLinkInfo>, CniError> {
    let sock = open_route_socket()?;
    get_link_info_on(&sock, ifname)
}

/// Summary of a kernel route decoded from `RTM_NEWROUTE`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelRoute {
    /// Address family (`AF_INET` = 2, `AF_INET6` = 10).
    pub family: u8,
    /// Destination prefix length in bits (`0` for default route).
    pub dst_len: u8,
    /// Source prefix length.
    pub src_len: u8,
    /// TOS / DSCP byte.
    pub tos: u8,
    /// Routing table ID (254 = main).
    pub table: u32,
    /// Routing protocol (`RTPROT_*`).
    pub protocol: u8,
    /// Route scope (`RT_SCOPE_*`).
    pub scope: u8,
    /// Route type (`RTN_UNICAST` = 1, etc.).
    pub route_type: u8,
    /// Route flags (`RTM_F_*`).
    pub flags: u32,
    /// Optional destination IP (`RTA_DST`).
    pub dst: Option<IpAddr>,
    /// Optional next-hop gateway (`RTA_GATEWAY`).
    pub gateway: Option<IpAddr>,
    /// Optional output interface index (`RTA_OIF`).
    pub oif: Option<u32>,
    /// Optional preferred source IP (`RTA_PREFSRC`).
    pub prefsrc: Option<IpAddr>,
    /// Optional route metric/priority (`RTA_PRIORITY`).
    pub priority: Option<u32>,
    /// Optional per-route MTU (`RTA_METRICS` -> `RTAX_MTU`).
    pub mtu: Option<u32>,
    /// All decoded top-level attributes `(rta_type_raw, payload)` so we preserve
    /// unknown kernel attributes verbatim when replacing a route.
    raw_attrs: Vec<(u16, Vec<u8>)>,
}

fn open_route_socket() -> Result<OwnedFd, CniError> {
    let sock = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None, // Protocol 0 = NETLINK_ROUTE
    )
    .map_err(|e| CniError::netlink("open NETLINK_ROUTE socket", e.to_string()))?;

    let addr = SocketAddrNetlink::new(0, 0);
    rustix::net::bind(&sock, &addr)
        .map_err(|e| CniError::netlink("bind NETLINK_ROUTE socket", e.to_string()))?;
    Ok(sock)
}

fn push_nlmsghdr(buf: &mut Vec<u8>, msg_type: u16, flags: u16, seq: u32) {
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len patched later
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid = 0 (kernel)
}

fn read_u16_ne(buf: &[u8], offset: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_ne_bytes(bytes))
}

fn read_u32_ne(buf: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_ne_bytes(bytes))
}

fn read_i32_ne(buf: &[u8], offset: usize) -> Option<i32> {
    let bytes: [u8; 4] = buf.get(offset..offset + 4)?.try_into().ok()?;
    Some(i32::from_ne_bytes(bytes))
}

struct NlMsgHeader {
    len: usize,
    msg_type: u16,
    flags: u16,
    seq: u32,
}

fn parse_nlmsghdr(buf: &[u8], offset: usize) -> Option<NlMsgHeader> {
    Some(NlMsgHeader {
        len: read_u32_ne(buf, offset)? as usize,
        msg_type: read_u16_ne(buf, offset + 4)?,
        flags: read_u16_ne(buf, offset + 6)?,
        seq: read_u32_ne(buf, offset + 8)?,
    })
}

fn finalize_nlmsg(buf: &mut [u8]) -> Result<(), CniError> {
    let len = u32::try_from(buf.len()).map_err(|_| {
        CniError::netlink(
            "encode netlink header",
            format!("netlink message length {} exceeds u32::MAX", buf.len()),
        )
    })?;
    let Some(hdr_len) = buf.get_mut(0..4) else {
        return Err(CniError::netlink(
            "encode netlink header",
            "netlink message shorter than 4 bytes",
        ));
    };
    hdr_len.copy_from_slice(&len.to_ne_bytes());
    Ok(())
}

fn push_nla(buf: &mut Vec<u8>, nla_type: u16, payload: &[u8]) -> Result<(), CniError> {
    let total_len = payload
        .len()
        .checked_add(4)
        .ok_or_else(|| CniError::netlink("encode NLA", "attribute length overflow"))?;
    let nla_len = u16::try_from(total_len).map_err(|_| {
        CniError::netlink(
            "encode NLA",
            format!("attribute length {total_len} exceeds u16::MAX"),
        )
    })?;
    buf.extend_from_slice(&nla_len.to_ne_bytes());
    buf.extend_from_slice(&nla_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = align4(payload.len()) - payload.len();
    for _ in 0..pad {
        buf.push(0);
    }
    Ok(())
}

fn send_and_expect_ack(
    sock: &OwnedFd,
    msg: &[u8],
    expected_seq: u32,
    ctx: &str,
) -> Result<(), CniError> {
    rustix::net::send(sock, msg, SendFlags::empty())
        .map_err(|e| CniError::netlink(ctx, format!("send failed: {e}")))?;

    let mut recv_buf = vec![0u8; 8192];
    loop {
        let (n, _) = rustix::net::recv(sock, &mut recv_buf, RecvFlags::empty())
            .map_err(|e| CniError::netlink(ctx, format!("recv failed: {e}")))?;
        let mut offset = 0;
        while offset + NLMSG_HDRLEN <= n {
            let Some(hdr) = parse_nlmsghdr(&recv_buf, offset) else {
                return Err(CniError::netlink(ctx, "truncated netlink header"));
            };
            if hdr.len < NLMSG_HDRLEN || offset + hdr.len > n {
                return Err(CniError::netlink(ctx, "malformed netlink message length"));
            }
            if hdr.seq == expected_seq && hdr.msg_type == NLMSG_ERROR {
                if hdr.len < NLMSG_HDRLEN + 4 {
                    return Err(CniError::netlink(ctx, "truncated NLMSG_ERROR"));
                }
                let Some(errno) = read_i32_ne(&recv_buf, offset + NLMSG_HDRLEN) else {
                    return Err(CniError::netlink(ctx, "truncated NLMSG_ERROR"));
                };
                if errno == 0 {
                    return Ok(());
                }
                let os_err = std::io::Error::from_raw_os_error(-errno);
                return Err(CniError::netlink(
                    ctx,
                    format!("kernel rejected request: {os_err}"),
                ));
            }
            offset += align4(hdr.len);
        }
    }
}

/// Look up the interface index of `lo` and bring it `IFF_UP` inside the caller's
/// current network namespace (zero `ip` subprocesses).
pub(crate) fn set_loopback_up() -> Result<(), CniError> {
    let sock = open_route_socket()?;
    let lo_index = get_link_info_on(&sock, "lo")?.map_or(1, |info| info.index);

    let seq = next_seq();
    let mut msg = Vec::with_capacity(64);
    push_nlmsghdr(&mut msg, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    // struct ifinfomsg (16 bytes):
    //   u8 ifi_family, u8 __ifi_pad, u16 ifi_type, i32 ifi_index, u32 ifi_flags, u32 ifi_change
    msg.push(AF_UNSPEC);
    msg.push(0);
    msg.extend_from_slice(&0u16.to_ne_bytes());
    msg.extend_from_slice(&(lo_index as i32).to_ne_bytes());
    msg.extend_from_slice(&IFF_UP.to_ne_bytes());
    msg.extend_from_slice(&IFF_UP.to_ne_bytes());
    finalize_nlmsg(&mut msg)?;

    send_and_expect_ack(&sock, &msg, seq, "bring lo interface UP")
}

fn classify_getlink_error(
    ifname: &str,
    nl_payload: &[u8],
) -> Result<Option<KernelLinkInfo>, CniError> {
    let Some(errno) = read_i32_ne(nl_payload, 0) else {
        return Err(CniError::netlink(
            format!("RTM_GETLINK {ifname}"),
            "truncated NLMSG_ERROR",
        ));
    };
    if errno == -ENODEV || errno == 0 {
        return Ok(None);
    }
    let os_err = std::io::Error::from_raw_os_error(-errno);
    Err(CniError::netlink(
        format!("RTM_GETLINK {ifname}"),
        format!("kernel error: {os_err}"),
    ))
}

fn decode_nlmsg_done_error(nl_payload: &[u8]) -> Result<(), CniError> {
    if let Some(code) = read_i32_ne(nl_payload, 0) {
        if code < 0 {
            let os_err = std::io::Error::from_raw_os_error(-code);
            return Err(CniError::netlink(
                "RTM_GETROUTE dump",
                format!("NLMSG_DONE reported kernel error: {os_err}"),
            ));
        }
    }
    Ok(())
}

fn get_link_info_on(sock: &OwnedFd, ifname: &str) -> Result<Option<KernelLinkInfo>, CniError> {
    let seq = next_seq();
    let mut msg = Vec::with_capacity(64);
    push_nlmsghdr(&mut msg, RTM_GETLINK, NLM_F_REQUEST, seq);
    // struct ifinfomsg (16 zero bytes)
    msg.extend_from_slice(&[0u8; 16]);
    let mut name_nul = Vec::with_capacity(ifname.len() + 1);
    name_nul.extend_from_slice(ifname.as_bytes());
    name_nul.push(0);
    push_nla(&mut msg, IFLA_IFNAME, &name_nul)?;
    finalize_nlmsg(&mut msg)?;

    rustix::net::send(sock, &msg, SendFlags::empty()).map_err(|e| {
        CniError::netlink(format!("RTM_GETLINK {ifname}"), format!("send failed: {e}"))
    })?;

    let mut recv_buf = vec![0u8; 8192];
    loop {
        let (n, _) = rustix::net::recv(sock, &mut recv_buf, RecvFlags::empty()).map_err(|e| {
            CniError::netlink(format!("RTM_GETLINK {ifname}"), format!("recv failed: {e}"))
        })?;
        if n == 0 {
            return Err(CniError::netlink(
                format!("RTM_GETLINK {ifname}"),
                "unexpected EOF on netlink socket",
            ));
        }

        let mut offset = 0;
        while offset + NLMSG_HDRLEN <= n {
            let Some(hdr) = parse_nlmsghdr(&recv_buf, offset) else {
                return Err(CniError::netlink(
                    format!("RTM_GETLINK {ifname}"),
                    "truncated netlink header",
                ));
            };
            if hdr.len < NLMSG_HDRLEN || offset + hdr.len > n {
                return Err(CniError::netlink(
                    format!("RTM_GETLINK {ifname}"),
                    "malformed netlink message length",
                ));
            }
            if hdr.seq == seq {
                let Some(payload) = recv_buf.get(offset + NLMSG_HDRLEN..offset + hdr.len) else {
                    return Err(CniError::netlink(
                        format!("RTM_GETLINK {ifname}"),
                        "malformed netlink payload bounds",
                    ));
                };
                if hdr.msg_type == RTM_NEWLINK && payload.len() >= 16 {
                    let (Some(ifi_index), Some(ifi_flags)) =
                        (read_i32_ne(payload, 4), read_u32_ne(payload, 8))
                    else {
                        return Err(CniError::netlink(
                            format!("RTM_GETLINK {ifname}"),
                            "truncated ifinfomsg header",
                        ));
                    };
                    let mut mtu = None;
                    let mut pos = 16;
                    while pos + 4 <= payload.len() {
                        let (Some(rta_len_u16), Some(rta_type_raw)) =
                            (read_u16_ne(payload, pos), read_u16_ne(payload, pos + 2))
                        else {
                            break;
                        };
                        let rta_len = usize::from(rta_len_u16);
                        let rta_type = rta_type_raw & NLA_TYPE_MASK;
                        if rta_len < 4 || pos + rta_len > payload.len() {
                            break;
                        }
                        if rta_type == IFLA_MTU && rta_len >= 8 {
                            mtu = read_u32_ne(payload, pos + 4);
                        }
                        pos += align4(rta_len);
                    }
                    if ifi_index > 0 {
                        return Ok(Some(KernelLinkInfo {
                            index: ifi_index as u32,
                            flags: ifi_flags,
                            mtu,
                        }));
                    }
                    return Ok(None);
                } else if hdr.msg_type == NLMSG_ERROR {
                    return classify_getlink_error(ifname, payload);
                }
            }
            offset += align4(hdr.len);
        }
    }
}

/// List all IPv4 and IPv6 kernel routes in the caller's current network namespace.
pub(crate) fn list_routes() -> Result<Vec<KernelRoute>, CniError> {
    let sock = open_route_socket()?;
    list_routes_on(&sock)
}

fn list_routes_on(sock: &OwnedFd) -> Result<Vec<KernelRoute>, CniError> {
    for _attempt in 0..MAX_DUMP_RETRIES {
        let seq = next_seq();
        let mut msg = Vec::with_capacity(32);
        push_nlmsghdr(&mut msg, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq);
        // struct rtmsg (12 bytes), all zeros -> AF_UNSPEC (both IPv4 & IPv6).
        msg.extend_from_slice(&[0u8; 12]);
        finalize_nlmsg(&mut msg)?;

        rustix::net::send(sock, &msg, SendFlags::empty())
            .map_err(|e| CniError::netlink("RTM_GETROUTE dump", format!("send failed: {e}")))?;

        let mut routes = Vec::new();
        let mut recv_buf = vec![0u8; 32768];
        let mut dump_interrupted = false;

        loop {
            let (n, _) = rustix::net::recv(sock, &mut recv_buf, RecvFlags::empty())
                .map_err(|e| CniError::netlink("RTM_GETROUTE dump", format!("recv failed: {e}")))?;
            if n == 0 {
                return Err(CniError::netlink(
                    "RTM_GETROUTE dump",
                    "unexpected EOF during route dump",
                ));
            }
            let mut offset = 0;
            let mut done = false;
            while offset + NLMSG_HDRLEN <= n {
                let Some(hdr) = parse_nlmsghdr(&recv_buf, offset) else {
                    return Err(CniError::netlink(
                        "RTM_GETROUTE dump",
                        "truncated netlink header",
                    ));
                };
                if hdr.len < NLMSG_HDRLEN || offset + hdr.len > n {
                    return Err(CniError::netlink(
                        "RTM_GETROUTE dump",
                        "malformed netlink message",
                    ));
                }
                if hdr.seq == seq {
                    if (hdr.flags & NLM_F_DUMP_INTR) != 0 {
                        dump_interrupted = true;
                    }
                    let Some(payload) = recv_buf.get(offset + NLMSG_HDRLEN..offset + hdr.len)
                    else {
                        return Err(CniError::netlink(
                            "RTM_GETROUTE dump",
                            "malformed netlink payload bounds",
                        ));
                    };
                    match hdr.msg_type {
                        NLMSG_DONE => {
                            decode_nlmsg_done_error(payload)?;
                            done = true;
                            break;
                        }
                        NLMSG_ERROR => {
                            let Some(errno) = read_i32_ne(payload, 0) else {
                                return Err(CniError::netlink(
                                    "RTM_GETROUTE dump",
                                    "truncated NLMSG_ERROR",
                                ));
                            };
                            if errno != 0 {
                                let os_err = std::io::Error::from_raw_os_error(-errno);
                                return Err(CniError::netlink(
                                    "RTM_GETROUTE dump",
                                    format!("kernel error: {os_err}"),
                                ));
                            }
                            done = true;
                            break;
                        }
                        RTM_NEWROUTE => {
                            if let Some(route) = parse_rtmsg(payload) {
                                routes.push(route);
                            }
                            if (hdr.flags & NLM_F_MULTI) == 0 {
                                done = true;
                            }
                        }
                        _ => {}
                    }
                }
                offset += align4(hdr.len);
            }
            if done {
                break;
            }
        }

        if !dump_interrupted {
            return Ok(routes);
        }
    }

    Err(CniError::netlink(
        "RTM_GETROUTE dump",
        "kernel reported NLM_F_DUMP_INTR (inconsistent dump after retries)",
    ))
}

fn parse_rtmsg(body: &[u8]) -> Option<KernelRoute> {
    let &[
        family,
        dst_len,
        src_len,
        tos,
        table_byte,
        protocol,
        scope,
        route_type,
        f0,
        f1,
        f2,
        f3,
    ] = body.first_chunk::<12>()?;
    if family != AF_INET && family != AF_INET6 {
        return None;
    }
    let mut table = u32::from(table_byte);
    let flags = u32::from_ne_bytes([f0, f1, f2, f3]);

    let mut dst = None;
    let mut gateway = None;
    let mut oif = None;
    let mut prefsrc = None;
    let mut priority = None;
    let mut mtu = None;
    let mut raw_attrs = Vec::new();

    let mut pos = 12;
    while pos + 4 <= body.len() {
        let rta_len = usize::from(read_u16_ne(body, pos)?);
        let rta_type_raw = read_u16_ne(body, pos + 2)?;
        if rta_len < 4 || pos + rta_len > body.len() {
            break;
        }
        let payload = body.get(pos + 4..pos + rta_len)?;
        let rta_type = rta_type_raw & NLA_TYPE_MASK;
        raw_attrs.push((rta_type_raw, payload.to_vec()));

        match rta_type {
            RTA_DST => dst = decode_ip(family, payload),
            RTA_GATEWAY => gateway = decode_ip(family, payload),
            RTA_PREFSRC => prefsrc = decode_ip(family, payload),
            RTA_OIF if payload.len() == 4 => {
                oif = Some(u32::from_ne_bytes(payload.try_into().ok()?));
            }
            RTA_PRIORITY if payload.len() == 4 => {
                priority = Some(u32::from_ne_bytes(payload.try_into().ok()?));
            }
            RTA_TABLE if payload.len() == 4 => {
                table = u32::from_ne_bytes(payload.try_into().ok()?);
            }
            RTA_METRICS => {
                mtu = decode_rtax_mtu(payload);
            }
            _ => {}
        }

        pos += align4(rta_len);
    }

    Some(KernelRoute {
        family,
        dst_len,
        src_len,
        tos,
        table,
        protocol,
        scope,
        route_type,
        flags,
        dst,
        gateway,
        oif,
        prefsrc,
        priority,
        mtu,
        raw_attrs,
    })
}

fn decode_ip(family: u8, bytes: &[u8]) -> Option<IpAddr> {
    match family {
        AF_INET if bytes.len() == 4 => {
            let octets: [u8; 4] = bytes.try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        AF_INET6 if bytes.len() == 16 => {
            let octets: [u8; 16] = bytes.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

fn decode_rtax_mtu(metrics_payload: &[u8]) -> Option<u32> {
    let mut pos = 0;
    while pos + 4 <= metrics_payload.len() {
        let len = usize::from(read_u16_ne(metrics_payload, pos)?);
        let kind = read_u16_ne(metrics_payload, pos + 2)? & NLA_TYPE_MASK;
        if len < 4 || pos + len > metrics_payload.len() {
            break;
        }
        if kind == RTAX_MTU && len >= 8 {
            return read_u32_ne(metrics_payload, pos + 4);
        }
        pos += align4(len);
    }
    None
}

fn rebuild_metrics_with_mtu(existing: Option<&[u8]>, max_mtu: u32) -> Result<Vec<u8>, CniError> {
    let mut out = Vec::new();
    let mut replaced = false;
    if let Some(buf) = existing {
        let mut pos = 0;
        while pos + 4 <= buf.len() {
            let (Some(len_u16), Some(kind_raw)) =
                (read_u16_ne(buf, pos), read_u16_ne(buf, pos + 2))
            else {
                break;
            };
            let len = usize::from(len_u16);
            if len < 4 || pos + len > buf.len() {
                break;
            }
            let kind = kind_raw & NLA_TYPE_MASK;
            if kind == RTAX_MTU {
                push_nla(&mut out, RTAX_MTU, &max_mtu.to_ne_bytes())?;
                replaced = true;
            } else if let Some(attr_payload) = buf.get(pos + 4..pos + len) {
                push_nla(&mut out, kind_raw, attr_payload)?;
            }
            pos += align4(len);
        }
    }
    if !replaced {
        push_nla(&mut out, RTAX_MTU, &max_mtu.to_ne_bytes())?;
    }
    Ok(out)
}

/// Clamp per-route `RTAX_MTU` to `max_mtu` on all routed/default unicast main-table
/// routes in the caller's current network namespace (ADR-023).
///
/// Leaving pod `veth` device MTU at 1500 preserves intra-node GSO/GRO while
/// ensuring all routed / cross-node traffic over `tailscale0` honors `RTAX_MTU=1280`.
/// Returns the number of routes updated.
pub(crate) fn clamp_routed_mtu(max_mtu: u32) -> Result<usize, CniError> {
    let sock = open_route_socket()?;
    let routes = list_routes_on(&sock)?;
    let mut updated = 0usize;

    for route in routes {
        // Clamp unicast routes in main table that leave the pod via a gateway or default route.
        if route.route_type != RTN_UNICAST || route.table != u32::from(RT_TABLE_MAIN) {
            continue;
        }
        let is_routed = route.dst_len == 0 || route.gateway.is_some();
        if !is_routed {
            continue;
        }
        if route.mtu.is_some_and(|m| m <= max_mtu) {
            continue;
        }

        replace_route_mtu(&sock, &route, max_mtu)?;
        updated += 1;
    }

    Ok(updated)
}

fn replace_route_mtu(sock: &OwnedFd, route: &KernelRoute, max_mtu: u32) -> Result<(), CniError> {
    let seq = next_seq();
    let mut msg = Vec::with_capacity(128);
    push_nlmsghdr(
        &mut msg,
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE | NLM_F_CREATE,
        seq,
    );

    // struct rtmsg (12 bytes)
    let rtm_table_byte = if route.table < 256 {
        route.table as u8
    } else {
        RT_TABLE_UNSPEC
    };
    msg.push(route.family);
    msg.push(route.dst_len);
    msg.push(route.src_len);
    msg.push(route.tos);
    msg.push(rtm_table_byte);
    msg.push(route.protocol);
    msg.push(route.scope);
    msg.push(route.route_type);
    msg.extend_from_slice(&route.flags.to_ne_bytes());

    let mut existing_metrics: Option<&[u8]> = None;
    for (rta_type_raw, payload) in &route.raw_attrs {
        let rta_type = *rta_type_raw & NLA_TYPE_MASK;
        if rta_type == RTA_METRICS {
            existing_metrics = Some(payload.as_slice());
            continue;
        }
        // Skip kernel-computed cacheinfo / expires attributes on replace.
        if rta_type == 12 /* RTA_CACHEINFO */ || rta_type == 23
        /* RTA_EXPIRES */
        {
            continue;
        }
        push_nla(&mut msg, *rta_type_raw, payload)?;
    }

    let metrics_payload = rebuild_metrics_with_mtu(existing_metrics, max_mtu)?;
    push_nla(&mut msg, RTA_METRICS | NLA_F_NESTED, &metrics_payload)?;

    finalize_nlmsg(&mut msg)?;
    send_and_expect_ack(sock, &msg, seq, "replace route with RTAX_MTU")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_encode_and_decode_rtax_mtu() {
        let built = rebuild_metrics_with_mtu(None, 1280).unwrap();
        assert_eq!(decode_rtax_mtu(&built), Some(1280));

        let updated = rebuild_metrics_with_mtu(Some(&built), 1230).unwrap();
        assert_eq!(decode_rtax_mtu(&updated), Some(1230));
    }

    #[test]
    fn push_nla_rejects_oversized_payload() {
        let mut buf = Vec::new();
        let oversized = vec![0u8; usize::from(u16::MAX) - 3];
        assert!(push_nla(&mut buf, IFLA_IFNAME, &oversized).is_err());
    }

    #[test]
    fn nlmsg_done_negative_error_and_getlink_enodev_handling() {
        assert!(decode_nlmsg_done_error(&0i32.to_ne_bytes()).is_ok());
        assert!(decode_nlmsg_done_error(&(-12i32).to_ne_bytes()).is_err());

        // -ENODEV maps to Ok(None); other kernel errors like -EPERM (-1) return Err.
        assert_eq!(
            classify_getlink_error("eth0", &(-ENODEV).to_ne_bytes()).unwrap(),
            None
        );
        assert!(classify_getlink_error("eth0", &(-1i32).to_ne_bytes()).is_err());
    }
}
