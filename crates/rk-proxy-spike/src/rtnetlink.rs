//! Zero-`unsafe`, pure-Rust `NETLINK_ROUTE` helpers for isolated spike topologies.
//!
//! Complements `rk-cni`'s `NetnsManager` and `clamp_routes_mtu_in_netns` so the
//! live proxy spike can wire up `veth` pairs (including a 1280-MTU simulated
//! `tailscale0` link and 1500-MTU pod `veth`s with per-route `RTAX_MTU=1280`),
//! assign IPv4 addresses, and add IPv4 routes with zero `iproute2` subprocesses
//! and `#![forbid(unsafe_code)]`.

#![deny(clippy::indexing_slicing)]

use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use rustix::fd::{AsFd, OwnedFd};
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::sockopt::{self, Timeout};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

use crate::error::SpikeError;

/// Default `SO_RCVTIMEO` bound applied to every `NETLINK_ROUTE` socket so
/// kernel/socket stalls fail promptly instead of hanging indefinitely.
pub const RTNETLINK_RECV_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum interface name length excluding the trailing NUL (`IFNAMSIZ - 1`).
const MAX_IFNAME_LEN: usize = 15;

// Netlink message header & flags (uapi/linux/netlink.h).
const NLMSG_HDRLEN: usize = 16;
/// Minimum payload length of `struct nlmsgerr` (`i32 error` + 16-byte embedded `nlmsghdr`).
const NLMSG_ERROR_MIN_PAYLOAD: usize = 4 + NLMSG_HDRLEN;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_REPLACE: u16 = 0x0100;
const NLM_F_CREATE: u16 = 0x0400;
const NLA_F_NESTED: u16 = 1 << 15;

// rtnetlink message types (uapi/linux/rtnetlink.h).
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;

// Address families.
const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;

// Link flags & attributes (uapi/linux/if_link.h, uapi/linux/veth.h).
const IFF_UP: u32 = 1 << 0;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINKINFO: u16 = 18;
const IFLA_NET_NS_FD: u16 = 28;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const VETH_INFO_PEER: u16 = 1;

// Address attributes (uapi/linux/if_addr.h).
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

// Route constants & attributes (uapi/linux/rtnetlink.h).
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_METRICS: u16 = 8;
const RTAX_MTU: u16 = 2;

static NEXT_SEQ: AtomicU32 = AtomicU32::new(1);

fn next_seq() -> u32 {
    NEXT_SEQ.fetch_add(1, Ordering::Relaxed)
}

const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

/// Validate a Linux network interface name (`1..=15` bytes, no interior NUL or `'/'`).
pub fn validate_ifname(name: &str) -> Result<(), SpikeError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return Err(SpikeError::new(
            "validate_ifname",
            "interface name is empty",
        ));
    }
    if bytes.len() > MAX_IFNAME_LEN {
        return Err(SpikeError::new(
            "validate_ifname",
            format!(
                "interface name `{name}` length {} exceeds IFNAMSIZ-1 ({MAX_IFNAME_LEN})",
                bytes.len()
            ),
        ));
    }
    if bytes.contains(&0) {
        return Err(SpikeError::new(
            "validate_ifname",
            "interface name contains interior NUL byte",
        ));
    }
    if bytes.contains(&b'/') {
        return Err(SpikeError::new(
            "validate_ifname",
            "interface name contains invalid '/' character",
        ));
    }
    Ok(())
}

fn open_route_socket() -> Result<OwnedFd, SpikeError> {
    let sock = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None, // NETLINK_ROUTE = 0
    )
    .map_err(|e| SpikeError::new("open NETLINK_ROUTE", e.to_string()))?;

    sockopt::set_socket_timeout(&sock, Timeout::Recv, Some(RTNETLINK_RECV_TIMEOUT))
        .map_err(|e| SpikeError::new("set NETLINK_ROUTE SO_RCVTIMEO", e.to_string()))?;

    let addr = SocketAddrNetlink::new(0, 0);
    rustix::net::bind(&sock, &addr)
        .map_err(|e| SpikeError::new("bind NETLINK_ROUTE", e.to_string()))?;
    Ok(sock)
}

fn send_exact(sock: &OwnedFd, msg: &[u8], ctx: &str) -> Result<(), SpikeError> {
    let sent = rustix::net::send(sock, msg, SendFlags::empty())
        .map_err(|e| SpikeError::new(ctx, format!("send failed: {e}")))?;
    if sent != msg.len() {
        return Err(SpikeError::new(
            ctx,
            format!("short netlink send: sent {sent} of {} bytes", msg.len()),
        ));
    }
    Ok(())
}

fn push_nlmsghdr(buf: &mut Vec<u8>, msg_type: u16, flags: u16, seq: u32) {
    buf.extend_from_slice(&0u32.to_ne_bytes());
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes());
}

fn finalize_nlmsg(buf: &mut [u8]) -> Result<(), SpikeError> {
    let len = u32::try_from(buf.len()).map_err(|e| {
        SpikeError::new(
            "finalize_nlmsg",
            format!("message length {} exceeds u32::MAX: {e}", buf.len()),
        )
    })?;
    let Some(dst) = buf.get_mut(0..4) else {
        return Err(SpikeError::new("finalize_nlmsg", "buffer shorter than 4B"));
    };
    dst.copy_from_slice(&len.to_ne_bytes());
    Ok(())
}

fn push_nla(buf: &mut Vec<u8>, nla_type: u16, payload: &[u8]) -> Result<(), SpikeError> {
    let total = payload
        .len()
        .checked_add(4)
        .ok_or_else(|| SpikeError::new("push_nla", "attribute length overflow"))?;
    let nla_len = u16::try_from(total).map_err(|e| {
        SpikeError::new(
            "push_nla",
            format!("attribute length {total} exceeds u16::MAX: {e}"),
        )
    })?;
    buf.extend_from_slice(&nla_len.to_ne_bytes());
    buf.extend_from_slice(&nla_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = align4(payload.len()) - payload.len();
    buf.resize(buf.len() + pad, 0);
    Ok(())
}

fn push_nla_str(buf: &mut Vec<u8>, nla_type: u16, s: &str) -> Result<(), SpikeError> {
    if s.as_bytes().contains(&0) {
        return Err(SpikeError::new(
            "push_nla_str",
            "netlink string attribute contains interior NUL byte",
        ));
    }
    let mut bytes = Vec::with_capacity(s.len() + 1);
    bytes.extend_from_slice(s.as_bytes());
    bytes.push(0);
    push_nla(buf, nla_type, &bytes)
}

fn send_and_expect_ack(sock: &OwnedFd, msg: &[u8], seq: u32, ctx: &str) -> Result<(), SpikeError> {
    send_exact(sock, msg, ctx)?;

    let mut recv_buf = vec![0u8; 8192];
    loop {
        let (n, _) = rustix::net::recv(sock, &mut recv_buf, RecvFlags::empty())
            .map_err(|e| SpikeError::new(ctx, format!("recv failed: {e}")))?;
        if n == 0 {
            return Err(SpikeError::new(ctx, "unexpected EOF on NETLINK_ROUTE"));
        }
        let slice = recv_buf.get(..n).unwrap_or(&recv_buf);
        if let Some(res) = parse_ack_for_seq(slice, seq, ctx) {
            return res;
        }
    }
}

fn parse_nlmsg_error_code(payload: &[u8], ctx: &str) -> Result<i32, SpikeError> {
    let Some(&[e0, e1, e2, e3, ..]) = payload.first_chunk::<NLMSG_ERROR_MIN_PAYLOAD>() else {
        return Err(SpikeError::new(
            ctx,
            format!(
                "truncated NLMSG_ERROR payload ({} < {NLMSG_ERROR_MIN_PAYLOAD} bytes)",
                payload.len()
            ),
        ));
    };
    Ok(i32::from_ne_bytes([e0, e1, e2, e3]))
}

/// Scan a `NETLINK_ROUTE` datagram for the `NLMSG_ERROR` matching `seq`.
///
/// Fails closed on any truncated `NLMSG_ERROR` (`payload.len() < 20`, i.e.,
/// `nlmsg_len < 36`), even when `errno == 0`.
pub fn parse_ack_for_seq(buf: &[u8], seq: u32, ctx: &str) -> Option<Result<(), SpikeError>> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let rest = buf.get(offset..)?;
        let Some(&[l0, l1, l2, l3, t0, t1, _, _, s0, s1, s2, s3, _, _, _, _]) =
            rest.first_chunk::<NLMSG_HDRLEN>()
        else {
            return Some(Err(SpikeError::new(
                ctx,
                "truncated netlink message header",
            )));
        };
        let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
        if nl_len < NLMSG_HDRLEN || nl_len > rest.len() {
            return Some(Err(SpikeError::new(
                ctx,
                "malformed netlink message length",
            )));
        }
        let msg_type = u16::from_ne_bytes([t0, t1]);
        let msg_seq = u32::from_ne_bytes([s0, s1, s2, s3]);
        if msg_seq == seq && msg_type == NLMSG_ERROR {
            let payload = rest.get(NLMSG_HDRLEN..nl_len).unwrap_or(&[]);
            let errno = match parse_nlmsg_error_code(payload, ctx) {
                Ok(code) => code,
                Err(err) => return Some(Err(err)),
            };
            if errno == 0 {
                return Some(Ok(()));
            }
            let io_err = std::io::Error::from_raw_os_error(errno.saturating_neg());
            return Some(Err(SpikeError::new(
                ctx,
                format!("kernel error {errno}: {io_err}"),
            )));
        }
        offset = offset.saturating_add(align4(nl_len));
    }
    None
}

/// Encode `RTM_NEWLINK` creating a `veth` pair `(host_name, peer_name)` where
/// the peer end is placed directly into `peer_netns_raw_fd` (if `Some`).
pub fn encode_create_veth(
    host_name: &str,
    peer_name: &str,
    peer_netns_raw_fd: Option<i32>,
    host_mtu: u32,
    peer_mtu: u32,
    seq: u32,
) -> Result<Vec<u8>, SpikeError> {
    validate_ifname(host_name)?;
    validate_ifname(peer_name)?;

    let mut peer_payload = Vec::with_capacity(64);
    // struct ifinfomsg (16 zero bytes) for peer.
    peer_payload.extend_from_slice(&[0u8; 16]);
    push_nla_str(&mut peer_payload, IFLA_IFNAME, peer_name)?;
    push_nla(&mut peer_payload, IFLA_MTU, &peer_mtu.to_ne_bytes())?;
    if let Some(fd) = peer_netns_raw_fd {
        push_nla(&mut peer_payload, IFLA_NET_NS_FD, &fd.to_ne_bytes())?;
    }

    let mut info_data = Vec::with_capacity(peer_payload.len() + 8);
    push_nla(&mut info_data, VETH_INFO_PEER | NLA_F_NESTED, &peer_payload)?;

    let mut linkinfo = Vec::with_capacity(info_data.len() + 24);
    push_nla_str(&mut linkinfo, IFLA_INFO_KIND, "veth")?;
    push_nla(&mut linkinfo, IFLA_INFO_DATA | NLA_F_NESTED, &info_data)?;

    let mut msg = Vec::with_capacity(linkinfo.len() + 80);
    push_nlmsghdr(
        &mut msg,
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
    );
    // struct ifinfomsg (16 zero bytes) for host side.
    msg.extend_from_slice(&[0u8; 16]);
    push_nla_str(&mut msg, IFLA_IFNAME, host_name)?;
    push_nla(&mut msg, IFLA_MTU, &host_mtu.to_ne_bytes())?;
    push_nla(&mut msg, IFLA_LINKINFO | NLA_F_NESTED, &linkinfo)?;
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

/// Create a `veth` pair in the caller's current netns, placing the peer end
/// directly into the netns identified by `peer_netns_fd`.
pub fn create_veth_pair<Fd: AsFd>(
    host_name: &str,
    peer_name: &str,
    peer_netns_fd: Fd,
    host_mtu: u32,
    peer_mtu: u32,
) -> Result<(), SpikeError> {
    let sock = open_route_socket()?;
    let seq = next_seq();
    let msg = encode_create_veth(
        host_name,
        peer_name,
        Some(peer_netns_fd.as_fd().as_raw_fd()),
        host_mtu,
        peer_mtu,
        seq,
    )?;
    send_and_expect_ack(
        &sock,
        &msg,
        seq,
        &format!("RTM_NEWLINK veth {host_name}<->{peer_name}"),
    )
}

/// Look up an interface index in the current netns via `RTM_GETLINK`.
pub fn get_ifindex(ifname: &str) -> Result<u32, SpikeError> {
    validate_ifname(ifname)?;
    let sock = open_route_socket()?;
    let seq = next_seq();
    let mut msg = Vec::with_capacity(64);
    push_nlmsghdr(&mut msg, RTM_GETLINK, NLM_F_REQUEST, seq);
    msg.extend_from_slice(&[0u8; 16]);
    push_nla_str(&mut msg, IFLA_IFNAME, ifname)?;
    finalize_nlmsg(&mut msg)?;

    let ctx = format!("RTM_GETLINK {ifname}");
    send_exact(&sock, &msg, &ctx)?;

    let mut recv_buf = vec![0u8; 8192];
    loop {
        let (n, _) = rustix::net::recv(&sock, &mut recv_buf, RecvFlags::empty())
            .map_err(|e| SpikeError::new(&ctx, e.to_string()))?;
        if n == 0 {
            return Err(SpikeError::new(&ctx, "EOF"));
        }
        let slice = recv_buf.get(..n).unwrap_or(&recv_buf);
        let mut offset = 0usize;
        while offset < slice.len() {
            let Some(rest) = slice.get(offset..) else {
                break;
            };
            let Some(&[l0, l1, l2, l3, t0, t1, _, _, s0, s1, s2, s3, _, _, _, _]) =
                rest.first_chunk::<NLMSG_HDRLEN>()
            else {
                return Err(SpikeError::new(&ctx, "truncated netlink message header"));
            };
            let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
            if nl_len < NLMSG_HDRLEN || nl_len > rest.len() {
                return Err(SpikeError::new(&ctx, "malformed netlink length"));
            }
            let msg_type = u16::from_ne_bytes([t0, t1]);
            let msg_seq = u32::from_ne_bytes([s0, s1, s2, s3]);
            if msg_seq == seq {
                let payload = rest.get(NLMSG_HDRLEN..nl_len).unwrap_or(&[]);
                if msg_type == RTM_NEWLINK {
                    if let Some(&[_, _, _, _, i0, i1, i2, i3, ..]) = payload.first_chunk::<16>() {
                        let idx = i32::from_ne_bytes([i0, i1, i2, i3]);
                        if let Ok(u) = u32::try_from(idx) {
                            if u > 0 {
                                return Ok(u);
                            }
                        }
                    }
                    return Err(SpikeError::new(&ctx, "missing valid ifindex"));
                }
                if msg_type == NLMSG_ERROR {
                    let errno = parse_nlmsg_error_code(payload, &ctx)?;
                    let io_err = std::io::Error::from_raw_os_error(errno.saturating_neg());
                    return Err(SpikeError::new(
                        &ctx,
                        format!("kernel error {errno}: {io_err}"),
                    ));
                }
            }
            offset = offset.saturating_add(align4(nl_len));
        }
    }
}

/// Bring interface `ifname` UP (and optionally set its device MTU) via `RTM_NEWLINK`.
pub fn set_link_up(ifname: &str, mtu: Option<u32>) -> Result<u32, SpikeError> {
    let idx = get_ifindex(ifname)?;
    let sock = open_route_socket()?;
    let seq = next_seq();
    let mut msg = Vec::with_capacity(64);
    push_nlmsghdr(&mut msg, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    msg.push(AF_UNSPEC);
    msg.push(0);
    msg.extend_from_slice(&0u16.to_ne_bytes());
    msg.extend_from_slice(&(idx as i32).to_ne_bytes());
    msg.extend_from_slice(&IFF_UP.to_ne_bytes());
    msg.extend_from_slice(&IFF_UP.to_ne_bytes());
    if let Some(m) = mtu {
        push_nla(&mut msg, IFLA_MTU, &m.to_ne_bytes())?;
    }
    finalize_nlmsg(&mut msg)?;
    send_and_expect_ack(&sock, &msg, seq, &format!("set_link_up {ifname}"))?;
    Ok(idx)
}

/// Encode `RTM_NEWADDR` adding an IPv4 address/prefix to interface `ifindex`.
pub fn encode_add_ipv4_addr(
    ifindex: u32,
    addr: Ipv4Addr,
    prefix_len: u8,
    seq: u32,
) -> Result<Vec<u8>, SpikeError> {
    let mut msg = Vec::with_capacity(64);
    push_nlmsghdr(
        &mut msg,
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    // struct ifaddrmsg (8 bytes).
    msg.push(AF_INET);
    msg.push(prefix_len);
    msg.push(0); // ifa_flags
    msg.push(RT_SCOPE_UNIVERSE);
    msg.extend_from_slice(&ifindex.to_ne_bytes());
    let octets = addr.octets();
    push_nla(&mut msg, IFA_LOCAL, &octets)?;
    push_nla(&mut msg, IFA_ADDRESS, &octets)?;
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

/// Assign an IPv4 address (`addr/prefix_len`) to `ifname` in the current netns.
pub fn add_ipv4_addr(ifname: &str, addr: Ipv4Addr, prefix_len: u8) -> Result<u32, SpikeError> {
    let idx = get_ifindex(ifname)?;
    let sock = open_route_socket()?;
    let seq = next_seq();
    let msg = encode_add_ipv4_addr(idx, addr, prefix_len, seq)?;
    send_and_expect_ack(
        &sock,
        &msg,
        seq,
        &format!("RTM_NEWADDR {addr}/{prefix_len} on {ifname}"),
    )?;
    Ok(idx)
}

/// Encode `RTM_NEWROUTE` installing an IPv4 unicast route with optional gateway,
/// output interface index, and per-route `RTAX_MTU` metric (ADR-023).
pub fn encode_add_ipv4_route(
    dst: Option<(Ipv4Addr, u8)>,
    gateway: Option<Ipv4Addr>,
    oif_index: Option<u32>,
    rtax_mtu: Option<u32>,
    seq: u32,
) -> Result<Vec<u8>, SpikeError> {
    let mut msg = Vec::with_capacity(128);
    push_nlmsghdr(
        &mut msg,
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    let (dst_ip, dst_len) = match dst {
        Some((ip, len)) => (Some(ip), len),
        None => (None, 0),
    };
    let scope = if gateway.is_some() {
        RT_SCOPE_UNIVERSE
    } else {
        RT_SCOPE_LINK
    };
    // struct rtmsg (12 bytes).
    msg.push(AF_INET);
    msg.push(dst_len);
    msg.push(0); // src_len
    msg.push(0); // tos
    msg.push(RT_TABLE_MAIN);
    msg.push(RTPROT_BOOT);
    msg.push(scope);
    msg.push(RTN_UNICAST);
    msg.extend_from_slice(&0u32.to_ne_bytes()); // rtm_flags

    if let Some(ip) = dst_ip {
        if dst_len > 0 {
            push_nla(&mut msg, RTA_DST, &ip.octets())?;
        }
    }
    if let Some(gw) = gateway {
        push_nla(&mut msg, RTA_GATEWAY, &gw.octets())?;
    }
    if let Some(oif) = oif_index {
        push_nla(&mut msg, RTA_OIF, &oif.to_ne_bytes())?;
    }
    if let Some(mtu) = rtax_mtu {
        let mut metrics = Vec::with_capacity(12);
        push_nla(&mut metrics, RTAX_MTU, &mtu.to_ne_bytes())?;
        push_nla(&mut msg, RTA_METRICS | NLA_F_NESTED, &metrics)?;
    }
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

/// Add or replace an IPv4 route in the caller's current netns.
pub fn add_ipv4_route(
    dst: Option<(Ipv4Addr, u8)>,
    gateway: Option<Ipv4Addr>,
    oif_name: Option<&str>,
    rtax_mtu: Option<u32>,
) -> Result<(), SpikeError> {
    let oif_index = match oif_name {
        Some(name) => Some(get_ifindex(name)?),
        None => None,
    };
    let sock = open_route_socket()?;
    let seq = next_seq();
    let msg = encode_add_ipv4_route(dst, gateway, oif_index, rtax_mtu, seq)?;
    send_and_expect_ack(&sock, &msg, seq, "RTM_NEWROUTE")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_veth_sets_valid_nlmsg_header_and_aligns() {
        let msg = encode_create_veth("veth-h", "eth0", Some(7), 1500, 1500, 42).unwrap();
        let len = u32::from_ne_bytes(msg[0..4].try_into().unwrap()) as usize;
        assert_eq!(len, msg.len());
        assert_eq!(len % 4, 0);
        let msg_type = u16::from_ne_bytes(msg[4..6].try_into().unwrap());
        assert_eq!(msg_type, RTM_NEWLINK);
        let seq = u32::from_ne_bytes(msg[8..12].try_into().unwrap());
        assert_eq!(seq, 42);
    }

    #[test]
    fn validate_ifname_rejects_empty_overlong_nul_and_slash() {
        assert!(validate_ifname("tailscale0").is_ok());
        assert!(validate_ifname("a23456789012345").is_ok()); // 15 bytes
        assert!(validate_ifname("").is_err());
        assert!(validate_ifname("a234567890123456").is_err()); // 16 bytes
        assert!(validate_ifname("eth0\0bad").is_err());
        assert!(validate_ifname("eth/0").is_err());
        assert!(
            encode_create_veth("too_long_interface_name", "eth0", None, 1500, 1500, 1).is_err()
        );
    }

    #[test]
    fn parse_ack_for_seq_fails_closed_on_truncated_header_and_error() {
        let trunc_hdr = [0u8; 8];
        assert!(parse_ack_for_seq(&trunc_hdr, 1, "test").unwrap().is_err());

        let mut trunc_err = Vec::new();
        push_nlmsghdr(&mut trunc_err, NLMSG_ERROR, 0, 5);
        finalize_nlmsg(&mut trunc_err).unwrap();
        assert!(parse_ack_for_seq(&trunc_err, 5, "test").unwrap().is_err());

        // 4-byte `errno=0` NLMSG_ERROR (missing 16-byte embedded `nlmsghdr`; nlmsg_len=20 < 36)
        // MUST fail closed!
        let mut short_ok = Vec::new();
        push_nlmsghdr(&mut short_ok, NLMSG_ERROR, 0, 6);
        short_ok.extend_from_slice(&0i32.to_ne_bytes());
        finalize_nlmsg(&mut short_ok).unwrap();
        assert_eq!(short_ok.len(), 20);
        assert!(parse_ack_for_seq(&short_ok, 6, "test").unwrap().is_err());

        // Full 20-byte `errno=0` NLMSG_ERROR (`nlmsg_len=36`) succeeds.
        let mut valid_ok = Vec::new();
        push_nlmsghdr(&mut valid_ok, NLMSG_ERROR, 0, 7);
        valid_ok.extend_from_slice(&0i32.to_ne_bytes());
        valid_ok.extend_from_slice(&[0u8; 16]);
        finalize_nlmsg(&mut valid_ok).unwrap();
        assert_eq!(valid_ok.len(), 36);
        assert!(parse_ack_for_seq(&valid_ok, 7, "test").unwrap().is_ok());
    }

    #[test]
    fn encode_route_with_rtax_mtu_1280_embeds_metrics_attr() {
        let msg = encode_add_ipv4_route(
            None,
            Some(Ipv4Addr::new(10, 244, 0, 1)),
            Some(2),
            Some(1280),
            99,
        )
        .unwrap();
        let len = u32::from_ne_bytes(msg[0..4].try_into().unwrap()) as usize;
        assert_eq!(len, msg.len());
        assert_eq!(len % 4, 0);
        // Decode back through rk-cni's wire parser to cross-verify RTAX_MTU=1280!
        let parsed = rk_cni::netlink_wire::parse_rtmsg(&msg[NLMSG_HDRLEN..]).unwrap();
        assert_eq!(parsed.dst_len, 0);
        assert_eq!(
            parsed.gateway,
            Some(std::net::IpAddr::V4(Ipv4Addr::new(10, 244, 0, 1)))
        );
        assert_eq!(parsed.oif, Some(2));
        assert_eq!(parsed.mtu, Some(1280));
    }
}
