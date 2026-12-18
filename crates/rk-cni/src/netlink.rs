//! Minimal, zero-`unsafe`, pure-Rust `NETLINK_ROUTE` client built directly on
//! `rustix::net` (no `rtnetlink` bloat, no `ip` subprocesses).
//!
//! Provides only the kernel operations `rk-cni` needs:
//! 1. Bringing loopback (`lo`) UP inside a newly created sandbox netns.
//! 2. Listing IPv4/IPv6 routes in the current netns (including `RTA_METRICS`/`RTAX_MTU`).
//! 3. Replacing routed/default kernel routes in place with `RTAX_MTU = max_mtu`
//!    (ADR-023: per-route `RTAX_MTU=1280` keeping pod `veth` 1500 + GSO/GRO).
//! 4. Installing / deleting IPv4 main-table gateway routes tagged with a
//!    caller-owned routing protocol (`rtm_protocol`), so a node agent can
//!    reconcile exactly the routes it owns (host-gw pod network).
//!
//! The framing helpers here are shared with [`crate::overlay`] (VXLAN links,
//! neighbours, FDB entries, onlink routes) and [`crate::ethtool`] (generic netlink).

#![deny(clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, Ordering};

use rustix::fd::OwnedFd;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

use crate::error::CniError;

// Netlink message header & types (uapi/linux/netlink.h).
pub(crate) const NLMSG_HDRLEN: usize = 16;
pub(crate) const NLMSG_ERROR: u16 = 2;
pub(crate) const NLMSG_DONE: u16 = 3;

pub(crate) const NLM_F_REQUEST: u16 = 0x0001;
pub(crate) const NLM_F_MULTI: u16 = 0x0002;
pub(crate) const NLM_F_ACK: u16 = 0x0004;
pub(crate) const NLM_F_DUMP_INTR: u16 = 0x0010;
const NLM_F_ROOT: u16 = 0x0100;
const NLM_F_MATCH: u16 = 0x0200;
pub(crate) const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
pub(crate) const NLM_F_REPLACE: u16 = 0x0100;
pub(crate) const NLM_F_CREATE: u16 = 0x0400;

// Standard Linux errno for missing network device (identical across Linux architectures).
const ENODEV: i32 = 19;
/// `ENOENT`: e.g. an unknown generic netlink family.
pub(crate) const ENOENT: i32 = 2;
const MAX_DUMP_RETRIES: usize = 3;

// rtnetlink message types (uapi/linux/rtnetlink.h).
pub(crate) const RTM_NEWLINK: u16 = 16;
pub(crate) const RTM_GETLINK: u16 = 18;
pub(crate) const RTM_NEWROUTE: u16 = 24;
pub(crate) const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;

// Address families.
pub(crate) const AF_UNSPEC: u8 = 0;
pub(crate) const AF_INET: u8 = 2;
pub(crate) const AF_INET6: u8 = 10;

// Interface flags & attributes.
pub(crate) const IFF_UP: u32 = 1 << 0;
pub(crate) const IFLA_IFNAME: u16 = 3;
pub(crate) const IFLA_MTU: u16 = 4;

// Routing constants.
pub(crate) const RTN_UNICAST: u8 = 1;
pub(crate) const RT_SCOPE_UNIVERSE: u8 = 0;
pub(crate) const RT_SCOPE_NOWHERE: u8 = 255;
pub(crate) const RT_TABLE_MAIN: u8 = 254;
const RT_TABLE_UNSPEC: u8 = 0;

// Route attribute types (uapi/linux/rtnetlink.h).
pub(crate) const RTA_DST: u16 = 1;
pub(crate) const RTA_OIF: u16 = 4;
pub(crate) const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
pub(crate) const RTA_PREFSRC: u16 = 7;
const RTA_METRICS: u16 = 8;
const RTA_CACHEINFO: u16 = 12;
const RTA_TABLE: u16 = 15;
const RTA_EXPIRES: u16 = 23;
pub(crate) const NLA_F_NESTED: u16 = 1 << 15;
pub(crate) const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | (1 << 14));

// Route metric sub-attribute (uapi/linux/rtnetlink.h).
const RTAX_MTU: u16 = 2;

static NEXT_SEQ: AtomicU32 = AtomicU32::new(1);

pub(crate) fn next_seq() -> u32 {
    NEXT_SEQ.fetch_add(1, Ordering::Relaxed)
}

pub(crate) const fn align4(len: usize) -> usize {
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
    /// Raw `RTA_*` attribute bytes stored flat so unknown kernel attributes are
    /// preserved verbatim (and parsed zero-copy on demand) when replacing a route.
    raw_attrs: Box<[u8]>,
}

pub(crate) fn open_route_socket() -> Result<OwnedFd, CniError> {
    open_netlink_socket(None, "NETLINK_ROUTE")
}

/// A bound netlink socket of `protocol` (`None` = `NETLINK_ROUTE`).
pub(crate) fn open_netlink_socket(
    protocol: Option<rustix::net::Protocol>,
    what: &str,
) -> Result<OwnedFd, CniError> {
    let sock = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        protocol,
    )
    .map_err(|e| CniError::netlink(format!("open {what} socket"), e.to_string()))?;

    let addr = SocketAddrNetlink::new(0, 0);
    rustix::net::bind(&sock, &addr)
        .map_err(|e| CniError::netlink(format!("bind {what} socket"), e.to_string()))?;
    Ok(sock)
}

pub(crate) fn push_nlmsghdr(buf: &mut Vec<u8>, msg_type: u16, flags: u16, seq: u32) {
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len patched later
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid = 0 (kernel)
}

pub(crate) fn finalize_nlmsg(buf: &mut [u8]) -> Result<(), CniError> {
    let len = u32::try_from(buf.len()).map_err(|e| {
        CniError::netlink(
            "encode netlink header",
            format!("netlink message length {} exceeds u32::MAX: {e}", buf.len()),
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

pub(crate) fn push_nla(buf: &mut Vec<u8>, nla_type: u16, payload: &[u8]) -> Result<(), CniError> {
    let total_len = payload
        .len()
        .checked_add(4)
        .ok_or_else(|| CniError::netlink("encode NLA", "attribute length overflow"))?;
    let nla_len = u16::try_from(total_len).map_err(|e| {
        CniError::netlink(
            "encode NLA",
            format!("attribute length {total_len} exceeds u16::MAX: {e}"),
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

// ---------------------------------------------------------------------------
// Pure, socket-free wire codecs. Every byte the kernel sends back is decoded
// here (never inline in the socket loops) so the exact parsers can be
// property-tested against arbitrary datagrams: no slice indexing past a checked
// length, no unchecked arithmetic on untrusted lengths, and every loop advances.
// ---------------------------------------------------------------------------

/// One netlink message borrowed from a received datagram.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NlMsg<'a> {
    /// `nlmsg_type`.
    pub msg_type: u16,
    /// `nlmsg_flags`.
    pub flags: u16,
    /// `nlmsg_seq`.
    pub seq: u32,
    /// The `nlmsg_len - 16` bytes after the header.
    pub payload: &'a [u8],
}

/// A message whose `nlmsg_len` is shorter than its own header or overruns the
/// datagram.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MalformedNlmsg;

/// Iterator over the `NLMSG_ALIGN`ed messages packed into one datagram.
///
/// A trailing fragment shorter than a header is ignored; a malformed length is
/// reported once as `Err(MalformedNlmsg)`, after which iteration stops.
#[derive(Clone, Debug)]
pub struct NlMessages<'a> {
    buf: &'a [u8],
    offset: usize,
}

/// Iterate the netlink messages in one received datagram.
pub fn nl_messages(buf: &[u8]) -> NlMessages<'_> {
    NlMessages { buf, offset: 0 }
}

impl<'a> Iterator for NlMessages<'a> {
    type Item = Result<NlMsg<'a>, MalformedNlmsg>;

    fn next(&mut self) -> Option<Self::Item> {
        let rest = self.buf.get(self.offset..)?;
        let &[l0, l1, l2, l3, t0, t1, f0, f1, s0, s1, s2, s3, _, _, _, _] =
            rest.first_chunk::<NLMSG_HDRLEN>()?;
        let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
        if nl_len < NLMSG_HDRLEN || nl_len > rest.len() {
            self.offset = self.buf.len();
            return Some(Err(MalformedNlmsg));
        }
        let Some(payload) = rest.get(NLMSG_HDRLEN..nl_len) else {
            self.offset = self.buf.len();
            return Some(Err(MalformedNlmsg));
        };
        // `nl_len <= rest.len()`, so neither addition can overflow; an offset past
        // the end simply terminates iteration via `get` above.
        self.offset += align4(nl_len);
        Some(Ok(NlMsg {
            msg_type: u16::from_ne_bytes([t0, t1]),
            flags: u16::from_ne_bytes([f0, f1]),
            seq: u32::from_ne_bytes([s0, s1, s2, s3]),
            payload,
        }))
    }
}

/// The (negative) errno leading an `NLMSG_ERROR` / `NLMSG_DONE` payload, or
/// `None` when the payload is too short to carry one.
pub fn nlmsg_errno(payload: &[u8]) -> Option<i32> {
    payload.first_chunk::<4>().map(|b| i32::from_ne_bytes(*b))
}

/// `std::io::Error` for a kernel `-errno`. Saturating: an untrusted
/// `i32::MIN` must not overflow the negation.
pub(crate) fn kernel_error(errno: i32) -> std::io::Error {
    std::io::Error::from_raw_os_error(errno.saturating_neg())
}

/// Scan one datagram for the `NLMSG_ERROR` acknowledging request `seq`.
///
/// `Ok(true)`: acknowledged (errno 0). `Ok(false)`: no acknowledgement in this
/// datagram yet. `Err`: the kernel rejected the request, or the datagram is malformed.
pub fn parse_ack(buf: &[u8], seq: u32, ctx: &str) -> Result<bool, CniError> {
    for msg in nl_messages(buf) {
        let Ok(msg) = msg else {
            return Err(CniError::netlink(ctx, "malformed netlink message length"));
        };
        if msg.seq == seq && msg.msg_type == NLMSG_ERROR {
            let errno = nlmsg_errno(msg.payload)
                .ok_or_else(|| CniError::netlink(ctx, "truncated NLMSG_ERROR"))?;
            if errno == 0 {
                return Ok(true);
            }
            return Err(CniError::netlink(
                ctx,
                format!("kernel rejected request: {}", kernel_error(errno)),
            ));
        }
    }
    Ok(false)
}

/// Outcome of scanning one `RTM_GETLINK` reply datagram.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LinkLookup {
    /// No reply for the request in this datagram; keep reading.
    Incomplete,
    /// The interface exists.
    Found(KernelLinkInfo),
    /// The interface does not exist (`-ENODEV`, or a reply without a valid index).
    Missing,
}

/// Decode a `struct ifinfomsg` + `IFLA_*` attributes body (`RTM_NEWLINK`).
/// `None` when the body is truncated or reports a non-positive `ifi_index`.
pub fn parse_ifinfomsg(body: &[u8]) -> Option<KernelLinkInfo> {
    let &[_, _, _, _, i0, i1, i2, i3, f0, f1, f2, f3, _, _, _, _] = body.first_chunk::<16>()?;
    let ifi_index = i32::from_ne_bytes([i0, i1, i2, i3]);
    let ifi_flags = u32::from_ne_bytes([f0, f1, f2, f3]);
    let mut mtu = None;
    for (rta_type_raw, payload) in nla_iter(body.get(16..).unwrap_or(&[])) {
        if rta_type_raw & NLA_TYPE_MASK == IFLA_MTU {
            if let Some(b) = payload.first_chunk::<4>() {
                mtu = Some(u32::from_ne_bytes(*b));
            }
        }
    }
    let index = u32::try_from(ifi_index).ok().filter(|&i| i > 0)?;
    Some(KernelLinkInfo {
        index,
        flags: ifi_flags,
        mtu,
    })
}

/// Scan one datagram for the reply to `RTM_GETLINK` request `seq`.
pub fn parse_getlink_reply(buf: &[u8], seq: u32, ifname: &str) -> Result<LinkLookup, CniError> {
    for msg in nl_messages(buf) {
        let Ok(msg) = msg else {
            return Err(CniError::netlink(
                format!("RTM_GETLINK {ifname}"),
                "malformed netlink message length",
            ));
        };
        if msg.seq != seq {
            continue;
        }
        if msg.msg_type == RTM_NEWLINK && msg.payload.len() >= 16 {
            return Ok(parse_ifinfomsg(msg.payload).map_or(LinkLookup::Missing, LinkLookup::Found));
        }
        if msg.msg_type == NLMSG_ERROR {
            return classify_getlink_error(ifname, msg.payload);
        }
    }
    Ok(LinkLookup::Incomplete)
}

/// Progress of a `RTM_GETROUTE` dump after one datagram.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RouteDumpProgress {
    /// The dump finished (`NLMSG_DONE`, an `NLMSG_ERROR` ack, or a non-multipart reply).
    pub done: bool,
    /// A message of this dump carried `NLM_F_DUMP_INTR` (retry the whole dump).
    pub interrupted: bool,
}

/// Decode one datagram of the `RTM_GETROUTE` dump `seq`, appending IPv4/IPv6
/// routes to `routes`.
pub fn parse_route_dump(
    buf: &[u8],
    seq: u32,
    routes: &mut Vec<KernelRoute>,
) -> Result<RouteDumpProgress, CniError> {
    parse_dump(
        buf,
        seq,
        RTM_NEWROUTE,
        "RTM_GETROUTE dump",
        routes,
        parse_rtmsg,
    )
}

/// Decode one datagram of the dump `seq` whose entries are `entry_type` messages,
/// appending every body `decode` accepts to `out`.
pub(crate) fn parse_dump<T>(
    buf: &[u8],
    seq: u32,
    entry_type: u16,
    ctx: &str,
    out: &mut Vec<T>,
    decode: impl Fn(&[u8]) -> Option<T>,
) -> Result<RouteDumpProgress, CniError> {
    let mut progress = RouteDumpProgress::default();
    for msg in nl_messages(buf) {
        let Ok(msg) = msg else {
            return Err(CniError::netlink(ctx, "malformed netlink message"));
        };
        if msg.seq != seq {
            continue;
        }
        if msg.flags & NLM_F_DUMP_INTR != 0 {
            progress.interrupted = true;
        }
        match msg.msg_type {
            NLMSG_DONE => {
                decode_nlmsg_done_error(ctx, msg.payload)?;
                progress.done = true;
                break;
            }
            NLMSG_ERROR => {
                let errno = nlmsg_errno(msg.payload)
                    .ok_or_else(|| CniError::netlink(ctx, "truncated NLMSG_ERROR"))?;
                if errno != 0 {
                    return Err(CniError::netlink(
                        ctx,
                        format!("kernel error: {}", kernel_error(errno)),
                    ));
                }
                progress.done = true;
                break;
            }
            t if t == entry_type => {
                if let Some(entry) = decode(msg.payload) {
                    out.push(entry);
                }
                if msg.flags & NLM_F_MULTI == 0 {
                    progress.done = true;
                }
            }
            _ => {}
        }
    }
    Ok(progress)
}

/// Iterate `(raw type, payload)` of the well-formed attributes in an NLA stream,
/// stopping at the first truncated or undersized one.
pub(crate) fn nla_iter(mut buf: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    core::iter::from_fn(move || {
        let &[l0, l1, k0, k1] = buf.first_chunk::<4>()?;
        let len = usize::from(u16::from_ne_bytes([l0, l1]));
        let kind = u16::from_ne_bytes([k0, k1]);
        if len < 4 || len > buf.len() {
            buf = &[];
            return None;
        }
        let Some(payload) = buf.get(4..len) else {
            buf = &[];
            return None;
        };
        buf = buf.get(align4(len)..).unwrap_or(&[]);
        Some((kind, payload))
    })
}

pub(crate) fn send_and_expect_ack(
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
        if n == 0 {
            return Err(CniError::netlink(ctx, "unexpected EOF on netlink socket"));
        }
        let slice = recv_buf.get(..n).unwrap_or(&recv_buf);
        if parse_ack(slice, expected_seq, ctx)? {
            return Ok(());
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
    let lo_index_i32 = i32::try_from(lo_index).map_err(|e| {
        CniError::netlink(
            "bring lo interface UP",
            format!("loopback interface index {lo_index} exceeds i32::MAX: {e}"),
        )
    })?;
    msg.extend_from_slice(&lo_index_i32.to_ne_bytes());
    msg.extend_from_slice(&IFF_UP.to_ne_bytes());
    msg.extend_from_slice(&IFF_UP.to_ne_bytes());
    finalize_nlmsg(&mut msg)?;

    send_and_expect_ack(&sock, &msg, seq, "bring lo interface UP")
}

fn classify_getlink_error(ifname: &str, nl_payload: &[u8]) -> Result<LinkLookup, CniError> {
    let Some(errno) = nlmsg_errno(nl_payload) else {
        return Err(CniError::netlink(
            format!("RTM_GETLINK {ifname}"),
            "truncated NLMSG_ERROR",
        ));
    };
    if errno == -ENODEV || errno == 0 {
        return Ok(LinkLookup::Missing);
    }
    Err(CniError::netlink(
        format!("RTM_GETLINK {ifname}"),
        format!("kernel error: {}", kernel_error(errno)),
    ))
}

fn decode_nlmsg_done_error(ctx: &str, nl_payload: &[u8]) -> Result<(), CniError> {
    match nlmsg_errno(nl_payload) {
        Some(code) if code < 0 => Err(CniError::netlink(
            ctx,
            format!("NLMSG_DONE reported kernel error: {}", kernel_error(code)),
        )),
        _ => Ok(()),
    }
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
        let slice = recv_buf.get(..n).unwrap_or(&recv_buf);
        match parse_getlink_reply(slice, seq, ifname)? {
            LinkLookup::Incomplete => {}
            LinkLookup::Found(info) => return Ok(Some(info)),
            LinkLookup::Missing => return Ok(None),
        }
    }
}

/// List all IPv4 and IPv6 kernel routes in the caller's current network namespace.
pub(crate) fn list_routes() -> Result<Vec<KernelRoute>, CniError> {
    let sock = open_route_socket()?;
    list_routes_on(&sock)
}

fn list_routes_on(sock: &OwnedFd) -> Result<Vec<KernelRoute>, CniError> {
    list_routes_on_inner(sock, false)
}

fn list_routes_on_inner(
    sock: &OwnedFd,
    only_main_unicast: bool,
) -> Result<Vec<KernelRoute>, CniError> {
    run_dump(
        sock,
        "RTM_GETROUTE dump",
        |seq| {
            let mut msg = Vec::with_capacity(32);
            push_nlmsghdr(&mut msg, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq);
            // struct rtmsg (12 bytes), all zeros -> AF_UNSPEC (both IPv4 & IPv6).
            msg.extend_from_slice(&[0u8; 12]);
            finalize_nlmsg(&mut msg)?;
            Ok(msg)
        },
        |slice, seq, out| {
            parse_dump(slice, seq, RTM_NEWROUTE, "RTM_GETROUTE dump", out, |body| {
                parse_rtmsg_inner(body, only_main_unicast)
            })
        },
    )
}

/// Send the dump request `request(seq)` and collect every entry `parse` decodes
/// until the dump ends, retrying the whole dump (up to 3 times) when the kernel
/// flags it inconsistent (`NLM_F_DUMP_INTR`).
pub(crate) fn run_dump<T>(
    sock: &OwnedFd,
    ctx: &str,
    request: impl Fn(u32) -> Result<Vec<u8>, CniError>,
    parse: impl Fn(&[u8], u32, &mut Vec<T>) -> Result<RouteDumpProgress, CniError>,
) -> Result<Vec<T>, CniError> {
    let mut recv_buf = vec![0u8; 32768];
    for _attempt in 0..MAX_DUMP_RETRIES {
        let seq = next_seq();
        let msg = request(seq)?;
        rustix::net::send(sock, &msg, SendFlags::empty())
            .map_err(|e| CniError::netlink(ctx, format!("send failed: {e}")))?;

        let mut out = Vec::new();
        let mut dump_interrupted = false;
        loop {
            let (n, _) = rustix::net::recv(sock, &mut recv_buf, RecvFlags::empty())
                .map_err(|e| CniError::netlink(ctx, format!("recv failed: {e}")))?;
            if n == 0 {
                return Err(CniError::netlink(ctx, "unexpected EOF during dump"));
            }
            let slice = recv_buf.get(..n).unwrap_or(&recv_buf);
            let progress = parse(slice, seq, &mut out)?;
            dump_interrupted |= progress.interrupted;
            if progress.done {
                break;
            }
        }
        if !dump_interrupted {
            return Ok(out);
        }
    }
    Err(CniError::netlink(
        ctx,
        "kernel reported NLM_F_DUMP_INTR (inconsistent dump after retries)",
    ))
}

/// Decode a `struct rtmsg` + `RTA_*` attributes body (`RTM_NEWROUTE`). `None` for
/// a truncated header or a family other than `AF_INET`/`AF_INET6`.
pub fn parse_rtmsg(body: &[u8]) -> Option<KernelRoute> {
    parse_rtmsg_inner(body, false)
}

fn parse_rtmsg_inner(body: &[u8], only_main_unicast: bool) -> Option<KernelRoute> {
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
    if only_main_unicast && route_type != RTN_UNICAST {
        return None;
    }
    let attrs = body.get(12..).unwrap_or(&[]);
    let mut table = u32::from(table_byte);
    let mut dst = None;
    let mut gateway = None;
    let mut oif = None;
    let mut prefsrc = None;
    let mut priority = None;
    let mut mtu = None;

    for (rta_type_raw, payload) in nla_iter(attrs) {
        let word = <[u8; 4]>::try_from(payload).ok().map(u32::from_ne_bytes);
        match rta_type_raw & NLA_TYPE_MASK {
            RTA_DST => dst = decode_ip(family, payload),
            RTA_GATEWAY => gateway = decode_ip(family, payload),
            RTA_PREFSRC => prefsrc = decode_ip(family, payload),
            RTA_OIF if word.is_some() => oif = word,
            RTA_PRIORITY if word.is_some() => priority = word,
            RTA_TABLE => {
                if let Some(t) = word {
                    table = t;
                }
            }
            RTA_METRICS => mtu = decode_rtax_mtu(payload),
            _ => {}
        }
    }

    if only_main_unicast && table != u32::from(RT_TABLE_MAIN) {
        return None;
    }

    let raw_attrs = if attrs.is_empty() {
        Box::default()
    } else {
        Box::from(attrs)
    };

    Some(KernelRoute {
        family,
        dst_len,
        src_len,
        tos,
        table,
        protocol,
        scope,
        route_type,
        flags: u32::from_ne_bytes([f0, f1, f2, f3]),
        dst,
        gateway,
        oif,
        prefsrc,
        priority,
        mtu,
        raw_attrs,
    })
}

pub(crate) fn decode_ip(family: u8, bytes: &[u8]) -> Option<IpAddr> {
    match family {
        AF_INET => <[u8; 4]>::try_from(bytes)
            .ok()
            .map(|o| IpAddr::V4(Ipv4Addr::from(o))),
        AF_INET6 => <[u8; 16]>::try_from(bytes)
            .ok()
            .map(|o| IpAddr::V6(Ipv6Addr::from(o))),
        _ => None,
    }
}

/// First `RTAX_MTU` (≥ 4-byte payload) in a nested `RTA_METRICS` payload.
pub fn decode_rtax_mtu(metrics_payload: &[u8]) -> Option<u32> {
    nla_iter(metrics_payload)
        .find(|(kind, payload)| kind & NLA_TYPE_MASK == RTAX_MTU && payload.len() >= 4)
        .and_then(|(_, payload)| payload.first_chunk::<4>().map(|b| u32::from_ne_bytes(*b)))
}

/// Re-encode an `RTA_METRICS` payload with every `RTAX_MTU` replaced by (or, if
/// absent, extended with) `max_mtu`, preserving all other well-formed metrics.
pub fn rebuild_metrics_with_mtu(
    existing: Option<&[u8]>,
    max_mtu: u32,
) -> Result<Vec<u8>, CniError> {
    let mut out = Vec::new();
    let mut replaced = false;
    for (kind_raw, payload) in nla_iter(existing.unwrap_or(&[])) {
        if kind_raw & NLA_TYPE_MASK == RTAX_MTU {
            push_nla(&mut out, RTAX_MTU, &max_mtu.to_ne_bytes())?;
            replaced = true;
        } else {
            push_nla(&mut out, kind_raw, payload)?;
        }
    }
    if !replaced {
        push_nla(&mut out, RTAX_MTU, &max_mtu.to_ne_bytes())?;
    }
    Ok(out)
}

fn list_links_on(sock: &OwnedFd) -> Result<Vec<KernelLinkInfo>, CniError> {
    run_dump(
        sock,
        "RTM_GETLINK dump",
        |seq| {
            let mut msg = Vec::with_capacity(32);
            push_nlmsghdr(&mut msg, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, seq);
            // struct ifinfomsg (16 zero bytes) -> all families/interfaces.
            msg.extend_from_slice(&[0u8; 16]);
            finalize_nlmsg(&mut msg)?;
            Ok(msg)
        },
        |slice, seq, out| {
            parse_dump(
                slice,
                seq,
                RTM_NEWLINK,
                "RTM_GETLINK dump",
                out,
                parse_ifinfomsg,
            )
        },
    )
}

/// Summary of a main-table unicast kernel route whose `RTAX_MTU` was updated
/// by [`clamp_routed_mtu_detailed`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ClampedRoute {
    pub(crate) family: u8,
    pub(crate) dst: Option<IpAddr>,
    pub(crate) dst_len: u8,
    pub(crate) gateway: Option<IpAddr>,
    pub(crate) priority: Option<u32>,
    pub(crate) mtu: u32,
}

/// Decide the replacement `RTAX_MTU` for a routed/default main-table route, or
/// `None` when the route should be left untouched.
///
/// Never raises a route's effective MTU above either an explicit `RTAX_MTU` or
/// its outgoing interface's `IFLA_MTU`:
/// - When `route_mtu` is unset (`None` or `Some(0)`), the kernel inherits
///   `oif_mtu`. `RTAX_MTU` is installed only when `oif_mtu` exceeds `max_mtu`
///   (or is unavailable, preserving the fallback when `RTA_OIF` is absent).
/// - When `route_mtu` is already `<= min(max_mtu, oif_mtu)`, the route is left
///   untouched so explicit lower MTUs and all other attributes stay intact.
/// - When `route_mtu` exceeds `min(max_mtu, oif_mtu)`, it is lowered to
///   `min(max_mtu, oif_mtu)`.
#[must_use]
pub(crate) fn planned_route_mtu(
    route_mtu: Option<u32>,
    oif_mtu: Option<u32>,
    max_mtu: u32,
) -> Option<u32> {
    if max_mtu == 0 {
        return None;
    }
    let oif = oif_mtu.filter(|&m| m > 0);
    let target = oif.map_or(max_mtu, |d| max_mtu.min(d));
    match route_mtu.filter(|&m| m > 0) {
        Some(m) if m <= target => None,
        Some(_) => Some(target),
        None => match oif {
            Some(d) if d <= max_mtu => None,
            _ => Some(target),
        },
    }
}

/// Clamp per-route `RTAX_MTU` to at most `min(max_mtu, oif_mtu)` on routed /
/// default unicast main-table routes in the caller's current network namespace
/// (ADR-023), without raising routes above their egress link's MTU or an
/// explicit lower `RTAX_MTU`.
///
/// Leaving pod `veth` device MTU at 1500 preserves intra-node GSO/GRO while
/// ensuring routed / cross-node traffic over `tailscale0` honors `RTAX_MTU=1280`.
/// Returns the number of routes updated.
pub(crate) fn clamp_routed_mtu(max_mtu: u32) -> Result<usize, CniError> {
    clamp_routed_mtu_detailed(max_mtu).map(|clamped| clamped.len())
}

/// Same as [`clamp_routed_mtu`], returning the routes that were actually
/// updated so callers can mirror kernel changes into `CniResult.routes` without
/// stamping untouched routes.
pub(crate) fn clamp_routed_mtu_detailed(max_mtu: u32) -> Result<Vec<ClampedRoute>, CniError> {
    if max_mtu == 0 {
        return Ok(Vec::new());
    }
    let sock = open_route_socket()?;
    let routes = list_routes_on_inner(&sock, true)?;
    if !routes.iter().any(|r| r.dst_len == 0 || r.gateway.is_some()) {
        return Ok(Vec::new());
    }
    let link_mtus: BTreeMap<u32, u32> = list_links_on(&sock)?
        .into_iter()
        .filter_map(|link| link.mtu.filter(|&m| m > 0).map(|m| (link.index, m)))
        .collect();
    let mut clamped = Vec::new();

    for route in routes {
        // Clamp unicast routes in main table that leave the pod via a gateway or default route.
        let is_routed = route.dst_len == 0 || route.gateway.is_some();
        if !is_routed {
            continue;
        }
        let oif_mtu = route.oif.and_then(|idx| link_mtus.get(&idx).copied());
        let Some(target_mtu) = planned_route_mtu(route.mtu, oif_mtu, max_mtu) else {
            continue;
        };

        replace_route_mtu(&sock, &route, target_mtu)?;
        clamped.push(ClampedRoute {
            family: route.family,
            dst: route.dst,
            dst_len: route.dst_len,
            gateway: route.gateway,
            priority: route.priority,
            mtu: target_mtu,
        });
    }

    Ok(clamped)
}

fn replace_route_mtu(sock: &OwnedFd, route: &KernelRoute, max_mtu: u32) -> Result<(), CniError> {
    let seq = next_seq();
    let msg = encode_route_replace(route, max_mtu, seq)?;
    send_and_expect_ack(sock, &msg, seq, "replace route with RTAX_MTU")
}

/// Encode the `RTM_NEWROUTE` (`NLM_F_REPLACE | NLM_F_CREATE | NLM_F_ACK`) request
/// that re-installs `route` with its metrics' `RTAX_MTU` set to `max_mtu`,
/// preserving every other attribute verbatim except kernel-computed
/// `RTA_CACHEINFO` / `RTA_EXPIRES`.
pub fn encode_route_replace(
    route: &KernelRoute,
    max_mtu: u32,
    seq: u32,
) -> Result<Vec<u8>, CniError> {
    let mut msg = Vec::with_capacity(128);
    push_nlmsghdr(
        &mut msg,
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE | NLM_F_CREATE,
        seq,
    );

    // struct rtmsg (12 bytes)
    let rtm_table_byte = u8::try_from(route.table).unwrap_or(RT_TABLE_UNSPEC);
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
    for (rta_type_raw, payload) in nla_iter(&route.raw_attrs) {
        let rta_type = rta_type_raw & NLA_TYPE_MASK;
        if rta_type == RTA_METRICS {
            existing_metrics = Some(payload);
            continue;
        }
        // Skip kernel-computed cacheinfo / expires attributes on replace.
        if rta_type == RTA_CACHEINFO || rta_type == RTA_EXPIRES {
            continue;
        }
        push_nla(&mut msg, rta_type_raw, payload)?;
    }

    let metrics_payload = rebuild_metrics_with_mtu(existing_metrics, max_mtu)?;
    push_nla(&mut msg, RTA_METRICS | NLA_F_NESTED, &metrics_payload)?;

    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

/// List all IPv4 and IPv6 kernel routes (every table) in the caller's
/// current network namespace.
///
/// # Errors
/// [`CniError`] on a netlink failure.
pub fn list_host_routes() -> Result<Vec<KernelRoute>, CniError> {
    list_routes()
}

/// Encode the `RTM_NEWROUTE` (`NLM_F_CREATE | NLM_F_REPLACE`) request for the
/// main-table IPv4 route `dst/dst_len via gateway` tagged `protocol`, or
/// (`gateway == None`) the `RTM_DELROUTE` request removing the main-table
/// IPv4 route to `dst/dst_len` only if it carries `protocol`.
///
/// # Errors
/// [`CniError`] for a prefix length over 32.
pub fn encode_ipv4_owned_route(
    dst: Ipv4Addr,
    dst_len: u8,
    gateway: Option<Ipv4Addr>,
    protocol: u8,
    seq: u32,
) -> Result<Vec<u8>, CniError> {
    if dst_len > 32 {
        return Err(CniError::netlink(
            "encode IPv4 route",
            format!("prefix length {dst_len} > 32"),
        ));
    }
    let mut msg = Vec::with_capacity(48);
    let (msg_type, flags, scope, route_type) = match gateway {
        Some(_) => (
            RTM_NEWROUTE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            RT_SCOPE_UNIVERSE,
            RTN_UNICAST,
        ),
        // Like `ip route del`: any scope, any type, but only `protocol`.
        None => (RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, RT_SCOPE_NOWHERE, 0),
    };
    push_nlmsghdr(&mut msg, msg_type, flags, seq);
    // struct rtmsg (12 bytes)
    msg.push(AF_INET);
    msg.push(dst_len);
    msg.push(0); // src_len
    msg.push(0); // tos
    msg.push(RT_TABLE_MAIN);
    msg.push(protocol);
    msg.push(scope);
    msg.push(route_type);
    msg.extend_from_slice(&0u32.to_ne_bytes());
    push_nla(&mut msg, RTA_DST, &dst.octets())?;
    if let Some(gw) = gateway {
        push_nla(&mut msg, RTA_GATEWAY, &gw.octets())?;
    }
    finalize_nlmsg(&mut msg)?;
    Ok(msg)
}

/// Install or replace the main-table IPv4 route `dst/dst_len via gateway`
/// tagged `protocol` in the caller's current network namespace. The kernel
/// rejects a `gateway` that is not on a directly connected subnet
/// (`ENETUNREACH`).
///
/// # Errors
/// [`CniError`] on a netlink failure or kernel rejection.
pub fn replace_ipv4_owned_route(
    dst: Ipv4Addr,
    dst_len: u8,
    gateway: Ipv4Addr,
    protocol: u8,
) -> Result<(), CniError> {
    let sock = open_route_socket()?;
    let seq = next_seq();
    let msg = encode_ipv4_owned_route(dst, dst_len, Some(gateway), protocol, seq)?;
    send_and_expect_ack(&sock, &msg, seq, "replace owned IPv4 route")
}

/// Delete the main-table IPv4 route to `dst/dst_len` only if it carries
/// `protocol` (a route someone else installed is never touched: the kernel
/// answers `ESRCH`).
///
/// # Errors
/// [`CniError`] on a netlink failure or kernel rejection.
pub fn delete_ipv4_owned_route(dst: Ipv4Addr, dst_len: u8, protocol: u8) -> Result<(), CniError> {
    let sock = open_route_socket()?;
    let seq = next_seq();
    let msg = encode_ipv4_owned_route(dst, dst_len, None, protocol, seq)?;
    send_and_expect_ack(&sock, &msg, seq, "delete owned IPv4 route")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_route_requests_carry_dst_gateway_protocol_and_main_table() {
        let dst = Ipv4Addr::new(10, 244, 1, 0);
        let gw = Ipv4Addr::new(192, 168, 1, 12);
        let add = encode_ipv4_owned_route(dst, 24, Some(gw), 82, 7).expect("encode add");
        // nlmsghdr (16) + rtmsg (12) + RTA_DST (8) + RTA_GATEWAY (8).
        assert_eq!(add.len(), 44);
        let msg = nl_messages(&add)
            .next()
            .expect("one message")
            .expect("well-formed");
        assert_eq!(msg.msg_type, RTM_NEWROUTE);
        assert_eq!(msg.seq, 7);
        assert_ne!(msg.flags & NLM_F_REPLACE, 0);
        let route = parse_rtmsg(msg.payload).expect("rtmsg");
        assert_eq!(
            (
                route.family,
                route.dst_len,
                route.table,
                route.protocol,
                route.scope,
                route.route_type
            ),
            (
                AF_INET,
                24,
                u32::from(RT_TABLE_MAIN),
                82,
                RT_SCOPE_UNIVERSE,
                RTN_UNICAST
            )
        );
        assert_eq!(route.dst, Some(IpAddr::V4(dst)));
        assert_eq!(route.gateway, Some(IpAddr::V4(gw)));

        let del = encode_ipv4_owned_route(dst, 24, None, 82, 8).expect("encode del");
        assert_eq!(del.len(), 36);
        let msg = nl_messages(&del)
            .next()
            .expect("one message")
            .expect("well-formed");
        assert_eq!(msg.msg_type, RTM_DELROUTE);
        let route = parse_rtmsg(msg.payload).expect("rtmsg");
        assert_eq!((route.protocol, route.scope), (82, RT_SCOPE_NOWHERE));
        assert_eq!(route.gateway, None);
        assert!(encode_ipv4_owned_route(dst, 33, None, 82, 9).is_err());
    }

    #[test]
    fn planned_route_mtu_never_raises_above_oif_or_explicit_lower() {
        // Unset route MTU on a narrower egress device (e.g. ptp mtu 1230 over rk.vxlan
        // while tailscale0 is 1280) must be left untouched so kernel inherits 1230.
        assert_eq!(planned_route_mtu(None, Some(1230), 1280), None);
        assert_eq!(planned_route_mtu(None, Some(1280), 1280), None);
        assert_eq!(planned_route_mtu(Some(0), Some(1230), 1280), None);

        // Unset route MTU on a wider egress device (ADR-023: 1500-MTU veth) clamps to max_mtu.
        assert_eq!(planned_route_mtu(None, Some(1500), 1280), Some(1280));
        assert_eq!(planned_route_mtu(Some(0), Some(1500), 1280), Some(1280));

        // Explicit lower route MTU is always preserved.
        assert_eq!(planned_route_mtu(Some(1200), Some(1230), 1280), None);
        assert_eq!(planned_route_mtu(Some(1200), Some(1500), 1280), None);
        assert_eq!(planned_route_mtu(Some(1230), Some(1230), 1280), None);
        assert_eq!(planned_route_mtu(Some(1280), Some(1500), 1280), None);

        // Explicit route MTU above min(max_mtu, oif_mtu) clamps down to min(max_mtu, oif_mtu).
        assert_eq!(planned_route_mtu(Some(1280), Some(1230), 1280), Some(1230));
        assert_eq!(planned_route_mtu(Some(1400), Some(1230), 1280), Some(1230));
        assert_eq!(planned_route_mtu(Some(1400), Some(1500), 1280), Some(1280));

        // Missing/zero oif_mtu preserves prior fallback; zero max_mtu is a no-op.
        assert_eq!(planned_route_mtu(None, None, 1280), Some(1280));
        assert_eq!(planned_route_mtu(None, Some(0), 1280), Some(1280));
        assert_eq!(planned_route_mtu(Some(1200), None, 1280), None);
        assert_eq!(planned_route_mtu(Some(1400), None, 1280), Some(1280));
        assert_eq!(planned_route_mtu(None, Some(1500), 0), None);
        assert_eq!(planned_route_mtu(Some(1400), Some(1500), 0), None);
    }

    #[test]
    fn encode_route_replace_preserves_sibling_metrics_and_prefsrc() {
        const RTAX_ADVMSS: u16 = 8;
        const RTAX_INITCWND: u16 = 11;

        let mut body = Vec::new();
        // struct rtmsg: AF_INET, /24, src_len=0, tos=0, main(254), static(4), universe(0), unicast(1), flags=0
        body.extend_from_slice(&[
            AF_INET,
            24,
            0,
            0,
            RT_TABLE_MAIN,
            4,
            RT_SCOPE_UNIVERSE,
            RTN_UNICAST,
        ]);
        body.extend_from_slice(&0u32.to_ne_bytes());
        push_nla(&mut body, RTA_DST, &[10, 42, 1, 0]).unwrap();
        push_nla(&mut body, RTA_GATEWAY, &[10, 42, 1, 1]).unwrap();
        push_nla(&mut body, RTA_PREFSRC, &[10, 42, 1, 2]).unwrap();
        push_nla(&mut body, RTA_OIF, &2u32.to_ne_bytes()).unwrap();
        let mut metrics = Vec::new();
        push_nla(&mut metrics, RTAX_MTU, &1280u32.to_ne_bytes()).unwrap();
        push_nla(&mut metrics, RTAX_ADVMSS, &1100u32.to_ne_bytes()).unwrap();
        push_nla(&mut metrics, RTAX_INITCWND, &10u32.to_ne_bytes()).unwrap();
        push_nla(&mut body, RTA_METRICS | NLA_F_NESTED, &metrics).unwrap();
        push_nla(&mut body, RTA_CACHEINFO, &[0u8; 32]).unwrap();

        let route = parse_rtmsg(&body).expect("parse route");
        assert_eq!(route.mtu, Some(1280));
        assert_eq!(route.oif, Some(2));
        assert_eq!(route.prefsrc, Some(IpAddr::V4(Ipv4Addr::new(10, 42, 1, 2))));

        let encoded = encode_route_replace(&route, 1230, 42).expect("encode replace");
        let msg = nl_messages(&encoded).next().unwrap().unwrap();
        let reparsed = parse_rtmsg(msg.payload).expect("reparse");
        assert_eq!(reparsed.mtu, Some(1230));
        assert_eq!(reparsed.prefsrc, route.prefsrc);
        assert_eq!(reparsed.gateway, route.gateway);
        assert_eq!(reparsed.oif, route.oif);

        let mut seen_metrics = Vec::new();
        let mut saw_cacheinfo = false;
        for (kind, payload) in nla_iter(&reparsed.raw_attrs) {
            match kind & NLA_TYPE_MASK {
                RTA_METRICS => {
                    for (mk, mp) in nla_iter(payload) {
                        let val = u32::from_ne_bytes(*mp.first_chunk::<4>().unwrap());
                        seen_metrics.push((mk & NLA_TYPE_MASK, val));
                    }
                }
                RTA_CACHEINFO => saw_cacheinfo = true,
                _ => {}
            }
        }
        assert!(!saw_cacheinfo);
        assert_eq!(
            seen_metrics,
            vec![(RTAX_MTU, 1230), (RTAX_ADVMSS, 1100), (RTAX_INITCWND, 10)]
        );
    }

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
        assert!(decode_nlmsg_done_error("dump", &0i32.to_ne_bytes()).is_ok());
        assert!(decode_nlmsg_done_error("dump", &(-12i32).to_ne_bytes()).is_err());

        // -ENODEV maps to Missing; other kernel errors like -EPERM (-1) return Err.
        assert_eq!(
            classify_getlink_error("eth0", &(-ENODEV).to_ne_bytes()).unwrap(),
            LinkLookup::Missing
        );
        assert!(classify_getlink_error("eth0", &(-1i32).to_ne_bytes()).is_err());
    }

    #[test]
    fn hostile_errno_i32_min_does_not_overflow_negation() {
        // Regression (proptest_parsers): `-errno` on an untrusted `i32::MIN` errno
        // overflowed (a panic under debug overflow checks / `panic = "abort"`).
        let min = i32::MIN.to_ne_bytes();
        assert!(decode_nlmsg_done_error("dump", &min).is_err());
        assert!(classify_getlink_error("eth0", &min).is_err());
        let mut ack = Vec::new();
        push_nlmsghdr(&mut ack, NLMSG_ERROR, 0, 7);
        ack.extend_from_slice(&min);
        finalize_nlmsg(&mut ack).unwrap();
        assert!(parse_ack(&ack, 7, "ack").is_err());
        let mut routes = Vec::new();
        assert!(parse_route_dump(&ack, 7, &mut routes).is_err());
    }

    #[test]
    fn live_kernel_route_dump_and_lo_lookup_parse_cleanly() {
        // Exercises the extracted parsers against the real kernel (unprivileged
        // `RTM_GETLINK` / `RTM_GETROUTE`); skipped where netlink sockets are denied.
        let Ok(sock) = open_route_socket() else {
            return;
        };
        if let Ok(Some(lo)) = get_link_info_on(&sock, "lo") {
            assert!(lo.index > 0);
        }
        if let Ok(routes) = list_routes_on(&sock) {
            assert!(
                routes
                    .iter()
                    .all(|r| r.family == AF_INET || r.family == AF_INET6)
            );
        }
        assert!(matches!(
            get_link_info_on(&sock, "rk-no-such-if0"),
            Ok(None) | Err(_)
        ));
    }
}
