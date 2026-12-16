//! Layer-2 announcement frames: ARP (IPv4) and NDP neighbour
//! solicitation / advertisement (IPv6), parsed and built as raw Ethernet II
//! frames for an `AF_PACKET` socket.
//!
//! Everything here is pure and bounds-checked: a parser returns `None` on any
//! frame it does not fully understand, so a hostile or malformed frame can
//! never make the speaker answer. [`respond`] is the whole decision a
//! speaker makes per received frame: it answers only for an announced
//! address, only to a well-formed request, and never to its own frames.
//!
//! * ARP: a request (`oper 1`) for an announced address gets a unicast reply
//!   from the interface's MAC; RFC 5227 probes (sender `0.0.0.0`) are
//!   answered too, which is how a prober learns the address is taken.
//!   [`garp`] builds the RFC 5227 announcement (`spa == tpa`) sent when a
//!   node starts announcing, so clients update their caches at once.
//! * NDP: a neighbour solicitation (hop limit 255, valid ICMPv6 checksum,
//!   target announced) gets a solicited, override advertisement carrying the
//!   target link-layer address; duplicate address detection (source `::`) is
//!   answered to all-nodes. [`unsolicited_na`] is the IPv6 announcement.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A MAC address.
pub type Mac = [u8; 6];

/// Ethernet broadcast.
pub const BROADCAST: Mac = [0xff; 6];

/// `aa:bb:cc:dd:ee:ff`.
#[must_use]
pub fn mac_string(mac: Mac) -> String {
    let [a, b, c, d, e, f] = mac;
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}
/// `ETH_P_ARP`.
pub const ETHERTYPE_ARP: u16 = 0x0806;
/// `ETH_P_IPV6`.
pub const ETHERTYPE_IPV6: u16 = 0x86dd;
/// Ethernet header length.
pub const ETH_HLEN: usize = 14;
/// ARP-over-Ethernet frame length (without padding).
pub const ARP_FRAME_LEN: usize = ETH_HLEN + 28;
/// IPv6 header length.
const IPV6_HLEN: usize = 40;
/// ICMPv6 next-header value.
const NEXT_HEADER_ICMPV6: u8 = 58;
/// ICMPv6 neighbour solicitation.
const ICMPV6_NS: u8 = 135;
/// ICMPv6 neighbour advertisement.
const ICMPV6_NA: u8 = 136;
/// NA frame length: Ethernet + IPv6 + NA (24) + target link-layer option (8).
pub const NA_FRAME_LEN: usize = ETH_HLEN + IPV6_HLEN + 32;
/// IPv6 all-nodes multicast.
pub const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);

/// A parsed ARP request.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ArpRequest {
    /// Sender hardware address.
    pub sender_mac: Mac,
    /// Sender protocol address (`0.0.0.0` for an RFC 5227 probe).
    pub sender_ip: Ipv4Addr,
    /// The address asked for.
    pub target_ip: Ipv4Addr,
}

/// A parsed neighbour solicitation.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NeighborSolicitation {
    /// The soliciting host's MAC (its source link-layer option, else the
    /// Ethernet source).
    pub sender_mac: Mac,
    /// IPv6 source (`::` for duplicate address detection).
    pub sender_ip: Ipv6Addr,
    /// The address asked for.
    pub target: Ipv6Addr,
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at + 2)?;
    Some(u16::from_be_bytes([*s.first()?, *s.get(1)?]))
}

fn arr<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..at + N)?.try_into().ok()
}

/// The Ethernet source of `frame`.
#[must_use]
pub fn eth_source(frame: &[u8]) -> Option<Mac> {
    arr(frame, 6)
}

/// Parses an ARP request for an IPv4 address.
#[must_use]
pub fn parse_arp_request(frame: &[u8]) -> Option<ArpRequest> {
    if be16(frame, 12)? != ETHERTYPE_ARP {
        return None;
    }
    let a = frame.get(ETH_HLEN..ARP_FRAME_LEN)?;
    // htype 1 (Ethernet), ptype IPv4, hlen 6, plen 4, oper 1 (request).
    if be16(a, 0)? != 1 || be16(a, 2)? != 0x0800 || *a.get(4)? != 6 || *a.get(5)? != 4 {
        return None;
    }
    if be16(a, 6)? != 1 {
        return None;
    }
    Some(ArpRequest {
        sender_mac: arr(a, 8)?,
        sender_ip: Ipv4Addr::from(arr::<4>(a, 14)?),
        target_ip: Ipv4Addr::from(arr::<4>(a, 24)?),
    })
}

fn arp_frame(eth_dst: Mac, src: Mac, oper: u16, spa: Ipv4Addr, tha: Mac, tpa: Ipv4Addr) -> Vec<u8> {
    let mut f = Vec::with_capacity(ARP_FRAME_LEN);
    f.extend_from_slice(&eth_dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    f.extend_from_slice(&1u16.to_be_bytes());
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    f.extend_from_slice(&[6, 4]);
    f.extend_from_slice(&oper.to_be_bytes());
    f.extend_from_slice(&src);
    f.extend_from_slice(&spa.octets());
    f.extend_from_slice(&tha);
    f.extend_from_slice(&tpa.octets());
    f
}

/// The unicast reply to `req` claiming `req.target_ip` for `mac`.
#[must_use]
pub fn arp_reply(mac: Mac, req: &ArpRequest) -> Vec<u8> {
    arp_frame(
        req.sender_mac,
        mac,
        2,
        req.target_ip,
        req.sender_mac,
        req.sender_ip,
    )
}

/// An RFC 5227 ARP announcement of `ip` at `mac` (broadcast request with
/// sender and target address both `ip`).
#[must_use]
pub fn garp(mac: Mac, ip: Ipv4Addr) -> Vec<u8> {
    arp_frame(BROADCAST, mac, 1, ip, [0; 6], ip)
}

/// The Ethernet multicast MAC of an IPv6 multicast address (`33:33` + its
/// last 32 bits).
#[must_use]
pub fn ipv6_multicast_mac(group: Ipv6Addr) -> Mac {
    let o = group.octets();
    [0x33, 0x33, o[12], o[13], o[14], o[15]]
}

/// The solicited-node multicast group of `ip` (`ff02::1:ffXX:XXXX`), which a
/// speaker joins to receive solicitations for it.
#[must_use]
pub fn solicited_node(ip: Ipv6Addr) -> Ipv6Addr {
    let o = ip.octets();
    Ipv6Addr::from([
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, o[13], o[14], o[15],
    ])
}

/// The ICMPv6 checksum of `msg` (with its checksum field zeroed) between
/// `src` and `dst` (RFC 8200 §8.1 pseudo-header).
#[must_use]
pub fn icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, msg: &[u8]) -> u16 {
    let mut sum: u64 = 0;
    let mut add = |bytes: &[u8]| {
        for pair in bytes.chunks(2) {
            let hi = u64::from(pair.first().copied().unwrap_or(0));
            let lo = u64::from(pair.get(1).copied().unwrap_or(0));
            sum += (hi << 8) | lo;
        }
    };
    add(&src.octets());
    add(&dst.octets());
    let len = u32::try_from(msg.len()).unwrap_or(u32::MAX);
    add(&len.to_be_bytes());
    add(&[0, 0, 0, NEXT_HEADER_ICMPV6]);
    add(msg);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    // `sum` now fits 16 bits.
    !u16::try_from(sum).unwrap_or(0xffff)
}

/// Parses a neighbour solicitation (no extension headers; hop limit 255;
/// valid checksum; RFC 4861 §7.1.1 checks).
#[must_use]
pub fn parse_ns(frame: &[u8]) -> Option<NeighborSolicitation> {
    if be16(frame, 12)? != ETHERTYPE_IPV6 {
        return None;
    }
    let ip = frame.get(ETH_HLEN..)?;
    let hdr = ip.get(..IPV6_HLEN)?;
    if hdr.first()? >> 4 != 6 || *hdr.get(6)? != NEXT_HEADER_ICMPV6 || *hdr.get(7)? != 255 {
        return None;
    }
    let payload_len = usize::from(be16(hdr, 4)?);
    let msg = ip.get(IPV6_HLEN..IPV6_HLEN + payload_len)?;
    if msg.len() < 24 || *msg.first()? != ICMPV6_NS || *msg.get(1)? != 0 {
        return None;
    }
    let src = Ipv6Addr::from(arr::<16>(hdr, 8)?);
    let dst = Ipv6Addr::from(arr::<16>(hdr, 24)?);
    let mut zeroed = msg.to_vec();
    let want = be16(msg, 2)?;
    if let Some(c) = zeroed.get_mut(2..4) {
        c.copy_from_slice(&[0, 0]);
    }
    if icmpv6_checksum(src, dst, &zeroed) != want {
        return None;
    }
    let target = Ipv6Addr::from(arr::<16>(msg, 8)?);
    if target.is_multicast() {
        return None;
    }
    // Options: find a source link-layer address (type 1); a zero-length
    // option is invalid (RFC 4861 §4.6).
    let mut opts = msg.get(24..)?;
    let mut sllao = None;
    while !opts.is_empty() {
        let kind = *opts.first()?;
        let len = usize::from(*opts.get(1)?) * 8;
        if len == 0 {
            return None;
        }
        let opt = opts.get(..len)?;
        if kind == 1 && len == 8 {
            sllao = arr::<6>(opt, 2);
        }
        opts = opts.get(len..)?;
    }
    // DAD solicitations (source `::`) must go to a solicited-node group and
    // carry no source link-layer option.
    if src.is_unspecified() && (sllao.is_some() || dst != solicited_node(target)) {
        return None;
    }
    Some(NeighborSolicitation {
        sender_mac: sllao.or_else(|| eth_source(frame))?,
        sender_ip: src,
        target,
    })
}

fn na_frame(eth_dst: Mac, mac: Mac, target: Ipv6Addr, dst: Ipv6Addr, solicited: bool) -> Vec<u8> {
    let mut msg = Vec::with_capacity(32);
    msg.extend_from_slice(&[ICMPV6_NA, 0, 0, 0]);
    // R = 0, S = solicited, O = 1.
    let flags: u8 = if solicited { 0x60 } else { 0x20 };
    msg.extend_from_slice(&[flags, 0, 0, 0]);
    msg.extend_from_slice(&target.octets());
    msg.extend_from_slice(&[2, 1]);
    msg.extend_from_slice(&mac);
    let sum = icmpv6_checksum(target, dst, &msg);
    if let Some(c) = msg.get_mut(2..4) {
        c.copy_from_slice(&sum.to_be_bytes());
    }
    let mut f = Vec::with_capacity(NA_FRAME_LEN);
    f.extend_from_slice(&eth_dst);
    f.extend_from_slice(&mac);
    f.extend_from_slice(&ETHERTYPE_IPV6.to_be_bytes());
    f.extend_from_slice(&[0x60, 0, 0, 0]);
    let len = u16::try_from(msg.len()).unwrap_or(u16::MAX);
    f.extend_from_slice(&len.to_be_bytes());
    f.extend_from_slice(&[NEXT_HEADER_ICMPV6, 255]);
    f.extend_from_slice(&target.octets());
    f.extend_from_slice(&dst.octets());
    f.extend_from_slice(&msg);
    f
}

/// The advertisement answering `ns` for `mac`: unicast and solicited, or to
/// all-nodes (not solicited) for duplicate address detection.
#[must_use]
pub fn neighbor_advertisement(mac: Mac, ns: &NeighborSolicitation) -> Vec<u8> {
    if ns.sender_ip.is_unspecified() {
        return unsolicited_na(mac, ns.target);
    }
    na_frame(ns.sender_mac, mac, ns.target, ns.sender_ip, true)
}

/// An unsolicited override advertisement of `ip` at `mac` to all-nodes (the
/// IPv6 announcement).
#[must_use]
pub fn unsolicited_na(mac: Mac, ip: Ipv6Addr) -> Vec<u8> {
    na_frame(ipv6_multicast_mac(ALL_NODES), mac, ip, ALL_NODES, false)
}

/// The announcement frame of `ip` ([`garp`] or [`unsolicited_na`]).
#[must_use]
pub fn announcement(mac: Mac, ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => garp(mac, v4),
        IpAddr::V6(v6) => unsolicited_na(mac, v6),
    }
}

/// The speaker's answer to one received `frame`, or `None`: only for a
/// well-formed request for an `announced` address, never for a frame this
/// interface (`mac`) sent itself.
#[must_use]
pub fn respond(frame: &[u8], mac: Mac, announced: &BTreeSet<IpAddr>) -> Option<Vec<u8>> {
    if eth_source(frame)? == mac {
        return None;
    }
    if let Some(req) = parse_arp_request(frame) {
        if req.sender_mac == mac || !announced.contains(&IpAddr::V4(req.target_ip)) {
            return None;
        }
        return Some(arp_reply(mac, &req));
    }
    let ns = parse_ns(frame)?;
    if ns.sender_mac == mac || !announced.contains(&IpAddr::V6(ns.target)) {
        return None;
    }
    Some(neighbor_advertisement(mac, &ns))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn known_checksum_vector() {
        // An NA from fe80::1 to ff02::1 with target fe80::1, built here and
        // verified by summing the whole message including the checksum: the
        // one's-complement sum of a correct message is 0xffff.
        let f = unsolicited_na([2, 0, 0, 0, 0, 1], "fe80::1".parse().unwrap());
        let msg = &f[ETH_HLEN + IPV6_HLEN..];
        assert_eq!(
            icmpv6_checksum("fe80::1".parse().unwrap(), ALL_NODES, msg),
            0
        );
        assert_eq!(f.len(), NA_FRAME_LEN);
    }

    #[test]
    fn solicited_node_groups() {
        let ip: Ipv6Addr = "fd00::abcd:1234".parse().unwrap();
        assert_eq!(
            solicited_node(ip),
            "ff02::1:ffcd:1234".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(
            ipv6_multicast_mac(solicited_node(ip)),
            [0x33, 0x33, 0xff, 0xcd, 0x12, 0x34]
        );
    }
}
