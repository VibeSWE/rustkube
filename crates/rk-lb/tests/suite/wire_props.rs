//! Property tests of the ARP / NDP codec and the speaker's per-frame
//! decision: it answers exactly the well-formed requests for announced
//! addresses, with frames an independent decoder accepts, and arbitrary
//! bytes never produce an answer for an address that is not announced.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;
use rk_lb::wire::{
    ALL_NODES, ARP_FRAME_LEN, ETH_HLEN, Mac, NA_FRAME_LEN, icmpv6_checksum, ipv6_multicast_mac,
    parse_arp_request, parse_ns, respond, solicited_node,
};

/// An ARP request as a client's kernel would send it.
fn arp_request(src_mac: Mac, src_ip: Ipv4Addr, target: Ipv4Addr) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&[0xff; 6]);
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&[0x08, 0x06, 0, 1, 0x08, 0x00, 6, 4, 0, 1]);
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&src_ip.octets());
    f.extend_from_slice(&[0; 6]);
    f.extend_from_slice(&target.octets());
    f.resize(60, 0); // Ethernet minimum, padded
    f
}

/// A neighbour solicitation as a client's kernel would send it.
fn ns(src_mac: Mac, src: Ipv6Addr, target: Ipv6Addr, with_sllao: bool) -> Vec<u8> {
    let dst = solicited_node(target);
    let mut msg = vec![135, 0, 0, 0, 0, 0, 0, 0];
    msg.extend_from_slice(&target.octets());
    if with_sllao {
        msg.extend_from_slice(&[1, 1]);
        msg.extend_from_slice(&src_mac);
    }
    let sum = icmpv6_checksum(src, dst, &msg);
    msg[2..4].copy_from_slice(&sum.to_be_bytes());
    let mut f = Vec::new();
    f.extend_from_slice(&ipv6_multicast_mac(dst));
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0]);
    f.extend_from_slice(&u16::try_from(msg.len()).unwrap().to_be_bytes());
    f.extend_from_slice(&[58, 255]);
    f.extend_from_slice(&src.octets());
    f.extend_from_slice(&dst.octets());
    f.extend_from_slice(&msg);
    f
}

/// Independent decoder of an ARP reply / announcement:
/// `(eth_dst, eth_src, oper, sha, spa, tha, tpa)`.
fn decode_arp(f: &[u8]) -> (Mac, Mac, u16, Mac, Ipv4Addr, Mac, Ipv4Addr) {
    let m = |a: usize| -> Mac { f[a..a + 6].try_into().unwrap() };
    let ip = |a: usize| Ipv4Addr::new(f[a], f[a + 1], f[a + 2], f[a + 3]);
    assert_eq!(&f[12..14], &[0x08, 0x06]);
    assert_eq!(&f[14..20], &[0, 1, 0x08, 0, 6, 4]);
    (
        m(0),
        m(6),
        u16::from_be_bytes([f[20], f[21]]),
        m(22),
        ip(28),
        m(32),
        ip(38),
    )
}

/// Independent decoder of a neighbour advertisement:
/// `(eth_dst, ip_src, ip_dst, flags, target, tlla)`; checks the checksum.
fn decode_na(f: &[u8]) -> (Mac, Ipv6Addr, Ipv6Addr, u8, Ipv6Addr, Mac) {
    assert_eq!(f.len(), NA_FRAME_LEN);
    assert_eq!(&f[12..14], &[0x86, 0xdd]);
    let ip6 = |a: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&f[a..a + 16]).unwrap());
    let (src, dst) = (ip6(22), ip6(38));
    assert_eq!(f[ETH_HLEN + 6], 58);
    assert_eq!(f[ETH_HLEN + 7], 255, "NDP requires hop limit 255");
    let msg = &f[ETH_HLEN + 40..];
    assert_eq!(msg[0], 136);
    assert_eq!(icmpv6_checksum(src, dst, msg), 0, "checksum must verify");
    assert_eq!(&msg[24..26], &[2, 1], "target link-layer option");
    (
        f[0..6].try_into().unwrap(),
        src,
        dst,
        msg[4],
        Ipv6Addr::from(<[u8; 16]>::try_from(&msg[8..24]).unwrap()),
        msg[26..32].try_into().unwrap(),
    )
}

fn unicast_mac() -> impl Strategy<Value = Mac> {
    any::<Mac>().prop_map(|mut m| {
        m[0] &= 0xfe; // not multicast
        m
    })
}

fn v6_unicast() -> impl Strategy<Value = Ipv6Addr> {
    any::<u128>()
        .prop_map(Ipv6Addr::from)
        .prop_filter("unicast", |ip| !ip.is_multicast())
}

const MY_MAC: Mac = [0x02, 0, 0, 0, 0, 0x99];

proptest! {
    #[test]
    fn arp_requests_get_correct_replies_only_for_announced_addresses(
        client in unicast_mac(), client_ip in any::<[u8; 4]>(), target in any::<[u8; 4]>(), announce in any::<bool>(),
    ) {
        prop_assume!(client != MY_MAC);
        let (client_ip, target) = (Ipv4Addr::from(client_ip), Ipv4Addr::from(target));
        let req = arp_request(client, client_ip, target);
        let parsed = parse_arp_request(&req).unwrap();
        prop_assert_eq!((parsed.sender_mac, parsed.sender_ip, parsed.target_ip), (client, client_ip, target));
        let announced: BTreeSet<IpAddr> = if announce { [IpAddr::V4(target)].into() } else { BTreeSet::new() };
        let reply = respond(&req, MY_MAC, &announced);
        prop_assert_eq!(reply.is_some(), announce);
        if let Some(r) = reply {
            prop_assert_eq!(r.len(), ARP_FRAME_LEN);
            let (dst, src, oper, sha, spa, tha, tpa) = decode_arp(&r);
            prop_assert_eq!((dst, src, oper, sha, spa, tha, tpa), (client, MY_MAC, 2, MY_MAC, target, client, client_ip));
        }
        // Our own frames are never answered (no loops).
        prop_assert!(respond(&arp_request(MY_MAC, client_ip, target), MY_MAC, &announced).is_none());
    }

    #[test]
    fn neighbor_solicitations_get_valid_advertisements(
        client in unicast_mac(), src in v6_unicast(), target in v6_unicast(), sllao in any::<bool>(), dad in prop::bool::weighted(0.2),
    ) {
        prop_assume!(client != MY_MAC);
        let src = if dad { Ipv6Addr::UNSPECIFIED } else { src };
        // DAD probes carry no source link-layer option.
        let frame = ns(client, src, target, sllao && !dad);
        let parsed = parse_ns(&frame).unwrap();
        prop_assert_eq!((parsed.sender_mac, parsed.sender_ip, parsed.target), (client, src, target));
        let announced: BTreeSet<IpAddr> = [IpAddr::V6(target)].into();
        let (eth_dst, ip_src, ip_dst, flags, tgt, tlla) = decode_na(&respond(&frame, MY_MAC, &announced).unwrap());
        prop_assert_eq!((ip_src, tgt, tlla), (target, target, MY_MAC));
        prop_assert_eq!(flags & 0x20, 0x20, "override");
        if dad {
            prop_assert_eq!((eth_dst, ip_dst, flags & 0x40), (ipv6_multicast_mac(ALL_NODES), ALL_NODES, 0));
        } else {
            prop_assert_eq!((eth_dst, ip_dst, flags & 0x40), (client, src, 0x40));
        }
        prop_assert!(respond(&frame, MY_MAC, &BTreeSet::new()).is_none());
    }

    /// Any single bit flipped in the ICMPv6 message breaks the checksum, so a
    /// corrupted solicitation is never answered.
    #[test]
    fn corrupted_solicitations_are_rejected(
        client in unicast_mac(), src in v6_unicast(), target in v6_unicast(), byte in 0usize..32, bit in 0u8..8,
    ) {
        let mut frame = ns(client, src, target, true);
        let at = ETH_HLEN + 40 + byte;
        frame[at] ^= 1 << bit;
        prop_assert!(parse_ns(&frame).is_none());
        // Hop limit other than 255 (the packet crossed a router) is refused.
        let mut routed = ns(client, src, target, true);
        routed[ETH_HLEN + 7] = 254;
        prop_assert!(parse_ns(&routed).is_none());
    }

    /// Arbitrary bytes never panic and are answered only when they really
    /// are a request for an announced address.
    #[test]
    fn arbitrary_frames_are_safe(frame in proptest::collection::vec(any::<u8>(), 0..120), pool in proptest::collection::btree_set(any::<[u8; 4]>(), 0..4)) {
        let announced: BTreeSet<IpAddr> = pool.into_iter().map(|o| IpAddr::V4(Ipv4Addr::from(o))).collect();
        if let Some(r) = respond(&frame, MY_MAC, &announced) {
            let req = parse_arp_request(&frame);
            let ns = parse_ns(&frame);
            prop_assert!(req.is_some() || ns.is_some());
            if let Some(req) = req {
                prop_assert!(announced.contains(&IpAddr::V4(req.target_ip)));
                prop_assert_eq!(decode_arp(&r).4, req.target_ip);
            }
        }
        let parsed = parse_ns(&frame);
        prop_assert!(parsed.is_none() || frame.len() >= rk_lb::wire::ETH_HLEN);
    }

    #[test]
    fn announcements_name_the_address_twice(ip in any::<[u8; 4]>(), v6 in v6_unicast()) {
        let ip = Ipv4Addr::from(ip);
        let (dst, src, oper, sha, spa, _tha, tpa) = decode_arp(&rk_lb::wire::garp(MY_MAC, ip));
        prop_assert_eq!((dst, src, oper, sha, spa, tpa), ([0xff; 6], MY_MAC, 1, MY_MAC, ip, ip));
        let (eth_dst, ip_src, ip_dst, flags, tgt, tlla) = decode_na(&rk_lb::wire::unsolicited_na(MY_MAC, v6));
        prop_assert_eq!((eth_dst, ip_src, ip_dst, flags, tgt, tlla), (ipv6_multicast_mac(ALL_NODES), v6, ALL_NODES, 0x20, v6, MY_MAC));
    }
}
