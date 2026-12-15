//! Property tests of the route lookup that picks the announce interface:
//! the parsers read back what the kernel's formats encode, and the lookup is
//! a longest-prefix match (lowest metric, then first line, on ties).

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;
use rk_lb::route::{lookup_v4, lookup_v6};

#[derive(Clone, Debug)]
struct R {
    iface: u8,
    dest: u128,
    prefix: u32,
    metric: u32,
    up: bool,
}

fn routes(width: u32) -> impl Strategy<Value = Vec<R>> {
    proptest::collection::vec(
        (
            0u8..4,
            any::<u128>(),
            0u32..=width,
            0u32..4,
            prop::bool::weighted(0.9),
        )
            .prop_map(move |(iface, raw, prefix, metric, up)| {
                let raw = if width == 32 {
                    raw & u128::from(u32::MAX)
                } else {
                    raw
                };
                let host = width - prefix;
                let mask = if host >= 128 {
                    0
                } else {
                    !((1u128 << host) - 1)
                };
                let mask = if width == 32 {
                    mask & u128::from(u32::MAX)
                } else {
                    mask
                };
                R {
                    iface,
                    dest: raw & mask,
                    prefix,
                    metric,
                    up,
                }
            }),
        0..8,
    )
}

fn oracle(rs: &[R], addr: u128, width: u32) -> Option<String> {
    let mut best: Option<(&R, usize)> = None;
    for (i, r) in rs.iter().enumerate() {
        let host = width - r.prefix;
        let inside = host >= width || (addr >> host) == (r.dest >> host);
        if !r.up || !inside {
            continue;
        }
        let better = match best {
            None => true,
            Some((b, _)) => r.prefix > b.prefix || (r.prefix == b.prefix && r.metric < b.metric),
        };
        if better {
            best = Some((r, i));
        }
    }
    best.map(|(r, _)| format!("if{}", r.iface))
}

fn v4_text(rs: &[R]) -> String {
    let mut t = String::from(
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n",
    );
    for r in rs {
        let dest = u32::try_from(r.dest).unwrap();
        let mask: u32 = if r.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - r.prefix)
        };
        // The kernel prints network-order bytes as a native-endian u32.
        let ne = |v: u32| u32::from_ne_bytes(v.to_be_bytes());
        writeln!(
            t,
            "if{}\t{:08X}\t00000000\t{:04X}\t0\t0\t{}\t{:08X}\t0\t0\t0",
            r.iface,
            ne(dest),
            u32::from(r.up),
            r.metric,
            ne(mask)
        )
        .unwrap();
    }
    t
}

fn v6_text(rs: &[R]) -> String {
    let mut t = String::new();
    for r in rs {
        writeln!(
            t,
            "{:032x} {:02x} {:032x} 00 {:032x} {:08x} 00000001 00000000 {:08x} if{}",
            r.dest,
            r.prefix,
            0u128,
            0u128,
            r.metric,
            u32::from(r.up),
            r.iface
        )
        .unwrap();
    }
    t
}

proptest! {
    #[test]
    fn v4_lookup_is_longest_prefix_match(rs in routes(32), probe in any::<u32>(), pick in any::<prop::sample::Index>()) {
        // Probe near a route half the time so matches are common.
        let addr = if rs.is_empty() || probe % 2 == 0 { u128::from(probe) } else {
            let r = pick.get(&rs);
            r.dest | (u128::from(probe) & ((1u128 << (32 - r.prefix)) - 1))
        };
        let ip = IpAddr::V4(Ipv4Addr::from(u32::try_from(addr).unwrap()));
        prop_assert_eq!(lookup_v4(&v4_text(&rs), ip), oracle(&rs, addr, 32));
    }

    #[test]
    fn v6_lookup_is_longest_prefix_match(rs in routes(128), probe in any::<u128>(), pick in any::<prop::sample::Index>()) {
        let addr = if rs.is_empty() || probe % 2 == 0 { probe } else {
            let r = pick.get(&rs);
            let host = 128 - r.prefix;
            let low = if host >= 128 { probe } else { probe & ((1u128 << host) - 1) };
            r.dest | low
        };
        let ip = IpAddr::V6(Ipv6Addr::from(addr));
        prop_assert_eq!(lookup_v6(&v6_text(&rs), ip), oracle(&rs, addr, 128));
    }
}
