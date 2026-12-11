//! Property tests of address ranges and pool parsing.

use std::net::IpAddr;

use proptest::prelude::*;
use rk_lb::pool::{from_u128, is_buggy, to_u128};
use rk_lb::{Family, IpRange, PoolSet};

fn v4_range() -> impl Strategy<Value = IpRange> {
    (any::<u32>(), 0u32..600).prop_map(|(s, len)| {
        let e = s.saturating_add(len);
        IpRange::new(IpAddr::from(s.to_be_bytes()), IpAddr::from(e.to_be_bytes())).unwrap()
    })
}

fn v6_range() -> impl Strategy<Value = IpRange> {
    (any::<u128>(), 0u128..600).prop_map(|(s, len)| {
        let e = s.saturating_add(len);
        IpRange::new(IpAddr::from(s.to_be_bytes()), IpAddr::from(e.to_be_bytes())).unwrap()
    })
}

fn any_range() -> impl Strategy<Value = IpRange> {
    prop_oneof![v4_range(), v6_range()]
}

proptest! {
    #[test]
    fn display_parses_back(r in any_range()) {
        prop_assert_eq!(IpRange::parse(&r.to_string()).unwrap(), r);
    }

    #[test]
    fn aligned_cidrs_parse_and_contain_their_addresses(bits in any::<u32>(), prefix in 0u32..=32, probe in any::<u32>()) {
        let host = 32 - prefix;
        let mask = if host == 32 { u32::MAX } else { (1u32 << host) - 1 };
        let net = bits & !mask;
        let r = IpRange::parse(&format!("{}/{prefix}", IpAddr::from(net.to_be_bytes()))).unwrap();
        prop_assert_eq!(r.len(), 1u128 << host);
        let inside = net | (probe & mask);
        prop_assert!(r.contains(IpAddr::from(inside.to_be_bytes())));
        if host < 32 && bits & mask != 0 {
            // Host bits set: refused, never silently widened.
            let e = IpRange::parse(&format!("{}/{prefix}", IpAddr::from(bits.to_be_bytes())));
            prop_assert!(e.is_err());
        }
    }

    #[test]
    fn overlap_matches_brute_force(a in v4_range(), b in v4_range(), shift in 0u32..800) {
        // Bring b near a so overlaps actually happen.
        let near = to_u128(a.start()).saturating_add(u128::from(shift)).saturating_sub(400);
        let len = b.len() - 1;
        let s = from_u128(Family::V4, near.min(u128::from(u32::MAX))).unwrap();
        let e = from_u128(Family::V4, (near + len).min(u128::from(u32::MAX))).unwrap();
        let b = IpRange::new(s, e).unwrap();
        let brute = (to_u128(a.start())..=to_u128(a.end())).any(|x| (to_u128(b.start())..=to_u128(b.end())).contains(&x));
        prop_assert_eq!(a.overlaps(&b), brute);
        prop_assert_eq!(a.overlaps(&b), b.overlaps(&a));
        prop_assert!(!a.overlaps(&IpRange::parse("fd00::/8").unwrap()));
    }

    #[test]
    fn pool_addresses_match_capacity_and_membership(r in v4_range(), avoid in any::<bool>()) {
        let set = PoolSet::parse_flags(&[r.to_string()], avoid).unwrap();
        let p = &set.pools()[0];
        let addrs: Vec<IpAddr> = p.addresses(Family::V4).collect();
        prop_assert_eq!(addrs.len() as u128, p.capacity(Family::V4));
        prop_assert!(addrs.windows(2).all(|w| to_u128(w[0]) < to_u128(w[1])));
        prop_assert!(addrs.iter().all(|ip| p.contains(*ip) && r.contains(*ip)));
        prop_assert!(addrs.iter().all(|ip| !(avoid && is_buggy(*ip))));
        prop_assert_eq!(p.capacity(Family::V6), 0);
    }

    #[test]
    fn flags_round_trip(ranges in proptest::collection::vec(any_range(), 1..5), names in proptest::collection::vec(0u8..3, 1..5)) {
        // Make the ranges disjoint by dropping overlapping ones.
        let mut kept: Vec<IpRange> = Vec::new();
        for r in ranges {
            if kept.iter().all(|k| !k.overlaps(&r)) {
                kept.push(r);
            }
        }
        let flags: Vec<String> = kept
            .iter()
            .zip(names.iter().cycle())
            .map(|(r, n)| format!("p{n}={r}"))
            .collect();
        let set = PoolSet::parse_flags(&flags, false).unwrap();
        prop_assert_eq!(PoolSet::parse_flags(&set.to_flags(), false).unwrap(), set.clone());
        for r in &kept {
            prop_assert!(set.contains(r.start()) && set.contains(r.end()));
            prop_assert_eq!(set.pool_of(r.start()).map(|p| p.name.clone()), set.pool_of(r.end()).map(|p| p.name.clone()));
        }
    }
}
