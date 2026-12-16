//! Longest-prefix route lookup over the text of `/proc/net/route` and
//! `/proc/net/ipv6_route`, used to pick the interface a load-balancer
//! address is announced on when `--lb-interface` is not given: the
//! interface the node itself would use to reach that address, i.e. the
//! layer-2 segment the address lives on.
//!
//! Only routes that are up (`RTF_UP`), not rejecting (`RTF_REJECT`) and not
//! on the loopback interface count. The most specific route wins; equal
//! prefixes go to the lower metric, then to the earlier line.

use std::net::IpAddr;

const RTF_UP: u32 = 0x1;
const RTF_REJECT: u32 = 0x200;

/// One parsed route.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Route {
    /// Interface name.
    pub iface: String,
    /// Destination network, as a number in the family's space.
    pub dest: u128,
    /// Prefix length.
    pub prefix: u32,
    /// Metric.
    pub metric: u32,
}

fn usable(iface: &str, flags: u32) -> bool {
    iface != "lo" && flags & RTF_UP != 0 && flags & RTF_REJECT == 0
}

/// Parses the IPv4 routing table.
#[must_use]
pub fn parse_v4(text: &str) -> Vec<Route> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let iface = *f.first()?;
            // The kernel prints the in-memory (network order) address as a
            // native-endian u32.
            let dest = u32::from_str_radix(f.get(1)?, 16).ok()?.to_ne_bytes();
            let flags = u32::from_str_radix(f.get(3)?, 16).ok()?;
            let metric = f.get(6)?.parse().ok()?;
            let mask = u32::from_be_bytes(u32::from_str_radix(f.get(7)?, 16).ok()?.to_ne_bytes());
            if !usable(iface, flags) || mask.leading_ones() + mask.trailing_zeros() != 32 {
                return None;
            }
            Some(Route {
                iface: iface.to_owned(),
                dest: u128::from(u32::from_be_bytes(dest)),
                prefix: mask.leading_ones(),
                metric,
            })
        })
        .collect()
}

/// Parses the IPv6 routing table.
#[must_use]
pub fn parse_v6(text: &str) -> Vec<Route> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let dest = u128::from_str_radix(f.first()?, 16).ok()?;
            let prefix = u32::from_str_radix(f.get(1)?, 16)
                .ok()
                .filter(|p| *p <= 128)?;
            let metric = u32::from_str_radix(f.get(5)?, 16).ok()?;
            let flags = u32::from_str_radix(f.get(8)?, 16).ok()?;
            let iface = *f.get(9)?;
            usable(iface, flags).then(|| Route {
                iface: iface.to_owned(),
                dest,
                prefix,
                metric,
            })
        })
        .collect()
}

fn matches(route: &Route, addr: u128, width: u32) -> bool {
    let host = width - route.prefix.min(width);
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
    (addr & mask) == (route.dest & mask)
}

/// The best route's interface for `addr` (`width` 32 or 128).
#[must_use]
pub fn lookup(routes: &[Route], addr: u128, width: u32) -> Option<String> {
    routes
        .iter()
        .enumerate()
        .filter(|(_, r)| matches(r, addr, width))
        .min_by(|(ia, a), (ib, b)| {
            b.prefix
                .cmp(&a.prefix)
                .then(a.metric.cmp(&b.metric))
                .then(ia.cmp(ib))
        })
        .map(|(_, r)| r.iface.clone())
}

/// [`lookup`] over the text of `/proc/net/route`.
#[must_use]
pub fn lookup_v4(text: &str, ip: IpAddr) -> Option<String> {
    match ip {
        IpAddr::V4(v4) => lookup(&parse_v4(text), u128::from(u32::from(v4)), 32),
        IpAddr::V6(_) => None,
    }
}

/// [`lookup`] over the text of `/proc/net/ipv6_route`.
#[must_use]
pub fn lookup_v6(text: &str, ip: IpAddr) -> Option<String> {
    match ip {
        IpAddr::V6(v6) => lookup(&parse_v6(text), u128::from(v6), 128),
        IpAddr::V4(_) => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    // Little-endian host: 198.51.100.0/24 prints as 006433C6 / 00FFFFFF.
    #[cfg(target_endian = "little")]
    const V4: &str = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
eth0\t00000000\t016433C6\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
eth0\t006433C6\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n\
wg0\t0000000A\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0\n\
lo\t0000007F\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0\n";

    #[cfg(target_endian = "little")]
    #[test]
    fn v4_longest_prefix() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(lookup_v4(V4, ip("198.51.100.240")).as_deref(), Some("eth0"));
        assert_eq!(lookup_v4(V4, ip("10.1.2.3")).as_deref(), Some("wg0"));
        assert_eq!(lookup_v4(V4, ip("8.8.8.8")).as_deref(), Some("eth0"));
        assert_eq!(lookup_v4(V4, ip("127.0.0.1")).as_deref(), Some("eth0"));
    }

    #[test]
    fn v6_longest_prefix() {
        let t = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n\
fd000000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth1\n\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n";
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(lookup_v6(t, ip("fd00::10")).as_deref(), Some("eth1"));
        assert_eq!(lookup_v6(t, ip("2001:db8::1")).as_deref(), Some("eth0"));
    }
}
