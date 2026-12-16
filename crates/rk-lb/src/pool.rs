//! Address pools: the addresses an operator lets `type: LoadBalancer`
//! Services use (`--lb-pool`), in the spirit of MetalLB's `IPAddressPool`.
//!
//! A pool is a name plus one or more inclusive ranges, each written as a CIDR
//! (`198.51.100.240/28`), an explicit range (`198.51.100.240-198.51.100.250`) or
//! a single address. IPv4 and IPv6 ranges may share a pool (dual-stack
//! Services take one address of each family from it).
//!
//! Every check here is strict on purpose, because a pool address is announced
//! on the operator's network:
//!
//! * a CIDR with host bits set (`198.51.100.241/28`) is refused with the
//!   aligned spelling as a hint, instead of silently widening the range;
//! * two ranges may never overlap, within a pool or across pools, so every
//!   address belongs to exactly one pool ([`PoolSet::pool_of`]);
//! * [`PoolSet::check_forbidden`] refuses a pool that overlaps addresses the
//!   cluster already uses (Service and pod networks, node addresses).
//!
//! `avoid_buggy_ips` (MetalLB's `avoidBuggyIPs`) skips IPv4 addresses ending
//! in `.0` or `.255`, which some old clients mishandle.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Name given to an address range written without `name=`.
pub const DEFAULT_POOL: &str = "default";

/// Address family.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Family {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl Family {
    /// The family of `ip`.
    #[must_use]
    pub const fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }

    /// Upstream `ipFamilies` spelling (`IPv4` / `IPv6`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        }
    }

    /// Parses an upstream `ipFamilies` entry.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "IPv4" => Some(Self::V4),
            "IPv6" => Some(Self::V6),
            _ => None,
        }
    }

    /// The other family.
    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::V4 => Self::V6,
            Self::V6 => Self::V4,
        }
    }
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `ip` as a number in its family's address space.
#[must_use]
pub fn to_u128(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

/// The address numbered `n` in `family`'s space (`None` past its end).
#[must_use]
pub fn from_u128(family: Family, n: u128) -> Option<IpAddr> {
    match family {
        Family::V4 => u32::try_from(n).ok().map(|v| IpAddr::V4(Ipv4Addr::from(v))),
        Family::V6 => Some(IpAddr::V6(Ipv6Addr::from(n))),
    }
}

/// `true` for an IPv4 address ending in `.0` or `.255` (MetalLB
/// `avoidBuggyIPs`). IPv6 addresses are never "buggy".
#[must_use]
pub fn is_buggy(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => matches!(v4.octets(), [_, _, _, 0 | 255]),
        IpAddr::V6(_) => false,
    }
}

/// An inclusive range of addresses of one family.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct IpRange {
    start: IpAddr,
    end: IpAddr,
}

impl IpRange {
    /// The range `start..=end`.
    ///
    /// # Errors
    /// The families differ or `start > end`.
    pub fn new(start: IpAddr, end: IpAddr) -> Result<Self, PoolError> {
        if Family::of(start) != Family::of(end) {
            return Err(PoolError::new(format!(
                "range {start}-{end} mixes IPv4 and IPv6"
            )));
        }
        if to_u128(start) > to_u128(end) {
            return Err(PoolError::new(format!(
                "range {start}-{end} ends before it starts"
            )));
        }
        Ok(Self { start, end })
    }

    /// Parses `a.b.c.d/nn`, `start-end` or a single address.
    ///
    /// # Errors
    /// A malformed address, a prefix past the family's width, a CIDR with
    /// host bits set (the message names the aligned CIDR), or a bad range.
    pub fn parse(s: &str) -> Result<Self, PoolError> {
        let s = s.trim();
        if let Some((a, b)) = s.split_once('-') {
            let start = parse_ip(a.trim())?;
            let end = parse_ip(b.trim())?;
            return Self::new(start, end);
        }
        let Some((addr, prefix)) = s.split_once('/') else {
            let ip = parse_ip(s)?;
            return Self::new(ip, ip);
        };
        let ip = parse_ip(addr.trim())?;
        let width: u32 = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix: u32 = prefix
            .trim()
            .parse()
            .ok()
            .filter(|p| *p <= width)
            .ok_or_else(|| {
                PoolError::new(format!("{s:?}: the prefix length must be 0..={width}"))
            })?;
        let host_bits = width - prefix;
        let host_mask: u128 = if host_bits >= 128 {
            u128::MAX
        } else {
            (1u128 << host_bits) - 1
        };
        let n = to_u128(ip);
        if n & host_mask != 0 {
            let aligned = from_u128(Family::of(ip), n & !host_mask)
                .map_or_else(String::new, |a| a.to_string());
            return Err(PoolError::new(format!(
                "{s:?} has host bits set; did you mean {aligned}/{prefix}?"
            )));
        }
        let family = Family::of(ip);
        let start = from_u128(family, n);
        let end = from_u128(family, n | host_mask);
        match (start, end) {
            (Some(start), Some(end)) => Self::new(start, end),
            _ => Err(PoolError::new(format!("{s:?} is not a valid CIDR"))),
        }
    }

    /// First address.
    #[must_use]
    pub const fn start(&self) -> IpAddr {
        self.start
    }

    /// Last address.
    #[must_use]
    pub const fn end(&self) -> IpAddr {
        self.end
    }

    /// The range's family.
    #[must_use]
    pub const fn family(&self) -> Family {
        Family::of(self.start)
    }

    /// `true` when `ip` is in the range.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        Family::of(ip) == self.family()
            && (to_u128(self.start)..=to_u128(self.end)).contains(&to_u128(ip))
    }

    /// Number of addresses (saturating at `u128::MAX` for `::/0`).
    #[must_use]
    pub fn len(&self) -> u128 {
        (to_u128(self.end) - to_u128(self.start)).saturating_add(1)
    }

    /// Always `false`: a range holds at least one address.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// `true` when the two ranges share an address.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        self.family() == other.family()
            && to_u128(self.start) <= to_u128(other.end)
            && to_u128(other.start) <= to_u128(self.end)
    }

    /// The address after `ip` inside this range (`None` at the end).
    #[must_use]
    pub fn next_after(&self, ip: IpAddr) -> Option<IpAddr> {
        let n = to_u128(ip);
        if n >= to_u128(self.end) {
            return None;
        }
        from_u128(self.family(), n + 1)
    }
}

impl fmt::Display for IpRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

fn parse_ip(s: &str) -> Result<IpAddr, PoolError> {
    s.parse::<IpAddr>()
        .map_err(|e| PoolError::new(format!("{s:?} is not an IP address: {e}")))
}

/// A named set of address ranges.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pool {
    /// Pool name (selected by the `address-pool` annotation).
    pub name: String,
    /// Non-overlapping ranges, in the order the operator wrote them (the
    /// allocation order).
    pub ranges: Vec<IpRange>,
    /// Skip IPv4 `.0` / `.255` addresses ([`is_buggy`]).
    pub avoid_buggy_ips: bool,
}

impl Pool {
    /// `true` when `ip` may be handed out from this pool.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.ranges.iter().any(|r| r.contains(ip)) && !(self.avoid_buggy_ips && is_buggy(ip))
    }

    /// `true` when the pool has a range of `family`.
    #[must_use]
    pub fn has_family(&self, family: Family) -> bool {
        self.ranges.iter().any(|r| r.family() == family)
    }

    /// Usable addresses of `family` (saturating), excluding buggy ones when
    /// [`Self::avoid_buggy_ips`] is set.
    #[must_use]
    pub fn capacity(&self, family: Family) -> u128 {
        self.ranges
            .iter()
            .filter(|r| r.family() == family)
            .map(|r| {
                let buggy = if self.avoid_buggy_ips {
                    count_buggy(r)
                } else {
                    0
                };
                r.len().saturating_sub(buggy)
            })
            .fold(0u128, u128::saturating_add)
    }

    /// The pool's addresses of `family` in allocation order, starting at
    /// `from` (inclusive) when given. Lazy: an IPv6 `/64` is never
    /// materialised.
    pub fn addresses(&self, family: Family) -> impl Iterator<Item = IpAddr> + '_ {
        let avoid = self.avoid_buggy_ips;
        self.ranges
            .iter()
            .filter(move |r| r.family() == family)
            .flat_map(|r| core::iter::successors(Some(r.start()), move |ip| r.next_after(*ip)))
            .filter(move |ip| !(avoid && is_buggy(*ip)))
    }
}

/// Buggy (`.0` / `.255`) addresses in an IPv4 range.
fn count_buggy(r: &IpRange) -> u128 {
    if r.family() != Family::V4 {
        return 0;
    }
    let (s, e) = (to_u128(r.start()), to_u128(r.end()));
    // Addresses `x` in [s, e] with x % 256 == 0 or x % 256 == 255.
    let count_mod = |residue: u128| -> u128 {
        let first = if s % 256 <= residue {
            s - s % 256 + residue
        } else {
            s - s % 256 + 256 + residue
        };
        if first > e { 0 } else { (e - first) / 256 + 1 }
    };
    count_mod(0) + count_mod(255)
}

/// Every configured pool, validated (unique names, no overlapping ranges).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PoolSet {
    pools: Vec<Pool>,
}

impl PoolSet {
    /// Validates `pools`.
    ///
    /// # Errors
    /// An empty or duplicate name, a pool without ranges, or two ranges that
    /// overlap (naming both).
    pub fn new(pools: Vec<Pool>) -> Result<Self, PoolError> {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for p in &pools {
            if !valid_pool_name(&p.name) {
                return Err(PoolError::new(format!(
                    "pool name {:?} must be 1-63 lowercase letters, digits or '-'",
                    p.name
                )));
            }
            if !seen.insert(p.name.as_str()) {
                return Err(PoolError::new(format!(
                    "pool {:?} is defined twice",
                    p.name
                )));
            }
            if p.ranges.is_empty() {
                return Err(PoolError::new(format!(
                    "pool {:?} has no addresses",
                    p.name
                )));
            }
        }
        let all: Vec<(&str, &IpRange)> = pools
            .iter()
            .flat_map(|p| p.ranges.iter().map(move |r| (p.name.as_str(), r)))
            .collect();
        for (i, (pa, a)) in all.iter().enumerate() {
            for (pb, b) in all.iter().skip(i + 1) {
                if a.overlaps(b) {
                    return Err(PoolError::new(format!(
                        "pool {pa:?} range {a} overlaps pool {pb:?} range {b}; every address must belong to one pool"
                    )));
                }
            }
        }
        Ok(Self { pools })
    }

    /// Parses repeated `--lb-pool` values: `[name=]range[,range...]`. Values
    /// naming the same pool (or none: [`DEFAULT_POOL`]) are merged in order.
    ///
    /// # Errors
    /// A malformed value or range, or any [`Self::new`] error.
    pub fn parse_flags<S: AsRef<str>>(
        values: &[S],
        avoid_buggy_ips: bool,
    ) -> Result<Self, PoolError> {
        let mut order: Vec<String> = Vec::new();
        let mut ranges: BTreeMap<String, Vec<IpRange>> = BTreeMap::new();
        for v in values {
            let v = v.as_ref().trim();
            let (name, spec) = match v.split_once('=') {
                Some((n, s)) => (n.trim().to_owned(), s),
                None => (DEFAULT_POOL.to_owned(), v),
            };
            let mut parsed = Vec::new();
            for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                parsed
                    .push(IpRange::parse(part).map_err(|e| {
                        PoolError::new(format!("--lb-pool {v:?}: {}", e.message()))
                    })?);
            }
            if parsed.is_empty() {
                return Err(PoolError::new(format!(
                    "--lb-pool {v:?} lists no addresses"
                )));
            }
            if !ranges.contains_key(&name) {
                order.push(name.clone());
            }
            ranges.entry(name).or_default().extend(parsed);
        }
        let pools = order
            .into_iter()
            .map(|name| Pool {
                ranges: ranges.remove(&name).unwrap_or_default(),
                name,
                avoid_buggy_ips,
            })
            .collect();
        Self::new(pools)
    }

    /// The pools as `--lb-pool` values ([`Self::parse_flags`] reads them back).
    #[must_use]
    pub fn to_flags(&self) -> Vec<String> {
        self.pools
            .iter()
            .map(|p| {
                let ranges: Vec<String> = p.ranges.iter().map(ToString::to_string).collect();
                format!("{}={}", p.name, ranges.join(","))
            })
            .collect()
    }

    /// Every pool, in configuration order.
    #[must_use]
    pub fn pools(&self) -> &[Pool] {
        &self.pools
    }

    /// `true` when no pool is configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pools.is_empty()
    }

    /// The pool named `name`.
    #[must_use]
    pub fn pool(&self, name: &str) -> Option<&Pool> {
        self.pools.iter().find(|p| p.name == name)
    }

    /// The pool that may hand out `ip` (at most one: ranges never overlap).
    #[must_use]
    pub fn pool_of(&self, ip: IpAddr) -> Option<&Pool> {
        self.pools.iter().find(|p| p.contains(ip))
    }

    /// `true` when `ip` belongs to some pool.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.pool_of(ip).is_some()
    }

    /// Refuses a pool range that overlaps `forbidden` (`(range, what)`, e.g.
    /// the Service network or a node address), naming both.
    ///
    /// # Errors
    /// The first overlap found.
    pub fn check_forbidden(&self, forbidden: &[(IpRange, String)]) -> Result<(), PoolError> {
        for p in &self.pools {
            for r in &p.ranges {
                if let Some((f, what)) = forbidden.iter().find(|(f, _)| f.overlaps(r)) {
                    return Err(PoolError::new(format!(
                        "pool {:?} range {r} overlaps {what} ({f}); load-balancer addresses must be unused addresses of the node network",
                        p.name
                    )));
                }
            }
        }
        Ok(())
    }
}

/// `true` for a DNS-label-like pool name.
#[must_use]
pub fn valid_pool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// A pool configuration error (an operator-facing sentence).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolError(String);

impl PoolError {
    #[cold]
    #[inline(never)]
    fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }

    /// The message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PoolError {}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_cidrs_ranges_and_single_addresses() {
        let r = IpRange::parse("198.51.100.240/28").unwrap();
        assert_eq!(
            (r.start(), r.end()),
            (ip("198.51.100.240"), ip("198.51.100.255"))
        );
        assert_eq!(r.len(), 16);
        let r = IpRange::parse(" 10.0.0.5 - 10.0.0.9 ").unwrap();
        assert_eq!(r.len(), 5);
        let r = IpRange::parse("fd00::/120").unwrap();
        assert_eq!(r.len(), 256);
        assert_eq!(IpRange::parse("10.1.2.3").unwrap().len(), 1);
        assert_eq!(IpRange::parse("::/0").unwrap().len(), u128::MAX);
    }

    #[test]
    fn refuses_host_bits_with_the_aligned_hint() {
        let e = IpRange::parse("198.51.100.241/28").unwrap_err();
        assert!(
            e.message().contains("did you mean 198.51.100.240/28"),
            "{e}"
        );
        assert!(IpRange::parse("10.0.0.9-10.0.0.5").is_err());
        assert!(IpRange::parse("10.0.0.1-fd00::1").is_err());
        assert!(IpRange::parse("10.0.0.0/33").is_err());
        assert!(IpRange::parse("not-an-ip").is_err());
    }

    #[test]
    fn flags_merge_by_name_and_round_trip() {
        let set = PoolSet::parse_flags(
            &[
                "198.51.100.240/30",
                "lan6=fd00::10-fd00::1f",
                "default=198.51.100.250",
            ],
            false,
        )
        .unwrap();
        assert_eq!(set.pools().len(), 2);
        assert_eq!(set.pool("default").unwrap().ranges.len(), 2);
        let again = PoolSet::parse_flags(&set.to_flags(), false).unwrap();
        assert_eq!(again, set);
    }

    #[test]
    fn overlaps_are_refused_across_and_within_pools() {
        assert!(PoolSet::parse_flags(&["a=10.0.0.0/30", "b=10.0.0.3"], false).is_err());
        assert!(PoolSet::parse_flags(&["10.0.0.0/30,10.0.0.2-10.0.0.9"], false).is_err());
        assert!(PoolSet::parse_flags(&["Bad=10.0.0.1"], false).is_err());
        assert!(PoolSet::parse_flags(&["a="], false).is_err());
    }

    #[test]
    fn buggy_ips_are_skipped_and_counted() {
        let set = PoolSet::parse_flags(&["10.0.0.0/23"], true).unwrap();
        let p = set.pool("default").unwrap();
        assert_eq!(p.capacity(Family::V4), 512 - 4);
        assert!(!p.contains(ip("10.0.0.0")));
        assert!(!p.contains(ip("10.0.0.255")));
        assert!(!p.contains(ip("10.0.1.0")));
        assert!(p.contains(ip("10.0.0.1")));
        assert_eq!(p.addresses(Family::V4).count(), 508);
    }

    #[test]
    fn forbidden_overlap_names_both_sides() {
        let set = PoolSet::parse_flags(&["10.43.0.10-10.43.0.20"], false).unwrap();
        let svc = IpRange::parse("10.43.0.0/16").unwrap();
        let e = set
            .check_forbidden(&[(
                svc,
                "the Service network (--service-cluster-ip-range)".to_owned(),
            )])
            .unwrap_err();
        assert!(e.message().contains("Service network"), "{e}");
    }
}
