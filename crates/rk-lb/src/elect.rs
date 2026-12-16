//! `--lb-mode=l2`: which node announces each load-balancer address.
//!
//! One node answers ARP (IPv4) / neighbour solicitations (IPv6) for an
//! address, so every client sends that address's traffic to it. The
//! controller decides and records the choice on the Service
//! ([`crate::svc::ANNOTATION_ANNOUNCED_BY`]); each node only reads it. A
//! single decider means two nodes never announce one address because they
//! disagreed about who is alive.
//!
//! [`choose`] is **sticky**: the current announcer keeps the address while
//! it is still a candidate, so a node rejoining does not pull addresses back
//! (every move costs clients a few seconds of stale ARP caches). A new or
//! orphaned address goes to the [`rendezvous`] (highest random weight) winner
//! among the candidates: deterministic, independent of the candidates'
//! order, spread evenly across nodes, and minimally disruptive (removing a
//! node only moves that node's addresses).
//!
//! The hash is FNV-1a 64 followed by the `splitmix64` finaliser over a fixed
//! domain tag, the address bytes and the node name: stable across builds,
//! architectures and versions, so a rolling upgrade never reshuffles.

use std::collections::BTreeSet;
use std::net::IpAddr;

/// Domain tag mixed into every weight.
const TAG: &[u8] = b"rustkube-lb-l2\0";

fn fnv1a(chunks: &[&[u8]]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for c in chunks {
        for b in *c {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    h
}

const fn splitmix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The rendezvous weight of `node` for `ip`.
#[must_use]
pub fn weight(ip: IpAddr, node: &str) -> u64 {
    let octets: Vec<u8> = match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    splitmix64(fnv1a(&[TAG, &octets, b"\0", node.as_bytes()]))
}

/// The candidate with the highest [`weight`] for `ip` (ties: the smaller
/// name), or `None` without candidates.
#[must_use]
pub fn rendezvous<'a, I>(ip: IpAddr, candidates: I) -> Option<&'a str>
where
    I: IntoIterator<Item = &'a str>,
{
    candidates
        .into_iter()
        .map(|n| (weight(ip, n), n))
        .max_by(|(wa, na), (wb, nb)| wa.cmp(wb).then_with(|| nb.cmp(na)))
        .map(|(_, n)| n)
}

/// The announcer of `ip`: `current` while it is a candidate, else the
/// [`rendezvous`] winner; `None` when there is no candidate.
#[must_use]
pub fn choose(ip: IpAddr, current: Option<&str>, candidates: &BTreeSet<String>) -> Option<String> {
    if let Some(cur) = current {
        if candidates.contains(cur) {
            return Some(cur.to_owned());
        }
    }
    rendezvous(ip, candidates.iter().map(String::as_str)).map(str::to_owned)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn weights_are_pinned_across_builds() {
        // Changing the hash would move every address on upgrade.
        let ip: IpAddr = "198.51.100.240".parse().unwrap();
        assert_eq!(weight(ip, "node-a"), weight(ip, "node-a"));
        assert_ne!(weight(ip, "node-a"), weight(ip, "node-b"));
        let pinned = [
            weight(ip, "node-a"),
            weight("fd00::1".parse().unwrap(), "node-a"),
        ];
        assert_eq!(pinned, PINNED);
    }

    /// Computed by an independent Python implementation of the same
    /// FNV-1a 64 + `splitmix64` construction; see
    /// `weights_are_pinned_across_builds`.
    const PINNED: [u64; 2] = [10_449_563_279_794_288_725, 8_805_634_534_610_121_315];

    #[test]
    fn sticky_then_rendezvous() {
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let all: BTreeSet<String> = ["a", "b", "c"].iter().map(|s| (*s).to_owned()).collect();
        let winner = choose(ip, None, &all).unwrap();
        for cur in ["a", "b", "c"] {
            assert_eq!(choose(ip, Some(cur), &all).as_deref(), Some(cur));
        }
        assert_eq!(choose(ip, Some("gone"), &all), Some(winner));
        assert_eq!(choose(ip, Some("a"), &BTreeSet::new()), None);
    }
}
