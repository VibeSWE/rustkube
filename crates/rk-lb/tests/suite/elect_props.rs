//! Property tests of the layer-2 announcer choice.

use std::collections::BTreeSet;
use std::net::IpAddr;

use proptest::prelude::*;
use rk_lb::elect::{choose, rendezvous};

fn ip_strategy() -> impl Strategy<Value = IpAddr> {
    prop_oneof![
        any::<[u8; 4]>().prop_map(IpAddr::from),
        any::<[u8; 16]>().prop_map(IpAddr::from),
    ]
}

fn nodes_strategy() -> impl Strategy<Value = BTreeSet<String>> {
    proptest::collection::btree_set("[a-z]{1,3}(-[0-9]{1,2})?", 0..8)
}

proptest! {
    #[test]
    fn the_choice_is_a_candidate_and_none_only_without_candidates(
        ip in ip_strategy(), nodes in nodes_strategy(), current in proptest::option::of("[a-z]{1,3}"),
    ) {
        let got = choose(ip, current.as_deref(), &nodes);
        prop_assert_eq!(got.is_none(), nodes.is_empty());
        if let Some(g) = &got {
            prop_assert!(nodes.contains(g));
        }
        // Sticky: a current announcer that is still a candidate keeps it.
        if let Some(c) = &current {
            if nodes.contains(c) {
                prop_assert_eq!(got.as_deref(), Some(c.as_str()));
            }
        }
    }

    #[test]
    fn rendezvous_ignores_candidate_order(ip in ip_strategy(), nodes in nodes_strategy(), seed in any::<u64>()) {
        let mut v: Vec<&str> = nodes.iter().map(String::as_str).collect();
        let base = rendezvous(ip, v.iter().copied());
        // A deterministic shuffle.
        let len = v.len().max(1);
        let rot = usize::try_from(seed % (len as u64)).unwrap_or(0);
        v.rotate_left(rot);
        v.reverse();
        prop_assert_eq!(rendezvous(ip, v.iter().copied()), base);
    }

    /// Removing a node moves only that node's addresses; adding a node moves
    /// an address only to the new node.
    #[test]
    fn rendezvous_is_minimally_disruptive(ip in ip_strategy(), nodes in nodes_strategy(), extra in "[a-z]{4}") {
        let winner = rendezvous(ip, nodes.iter().map(String::as_str)).map(str::to_owned);
        for removed in &nodes {
            if Some(removed) == winner.as_ref() {
                continue;
            }
            let fewer = nodes.iter().filter(|n| *n != removed).map(String::as_str);
            prop_assert_eq!(rendezvous(ip, fewer).map(str::to_owned), winner.clone());
        }
        let more = nodes.iter().map(String::as_str).chain(core::iter::once(extra.as_str()));
        let after = rendezvous(ip, more).map(str::to_owned);
        prop_assert!(after == winner || after.as_deref() == Some(extra.as_str()));
    }
}

/// Addresses spread across nodes: every node of 2-6 gets 0.5x-1.5x its fair
/// share of 3,000 consecutive addresses.
#[test]
fn rendezvous_spreads_addresses_evenly() {
    for n in 2..=6usize {
        let nodes: Vec<String> = (0..n).map(|i| format!("node-{i}")).collect();
        let mut counts = vec![0usize; n];
        for i in 0..3000u32 {
            let ip = IpAddr::from((0xC0A8_0000u32 + i).to_be_bytes());
            let w = rendezvous(ip, nodes.iter().map(String::as_str)).unwrap();
            let idx = nodes.iter().position(|x| x == w).unwrap();
            counts[idx] += 1;
        }
        let fair = 3000 / n;
        for c in &counts {
            assert!(
                *c * 2 >= fair && *c * 2 <= fair * 3,
                "{n} nodes: {counts:?}"
            );
        }
    }
}
