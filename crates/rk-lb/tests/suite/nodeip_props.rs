//! Property tests of node-ip planning and the node-port book.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use proptest::prelude::*;
use rk_lb::nodeip::{PortBook, PortError, ingress};
use rk_lb::{Family, FamilyPolicy, NodeView, PortKey, Protocol, SvcKey};

fn node_strategy(i: usize) -> impl Strategy<Value = NodeView> {
    (
        any::<bool>(),
        prop::bool::weighted(0.2),
        proptest::collection::vec(0u8..6, 0..3),
        proptest::collection::vec(0u8..6, 0..2),
    )
        .prop_map(move |(ready, excluded, internal, external)| {
            let addr = |k: u8, base: u8| -> IpAddr {
                if k.is_multiple_of(2) {
                    IpAddr::from([10, base, u8::try_from(i).unwrap_or(0), k])
                } else {
                    IpAddr::from([
                        0xfd,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        base,
                        0,
                        u8::try_from(i).unwrap_or(0),
                        k,
                    ])
                }
            };
            NodeView {
                name: format!("node-{i}"),
                ready,
                excluded,
                internal: internal.into_iter().map(|k| addr(k, 1)).collect(),
                external: external.into_iter().map(|k| addr(k, 2)).collect(),
            }
        })
}

fn nodes_strategy() -> impl Strategy<Value = Vec<NodeView>> {
    (0usize..6).prop_flat_map(|n| (0..n).map(node_strategy).collect::<Vec<_>>())
}

fn policy_strategy() -> impl Strategy<Value = FamilyPolicy> {
    (prop_oneof![Just(Family::V4), Just(Family::V6)], 0u8..3).prop_map(|(f, k)| match k {
        0 => FamilyPolicy::Single(f),
        1 => FamilyPolicy::PreferDual(f),
        _ => FamilyPolicy::RequireDual(f),
    })
}

proptest! {
    #[test]
    fn ingress_is_exactly_the_eligible_nodes_addresses(
        nodes in nodes_strategy(),
        policy in policy_strategy(),
        local_mask in proptest::option::of(proptest::collection::vec(any::<bool>(), 6)),
    ) {
        let local: Option<BTreeSet<String>> = local_mask.map(|m| {
            m.iter().enumerate().filter(|(_, on)| **on).map(|(i, _)| format!("node-{i}")).collect()
        });
        let got = ingress(&nodes, policy, local.as_ref());
        let mut expected = Vec::new();
        for (family, _) in policy.wanted() {
            let mut ips: Vec<IpAddr> = nodes
                .iter()
                .filter(|n| n.ready && !n.excluded)
                .filter(|n| local.as_ref().is_none_or(|l| l.contains(&n.name)))
                .filter_map(|n| n.external.iter().chain(&n.internal).copied().find(|ip| Family::of(*ip) == family))
                .collect();
            ips.sort_unstable();
            ips.dedup();
            expected.extend(ips);
        }
        prop_assert_eq!(&got, &expected);
        // Never an address of a not-ready or excluded node, never a family the
        // Service lacks, no duplicates.
        let bad: BTreeSet<IpAddr> = nodes.iter().filter(|n| !n.ready || n.excluded)
            .flat_map(|n| n.internal.iter().chain(&n.external).copied()).collect();
        prop_assert!(got.iter().all(|ip| !bad.contains(ip)));
        prop_assert!(got.iter().all(|ip| policy.allows(Family::of(*ip))));
        let uniq: BTreeSet<&IpAddr> = got.iter().collect();
        prop_assert_eq!(uniq.len(), got.len());
    }

    #[test]
    fn the_port_book_never_double_books(ops in proptest::collection::vec((0u8..5, proptest::collection::btree_set((0u8..2, prop_oneof![Just(22u16), Just(80), Just(443), Just(53), Just(30080), Just(8080)]), 0..3), any::<bool>()), 1..40)) {
        let tcp22 = PortKey { protocol: Protocol::Tcp, port: 22 };
        let mut book = PortBook::new([tcp22].into(), vec![(30000, 32767)]);
        let mut model: BTreeMap<SvcKey, BTreeSet<PortKey>> = BTreeMap::new();
        for (svc, ports, release) in ops {
            let key = SvcKey::new("ns", &format!("s{svc}"));
            if release {
                book.release(&key);
                model.remove(&key);
            } else {
                let ports: BTreeSet<PortKey> = ports
                    .into_iter()
                    .map(|(p, port)| PortKey { protocol: if p == 0 { Protocol::Tcp } else { Protocol::Udp }, port })
                    .collect();
                model.remove(&key);
                let others: BTreeMap<PortKey, SvcKey> = model.iter().flat_map(|(k, ps)| ps.iter().map(move |p| (*p, k.clone()))).collect();
                match book.claim(&key, &ports) {
                    Ok(()) => {
                        prop_assert!(ports.iter().all(|p| !book.is_reserved(*p) && !others.contains_key(p)));
                        model.insert(key.clone(), ports.clone());
                    }
                    Err(PortError::Reserved(p)) => prop_assert!(book.is_reserved(p) && ports.contains(&p)),
                    Err(PortError::Taken { port, by }) => {
                        prop_assert_eq!(others.get(&port), Some(&by));
                    }
                }
                // All or nothing.
                let held: BTreeSet<PortKey> = book.ports_of(&key).collect();
                let none = BTreeSet::new();
                prop_assert_eq!(&held, model.get(&key).unwrap_or(&none));
            }
            // Book and model agree on every owner.
            for (k, ps) in &model {
                for p in ps {
                    prop_assert_eq!(book.owner(*p), Some(k));
                }
            }
            let total: usize = model.values().map(BTreeSet::len).sum();
            let booked: usize = model.keys().map(|k| book.ports_of(k).count()).sum();
            prop_assert_eq!(total, booked);
        }
    }
}
