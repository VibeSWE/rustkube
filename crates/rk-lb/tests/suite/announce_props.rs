//! Property tests of what a speaker announces: never an address outside the
//! pools, the Service's status, or this node's share; never for a Service
//! RustKube does not own.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use proptest::prelude::*;
use rk_api_core::{LoadBalancerIngress, Service};
use rk_lb::PoolSet;
use rk_lb::announce::{candidates, targets, targets_of};
use rk_lb::svc::{ANNOTATION_ANNOUNCED_BY, CLASS, FINALIZER, format_announced_by};

const ME: &str = "me";

fn addr(i: u8) -> IpAddr {
    // 10.0.0.0-10.0.0.7 are pool addresses, 10.0.1.x are not.
    if i < 8 {
        IpAddr::from([10, 0, 0, i])
    } else {
        IpAddr::from([10, 0, 1, i])
    }
}

#[derive(Clone, Debug)]
struct Shape {
    owned: bool,
    class: u8,
    lb: bool,
    announced: Vec<(u8, bool)>,
    status: BTreeSet<u8>,
}

fn shape() -> impl Strategy<Value = Shape> {
    (
        any::<bool>(),
        0u8..3,
        prop::bool::weighted(0.9),
        proptest::collection::vec((0u8..12, any::<bool>()), 0..5),
        proptest::collection::btree_set(0u8..12, 0..5),
    )
        .prop_map(|(owned, class, lb, announced, status)| Shape {
            owned,
            class,
            lb,
            announced,
            status,
        })
}

fn build(i: usize, s: &Shape) -> Service {
    let mut svc = Service::default();
    "ns".clone_into(&mut svc.metadata.namespace);
    svc.metadata.name = format!("s{i}");
    if s.lb { "LoadBalancer" } else { "ClusterIP" }.clone_into(&mut svc.spec.type_);
    svc.spec.load_balancer_class = match s.class {
        0 => None,
        1 => Some(CLASS.to_owned()),
        _ => Some("metallb".to_owned()),
    };
    if s.owned {
        svc.metadata.finalizers.push(FINALIZER.to_owned());
    }
    let map: BTreeMap<IpAddr, String> = s
        .announced
        .iter()
        .map(|(i, mine)| (addr(*i), if *mine { ME } else { "other" }.to_owned()))
        .collect();
    svc.metadata.annotations = Some(BTreeMap::from([(
        ANNOTATION_ANNOUNCED_BY.to_owned(),
        format_announced_by(&map),
    )]));
    svc.status.load_balancer.ingress = s
        .status
        .iter()
        .map(|i| LoadBalancerIngress {
            ip: addr(*i).to_string(),
            ..LoadBalancerIngress::default()
        })
        .collect();
    svc
}

proptest! {
    #[test]
    fn speakers_announce_only_their_own_owned_pool_addresses(shapes in proptest::collection::vec(shape(), 0..6)) {
        let pools = PoolSet::parse_flags(&["10.0.0.0-10.0.0.7"], false).unwrap();
        let services: Vec<Service> = shapes.iter().enumerate().map(|(i, s)| build(i, s)).collect();
        let all = targets(&services, ME, &pools);
        let mut expected = BTreeSet::new();
        for s in &shapes {
            if !(s.owned && s.lb && s.class < 2) {
                continue;
            }
            // Later duplicates of an address in one annotation win (map semantics).
            let mine: BTreeMap<IpAddr, bool> = s.announced.iter().map(|(i, m)| (addr(*i), *m)).collect();
            for (ip, m) in mine {
                let shown = s.status.iter().any(|i| addr(*i) == ip);
                if m && shown && pools.contains(ip) {
                    expected.insert(ip);
                }
            }
        }
        prop_assert_eq!(&all, &expected);
        prop_assert!(all.iter().all(|ip| pools.contains(*ip)));
        for svc in &services {
            prop_assert!(targets_of(svc, ME, &pools).is_subset(&all));
            prop_assert!(targets_of(svc, "nobody", &pools).is_empty());
        }
    }
}

fn node_set(max: u8) -> impl Strategy<Value = BTreeSet<String>> {
    proptest::collection::btree_set(
        (0u8..max).prop_map(|i| format!("n{i}")),
        0..=usize::from(max),
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// An announcer candidate is alive, eligible and, for every `Local`
    /// holder, runs one of its endpoints; every node meeting all of that is
    /// a candidate (nobody is skipped for no reason).
    #[test]
    fn candidates_are_exactly_the_qualified_nodes(
        alive in node_set(6),
        eligible in node_set(6),
        locals in proptest::collection::vec(prop::option::of(node_set(6)), 0..4),
    ) {
        let got = candidates(&alive, &eligible, locals.iter().map(Option::as_ref));
        for i in 0..6u8 {
            let n = format!("n{i}");
            let qualified = alive.contains(&n)
                && eligible.contains(&n)
                && locals.iter().flatten().all(|s| s.contains(&n));
            prop_assert_eq!(got.contains(&n), qualified, "{}", n);
        }
    }
}
