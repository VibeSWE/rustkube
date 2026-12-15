//! Model-based property tests of the allocator: random sequences of
//! assign / release / restart-claim over small pools, checked after every
//! step against the invariants and a brute-force oracle.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use proptest::prelude::*;
use rk_lb::{AllocError, Family, FamilyPolicy, Ipam, PoolSet, PortKey, Protocol, Request, SvcKey};

const POOLS: &[&str] = &[
    "a=10.0.0.0-10.0.0.4",
    "b=10.0.1.254-10.0.2.1",
    "six=fd00::1-fd00::3",
];

fn pools(avoid_buggy: bool) -> PoolSet {
    PoolSet::parse_flags(POOLS, avoid_buggy).unwrap_or_default()
}

/// Every address any pool range spans, plus two outside every pool.
fn universe() -> Vec<IpAddr> {
    let set = pools(false);
    let mut out: Vec<IpAddr> = set
        .pools()
        .iter()
        .flat_map(|p| {
            [Family::V4, Family::V6]
                .into_iter()
                .flat_map(move |f| p.addresses(f).collect::<Vec<_>>())
        })
        .collect();
    out.extend(
        ["192.0.2.9", "2001:db8::9"]
            .iter()
            .filter_map(|s| s.parse::<IpAddr>().ok()),
    );
    out
}

fn key_strategy() -> impl Strategy<Value = SvcKey> {
    (0u8..6).prop_map(|i| SvcKey::new(if i % 2 == 0 { "ns" } else { "other" }, &format!("s{i}")))
}

fn port_strategy() -> impl Strategy<Value = BTreeSet<PortKey>> {
    proptest::collection::btree_set(
        prop_oneof![
            Just(PortKey {
                protocol: Protocol::Tcp,
                port: 80
            }),
            Just(PortKey {
                protocol: Protocol::Tcp,
                port: 443
            }),
            Just(PortKey {
                protocol: Protocol::Udp,
                port: 53
            }),
            Just(PortKey {
                protocol: Protocol::Tcp,
                port: 53
            }),
        ],
        0..3,
    )
}

fn family_strategy() -> impl Strategy<Value = FamilyPolicy> {
    let f = prop_oneof![Just(Family::V4), Just(Family::V6)];
    (f, 0u8..3).prop_map(|(f, k)| match k {
        0 => FamilyPolicy::Single(f),
        1 => FamilyPolicy::PreferDual(f),
        _ => FamilyPolicy::RequireDual(f),
    })
}

fn request_strategy() -> impl Strategy<Value = Request> {
    let u = universe();
    (
        key_strategy(),
        family_strategy(),
        proptest::collection::vec(proptest::sample::select(u), 0..3),
        prop_oneof![
            4 => Just(None),
            1 => Just(Some("a".to_owned())),
            1 => Just(Some("b".to_owned())),
            1 => Just(Some("six".to_owned())),
            1 => Just(Some("missing".to_owned())),
        ],
        prop_oneof![2 => Just(None), 1 => Just(Some("k1".to_owned())), 1 => Just(Some("k2".to_owned()))],
        port_strategy(),
        prop_oneof![3 => Just(None), 1 => Just(Some("app=a".to_owned())), 1 => Just(Some("app=b".to_owned()))],
        // Most requests allocate; some name addresses.
        prop::bool::weighted(0.25),
    )
        .prop_map(|(key, families, requested, pool, sharing_key, ports, local_selector, explicit)| {
            let mut requested = if explicit { requested } else { Vec::new() };
            requested.dedup();
            Request { key, families, requested, pool, sharing_key, ports, local_selector }
        })
}

#[derive(Clone, Debug)]
enum Op {
    Assign(Request, Vec<IpAddr>),
    Release(SvcKey),
    Claim(Request, Vec<IpAddr>),
}

fn op_strategy() -> impl Strategy<Value = Op> {
    let u = universe();
    prop_oneof![
        6 => (request_strategy(), proptest::collection::vec(proptest::sample::select(u.clone()), 0..2))
            .prop_map(|(r, c)| Op::Assign(r, c)),
        2 => key_strategy().prop_map(Op::Release),
        1 => (request_strategy(), proptest::collection::vec(proptest::sample::select(u), 0..3))
            .prop_map(|(r, c)| Op::Claim(r, c)),
    ]
}

type Snapshot = BTreeMap<SvcKey, Vec<IpAddr>>;

fn snapshot(ipam: &Ipam) -> Snapshot {
    ipam.services()
        .map(|k| (k.clone(), ipam.held(k).to_vec()))
        .collect()
}

/// Brute-force compatibility from the model's requests.
fn shareable(model: &BTreeMap<SvcKey, Request>, ipam: &Ipam, req: &Request, ip: IpAddr) -> bool {
    ipam.holders(ip).filter(|k| **k != req.key).all(|k| {
        let Some(h) = model.get(k) else { return false };
        h.sharing_key.is_some()
            && h.sharing_key == req.sharing_key
            && h.ports.is_disjoint(&req.ports)
            && h.local_selector == req.local_selector
    })
}

fn candidate_pools<'a>(set: &'a PoolSet, req: &Request) -> Vec<&'a rk_lb::Pool> {
    match &req.pool {
        Some(name) => set.pool(name).into_iter().collect(),
        None => set.pools().iter().collect(),
    }
}

fn check_assign(
    model: &BTreeMap<SvcKey, Request>,
    before: &Ipam,
    after: &Ipam,
    req: &Request,
    out: &Result<Vec<IpAddr>, AllocError>,
) -> Result<(), TestCaseError> {
    match out {
        Ok(ips) => {
            prop_assert!(
                !ips.is_empty(),
                "a success holds at least the primary family"
            );
            prop_assert_eq!(after.held(&req.key), ips.as_slice());
            for ip in ips {
                prop_assert!(
                    req.families.allows(Family::of(*ip)),
                    "{ip} has a family the Service lacks"
                );
                if let Some(pool) = &req.pool {
                    prop_assert!(after.pools().pool(pool).is_some_and(|p| p.contains(*ip)));
                }
            }
            if req.requested.is_empty() {
                // The primary family is always first and always present.
                let primary = req.families.wanted().first().map(|(f, _)| *f);
                prop_assert_eq!(ips.first().map(|ip| Family::of(*ip)), primary);
                if matches!(req.families, FamilyPolicy::RequireDual(_)) {
                    prop_assert_eq!(ips.len(), 2);
                }
            } else {
                prop_assert_eq!(
                    ips,
                    &req.requested,
                    "requested addresses are honoured exactly"
                );
            }
        }
        Err(e) => {
            prop_assert!(
                after.held(&req.key).is_empty(),
                "a failed assign must hold nothing ({e})"
            );
            // Exhaustion is real: no free or shareable address of that family
            // exists in the candidate pools (the Service's own previous holds
            // were released first, so they count as free).
            if let AllocError::Exhausted { family, .. } = e {
                let mut without = before.clone();
                without.release(&req.key);
                for p in candidate_pools(after.pools(), req) {
                    for ip in p.addresses(*family) {
                        let free = without.holders(ip).next().is_none();
                        prop_assert!(!free, "{ip} was free but the pool was reported exhausted");
                        prop_assert!(
                            !(req.sharing_key.is_some() && shareable(model, &without, req, ip)),
                            "{ip} was shareable but the pool was reported exhausted"
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

fn run_ops(ops: Vec<Op>, avoid_buggy: bool) -> Result<(), TestCaseError> {
    let mut ipam = Ipam::new(pools(avoid_buggy));
    let mut model: BTreeMap<SvcKey, Request> = BTreeMap::new();
    for op in ops {
        match op {
            Op::Assign(req, current) => {
                let before = ipam.clone();
                let out = ipam.assign(&req, &current);
                check_assign(&model, &before, &ipam, &req, &out)?;
                match &out {
                    Ok(ips) => {
                        model.insert(req.key.clone(), req.clone());
                        // Idempotence: the same request with its own result
                        // as status changes nothing.
                        let snap = snapshot(&ipam);
                        let again = ipam.assign(&req, ips);
                        prop_assert_eq!(again.as_ref().ok(), Some(ips));
                        prop_assert_eq!(snapshot(&ipam), snap);
                    }
                    Err(_) => {
                        model.remove(&req.key);
                    }
                }
            }
            Op::Release(key) => {
                let held: Vec<IpAddr> = ipam.held(&key).to_vec();
                let released = ipam.release(&key);
                prop_assert_eq!(released, held);
                prop_assert!(ipam.held(&key).is_empty());
                for ip in ipam.held_addresses() {
                    prop_assert!(
                        ipam.holders(ip).all(|k| *k != key),
                        "{} still listed on {ip}",
                        key
                    );
                }
                model.remove(&key);
            }
            Op::Claim(req, current) => {
                let before = snapshot(&ipam);
                let kept = ipam.claim_existing(&req, &current);
                prop_assert!(
                    kept.iter().all(|ip| current.contains(ip)),
                    "claim must never allocate"
                );
                // Nobody else lost or gained anything.
                let mut after = snapshot(&ipam);
                let mut before = before;
                after.remove(&req.key);
                before.remove(&req.key);
                prop_assert_eq!(after, before);
                if kept.is_empty() {
                    model.remove(&req.key);
                } else {
                    model.insert(req.key.clone(), req);
                }
            }
        }
        ipam.check_invariants().map_err(TestCaseError::fail)?;
        // Usage accounting matches the distinct held addresses.
        let used: u128 = ipam.usage().iter().map(|u| u.used).sum();
        prop_assert_eq!(used, ipam.held_addresses().count() as u128);
        prop_assert!(ipam.usage().iter().all(|u| u.used <= u.capacity));
    }
    // Restart: rebuilding from the statuses (in either order) restores the
    // exact same holds.
    let snap = snapshot(&ipam);
    for reverse in [false, true] {
        let mut rebuilt = Ipam::new(pools(avoid_buggy));
        let mut keys: Vec<&SvcKey> = snap.keys().collect();
        if reverse {
            keys.reverse();
        }
        for k in keys {
            let req = model
                .get(k)
                .ok_or_else(|| TestCaseError::fail(format!("{k} held without a model request")))?;
            let kept = rebuilt.claim_existing(req, snap.get(k).map_or(&[], Vec::as_slice));
            prop_assert_eq!(Some(&kept), snap.get(k));
        }
        prop_assert_eq!(snapshot(&rebuilt), snap.clone());
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn random_operation_sequences_keep_every_invariant(
        ops in proptest::collection::vec(op_strategy(), 1..40),
        avoid_buggy in any::<bool>(),
    ) {
        run_ops(ops, avoid_buggy)?;
    }

    /// Filling a pool, releasing any subset and refilling hands out exactly
    /// the released addresses: nothing leaks.
    #[test]
    fn released_addresses_are_reused_and_nothing_leaks(release_mask in proptest::collection::vec(any::<bool>(), 5)) {
        let set = PoolSet::parse_flags(&["10.9.0.10-10.9.0.14"], false).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let mut ipam = Ipam::new(set);
        let mut by_key = BTreeMap::new();
        for i in 0..5 {
            let r = Request::simple(SvcKey::new("ns", &format!("fill{i}")));
            by_key.insert(r.key.clone(), ipam.assign(&r, &[]).map_err(|e| TestCaseError::fail(e.to_string()))?);
        }
        let extra = Request::simple(SvcKey::new("ns", "extra"));
        let exhausted = matches!(ipam.assign(&extra, &[]), Err(AllocError::Exhausted { .. }));
        prop_assert!(exhausted, "the full pool must report exhaustion");
        let mut freed = BTreeSet::new();
        for (i, release) in release_mask.iter().enumerate() {
            if *release {
                freed.extend(ipam.release(&SvcKey::new("ns", &format!("fill{i}"))));
            }
        }
        let mut regained = BTreeSet::new();
        for i in 0..freed.len() {
            let r = Request::simple(SvcKey::new("ns", &format!("new{i}")));
            regained.extend(ipam.assign(&r, &[]).map_err(|e| TestCaseError::fail(e.to_string()))?);
        }
        prop_assert_eq!(&regained, &freed);
        let exhausted = matches!(ipam.assign(&extra, &[]), Err(AllocError::Exhausted { .. }));
        prop_assert!(exhausted, "the full pool must report exhaustion");
        ipam.check_invariants().map_err(TestCaseError::fail)?;
    }

    /// Fresh allocations always take the lowest free address, pools in
    /// configuration order (MetalLB's order; the differential e2e relies on
    /// it).
    #[test]
    fn fresh_allocations_take_the_lowest_free_address(
        pre in proptest::collection::btree_set(0usize..8, 0..8),
    ) {
        let set = PoolSet::parse_flags(&["x=10.8.0.4-10.8.0.7", "y=10.8.0.0-10.8.0.3"], false)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let order: Vec<IpAddr> = set.pools().iter().flat_map(|p| p.addresses(Family::V4).collect::<Vec<_>>()).collect();
        let mut ipam = Ipam::new(set);
        for i in &pre {
            if let Some(ip) = order.get(*i) {
                let mut r = Request::simple(SvcKey::new("pre", &i.to_string()));
                r.requested = vec![*ip];
                ipam.assign(&r, &[]).map_err(|e| TestCaseError::fail(e.to_string()))?;
            }
        }
        let expected = order.iter().copied().find(|ip| ipam.holders(*ip).next().is_none());
        let got = ipam.assign(&Request::simple(SvcKey::new("ns", "new")), &[]).ok().and_then(|v| v.first().copied());
        prop_assert_eq!(got, expected);
    }
}
