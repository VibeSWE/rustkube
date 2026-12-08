//! Equivalence of the chunked copy-on-write namespace buckets with a plain
//! `BTreeMap` reference model, driven through real watch events on namespaces
//! large enough to split and merge chunks (64 entries each), while earlier
//! snapshots are held and must stay frozen.
//!
//! After every event the published snapshot's `list_all`, `list_namespace`,
//! `len` and `get` must match the model exactly (same contents, same sorted
//! `(namespace, name)` order); every held snapshot must still match the model
//! as of the moment it was taken.

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;
use rk_client_api::ClientWatchEvent;
use rk_client_api::mock::{MockClient, MockWatchStream};
use rk_informer::{
    InformerClock, InformerConfig, Lister, ManualClock, SharedIndexInformer, ShutdownController,
    StoreSnapshot,
};

use crate::support::TestPod;

const NAMESPACES: [&str; 2] = ["alpha", "beta"];
const NAME_SPACE: u16 = 320;
const HELD_EVERY: usize = 53;
const HELD_MAX: usize = 6;
const VERIFY_HELD_EVERY: usize = 25;

/// `(namespace, name) -> resourceVersion`.
type Model = BTreeMap<(String, String), String>;

#[derive(Clone, Copy, Debug)]
struct Op {
    delete: bool,
    ns: u8,
    name: u16,
}

fn pod_name(i: u16) -> String {
    format!("p-{i:03}")
}

fn ops(delete_pct: u32, len: core::ops::Range<usize>) -> impl Strategy<Value = Vec<Op>> {
    proptest::collection::vec(
        (0u32..100, 0u8..2, 0u16..NAME_SPACE).prop_map(move |(roll, ns, name)| Op {
            delete: roll < delete_pct,
            ns,
            name,
        }),
        len,
    )
}

/// Grow, churn, shrink (so chunks merge), then regrow.
fn arb_script() -> impl Strategy<Value = Vec<Op>> {
    (
        ops(10, 150..400),
        ops(50, 50..200),
        ops(95, 400..800),
        ops(30, 50..150),
    )
        .prop_map(|(grow, churn, shrink, regrow)| {
            let mut all = grow;
            all.extend(churn);
            all.extend(shrink);
            all.extend(regrow);
            all
        })
}

async fn wait_generation(lister: &Lister<TestPod>, target: u64) {
    for _ in 0..100_000 {
        if lister.generation() >= target {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("snapshot generation never reached {target}");
}

fn assert_matches(snap: &StoreSnapshot<TestPod>, model: &Model, ctx: &str) {
    assert_eq!(snap.len(), model.len(), "{ctx}: len");
    let all = snap.list_all();
    assert_eq!(all.len(), model.len(), "{ctx}: list_all len");
    for (obj, ((ns, name), rv)) in all.iter().zip(model) {
        let m = &obj.meta;
        assert_eq!(
            (
                m.namespace.as_str(),
                m.name.as_str(),
                m.resource_version.as_str()
            ),
            (ns.as_str(), name.as_str(), rv.as_str()),
            "{ctx}: list_all entry"
        );
    }
    for ns in NAMESPACES {
        let expected: Vec<(&str, &str)> = model
            .iter()
            .filter(|((n, _), _)| n == ns)
            .map(|((_, name), rv)| (name.as_str(), rv.as_str()))
            .collect();
        let listed = snap.list_namespace(ns);
        assert!(listed.iter().all(|p| p.meta.namespace == ns), "{ctx}: ns");
        let got: Vec<(&str, &str)> = listed
            .iter()
            .map(|p| (p.meta.name.as_str(), p.meta.resource_version.as_str()))
            .collect();
        assert_eq!(got, expected, "{ctx}: list_namespace({ns})");
    }
}

async fn run_bucket_scenario(initial: BTreeSet<(u8, u16)>, script: Vec<Op>) {
    let mock = MockClient::new();
    let mut model = Model::new();
    for (k, &(ns, name)) in initial.iter().enumerate() {
        let ns = NAMESPACES[usize::from(ns)];
        let name = pod_name(name);
        let rv = (k + 1).to_string();
        TestPod::new(ns, &name, &rv).seed_into(&mock);
        model.insert((ns.to_owned(), name), rv);
    }
    let (w_tx, w_rx) = MockWatchStream::pair();
    mock.enqueue_watch(w_rx);

    let cfg = InformerConfig::new().with_clock(InformerClock::Manual(ManualClock::paused()));
    let informer = SharedIndexInformer::<TestPod>::new(cfg).unwrap();
    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let handle = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });
    informer.wait_for_sync().await.unwrap();

    let lister = informer.lister();
    assert_matches(&lister.snapshot(), &model, "initial list");

    let mut held: Vec<(StoreSnapshot<TestPod>, Model, usize)> = Vec::new();
    for (i, op) in script.iter().enumerate() {
        let ns = NAMESPACES[usize::from(op.ns)];
        let name = pod_name(op.name);
        let rv = (100_000 + i).to_string();
        let pod = TestPod::new(ns, &name, &rv);
        let base = lister.generation();
        if op.delete {
            w_tx.push_event(ClientWatchEvent::Deleted(pod.to_raw()));
            model.remove(&(ns.to_owned(), name.clone()));
        } else {
            w_tx.push_event(ClientWatchEvent::Modified(pod.to_raw()));
            model.insert((ns.to_owned(), name.clone()), rv);
        }
        wait_generation(&lister, base + 1).await;

        let snap = lister.snapshot();
        let ctx = format!("step {i} {op:?}");
        assert_matches(&snap, &model, &ctx);
        assert_eq!(
            snap.get(ns, &name).map(|p| p.meta.resource_version.clone()),
            model.get(&(ns.to_owned(), name)).cloned(),
            "{ctx}: get"
        );
        if i % HELD_EVERY == 0 {
            held.push((snap, model.clone(), i));
            if held.len() > HELD_MAX {
                drop(held.remove(0));
            }
        }
        if i % VERIFY_HELD_EVERY == 0 {
            for (s, m, at) in &held {
                assert_matches(s, m, &format!("snapshot held at step {at}, now step {i}"));
            }
        }
    }
    for (s, m, at) in &held {
        assert_matches(s, m, &format!("snapshot held at step {at}, end"));
    }

    shutdown.shutdown();
    handle.await.unwrap().unwrap();
    drop(w_tx);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]

    #[test]
    fn chunked_buckets_match_btreemap_model_and_held_snapshots_stay_frozen(
        initial in proptest::collection::btree_set((0u8..2, 0u16..NAME_SPACE), 0..400),
        script in arb_script(),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build current_thread runtime");
        rt.block_on(run_bucket_scenario(initial, script));
    }
}
