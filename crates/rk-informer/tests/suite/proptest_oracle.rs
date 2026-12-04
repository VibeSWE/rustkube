//! Proptest state-machine oracle verifying cache, secondary index, `rk-meta-soa`
//! label selector, and event-delta equivalence across arbitrary sequences of
//! watch events, disconnects, and `410 Gone` relists in both `ListWatch` and
//! KEP-3157 `WatchList` modes.

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use proptest::prelude::*;
use rk_api_meta::Status;
use rk_client_api::mock::{MockClient, MockWatchHandle, MockWatchStream};
use rk_client_api::{
    ClientError, ClientWatchEvent, DeleteOptions, Identity, RequestContext, RkClient,
};
use rk_informer::{
    BackoffConfig, INDEX_BY_OWNER_UID, IndexDef, InformerClock, InformerConfig, InformerEvent,
    ManualClock, SharedIndexInformer, ShutdownController, SyncMode,
};
use rk_meta_soa::LabelSelector;

use crate::support::TestPod;

#[derive(Clone, Debug)]
enum Op {
    Upsert {
        ns_idx: u8,
        name_idx: u8,
        node_idx: Option<u8>,
        app_idx: u8,
        owner_mask: u8,
        phase_idx: u8,
    },
    Delete {
        ns_idx: u8,
        name_idx: u8,
    },
    Bookmark,
    TransientDisconnect,
    Relist410 {
        /// Mutations applied directly to the API server while the watch is expired.
        outage_ops: Vec<(u8, u8, bool, Option<u8>, u8, u8)>,
    },
}

const NAMESPACES: [&str; 3] = ["alpha", "default", "kube-system"];
const NAMES: [&str; 6] = ["p0", "p1", "p2", "p3", "p4", "p5"];
const NODES: [&str; 3] = ["node-a", "node-b", "node-c"];
const APPS: [&str; 3] = ["api", "db", "web"];
const OWNERS: [&str; 3] = ["rs-a", "rs-b", "rs-c"];
const PHASES: [&str; 3] = ["Pending", "Running", "Succeeded"];

fn build_pod(
    ns_idx: u8,
    name_idx: u8,
    rv: u64,
    node_idx: Option<u8>,
    app_idx: u8,
    owner_mask: u8,
    phase_idx: u8,
) -> TestPod {
    let ns = NAMESPACES[usize::from(ns_idx) % NAMESPACES.len()];
    let name = NAMES[usize::from(name_idx) % NAMES.len()];
    let node = node_idx.map(|i| NODES[usize::from(i) % NODES.len()]);
    let app = APPS[usize::from(app_idx) % APPS.len()];
    let phase = PHASES[usize::from(phase_idx) % PHASES.len()];

    let mut pod = TestPod::new(ns, name, &rv.to_string())
        .with_node(node)
        .with_phase(phase)
        .with_label("app", app);
    for (bit, owner) in OWNERS.iter().enumerate() {
        if (owner_mask & (1u8 << bit)) != 0 {
            pod = pod.with_owner(owner);
        }
    }
    pod
}

fn arb_op() -> impl Strategy<Value = Op> {
    prop_oneof![
        5 => (0u8..3, 0u8..6, proptest::option::of(0u8..3), 0u8..3, 0u8..8, 0u8..3).prop_map(
            |(ns_idx, name_idx, node_idx, app_idx, owner_mask, phase_idx)| Op::Upsert {
                ns_idx,
                name_idx,
                node_idx,
                app_idx,
                owner_mask,
                phase_idx,
            },
        ),
        2 => (0u8..3, 0u8..6).prop_map(|(ns_idx, name_idx)| Op::Delete { ns_idx, name_idx }),
        1 => Just(Op::Bookmark),
        1 => Just(Op::TransientDisconnect),
        2 => proptest::collection::vec(
            (0u8..3, 0u8..6, any::<bool>(), proptest::option::of(0u8..3), 0u8..3, 0u8..8),
            0..4,
        )
        .prop_map(|outage_ops| Op::Relist410 { outage_ops }),
    ]
}

async fn wait_for_rv_or_relist(
    informer: &SharedIndexInformer<TestPod>,
    target_rv: &str,
    min_relists: u64,
    min_watches: u64,
) {
    let lister = informer.lister();
    for _ in 0..500 {
        let stats = informer.stats();
        if stats.relists >= min_relists
            && stats.watches >= min_watches
            && lister.last_resource_version() == target_rv
        {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!(
        "timed out waiting for rv={target_rv}, relists>={min_relists}, watches>={min_watches}; got rv={}, stats={:?}",
        lister.last_resource_version(),
        informer.stats()
    );
}

fn verify_matches_oracle(
    informer: &SharedIndexInformer<TestPod>,
    oracle: &BTreeMap<(String, String), TestPod>,
    delta_reconstructed: &BTreeMap<(String, String), TestPod>,
) {
    let lister = informer.lister();
    let all = lister.list_all();
    assert_eq!(all.len(), oracle.len(), "lister len mismatch");

    // 1. Exact lexical order and full object equality vs oracle.
    let actual_vec: Vec<TestPod> = all.iter().map(|p| (**p).clone()).collect();
    let expected_vec: Vec<TestPod> = oracle.values().cloned().collect();
    assert_eq!(actual_vec, expected_vec, "list_all mismatch vs oracle");

    // 2. Event delta replay matches oracle identically (zero missed/phantom events!).
    assert_eq!(
        delta_reconstructed, oracle,
        "reconstructed delta stream diverged from oracle"
    );

    // 3. Per-namespace listing matches oracle.
    for ns in NAMESPACES {
        let expected_ns: Vec<TestPod> = oracle
            .values()
            .filter(|p| p.meta.namespace == ns)
            .cloned()
            .collect();
        let actual_ns: Vec<TestPod> = lister
            .list_namespace(ns)
            .iter()
            .map(|p| (**p).clone())
            .collect();
        assert_eq!(actual_ns, expected_ns, "list_namespace({ns}) mismatch");
    }

    // 4. Secondary index `node_name` matches oracle for every node (no stale entries!).
    for node in NODES {
        let expected: BTreeSet<(String, String)> = oracle
            .iter()
            .filter(|(_, p)| p.node_name.as_deref() == Some(node))
            .map(|(k, _)| k.clone())
            .collect();
        let actual: BTreeSet<(String, String)> = lister
            .by_index("node_name", node)
            .unwrap()
            .iter()
            .map(|p| (p.meta.namespace.clone(), p.meta.name.clone()))
            .collect();
        assert_eq!(actual, expected, "by_index(node_name, {node}) mismatch");
    }

    // 5. Built-in multi-valued secondary index `owner_uid` matches oracle.
    for owner in OWNERS {
        let expected: BTreeSet<(String, String)> = oracle
            .iter()
            .filter(|(_, p)| p.meta.owner_references.iter().any(|o| o.uid == owner))
            .map(|(k, _)| k.clone())
            .collect();
        let actual: BTreeSet<(String, String)> = lister
            .by_index(INDEX_BY_OWNER_UID, owner)
            .unwrap()
            .iter()
            .map(|p| (p.meta.namespace.clone(), p.meta.name.clone()))
            .collect();
        assert_eq!(actual, expected, "by_index(owner_uid, {owner}) mismatch");
    }

    // 6. `rk-meta-soa` Bloom label selector queries match oracle.
    for app in APPS {
        let sel = LabelSelector::parse(&format!("app={app}")).unwrap();
        let expected: BTreeSet<(String, String)> = oracle
            .iter()
            .filter(|(_, p)| p.meta.label("app") == Some(app))
            .map(|(k, _)| k.clone())
            .collect();
        let actual: BTreeSet<(String, String)> = lister
            .list_by_selector(&sel)
            .iter()
            .map(|p| (p.meta.namespace.clone(), p.meta.name.clone()))
            .collect();
        assert_eq!(actual, expected, "list_by_selector(app={app}) mismatch");
    }
}

async fn run_oracle_scenario(use_watch_list: bool, ops: Vec<Op>) {
    let mock = MockClient::new();
    let ctx = RequestContext::new(Identity::apiserver());
    let mut oracle: BTreeMap<(String, String), TestPod> = BTreeMap::new();
    let mut rv: u64 = 1;

    // Seed one initial object so cache starts non-empty.
    let init_pod = build_pod(1, 0, rv, Some(0), 0, 0b001, 1);
    init_pod.seed_into(&mock);
    oracle.insert(
        (init_pod.meta.namespace.clone(), init_pod.meta.name.clone()),
        init_pod.clone(),
    );

    let (mut watch_tx, watch_rx) = MockWatchStream::pair();
    if use_watch_list {
        watch_tx.push_event(ClientWatchEvent::Added(init_pod.to_raw()));
        watch_tx.push_event(ClientWatchEvent::initial_events_end_bookmark(
            rv.to_string(),
        ));
    }
    mock.enqueue_watch(watch_rx);

    let clock = ManualClock::instant();
    let cfg = InformerConfig::new()
        .with_sync_mode(if use_watch_list {
            SyncMode::WatchList
        } else {
            SyncMode::ListWatch
        })
        .with_clock(InformerClock::Manual(Arc::clone(&clock)))
        .with_backoff(BackoffConfig {
            initial: Duration::from_millis(10),
            max: Duration::from_millis(80),
            multiplier_x100: 200,
            jitter_percent: 10,
            seed: 7,
        });

    let informer = SharedIndexInformer::<TestPod>::new(cfg).expect("new informer");
    informer
        .add_index(IndexDef::single("node_name", |p: &TestPod| p.node_name.clone()).unwrap())
        .unwrap();
    informer.add_index(IndexDef::by_owner_uid()).unwrap();

    // Track exact event delta reconstruction via inline synchronous handler (0 async lag!).
    let delta_state: Arc<Mutex<BTreeMap<(String, String), TestPod>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let delta_state_c = Arc::clone(&delta_state);
    let _guard = informer.add_sync_handler(move |ev| {
        let mut map = delta_state_c.lock().unwrap();
        match ev {
            InformerEvent::Added(p) | InformerEvent::Modified { new: p, .. } => {
                map.insert(
                    (p.meta.namespace.clone(), p.meta.name.clone()),
                    (**p).clone(),
                );
            }
            InformerEvent::Deleted(p) => {
                map.remove(&(p.meta.namespace.clone(), p.meta.name.clone()));
            }
            InformerEvent::Resync(_) => {}
        }
    });

    let shutdown = ShutdownController::new();
    let run_inf = informer.clone();
    let run_client = mock.clone();
    let run_sig = shutdown.signal();
    let runner = tokio::spawn(async move { run_inf.run(&run_client, run_sig).await });

    informer.wait_for_sync().await.expect("initial sync");
    let mut expected_relists: u64 = 0;
    let mut expected_watches: u64 = 1;

    // Wait for watch #1 to open cleanly.
    for _ in 0..200 {
        if informer.stats().watches >= expected_watches {
            break;
        }
        tokio::task::yield_now().await;
    }

    for op in ops {
        match op {
            Op::Upsert {
                ns_idx,
                name_idx,
                node_idx,
                app_idx,
                owner_mask,
                phase_idx,
            } => {
                rv += 1;
                let pod = build_pod(
                    ns_idx, name_idx, rv, node_idx, app_idx, owner_mask, phase_idx,
                );
                let key = (pod.meta.namespace.clone(), pod.meta.name.clone());
                let existed = oracle.contains_key(&key);
                pod.seed_into(&mock);
                oracle.insert(key, pod.clone());
                let raw = pod.to_raw();
                if existed {
                    watch_tx.push_event(ClientWatchEvent::Modified(raw));
                } else {
                    watch_tx.push_event(ClientWatchEvent::Added(raw));
                }
            }
            Op::Delete { ns_idx, name_idx } => {
                let ns = NAMESPACES[usize::from(ns_idx) % NAMESPACES.len()];
                let name = NAMES[usize::from(name_idx) % NAMES.len()];
                let key = (ns.to_owned(), name.to_owned());
                if let Some(mut old) = oracle.remove(&key) {
                    rv += 1;
                    old.meta.resource_version = rv.to_string();
                    mock.delete(&ctx, &old.obj_ref(), &DeleteOptions::default())
                        .await
                        .expect("mock delete");
                    watch_tx.push_event(ClientWatchEvent::Deleted(old.to_raw()));
                }
            }
            Op::Bookmark => {
                rv += 1;
                watch_tx.push_event(ClientWatchEvent::bookmark(rv.to_string()));
            }
            Op::TransientDisconnect => {
                let (next_tx, next_rx): (MockWatchHandle, MockWatchStream) =
                    MockWatchStream::pair();
                mock.enqueue_watch(next_rx);
                expected_watches += 1;
                watch_tx.push_error(ClientError::stream_closed("transient drop"));
                watch_tx = next_tx;
            }
            Op::Relist410 { outage_ops } => {
                // Apply out-of-band server mutations while watch is expired.
                for (ns_idx, name_idx, is_delete, node_idx, app_idx, owner_mask) in outage_ops {
                    let ns = NAMESPACES[usize::from(ns_idx) % NAMESPACES.len()];
                    let name = NAMES[usize::from(name_idx) % NAMES.len()];
                    let key = (ns.to_owned(), name.to_owned());
                    if is_delete {
                        if let Some(old) = oracle.remove(&key) {
                            mock.delete(&ctx, &old.obj_ref(), &DeleteOptions::default())
                                .await
                                .expect("mock outage delete");
                        }
                    } else {
                        rv += 1;
                        let pod = build_pod(ns_idx, name_idx, rv, node_idx, app_idx, owner_mask, 1);
                        pod.seed_into(&mock);
                        oracle.insert(key, pod);
                    }
                }
                rv += 1;
                let (next_tx, next_rx) = MockWatchStream::pair();
                if use_watch_list {
                    for pod in oracle.values() {
                        next_tx.push_event(ClientWatchEvent::Added(pod.to_raw()));
                    }
                    next_tx.push_event(ClientWatchEvent::initial_events_end_bookmark(
                        rv.to_string(),
                    ));
                }
                mock.enqueue_watch(next_rx);
                expected_relists += 1;
                expected_watches += 1;
                watch_tx.push_event(ClientWatchEvent::error(Status::expired("410 compacted")));
                watch_tx = next_tx;

                // Push a trailing bookmark with our known `rv` to synchronize observation cleanly.
                rv += 1;
                watch_tx.push_event(ClientWatchEvent::bookmark(rv.to_string()));
                wait_for_rv_or_relist(
                    &informer,
                    &rv.to_string(),
                    expected_relists,
                    expected_watches,
                )
                .await;
                let reconstructed = delta_state.lock().unwrap().clone();
                verify_matches_oracle(&informer, &oracle, &reconstructed);
            }
        }
    }

    // Final sync fence via Bookmark and complete oracle verification.
    rv += 1;
    watch_tx.push_event(ClientWatchEvent::bookmark(rv.to_string()));
    wait_for_rv_or_relist(
        &informer,
        &rv.to_string(),
        expected_relists,
        expected_watches,
    )
    .await;

    let reconstructed = delta_state.lock().unwrap().clone();
    verify_matches_oracle(&informer, &oracle, &reconstructed);

    shutdown.shutdown();
    runner.await.unwrap().expect("clean shutdown");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn state_machine_oracle_matches_across_relists_and_indexes(
        use_watch_list in any::<bool>(),
        ops in proptest::collection::vec(arb_op(), 1..30),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build current_thread runtime");
        rt.block_on(run_oracle_scenario(use_watch_list, ops));
    }
}
