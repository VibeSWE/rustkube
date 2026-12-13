//! Regression tests for Astra 6.2 R12 review findings (4 P1):
//!
//! 1. An UNGATED stale typed relist (`list_rv` 15) omitting blocking `A@20`
//!    emits a synthetic `Deleted(A@20)`; the relist's `list_rv` must be
//!    compared with the source observation (`20`) and `A` must NOT be
//!    withdrawn (the owner must not finalize). A later fresh relist
//!    (`list_rv >= 20`) withdraws it cleanly.
//! 2. A numeric typed gate never clears below the highest numeric RV recorded
//!    for its coordinate: blocking `A@20` + stale UID-less update at RV 10 +
//!    relist at RV 15 omitting the coordinate (with `reconcile_typed_gates`
//!    running before the synthetic delete) keeps the gate shut and `A`
//!    blocking; a relist at RV 25 clears it.
//! 3. A clean typed relist installs new blockers (`Added` / `Modified`)
//!    BEFORE exposing `Deleted` withdrawals: replacing blocking `dep-a` with
//!    blocking `dep-b` (different name) never shows the owner 0 blockers
//!    after ANY single informer callback.
//! 4. `gc_monitor` persists `max_seen_rv` across rejected pages and
//!    pagination `410` restarts: (a) a rejected first page (empty collection
//!    RV + continue token + UID-less item at RV 20) and (b) a page 1 at RV 20
//!    whose continuation answers `410 Gone` both advance the watermark, so a
//!    subsequent empty LIST at RV 15 is rejected.
//!
//! R13 P1: a clean typed relist transferring the ONLY blocker of a
//! foreground-deleting owner from `dep-a` to `dep-b` (both `Modified`,
//! delivered in key order `dep-a` before `dep-b`) never shows the owner 0
//! blockers after the `Modified(dep-a)` callback: the first callback of the
//! relist ingests the whole committed snapshot under one graph lock.
//!
//! R14 P1: a mixed typed relist delivering `Modified(a-owner)` (foreground
//! deletion starts), `Added(b-new)` (blocking ownerRef, empty UID) and
//! `Modified(c-old)` (drops the owner's ONLY blocking edge) raises the
//! UID-less gate for `b-new` while ingesting the committed snapshot on the
//! FIRST callback, before `c-old`'s edge is dropped: the owner is never
//! observable with 0 blockers and an open gate.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rk_api_core::ConfigMap;
use rk_api_meta::{DeleteOptions, ListMeta};
use rk_client_api::mock::{MockClient, MockWatchStream};
use rk_client_api::{
    ClientWatchEvent, ContentFormat, ListResult, RawObject, RequestContext, ResourceObject,
    RkClient,
};
use rk_controller_manager::gc::{FINALIZER_FOREGROUND, GcState, watch_kind};
use rk_controller_manager::resource::encode_message;
use rk_controller_manager::{ControllerContext, GarbageCollector, Kube, ResourceRegistry};
use rk_controller_runtime::{ControllerConfig, LiveWriteSink, RuntimeClock};
use rk_informer::{
    InformerClock, InformerConfig, InformerEvent, ManualClock, SharedIndexInformer,
    ShutdownController, SyncHandlerGuard,
};
use tokio::task::JoinHandle;

use super::fake::{FakeServer, gone_err};
use super::regress_r3::{gc, generic, in_graph, owner_ref, widgets};
use super::regress_r5::{gc_config, setup};
use super::regress_r11::{
    bump_mock_revision, fg_deleting_cm, gone_410_event, kube_cm, raw_cm, seed_cm,
};
use super::{cm_with_owner, consistently, eventually, start, stop};

type Inf = SharedIndexInformer<Kube<ConfigMap>>;
type Guards = Vec<SyncHandlerGuard<Kube<ConfigMap>>>;

/// One typed `ConfigMap` informer feeding a real GC controller over a
/// [`MockClient`] (manual watch streams), with optional inline sync hooks
/// registered BEFORE (`pre`) and AFTER (`post`) the collector's own handler.
struct Rig {
    informer: Inf,
    state: GcState,
    _guards: Guards,
    ctrl_shut: ShutdownController,
    ctrl_task: JoinHandle<()>,
    inf_shut: ShutdownController,
    inf_task: JoinHandle<()>,
}

impl Rig {
    async fn start(
        mock: &MockClient,
        name: &str,
        pre: impl FnOnce(&Inf, &GcState) -> Guards,
        post: impl FnOnce(&Inf, &GcState) -> Guards,
    ) -> Self {
        let informer = Inf::new(
            InformerConfig::new()
                .with_clock(InformerClock::Manual(ManualClock::instant()))
                .with_track_relist_keys(true),
        )
        .unwrap();
        let inf_shut = ShutdownController::new();
        let inf_task = {
            let inf = informer.clone();
            let client = mock.clone();
            let sig = inf_shut.signal();
            tokio::spawn(async move {
                inf.run(&client, sig).await.unwrap();
            })
        };
        informer.wait_for_sync().await.unwrap();

        let ctx = ControllerContext::new(
            mock.clone(),
            LiveWriteSink::new(mock.clone()),
            RequestContext::default(),
            RuntimeClock::default(),
        );
        let gc_reconciler = GarbageCollector::new(ctx, ResourceRegistry::builtin());
        let state = gc_reconciler.state();
        let ctrl = gc_reconciler
            .into_controller(ControllerConfig::new(name))
            .unwrap();
        let mut guards = pre(&informer, &state);
        watch_kind(&ctrl, &informer);
        guards.extend(post(&informer, &state));

        let ctrl_shut = ShutdownController::new();
        let ctrl_task = {
            let c = Arc::clone(&ctrl);
            let sig = ctrl_shut.signal();
            tokio::spawn(async move {
                let _stats = c.run(sig).await.unwrap();
            })
        };
        Self {
            informer,
            state,
            _guards: guards,
            ctrl_shut,
            ctrl_task,
            inf_shut,
            inf_task,
        }
    }

    fn relist_generation(&self) -> u64 {
        self.informer.lister().relist_generation()
    }

    /// Forces a relist through `watch` (in-band `410`) and waits until it
    /// committed to the informer store.
    async fn relist_via(&self, watch: &rk_client_api::mock::MockWatchHandle, what: &str) {
        let before = self.relist_generation();
        watch.push_event(gone_410_event());
        until(what, || self.relist_generation() > before).await;
    }

    fn blockers(&self, owner_uid: &str) -> Vec<String> {
        self.state
            .graph
            .lock()
            .unwrap()
            .blocking_dependents(owner_uid)
            .iter()
            .map(|n| n.uid.to_string())
            .collect()
    }

    fn observed_at(&self, uid: &str, rv: &str) -> bool {
        self.state.graph.lock().unwrap().node(uid).is_some_and(|n| {
            n.observed && n.observations.values().any(|o| o.resource_version == rv)
        })
    }

    fn finalizers_removed(&self) -> u64 {
        self.state.stats.finalizers_removed.load(Ordering::Relaxed)
    }

    async fn stop(self) {
        self.ctrl_shut.shutdown();
        self.ctrl_task.await.unwrap();
        self.inf_shut.shutdown();
        self.inf_task.await.unwrap();
    }
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !f() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for: {what}"));
}

fn blocking_dep(ns: &str, name: &str, uid: &str, rv: &str) -> Kube<ConfigMap> {
    kube_cm(
        ns,
        name,
        uid,
        rv,
        vec![owner_ref("v1", "ConfigMap", "owner", "uid-owner", true)],
    )
}

async fn delete_on_server(mock: &MockClient, cm: &Kube<ConfigMap>) {
    mock.delete(
        &RequestContext::default(),
        &cm.object_ref().unwrap(),
        &DeleteOptions::default(),
    )
    .await
    .unwrap();
}

fn event_label(ev: &InformerEvent<Kube<ConfigMap>>) -> String {
    let verb = match ev {
        InformerEvent::Added(_) => "add",
        InformerEvent::Modified { .. } => "mod",
        InformerEvent::Deleted(_) => "del",
        _ => "other",
    };
    format!("{verb}:{}", ev.object().metadata().name)
}

// ---------------------------------------------------------------------------
// P1-1: ungated stale typed relist never withdraws a newer source observation
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r12_1_ungated_stale_relist_never_withdraws_newer_blocker() {
    let ns = "r12f1";
    let mock = MockClient::with_format(ContentFormat::Json);
    let (w1, w1_stream) = MockWatchStream::pair();
    let (w2, w2_stream) = MockWatchStream::pair();
    let (_w3, w3_stream) = MockWatchStream::pair();
    mock.enqueue_watch(w1_stream);
    mock.enqueue_watch(w2_stream);
    mock.enqueue_watch(w3_stream);

    let owner = kube_cm(ns, "owner", "uid-owner", "5", Vec::new());
    let dep_a10 = blocking_dep(ns, "dep", "uid-a", "10");
    seed_cm(&mock, &owner);
    seed_cm(&mock, &dep_a10);

    let rig = Rig::start(&mock, "r12-1-gc", |_, _| Vec::new(), |_, _| Vec::new()).await;
    until("initial owner and blocking A observed", || {
        rig.state.monitors_synced()
            && in_graph(&rig.state, "uid-owner")
            && in_graph(&rig.state, "uid-a")
    })
    .await;

    // Ungated (UID-bearing) watch update: the graph now holds blocking `A@20`.
    let dep_a20 = blocking_dep(ns, "dep", "uid-a", "20");
    w1.push_event(ClientWatchEvent::Modified(raw_cm(&dep_a20)));
    until("ungated blocking A@20 observed", || {
        rig.observed_at("uid-a", "20")
    })
    .await;
    assert!(rig.state.monitors_synced(), "A@20 is UID-bearing: no gate");

    // A STALE relist (list_rv 15 < 20) omits `dep` and moves `owner` into
    // foreground deletion. Its synthetic `Deleted(A@20)` proves nothing about
    // revision 20: `A` must stay blocking and `owner` must NOT finalize.
    seed_cm(&mock, &fg_deleting_cm(ns, "owner", "uid-owner", "12"));
    delete_on_server(&mock, &dep_a10).await;
    bump_mock_revision(&mock, ns, 15).await;
    assert!(
        mock.current_revision() < 19,
        "test precondition: stale list_rv {} must be < 19",
        mock.current_revision()
    );
    rig.relist_via(&w1, "stale relist at RV < 20 committed")
        .await;
    assert!(rig.informer.lister().get(ns, "dep").is_none());
    assert!(
        rig.informer
            .lister()
            .get(ns, "owner")
            .is_some_and(|o| o.metadata().deletion_timestamp.is_some()),
        "owner's foreground deletion delivered by the same relist"
    );
    let stale_list_rv: u64 = rig
        .informer
        .lister()
        .last_relist_resource_version()
        .parse()
        .unwrap();
    assert!(stale_list_rv < 20, "stale list_rv {stale_list_rv}");

    consistently(
        "stale ungated relist keeps A@20 blocking and the owner unfinalized",
        Duration::from_millis(350),
        || {
            !rig.state.monitors_synced()
                && rig.observed_at("uid-a", "20")
                && rig.blockers("uid-owner") == ["uid-a"]
                && rig.finalizers_removed() == 0
        },
    )
    .await;

    // A fresh relist at list_rv >= 20 omitting `dep` withdraws A cleanly.
    bump_mock_revision(&mock, ns, 21).await;
    rig.relist_via(&w2, "fresh relist at RV >= 21 committed")
        .await;
    until("fresh relist withdraws A@20 and reopens GC", || {
        rig.state.monitors_synced() && !in_graph(&rig.state, "uid-a")
    })
    .await;

    rig.stop().await;
}

// ---------------------------------------------------------------------------
// P1-2: numeric typed gate never clears below the highest recorded numeric RV
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r12_2_numeric_gate_never_clears_below_newest_observation() {
    let ns = "r12f2";
    let mock = MockClient::with_format(ContentFormat::Json);
    let (w1, w1_stream) = MockWatchStream::pair();
    let (w2, w2_stream) = MockWatchStream::pair();
    let (_w3, w3_stream) = MockWatchStream::pair();
    mock.enqueue_watch(w1_stream);
    mock.enqueue_watch(w2_stream);
    mock.enqueue_watch(w3_stream);

    let owner = kube_cm(ns, "owner", "uid-owner", "5", Vec::new());
    let dep_a20 = blocking_dep(ns, "dep", "uid-a", "20");
    seed_cm(&mock, &owner);
    seed_cm(&mock, &dep_a20);

    // Hook registered BEFORE the collector's handler: once armed, every
    // informer callback runs `reconcile_typed_gates` FIRST — i.e. on the
    // relist's leading install deltas, before its synthetic `Deleted` is
    // ever delivered to the collector.
    let armed = Arc::new(AtomicBool::new(false));
    let reconciles = Arc::new(AtomicUsize::new(0));
    let (hook_armed, hook_reconciles) = (Arc::clone(&armed), Arc::clone(&reconciles));
    let rig = Rig::start(
        &mock,
        "r12-2-gc",
        move |inf, state| {
            let state = state.clone();
            vec![inf.add_sync_handler(move |_ev| {
                if hook_armed.load(Ordering::SeqCst) {
                    state.reconcile_typed_gates();
                    hook_reconciles.fetch_add(1, Ordering::SeqCst);
                }
            })]
        },
        |_, _| Vec::new(),
    )
    .await;
    until("initial owner and blocking A@20 observed", || {
        rig.state.monitors_synced() && rig.observed_at("uid-a", "20")
    })
    .await;

    // A STALE UID-less update at RV 10 raises the gate; the gate records
    // both its own RV (10) and the newer observation already held (20).
    let uidless_10 = blocking_dep(ns, "dep", "", "10");
    w1.push_event(ClientWatchEvent::Modified(raw_cm(&uidless_10)));
    until("stale UID-less@10 cached and gate raised", || {
        !rig.state.monitors_synced()
            && rig
                .informer
                .lister()
                .get(ns, "dep")
                .is_some_and(|o| o.metadata().uid.is_empty())
    })
    .await;

    let owner_fg = fg_deleting_cm(ns, "owner", "uid-owner", "12");
    seed_cm(&mock, &owner_fg);
    w1.push_event(ClientWatchEvent::Modified(raw_cm(&owner_fg)));
    until("owner foreground deletion observed", || {
        rig.state
            .graph
            .lock()
            .unwrap()
            .node("uid-owner")
            .is_some_and(|n| n.deleting_dependents)
    })
    .await;

    // Relist at RV 15 (>= 10 but < 20) omitting the coordinate.
    delete_on_server(&mock, &dep_a20).await;
    bump_mock_revision(&mock, ns, 15).await;
    assert!(
        mock.current_revision() < 19,
        "test precondition: list_rv {} must be < 19",
        mock.current_revision()
    );
    armed.store(true, Ordering::SeqCst);
    rig.relist_via(&w1, "relist at RV 15 committed").await;
    assert!(rig.informer.lister().get(ns, "dep").is_none());
    rig.state.reconcile_typed_gates();
    assert!(
        reconciles.load(Ordering::SeqCst) > 0,
        "reconcile_typed_gates ran inside the relist's callbacks"
    );

    consistently(
        "gate stays shut and A@20 stays blocking against relist RV 15",
        Duration::from_millis(350),
        || {
            rig.state.reconcile_typed_gates();
            !rig.state.monitors_synced()
                && rig.observed_at("uid-a", "20")
                && rig.blockers("uid-owner") == ["uid-a"]
                && rig.finalizers_removed() == 0
        },
    )
    .await;

    // A relist at RV >= 20 (here 25) omitting the coordinate clears cleanly.
    bump_mock_revision(&mock, ns, 25).await;
    rig.relist_via(&w2, "relist at RV 25 committed").await;
    until("relist at RV 25 clears the gate and withdraws A@20", || {
        rig.state.monitors_synced() && !in_graph(&rig.state, "uid-a")
    })
    .await;

    rig.stop().await;
}

// ---------------------------------------------------------------------------
// P1-3: clean relist installs new blockers before exposing withdrawals
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r12_3_clean_relist_installs_blockers_before_withdrawals() {
    let ns = "r12f3";
    let mock = MockClient::with_format(ContentFormat::Json);
    let (w1, w1_stream) = MockWatchStream::pair();
    let (_w2, w2_stream) = MockWatchStream::pair();
    mock.enqueue_watch(w1_stream);
    mock.enqueue_watch(w2_stream);

    let owner = kube_cm(ns, "owner", "uid-owner", "5", Vec::new());
    let dep_a = blocking_dep(ns, "dep-a", "uid-a", "10");
    seed_cm(&mock, &owner);
    seed_cm(&mock, &dep_a);

    // Hook registered AFTER the collector's handler: inspects the graph
    // immediately after EVERY single informer callback of the relist.
    let armed = Arc::new(AtomicBool::new(false));
    let log: Arc<Mutex<Vec<(String, usize)>>> = Arc::new(Mutex::new(Vec::new()));
    let (hook_armed, hook_log) = (Arc::clone(&armed), Arc::clone(&log));
    let rig = Rig::start(
        &mock,
        "r12-3-gc",
        |_, _| Vec::new(),
        move |inf, state| {
            let state = state.clone();
            vec![inf.add_sync_handler(move |ev| {
                if hook_armed.load(Ordering::SeqCst) {
                    let n = state
                        .graph
                        .lock()
                        .unwrap()
                        .blocking_dependents("uid-owner")
                        .len();
                    hook_log.lock().unwrap().push((event_label(ev), n));
                }
            })]
        },
    )
    .await;
    until("owner blocked by dep-a", || {
        rig.state.monitors_synced() && rig.blockers("uid-owner") == ["uid-a"]
    })
    .await;

    // One clean relist: `dep-a` disappears, blocking `dep-b` appears under a
    // DIFFERENT name, and `owner` enters foreground deletion.
    delete_on_server(&mock, &dep_a).await;
    seed_cm(&mock, &blocking_dep(ns, "dep-b", "uid-b", "11"));
    seed_cm(&mock, &fg_deleting_cm(ns, "owner", "uid-owner", "12"));
    bump_mock_revision(&mock, ns, 13).await;
    armed.store(true, Ordering::SeqCst);
    rig.relist_via(&w1, "clean relist committed").await;
    until("relist withdrawal delivered", || {
        log.lock().unwrap().iter().any(|(l, _)| l == "del:dep-a")
    })
    .await;
    armed.store(false, Ordering::SeqCst);

    let seen = log.lock().unwrap().clone();
    let pos = |label: &str| seen.iter().position(|(l, _)| l == label);
    let (add_b, mod_owner, del_a) = (pos("add:dep-b"), pos("mod:owner"), pos("del:dep-a"));
    assert!(
        add_b.is_some() && mod_owner.is_some() && del_a.is_some(),
        "relist deltas: {seen:?}"
    );
    assert!(
        add_b < del_a && mod_owner < del_a,
        "installs must precede withdrawals: {seen:?}"
    );
    assert!(
        seen.iter().all(|(_, n)| *n >= 1),
        "owner observed 0 blockers after an intermediate callback: {seen:?}"
    );

    consistently(
        "dep-b replaces dep-a as the owner's only blocker; owner never finalizes",
        Duration::from_millis(300),
        || {
            rig.state.monitors_synced()
                && !in_graph(&rig.state, "uid-a")
                && rig.blockers("uid-owner") == ["uid-b"]
                && rig.finalizers_removed() == 0
        },
    )
    .await;

    rig.stop().await;
}

// ---------------------------------------------------------------------------
// P1-4: gc_monitor persists max_seen_rv across rejected pages / 410 restarts
// ---------------------------------------------------------------------------

/// Owner in foreground deletion blocked by widget `w` (already removed from
/// the server silently), with the monitor's watermark at the widget's RV.
/// Returns `(handle, state, owner_uid, widget_uid, rv_hi, release_list)` where `rv_hi` is
/// 20 revisions past the server's current revision.
async fn blocked_owner_with_vanished_widget(
    server: &FakeServer,
    ns: &str,
) -> (
    rk_controller_manager::ManagerHandle,
    GcState,
    String,
    String,
    u64,
    Arc<tokio::sync::Notify>,
) {
    setup(server, ns).await;
    let cfg = gc_config();
    cfg.registry.register(widgets("v1"));
    let h = start(server, cfg).await;
    let state = gc(&h);

    let owner = server.create_obj(cm_with_owner(ns, "owner", &[])).await;
    let mut w_a = generic("example.com/v1", "Widget", ns, "w");
    w_a.0.metadata.owner_references = vec![owner_ref(
        "v1",
        "ConfigMap",
        "owner",
        &owner.metadata.uid,
        true,
    )];
    let w_a_meta = server
        .create_generic("example.com", "v1", "widgets", w_a)
        .await;
    eventually(server, ns, "blocking widget A observed", || {
        let g = state.graph.lock().unwrap();
        state.monitors_synced()
            && server.watcher_count("example.com", "widgets") > 0
            && g.node(&w_a_meta.uid).is_some_and(|n| n.observed)
            && g.blocking_dependents(&owner.metadata.uid).len() == 1
    })
    .await;

    // Close the monitor gate before starting foreground deletion. Otherwise a
    // GC worker can discover the missing widget via GET and remove its edge
    // before the stale LIST under test has even started.
    let (_, release_list) = server.pause_list("example.com", "v1", "widgets");
    server.error_watches("example.com", "widgets");
    eventually(server, ns, "widget monitor awaiting relist", || {
        !state.monitors_synced()
    })
    .await;

    server
        .delete_obj::<ConfigMap>(ns, "owner", Some("Foreground"))
        .await
        .unwrap();
    server.remove_silent("example.com", "widgets", ns, "w");
    let probe = server.create_obj(cm_with_owner(ns, "probe", &[])).await;
    let cur: u64 = probe.metadata.resource_version.parse().unwrap();
    (
        h,
        state,
        owner.metadata.uid,
        w_a_meta.uid,
        cur + 20,
        release_list,
    )
}

/// After the scripted LIST(s) were consumed, every following (real, stale)
/// LIST must be rejected: the monitor stays unsynced, the vanished widget
/// keeps blocking, and the owner is not finalized; once the server's
/// revision passes `rv_hi` a fresh LIST withdraws the widget.
async fn assert_stale_retry_rejected_then_recovers(
    server: &FakeServer,
    ns: &str,
    state: &GcState,
    owner_uid: &str,
    widget_uid: &str,
    lists_before: usize,
    scripted: usize,
) {
    eventually(
        server,
        ns,
        "scripted LIST(s) consumed and a stale retry issued",
        || {
            server.scripted_lists_pending("example.com", "widgets") == 0
                && server.list_log("example.com", "widgets").len() > lists_before + scripted
        },
    )
    .await;
    consistently(
        "stale retry LIST rejected: monitor unsynced, widget still blocking",
        Duration::from_millis(350),
        || {
            let g = state.graph.lock().unwrap();
            let blockers = g.blocking_dependents(owner_uid);
            !state.monitors_synced()
                && g.node(widget_uid).is_some_and(|n| n.observed)
                && blockers.len() == 1
                && blockers[0].uid.as_ref() == widget_uid
                && server.get::<ConfigMap>(ns, "owner").is_some()
        },
    )
    .await;

    for i in 0..25u32 {
        server
            .create_obj(cm_with_owner(ns, &format!("rv-fresh-{i}"), &[]))
            .await;
    }
    eventually(
        server,
        ns,
        "fresh LIST past the watermark withdraws the vanished widget",
        || state.monitors_synced() && !in_graph(state, widget_uid),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_4a_rejected_inconsistent_page_still_advances_watermark() {
    let server = FakeServer::new();
    let ns = "r12f4a";
    let (h, state, owner_uid, widget_uid, rv_hi, release_list) =
        Box::pin(blocked_owner_with_vanished_widget(&server, ns)).await;

    // Page 1: empty collection RV + continue token + UID-less item at rv_hi
    // -> `Inconsistent` (rejected before any item is applied), but the item's
    // RV must still be recorded.
    let mut uidless = generic("example.com/v1", "Widget", ns, "w-uidless");
    uidless.0.metadata.uid.clear();
    uidless.0.metadata.resource_version = rv_hi.to_string();
    let raw = RawObject::from_body(encode_message(&uidless.0, ContentFormat::Json).unwrap())
        .with_resource_version(rv_hi.to_string());
    let page1 = ListResult::new(
        ListMeta {
            resource_version: String::new(),
            continue_: "c-1".to_owned(),
            ..ListMeta::default()
        },
        vec![raw],
    );
    server.script_lists("example.com", "widgets", vec![Ok(page1)]);
    let lists_before = server.list_log("example.com", "widgets").len();
    release_list.notify_one();

    assert_stale_retry_rejected_then_recovers(
        &server,
        ns,
        &state,
        &owner_uid,
        &widget_uid,
        lists_before,
        1,
    )
    .await;
    stop(h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_4b_continuation_410_keeps_page1_watermark() {
    let server = FakeServer::new();
    let ns = "r12f4b";
    let (h, state, owner_uid, widget_uid, rv_hi, release_list) =
        Box::pin(blocked_owner_with_vanished_widget(&server, ns)).await;

    // Page 1 at collection RV rv_hi with a continue token; page 2 answers
    // `410 Gone` -> restart from page 1, which the real (stale) server serves
    // at its current revision < rv_hi and must therefore be rejected.
    let page1 = ListResult::new(
        ListMeta {
            resource_version: rv_hi.to_string(),
            continue_: "c-1".to_owned(),
            ..ListMeta::default()
        },
        Vec::new(),
    );
    server.script_lists("example.com", "widgets", vec![Ok(page1), Err(gone_err())]);
    let lists_before = server.list_log("example.com", "widgets").len();
    release_list.notify_one();

    assert_stale_retry_rejected_then_recovers(
        &server,
        ns,
        &state,
        &owner_uid,
        &widget_uid,
        lists_before,
        2,
    )
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// R13 P1: two-`Modified` blocker transfer never exposes 0 blockers
// ---------------------------------------------------------------------------

fn dep_of(ns: &str, name: &str, uid: &str, rv: &str, block: bool) -> Kube<ConfigMap> {
    kube_cm(
        ns,
        name,
        uid,
        rv,
        vec![owner_ref("v1", "ConfigMap", "a-owner", "uid-owner", block)],
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r13_p1_relist_two_modified_blocker_transfer_never_exposes_zero_blockers() {
    let ns = "r13p1";
    let mock = MockClient::with_format(ContentFormat::Json);
    let (w1, w1_stream) = MockWatchStream::pair();
    let (_w2, w2_stream) = MockWatchStream::pair();
    mock.enqueue_watch(w1_stream);
    mock.enqueue_watch(w2_stream);

    // `a-owner` sorts BEFORE `dep-a` / `dep-b`, so the relist delivers
    // `Modified(a-owner)` (foreground deletion starts while `dep-a` still
    // blocks) then `Modified(dep-a)` (stops blocking) then `Modified(dep-b)`
    // (starts blocking).
    let owner = kube_cm(ns, "a-owner", "uid-owner", "5", Vec::new());
    seed_cm(&mock, &owner);
    seed_cm(&mock, &dep_of(ns, "dep-a", "uid-a", "6", true));
    seed_cm(&mock, &dep_of(ns, "dep-b", "uid-b", "7", false));

    let armed = Arc::new(AtomicBool::new(false));
    let log: Arc<Mutex<Vec<(String, usize)>>> = Arc::new(Mutex::new(Vec::new()));
    let (hook_armed, hook_log) = (Arc::clone(&armed), Arc::clone(&log));
    let rig = Rig::start(
        &mock,
        "r13-p1-gc",
        |_, _| Vec::new(),
        move |inf, state| {
            let state = state.clone();
            vec![inf.add_sync_handler(move |ev| {
                if hook_armed.load(Ordering::SeqCst) {
                    let n = state
                        .graph
                        .lock()
                        .unwrap()
                        .blocking_dependents("uid-owner")
                        .len();
                    hook_log.lock().unwrap().push((event_label(ev), n));
                }
            })]
        },
    )
    .await;
    until("owner blocked by dep-a only", || {
        rig.state.monitors_synced() && rig.blockers("uid-owner") == ["uid-a"]
    })
    .await;

    // One clean relist: owner enters foreground deletion, `dep-a` stops
    // blocking and `dep-b` starts blocking — all three `Modified`.
    seed_cm(&mock, &fg_deleting_cm(ns, "a-owner", "uid-owner", "10"));
    seed_cm(&mock, &dep_of(ns, "dep-a", "uid-a", "11", false));
    seed_cm(&mock, &dep_of(ns, "dep-b", "uid-b", "12", true));
    bump_mock_revision(&mock, ns, 13).await;
    armed.store(true, Ordering::SeqCst);
    rig.relist_via(&w1, "clean relist committed").await;
    until("relist Modified(dep-b) delivered", || {
        log.lock().unwrap().iter().any(|(l, _)| l == "mod:dep-b")
    })
    .await;
    armed.store(false, Ordering::SeqCst);

    let seen = log.lock().unwrap().clone();
    let pos = |label: &str| seen.iter().position(|(l, _)| l == label);
    let (mod_owner, mod_a, mod_b) = (pos("mod:a-owner"), pos("mod:dep-a"), pos("mod:dep-b"));
    assert!(
        mod_owner.is_some() && mod_a.is_some() && mod_b.is_some(),
        "relist deltas: {seen:?}"
    );
    assert!(
        mod_owner < mod_a && mod_a < mod_b,
        "key-ordered delivery: {seen:?}"
    );
    let after_mod_a = seen.get(mod_a.unwrap()).map(|(_, n)| *n);
    assert!(
        after_mod_a.is_some_and(|n| n >= 1),
        "owner observed 0 blockers right after Modified(dep-a): {seen:?}"
    );
    assert!(
        seen.iter().all(|(_, n)| *n >= 1),
        "owner observed 0 blockers after an intermediate callback: {seen:?}"
    );

    consistently(
        "dep-b is the foreground owner's only blocker; finalizer never removed",
        Duration::from_millis(300),
        || {
            rig.state.monitors_synced()
                && rig.blockers("uid-owner") == ["uid-b"]
                && rig.finalizers_removed() == 0
        },
    )
    .await;

    rig.stop().await;
}

// ---------------------------------------------------------------------------
// R14 P1: mixed relist raises the UID-less gate before dropping a blocker
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r14_p1_mixed_relist_raises_uidless_gate_before_dropping_old_blocker() {
    let ns = "r14p1";
    let mock = MockClient::with_format(ContentFormat::Json);
    let (w1, w1_stream) = MockWatchStream::pair();
    let (w2, w2_stream) = MockWatchStream::pair();
    mock.enqueue_watch(w1_stream);
    mock.enqueue_watch(w2_stream);

    // Key order `a-owner` < `b-new` < `c-old`: the relist delivers
    // `Modified(a-owner)`, `Added(b-new)`, `Modified(c-old)`.
    seed_cm(&mock, &kube_cm(ns, "a-owner", "uid-owner", "5", Vec::new()));
    seed_cm(&mock, &dep_of(ns, "c-old", "uid-c", "6", true));

    // Hook registered AFTER the collector's handler: records
    // `(label, blockers, gate raised)` right after EVERY relist callback.
    let armed = Arc::new(AtomicBool::new(false));
    let log: Arc<Mutex<Vec<(String, usize, bool)>>> = Arc::new(Mutex::new(Vec::new()));
    let (hook_armed, hook_log) = (Arc::clone(&armed), Arc::clone(&log));
    let rig = Rig::start(
        &mock,
        "r14-p1-gc",
        |_, _| Vec::new(),
        move |inf, state| {
            let state = state.clone();
            vec![inf.add_sync_handler(move |ev| {
                if hook_armed.load(Ordering::SeqCst) {
                    let gated = !state.monitors_synced();
                    let n = state
                        .graph
                        .lock()
                        .unwrap()
                        .blocking_dependents("uid-owner")
                        .len();
                    hook_log.lock().unwrap().push((event_label(ev), n, gated));
                }
            })]
        },
    )
    .await;
    until("owner blocked by c-old only", || {
        rig.state.monitors_synced() && rig.blockers("uid-owner") == ["uid-c"]
    })
    .await;

    // One mixed relist: owner enters foreground deletion, UID-less blocking
    // `b-new` appears, and `c-old` drops its blocking edge.
    seed_cm(&mock, &fg_deleting_cm(ns, "a-owner", "uid-owner", "10"));
    seed_cm(&mock, &dep_of(ns, "b-new", "", "11", true));
    seed_cm(&mock, &dep_of(ns, "c-old", "uid-c", "12", false));
    bump_mock_revision(&mock, ns, 13).await;
    armed.store(true, Ordering::SeqCst);
    rig.relist_via(&w1, "mixed relist committed").await;
    until("relist Modified(c-old) delivered", || {
        log.lock().unwrap().iter().any(|(l, _, _)| l == "mod:c-old")
    })
    .await;
    armed.store(false, Ordering::SeqCst);

    let seen = log.lock().unwrap().clone();
    let pos = |label: &str| seen.iter().position(|(l, _, _)| l == label);
    let (mod_owner, add_b, mod_c) = (pos("mod:a-owner"), pos("add:b-new"), pos("mod:c-old"));
    assert!(
        mod_owner.is_some() && add_b.is_some() && mod_c.is_some(),
        "relist deltas: {seen:?}"
    );
    assert!(
        mod_owner == Some(0) && mod_owner < add_b && add_b < mod_c,
        "key-ordered delivery, Modified(a-owner) first: {seen:?}"
    );
    assert!(
        seen.first().is_some_and(|(_, _, gated)| *gated),
        "UID-less gate for b-new not raised right after Modified(a-owner): {seen:?}"
    );
    assert!(
        seen.iter().all(|(_, n, gated)| *n >= 1 || *gated),
        "owner observed 0 blockers with an open gate: {seen:?}"
    );
    assert_eq!(rig.finalizers_removed(), 0, "relist callbacks: {seen:?}");

    consistently(
        "UID-less b-new keeps the gate shut; finalizer never removed",
        Duration::from_millis(300),
        || !rig.state.monitors_synced() && rig.finalizers_removed() == 0,
    )
    .await;

    // UID repair of `b-new` clears the gate and installs it as the blocker.
    let b_fixed = dep_of(ns, "b-new", "uid-b", "14", true);
    seed_cm(&mock, &b_fixed);
    w2.push_event(ClientWatchEvent::Modified(raw_cm(&b_fixed)));
    until("b-new UID repair clears the gate", || {
        rig.state.monitors_synced() && rig.blockers("uid-owner") == ["uid-b"]
    })
    .await;
    consistently(
        "b-new is the foreground owner's only blocker; finalizer never removed",
        Duration::from_millis(300),
        || {
            rig.state.monitors_synced()
                && rig.blockers("uid-owner") == ["uid-b"]
                && rig.finalizers_removed() == 0
        },
    )
    .await;

    rig.stop().await;
}

// ---------------------------------------------------------------------------
// R15 P1: startup replay of a UID-less blocker after a stale watch delete
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r15_p1_startup_replay_uidless_after_stale_watch_delete_still_raises_gate() {
    let ns = "r15p1";
    let mock = MockClient::with_format(ContentFormat::Json);
    let (w1, w1_stream) = MockWatchStream::pair();
    let (_w2, w2_stream) = MockWatchStream::pair();
    mock.enqueue_watch(w1_stream);
    mock.enqueue_watch(w2_stream);

    // Warm informer: foreground-deleting `a-owner` blocked ONLY by UID-less
    // `b-blk@20` (never placeable in the graph). Key order `a-owner` <
    // `b-blk`: the startup seed maps `a-owner` first.
    seed_cm(&mock, &fg_deleting_cm(ns, "a-owner", "uid-owner", "5"));
    seed_cm(&mock, &dep_of(ns, "b-blk", "", "20", true));

    let (locked_tx, locked_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let armed = Arc::new(AtomicBool::new(true));
    let hook_armed = Arc::clone(&armed);
    let rig = Rig::start(
        &mock,
        "r15-p1-gc",
        |inf, state| {
            // A watch write lands after the initial LIST, so the store's last
            // write is no longer a relist and the seed never ingests the
            // relist snapshot (which still held `b-blk`) wholesale.
            w1.push_event(ClientWatchEvent::Modified(raw_cm(&fg_deleting_cm(
                ns,
                "a-owner",
                "uid-owner",
                "6",
            ))));
            let deadline = Instant::now() + Duration::from_secs(5);
            while inf
                .lister()
                .get(ns, "a-owner")
                .is_none_or(|o| o.metadata().resource_version != "6")
            {
                assert!(
                    Instant::now() < deadline,
                    "a-owner@6 never reached the store"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            // Hold the graph lock: the startup seed snapshots the warm cache
            // (still holding `b-blk@20`), then stalls mapping `a-owner`.
            let graph = Arc::clone(&state.graph);
            std::thread::spawn(move || {
                let _g = graph.lock().unwrap();
                locked_tx.send(()).unwrap();
                let Ok(()) = release_rx.recv() else { return };
            });
            locked_rx.recv().unwrap();
            // Registered BEFORE the collector's handler: delays its
            // `Deleted(b-blk@10)` callback until the seed mapped `b-blk`.
            let state = state.clone();
            vec![inf.add_sync_handler(move |ev| {
                if matches!(ev, InformerEvent::Deleted(o) if o.metadata().name == "b-blk")
                    && hook_armed.swap(false, Ordering::SeqCst)
                {
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while state.stats.integrity_violations.load(Ordering::SeqCst) == 0
                        && Instant::now() < deadline
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
            })]
        },
        |_, _| Vec::new(),
    )
    .await;

    // Std-thread waits only while tokio workers may be parked on the graph.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        rig.state.stats.integrity_violations.load(Ordering::SeqCst),
        0,
        "precondition: the seed must not have mapped b-blk before the stale delete"
    );
    w1.push_event(ClientWatchEvent::Deleted(raw_cm(&dep_of(
        ns, "b-blk", "", "10", true,
    ))));
    let deadline = Instant::now() + Duration::from_secs(5);
    while rig.informer.lister().get(ns, "b-blk").is_some() {
        assert!(
            Instant::now() < deadline,
            "stale Deleted(b-blk@10) never reached the informer store"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    release_tx.send(()).unwrap();

    until("startup seed raised the UID-less gate for b-blk@20", || {
        rig.state.stats.integrity_violations.load(Ordering::SeqCst) >= 1
            && !rig.state.monitors_synced()
    })
    .await;
    assert!(
        !armed.load(Ordering::SeqCst),
        "Deleted(b-blk) hook never ran"
    );
    consistently(
        "stale Deleted(b-blk@10) keeps the gate shut; owner never finalized",
        Duration::from_millis(300),
        || !rig.state.monitors_synced() && rig.finalizers_removed() == 0,
    )
    .await;

    // The gate sits at RV 20: a UID-bearing `b-blk@15` never clears it ...
    w1.push_event(ClientWatchEvent::Added(raw_cm(&dep_of(
        ns, "b-blk", "uid-b", "15", true,
    ))));
    until("b-blk@15 reached the informer store", || {
        rig.informer.lister().get(ns, "b-blk").is_some()
    })
    .await;
    consistently(
        "UID-bearing b-blk@15 below gate RV 20 keeps the gate shut",
        Duration::from_millis(300),
        || !rig.state.monitors_synced() && rig.finalizers_removed() == 0,
    )
    .await;

    // ... while `b-blk@21` clears it and installs `uid-b` as the blocker.
    w1.push_event(ClientWatchEvent::Modified(raw_cm(&dep_of(
        ns, "b-blk", "uid-b", "21", true,
    ))));
    until("b-blk@21 clears the gate and blocks the owner", || {
        rig.state.monitors_synced() && rig.blockers("uid-owner") == ["uid-b"]
    })
    .await;
    consistently(
        "b-blk is the foreground owner's only blocker; finalizer never removed",
        Duration::from_millis(300),
        || {
            rig.state.monitors_synced()
                && rig.blockers("uid-owner") == ["uid-b"]
                && rig.finalizers_removed() == 0
        },
    )
    .await;

    rig.stop().await;
}

// ---------------------------------------------------------------------------
// R16 P1: a stale watch delete winning the race BEFORE the seed maps b-blk
// ---------------------------------------------------------------------------

/// Exact opposite ordering of [`r15_p1_startup_replay_uidless_after_stale_watch_delete_still_raises_gate`]:
/// the stale `Deleted(b-blk@10)` callback runs to completion (recording
/// `b-blk` as a live key of the active seed run) BEFORE the startup seed
/// reaches its snapshot entry `b-blk@20`. The seed must still deliver
/// `b-blk@20` (live RV `10 < 20` does not supersede it), raising the RV 20
/// UID-less gate.
///
/// Determinism: ONE tokio worker. 63 fillers + `a-owner` precede `b-blk`, so
/// `b-blk` is the 65th entry, right after the seed's 64-entry cooperative
/// yield. The seed stalls on the held graph lock while mapping its first
/// entry (blocking the only worker), the stale delete is pushed (its informer
/// task can only queue), and on release the seed maps 64 entries without
/// awaiting, then yields: the queued informer task commits and delivers the
/// stale delete before the deferred seed resumes at `b-blk`.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn r16_p1_stale_delete_winning_race_before_seed_still_raises_rv20_gate() {
    const UNSEEN: u64 = u64::MAX;
    let ns = "r16p1";
    let mock = MockClient::with_format(ContentFormat::Json);
    let (w1, w1_stream) = MockWatchStream::pair();
    let (_w2, w2_stream) = MockWatchStream::pair();
    mock.enqueue_watch(w1_stream);
    mock.enqueue_watch(w2_stream);

    for i in 0..63 {
        seed_cm(
            &mock,
            &kube_cm(
                ns,
                &format!("a-f{i:02}"),
                &format!("uid-f{i:02}"),
                "3",
                Vec::new(),
            ),
        );
    }
    seed_cm(&mock, &fg_deleting_cm(ns, "a-owner", "uid-owner", "5"));
    seed_cm(&mock, &dep_of(ns, "b-blk", "", "20", true));

    let (locked_tx, locked_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    // Integrity violations observed right after the collector mapped the
    // stale `Deleted(b-blk@10)` (`UNSEEN` until that callback ran).
    let at_delete = Arc::new(AtomicU64::new(UNSEEN));
    let hook_at_delete = Arc::clone(&at_delete);
    let rig = Rig::start(
        &mock,
        "r16-p1-gc",
        |inf, state| {
            // Last store write is a watch write: the seed never ingests the
            // initial relist snapshot (still holding `b-blk`) wholesale.
            w1.push_event(ClientWatchEvent::Modified(raw_cm(&fg_deleting_cm(
                ns,
                "a-owner",
                "uid-owner",
                "6",
            ))));
            let deadline = Instant::now() + Duration::from_secs(5);
            while inf
                .lister()
                .get(ns, "a-owner")
                .is_none_or(|o| o.metadata().resource_version != "6")
            {
                assert!(
                    Instant::now() < deadline,
                    "a-owner@6 never reached the store"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            let order: Vec<String> = inf
                .lister()
                .list_all()
                .iter()
                .map(|o| o.metadata().name.clone())
                .collect();
            assert_eq!(
                order.iter().position(|n| n == "b-blk"),
                Some(64),
                "b-blk must be the first entry after the seed's 64-entry yield"
            );
            let graph = Arc::clone(&state.graph);
            std::thread::spawn(move || {
                let _g = graph.lock().unwrap();
                locked_tx.send(()).unwrap();
                let Ok(()) = release_rx.recv() else { return };
            });
            locked_rx.recv().unwrap();
            Vec::new()
        },
        |inf, state| {
            // Registered AFTER the collector: on the single worker, nothing
            // (the seed included) runs between its mapping and this hook.
            let state = state.clone();
            vec![inf.add_sync_handler(move |ev| {
                if matches!(ev, InformerEvent::Deleted(o) if o.metadata().name == "b-blk") {
                    let v = state.stats.integrity_violations.load(Ordering::SeqCst);
                    if hook_at_delete.load(Ordering::SeqCst) == UNSEEN {
                        hook_at_delete.store(v, Ordering::SeqCst);
                    }
                }
            })]
        },
    )
    .await;

    // The seed snapshotted the warm cache (`b-blk@20` included) and now
    // blocks the only worker on the graph lock while mapping `a-f00`.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        rig.state.stats.integrity_violations.load(Ordering::SeqCst),
        0,
        "precondition: the seed must not have mapped b-blk yet"
    );
    w1.push_event(ClientWatchEvent::Deleted(raw_cm(&dep_of(
        ns, "b-blk", "", "10", true,
    ))));
    release_tx.send(()).unwrap();

    until("stale Deleted(b-blk@10) reached the collector", || {
        at_delete.load(Ordering::SeqCst) != UNSEEN
    })
    .await;
    assert_eq!(
        at_delete.load(Ordering::SeqCst),
        0,
        "ordering precondition: the stale delete must win the race before the seed maps b-blk"
    );
    assert!(rig.informer.lister().get(ns, "b-blk").is_none());

    until(
        "seed still delivered b-blk@20 and raised the RV 20 gate",
        || {
            rig.state.stats.integrity_violations.load(Ordering::SeqCst) >= 1
                && !rig.state.monitors_synced()
        },
    )
    .await;
    consistently(
        "stale Deleted(b-blk@10) keeps the gate shut; owner never finalized",
        Duration::from_millis(300),
        || !rig.state.monitors_synced() && rig.finalizers_removed() == 0,
    )
    .await;

    // The gate sits at RV 20: a UID-bearing `b-blk@15` never clears it ...
    w1.push_event(ClientWatchEvent::Added(raw_cm(&dep_of(
        ns, "b-blk", "uid-b", "15", true,
    ))));
    until("b-blk@15 reached the informer store", || {
        rig.informer.lister().get(ns, "b-blk").is_some()
    })
    .await;
    consistently(
        "UID-bearing b-blk@15 below gate RV 20 keeps the gate shut",
        Duration::from_millis(300),
        || !rig.state.monitors_synced() && rig.finalizers_removed() == 0,
    )
    .await;

    // ... while `b-blk@21` clears it and installs `uid-b` as the blocker.
    w1.push_event(ClientWatchEvent::Modified(raw_cm(&dep_of(
        ns, "b-blk", "uid-b", "21", true,
    ))));
    until("b-blk@21 clears the gate and blocks the owner", || {
        rig.state.monitors_synced() && rig.blockers("uid-owner") == ["uid-b"]
    })
    .await;
    consistently(
        "b-blk is the foreground owner's only blocker; finalizer never removed",
        Duration::from_millis(300),
        || {
            rig.state.monitors_synced()
                && rig.blockers("uid-owner") == ["uid-b"]
                && rig.finalizers_removed() == 0
        },
    )
    .await;

    rig.stop().await;
}

// ---------------------------------------------------------------------------
// R17 P1: a live opaque-RV update winning the race BEFORE the seed maps dep
// ---------------------------------------------------------------------------

/// The startup snapshot holds UID-bearing `b-dep@20` with NO owner reference.
/// Before the seed reaches that entry, a live `Modified(b-dep@opaque-21)` for
/// the SAME UID installs the foreground-deleting owner's ONLY blocking edge.
/// The collector cannot order `"20"` against `"opaque-21"`, so the seed must
/// skip the stale `b-dep@20` (an opaque live revision supersedes any snapshot
/// entry): the blocking edge stays in the graph and the owner's
/// `foregroundDeletion` finalizer is never removed once workers start.
///
/// Determinism: identical single-worker ordering harness to
/// [`r16_p1_stale_delete_winning_race_before_seed_still_raises_rv20_gate`]
/// (63 fillers + `a-owner` place `b-dep` right after the 64-entry yield).
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn r17_p1_opaque_live_update_supersedes_numeric_seed_keeps_blocker() {
    const UNSEEN: u64 = 0;
    const LIVE_FIRST: u64 = 1;
    const SEED_FIRST: u64 = 2;
    let ns = "r17p1";
    let mock = MockClient::with_format(ContentFormat::Json);
    let (w1, w1_stream) = MockWatchStream::pair();
    let (_w2, w2_stream) = MockWatchStream::pair();
    mock.enqueue_watch(w1_stream);
    mock.enqueue_watch(w2_stream);

    for i in 0..63 {
        seed_cm(
            &mock,
            &kube_cm(
                ns,
                &format!("a-f{i:02}"),
                &format!("uid-f{i:02}"),
                "3",
                Vec::new(),
            ),
        );
    }
    seed_cm(&mock, &fg_deleting_cm(ns, "a-owner", "uid-owner", "5"));
    seed_cm(&mock, &kube_cm(ns, "b-dep", "uid-b", "20", Vec::new()));

    let (locked_tx, locked_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    // Whether the seed had already mapped `b-dep@20` when the collector
    // mapped the live `Modified(b-dep@opaque-21)`.
    let at_live = Arc::new(AtomicU64::new(UNSEEN));
    let hook_at_live = Arc::clone(&at_live);
    let rig = Rig::start(
        &mock,
        "r17-p1-gc",
        |inf, state| {
            // Last store write is a watch write: the seed never ingests the
            // initial relist snapshot (still holding `b-dep@20`) wholesale.
            w1.push_event(ClientWatchEvent::Modified(raw_cm(&fg_deleting_cm(
                ns,
                "a-owner",
                "uid-owner",
                "6",
            ))));
            let deadline = Instant::now() + Duration::from_secs(5);
            while inf
                .lister()
                .get(ns, "a-owner")
                .is_none_or(|o| o.metadata().resource_version != "6")
            {
                assert!(
                    Instant::now() < deadline,
                    "a-owner@6 never reached the store"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            let order: Vec<String> = inf
                .lister()
                .list_all()
                .iter()
                .map(|o| o.metadata().name.clone())
                .collect();
            assert_eq!(
                order.iter().position(|n| n == "b-dep"),
                Some(64),
                "b-dep must be the first entry after the seed's 64-entry yield"
            );
            let graph = Arc::clone(&state.graph);
            std::thread::spawn(move || {
                let _g = graph.lock().unwrap();
                locked_tx.send(()).unwrap();
                let Ok(()) = release_rx.recv() else { return };
            });
            locked_rx.recv().unwrap();
            Vec::new()
        },
        |inf, state| {
            // Registered AFTER the collector: on the single worker, nothing
            // (the seed included) runs between its mapping and this hook.
            let state = state.clone();
            vec![inf.add_sync_handler(move |ev| {
                if matches!(ev, InformerEvent::Modified { .. })
                    && ev.object().metadata().name == "b-dep"
                    && hook_at_live.load(Ordering::SeqCst) == UNSEEN
                {
                    let seeded = state.graph.lock().unwrap().node("uid-b").is_some_and(|n| {
                        n.observations.values().any(|o| o.resource_version == "20")
                    });
                    hook_at_live.store(
                        if seeded { SEED_FIRST } else { LIVE_FIRST },
                        Ordering::SeqCst,
                    );
                }
            })]
        },
    )
    .await;

    // The seed snapshotted the warm cache (`b-dep@20` included) and now
    // blocks the only worker on the graph lock while mapping `a-f00` (so
    // never touch `rig.state.graph` here). The post-collector hook proves the
    // live update is mapped before the seed reaches `b-dep`.
    std::thread::sleep(Duration::from_millis(300));
    w1.push_event(ClientWatchEvent::Modified(raw_cm(&dep_of(
        ns,
        "b-dep",
        "uid-b",
        "opaque-21",
        true,
    ))));
    release_tx.send(()).unwrap();

    until(
        "live Modified(b-dep@opaque-21) reached the collector",
        || at_live.load(Ordering::SeqCst) != UNSEEN,
    )
    .await;
    assert_eq!(
        at_live.load(Ordering::SeqCst),
        LIVE_FIRST,
        "ordering precondition: the live update must win the race before the seed maps b-dep"
    );

    until("opaque-21 blocking edge is in the graph", || {
        rig.observed_at("uid-b", "opaque-21") && rig.blockers("uid-owner") == ["uid-b"]
    })
    .await;
    consistently(
        "seed skipped stale b-dep@20; blocker kept; owner never finalized",
        Duration::from_millis(500),
        || {
            !rig.observed_at("uid-b", "20")
                && rig.observed_at("uid-b", "opaque-21")
                && rig.blockers("uid-owner") == ["uid-b"]
                && rig.finalizers_removed() == 0
                && rig.informer.lister().get(ns, "a-owner").is_some_and(|o| {
                    o.metadata()
                        .finalizers
                        .iter()
                        .any(|f| f == FINALIZER_FOREGROUND)
                })
        },
    )
    .await;

    rig.stop().await;
}

/// LEAK-2 repro: upstream's garbage collector ignores Events in both `""` and
/// `"events.k8s.io"` (`pkg/controller/garbagecollector/graph_builder.go:255,411-421`),
/// so GC must neither monitor/graph Events nor garbage-collect an Event whose
/// `ownerReferences` point to a deleted owner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leak2_gc_ignores_events_in_core_and_events_k8s_io() {
    let ns = "leak2-gc";
    let server = FakeServer::new();
    server.serve_generic("events.k8s.io", "events", true);
    super::make_ns(&server, ns).await;

    let owner = server.create_obj(cm_with_owner(ns, "owner", &[])).await;
    let dep_cm = server
        .create_obj(cm_with_owner(
            ns,
            "dep-cm",
            &[("owner", &owner.metadata.uid, false)],
        ))
        .await;

    let mut core_ev = rk_api_core::Event {
        metadata: super::meta(ns, "ev-core"),
        ..rk_api_core::Event::default()
    };
    core_ev.metadata.owner_references = vec![owner_ref(
        "v1",
        "ConfigMap",
        "owner",
        &owner.metadata.uid,
        false,
    )];
    let core_ev = server.create_obj(core_ev).await;

    let mut k8s_ev = generic("events.k8s.io/v1", "Event", ns, "ev-k8s");
    k8s_ev.0.metadata.owner_references = vec![owner_ref(
        "v1",
        "ConfigMap",
        "owner",
        &owner.metadata.uid,
        false,
    )];
    let k8s_ev = server
        .create_generic("events.k8s.io", "v1", "events", k8s_ev)
        .await;

    // Wire authoritative discovery returning the same resource inventory as the
    // shipped server (including both `v1/events` and `events.k8s.io/v1/events`).
    let registry = ResourceRegistry::builtin();
    registry.set_discovery_source(Arc::new(|| {
        Box::pin(async { Ok(ResourceRegistry::builtin().all()) })
    }));
    let mut cfg = gc_config();
    cfg.registry = registry;
    let h = start(&server, cfg).await;
    let state = gc(&h);

    eventually(
        &server,
        ns,
        "GC synced and graphed non-Event objects",
        || {
            state.monitors_synced()
                && in_graph(&state, &owner.metadata.uid)
                && in_graph(&state, &dep_cm.metadata.uid)
        },
    )
    .await;

    assert!(
        !in_graph(&state, &core_ev.metadata.uid),
        "GC must not monitor or graph core v1/events (uid={})",
        core_ev.metadata.uid
    );
    assert!(
        !in_graph(&state, &k8s_ev.uid),
        "GC must not monitor or graph events.k8s.io/v1/events (uid={})",
        k8s_ev.uid
    );
    eventually(
        &server,
        ns,
        "non-ignored metadata monitor (batch/v1/jobs) opened a watch",
        || server.watcher_count("batch", "jobs") >= 1,
    )
    .await;
    assert_eq!(
        server.watcher_count("", "events"),
        0,
        "GC must not open a watch on core v1/events"
    );
    assert_eq!(
        server.watcher_count("events.k8s.io", "events"),
        0,
        "GC must not open a watch on events.k8s.io/v1/events"
    );

    // Delete the owner: control ConfigMap dependent IS garbage-collected, while
    // Events in both groups are NOT garbage-collected (matching upstream).
    server
        .delete_obj::<ConfigMap>(ns, "owner", Some("Background"))
        .await
        .unwrap();
    eventually(
        &server,
        ns,
        "control ConfigMap dependent garbage-collected",
        || server.get::<ConfigMap>(ns, "dep-cm").is_none(),
    )
    .await;
    consistently(
        "Events with ownerReferences to deleted owner are NOT garbage-collected",
        Duration::from_millis(400),
        || {
            server.get::<rk_api_core::Event>(ns, "ev-core").is_some()
                && server
                    .get_meta("events.k8s.io", "events", ns, "ev-k8s")
                    .is_some()
                && !in_graph(&state, &core_ev.metadata.uid)
                && !in_graph(&state, &k8s_ev.uid)
        },
    )
    .await;

    stop(h).await;
}

/// LEAK-2 companion test: while GC ignores Events, Namespace deletion is NOT
/// affected and still deletes Events in both `""` and `"events.k8s.io"`
/// (upstream `pkg/controller/namespace/deletion/namespaced_resources_deleter.go:510-588`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leak2_namespace_deletion_still_removes_events() {
    use rk_api_core::Namespace;
    use rk_controller_manager::ControllerName;

    let ns = "leak2-ns-del";
    let server = FakeServer::new();
    server.serve_generic("events.k8s.io", "events", true);
    super::make_ns(&server, ns).await;

    let core_ev = server
        .create_obj(rk_api_core::Event {
            metadata: super::meta(ns, "ev-core"),
            ..rk_api_core::Event::default()
        })
        .await;
    let k8s_ev = server
        .create_generic(
            "events.k8s.io",
            "v1",
            "events",
            generic("events.k8s.io/v1", "Event", ns, "ev-k8s"),
        )
        .await;

    let registry = ResourceRegistry::builtin();
    registry.set_discovery_source(Arc::new(|| {
        Box::pin(async { Ok(ResourceRegistry::builtin().all()) })
    }));
    let mut cfg =
        super::base_config(&[ControllerName::Namespace, ControllerName::GarbageCollector]);
    cfg.registry = registry;
    let h = start(&server, cfg).await;
    let state = gc(&h);

    eventually(&server, ns, "GC monitors synced", || {
        state.monitors_synced()
    })
    .await;
    assert!(!in_graph(&state, &core_ev.metadata.uid));
    assert!(!in_graph(&state, &k8s_ev.uid));

    server.delete_obj::<Namespace>("", ns, None).await.unwrap();
    eventually(
        &server,
        ns,
        "namespace finalized and Events removed",
        || server.get::<Namespace>("", ns).is_none(),
    )
    .await;
    assert!(
        server.get::<rk_api_core::Event>(ns, "ev-core").is_none(),
        "namespace deletion must still delete core v1/events"
    );
    assert!(
        server
            .get_meta("events.k8s.io", "events", ns, "ev-k8s")
            .is_none(),
        "namespace deletion must still delete events.k8s.io/v1/events"
    );

    stop(h).await;
}
