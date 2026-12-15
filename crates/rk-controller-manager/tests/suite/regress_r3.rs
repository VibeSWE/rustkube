//! Regression tests for the Astra 6.2 R3 review findings: P1-1..P1-8
//! merge blockers and P2-1..P2-4 correctness. Each test names the finding
//! it pins; pure-logic findings (P1-5 epoch, P1-6 observer sets, P1-7
//! reference identity, P2-1 remaining TTL, P2-2 burst generations, P2-4
//! hook guard) are also covered by unit tests next to the code.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rk_api_coordination::Lease;
use rk_api_core::{ConfigMap, Namespace};
use rk_api_meta::{MicroTime, OwnerReference};
use rk_controller_manager::gc::FINALIZER_FOREGROUND;
use rk_controller_manager::namespace::cond;
use rk_controller_manager::{
    ControllerManager, ControllerManagerConfig, ControllerName, GcState, ManagerHandle,
    ResourceInfo, ResourceRegistry,
};
use rk_controller_runtime::{ControllerErrorKind, LeaderElectionConfig};

use super::fake::{FakeServer, Generic, job};
use super::{base_config, cm_with_owner, consistently, eventually, make_ns, start, stop};

pub(super) fn owner_ref(
    api_version: &str,
    kind: &str,
    name: &str,
    uid: &str,
    block: bool,
) -> OwnerReference {
    OwnerReference {
        api_version: api_version.to_owned(),
        kind: kind.to_owned(),
        name: name.to_owned(),
        uid: uid.to_owned(),
        controller: None,
        block_owner_deletion: Some(block),
    }
}

fn le_config(controllers: &[ControllerName], identity: &str) -> ControllerManagerConfig {
    let mut cfg = base_config(controllers);
    cfg.leader_election = Some(
        LeaderElectionConfig::new("kube-system", "kcm", identity).with_timings(
            Duration::from_secs(3),
            Duration::from_secs(2),
            Duration::from_millis(200),
        ),
    );
    cfg
}

async fn start_fenced(server: &FakeServer, cfg: ControllerManagerConfig) -> ManagerHandle {
    let h = ControllerManager::new_fenced(server.clone(), cfg)
        .start()
        .unwrap();
    h.wait_for_cache_sync().await.unwrap();
    h
}

pub(super) fn gc(h: &ManagerHandle) -> GcState {
    h.gc_state().unwrap().clone()
}

/// A metadata-only object of `apiVersion` `kind`.
pub(super) fn generic(api_version: &str, kind: &str, ns: &str, name: &str) -> Generic {
    let mut g = job(ns, name);
    api_version.clone_into(&mut g.0.type_meta.api_version);
    kind.clone_into(&mut g.0.type_meta.kind);
    g
}

/// A held (finalizer) dependent blocking `owner`'s foreground deletion.
pub(super) fn blocker(
    api_version: &str,
    kind: &str,
    ns: &str,
    name: &str,
    owner: &ConfigMap,
) -> Generic {
    let mut g = generic(api_version, kind, ns, name);
    g.0.metadata.owner_references = vec![owner_ref(
        "v1",
        "ConfigMap",
        &owner.metadata.name,
        &owner.metadata.uid,
        true,
    )];
    g.0.metadata.finalizers = vec!["example.com/hold".to_owned()];
    g
}

pub(super) fn has_foreground_finalizer(server: &FakeServer, ns: &str, name: &str) -> bool {
    server.get::<ConfigMap>(ns, name).is_some_and(|c| {
        c.metadata.deletion_timestamp.is_some()
            && c.metadata
                .finalizers
                .iter()
                .any(|f| f == FINALIZER_FOREGROUND)
    })
}

pub(super) fn being_deleted(
    server: &FakeServer,
    group: &str,
    resource: &str,
    ns: &str,
    name: &str,
) -> bool {
    server
        .get_meta(group, resource, ns, name)
        .is_some_and(|m| m.deletion_timestamp.is_some())
}

pub(super) fn release_generic(
    server: &FakeServer,
    group: &str,
    version: &str,
    resource: &str,
    ns: &str,
    name: &str,
) {
    let mut m = server.get_meta(group, resource, ns, name).unwrap();
    m.finalizers.clear();
    server.update_meta(group, version, resource, m).unwrap();
}

pub(super) fn in_graph(state: &GcState, uid: &str) -> bool {
    state
        .graph
        .lock()
        .unwrap()
        .node(uid)
        .is_some_and(|n| n.observed)
}

pub(super) fn widgets(version: &str) -> ResourceInfo {
    ResourceInfo::new("example.com", version, "widgets", "Widget", true)
}

pub(super) fn sinks() -> ResourceInfo {
    ResourceInfo::new("example.com", "v1", "sinks", "Sink", true)
}

/// Foreground-deletes `owner`, asserts it stays blocked for `hold`, then
/// lets the GC delete the (now visible) `job` blocker, releases it, and
/// waits for the owner to go.
pub(super) async fn finish_foreground(server: &FakeServer, ns: &str, hold: Duration) {
    server
        .delete_obj::<ConfigMap>(ns, "owner", Some("Foreground"))
        .await
        .unwrap();
    consistently(
        "owner keeps foregroundDeletion while the GC is gated",
        hold,
        || has_foreground_finalizer(server, ns, "owner"),
    )
    .await;
}

pub(super) async fn release_job_blocker(server: &FakeServer, ns: &str) {
    eventually(server, ns, "blocker seen and deleted by the GC", || {
        being_deleted(server, "batch", "jobs", ns, "blocker")
    })
    .await;
    assert!(has_foreground_finalizer(server, ns, "owner"));
    release_generic(server, "batch", "v1", "jobs", ns, "blocker");
    eventually(server, ns, "owner released", || {
        server.get::<ConfigMap>(ns, "owner").is_none()
    })
    .await;
}

// ---------------------------------------------------------------------------
// P1-1 Namespace: an unlistable child held by a finalizer
// ---------------------------------------------------------------------------

/// R3 P1-1: the collection `DELETE` of an unlistable resource only marks a
/// finalizer-held `Sink` terminating; the namespace stays `Terminating`
/// (content remaining) until the finalizer is removed and a LATER
/// collection `DELETE` returns an empty list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_p1_1_finalizer_held_unlistable_child_blocks_namespace() {
    let server = FakeServer::new();
    server.serve_generic("example.com", "sinks", true);
    make_ns(&server, "doomed").await;
    let cfg = base_config(&[ControllerName::Namespace]);
    cfg.registry.register(sinks());
    let h = start(&server, cfg).await;
    let mut sink = generic("example.com/v1", "Sink", "doomed", "s1");
    sink.0.metadata.finalizers = vec!["example.com/hold".to_owned()];
    server
        .create_generic("example.com", "v1", "sinks", sink)
        .await;
    server.forbid_list("example.com", "sinks", true);
    server
        .delete_obj::<Namespace>("", "doomed", None)
        .await
        .unwrap();
    eventually(
        &server,
        "doomed",
        "sink collection-deleted (terminating)",
        || being_deleted(&server, "example.com", "sinks", "doomed", "s1"),
    )
    .await;
    consistently(
        "namespace stays while the Sink is held by its finalizer",
        Duration::from_millis(800),
        || {
            server.get::<Namespace>("", "doomed").is_some()
                && server
                    .get_meta("example.com", "sinks", "doomed", "s1")
                    .is_some()
        },
    )
    .await;
    let ns = server.get::<Namespace>("", "doomed").unwrap();
    assert!(
        ns.status
            .conditions
            .iter()
            .any(|c| c.type_ == cond::CONTENT_REMAINING && c.status == "True"),
        "{:?}",
        ns.status.conditions
    );
    assert!(
        ns.spec.finalizers.iter().any(|f| f == "kubernetes"),
        "kubernetes finalizer removed while content remained"
    );
    release_generic(&server, "example.com", "v1", "sinks", "doomed", "s1");
    eventually(&server, "doomed", "namespace finalized once empty", || {
        server.get::<Namespace>("", "doomed").is_none()
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-2 Fenced collection deletes
// ---------------------------------------------------------------------------

/// R3 P1-2: a collection `DELETE` issued by a fenced leader carries the
/// term's fencing token; when leadership moves after the local write gate
/// but before the server commits, the server rejects it and nothing is
/// deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_p1_2_deposed_leader_collection_delete_is_rejected_at_commit() {
    let server = FakeServer::new();
    server.serve_generic("example.com", "sinks", true);
    make_ns(&server, "kube-system").await;
    make_ns(&server, "doomed").await;
    server.set_fencing_lease("kube-system", "kcm");
    let cfg = le_config(&[ControllerName::Namespace], "old-leader");
    cfg.registry.register(sinks());
    let h = start_fenced(&server, cfg).await;
    eventually(&server, "doomed", "leading", || h.is_leading()).await;
    server
        .create_generic(
            "example.com",
            "v1",
            "sinks",
            generic("example.com/v1", "Sink", "doomed", "s1"),
        )
        .await;
    server.forbid_list("example.com", "sinks", true);
    let s2 = server.clone();
    server.set_collection_delete_hook(move || {
        // Leadership moves while the delete is in flight.
        s2.mutate_lease("kube-system", "kcm", |l| {
            l.spec.holder_identity = Some("usurper".to_owned());
            l.spec.lease_transitions = Some(l.spec.lease_transitions.unwrap_or(0) + 1);
            l.spec.acquire_time = Some(MicroTime::from_unix(9_999_999, 0));
        });
    });
    let rejections = server.fenced_rejections.load(Ordering::SeqCst);
    server
        .delete_obj::<Namespace>("", "doomed", None)
        .await
        .unwrap();
    eventually(
        &server,
        "doomed",
        "stale collection delete rejected",
        || server.fenced_rejections.load(Ordering::SeqCst) > rejections,
    )
    .await;
    assert!(
        !being_deleted(&server, "example.com", "sinks", "doomed", "s1"),
        "a deposed leader's collection DELETE committed"
    );
    assert!(
        server.collection_deletes().is_empty(),
        "{:?}",
        server.collection_deletes()
    );
    let lease = server.get::<Lease>("kube-system", "kcm").unwrap();
    assert_eq!(lease.spec.holder_identity.as_deref(), Some("usurper"));
    drop(h.shutdown().await);
}

// ---------------------------------------------------------------------------
// P1-3 Wire-level decode failures re-gate the GC
// ---------------------------------------------------------------------------

/// R3 P1-3 (WATCH): a malformed watch frame (`ClientError::codec` from the
/// stream) re-raises the GC gate BEFORE the relist, so a foreground owner
/// can not be finalized while the lost blocker is being relisted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_p1_3_malformed_watch_frame_regates_gc() {
    let server = FakeServer::new();
    make_ns(&server, "mwf").await;
    let h = start(&server, base_config(&[ControllerName::GarbageCollector])).await;
    let state = gc(&h);
    let owner = server.create_obj(cm_with_owner("mwf", "owner", &[])).await;
    eventually(&server, "mwf", "monitors synced", || {
        state.monitors_synced()
    })
    .await;
    server.codec_watch("batch", "jobs", "blocker", true);
    server.delay_list("batch", "jobs", Duration::from_millis(1_500));
    server
        .create_generic(
            "batch",
            "v1",
            "jobs",
            blocker("batch/v1", "Job", "mwf", "blocker", &owner),
        )
        .await;
    eventually(&server, "mwf", "malformed frame re-gates the GC", || {
        !state.monitors_synced()
    })
    .await;
    finish_foreground(&server, "mwf", Duration::from_millis(800)).await;
    server.codec_watch("batch", "jobs", "blocker", false);
    release_job_blocker(&server, "mwf").await;
    stop(h).await;
}

/// R3 P1-3 (LIST): a relist answered with a malformed LIST response
/// (`ClientError::codec`) re-raises the gate of an already-synced monitor;
/// it is only lowered by a clean relist.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_p1_3_malformed_list_response_regates_gc() {
    let server = FakeServer::new();
    make_ns(&server, "mlr").await;
    let h = start(&server, base_config(&[ControllerName::GarbageCollector])).await;
    let state = gc(&h);
    let owner = server.create_obj(cm_with_owner("mlr", "owner", &[])).await;
    eventually(&server, "mlr", "monitors synced", || {
        state.monitors_synced()
    })
    .await;
    server.codec_list("batch", "jobs", true);
    server.error_watches("batch", "jobs");
    eventually(&server, "mlr", "malformed LIST re-gates the GC", || {
        !state.monitors_synced()
    })
    .await;
    server
        .create_generic(
            "batch",
            "v1",
            "jobs",
            blocker("batch/v1", "Job", "mlr", "blocker", &owner),
        )
        .await;
    finish_foreground(&server, "mlr", Duration::from_millis(800)).await;
    assert!(!state.monitors_synced());
    server.codec_list("batch", "jobs", false);
    release_job_blocker(&server, "mlr").await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-4 UID-less relist items
// ---------------------------------------------------------------------------

/// R3 P1-4: relisting a known blocker WITHOUT `metadata.uid` is an
/// integrity failure: the relist is not committed (the blocker stays in
/// the graph), the monitor is unsynced, and the owner stays blocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_p1_4_uid_less_relist_keeps_known_blocker() {
    let server = FakeServer::new();
    make_ns(&server, "nouid").await;
    let h = start(&server, base_config(&[ControllerName::GarbageCollector])).await;
    let state = gc(&h);
    let owner = server
        .create_obj(cm_with_owner("nouid", "owner", &[]))
        .await;
    let b = server
        .create_generic(
            "batch",
            "v1",
            "jobs",
            blocker("batch/v1", "Job", "nouid", "blocker", &owner),
        )
        .await;
    eventually(&server, "nouid", "blocker in graph, synced", || {
        state.monitors_synced() && in_graph(&state, &b.uid)
    })
    .await;
    server.blank_uid("batch", "jobs", "blocker", true);
    server.error_watches("batch", "jobs");
    eventually(&server, "nouid", "UID-less relist re-gates the GC", || {
        !state.monitors_synced()
    })
    .await;
    assert!(
        in_graph(&state, &b.uid),
        "known blocker dropped by a UID-less relist"
    );
    finish_foreground(&server, "nouid", Duration::from_millis(800)).await;
    assert!(in_graph(&state, &b.uid));
    server.blank_uid("batch", "jobs", "blocker", false);
    release_job_blocker(&server, "nouid").await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-5 Registration during an in-flight foreground finalization
// ---------------------------------------------------------------------------

/// R3 P1-5: the owner's live GET is paused AFTER the worker passed the
/// sync gate; a kind holding a blocker is registered meanwhile. Resuming
/// the GET must not remove `foregroundDeletion` (the sync epoch moved), and
/// the blocker is found once the new monitor has listed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_p1_5_registration_during_paused_get_aborts_finalization() {
    let server = FakeServer::new();
    server.serve_generic("example.com", "widgets", true);
    make_ns(&server, "epoch").await;
    let cfg = base_config(&[ControllerName::GarbageCollector]);
    let registry = cfg.registry.clone();
    let h = start(&server, cfg).await;
    let state = gc(&h);
    let owner = server
        .create_obj(cm_with_owner("epoch", "owner", &[]))
        .await;
    server
        .create_generic(
            "example.com",
            "v1",
            "widgets",
            blocker("example.com/v1", "Widget", "epoch", "w", &owner),
        )
        .await;
    eventually(&server, "epoch", "monitors synced", || {
        state.monitors_synced()
    })
    .await;
    let parked = server.hung_gets.load(Ordering::SeqCst);
    let release = server.pause_get("", "configmaps", "owner");
    server
        .delete_obj::<ConfigMap>("epoch", "owner", Some("Foreground"))
        .await
        .unwrap();
    eventually(&server, "epoch", "owner's live GET parked", || {
        server.hung_gets.load(Ordering::SeqCst) > parked
    })
    .await;
    server.delay_list("example.com", "widgets", Duration::from_millis(1_500));
    registry.register(widgets("v1"));
    release.notify_one();
    consistently(
        "owner keeps foregroundDeletion across the resumed GET",
        Duration::from_millis(1_000),
        || has_foreground_finalizer(&server, "epoch", "owner"),
    )
    .await;
    assert!(
        state.stats.aborted_finalizations.load(Ordering::Relaxed) > 0,
        "the stale finalization decision was not aborted"
    );
    eventually(
        &server,
        "epoch",
        "new monitor synced; blocker deleted",
        || being_deleted(&server, "example.com", "widgets", "epoch", "w"),
    )
    .await;
    assert!(has_foreground_finalizer(&server, "epoch", "owner"));
    release_generic(&server, "example.com", "v1", "widgets", "epoch", "w");
    eventually(&server, "epoch", "owner released", || {
        server.get::<ConfigMap>("epoch", "owner").is_none()
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-6 Per-version observers
// ---------------------------------------------------------------------------

/// R3 P1-6: `Widget` is served as `v1` and `v2`; when `v1` stops being
/// served (`404`) the blocker — still observed through `v2` — stays in the
/// graph and keeps blocking its foreground owner until `v2` sees it go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_p1_6_404_on_one_version_keeps_blocker_served_by_another() {
    let server = FakeServer::new();
    server.serve_generic("example.com", "widgets", true);
    make_ns(&server, "mv").await;
    let cfg = base_config(&[ControllerName::GarbageCollector]);
    cfg.registry.register(widgets("v1"));
    cfg.registry.register(widgets("v2"));
    let h = start(&server, cfg).await;
    let state = gc(&h);
    let owner = server.create_obj(cm_with_owner("mv", "owner", &[])).await;
    let w = server
        .create_generic(
            "example.com",
            "v1",
            "widgets",
            blocker("example.com/v1", "Widget", "mv", "w", &owner),
        )
        .await;
    eventually(
        &server,
        "mv",
        "blocker observed through both versions",
        || {
            state.monitors_synced()
                && state
                    .graph
                    .lock()
                    .unwrap()
                    .node(&w.uid)
                    .is_some_and(|n| n.observations.len() == 2)
        },
    )
    .await;
    server.unserve_version("example.com", "v1", "widgets");
    eventually(&server, "mv", "v1 answered 404", || {
        server.unserved_hits.load(Ordering::SeqCst) > 0
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        in_graph(&state, &w.uid),
        "a 404 for v1 erased a blocker still served through v2"
    );
    server
        .delete_obj::<ConfigMap>("mv", "owner", Some("Foreground"))
        .await
        .unwrap();
    eventually(&server, "mv", "blocker deleted through v2", || {
        being_deleted(&server, "example.com", "widgets", "mv", "w")
    })
    .await;
    consistently(
        "owner blocked while v2 still observes the blocker",
        Duration::from_millis(600),
        || has_foreground_finalizer(&server, "mv", "owner") && in_graph(&state, &w.uid),
    )
    .await;
    release_generic(&server, "example.com", "v2", "widgets", "mv", "w");
    eventually(&server, "mv", "owner released once v2 saw it go", || {
        server.get::<ConfigMap>("mv", "owner").is_none()
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-8 Live reads without resourceVersion
// ---------------------------------------------------------------------------

/// R3 P1-8: a live GET without `resourceVersion` never leads to a
/// UID-only DELETE; the read is counted as unverifiable and requeued, and
/// the dependent is collected once reads carry a `resourceVersion` again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_p1_8_rv_less_live_read_never_dispatches_delete() {
    let server = FakeServer::new();
    make_ns(&server, "norv").await;
    let h = start(&server, base_config(&[ControllerName::GarbageCollector])).await;
    let state = gc(&h);
    eventually(&server, "norv", "monitors synced", || {
        state.monitors_synced()
    })
    .await;
    server.rv_less_get("", "configmaps", "dep", true);
    server
        .create_obj(cm_with_owner(
            "norv",
            "dep",
            &[("ghost", "uid-ghost", false)],
        ))
        .await;
    eventually(&server, "norv", "unverifiable read counted", || {
        state.stats.unverifiable_reads.load(Ordering::Relaxed) > 0
    })
    .await;
    consistently(
        "no UID-only DELETE dispatched",
        Duration::from_millis(600),
        || {
            server
                .get::<ConfigMap>("norv", "dep")
                .is_some_and(|c| c.metadata.deletion_timestamp.is_none())
        },
    )
    .await;
    server.rv_less_get("", "configmaps", "dep", false);
    eventually(&server, "norv", "dangling dependent collected", || {
        server.get::<ConfigMap>("norv", "dep").is_none()
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P2-3 Leader election with nothing to run
// ---------------------------------------------------------------------------

/// R3 P2-3: `--leader-elect --controllers=root-ca-publisher` without a CA
/// bundle enables no controller; the manager fails fast and never takes
/// (or renews) the Lease, so a healthy standby leads instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_p2_3_leader_elected_manager_without_controllers_fails_fast() {
    let server = FakeServer::new();
    make_ns(&server, "kube-system").await;
    let mut cfg = le_config(&[ControllerName::RootCaPublisher], "empty");
    cfg.root_ca_pem = None;
    match ControllerManager::new(server.clone(), cfg).start() {
        Ok(h) => panic!("started with zero enabled controllers: {h:?}"),
        Err(e) => {
            assert_eq!(e.kind(), ControllerErrorKind::InvalidConfig, "{e:?}");
            assert!(e.message().contains("root-ca"), "{e}");
        }
    }
    let flags = ControllerManagerConfig::parse_args([
        "--leader-elect",
        "--leader-elect-identity=flags",
        "--controllers=root-ca-certificate-publisher",
    ])
    .unwrap();
    assert!(
        ControllerManager::new(server.clone(), flags)
            .start()
            .is_err()
    );
    assert!(
        server
            .get::<Lease>("kube-system", "kube-controller-manager")
            .is_none()
            && server.get::<Lease>("kube-system", "kcm").is_none(),
        "an empty manager campaigned for the Lease"
    );
    let standby = start(
        &server,
        le_config(&[ControllerName::ServiceAccount], "standby"),
    )
    .await;
    eventually(&server, "kube-system", "healthy standby leads", || {
        standby.is_leading()
    })
    .await;
    stop(standby).await;
}

// ---------------------------------------------------------------------------
// P2-4 Shared registry across manager restarts
// ---------------------------------------------------------------------------

/// R3 P2-4: managers started and stopped repeatedly against clones of one
/// registry unregister their GC gate hook on shutdown and release their
/// graphs; later registrations run no stale hook.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_p2_4_restarted_managers_release_their_gc_graphs() {
    let server = FakeServer::new();
    make_ns(&server, "restart").await;
    let registry = ResourceRegistry::builtin();
    for round in 0..3 {
        let mut cfg = base_config(&[ControllerName::GarbageCollector]);
        cfg.registry = registry.clone();
        let h = start(&server, cfg).await;
        eventually(&server, "restart", "synced", || {
            h.gc_state().is_some_and(GcState::monitors_synced)
        })
        .await;
        assert_eq!(registry.register_hook_count(), 1, "round {round}");
        let graph = Arc::downgrade(&h.gc_state().unwrap().graph);
        stop(h).await;
        assert_eq!(
            registry.register_hook_count(),
            0,
            "round {round}: hook leaked"
        );
        eventually(&server, "restart", "stopped GC graph released", || {
            graph.upgrade().is_none()
        })
        .await;
    }
    registry.register(widgets("v1"));
    assert_eq!(registry.register_hook_count(), 0);
}
