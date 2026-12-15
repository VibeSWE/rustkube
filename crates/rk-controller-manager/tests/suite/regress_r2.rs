//! Regression tests for the Astra 6.2 R2 (Kubernetes v1.37.3) review
//! findings: P1-1..P1-6 merge blockers and P2-1..P2-12 correctness. Each
//! test names the finding it pins; pure-logic findings (P2-1, P2-2, P2-3,
//! P2-5, P2-6, P2-7, P2-8 Deployment sum, P2-9 empty `nodeName`) are also
//! covered by unit tests next to the code.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use rk_api_apps::ReplicaSet;
use rk_api_coordination::Lease;
use rk_api_core::{ConfigMap, Namespace, Node, Pod, Service, ServiceAccount, ServicePort};
use rk_api_meta::{IntOrString, MicroTime, OwnerReference};
use rk_client_api::{
    CollectionRef, ContentFormat, CreateOptions, NamespaceScope, RequestContext, ResourceObject,
};
use rk_controller_manager::gc::FINALIZER_FOREGROUND;
use rk_controller_manager::{
    ControllerManagerConfig, ControllerName, GcState, Kube, ManagerHandle, ResourceInfo,
};
use rk_controller_runtime::{
    ControllerErrorKind, FencedWriteClient, FencingToken, LeaderElectionConfig,
};

use super::fake::{FAKE_NODE, FakeServer, Generic, job};
use super::{
    base_config, cm_with_owner, consistently, eventually, labels, make_ns, meta, selector,
    slices_for, start, stop, template,
};

fn owner_ref(api_version: &str, kind: &str, name: &str, uid: &str, block: bool) -> OwnerReference {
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

fn gc(h: &ManagerHandle) -> GcState {
    h.gc_state().unwrap().clone()
}

/// A metadata-only object of `group/version` `kind`.
fn generic(api_version: &str, kind: &str, ns: &str, name: &str) -> Generic {
    let mut g = job(ns, name);
    api_version.clone_into(&mut g.0.type_meta.api_version);
    kind.clone_into(&mut g.0.type_meta.kind);
    g
}

/// A held (finalizer) dependent blocking `owner`'s foreground deletion.
fn blocker(api_version: &str, kind: &str, ns: &str, name: &str, owner: &ConfigMap) -> Generic {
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

fn has_foreground_finalizer(server: &FakeServer, ns: &str, name: &str) -> bool {
    server.get::<ConfigMap>(ns, name).is_some_and(|c| {
        c.metadata.deletion_timestamp.is_some()
            && c.metadata
                .finalizers
                .iter()
                .any(|f| f == FINALIZER_FOREGROUND)
    })
}

fn being_deleted(server: &FakeServer, group: &str, resource: &str, ns: &str, name: &str) -> bool {
    server
        .get_meta(group, resource, ns, name)
        .is_some_and(|m| m.deletion_timestamp.is_some())
}

fn release_generic(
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

fn widgets() -> ResourceInfo {
    ResourceInfo::new("example.com", "v1", "widgets", "Widget", true)
}

// ---------------------------------------------------------------------------
// P1-1 Namespace: 405 on LIST is not proof of absence
// ---------------------------------------------------------------------------

/// R2 P1-1: a registered namespaced resource whose `LIST` answers `405`
/// (delete-only) is removed with a collection `DELETE` before the namespace
/// is finalized; it is never skipped and declared empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_1_unlistable_resource_is_collection_deleted() {
    let server = FakeServer::new();
    server.serve_generic("example.com", "sinks", true);
    make_ns(&server, "doomed").await;
    let cfg = base_config(&[ControllerName::Namespace]);
    cfg.registry.register(ResourceInfo::new(
        "example.com",
        "v1",
        "sinks",
        "Sink",
        true,
    ));
    let h = start(&server, cfg).await;
    server
        .create_generic(
            "example.com",
            "v1",
            "sinks",
            generic("example.com/v1", "Sink", "doomed", "s1"),
        )
        .await;
    server.forbid_list("example.com", "sinks", true);
    server
        .delete_obj::<Namespace>("", "doomed", None)
        .await
        .unwrap();
    eventually(&server, "doomed", "namespace finalized and removed", || {
        server.get::<Namespace>("", "doomed").is_none()
    })
    .await;
    assert!(
        server
            .collection_deletes()
            .contains(&("example.com/sinks".to_owned(), Some("doomed".to_owned()))),
        "collection delete was never invoked: {:?}",
        server.collection_deletes()
    );
    assert!(
        server
            .get_meta("example.com", "sinks", "doomed", "s1")
            .is_none(),
        "namespace finalized while delete-only content remained"
    );
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-2 GC monitors fail closed on undecodable metadata
// ---------------------------------------------------------------------------

/// R2 P1-2 (LIST): an undecodable item in the monitor's LIST aborts the
/// relist; the monitor stays unsynced, the collector stays gated, and the
/// foreground owner keeps `foregroundDeletion` until the blocker is seen.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_2_undecodable_list_item_keeps_foreground_owner() {
    let server = FakeServer::new();
    make_ns(&server, "fcl").await;
    let owner = server.create_obj(cm_with_owner("fcl", "owner", &[])).await;
    server
        .create_generic(
            "batch",
            "v1",
            "jobs",
            blocker("batch/v1", "Job", "fcl", "blocker", &owner),
        )
        .await;
    server.corrupt("batch", "jobs", "blocker", true);
    let h = start(&server, base_config(&[ControllerName::GarbageCollector])).await;
    let state = gc(&h);
    server
        .delete_obj::<ConfigMap>("fcl", "owner", Some("Foreground"))
        .await
        .unwrap();
    consistently(
        "gated: owner keeps foregroundDeletion, blocker untouched",
        Duration::from_millis(800),
        || {
            !state.monitors_synced()
                && has_foreground_finalizer(&server, "fcl", "owner")
                && !being_deleted(&server, "batch", "jobs", "fcl", "blocker")
        },
    )
    .await;
    server.corrupt("batch", "jobs", "blocker", false);
    eventually(&server, "fcl", "blocker seen and deleted by the GC", || {
        being_deleted(&server, "batch", "jobs", "fcl", "blocker")
    })
    .await;
    consistently(
        "owner waits for its blocker",
        Duration::from_millis(300),
        || has_foreground_finalizer(&server, "fcl", "owner"),
    )
    .await;
    release_generic(&server, "batch", "v1", "jobs", "fcl", "blocker");
    eventually(&server, "fcl", "owner released", || {
        server.get::<ConfigMap>("fcl", "owner").is_none()
    })
    .await;
    stop(h).await;
}

/// R2 P1-2 (WATCH): an undecodable watch event re-gates the collector and
/// forces a relist (which also fails while the object stays undecodable),
/// so the blocker created through that event is never silently dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_2_undecodable_watch_event_keeps_foreground_owner() {
    let server = FakeServer::new();
    make_ns(&server, "fcw").await;
    let h = start(&server, base_config(&[ControllerName::GarbageCollector])).await;
    let state = gc(&h);
    let owner = server.create_obj(cm_with_owner("fcw", "owner", &[])).await;
    eventually(&server, "fcw", "monitors synced", || {
        state.monitors_synced()
    })
    .await;
    server.corrupt("batch", "jobs", "blocker", true);
    server
        .create_generic(
            "batch",
            "v1",
            "jobs",
            blocker("batch/v1", "Job", "fcw", "blocker", &owner),
        )
        .await;
    eventually(&server, "fcw", "undecodable event re-gates the GC", || {
        !state.monitors_synced()
    })
    .await;
    server
        .delete_obj::<ConfigMap>("fcw", "owner", Some("Foreground"))
        .await
        .unwrap();
    consistently(
        "gated: owner keeps foregroundDeletion",
        Duration::from_millis(800),
        || !state.monitors_synced() && has_foreground_finalizer(&server, "fcw", "owner"),
    )
    .await;
    server.corrupt("batch", "jobs", "blocker", false);
    eventually(&server, "fcw", "blocker seen and deleted by the GC", || {
        being_deleted(&server, "batch", "jobs", "fcw", "blocker")
    })
    .await;
    assert!(has_foreground_finalizer(&server, "fcw", "owner"));
    release_generic(&server, "batch", "v1", "jobs", "fcw", "blocker");
    eventually(&server, "fcw", "owner released", || {
        server.get::<ConfigMap>("fcw", "owner").is_none()
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-3 Runtime registration gates the GC synchronously
// ---------------------------------------------------------------------------

/// R2 P1-3: `register()` of a kind that ALREADY has a live blocking
/// dependent raises the GC sync gate before it returns; a foreground owner
/// reconciled immediately afterwards keeps `foregroundDeletion` until the
/// new monitor has listed (slowly) and seen the blocker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_3_register_gates_gc_before_returning() {
    let server = FakeServer::new();
    server.serve_generic("example.com", "widgets", true);
    make_ns(&server, "reg").await;
    let cfg = base_config(&[ControllerName::GarbageCollector]);
    let registry = cfg.registry.clone();
    let h = start(&server, cfg).await;
    let state = gc(&h);
    let owner = server.create_obj(cm_with_owner("reg", "owner", &[])).await;
    server
        .create_generic(
            "example.com",
            "v1",
            "widgets",
            blocker("example.com/v1", "Widget", "reg", "w", &owner),
        )
        .await;
    eventually(&server, "reg", "initial monitors synced", || {
        state.monitors_synced()
    })
    .await;
    server.delay_list("example.com", "widgets", Duration::from_millis(1_500));
    registry.register(widgets());
    assert!(
        !state.monitors_synced(),
        "register() returned before the GC sync gate was raised"
    );
    server
        .delete_obj::<ConfigMap>("reg", "owner", Some("Foreground"))
        .await
        .unwrap();
    consistently(
        "owner keeps foregroundDeletion while the new kind is listed",
        Duration::from_millis(1_000),
        || has_foreground_finalizer(&server, "reg", "owner"),
    )
    .await;
    eventually(
        &server,
        "reg",
        "new monitor synced; blocker deleted",
        || being_deleted(&server, "example.com", "widgets", "reg", "w"),
    )
    .await;
    assert!(has_foreground_finalizer(&server, "reg", "owner"));
    release_generic(&server, "example.com", "v1", "widgets", "reg", "w");
    eventually(&server, "reg", "owner released", || {
        server.get::<ConfigMap>("reg", "owner").is_none()
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-4 Paged monitor LIST
// ---------------------------------------------------------------------------

/// R2 P1-4: the monitor pages through a collection too large for one
/// response (an unpaged LIST fails), restarts from page 1 on a `410
/// Expired` continuation, and only syncs once EVERY page is in: a blocker on
/// the last page keeps its (already foreground-deleting) owner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_4_monitor_lists_every_page_before_syncing() {
    let server = FakeServer::new();
    make_ns(&server, "pg").await;
    let owner = server.create_obj(cm_with_owner("pg", "owner", &[])).await;
    for i in 0..4 {
        server
            .create_generic("batch", "v1", "jobs", job("pg", &format!("j{i}")))
            .await;
    }
    server
        .create_generic(
            "batch",
            "v1",
            "jobs",
            blocker("batch/v1", "Job", "pg", "z-last-page", &owner),
        )
        .await;
    // Foreground deletion starts before the collector exists.
    server
        .delete_obj::<ConfigMap>("pg", "owner", Some("Foreground"))
        .await
        .unwrap();
    server.page_kind("batch", "jobs", 2, true);
    server.expire_next_continue("batch", "jobs");
    let h = start(&server, base_config(&[ControllerName::GarbageCollector])).await;
    eventually(&server, "pg", "last-page blocker deleted by the GC", || {
        being_deleted(&server, "batch", "jobs", "pg", "z-last-page")
    })
    .await;
    assert!(has_foreground_finalizer(&server, "pg", "owner"));
    let log = server.list_log("batch", "jobs");
    assert!(log.iter().all(|(limit, _)| *limit == 500), "{log:?}");
    let first_pages = log.iter().filter(|(_, c)| c.is_empty()).count();
    let continued = log.iter().filter(|(_, c)| !c.is_empty()).count();
    assert!(first_pages >= 2, "no restart after 410 Expired: {log:?}");
    assert!(continued >= 3, "pages not followed: {log:?}");
    release_generic(&server, "batch", "v1", "jobs", "pg", "z-last-page");
    eventually(&server, "pg", "owner released", || {
        server.get::<ConfigMap>("pg", "owner").is_none()
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-5 DELETE retries keep the resourceVersion precondition
// ---------------------------------------------------------------------------

/// R2 P1-5: the first GC DELETE conflicts on an unrelated label update; the
/// dependent is then adopted between the GC's re-read and its second DELETE.
/// Because every DELETE carries `uid` + `resourceVersion`, the second one
/// fails `409` and the adopted object survives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_5_delete_retry_keeps_resource_version_precondition() {
    let server = FakeServer::new();
    make_ns(&server, "rvp").await;
    let h = start(&server, base_config(&[ControllerName::GarbageCollector])).await;
    let adopter = server
        .create_obj(cm_with_owner("rvp", "adopter", &[]))
        .await;
    let adopt = owner_ref("v1", "ConfigMap", "adopter", &adopter.metadata.uid, false);
    let adopt2 = adopt.clone();
    // First DELETE: an unrelated label update lands first.
    server.on_write("", "configmaps", "victim", |s| {
        let mut cm = s.get::<ConfigMap>("rvp", "victim").unwrap();
        cm.metadata.labels = Some(labels(&[("touched", "yes")]));
        s.update_now(cm);
    });
    // Second DELETE (after the re-read): the dependent is adopted.
    server.on_write("", "configmaps", "victim", move |s| {
        let mut cm = s.get::<ConfigMap>("rvp", "victim").unwrap();
        cm.metadata.owner_references.push(adopt2);
        s.update_now(cm);
    });
    server
        .create_obj(cm_with_owner(
            "rvp",
            "victim",
            &[("gone-owner", "uid-missing", false)],
        ))
        .await;
    eventually(
        &server,
        "rvp",
        "adopted dependent kept, dangling ref dropped",
        || {
            server
                .get::<ConfigMap>("rvp", "victim")
                .is_some_and(|c| c.metadata.owner_references == [adopt.clone()])
        },
    )
    .await;
    consistently(
        "adopted dependent survives",
        Duration::from_millis(300),
        || server.get::<ConfigMap>("rvp", "victim").is_some(),
    )
    .await;
    assert!(
        gc(&h).stats.delete_conflicts.load(Ordering::Relaxed) >= 2,
        "both DELETEs must have been rejected by their preconditions"
    );
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P1-6 Bounded lease-loss drain
// ---------------------------------------------------------------------------

/// R2 P1-6: a reconcile wedged on a never-returning client read cannot
/// stall the term: on lease loss the controller is aborted after
/// `lease_shutdown_grace`, the term callback returns, the manager is
/// re-elected once the usurper's lease expires, and shutdown is bounded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p1_6_wedged_reconcile_cannot_stall_lease_loss() {
    let server = FakeServer::new();
    make_ns(&server, "kube-system").await;
    make_ns(&server, "wedge").await;
    let mut cfg = le_config(&[ControllerName::GarbageCollector], "wedged");
    cfg.lease_shutdown_grace = Duration::from_millis(300);
    let h = start(&server, cfg).await;
    eventually(&server, "kube-system", "leading", || h.is_leading()).await;
    server.hang_get("", "configmaps", "stuck-owner");
    server
        .create_obj(cm_with_owner(
            "wedge",
            "dep",
            &[("stuck-owner", "uid-stuck", false)],
        ))
        .await;
    eventually(&server, "wedge", "GC wedged in a client read", || {
        server.hung_gets.load(Ordering::SeqCst) >= 1
    })
    .await;
    server.mutate_lease("kube-system", "kcm", |l| {
        l.spec.holder_identity = Some("usurper".to_owned());
        l.spec.lease_transitions = Some(l.spec.lease_transitions.unwrap_or(0) + 1);
    });
    eventually(&server, "kube-system", "leadership lost", || {
        !h.is_leading()
    })
    .await;
    // Re-election is only possible once the wedged term callback returned.
    eventually(
        &server,
        "kube-system",
        "re-elected after the usurper expired",
        || h.is_leading(),
    )
    .await;
    let begun = Instant::now();
    let report = h.shutdown().await;
    assert!(
        begun.elapsed() < Duration::from_secs(5),
        "shutdown stalled by a wedged reconcile: {:?}",
        begun.elapsed()
    );
    assert!(
        report
            .controllers
            .iter()
            .any(|(n, r)| *n == ControllerName::GarbageCollector
                && r.as_ref()
                    .is_err_and(|e| e.message().contains("lease_shutdown_grace"))),
        "{report:?}"
    );
}

// ---------------------------------------------------------------------------
// P2-2 / P2-4 Monitor-driven requeue and CRD removal
// ---------------------------------------------------------------------------

/// R2 P2-2: a dependent referencing an owner of a not-yet-registered kind is
/// kept (unknown kind); once that kind is registered and its (EMPTY) monitor
/// syncs, the virtual owner is requeued, found absent, and the dangling
/// dependent is collected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p2_2_empty_registered_kind_resolves_dangling_owner() {
    let server = FakeServer::new();
    make_ns(&server, "vk").await;
    let cfg = base_config(&[ControllerName::GarbageCollector]);
    let registry = cfg.registry.clone();
    let h = start(&server, cfg).await;
    let mut dep = cm_with_owner("vk", "dep", &[]);
    dep.metadata.owner_references =
        vec![owner_ref("example.com/v1", "Widget", "w", "uid-w", false)];
    server.create_obj(dep).await;
    consistently(
        "kept while the owner kind is unknown",
        Duration::from_millis(400),
        || server.get::<ConfigMap>("vk", "dep").is_some(),
    )
    .await;
    server.serve_generic("example.com", "widgets", true);
    registry.register(widgets());
    eventually(&server, "vk", "dangling dependent collected", || {
        server.get::<ConfigMap>("vk", "dep").is_none()
    })
    .await;
    stop(h).await;
}

/// R2 P2-4: when a custom resource API disappears (the CRD is deleted and
/// the relist answers `404`), its cached objects are removed from the graph
/// so a vanished CR can no longer hold a foreground owner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p2_4_vanished_crd_releases_foreground_owner() {
    let server = FakeServer::new();
    server.serve_generic("example.com", "widgets", true);
    make_ns(&server, "crd").await;
    let cfg = base_config(&[ControllerName::GarbageCollector]);
    cfg.registry.register(widgets());
    let h = start(&server, cfg).await;
    let state = gc(&h);
    let owner = server.create_obj(cm_with_owner("crd", "owner", &[])).await;
    server
        .create_generic(
            "example.com",
            "v1",
            "widgets",
            blocker("example.com/v1", "Widget", "crd", "w", &owner),
        )
        .await;
    eventually(&server, "crd", "monitors synced", || {
        state.monitors_synced()
    })
    .await;
    server
        .delete_obj::<ConfigMap>("crd", "owner", Some("Foreground"))
        .await
        .unwrap();
    eventually(&server, "crd", "widget blocker deleted (held)", || {
        being_deleted(&server, "example.com", "widgets", "crd", "w")
    })
    .await;
    consistently(
        "owner waits for the widget",
        Duration::from_millis(300),
        || has_foreground_finalizer(&server, "crd", "owner"),
    )
    .await;
    server.unserve("example.com", "widgets");
    eventually(
        &server,
        "crd",
        "owner released after the CRD vanished",
        || server.get::<ConfigMap>("crd", "owner").is_none(),
    )
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P2-8 ReplicaSet terminatingReplicas parity
// ---------------------------------------------------------------------------

/// R2 P2-8: a terminating Pod still controlled by the ReplicaSet but whose
/// labels no longer match its selector is NOT counted in
/// `status.terminatingReplicas`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p2_8_terminating_pod_must_match_selector() {
    let server = FakeServer::new();
    make_ns(&server, "trs").await;
    let h = start(&server, base_config(&[ControllerName::ReplicaSet])).await;
    let mut rs = ReplicaSet {
        metadata: meta("trs", "web"),
        ..ReplicaSet::default()
    };
    rs.spec.replicas = Some(1);
    rs.spec.selector = selector("web");
    rs.spec.template = template("web", "v1");
    server.create_obj(rs).await;
    let pod_name = || {
        server
            .list::<Pod>(Some("trs"))
            .first()
            .map(|p| p.metadata.name.clone())
    };
    eventually(&server, "trs", "pod created", || pod_name().is_some()).await;
    let victim = pod_name().unwrap();
    let mut p = server.get::<Pod>("trs", &victim).unwrap();
    p.metadata.finalizers.push("example.com/hold".to_owned());
    server.update_now(p);
    server
        .delete_obj::<Pod>("trs", &victim, None)
        .await
        .unwrap();
    let terminating = |n: i32| {
        server
            .get::<ReplicaSet>("trs", "web")
            .is_some_and(|rs| rs.status.terminating_replicas == Some(n))
    };
    eventually(&server, "trs", "one terminating replica", || terminating(1)).await;
    let mut p = server.get::<Pod>("trs", &victim).unwrap();
    p.metadata.labels = Some(labels(&[("app", "elsewhere")]));
    server.update_now(p);
    eventually(&server, "trs", "relabelled pod no longer counted", || {
        terminating(0)
    })
    .await;
    let mut p = server.get::<Pod>("trs", &victim).unwrap();
    p.metadata.finalizers.clear();
    server.update_now(p);
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P2-9 EndpointSlice Node deletion
// ---------------------------------------------------------------------------

/// R2 P2-9: deleting a Node requeues the Services selecting Pods on it, and
/// their endpoints on the deleted Node are removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p2_9_node_deletion_removes_its_endpoints() {
    let server = FakeServer::new();
    make_ns(&server, "nd").await;
    let h = start(&server, base_config(&[ControllerName::EndpointSlice])).await;
    let mut svc = Service {
        metadata: meta("nd", "web"),
        ..Service::default()
    };
    svc.spec.selector = Some(labels(&[("app", "web")]));
    svc.spec.cluster_ip = "10.96.0.10".to_owned();
    svc.spec.ip_families = vec!["IPv4".to_owned()];
    svc.spec.ports = vec![ServicePort {
        name: "http".to_owned(),
        port: 80,
        target_port: IntOrString::from("http"),
        ..ServicePort::default()
    }];
    server.create_obj(svc).await;
    for name in ["web-0", "web-1"] {
        let mut p = Pod {
            metadata: meta("nd", name),
            ..Pod::default()
        };
        p.metadata.labels = Some(labels(&[("app", "web")]));
        p.spec = template("web", "v1").spec;
        server.create_obj(p).await;
    }
    let endpoints = |server: &FakeServer| {
        slices_for(server, "nd", "web")
            .iter()
            .map(|s| s.endpoints.as_ref().map_or(0, Vec::len))
            .sum::<usize>()
    };
    eventually(
        &server,
        "nd",
        "both pods published on the fake node",
        || {
            endpoints(&server) == 2
                && slices_for(&server, "nd", "web").iter().all(|s| {
                    s.endpoints
                        .iter()
                        .flatten()
                        .all(|e| e.node_name.as_deref() == Some(FAKE_NODE))
                })
        },
    )
    .await;
    server.delete_now::<Node>("", FAKE_NODE);
    eventually(
        &server,
        "nd",
        "endpoints on the deleted node removed",
        || endpoints(&server) == 0,
    )
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// P2-10 / P2-11 Leader election lifecycle
// ---------------------------------------------------------------------------

/// R2 P2-10: once every controller has been stopped individually, the
/// election is cancelled and the Lease released — the elector never spins
/// re-acquiring a Lease it has nothing to do with.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p2_10_all_controllers_stopped_cancels_election() {
    let server = FakeServer::new();
    make_ns(&server, "kube-system").await;
    let mut h = start(
        &server,
        le_config(&[ControllerName::ServiceAccount], "lonely"),
    )
    .await;
    // F-264: `is_leading()` turns true when the term is acquired, before the
    // term starts its controllers; a `stop_controller` in that gap finds the
    // controller not running yet and rightly returns `None`. The controller
    // has run once its `default` ServiceAccount exists.
    eventually(
        &server,
        "kube-system",
        "leading and the controller running",
        || {
            h.is_leading()
                && server
                    .get::<ServiceAccount>("kube-system", "default")
                    .is_some()
        },
    )
    .await;
    let r = h.stop_controller(ControllerName::ServiceAccount).await;
    assert!(r.as_ref().is_some_and(Result::is_ok), "{r:?}");
    let released = |server: &FakeServer| {
        server
            .get::<Lease>("kube-system", "kcm")
            .is_some_and(|l| l.spec.holder_identity.as_deref() == Some(""))
    };
    eventually(
        &server,
        "kube-system",
        "election cancelled, lease released",
        || released(&server) && !h.is_leading(),
    )
    .await;
    let rv = server
        .get::<Lease>("kube-system", "kcm")
        .unwrap()
        .metadata
        .resource_version;
    consistently("no re-acquire spin", Duration::from_secs(1), || {
        server
            .get::<Lease>("kube-system", "kcm")
            .is_some_and(|l| l.metadata.resource_version == rv && released(&server))
    })
    .await;
    let report = h.shutdown().await;
    assert!(report.is_clean(), "{report:?}");
    assert!(matches!(report.lease_release, Some(Ok(true))), "{report:?}");
}

/// R2 P2-11: with `release_on_cancel = true` the Lease is released exactly
/// once and the shutdown report carries that release's real outcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p2_11_release_on_cancel_is_reported_accurately() {
    let server = FakeServer::new();
    make_ns(&server, "kube-system").await;
    let mut cfg = le_config(&[ControllerName::ServiceAccount], "roc");
    cfg.leader_election = cfg.leader_election.map(|l| l.with_release_on_cancel(true));
    let h = start(&server, cfg).await;
    eventually(&server, "kube-system", "leading", || h.is_leading()).await;
    let report = h.shutdown().await;
    assert!(matches!(report.lease_release, Some(Ok(true))), "{report:?}");
    assert!(report.is_clean(), "{report:?}");
    let lease = server.get::<Lease>("kube-system", "kcm").unwrap();
    assert_eq!(lease.spec.holder_identity.as_deref(), Some(""));

    // A failed release is still reported (never masked by an earlier one).
    let server = FakeServer::new();
    make_ns(&server, "kube-system").await;
    let mut cfg = le_config(&[ControllerName::ServiceAccount], "roc");
    cfg.leader_election = cfg.leader_election.map(|l| l.with_release_on_cancel(true));
    let h = start(&server, cfg).await;
    eventually(&server, "kube-system", "leading", || h.is_leading()).await;
    server.fail_update("coordination.k8s.io", "leases", true);
    let report = h.shutdown().await;
    assert!(
        report.lease_release.as_ref().is_some_and(Result::is_err),
        "{report:?}"
    );
}

// ---------------------------------------------------------------------------
// P2-12 Fail-closed default fencing in the fake
// ---------------------------------------------------------------------------

fn token_for(lease: &Lease) -> FencingToken {
    FencingToken {
        holder_identity: lease.spec.holder_identity.clone().unwrap().into(),
        lease_uid: lease.metadata.uid.clone().into(),
        lease_transitions: lease.spec.lease_transitions.unwrap_or(0),
        acquire_time: lease.spec.acquire_time.unwrap(),
        resource_version: lease.metadata.resource_version.clone().into(),
    }
}

async fn fenced_create(
    server: &FakeServer,
    token: &FencingToken,
    name: &str,
) -> Result<(), rk_controller_runtime::ControllerError> {
    let body = Kube::new(cm_with_owner("fz", name, &[]))
        .encode(ContentFormat::Json)
        .unwrap();
    let collection = CollectionRef::new(
        Kube::<ConfigMap>::gvr(),
        NamespaceScope::namespaced("fz".to_owned()),
    );
    server
        .create_fenced(
            &RequestContext::default(),
            token,
            &collection,
            body,
            &CreateOptions::default(),
        )
        .await
        .map(|_| ())
}

/// R2 P2-12: without `set_fencing_lease`, fenced writes are validated
/// against the live Lease the token names; unknown or stale tokens are
/// rejected instead of silently accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r2_p2_12_fake_fencing_fails_closed_by_default() {
    let server = FakeServer::new();
    make_ns(&server, "kube-system").await;
    make_ns(&server, "fz").await;
    let mut lease = Lease {
        metadata: meta("kube-system", "kcm"),
        ..Lease::default()
    };
    lease.spec.holder_identity = Some("me".to_owned());
    lease.spec.lease_transitions = Some(1);
    lease.spec.acquire_time = Some(MicroTime::from_unix(1_000, 0));
    lease.spec.renew_time = Some(MicroTime::from_unix(1_000, 0));
    lease.spec.lease_duration_seconds = Some(15);
    let lease = server.create_obj(lease).await;
    let valid = token_for(&lease);
    fenced_create(&server, &valid, "ok").await.unwrap();
    assert!(server.get::<ConfigMap>("fz", "ok").is_some());

    let mut unknown = valid.clone();
    unknown.lease_uid = "no-such-lease".into();
    let err = fenced_create(&server, &unknown, "unknown")
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ControllerErrorKind::FencingRejected, "{err:?}");
    assert!(server.get::<ConfigMap>("fz", "unknown").is_none());

    server.mutate_lease("kube-system", "kcm", |l| {
        l.spec.acquire_time = Some(MicroTime::from_unix(2_000, 0));
    });
    let err = fenced_create(&server, &valid, "stale").await.unwrap_err();
    assert_eq!(err.kind(), ControllerErrorKind::FencingRejected, "{err:?}");
    assert!(server.get::<ConfigMap>("fz", "stale").is_none());
    assert_eq!(server.fenced_rejections.load(Ordering::SeqCst), 2);
}
