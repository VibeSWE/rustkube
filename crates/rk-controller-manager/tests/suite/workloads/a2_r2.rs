//! Audit round 2 A2-W2-6 R2 regression tests (P0-2, P0-3, P1-1..P1-6, P2-a, P2-b).

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use rk_api_apps::{StatefulSet, StatefulSetUpdateStrategy};
use rk_api_coordination::{Lease, LeaseSpec};
use rk_api_core::{Event, Node, NodeCondition, Pod, PodCondition, Taint, Toleration};
use rk_api_meta::{IntOrString, MicroTime, ObjectMeta, OwnerReference, Time};
use rk_api_policy::PodDisruptionBudget;
use rk_controller_manager::workloads::common::{
    NO_EXECUTE, NO_SCHEDULE, TAINT_NOT_READY, TAINT_UNREACHABLE,
};
use rk_controller_manager::workloads::daemonset::{
    DEPRECATED_TEMPLATE_GENERATION_ANNOTATION, POD_TEMPLATE_GENERATION_LABEL,
};
use rk_controller_manager::workloads::disruption::{
    DISRUPTION_TARGET_CONDITION, REASON_CALCULATE_EXPECTED_POD_COUNT_FAILED, REASON_NO_PODS,
    REASON_TERMINATION_BY_KUBELET, REASON_UNMANAGED_PODS, STALE_POD_DISRUPTION_TIMEOUT,
};
use rk_controller_manager::workloads::history::{
    CONTROLLER_HASH_LABEL, CONTROLLER_REVISION_HASH_LABEL,
};
use rk_controller_manager::workloads::nodelifecycle::{
    LEGACY_ZONE_LABEL, NODE_LEASE_NAMESPACE, NODE_MONITOR_PERIOD, NodeLifecycleConfig,
};
use rk_controller_manager::workloads::statefulset::{POD_INDEX_LABEL, POD_NAME_LABEL};
use rk_controller_manager::{ControllerName, ResourceInfo, ResourceRegistry};

use super::{
    ZONE, config_with, daemonset, ds_status_is, eventually, has_taint, labels, make_ns,
    manual_clock, mark_ready_at, node, owned_crs, pdb, pods_of, ready_condition, start,
    statefulset, stop, update_retry, wall,
};
use crate::fake::FakeServer;

fn seed_node_with_ready(
    server: &FakeServer,
    name: &str,
    lbls: &[(&str, &str)],
    ready: &str,
    at: Time,
) {
    let mut n = server.create_now(node(name, lbls));
    n.status.conditions = vec![NodeCondition {
        type_: "Ready".to_owned(),
        status: ready.to_owned(),
        last_heartbeat_time: at,
        last_transition_time: at,
        ..NodeCondition::default()
    }];
    server.update_status_now(n);
}

fn pod_on_node(ns: &str, name: &str, node_name: &str, tol_secs: Option<i64>) -> Pod {
    let mut p = Pod {
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: ns.to_owned(),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    node_name.clone_into(&mut p.spec.node_name);
    if let Some(s) = tol_secs {
        p.spec.tolerations = vec![
            Toleration {
                key: TAINT_UNREACHABLE.to_owned(),
                operator: "Exists".to_owned(),
                effect: NO_EXECUTE.to_owned(),
                toleration_seconds: Some(s),
                ..Toleration::default()
            },
            Toleration {
                key: "node.kubernetes.io/not-ready".to_owned(),
                operator: "Exists".to_owned(),
                effect: NO_EXECUTE.to_owned(),
                toleration_seconds: Some(s),
                ..Toleration::default()
            },
        ];
    }
    p
}

/// P0-2: When a lone node goes `Unknown` in `health_pass`, zone disruption
/// MUST be computed from the fresh condition returned by `health_pass` (not
/// from the stale informer snapshot), entering full disruption immediately so
/// a zero-toleration pod is NEVER deleted in the same reconcile pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p0_2_lone_node_unknown_never_evicts_zero_toleration_pod_same_pass() {
    let clock = manual_clock();
    let t0 = wall(&clock);
    let server = FakeServer::new();
    make_ns(&server, "kube-node-lease").await;
    make_ns(&server, "p02").await;
    // Remove default fake node so `lone` is the ONLY node in the cluster.
    for n in server.list::<Node>(None) {
        server.delete_now::<Node>("", &n.metadata.name);
    }
    seed_node_with_ready(&server, "lone", &[], "True", t0);
    // Zero-toleration pod: any NoExecute taint added in the same pass would
    // delete this pod immediately.
    server.create_now(pod_on_node("p02", "zero-tol", "lone", Some(0)));

    let mut cfg = config_with(&[ControllerName::NodeLifecycle], &clock);
    cfg.node_lifecycle = NodeLifecycleConfig {
        grace_period: Duration::from_secs(50),
        default_toleration_seconds: None,
        ..NodeLifecycleConfig::default()
    };
    let h = start(&server, cfg).await;

    // Wait for initial observation, then advance past grace period.
    tokio::time::sleep(Duration::from_millis(100)).await;
    clock.advance(Duration::from_secs(55));

    eventually(&server, "p02", "lone node transitions to Unknown", || {
        server.get::<Node>("", "lone").is_some_and(|n| {
            n.status
                .conditions
                .iter()
                .any(|c| c.type_ == "Ready" && c.status == "Unknown")
                && has_taint(&n, TAINT_UNREACHABLE, NO_SCHEDULE)
        })
    })
    .await;

    // Advance several monitor periods: still no NoExecute taint and pod survives.
    clock.advance(NODE_MONITOR_PERIOD * 3);
    tokio::time::sleep(Duration::from_millis(150)).await;

    let lone = server.get::<Node>("", "lone").unwrap();
    assert!(
        !has_taint(&lone, TAINT_UNREACHABLE, NO_EXECUTE),
        "lone node in full disruption must not get NoExecute taint: {:?}",
        lone.spec.taints
    );
    let pod = server
        .get::<Pod>("p02", "zero-tol")
        .expect("zero-toleration pod on lone node must NOT be deleted");
    assert!(
        pod.metadata.deletion_timestamp.is_none(),
        "pod must not be marked for deletion"
    );
    stop(h).await;
}

/// P0-3: Nodes carrying ONLY legacy `failure-domain.beta.kubernetes.io/zone`
/// labels must be grouped per zone (3 of 4 unhealthy in zone A + 8 healthy in
/// zone B -> zone A is partially disrupted, size 4 <= 50 -> eviction rate 0).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p0_3_legacy_zone_labels_partial_disruption_small_zone_rate_zero() {
    let clock = manual_clock();
    let t0 = wall(&clock);
    let server = FakeServer::new();
    make_ns(&server, "kube-node-lease").await;
    for n in server.list::<Node>(None) {
        server.delete_now::<Node>("", &n.metadata.name);
    }
    // Zone A (legacy beta label only): 3 unhealthy (Ready=False) + 1 healthy.
    for i in 0..3 {
        seed_node_with_ready(
            &server,
            &format!("za-bad-{i}"),
            &[(LEGACY_ZONE_LABEL, "zone-a")],
            "False",
            t0,
        );
    }
    seed_node_with_ready(
        &server,
        "za-ok-0",
        &[(LEGACY_ZONE_LABEL, "zone-a")],
        "True",
        t0,
    );
    // Zone B (legacy beta label only): 8 healthy nodes.
    for i in 0..8 {
        seed_node_with_ready(
            &server,
            &format!("zb-ok-{i}"),
            &[(LEGACY_ZONE_LABEL, "zone-b")],
            "True",
            t0,
        );
    }

    let mut cfg = config_with(&[ControllerName::NodeLifecycle], &clock);
    cfg.node_lifecycle.large_cluster_threshold = 50;
    cfg.node_lifecycle.unhealthy_zone_threshold = 0.55;
    let h = start(&server, cfg).await;

    // Wait for NoSchedule taints to confirm NodeLifecycle processed all 3 bad nodes.
    eventually(&server, "p03", "bad nodes get not-ready NoSchedule", || {
        (0..3).all(|i| {
            server
                .get::<Node>("", &format!("za-bad-{i}"))
                .is_some_and(|n| has_taint(&n, "node.kubernetes.io/not-ready", NO_SCHEDULE))
        })
    })
    .await;

    // Advance past eviction token bucket intervals; rate MUST be 0 in small
    // partially-disrupted zone A so NO bad node gets a NoExecute taint.
    clock.advance(Duration::from_secs(30));
    tokio::time::sleep(Duration::from_millis(150)).await;
    for i in 0..3 {
        let n = server.get::<Node>("", &format!("za-bad-{i}")).unwrap();
        assert!(
            !has_taint(&n, "node.kubernetes.io/not-ready", NO_EXECUTE),
            "small partially disrupted legacy zone A must have eviction rate 0: {:?}",
            n.spec.taints
        );
    }
    stop(h).await;
}

/// P1-1: Disruption controller resolves a namespaced CRD `/scale` owner
/// discovered dynamically after manager startup (instead of writing SyncFailed).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_1_disruption_resolves_crd_scale_via_live_discovery() {
    let clock = manual_clock();
    let server = FakeServer::new();
    make_ns(&server, "p11").await;

    // Live discovery map starts empty; the CRD is installed AFTER manager start.
    let dynamic_kinds: Arc<RwLock<Vec<(ResourceInfo, bool)>>> = Arc::default();
    let d1 = Arc::clone(&dynamic_kinds);
    let d2 = Arc::clone(&dynamic_kinds);
    let registry = ResourceRegistry::builtin().with_scale_lookup(Arc::new(move |gvr| {
        d2.read()
            .unwrap()
            .iter()
            .find(|(r, _)| r.gvr == *gvr)
            .map(|(_, has_scale)| *has_scale)
    }));
    registry.set_discovery_source(Arc::new(move || {
        let items: Vec<ResourceInfo> = d1.read().unwrap().iter().map(|(r, _)| r.clone()).collect();
        Box::pin(async move { Ok(items) })
    }));

    let mut cfg = config_with(&[ControllerName::Disruption], &clock);
    cfg.registry = registry.clone();
    let h = start(&server, cfg).await;

    // Install CRD dynamically into live discovery and seed its /scale subresource.
    dynamic_kinds.write().unwrap().push((
        ResourceInfo::new("example.com", "v1", "widgets", "Widget", true),
        true,
    ));
    registry.refresh().await.unwrap();
    server.set_scale(
        "example.com",
        "widgets",
        "p11",
        "my-widget",
        "widget-uid-1",
        4,
    );

    let mut pod = Pod {
        metadata: ObjectMeta {
            name: "w-pod-0".to_owned(),
            namespace: "p11".to_owned(),
            labels: Some(labels(&[("app", "w")])),
            owner_references: vec![OwnerReference {
                api_version: "example.com/v1".to_owned(),
                kind: "Widget".to_owned(),
                name: "my-widget".to_owned(),
                uid: "widget-uid-1".to_owned(),
                controller: Some(true),
                block_owner_deletion: Some(true),
            }],
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    pod.status.phase = "Running".to_owned();
    pod.status.conditions = vec![ready_condition(true, wall(&clock))];
    server.create_now(pod);
    server.create_now(pdb(
        "p11",
        "w-pdb",
        "w",
        Some(IntOrString::from("50%")),
        None,
    ));

    eventually(&server, "p11", "CRD /scale resolved by PDB", || {
        server
            .get::<PodDisruptionBudget>("p11", "w-pdb")
            .is_some_and(|b| {
                b.status.expected_pods == 4
                    && b.status.desired_healthy == 2
                    && b.status.current_healthy == 1
                    && b.status.disruptions_allowed == 0
                    && b.status
                        .conditions
                        .iter()
                        .any(|c| c.type_ == "DisruptionAllowed" && c.reason == "InsufficientPods")
            })
    })
    .await;
    stop(h).await;
}

/// P1-3: StatefulSet `OrderedReady` scale-down with `minReadySeconds` must
/// wait on the first unavailable pod instead of deleting a not-yet-available
/// condemned pod immediately.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_3_statefulset_ordered_ready_scaledown_waits_for_min_ready_seconds() {
    let clock = manual_clock();
    let server = FakeServer::new();
    make_ns(&server, "p13").await;

    let mut set = statefulset("p13", "web", 3, "v1");
    set.spec.min_ready_seconds = 60;
    server.create_now(set);

    let h = start(&server, config_with(&[ControllerName::StatefulSet], &clock)).await;

    // Bring web-0, web-1, web-2 Ready sequentially; advance 65s after each so
    // the next ordinal is created, leaving web-1 and web-2 Ready only at t_final.
    for i in 0..3 {
        let name = format!("web-{i}");
        eventually(&server, "p13", &format!("{name} created"), || {
            server.get::<Pod>("p13", &name).is_some()
        })
        .await;
        mark_ready_at(&server, "p13", &name, wall(&clock));
        if i < 2 {
            clock.advance(Duration::from_secs(65));
        }
    }
    // Now web-0 is Available (ready 130s ago), web-1 is Available (ready 65s ago),
    // and web-2 just became Ready (0s ago). Reset web-1's ready transition to
    // NOW as well so BOTH web-1 and web-2 are Ready-not-yet-Available;
    // first_unavailable is web-1, NOT web-2.
    let t_now = wall(&clock);
    mark_ready_at(&server, "p13", "web-1", t_now);
    mark_ready_at(&server, "p13", "web-2", t_now);
    // Wait until the controller's informer has observed web-1 and web-2's
    // refreshed ready timestamps (only web-0 is Available).
    eventually(&server, "p13", "only web-0 is available", || {
        server
            .get::<StatefulSet>("p13", "web")
            .is_some_and(|s| s.status.ready_replicas == 3 && s.status.available_replicas == 1)
    })
    .await;

    // Scale down 3 -> 1: condemned = [web-1, web-2]. web-2 is NOT available
    // and is NOT first_unavailable (web-1 is), so OrderedReady must block!
    update_retry::<StatefulSet, _>(&server, "p13", "web", |s| {
        s.spec.replicas = Some(1);
    });
    clock.advance(Duration::from_secs(20));
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        server
            .get::<Pod>("p13", "web-2")
            .is_some_and(|p| p.metadata.deletion_timestamp.is_none()),
        "web-2 must NOT be deleted while web-1 is still unavailable (minReadySeconds)"
    );

    // Once minReadySeconds (60s) elapses, web-1 and web-2 become available and
    // scale-down completes in reverse ordinal order.
    clock.advance(Duration::from_secs(45));
    eventually(
        &server,
        "p13",
        "scale down completes after minReadySeconds",
        || {
            let ps = pods_of(&server, "p13", "web");
            ps.len() == 1 && ps[0].metadata.name == "web-0"
        },
    )
    .await;
    stop(h).await;
}

/// P1-4: StatefulSet adoption repairs identity labels (`pod-name`, `pod-index`)
/// without rewriting immutable `spec.hostname` or `spec.subdomain`, whereas
/// newly created pods still get `hostname = <pod>` and `subdomain = serviceName`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_4_statefulset_adoption_preserves_hostname_and_subdomain() {
    let clock = manual_clock();
    let server = FakeServer::new();
    make_ns(&server, "p14").await;

    // Pre-create an orphan pod `sts-0` with custom hostname/subdomain and
    // missing StatefulSet identity labels.
    let mut orphan = Pod {
        metadata: ObjectMeta {
            name: "sts-0".to_owned(),
            namespace: "p14".to_owned(),
            labels: Some(labels(&[("app", "sts")])),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    orphan.spec.hostname = "custom-host".to_owned();
    orphan.spec.subdomain = "custom-sub".to_owned();
    orphan.status.phase = "Running".to_owned();
    orphan.status.conditions = vec![ready_condition(true, wall(&clock))];
    let orphan = server.create_now(orphan);

    let mut set = statefulset("p14", "sts", 2, "v1");
    set.spec.service_name = "headless-svc".to_owned();
    set.spec.update_strategy = StatefulSetUpdateStrategy {
        type_: "OnDelete".to_owned(),
        rolling_update: None,
    };
    server.create_now(set);

    let h = start(&server, config_with(&[ControllerName::StatefulSet], &clock)).await;

    eventually(&server, "p14", "sts-0 adopted and sts-1 created", || {
        server.get::<Pod>("p14", "sts-0").is_some_and(|p| {
            p.metadata.label(POD_NAME_LABEL) == Some("sts-0")
                && p.metadata.label(POD_INDEX_LABEL) == Some("0")
        }) && server.get::<Pod>("p14", "sts-1").is_some()
    })
    .await;

    let adopted = server.get::<Pod>("p14", "sts-0").unwrap();
    assert_eq!(adopted.metadata.uid, orphan.metadata.uid);
    assert_eq!(adopted.spec.hostname, "custom-host");
    assert_eq!(adopted.spec.subdomain, "custom-sub");

    let created = server.get::<Pod>("p14", "sts-1").unwrap();
    assert_eq!(created.spec.hostname, "sts-1");
    assert_eq!(created.spec.subdomain, "headless-svc");
    stop(h).await;
}

/// P1-5 & P2-b: DaemonSet counts a `Running` pod with `deletionTimestamp` in
/// status until it reaches a terminal phase; preserves explicit `spec.nodeName`
/// pins when adding node affinity; omits `pod-template-generation` unless the
/// deprecated annotation is present; and copies parent annotations onto
/// `ControllerRevision`s (for both DaemonSet and StatefulSet).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_5_and_p2_b_daemonset_terminating_status_nodename_pin_and_annotations() {
    let clock = manual_clock();
    let server = FakeServer::new();
    make_ns(&server, "p15").await;
    for n in server.list::<Node>(None) {
        server.delete_now::<Node>("", &n.metadata.name);
    }
    server.create_now(node("n1", &[]));
    server.create_now(node("n2", &[]));

    // Part A: DaemonSet pinned to `n1` via `spec.template.spec.nodeName`,
    // carrying a parent annotation AND the deprecated generation annotation.
    let mut ds_pin = daemonset("p15", "pinned", "v1");
    ds_pin.spec.template.spec.node_name = "n1".to_owned();
    ds_pin.metadata.annotations = Some(BTreeMap::from([
        ("example.com/owner-note".to_owned(), "keep-me".to_owned()),
        (
            DEPRECATED_TEMPLATE_GENERATION_ANNOTATION.to_owned(),
            "7".to_owned(),
        ),
    ]));
    let ds_pin = server.create_now(ds_pin);

    // Part B: StatefulSet with parent annotation to verify ControllerRevision copy.
    let mut sts = statefulset("p15", "ann-sts", 0, "v1");
    sts.metadata.annotations = Some(BTreeMap::from([(
        "example.com/sts-note".to_owned(),
        "sts-val".to_owned(),
    )]));
    let sts = server.create_now(sts);

    let h = start(
        &server,
        config_with(
            &[ControllerName::DaemonSet, ControllerName::StatefulSet],
            &clock,
        ),
    )
    .await;

    eventually(&server, "p15", "pinned pod created on n1", || {
        pods_of(&server, "p15", "pinned").len() == 1
    })
    .await;

    let pod = pods_of(&server, "p15", "pinned").pop().unwrap();
    // P1-5: explicit spec.nodeName pin is preserved alongside node affinity.
    assert_eq!(pod.spec.node_name, "n1");
    // P2-b: deprecated annotation sets `pod-template-generation: "7"`.
    assert_eq!(pod.metadata.label(POD_TEMPLATE_GENERATION_LABEL), Some("7"));

    // P2-b: ControllerRevisions carry parent annotations.
    let ds_crs = owned_crs(&server, "p15", &ds_pin.metadata.uid);
    assert_eq!(
        ds_crs[0]
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get("example.com/owner-note"))
            .map(String::as_str),
        Some("keep-me")
    );
    eventually(&server, "p15", "sts revision created", || {
        !owned_crs(&server, "p15", &sts.metadata.uid).is_empty()
    })
    .await;
    let sts_crs = owned_crs(&server, "p15", &sts.metadata.uid);
    assert_eq!(
        sts_crs[0]
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get("example.com/sts-note"))
            .map(String::as_str),
        Some("sts-val")
    );

    // P1-5: Mark pod Running+Ready AND set a finalizer + deletionTimestamp
    // (simulating graceful termination). It MUST still count in DaemonSet
    // status until terminal (`Succeeded` / `Failed`).
    let pname = pod.metadata.name.clone();
    mark_ready_at(&server, "p15", &pname, Time::from_unix_seconds(1_000_000));
    // Wait for initial Ready status first, then set deletionTimestamp while
    // keeping phase=Running, then bump spec.revisionHistoryLimit so
    // `status.observedGeneration` deterministically proves a fresh reconcile
    // ran AFTER `deletionTimestamp` was observed.
    eventually(&server, "p15", "initial Running+Ready pod counted", || {
        ds_status_is(&server, "p15", "pinned", (1, 1, 1, 1, 1, 0, 0))
    })
    .await;
    update_retry::<Pod, _>(&server, "p15", &pname, |p| {
        p.metadata.finalizers = vec!["example.com/hold".to_owned()];
    });
    server.delete_now::<Pod>("p15", &pname);
    // Re-verify deletionTimestamp is set while phase is still Running.
    let term_pod = server.get::<Pod>("p15", &pname).unwrap();
    assert!(term_pod.metadata.deletion_timestamp.is_some());
    assert_eq!(term_pod.status.phase, "Running");

    // Force a fresh DaemonSet sync after the pod deletion event and wait until
    // `observedGeneration` catches up.
    tokio::time::sleep(Duration::from_millis(80)).await;
    update_retry::<rk_api_apps::DaemonSet, _>(&server, "p15", "pinned", |d| {
        d.spec.revision_history_limit = Some(5);
    });
    let bumped_gen = server
        .get::<rk_api_apps::DaemonSet>("p15", "pinned")
        .unwrap()
        .metadata
        .generation;
    eventually(
        &server,
        "p15",
        "reconcile observed after pod deletionTimestamp",
        || {
            server
                .get::<rk_api_apps::DaemonSet>("p15", "pinned")
                .is_some_and(|d| d.status.observed_generation >= bumped_gen)
        },
    )
    .await;
    assert!(
        ds_status_is(&server, "p15", "pinned", (1, 1, 1, 1, 1, 0, 0)),
        "terminating Running pod must still count in DaemonSet status"
    );
    assert_eq!(
        server
            .list::<Pod>(Some("p15"))
            .iter()
            .filter(|p| p.metadata.label("app") == Some("pinned"))
            .count(),
        1,
        "must not replace a Running pod with deletionTimestamp until terminal"
    );

    // Once the deleted pod reaches a terminal phase (`Succeeded`), it is
    // excluded from `by_node` and status drops (and DS can replace it).
    let mut done_pod = server.get::<Pod>("p15", &pname).unwrap();
    done_pod.status.phase = "Succeeded".to_owned();
    done_pod.status.conditions = vec![ready_condition(false, wall(&clock))];
    server.update_status_now(done_pod);
    eventually(
        &server,
        "p15",
        "replacement created after terminal pod",
        || {
            server
                .list::<Pod>(Some("p15"))
                .iter()
                .filter(|p| p.metadata.label("app") == Some("pinned"))
                .count()
                == 2
        },
    )
    .await;

    stop(h).await;
}

/// P1-6: Disruption controller resets a stale `DisruptionTarget=True`
/// condition to `False` after 2 minutes when the pod never starts terminating,
/// driven by its timer (no new pod events required), while leaving
/// `TerminationByKubelet` untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_6_disruption_resets_stale_disruption_target_after_timeout_via_timer() {
    let clock = manual_clock();
    let t0 = wall(&clock);
    let server = FakeServer::new();
    make_ns(&server, "p16").await;

    let seed_pod = |name: &str, reason: &str| -> i64 {
        let mut p = server.create_now(Pod {
            metadata: ObjectMeta {
                name: name.to_owned(),
                namespace: "p16".to_owned(),
                ..ObjectMeta::default()
            },
            ..Pod::default()
        });
        p.status.phase = "Running".to_owned();
        p.status.conditions = vec![PodCondition {
            type_: DISRUPTION_TARGET_CONDITION.to_owned(),
            status: "True".to_owned(),
            reason: reason.to_owned(),
            message: "stale".to_owned(),
            last_transition_time: t0,
            ..PodCondition::default()
        }];
        let updated = server.update_status_now(p);
        updated.metadata.generation
    };
    let stale_gen = seed_pod("stale-pod", "EvictionByEvictionAPI");
    let _ = seed_pod("kubelet-pod", REASON_TERMINATION_BY_KUBELET);

    let h = start(&server, config_with(&[ControllerName::Disruption], &clock)).await;

    // Before 2 minutes (119s): condition stays True.
    tokio::time::sleep(Duration::from_millis(80)).await;
    clock.advance(STALE_POD_DISRUPTION_TIMEOUT - Duration::from_secs(1));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let status_of = |name: &str| {
        server.get::<Pod>("p16", name).and_then(|p| {
            p.status
                .conditions
                .into_iter()
                .find(|c| c.type_ == DISRUPTION_TARGET_CONDITION)
                .map(|c| (c.status, c.observed_generation))
        })
    };
    assert_eq!(
        status_of("stale-pod").map(|(s, _)| s),
        Some("True".to_owned())
    );

    // Past 2 minutes (with NO new pod events): timer fires and resets stale-pod
    // to False, while kubelet-pod remains True.
    clock.advance(Duration::from_secs(2));
    eventually(
        &server,
        "p16",
        "stale DisruptionTarget reset to False",
        || status_of("stale-pod") == Some(("False".to_owned(), stale_gen)),
    )
    .await;
    assert_eq!(
        status_of("kubelet-pod").map(|(s, _)| s),
        Some("True".to_owned())
    );
    stop(h).await;
}

/// P2-a: An unmanaged pod under a percentage PDB produces an `UnmanagedPods`
/// Warning Event and keeps the `DisruptionAllowed` condition message empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_a_unmanaged_pod_emits_warning_event_and_empty_condition_message() {
    let clock = manual_clock();
    let server = FakeServer::new();
    make_ns(&server, "p2a").await;

    let mut pod = Pod {
        metadata: ObjectMeta {
            name: "lone-unmanaged".to_owned(),
            namespace: "p2a".to_owned(),
            labels: Some(labels(&[("app", "u")])),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    pod.status.phase = "Running".to_owned();
    pod.status.conditions = vec![ready_condition(true, wall(&clock))];
    server.create_now(pod);
    server.create_now(pdb(
        "p2a",
        "u-pdb",
        "u",
        Some(IntOrString::from("50%")),
        None,
    ));

    let h = start(&server, config_with(&[ControllerName::Disruption], &clock)).await;

    eventually(
        &server,
        "p2a",
        "UnmanagedPods warning event recorded",
        || {
            server.list::<Event>(Some("p2a")).iter().any(|e| {
                e.involved_object.name == "u-pdb"
                    && e.involved_object.kind == "PodDisruptionBudget"
                    && e.type_ == "Warning"
                    && e.reason == REASON_UNMANAGED_PODS
            })
        },
    )
    .await;

    let b = server.get::<PodDisruptionBudget>("p2a", "u-pdb").unwrap();
    let cond = b
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "DisruptionAllowed")
        .unwrap();
    assert!(
        cond.message.is_empty(),
        "condition message must be empty, got {:?}",
        cond.message
    );

    // Trigger a second sync (updating an unrelated PDB annotation) after
    // advancing the clock: upstream `EventCorrelator` patches the SAME Event
    // object (`count >= 2`, `series == None`, `firstTimestamp < lastTimestamp`)
    // instead of creating duplicate Event objects.
    clock.advance(Duration::from_secs(5));
    update_retry::<PodDisruptionBudget, _>(&server, "p2a", "u-pdb", |p| {
        p.metadata.annotations = Some(BTreeMap::from([("resync".to_owned(), "2".to_owned())]));
    });
    eventually(
        &server,
        "p2a",
        "UnmanagedPods warning event patched to count >= 2 without duplicates",
        || {
            let matching: Vec<Event> = server
                .list::<Event>(Some("p2a"))
                .into_iter()
                .filter(|e| {
                    e.involved_object.name == "u-pdb"
                        && e.involved_object.kind == "PodDisruptionBudget"
                        && e.type_ == "Warning"
                        && e.reason == REASON_UNMANAGED_PODS
                })
                .collect();
            matching.len() == 1 && matching[0].count >= 2
        },
    )
    .await;
    let matching: Vec<Event> = server
        .list::<Event>(Some("p2a"))
        .into_iter()
        .filter(|e| {
            e.involved_object.name == "u-pdb"
                && e.involved_object.kind == "PodDisruptionBudget"
                && e.type_ == "Warning"
                && e.reason == REASON_UNMANAGED_PODS
        })
        .collect();
    assert_eq!(matching.len(), 1, "must deduplicate into one Event object");
    assert!(matching[0].count >= 2, "count={}", matching[0].count);
    assert!(
        matching[0].series.is_none(),
        "legacy v1 Event uses count, not series"
    );
    assert!(
        matching[0].last_timestamp >= matching[0].first_timestamp,
        "first={:?} last={:?}",
        matching[0].first_timestamp,
        matching[0].last_timestamp
    );
    stop(h).await;
}

/// P1-2: DaemonSet created revision name & `controller-revision-hash` label
/// match upstream Go `DeepHashObject` / `fnv32a` (`controller_utils.go:1395`),
/// carrying ONLY `controller-revision-hash` (never StatefulSet's
/// `controller.kubernetes.io/hash`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_2_daemonset_controller_revision_uses_upstream_deep_hash() {
    let clock = manual_clock();
    let server = FakeServer::new();
    make_ns(&server, "p12").await;
    let ds = server.create_now(daemonset("p12", "ds", "v1"));
    let want_hash = rk_controller_manager::template_hash::compute_hash(&ds.spec.template, None);

    let h = start(&server, config_with(&[ControllerName::DaemonSet], &clock)).await;
    eventually(&server, "p12", "ds revision matches upstream hash", || {
        let crs = owned_crs(&server, "p12", &ds.metadata.uid);
        crs.len() == 1
            && crs[0].metadata.name == format!("ds-{want_hash}")
            && crs[0].metadata.label(CONTROLLER_REVISION_HASH_LABEL) == Some(want_hash.as_str())
            && crs[0].metadata.label(CONTROLLER_HASH_LABEL).is_none()
    })
    .await;
    // Also verify pods get the same hash label and NO pod-template-generation.
    eventually(
        &server,
        "p12",
        "ds pod has hash and no template-generation",
        || {
            let ps = pods_of(&server, "p12", "ds");
            !ps.is_empty()
                && ps.iter().all(|p| {
                    p.metadata.label(CONTROLLER_REVISION_HASH_LABEL) == Some(want_hash.as_str())
                        && p.metadata.label(POD_TEMPLATE_GENERATION_LABEL).is_none()
                })
        },
    )
    .await;
    stop(h).await;
}

/// W2-6 P0-2: Two Ready nodes lose heartbeats together; NodeLifecycle MUST
/// collect BOTH health results first, then enter cluster full-disruption mode,
/// so NO zero-toleration pod on the first node is evicted before the
/// disruption decision (`node_lifecycle_controller.go:788`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p0_2_two_ready_nodes_lose_heartbeats_together_no_same_pass_eviction() {
    let clock = manual_clock();
    let t0 = wall(&clock);
    let server = FakeServer::new();
    make_ns(&server, NODE_LEASE_NAMESPACE).await;
    make_ns(&server, "p02two").await;
    for n in server.list::<Node>(None) {
        server.delete_now::<Node>("", &n.metadata.name);
    }
    seed_node_with_ready(&server, "node-a", &[], "True", t0);
    seed_node_with_ready(&server, "node-b", &[], "True", t0);
    server.create_now(pod_on_node("p02two", "zero-a", "node-a", Some(0)));
    server.create_now(pod_on_node("p02two", "zero-b", "node-b", Some(0)));

    let mut cfg = config_with(&[ControllerName::NodeLifecycle], &clock);
    // Single worker makes the per-node vs cluster-wide ordering deterministic.
    cfg.workers = 1;
    cfg.node_lifecycle = NodeLifecycleConfig {
        grace_period: Duration::from_secs(50),
        default_toleration_seconds: None,
        ..NodeLifecycleConfig::default()
    };
    let h = start(&server, cfg).await;

    tokio::time::sleep(Duration::from_millis(100)).await;
    clock.advance(Duration::from_secs(55));

    eventually(
        &server,
        "p02two",
        "both nodes transition to Unknown together",
        || {
            ["node-a", "node-b"].iter().all(|name| {
                server.get::<Node>("", name).is_some_and(|n| {
                    n.status
                        .conditions
                        .iter()
                        .any(|c| c.type_ == "Ready" && c.status == "Unknown")
                        && has_taint(&n, TAINT_UNREACHABLE, NO_SCHEDULE)
                })
            })
        },
    )
    .await;

    clock.advance(NODE_MONITOR_PERIOD * 3);
    tokio::time::sleep(Duration::from_millis(150)).await;

    for name in ["node-a", "node-b"] {
        let n = server.get::<Node>("", name).unwrap();
        assert!(
            !has_taint(&n, TAINT_UNREACHABLE, NO_EXECUTE),
            "{name} must not get NoExecute taint in cluster full disruption: {:?}",
            n.spec.taints
        );
    }
    for pod_name in ["zero-a", "zero-b"] {
        let pod = server
            .get::<Pod>("p02two", pod_name)
            .unwrap_or_else(|| panic!("zero-toleration pod {pod_name} must NOT be evicted"));
        assert!(pod.metadata.deletion_timestamp.is_none());
    }
    stop(h).await;
}

/// W2-6 P0 Lease-cache consistency gate: when the Lease informer is held
/// behind a live read for node `a`, while `b` also expires alongside a healthy
/// peer `c`, the controller-wide consistency gate MUST suspend ALL health
/// decisions (including `b`!) until the Lease informer catches up
/// (`node_lifecycle_controller.go:850,972`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p0_lease_cache_consistency_gate_suspends_all_nodes_until_catchup() {
    let clock = manual_clock();
    let t0 = wall(&clock);
    let server = FakeServer::new();
    make_ns(&server, NODE_LEASE_NAMESPACE).await;
    make_ns(&server, "p0gate").await;
    for n in server.list::<Node>(None) {
        server.delete_now::<Node>("", &n.metadata.name);
    }
    for name in ["a", "b", "c"] {
        seed_node_with_ready(&server, name, &[], "True", t0);
    }
    server.create_now(Lease {
        metadata: ObjectMeta {
            namespace: NODE_LEASE_NAMESPACE.to_owned(),
            name: "a".to_owned(),
            ..ObjectMeta::default()
        },
        spec: LeaseSpec {
            holder_identity: Some("a".to_owned()),
            renew_time: Some(MicroTime::from_unix(t0.unix_seconds(), 0)),
            ..LeaseSpec::default()
        },
        ..Lease::default()
    });
    server.create_now(pod_on_node("p0gate", "pod-b", "b", Some(0)));

    let mut cfg = config_with(&[ControllerName::NodeLifecycle], &clock);
    cfg.node_lifecycle = NodeLifecycleConfig {
        grace_period: Duration::from_secs(50),
        default_toleration_seconds: None,
        ..NodeLifecycleConfig::default()
    };
    let h = start(&server, cfg).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Hold Lease informer behind live mutations on node `a`, keep `c` healthy,
    // and let both `a` and `b` pass grace_period.
    server.hold_watch_events("coordination.k8s.io", "leases");
    server.mutate_lease(NODE_LEASE_NAMESPACE, "a", |l| {
        l.spec.renew_time = Some(MicroTime::from_unix(t0.unix_seconds() + 30, 0));
    });
    // Heartbeat peer `c` so cluster is NOT in full disruption.
    clock.advance(Duration::from_secs(30));
    let t30 = wall(&clock);
    let mut c_node = server.get::<Node>("", "c").unwrap();
    c_node.status.conditions[0].last_heartbeat_time = t30;
    server.update_status_now(c_node);

    clock.advance(Duration::from_secs(30));
    // Wait until live Lease GET on `a` runs and trips the consistency gate.
    eventually(&server, "p0gate", "live lease read on a", || {
        server.gets_of("coordination.k8s.io", "leases", "a") >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Because the Lease informer is behind live read for `a`, `b` MUST stay
    // Ready=True, carry NO NoExecute taint, and keep its zero-toleration pod.
    let b = server.get::<Node>("", "b").unwrap();
    assert!(
        b.status
            .conditions
            .iter()
            .any(|c| c.type_ == "Ready" && c.status == "True"),
        "node b must stay Ready while lease gate is tripped: {:?}",
        b.status.conditions
    );
    assert!(
        !has_taint(&b, TAINT_UNREACHABLE, NO_EXECUTE),
        "node b must not be tainted while lease gate is tripped"
    );
    assert!(
        server.get::<Pod>("p0gate", "pod-b").is_some(),
        "pod on b must survive while lease gate is tripped"
    );

    // Release Lease watch events: informer catches up, `a` is renewed and
    // stays Ready, while silent `b` is now judged Unknown + tainted.
    server.release_watch_events("coordination.k8s.io", "leases");
    let t60 = wall(&clock);
    let mut c_node = server.get::<Node>("", "c").unwrap();
    c_node.status.conditions[0].last_heartbeat_time = t60;
    server.update_status_now(c_node);
    clock.advance(NODE_MONITOR_PERIOD);
    eventually(
        &server,
        "p0gate",
        "node b transitions once cache catches up",
        || {
            server.get::<Node>("", "b").is_some_and(|n| {
                n.status
                    .conditions
                    .iter()
                    .any(|c| c.type_ == "Ready" && c.status == "Unknown")
                    && has_taint(&n, TAINT_UNREACHABLE, NO_EXECUTE)
            })
        },
    )
    .await;
    let a = server.get::<Node>("", "a").unwrap();
    assert!(
        a.status
            .conditions
            .iter()
            .any(|c| c.type_ == "Ready" && c.status == "True"),
        "renewed node a must stay Ready after catch-up"
    );
    stop(h).await;
}

/// W2-6 P0 rate-limiter swap: when a small partially disrupted zone (QPS 0)
/// recovers one node to Normal (QPS 0.1 = 1 token/10s), the replacement bucket
/// MUST start drained so no pending node gets a NoExecute taint during the
/// first 10 seconds (`rate_limited_queue.go:294`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p0_rate_limiter_swap_drains_bucket_after_zero_qps_recovery() {
    let clock = manual_clock();
    let t0 = wall(&clock);
    let server = FakeServer::new();
    make_ns(&server, NODE_LEASE_NAMESPACE).await;
    for n in server.list::<Node>(None) {
        server.delete_now::<Node>("", &n.metadata.name);
    }
    // Small zone z1: 3 unhealthy (Ready=False) + 1 healthy => PartialDisruption (QPS 0).
    for name in ["bad-1", "bad-2", "pending"] {
        seed_node_with_ready(&server, name, &[(LEGACY_ZONE_LABEL, "z1")], "False", t0);
    }
    seed_node_with_ready(&server, "ok-1", &[(LEGACY_ZONE_LABEL, "z1")], "True", t0);

    let mut cfg = config_with(&[ControllerName::NodeLifecycle], &clock);
    cfg.node_lifecycle.eviction_rate = 0.1; // 1 token per 10s
    cfg.node_lifecycle.large_cluster_threshold = 50;
    cfg.node_lifecycle.unhealthy_zone_threshold = 0.55;
    let h = start(&server, cfg).await;

    eventually(&server, "", "zone enters partial disruption", || {
        ["bad-1", "bad-2", "pending"].iter().all(|name| {
            server
                .get::<Node>("", name)
                .is_some_and(|n| has_taint(&n, TAINT_NOT_READY, NO_SCHEDULE))
        })
    })
    .await;
    // Stay at QPS 0 for 20s so any old deadline would have expired if not drained.
    clock.advance(Duration::from_secs(20));
    tokio::time::sleep(Duration::from_millis(120)).await;
    for name in ["bad-1", "bad-2", "pending"] {
        assert!(!has_taint(
            &server.get::<Node>("", name).unwrap(),
            TAINT_NOT_READY,
            NO_EXECUTE
        ));
    }

    // Recover `bad-1`: zone now has 2 Ready + 2 NotReady (50% < 55%) => Normal (0.1 QPS).
    let t20 = wall(&clock);
    let mut recovered = server.get::<Node>("", "bad-1").unwrap();
    recovered.status.conditions[0].status = "True".to_owned();
    recovered.status.conditions[0].last_heartbeat_time = t20;
    server.update_status_now(recovered);
    let mut ok1 = server.get::<Node>("", "ok-1").unwrap();
    ok1.status.conditions[0].last_heartbeat_time = t20;
    server.update_status_now(ok1);

    // Wait for `bad-1`'s NoSchedule taint to clear (proving recovery pass ran).
    eventually(&server, "", "bad-1 recovered", || {
        server
            .get::<Node>("", "bad-1")
            .is_some_and(|n| !has_taint(&n, TAINT_NOT_READY, NO_SCHEDULE))
    })
    .await;
    // Advance 8s (< 10s interval): drained bucket MUST NOT issue a token yet!
    clock.advance(Duration::from_secs(8));
    tokio::time::sleep(Duration::from_millis(150)).await;
    for name in ["bad-2", "pending"] {
        let n = server.get::<Node>("", name).unwrap();
        assert!(
            !has_taint(&n, TAINT_NOT_READY, NO_EXECUTE),
            "{name} tainted early during first 10s after 0->0.1 QPS swap: {:?}",
            n.spec.taints
        );
    }

    // Advance past 10s: 1 token refills and taints one of the two remaining bad nodes.
    clock.advance(Duration::from_secs(3));
    eventually(&server, "", "token refills after 10s", || {
        ["bad-2", "pending"].iter().any(|name| {
            server
                .get::<Node>("", name)
                .is_some_and(|n| has_taint(&n, TAINT_NOT_READY, NO_EXECUTE))
        })
    })
    .await;
    stop(h).await;
}

/// W2-6 P1: a legacy DaemonSet pod carrying matching `pod-template-generation`
/// and NO `controller-revision-hash` counts as updated (`daemonset_util.go:165`)
/// and is NOT replaced during RollingUpdate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_daemonset_legacy_pod_generation_label_without_hash_not_replaced() {
    let clock = manual_clock();
    let server = FakeServer::new();
    make_ns(&server, "dsleg").await;
    let mut ds = daemonset("dsleg", "ds-leg", "v1");
    ds.metadata.annotations = Some(labels(&[(DEPRECATED_TEMPLATE_GENERATION_ANNOTATION, "1")]));
    let ds = server.create_now(ds);

    let h = start(&server, config_with(&[ControllerName::DaemonSet], &clock)).await;
    eventually(&server, "dsleg", "ds-leg healthy", || {
        ds_status_is(&server, "dsleg", "ds-leg", (1, 1, 1, 1, 1, 0, 0))
    })
    .await;

    let orig_pod = pods_of(&server, "dsleg", "ds-leg")[0].clone();
    assert_eq!(
        orig_pod.metadata.label(POD_TEMPLATE_GENERATION_LABEL),
        Some("1")
    );
    // Strip `controller-revision-hash`, leaving only `pod-template-generation: "1"`.
    update_retry::<Pod, _>(&server, "dsleg", &orig_pod.metadata.name, |p| {
        if let Some(l) = p.metadata.labels.as_mut() {
            l.remove(CONTROLLER_REVISION_HASH_LABEL);
        }
    });

    // Advance time & ensure the legacy pod is STILL counted as updated and NOT replaced!
    tokio::time::sleep(Duration::from_millis(300)).await;
    let pods_after = pods_of(&server, "dsleg", "ds-leg");
    assert_eq!(pods_after.len(), 1);
    assert_eq!(
        pods_after[0].metadata.uid, orig_pod.metadata.uid,
        "legacy pod with matching pod-template-generation must NOT be replaced"
    );
    assert!(ds_status_is(
        &server,
        "dsleg",
        "ds-leg",
        (1, 1, 1, 1, 1, 0, 0)
    ));
    assert_eq!(owned_crs(&server, "dsleg", &ds.metadata.uid).len(), 1);
    stop(h).await;
}

/// W2-6 P1 + P2-a + P2: Disruption emits `Normal/NoPods`,
/// `Warning/CalculateExpectedPodCountFailed`, Go `%v` `&LabelSelector{...}` in
/// `UnmanagedPods`, and `<object>.<hex UnixNano>` event names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_p2_pdb_events_no_pods_calc_failed_and_go_selector_format() {
    let clock = manual_clock();
    let server = FakeServer::new();
    make_ns(&server, "pdbev").await;

    // 1. PDB selecting 0 pods => `Normal/NoPods "No matching pods found"`.
    server.create_now(pdb(
        "pdbev",
        "empty-pdb",
        "nobody",
        Some(IntOrString::from(1)),
        None,
    ));

    // 2. PDB selecting a pod whose owner controller does not exist =>
    //    `Warning/CalculateExpectedPodCountFailed`.
    server.create_now(pdb(
        "pdbev",
        "broken-pdb",
        "broken",
        None,
        Some(IntOrString::from("50%")),
    ));
    let mut orphan_ref_pod = Pod {
        metadata: ObjectMeta {
            namespace: "pdbev".to_owned(),
            name: "broken-pod".to_owned(),
            labels: Some(labels(&[("app", "broken")])),
            owner_references: vec![OwnerReference {
                api_version: "apps/v1".to_owned(),
                kind: "ReplicaSet".to_owned(),
                name: "missing-rs".to_owned(),
                uid: "missing-uid".to_owned(),
                controller: Some(true),
                block_owner_deletion: Some(true),
            }],
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    orphan_ref_pod.status.phase = "Running".to_owned();
    server.create_now(orphan_ref_pod);

    // 3. PDB selecting unmanaged pod => `Warning/UnmanagedPods` with Go `%v`
    //    `&LabelSelector{...}` message and `<object>.<hex UnixNano>` name.
    server.create_now(pdb(
        "pdbev",
        "unm-pdb",
        "unm",
        Some(IntOrString::from("50%")),
        None,
    ));
    let mut unm_pod = Pod {
        metadata: ObjectMeta {
            namespace: "pdbev".to_owned(),
            name: "unm-pod".to_owned(),
            labels: Some(labels(&[("app", "unm")])),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    unm_pod.status.phase = "Running".to_owned();
    server.create_now(unm_pod);

    let h = start(&server, config_with(&[ControllerName::Disruption], &clock)).await;

    eventually(&server, "pdbev", "all three PDB events emitted", || {
        let evs = server.list::<Event>(Some("pdbev"));
        let has_no_pods = evs.iter().any(|e| {
            e.involved_object.name == "empty-pdb"
                && e.type_ == "Normal"
                && e.reason == REASON_NO_PODS
                && e.message == "No matching pods found"
        });
        let has_calc_err = evs.iter().any(|e| {
            e.involved_object.name == "broken-pdb"
                && e.type_ == "Warning"
                && e.reason == REASON_CALCULATE_EXPECTED_POD_COUNT_FAILED
                && e.message
                    .starts_with("Failed to calculate the number of expected pods:")
        });
        let has_unm = evs.iter().any(|e| {
            e.involved_object.name == "unm-pdb"
                && e.type_ == "Warning"
                && e.reason == REASON_UNMANAGED_PODS
        });
        has_no_pods && has_calc_err && has_unm
    })
    .await;

    let evs = server.list::<Event>(Some("pdbev"));
    let unm_ev = evs
        .iter()
        .find(|e| e.involved_object.name == "unm-pdb" && e.reason == REASON_UNMANAGED_PODS)
        .unwrap();
    assert!(
        unm_ev.message.contains(
            "(selector: &LabelSelector{MatchLabels:map[string]string{app: unm,},MatchExpressions:[]LabelSelectorRequirement{},})"
        ),
        "UnmanagedPods selector must match Go %v format: {}",
        unm_ev.message
    );
    let suffix = unm_ev
        .metadata
        .name
        .strip_prefix("unm-pdb.")
        .expect("Event name must be <object>.<hex UnixNano>");
    assert!(
        !suffix.is_empty()
            && suffix
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "Event suffix must be hex UnixNano: {}",
        unm_ev.metadata.name
    );
    stop(h).await;
}

/// W2-6 P1: `EventSourceObjectSpamFilter` wired ahead of `EventCorrelator` in
/// `run_event_recorder` caps identical PDB warnings at burst 25 within 5
/// minutes (`events_cache.go:43,514`) and refills 1 token after 300s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_event_spam_filter_caps_pdb_warnings_at_25_then_refills_after_300s() {
    let clock = manual_clock();
    let server = FakeServer::new();
    make_ns(&server, "spam").await;

    server.create_now(pdb(
        "spam",
        "s-pdb",
        "s-app",
        Some(IntOrString::from("50%")),
        None,
    ));
    let mut pod = Pod {
        metadata: ObjectMeta {
            namespace: "spam".to_owned(),
            name: "s-pod".to_owned(),
            labels: Some(labels(&[("app", "s-app")])),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    pod.status.phase = "Running".to_owned();
    server.create_now(pod);

    let h = start(&server, config_with(&[ControllerName::Disruption], &clock)).await;

    let count_of = || -> i32 {
        server
            .list::<Event>(Some("spam"))
            .into_iter()
            .find(|e| e.involved_object.name == "s-pdb" && e.reason == REASON_UNMANAGED_PODS)
            .map_or(0, |e| e.count)
    };
    eventually(&server, "spam", "initial warning recorded", || {
        count_of() >= 1
    })
    .await;

    // Advance within the same 5-minute window until burst 25 is exhausted.
    let mut tick = 0u32;
    while count_of() < 25 {
        tick += 1;
        let prev = count_of();
        update_retry::<PodDisruptionBudget, _>(&server, "spam", "s-pdb", |p| {
            p.metadata
                .annotations
                .get_or_insert_with(BTreeMap::new)
                .insert("tick".to_owned(), tick.to_string());
        });
        eventually(&server, "spam", "event count advances", || {
            count_of() > prev
        })
        .await;
    }
    assert_eq!(count_of(), 25, "burst must stop at 25");

    // Emit one more warning (observation #26) within the same 5-minute window:
    // suppressed by the spam filter (server count stays 25) while still
    // counted by EventCorrelator (`events_cache.go:514-518`).
    update_retry::<PodDisruptionBudget, _>(&server, "spam", "s-pdb", |p| {
        p.metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert("tick".to_owned(), "suppressed-26".to_owned());
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        count_of(),
        25,
        "26th event within 5m must be suppressed at burst 25"
    );

    // Advance 300s: 1 token refills and warning #27 advances server count to
    // 27 (counting the suppressed 26th observation, matching client-go
    // `events_cache.go:514-518`).
    clock.advance(Duration::from_secs(300));
    update_retry::<PodDisruptionBudget, _>(&server, "spam", "s-pdb", |p| {
        p.metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert("tick".to_owned(), "after-300s".to_owned());
    });
    eventually(
        &server,
        "spam",
        "count advances to 27 after 300s refill",
        || count_of() == 27,
    )
    .await;
    stop(h).await;
}

/// W2-6 R5 P1 (rules 3,6): A live Lease GET returning 404 while the old Lease
/// is still cached must be accepted (`node_lifecycle_controller.go:987`) and
/// must NOT trip a `WaitDeleted` consistency gate (otherwise delete +
/// same-name recreate wedges the gate forever and leaves peer node `b`
/// `Ready=True` indefinitely).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_p1_live_lease_404_while_cached_accepted_without_wedging_gate() {
    let clock = manual_clock();
    let t0 = wall(&clock);
    let server = FakeServer::new();
    make_ns(&server, NODE_LEASE_NAMESPACE).await;
    make_ns(&server, "r5lease404").await;
    for n in server.list::<Node>(None) {
        server.delete_now::<Node>("", &n.metadata.name);
    }
    seed_node_with_ready(&server, "a", &[], "True", t0);
    seed_node_with_ready(&server, "b", &[], "True", t0);
    seed_node_with_ready(&server, "c", &[], "True", t0);
    server.create_now(Lease {
        metadata: ObjectMeta {
            namespace: NODE_LEASE_NAMESPACE.to_owned(),
            name: "a".to_owned(),
            ..ObjectMeta::default()
        },
        spec: LeaseSpec {
            holder_identity: Some("a".to_owned()),
            renew_time: Some(MicroTime::from_unix(t0.unix_seconds(), 0)),
            ..LeaseSpec::default()
        },
        ..Lease::default()
    });

    let mut cfg = config_with(&[ControllerName::NodeLifecycle], &clock);
    cfg.node_lifecycle = NodeLifecycleConfig {
        grace_period: Duration::from_secs(50),
        default_toleration_seconds: None,
        ..NodeLifecycleConfig::default()
    };
    let h = start(&server, cfg).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Hold Lease informer watch events so the cache still holds `a`'s old Lease,
    // while deleting `a`'s Lease on the server so live GET returns 404.
    server.hold_watch_events("coordination.k8s.io", "leases");
    server.delete_now::<Lease>(NODE_LEASE_NAMESPACE, "a");

    // Keep `c` healthy so the cluster is not in full disruption.
    clock.advance(Duration::from_secs(30));
    let t30 = wall(&clock);
    let mut c_node = server.get::<Node>("", "c").unwrap();
    c_node.status.conditions[0].last_heartbeat_time = t30;
    server.update_status_now(c_node);

    // Advance past grace period: live Lease GET on `a` sees 404 while cached,
    // which upstream accepts (`node_lifecycle_controller.go:987`) without
    // tripping the gate. Both `a` and `b` MUST transition to Ready=Unknown.
    clock.advance(Duration::from_secs(30));
    eventually(
        &server,
        "r5lease404",
        "both a and b become Unknown when live Lease GET returns 404",
        || {
            ["a", "b"].iter().all(|name| {
                server.get::<Node>("", name).is_some_and(|n| {
                    n.status
                        .conditions
                        .iter()
                        .any(|c| c.type_ == "Ready" && c.status == "Unknown")
                })
            })
        },
    )
    .await;
    server.release_watch_events("coordination.k8s.io", "leases");
    stop(h).await;
}

/// W2-6 R5 P1 (rule 3): When the Lease consistency gate is tripped (suspending
/// `monitorNodeHealth`), taint-based eviction of pods on nodes carrying user
/// `NoExecute` taints MUST STILL proceed independently
/// (`pkg/controller/tainteviction/taint_eviction.go:463`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_p1_lease_consistency_gate_does_not_block_user_no_execute_eviction() {
    let clock = manual_clock();
    let t0 = wall(&clock);
    let server = FakeServer::new();
    make_ns(&server, NODE_LEASE_NAMESPACE).await;
    make_ns(&server, "r5evict").await;
    for n in server.list::<Node>(None) {
        server.delete_now::<Node>("", &n.metadata.name);
    }
    seed_node_with_ready(&server, "a", &[], "True", t0);
    seed_node_with_ready(&server, "b", &[], "True", t0);
    server.create_now(Lease {
        metadata: ObjectMeta {
            namespace: NODE_LEASE_NAMESPACE.to_owned(),
            name: "a".to_owned(),
            ..ObjectMeta::default()
        },
        spec: LeaseSpec {
            holder_identity: Some("a".to_owned()),
            renew_time: Some(MicroTime::from_unix(t0.unix_seconds(), 0)),
            ..LeaseSpec::default()
        },
        ..Lease::default()
    });
    server.create_now(pod_on_node("r5evict", "victim", "b", None));

    let mut cfg = config_with(&[ControllerName::NodeLifecycle], &clock);
    cfg.node_lifecycle = NodeLifecycleConfig {
        grace_period: Duration::from_secs(50),
        default_toleration_seconds: None,
        ..NodeLifecycleConfig::default()
    };
    let h = start(&server, cfg).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Hold Lease watch events and mutate `a`'s Lease on the server so the
    // controller-wide Lease consistency gate trips and stays tripped.
    server.hold_watch_events("coordination.k8s.io", "leases");
    server.mutate_lease(NODE_LEASE_NAMESPACE, "a", |l| {
        l.spec.renew_time = Some(MicroTime::from_unix(t0.unix_seconds() + 30, 0));
    });
    clock.advance(Duration::from_secs(55));
    eventually(&server, "r5evict", "lease gate tripped on a", || {
        server.gets_of("coordination.k8s.io", "leases", "a") >= 1
    })
    .await;

    // Apply a user `NoExecute` taint to node `b` while the gate is STILL tripped.
    update_retry::<Node, _>(&server, "", "b", |n| {
        n.spec.taints.push(Taint {
            key: "maintenance".to_owned(),
            value: "true".to_owned(),
            effect: NO_EXECUTE.to_owned(),
            time_added: None,
        });
    });

    // `victim` on `b` does not tolerate `maintenance=true:NoExecute` and MUST
    // be evicted even though the Lease consistency gate is active.
    eventually(
        &server,
        "r5evict",
        "victim evicted despite active lease consistency gate",
        || server.get::<Pod>("r5evict", "victim").is_none(),
    )
    .await;
    // Meanwhile `b` was NOT marked Unknown because the gate stayed tripped.
    let b = server.get::<Node>("", "b").unwrap();
    assert!(
        b.status
            .conditions
            .iter()
            .any(|c| c.type_ == "Ready" && c.status == "True"),
        "b health must remain gated while lease informer is held: {:?}",
        b.status.conditions
    );
    server.release_watch_events("coordination.k8s.io", "leases");
    stop(h).await;
}

/// W2-6 R5 P1 (rule 3): A persistent status update failure on node `a` MUST
/// skip only node `a` and continue evaluating subsequent nodes (`b`) in the
/// sorted cluster health pass (`node_lifecycle_controller.go:740-743`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_p1_node_status_update_error_skips_only_failing_node() {
    let clock = manual_clock();
    let t0 = wall(&clock);
    let server = FakeServer::new();
    make_ns(&server, NODE_LEASE_NAMESPACE).await;
    make_ns(&server, "r5err").await;
    for n in server.list::<Node>(None) {
        server.delete_now::<Node>("", &n.metadata.name);
    }
    seed_node_with_ready(&server, "a", &[], "True", t0);
    seed_node_with_ready(&server, "b", &[], "True", t0);
    seed_node_with_ready(&server, "c", &[], "True", t0);

    // Persistently reject status updates on node `a` (sorted first).
    server.fail_update_of("", "nodes", "a", true);

    let mut cfg = config_with(&[ControllerName::NodeLifecycle], &clock);
    cfg.node_lifecycle = NodeLifecycleConfig {
        grace_period: Duration::from_secs(50),
        default_toleration_seconds: None,
        ..NodeLifecycleConfig::default()
    };
    let h = start(&server, cfg).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Keep `c` healthy, let `a` and `b` expire.
    clock.advance(Duration::from_secs(30));
    let t30 = wall(&clock);
    let mut c_node = server.get::<Node>("", "c").unwrap();
    c_node.status.conditions[0].last_heartbeat_time = t30;
    server.update_status_now(c_node);

    clock.advance(Duration::from_secs(30));
    eventually(
        &server,
        "r5err",
        "node b transitions to Unknown even while nodes/a/status is denied",
        || {
            server.get::<Node>("", "b").is_some_and(|n| {
                n.status
                    .conditions
                    .iter()
                    .any(|c| c.type_ == "Ready" && c.status == "Unknown")
            })
        },
    )
    .await;
    let a = server.get::<Node>("", "a").unwrap();
    assert!(
        a.status
            .conditions
            .iter()
            .any(|c| c.type_ == "Ready" && c.status == "True"),
        "failing node a stays Ready=True"
    );
    stop(h).await;
}

/// W2-6 R5 P1 (rule 3): A zone that remains in `PartialDisruption` when a
/// healthy node joins (crossing `large_cluster_threshold` 50 -> 51) MUST NOT
/// swap its rate limiter (`node_lifecycle_controller.go:1129-1135`) and MUST
/// keep 0 QPS (no `NoExecute` taints even after >100s).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_p1_stable_partial_disruption_zone_keeps_zero_qps_on_size_growth() {
    let clock = manual_clock();
    let t0 = wall(&clock);
    let server = FakeServer::new();
    make_ns(&server, NODE_LEASE_NAMESPACE).await;
    make_ns(&server, "r5zone").await;
    for n in server.list::<Node>(None) {
        server.delete_now::<Node>("", &n.metadata.name);
    }
    // 50 nodes in zone `z1`: 20 Ready + 30 NotReady => 60% > 55% =>
    // PartialDisruption with size 50 <= large_cluster_threshold (50) => 0 QPS.
    for i in 0..20 {
        seed_node_with_ready(
            &server,
            &format!("z1-r-{i:02}"),
            &[(ZONE, "z1")],
            "True",
            t0,
        );
    }
    for i in 0..30 {
        seed_node_with_ready(
            &server,
            &format!("z1-u-{i:02}"),
            &[(ZONE, "z1")],
            "False",
            t0,
        );
    }

    let mut cfg = config_with(&[ControllerName::NodeLifecycle], &clock);
    cfg.node_lifecycle = NodeLifecycleConfig {
        grace_period: Duration::from_secs(600),
        eviction_rate: 0.1,
        secondary_eviction_rate: 0.01,
        large_cluster_threshold: 50,
        unhealthy_zone_threshold: 0.55,
        default_toleration_seconds: None,
        ..NodeLifecycleConfig::default()
    };
    let h = start(&server, cfg).await;

    // Wait for the initial cluster monitor pass to observe `z1` in
    // PartialDisruption (0 QPS) by checking NoSchedule taints on unhealthy nodes.
    eventually(&server, "r5zone", "initial pass observed z1", || {
        server
            .get::<Node>("", "z1-u-00")
            .is_some_and(|n| has_taint(&n, TAINT_NOT_READY, NO_SCHEDULE))
    })
    .await;

    // Add 1 healthy node so z1 now has 51 nodes (21 Ready, 30 NotReady = 58.8%
    // > 55%): STILL PartialDisruption, so zone state did NOT change.
    seed_node_with_ready(&server, "z1-r-20", &[(ZONE, "z1")], "True", t0);
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Advance 120s (> 1 / secondary_eviction_rate = 100s) in monitor steps.
    for _ in 0..12 {
        clock.advance(Duration::from_secs(10));
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let no_exec_count = (0..30)
        .filter(|i| {
            server
                .get::<Node>("", &format!("z1-u-{i:02}"))
                .is_some_and(|n| has_taint(&n, TAINT_NOT_READY, NO_EXECUTE))
        })
        .count();
    assert_eq!(
        no_exec_count, 0,
        "stable PartialDisruption zone must keep 0 QPS when size grows 50 -> 51"
    );
    stop(h).await;
}

/// W2-6 R7 P1 #2 (rule 3): A failed taint write (403 Forbidden) on node `a`
/// MUST NOT abort the sorted Phase 3 pass before node `b`'s user `NoExecute`
/// taint triggers pod eviction (`tainteviction/taint_eviction.go:463`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p1_failed_taint_write_on_one_node_does_not_block_other_nodes_eviction() {
    let clock = manual_clock();
    let t0 = wall(&clock);
    let server = FakeServer::new();
    make_ns(&server, NODE_LEASE_NAMESPACE).await;
    make_ns(&server, "r7err").await;
    for n in server.list::<Node>(None) {
        server.delete_now::<Node>("", &n.metadata.name);
    }

    // Node `a` (sorts first) is NotReady so Phase 3 attempts a taint write on `a`,
    // which is injected to fail with 403 Forbidden.
    seed_node_with_ready(&server, "a", &[(ZONE, "z1")], "False", t0);
    // Node `b` (sorts after `a`) is Ready and carries a user NoExecute taint.
    seed_node_with_ready(&server, "b", &[(ZONE, "z1")], "True", t0);
    update_retry::<Node, _>(&server, "", "b", |n| {
        n.spec.taints.push(Taint {
            key: "example.com/drain".to_owned(),
            value: "now".to_owned(),
            effect: NO_EXECUTE.to_owned(),
            time_added: Some(t0),
        });
    });
    server.create_now(pod_on_node("r7err", "victim-b", "b", None));
    server.fail_update_of("", "nodes", "a", true);

    let mut cfg = config_with(&[ControllerName::NodeLifecycle], &clock);
    cfg.node_lifecycle = NodeLifecycleConfig {
        grace_period: Duration::from_secs(600),
        default_toleration_seconds: None,
        ..NodeLifecycleConfig::default()
    };
    let h = start(&server, cfg).await;

    eventually(
        &server,
        "r7err",
        "victim-b evicted despite 403 taint write on node a",
        || server.get::<Pod>("r7err", "victim-b").is_none(),
    )
    .await;
    stop(h).await;
}

/// W2-6 R7 P1 #3 (rule 3): When the cluster enters full disruption mode
/// (`all_full`), managed `NoExecute` taints MUST be removed from EVERY node —
/// including a short-circuited node `b` whose `nodes/b/status` PUT returned
/// 403 as the last healthy node `a` goes NotReady
/// (`node_lifecycle_controller.go:1092`). The pod on `b` must NOT be evicted
/// at toleration expiry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p1_full_disruption_removes_managed_taints_from_short_circuited_node() {
    let clock = manual_clock();
    let t0 = wall(&clock);
    let server = FakeServer::new();
    make_ns(&server, NODE_LEASE_NAMESPACE).await;
    make_ns(&server, "r7full").await;
    for n in server.list::<Node>(None) {
        server.delete_now::<Node>("", &n.metadata.name);
    }

    // Node `a` is the sole healthy node; node `b` is NotReady with a pod that
    // tolerates `not-ready:NoExecute` for 30s.
    seed_node_with_ready(&server, "a", &[(ZONE, "z1")], "True", t0);
    seed_node_with_ready(&server, "b", &[(ZONE, "z1")], "False", t0);
    server.create_now(pod_on_node("r7full", "pod-b", "b", Some(30)));

    let mut cfg = config_with(&[ControllerName::NodeLifecycle], &clock);
    cfg.node_lifecycle = NodeLifecycleConfig {
        grace_period: Duration::from_secs(20),
        eviction_rate: 10.0,
        default_toleration_seconds: None,
        ..NodeLifecycleConfig::default()
    };
    let h = start(&server, cfg).await;

    // Wait for `b` to receive `node.kubernetes.io/not-ready:NoExecute` while `a` is Ready.
    eventually(&server, "r7full", "b receives not-ready:NoExecute", || {
        server
            .get::<Node>("", "b")
            .is_some_and(|n| has_taint(&n, TAINT_NOT_READY, NO_EXECUTE))
    })
    .await;

    // Fail ONLY `nodes/b/status` PUT with 403 (leaving main spec/taint PUTs allowed),
    // then advance past grace_period (21s < 30s toleration) so `a` transitions to
    // Unknown while `b` short-circuits on status PUT 403.
    server.fail_status_update_of("", "nodes", "b", true);
    clock.advance(Duration::from_secs(21));

    // Full disruption must strip `not-ready:NoExecute` from `b` too.
    eventually(
        &server,
        "r7full",
        "full disruption removes not-ready:NoExecute from short-circuited node b",
        || {
            server.get::<Node>("", "a").is_some_and(|n| {
                n.status
                    .conditions
                    .iter()
                    .any(|c| c.type_ == "Ready" && c.status == "Unknown")
            }) && server
                .get::<Node>("", "b")
                .is_some_and(|n| !has_taint(&n, TAINT_NOT_READY, NO_EXECUTE))
        },
    )
    .await;

    // Advance well past the 30s toleration expiry: `pod-b` MUST survive.
    for _ in 0..4 {
        clock.advance(Duration::from_secs(10));
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        server
            .get::<Pod>("r7full", "pod-b")
            .is_some_and(|p| p.metadata.deletion_timestamp.is_none()),
        "pod-b must NOT be evicted at toleration expiry after full disruption"
    );
    stop(h).await;
}

/// W2-6 R7 P1 #4 (rule 3): A terminating Node (carrying `deletionTimestamp`
/// because a finalizer keeps it in the lister) MUST still have its user
/// `NoExecute` taints enforced for pod eviction
/// (`tainteviction/taint_eviction.go:533`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_p1_terminating_node_still_evicts_pods_for_user_no_execute_taint() {
    let clock = manual_clock();
    let t0 = wall(&clock);
    let server = FakeServer::new();
    make_ns(&server, NODE_LEASE_NAMESPACE).await;
    make_ns(&server, "r7term").await;
    for n in server.list::<Node>(None) {
        server.delete_now::<Node>("", &n.metadata.name);
    }

    // Create node `term-n` held alive by a finalizer, carrying a user NoExecute taint.
    let mut n = node("term-n", &[(ZONE, "z1")]);
    n.metadata.finalizers = vec!["example.com/hold-node".to_owned()];
    n.spec.taints.push(Taint {
        key: "example.com/evict".to_owned(),
        value: "true".to_owned(),
        effect: NO_EXECUTE.to_owned(),
        time_added: Some(t0),
    });
    let mut created = server.create_now(n);
    created.status.conditions = vec![NodeCondition {
        type_: "Ready".to_owned(),
        status: "True".to_owned(),
        last_heartbeat_time: t0,
        last_transition_time: t0,
        ..NodeCondition::default()
    }];
    server.update_status_now(created);

    // Delete the node so `deletionTimestamp` is set while the finalizer keeps it present.
    server.delete_now::<Node>("", "term-n");
    let term = server
        .get::<Node>("", "term-n")
        .expect("finalizer holds node");
    assert!(
        term.metadata.deletion_timestamp.is_some(),
        "node must have deletionTimestamp set"
    );

    server.create_now(pod_on_node("r7term", "term-victim", "term-n", None));

    let mut cfg = config_with(&[ControllerName::NodeLifecycle], &clock);
    cfg.node_lifecycle = NodeLifecycleConfig {
        grace_period: Duration::from_secs(600),
        default_toleration_seconds: None,
        ..NodeLifecycleConfig::default()
    };
    let h = start(&server, cfg).await;

    eventually(
        &server,
        "r7term",
        "pod on terminating Node evicted by user NoExecute taint",
        || server.get::<Pod>("r7term", "term-victim").is_none(),
    )
    .await;
    stop(h).await;
}

/// W2-6 R8 P1 #1 (rule 3): When a terminating Node `b` (held by a finalizer)
/// is NotReady and tainted with `node.kubernetes.io/not-ready:NoExecute` and
/// the last healthy Node `a` goes down, full disruption MUST remove the
/// managed `NoExecute` taint from `b` too (`node_lifecycle_controller.go:1092`),
/// so `b`'s pod survives past toleration expiry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_p1_full_disruption_cleans_managed_taints_on_terminating_node() {
    let clock = manual_clock();
    let t0 = wall(&clock);
    let server = FakeServer::new();
    make_ns(&server, NODE_LEASE_NAMESPACE).await;
    make_ns(&server, "r8full").await;
    for n in server.list::<Node>(None) {
        server.delete_now::<Node>("", &n.metadata.name);
    }

    seed_node_with_ready(&server, "a", &[(ZONE, "z1")], "True", t0);
    let mut b_init = node("b", &[(ZONE, "z1")]);
    b_init.metadata.finalizers = vec!["example.com/hold-b".to_owned()];
    let mut b_created = server.create_now(b_init);
    b_created.status.conditions = vec![NodeCondition {
        type_: "Ready".to_owned(),
        status: "False".to_owned(),
        last_heartbeat_time: t0,
        last_transition_time: t0,
        ..NodeCondition::default()
    }];
    server.update_status_now(b_created);
    server.create_now(pod_on_node("r8full", "pod-b", "b", Some(30)));

    let mut cfg = config_with(&[ControllerName::NodeLifecycle], &clock);
    cfg.node_lifecycle = NodeLifecycleConfig {
        grace_period: Duration::from_secs(20),
        eviction_rate: 10.0,
        default_toleration_seconds: None,
        ..NodeLifecycleConfig::default()
    };
    let h = start(&server, cfg).await;

    eventually(&server, "r8full", "b receives not-ready:NoExecute", || {
        server
            .get::<Node>("", "b")
            .is_some_and(|n| has_taint(&n, TAINT_NOT_READY, NO_EXECUTE))
    })
    .await;

    // Delete `b` so it is terminating (still held in the lister by its finalizer).
    server.delete_now::<Node>("", "b");
    assert!(
        server
            .get::<Node>("", "b")
            .is_some_and(|n| n.metadata.deletion_timestamp.is_some())
    );

    // Advance past grace_period (21s < 30s toleration) so last healthy node `a`
    // transitions to Unknown -> full disruption must remove `not-ready:NoExecute`
    // from terminating node `b` as well.
    clock.advance(Duration::from_secs(21));
    eventually(
        &server,
        "r8full",
        "full disruption removes not-ready:NoExecute from terminating node b",
        || {
            server.get::<Node>("", "a").is_some_and(|n| {
                n.status
                    .conditions
                    .iter()
                    .any(|c| c.type_ == "Ready" && c.status == "Unknown")
            }) && server
                .get::<Node>("", "b")
                .is_some_and(|n| !has_taint(&n, TAINT_NOT_READY, NO_EXECUTE))
        },
    )
    .await;

    // Advance well past 30s toleration expiry: `pod-b` MUST survive.
    for _ in 0..4 {
        clock.advance(Duration::from_secs(10));
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        server
            .get::<Pod>("r8full", "pod-b")
            .is_some_and(|p| p.metadata.deletion_timestamp.is_none()),
        "pod-b on terminating node b must survive past toleration expiry under full disruption"
    );
    stop(h).await;
}

/// W2-6 R8 P1 #2 (rule 3): When the sole Ready Node `a` is held in the lister
/// by a finalizer and still heartbeating after `DELETE nodes/a`, `a` MUST
/// still count as Ready for zone disruption (`node_lifecycle_controller.go:745,835`):
/// there is NO full disruption and NotReady Node `b` keeps its
/// `node.kubernetes.io/not-ready:NoExecute` taint.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_p1_terminating_ready_node_still_counts_for_disruption() {
    let clock = manual_clock();
    let t0 = wall(&clock);
    let server = FakeServer::new();
    make_ns(&server, NODE_LEASE_NAMESPACE).await;
    make_ns(&server, "r8count").await;
    for n in server.list::<Node>(None) {
        server.delete_now::<Node>("", &n.metadata.name);
    }

    let mut a_init = node("a", &[(ZONE, "z1")]);
    a_init.metadata.finalizers = vec!["example.com/hold-a".to_owned()];
    let mut a_created = server.create_now(a_init);
    a_created.status.conditions = vec![NodeCondition {
        type_: "Ready".to_owned(),
        status: "True".to_owned(),
        last_heartbeat_time: t0,
        last_transition_time: t0,
        ..NodeCondition::default()
    }];
    server.update_status_now(a_created);
    server.create_now(Lease {
        metadata: ObjectMeta {
            name: "a".to_owned(),
            namespace: NODE_LEASE_NAMESPACE.to_owned(),
            ..ObjectMeta::default()
        },
        spec: LeaseSpec {
            holder_identity: Some("a".to_owned()),
            renew_time: Some(MicroTime::from_unix(t0.unix_seconds(), 0)),
            ..LeaseSpec::default()
        },
        ..Lease::default()
    });
    seed_node_with_ready(&server, "b", &[(ZONE, "z1")], "False", t0);

    let mut cfg = config_with(&[ControllerName::NodeLifecycle], &clock);
    cfg.node_lifecycle = NodeLifecycleConfig {
        grace_period: Duration::from_secs(600),
        eviction_rate: 10.0,
        default_toleration_seconds: None,
        ..NodeLifecycleConfig::default()
    };
    let h = start(&server, cfg).await;

    eventually(&server, "r8count", "b receives not-ready:NoExecute", || {
        server
            .get::<Node>("", "b")
            .is_some_and(|n| has_taint(&n, TAINT_NOT_READY, NO_EXECUTE))
    })
    .await;

    // DELETE nodes/a while finalizer holds it and kubelet keeps renewing its Lease.
    server.delete_now::<Node>("", "a");
    assert!(
        server
            .get::<Node>("", "a")
            .is_some_and(|n| n.metadata.deletion_timestamp.is_some())
    );
    for _ in 0..4 {
        clock.advance(Duration::from_secs(5));
        let now_t = wall(&clock);
        update_retry::<Lease, _>(&server, NODE_LEASE_NAMESPACE, "a", |l| {
            l.spec.renew_time = Some(MicroTime::from_unix(now_t.unix_seconds(), 0));
        });
        tokio::time::sleep(Duration::from_millis(60)).await;
    }

    assert!(
        server
            .get::<Node>("", "b")
            .is_some_and(|n| has_taint(&n, TAINT_NOT_READY, NO_EXECUTE)),
        "terminating Ready node a must still count as Ready; b must keep not-ready:NoExecute"
    );
    stop(h).await;
}
