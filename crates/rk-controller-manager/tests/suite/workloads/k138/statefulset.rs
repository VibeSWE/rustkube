//! v1.38 StatefulSet: the `Recreate` update strategy, partition-scoped
//! `maxUnavailable`, and scale-down before creation in `Parallel` mode.

use std::sync::atomic::Ordering;

use rk_api_apps::{RollingUpdateStatefulSetStrategy, StatefulSet, StatefulSetCondition};
use rk_api_core::{PersistentVolumeClaim, Pod};
use rk_api_meta::IntOrString;
use rk_controller_manager::ControllerName;
use rk_controller_manager::workloads::statefulset::{
    PROGRESSING, RECREATE, RECREATE_COMPLETED, RECREATE_IN_PROGRESS,
};

use super::super::{
    SHORT, claim_template, image, mark_all_ready, names, pods_of, set_of, set_pod_not_ready,
    statefulset, sts_status, terminate, update_retry,
};
use crate::fake::{CreateFault, FakeServer};
use crate::{base_config, consistently, eventually, make_ns, meta, start, stop};

const HOLD: &str = "example.com/hold";

fn recreate_set(ns: &str, name: &str, replicas: i32, policy: &str) -> StatefulSet {
    let mut s = statefulset(ns, name, replicas, "v1");
    RECREATE.clone_into(&mut s.spec.update_strategy.type_);
    policy.clone_into(&mut s.spec.pod_management_policy);
    s
}

fn progressing(server: &FakeServer, ns: &str, name: &str) -> Option<StatefulSetCondition> {
    server
        .get::<StatefulSet>(ns, name)?
        .status
        .conditions
        .into_iter()
        .find(|c| c.type_ == PROGRESSING)
}

fn progressing_is(server: &FakeServer, ns: &str, name: &str, want: (&str, &str, &str)) -> bool {
    progressing(server, ns, name)
        .is_some_and(|c| (c.status.as_str(), c.reason.as_str(), c.message.as_str()) == want)
}

/// Every replica runs `img`, is available, and the update is complete.
fn done(server: &FakeServer, ns: &str, name: &str, replicas: i32, img: &str) -> bool {
    let pods = pods_of(server, ns, name);
    pods.len() == usize::try_from(replicas).unwrap()
        && pods.iter().all(|p| image(p) == img)
        && sts_status(server, ns, name).is_some_and(|s| {
            s.available_replicas == replicas
                && s.updated_replicas == replicas
                && s.replicas == replicas
                && s.current_revision == s.update_revision
        })
}

fn set_image(server: &FakeServer, ns: &str, name: &str, replicas: i32, img: &str) {
    update_retry::<StatefulSet, _>(server, ns, name, |s| {
        s.spec.replicas = Some(replicas);
        for c in s.spec.template.spec.containers.iter_mut().flatten() {
            img.clone_into(&mut c.image);
        }
    });
}

/// Upstream `TestStatefulSetControlRecreateUpdate` "image update" (monotonic
/// and burst) and `TestStatefulSetControlRecreateUpdatePreservesPVC`: every
/// old pod is deleted at once, nothing of the new revision starts while one
/// is still terminating, the claims stay, and `Progressing` tells each phase.
async fn recreate_waits_for_every_old_pod(ns: &str, policy: &str) {
    let server = FakeServer::new();
    make_ns(&server, ns).await;
    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    let mut sts = recreate_set(ns, "db", 3, policy);
    sts.spec.volume_claim_templates = vec![claim_template("data")];
    server.create_now(sts);
    eventually(&server, ns, "v1 up", || done(&server, ns, "db", 3, "v1")).await;
    // A first rollout is no recreate: no condition is reported.
    assert_eq!(progressing(&server, ns, "db"), None);
    let claims = |server: &FakeServer| {
        let mut v: Vec<(String, String)> = server
            .list::<PersistentVolumeClaim>(Some(ns))
            .into_iter()
            .map(|c| (c.metadata.name, c.metadata.uid))
            .collect();
        v.sort();
        v
    };
    let before = claims(&server);
    assert_eq!(before.len(), 3);

    // db-1 needs a while to stop.
    update_retry::<Pod, _>(&server, ns, "db-1", |p| {
        p.metadata.finalizers.push(HOLD.to_owned());
    });
    set_image(&server, ns, "db", 3, "v2");
    let only_db_1_terminating = || {
        let pods = server.list::<Pod>(Some(ns));
        pods.len() == 1
            && pods.iter().all(|p| {
                p.metadata.name == "db-1"
                    && image(p) == "v1"
                    && p.metadata.deletion_timestamp.is_some()
            })
    };
    eventually(&server, ns, "all old pods deleted", || {
        only_db_1_terminating()
            && progressing_is(
                &server,
                ns,
                "db",
                ("True", RECREATE_IN_PROGRESS, "Deleting old revision pods"),
            )
    })
    .await;
    consistently(
        "no new pod next to an old one",
        SHORT,
        only_db_1_terminating,
    )
    .await;
    let started = progressing(&server, ns, "db").unwrap();

    // With the last old pod gone the new revision is created. Its pods stay
    // not ready at first, so the second phase can be observed.
    server.set_kubelet(false);
    update_retry::<Pod, _>(&server, ns, "db-1", |p| p.metadata.finalizers.clear());
    eventually(&server, ns, "creating the new revision", || {
        progressing_is(
            &server,
            ns,
            "db",
            (
                "True",
                RECREATE_IN_PROGRESS,
                "Waiting for new-revision pods to be created",
            ),
        ) && pods_of(&server, ns, "db").iter().any(|p| image(p) == "v2")
    })
    .await;
    // The status did not flip, so neither did the transition time.
    assert_eq!(
        progressing(&server, ns, "db").unwrap().last_transition_time,
        started.last_transition_time
    );
    server.set_kubelet(true);
    eventually(&server, ns, "v2 up", || {
        mark_all_ready(&server, &pods_of(&server, ns, "db"));
        done(&server, ns, "db", 3, "v2")
    })
    .await;
    assert!(
        progressing_is(
            &server,
            ns,
            "db",
            (
                "False",
                RECREATE_COMPLETED,
                "All pods recreated successfully"
            )
        ),
        "{:?}",
        progressing(&server, ns, "db")
    );
    assert_eq!(claims(&server), before, "claims survive a recreate");
    stop(h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn k138_statefulset_recreate_monotonic_image_update() {
    recreate_waits_for_every_old_pod("k138sa", "OrderedReady").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn k138_statefulset_recreate_burst_image_update() {
    recreate_waits_for_every_old_pod("k138sb", "Parallel").await;
}

/// Upstream `TestStatefulSetControlRecreateUpdate` "monotonic / burst image
/// update and scale up / scale down": condemned pods of the old revision go
/// with the first phase.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn k138_statefulset_recreate_image_update_and_scale() {
    let server = FakeServer::new();
    make_ns(&server, "k138sc").await;
    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    for (name, policy, from, to) in [
        ("mono-up", "OrderedReady", 2, 4),
        ("mono-down", "OrderedReady", 4, 2),
        ("burst-up", "Parallel", 2, 4),
        ("burst-down", "Parallel", 4, 2),
    ] {
        server.create_now(recreate_set("k138sc", name, from, policy));
        eventually(&server, "k138sc", "v1 up", || {
            done(&server, "k138sc", name, from, "v1")
        })
        .await;
        set_image(&server, "k138sc", name, to, "v2");
        eventually(&server, "k138sc", "v2 up at the new scale", || {
            done(&server, "k138sc", name, to, "v2")
                && progressing(&server, "k138sc", name)
                    .is_some_and(|c| c.reason == RECREATE_COMPLETED)
        })
        .await;
    }
    stop(h).await;
}

/// Upstream `TestStatefulSetControlRecreateUpdate` "monotonic stuck pod is
/// deleted" / "monotonic failed pod is deleted": an `OrderedReady` set whose
/// first pod never becomes ready is still replaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn k138_statefulset_recreate_replaces_stuck_and_failed_pods() {
    for (ns, failed) in [("k138sd", false), ("k138se", true)] {
        let server = FakeServer::new();
        server.set_kubelet(false);
        make_ns(&server, ns).await;
        let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
        server.create_now(recreate_set(ns, "web", 3, "OrderedReady"));
        eventually(&server, ns, "web-0 created", || {
            names(&pods_of(&server, ns, "web")) == set_of(&["web-0"])
        })
        .await;
        server.set_kubelet(true);
        if failed {
            terminate(&server, ns, "web-0", "Failed", 1);
        }
        set_image(&server, ns, "web", 3, "v2");
        eventually(&server, ns, "v2 replaces the broken pod", || {
            done(&server, ns, "web", 3, "v2")
        })
        .await;
        stop(h).await;
    }
}

/// Upstream `TestParallelScaleDownProcessesCondemnedPodsBeforeMissingReplicas`:
/// a create that keeps failing (quota) does not stop the scale-down that
/// would free the resources it needs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn k138_parallel_scale_down_processes_condemned_pods_before_missing_replicas() {
    let server = FakeServer::new();
    make_ns(&server, "k138sf").await;
    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    let mut sts = statefulset("k138sf", "db", 3, "v1");
    "Parallel".clone_into(&mut sts.spec.pod_management_policy);
    server.create_now(sts);
    eventually(&server, "k138sf", "three pods", || {
        done(&server, "k138sf", "db", 3, "v1")
    })
    .await;
    stop(h).await;

    server.delete_now::<Pod>("k138sf", "db-1");
    update_retry::<StatefulSet, _>(&server, "k138sf", "db", |s| s.spec.replicas = Some(2));
    let denied = server.fail_creates_of("", "pods", "db-1", CreateFault::Forbidden);
    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    eventually(&server, "k138sf", "db-2 deleted, db-1 denied", || {
        denied.load(Ordering::SeqCst) > 0
            && names(&pods_of(&server, "k138sf", "db")) == set_of(&["db-0"])
    })
    .await;
    server.clear_create_faults();
    eventually(&server, "k138sf", "two pods", || {
        done(&server, "k138sf", "db", 2, "v1")
    })
    .await;
    stop(h).await;
}

/// Upstream `TestStatefulSetControlRollingUpdateWithMaxUnavailable`
/// "Parallel/5 replicas partition=2: unavailable pod below partition (#1)
/// does not consume budget, update proceeds".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn k138_statefulset_unavailable_pod_below_partition_costs_no_budget() {
    let server = FakeServer::new();
    make_ns(&server, "k138sg").await;
    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    let mut sts = statefulset("k138sg", "db", 5, "v1");
    "Parallel".clone_into(&mut sts.spec.pod_management_policy);
    "RollingUpdate".clone_into(&mut sts.spec.update_strategy.type_);
    sts.spec.update_strategy.rolling_update = Some(Box::new(RollingUpdateStatefulSetStrategy {
        partition: Some(2),
        max_unavailable: Some(IntOrString::from(1)),
    }));
    server.create_now(sts);
    eventually(&server, "k138sg", "v1 up", || {
        done(&server, "k138sg", "db", 5, "v1")
    })
    .await;
    set_pod_not_ready(&server, "k138sg", "db-1");
    eventually(&server, "k138sg", "db-1 unavailable", || {
        sts_status(&server, "k138sg", "db").is_some_and(|s| s.available_replicas == 4)
    })
    .await;
    set_image(&server, "k138sg", "db", 5, "v2");
    eventually(&server, "k138sg", "ordinals >= 2 updated", || {
        let mut got: Vec<(String, String)> = pods_of(&server, "k138sg", "db")
            .iter()
            .map(|p| (p.metadata.name.clone(), image(p)))
            .collect();
        got.sort();
        got == [
            ("db-0", "v1"),
            ("db-1", "v1"),
            ("db-2", "v2"),
            ("db-3", "v2"),
            ("db-4", "v2"),
        ]
        .map(|(n, i)| (n.to_owned(), i.to_owned()))
    })
    .await;
    stop(h).await;
}

/// Upstream `isMemberOf`: `db-01` shares the parent and the ordinal value of
/// `db-1` but is not that member, so it never stands in for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn k138_statefulset_ignores_a_padded_ordinal_name() {
    let server = FakeServer::new();
    make_ns(&server, "k138sh").await;
    let sts = statefulset("k138sh", "db", 2, "v1");
    let mut stray = Pod {
        metadata: meta("k138sh", "db-01"),
        ..Pod::default()
    };
    stray
        .metadata
        .labels
        .clone_from(&sts.spec.template.metadata.labels);
    stray.spec = sts.spec.template.spec.clone();
    server.create_now(stray);
    server.create_now(sts);
    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    eventually(&server, "k138sh", "db-0 and db-1 created", || {
        names(&pods_of(&server, "k138sh", "db")) == set_of(&["db-0", "db-1", "db-01"])
            && sts_status(&server, "k138sh", "db").is_some_and(|s| s.available_replicas == 2)
    })
    .await;
    let stray = server.get::<Pod>("k138sh", "db-01").unwrap();
    assert!(stray.metadata.owner_references.is_empty(), "{stray:?}");
    stop(h).await;
}
