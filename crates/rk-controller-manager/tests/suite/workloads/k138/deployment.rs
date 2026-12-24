//! v1.38 Deployment: a rollout whose ReplicaSet writes keep failing still
//! reports its status (upstream `syncRolloutStatusAfter`), so it reaches the
//! progress deadline instead of looking healthy forever.

use rk_api_apps::{Deployment, ReplicaSet};
use rk_api_core::Pod;
use rk_controller_manager::ControllerName;

use super::super::update_retry;
use crate::fake::FakeServer;
use crate::{
    base_config, deployment, deployment_done, eventually, image_of, live_pods, make_ns, rs_of,
    start, stop, template,
};

const HOLD: &str = "example.com/hold";

/// The Deployment's ReplicaSet running `img`.
fn rs_with(server: &FakeServer, ns: &str, name: &str, img: &str) -> Option<ReplicaSet> {
    let d = server.get::<Deployment>(ns, name)?;
    rs_of(server, &d)
        .into_iter()
        .find(|rs| image_of(&rs.spec.template) == img)
}

/// `Progressing=False`, reason `ProgressDeadlineExceeded`, for the current
/// generation.
fn timed_out(server: &FakeServer, ns: &str, name: &str) -> bool {
    server.get::<Deployment>(ns, name).is_some_and(|d| {
        d.status.observed_generation == d.metadata.generation
            && d.status.conditions.iter().any(|c| {
                c.type_ == "Progressing"
                    && c.status == "False"
                    && c.reason == "ProgressDeadlineExceeded"
            })
    })
}

/// Both Pods of `img` exist and the status counts them, ready or not. With
/// the kubelet off this is an unfinished rollout: `Progressing` is
/// `ReplicaSetUpdated`, the state upstream's cases start from. (After a
/// finished one the deadline is not checked: `DeploymentTimedOut`.)
fn started(server: &FakeServer, ns: &str, name: &str, img: &str) -> bool {
    live_pods(server, ns).len() == 2
        && rs_with(server, ns, name, img).is_some_and(|rs| rs.status.replicas == 2)
        && server.get::<Deployment>(ns, name).is_some_and(|d| {
            d.status.observed_generation == d.metadata.generation
                && d.status.replicas == 2
                && d.status.updated_replicas == 2
                && d.status.available_replicas == 0
        })
}

fn set_image(server: &FakeServer, ns: &str, name: &str, img: &str) {
    update_retry::<Deployment, _>(server, ns, name, |d| d.spec.template = template(name, img));
}

async fn controllers(server: &FakeServer) -> rk_controller_manager::ManagerHandle {
    start(
        server,
        base_config(&[ControllerName::Deployment, ControllerName::ReplicaSet]),
    )
    .await
}

fn with_deadline(ns: &str, name: &str, strategy: &str) -> Deployment {
    let mut d = deployment(ns, name, 2, "v1");
    d.spec.progress_deadline_seconds = Some(1);
    strategy.clone_into(&mut d.spec.strategy.type_);
    d
}

/// Upstream `TestDeploymentController_rolloutRolling` "healthy old replicas
/// time out" and `TestDeploymentController_rolloutRecreate` "old ReplicaSet
/// scale-down failure / rollout times out".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn k138_deployment_old_replicaset_scale_down_failure_times_out() {
    for (ns, strategy) in [("k138da", "RollingUpdate"), ("k138db", "Recreate")] {
        let server = FakeServer::new();
        make_ns(&server, ns).await;
        let h = controllers(&server).await;
        // A rolling update creates the new ReplicaSet first, which starts a
        // new deadline; `Recreate` only has the one of an unfinished rollout.
        let recreate = strategy == "Recreate";
        server.set_kubelet(!recreate);
        server.create_now(with_deadline(ns, "web", strategy));
        eventually(&server, ns, "v1 started", || {
            if recreate {
                started(&server, ns, "web", "v1")
            } else {
                deployment_done(&server, ns, "web", 2, "v1")
            }
        })
        .await;
        let old = rs_with(&server, ns, "web", "v1").unwrap();
        server.fail_update_of("apps", "replicasets", &old.metadata.name, true);
        set_image(&server, ns, "web", "v2");
        eventually(&server, ns, "progress deadline exceeded", || {
            timed_out(&server, ns, "web")
        })
        .await;
        assert_eq!(
            rs_with(&server, ns, "web", "v1").unwrap().spec.replicas,
            Some(2),
            "the old ReplicaSet could not be scaled down"
        );
        // The error is still retried: the rollout ends once writes work.
        server.set_kubelet(true);
        server.fail_update_of("apps", "replicasets", &old.metadata.name, false);
        eventually(&server, ns, "v2 rolled out", || {
            deployment_done(&server, ns, "web", 2, "v2")
        })
        .await;
        stop(h).await;
    }
}

/// Upstream `TestDeploymentController_rolloutRecreate` "new ReplicaSet
/// scale-up failure / rollout times out": rolling back to an existing
/// ReplicaSet that cannot be scaled up again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn k138_deployment_recreate_scale_up_failure_times_out() {
    let ns = "k138dc";
    let server = FakeServer::new();
    make_ns(&server, ns).await;
    let h = controllers(&server).await;
    server.create_now(with_deadline(ns, "web", "Recreate"));
    eventually(&server, ns, "v1 rolled out", || {
        deployment_done(&server, ns, "web", 2, "v1")
    })
    .await;
    // v2 never becomes ready, so its rollout is unfinished when v1 returns.
    server.set_kubelet(false);
    set_image(&server, ns, "web", "v2");
    eventually(&server, ns, "v2 started", || {
        started(&server, ns, "web", "v2")
    })
    .await;
    // One v2 Pod stops slowly, which holds the scale-up of v1 back until the
    // fault below is in place.
    let held = live_pods(&server, ns).remove(0).metadata.name;
    update_retry::<Pod, _>(&server, ns, &held, |p| {
        p.metadata.finalizers.push(HOLD.to_owned());
    });
    set_image(&server, ns, "web", "v1");
    eventually(&server, ns, "v2 scaled down, v1 is revision 3", || {
        rs_with(&server, ns, "web", "v2").is_some_and(|rs| rs.spec.replicas == Some(0))
            && rs_with(&server, ns, "web", "v1").is_some_and(|rs| {
                rs.metadata.annotation("deployment.kubernetes.io/revision") == Some("3")
            })
    })
    .await;
    let new = rs_with(&server, ns, "web", "v1").unwrap();
    assert_eq!(new.spec.replicas, Some(0));
    server.fail_update_of("apps", "replicasets", &new.metadata.name, true);
    update_retry::<Pod, _>(&server, ns, &held, |p| p.metadata.finalizers.clear());
    eventually(&server, ns, "all v2 pods gone", || {
        server.list::<Pod>(Some(ns)).is_empty()
    })
    .await;
    // Only a sync that gets past the failed scale-up can observe this
    // generation (the deadline may already have passed while waiting).
    update_retry::<Deployment, _>(&server, ns, "web", |d| {
        d.spec.revision_history_limit = Some(7);
    });
    eventually(&server, ns, "progress deadline exceeded", || {
        timed_out(&server, ns, "web")
    })
    .await;
    assert_eq!(
        rs_with(&server, ns, "web", "v1").unwrap().spec.replicas,
        Some(0)
    );
    server.set_kubelet(true);
    server.fail_update_of("apps", "replicasets", &new.metadata.name, false);
    eventually(&server, ns, "v1 is back", || {
        deployment_done(&server, ns, "web", 2, "v1")
    })
    .await;
    stop(h).await;
}
