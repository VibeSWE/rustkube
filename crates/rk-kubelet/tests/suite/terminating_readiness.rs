//! F-334: a terminating pod keeps probing readiness and publishes it while
//! its containers stop (upstream `SyncTerminatingPod`,
//! `pkg/kubelet/kubelet.go:2374-2387`; readiness results reach the status
//! manager from the sync loop, `kubelet.go:2813-2815`, and unsynced
//! statuses are retried, `status_manager.go:215`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::fake::{ContainerScript, FakeVerb};

use crate::harness::{
    Harness, condition, container, exec_handler, exec_probe, pod, status_of, wait_until,
};

/// `app`: `/bin/ready` follows `healthy`, `/bin/live` follows `live`, every
/// other exec (the `preStop` hook) sleeps 60 s.
fn script(h: &Harness, healthy: &Arc<AtomicBool>, live: &Arc<AtomicBool>) {
    let (ready_ok, live_ok) = (Arc::clone(healthy), Arc::clone(live));
    h.rt.script(
        "app",
        ContainerScript::default().with_exec(move |argv| {
            let ok = |b: &AtomicBool| i32::from(!b.load(Ordering::SeqCst));
            match argv.first().map(String::as_str) {
                Some("/bin/ready") => (Duration::ZERO, ok(&ready_ok), String::new()),
                Some("/bin/live") => (Duration::ZERO, ok(&live_ok), String::new()),
                _ => (Duration::from_secs(60), 0, String::new()),
            }
        }),
    );
}

fn draining_pod(liveness: bool) -> v1::Pod {
    let mut c = container("app");
    c.readiness_probe = Some(exec_probe(&["/bin/ready"], 1, 1));
    if liveness {
        c.liveness_probe = Some(exec_probe(&["/bin/live"], 1, 1000));
    }
    c.lifecycle = Some(Box::new(v1::Lifecycle {
        pre_stop: Some(Box::new(v1::LifecycleHandler {
            exec: exec_handler(&["/bin/drain"]),
            ..v1::LifecycleHandler::default()
        })),
        ..v1::Lifecycle::default()
    }));
    let mut p = pod("web", vec![c]);
    p.spec.termination_grace_period_seconds = Some(90);
    p
}

fn ready(h: &Harness) -> Option<String> {
    h.pod("web").and_then(|p| condition(&p, "Ready"))
}

/// Deletes `web` once ready; `arm` runs right after the delete, before the
/// kubelet reacts to it (paused time: no task runs in between).
async fn delete_once_ready(h: &Harness, arm: impl FnOnce()) {
    wait_until("ready", Duration::from_secs(30), || {
        ready(h).as_deref() == Some("True")
    })
    .await;
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    arm();
    // The kubelet entered termination: the `preStop` hook runs.
    wait_until("preStop running", Duration::from_secs(10), || {
        !h.ops_matching("exec app /bin/drain").is_empty()
    })
    .await;
}

/// Audit F334-1: on a runtime without an event stream, with no unrelated
/// wake-ups, a single failed status write (publishing the failure) and a
/// single failed runtime listing (publishing the recovery) only delay
/// readiness: the periodic re-check republishes it from the current probe
/// state, so the terminating pod turns unready, then ready again, while its
/// `preStop` still runs.
#[tokio::test(start_paused = true)]
async fn readiness_survives_a_failed_write_and_a_failed_list_without_events() {
    let h = Harness::start().await;
    let (healthy, live) = (
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(true)),
    );
    script(&h, &healthy, &live);
    h.create_pod(&draining_pod(false));
    h.rt.mute_events(true);
    delete_once_ready(&h, || {}).await;
    assert_eq!(ready(&h).as_deref(), Some("True"));

    // Nothing else writes pod status now (no events, no sync): the injected
    // fault hits the write publishing the failure.
    h.api.inject_fault(
        FakeVerb::UpdateStatus,
        "pods",
        rk_client_api::ClientError::from_status(rk_api_meta::Status::internal_error("boom")),
    );
    healthy.store(false, Ordering::SeqCst);
    wait_until(
        "unready after one failed write",
        Duration::from_secs(10),
        || ready(&h).as_deref() == Some("False"),
    )
    .await;
    let p = h.pod("web").expect("still terminating");
    assert!(!status_of(&p, "app").expect("app").ready);
    assert_eq!(p.status.phase, "Running");

    let failures = h.rt.list_containers_failures();
    h.rt.fail_list_containers(1);
    healthy.store(true, Ordering::SeqCst);
    wait_until(
        "ready again after one failed list",
        Duration::from_secs(10),
        || ready(&h).as_deref() == Some("True"),
    )
    .await;
    assert_eq!(h.rt.list_containers_failures(), failures + 1);
    // Still in `preStop`: the container was never stopped.
    assert!(h.ops_matching("stop app#0").is_empty());
    wait_until("removed", Duration::from_secs(120), || {
        h.pod("web").is_none()
    })
    .await;
    h.kubelet.shutdown().await;
}

/// Starts `web` with a liveness probe and waits until it is being probed.
async fn liveness_probed_pod(h: &Harness) -> String {
    let uid = h.create_pod(&draining_pod(true)).metadata.uid;
    wait_until("liveness probed", Duration::from_secs(30), || {
        h.ops_matching("exec app /bin/live").len() >= 2
    })
    .await;
    uid
}

/// Asserts no liveness exec runs for 10 s while `live` fails (no
/// `Unhealthy` event either), readiness keeps its worker, and no worker of
/// the pod survives its removal.
async fn assert_liveness_quiet_until_removed(h: &Harness, live: &AtomicBool, uid: &str) {
    live.store(false, Ordering::SeqCst);
    let probed = h.ops_matching("exec app /bin/live").len();
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(
        h.ops_matching("exec app /bin/live").len(),
        probed,
        "liveness probed after deletion"
    );
    assert!(!h.has_event("Unhealthy", "Liveness"));
    let id = h.containers_named(uid, "app")[0].id.clone();
    assert!(h.kubelet.probes().is_probing(&id), "readiness worker gone");
    wait_until("removed", Duration::from_secs(120), || {
        h.pod("web").is_none()
    })
    .await;
    assert!(!h.kubelet.probes().is_probing(&id));
}

/// Upstream `SyncTerminatingPod` stops liveness / startup before `killPod`
/// (`kubelet.go:2374`): a liveness handler that starts failing during
/// `preStop` is never run again, readiness keeps probing, and no probe
/// worker of the pod survives its removal (audit F334-4).
#[tokio::test(start_paused = true)]
async fn liveness_stops_when_termination_starts() {
    let h = Harness::start().await;
    let (healthy, live) = (
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(true)),
    );
    script(&h, &healthy, &live);
    let uid = liveness_probed_pod(&h).await;
    delete_once_ready(&h, || {}).await;
    assert_liveness_quiet_until_removed(&h, &live, &uid).await;
    h.kubelet.shutdown().await;
}

/// Audit F334-4: stopping liveness / startup needs no runtime listing (by
/// pod identity), so a listing that fails right when termination starts
/// leaves no liveness probing behind.
#[tokio::test(start_paused = true)]
async fn liveness_stops_without_a_runtime_listing() {
    let h = Harness::start().await;
    let (healthy, live) = (
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(true)),
    );
    script(&h, &healthy, &live);
    let uid = liveness_probed_pod(&h).await;
    wait_until("ready", Duration::from_secs(30), || {
        ready(&h).as_deref() == Some("True")
    })
    .await;
    let failures = h.rt.list_containers_failures();
    h.api
        .delete::<v1::Pod>("default", "web", None)
        .expect("delete");
    h.rt.fail_list_containers(1);
    wait_until("listing failed", Duration::from_secs(10), || {
        h.rt.list_containers_failures() == failures + 1
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_liveness_quiet_until_removed(&h, &live, &uid).await;
    h.kubelet.shutdown().await;
}
