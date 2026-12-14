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

/// Audit F334-4: liveness / startup stop by pod identity before the kill,
/// even when the runtime listing fails at that moment (a failing liveness
/// handler is never run again), and no probe worker of the pod survives its
/// removal.
#[tokio::test(start_paused = true)]
async fn liveness_stops_before_the_kill_despite_a_failed_listing() {
    let h = Harness::start().await;
    let (healthy, live) = (
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(true)),
    );
    script(&h, &healthy, &live);
    let uid = h.create_pod(&draining_pod(true)).metadata.uid;
    wait_until("liveness probed", Duration::from_secs(30), || {
        h.ops_matching("exec app /bin/live").len() >= 2
    })
    .await;
    let failures = h.rt.list_containers_failures();
    // The first listing after the deletion fails.
    delete_once_ready(&h, || h.rt.fail_list_containers(1)).await;
    assert_eq!(h.rt.list_containers_failures(), failures + 1);
    live.store(false, Ordering::SeqCst);
    let probed = h.ops_matching("exec app /bin/live").len();
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(
        h.ops_matching("exec app /bin/live").len(),
        probed,
        "liveness probed after deletion"
    );
    assert!(!h.has_event("Unhealthy", "Liveness"));
    // Readiness still runs during `preStop`; no worker survives removal.
    let id = h.containers_named(&uid, "app")[0].id.clone();
    assert!(h.kubelet.probes().is_probing(&id));
    wait_until("removed", Duration::from_secs(120), || {
        h.pod("web").is_none()
    })
    .await;
    assert!(!h.kubelet.probes().is_probing(&id));
    h.kubelet.shutdown().await;
}
