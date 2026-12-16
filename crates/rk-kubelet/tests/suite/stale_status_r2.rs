//! F-330 r2 (module of the single `suite` test binary): the status is
//! generated in upstream `syncPod` order (`kubelet.go:2108-2135`) — observe
//! the runtime read-only, generate the API status from it and the previous
//! API status (`convertToAPIContainerStatuses`), publish it, and return on a
//! terminal phase — BEFORE volume sources, setup, sandbox or any container
//! start. One test per audit finding (F330-1 … F330-6).

use std::collections::BTreeMap;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_api_meta::wellknown::Time;
use rk_client_api::ClientError;
use rk_kubelet::Kubelet;
use rk_kubelet::fake::{ContainerScript, FakeVerb};
use rk_kubelet::runtime::{PodRuntime as _, container_id};

use crate::harness::{Harness, NS, condition, config, container, pod, status_of, wait_until};
use crate::stale_status::{
    FAILING_SETUPS, MISSING_MESSAGE, UNKNOWN, app_status, assert_reported_gone, imported_running,
};

fn imported(policy: &str) -> v1::Pod {
    let mut p = pod("web", vec![container("app")]);
    policy.clone_into(&mut p.spec.restart_policy);
    "Running".clone_into(&mut p.status.phase);
    p.status.container_statuses = vec![imported_running("app", 2)];
    p
}

fn phase(h: &Harness) -> Option<String> {
    h.pod("web").map(|p| p.status.phase)
}

/// Creations of `name` containers so far.
fn creates(h: &Harness, name: &str) -> usize {
    h.ops_matching(&format!("create {name}#")).len()
}

async fn restart(h: &mut Harness) {
    h.kubelet.shutdown().await;
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("restart");
}

/// Removes container `id` behind the kubelet's back (it is stopped first).
async fn remove(h: &Harness, id: &str) {
    h.rt.stop_container(id, Duration::ZERO).await.expect("stop");
    h.rt.remove_container(id).await.expect("remove");
}

fn token_volume() -> v1::Volume {
    v1::Volume {
        name: "token".to_owned(),
        volume_source: v1::VolumeSource {
            projected: Some(Box::new(v1::ProjectedVolumeSource {
                sources: Some(vec![v1::VolumeProjection {
                    service_account_token: Some(Box::new(v1::ServiceAccountTokenProjection {
                        audience: "api".to_owned(),
                        expiration_seconds: Some(3600),
                        path: "token".to_owned(),
                        user: None,
                    })),
                    ..v1::VolumeProjection::default()
                }]),
                ..v1::ProjectedVolumeSource::default()
            })),
            ..v1::VolumeSource::default()
        },
    }
}

fn config_map_volume() -> v1::Volume {
    v1::Volume {
        name: "cfg".to_owned(),
        volume_source: v1::VolumeSource {
            config_map: Some(Box::new(v1::ConfigMapVolumeSource {
                local_object_reference: v1::LocalObjectReference {
                    name: "app-config".to_owned(),
                },
                ..v1::ConfigMapVolumeSource::default()
            })),
            ..v1::VolumeSource::default()
        },
    }
}

fn forbidden_token() -> ClientError {
    ClientError::from_status(rk_api_meta::Status::forbidden(
        rk_api_meta::GroupResource {
            group: "",
            resource: "serviceaccounts",
        },
        "default",
        "serviceaccount \"default\" not found",
    ))
}

// ------------------------------------------------------------ F330-1

/// Volume sources that keep failing (a projected token request refused
/// every time) or never return (a `ConfigMap` read that blocks): the stale
/// imported `running` status is still corrected, and under `Never` the pod
/// goes `Failed`, before any setup completes (and without reading any
/// volume source at all).
async fn corrected_before_volume_sources(policy: &str, blocked: bool) {
    let h = Harness::build(config());
    let mut p = imported(policy);
    if blocked {
        let mut cm = v1::ConfigMap::default();
        "app-config".clone_into(&mut cm.metadata.name);
        NS.clone_into(&mut cm.metadata.namespace);
        cm.data = Some(BTreeMap::from([("k".to_owned(), "v".to_owned())]));
        h.api.create(&cm).expect("cm");
        h.api
            .delay_gets("configmaps", Duration::from_secs(10 * 86_400));
        p.spec.volumes = vec![config_map_volume()];
    } else {
        for _ in 0..10_000 {
            h.api.inject_fault(
                FakeVerb::CreateSubresource,
                "serviceaccounts",
                forbidden_token(),
            );
        }
        p.spec.volumes = vec![token_volume()];
    }
    h.create_pod(&p);
    h.kubelet.start().await.expect("start");
    wait_until("stale status corrected", Duration::from_secs(60), || {
        app_status(&h, "app").is_some_and(|s| s.state.running.is_none())
    })
    .await;
    let want = if policy == "Never" {
        "Failed"
    } else {
        "Running"
    };
    wait_until(want, Duration::from_secs(60), || {
        phase(&h).as_deref() == Some(want)
    })
    .await;
    assert_reported_gone(&app_status(&h, "app").expect("status"), 3);
    assert!(h.ops_matching("create_sandbox").is_empty());
    assert_eq!(creates(&h, "app"), 0);
    let source_calls = if blocked {
        h.api.count(FakeVerb::Get, "configmaps")
    } else {
        h.api.count(FakeVerb::CreateSubresource, "serviceaccounts")
    };
    if policy == "Never" {
        // Terminal before step 5 (kubelet.go:2121-2123): no volume source
        // is ever read for a pod that already failed.
        assert_eq!(source_calls, 0, "terminal pod read a volume source");
    } else {
        assert!(source_calls >= 1, "setup reached the source");
    }
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn token_request_error_never_keeps_stale_running_always() {
    corrected_before_volume_sources("Always", false).await;
}

#[tokio::test(start_paused = true)]
async fn token_request_error_never_keeps_stale_running_never() {
    corrected_before_volume_sources("Never", false).await;
}

#[tokio::test(start_paused = true)]
async fn blocked_volume_source_never_keeps_stale_running_always() {
    corrected_before_volume_sources("Always", true).await;
}

#[tokio::test(start_paused = true)]
async fn blocked_volume_source_never_keeps_stale_running_never() {
    corrected_before_volume_sources("Never", true).await;
}

// ------------------------------------------------------------ F330-2

/// A `Never` pod whose successful init is still listed and whose running
/// app vanished while the kubelet was down.
async fn never_pod_with_vanished_app(h: &mut Harness) -> String {
    h.rt.script(
        "init",
        ContainerScript::exits_after(Duration::from_millis(200), 0),
    );
    let mut p = pod("web", vec![container("app")]);
    "Never".clone_into(&mut p.spec.restart_policy);
    p.spec.init_containers = vec![container("init")];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("app running", Duration::from_secs(30), || {
        app_status(h, "app").is_some_and(|s| s.state.running.is_some())
    })
    .await;
    h.kubelet.shutdown().await;
    remove(h, &container_id(&uid, "app", 0)).await;
    uid
}

/// Volumes fail for a while, then recover: the vanished run-once app is
/// never started a second time — the pod fails before any start.
#[tokio::test(start_paused = true)]
async fn never_app_vanished_with_retained_init_is_not_rerun_after_mount_recovery() {
    let mut h = Harness::start().await;
    let uid = never_pod_with_vanished_app(&mut h).await;
    h.vols.fail_setups(5);
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("restart");
    wait_until("Failed", Duration::from_secs(60), || {
        phase(&h).as_deref() == Some("Failed")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(creates(&h, "app"), 1, "{:?}", h.rt.op_names());
    assert!(h.containers_named(&uid, "app").is_empty());
    let s = app_status(&h, "app").expect("status");
    let last = s.last_state.terminated.as_deref().expect("lastState");
    assert_eq!((last.reason.as_str(), last.exit_code), (UNKNOWN, 137));
    h.kubelet.shutdown().await;
}

/// The kubelet restarts from an intermediate API status (the app already
/// `waiting` with the `ContainerStatusUnknown` termination, phase still
/// `Running`): getPhase counts it as stopped — `Failed`, never a rerun.
#[tokio::test(start_paused = true)]
async fn never_restart_from_intermediate_status_is_not_rerun() {
    let mut h = Harness::start().await;
    let uid = never_pod_with_vanished_app(&mut h).await;
    let mut p = h.pod("web").expect("pod");
    let s = p
        .status
        .container_statuses
        .iter_mut()
        .find(|s| s.name == "app")
        .expect("app status");
    s.container_id.clear();
    s.state = v1::ContainerState {
        waiting: Some(Box::new(v1::ContainerStateWaiting {
            reason: "ContainerCreating".to_owned(),
            message: String::new(),
        })),
        ..v1::ContainerState::default()
    };
    s.last_state.terminated = Some(Box::new(v1::ContainerStateTerminated {
        exit_code: 137,
        reason: UNKNOWN.to_owned(),
        message: MISSING_MESSAGE.to_owned(),
        ..v1::ContainerStateTerminated::default()
    }));
    s.restart_count = 1;
    s.ready = false;
    s.started = Some(false);
    p.status.phase = "Running".to_owned();
    h.api.force_update_status(&p).expect("intermediate status");
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("restart");
    wait_until("Failed", Duration::from_secs(60), || {
        phase(&h).as_deref() == Some("Failed")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(creates(&h, "app"), 1, "{:?}", h.rt.op_names());
    assert!(h.containers_named(&uid, "app").is_empty());
    assert_eq!(app_status(&h, "app").map(|s| s.restart_count), Some(1));
    h.kubelet.shutdown().await;
}

/// The terminal phase must wait for an exited sibling's log to drain
/// (`FallbackToLogsOnError`), but the vanished `Never` app is never started
/// meanwhile.
#[tokio::test(start_paused = true)]
async fn never_app_not_rerun_while_sibling_log_drains() {
    let mut cfg = config();
    let logs = std::env::temp_dir().join(format!(
        "rk-kubelet-suite-f330-drain-{}",
        std::process::id()
    ));
    std::fs::remove_dir_all(&logs).ok();
    cfg.log_root = logs.clone();
    let mut h = Harness::start_with(cfg).await;
    let side = v1::Container {
        termination_message_path: "/dev/termination-log".to_owned(),
        termination_message_policy: "FallbackToLogsOnError".to_owned(),
        ..container("side")
    };
    let mut p = pod("web", vec![container("app"), side]);
    p.spec.restart_policy = "Never".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("both running", Duration::from_secs(30), || {
        h.pod("web").is_some_and(|p| {
            p.status.container_statuses.len() == 2
                && p.status
                    .container_statuses
                    .iter()
                    .all(|s| s.state.running.is_some())
        })
    })
    .await;
    h.kubelet.shutdown().await;
    let side_id = container_id(&uid, "side", 0);
    let dir = logs.join(format!("{NS}_web_{uid}")).join("side");
    std::fs::create_dir_all(&dir).expect("log dir");
    std::fs::write(
        dir.join("0.log"),
        b"2026-12-07T00:00:00.000000000Z stdout P PART\n".as_slice(),
    )
    .expect("log");
    h.rt.hold_log_drain(&side_id);
    h.rt.crash(&side_id, 1);
    remove(&h, &container_id(&uid, "app", 0)).await;
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("restart");
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert_eq!(creates(&h, "app"), 1, "{:?}", h.rt.op_names());
    h.rt.finish_log_drain(&side_id);
    wait_until("Failed", Duration::from_secs(120), || {
        phase(&h).as_deref() == Some("Failed")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(creates(&h, "app"), 1, "{:?}", h.rt.op_names());
    h.kubelet.shutdown().await;
    std::fs::remove_dir_all(&logs).ok();
}

// ------------------------------------------------------------ F330-3

/// The last API status still showed the regular init running, but it
/// completed, the app started and the init record was collected before the
/// next status write: the init is inferred complete (upstream
/// `kubelet_pods.go:2763-2775`) — never a failed initialization that stops
/// the healthy `Never` app.
async fn collected_init_never_stops_the_live_app(mount_failure: bool) {
    let mut h = Harness::start().await;
    h.rt.script(
        "init",
        ContainerScript::exits_after(Duration::from_millis(200), 0),
    );
    let mut p = pod("web", vec![container("app")]);
    "Never".clone_into(&mut p.spec.restart_policy);
    p.spec.init_containers = vec![container("init")];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("app running", Duration::from_secs(30), || {
        app_status(&h, "app").is_some_and(|s| s.state.running.is_some())
    })
    .await;
    h.kubelet.shutdown().await;
    let init_id = container_id(&uid, "init", 0);
    h.rt.remove_container(&init_id).await.expect("collect init");
    let mut p = h.pod("web").expect("pod");
    let init = p
        .status
        .init_container_statuses
        .iter_mut()
        .find(|s| s.name == "init")
        .expect("init status");
    init.state = v1::ContainerState {
        running: Some(Box::new(v1::ContainerStateRunning {
            started_at: Time::from_unix(1_700_000_000, 0),
        })),
        ..v1::ContainerState::default()
    };
    init.ready = false;
    init.started = Some(true);
    h.api.force_update_status(&p).expect("stale init status");
    if mount_failure {
        h.vols.fail_setups(FAILING_SETUPS);
    }
    let app_id = container_id(&uid, "app", 0);
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("restart");
    wait_until("init reconciled", Duration::from_secs(60), || {
        app_status(&h, "init").is_some_and(|s| s.state.running.is_none())
    })
    .await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    let init = app_status(&h, "init").expect("init");
    let done = init.state.terminated.as_deref().expect("init terminated");
    assert_eq!(
        (done.exit_code, done.reason.as_str()),
        (0, "Completed"),
        "{init:?}"
    );
    assert_eq!(phase(&h).as_deref(), Some("Running"));
    assert_eq!(
        h.pod("web").and_then(|p| condition(&p, "Initialized")),
        Some("True".to_owned())
    );
    assert!(
        h.containers_named(&uid, "app")
            .iter()
            .any(|c| c.id == app_id && c.is_running()),
        "healthy app stopped: {:?}",
        h.rt.op_names()
    );
    assert!(
        h.ops_matching("stop app#").is_empty(),
        "{:?}",
        h.rt.op_names()
    );
    assert!(h.ops_matching(&format!("sigkill {app_id}")).is_empty());
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn collected_init_never_stops_the_live_never_app() {
    collected_init_never_stops_the_live_app(false).await;
}

#[tokio::test(start_paused = true)]
async fn collected_init_never_stops_the_live_never_app_during_mount_failure() {
    collected_init_never_stops_the_live_app(true).await;
}

// ------------------------------------------------------------ F330-4

/// After the first corrected status, the runtime listing fails: nothing is
/// written (no history erased); the recorded termination and restart count
/// survive the failure, the recovery and a kubelet restart.
#[tokio::test(start_paused = true)]
async fn failed_listing_never_erases_the_recorded_termination() {
    let mut h = Harness::build(config());
    let uid = h.create_pod(&imported("Always")).metadata.uid;
    h.vols.fail_setups(FAILING_SETUPS);
    h.kubelet.start().await.expect("start");
    wait_until("corrected", Duration::from_secs(60), || {
        app_status(&h, "app").is_some_and(|s| s.state.running.is_none())
    })
    .await;
    let check = |h: &Harness, when: &str| {
        let s = app_status(h, "app").expect("status");
        assert_eq!(s.restart_count, 3, "{when}: {s:?}");
        let last = s.last_state.terminated.as_deref();
        assert_eq!(
            last.map(|t| (t.reason.as_str(), t.exit_code)),
            Some((UNKNOWN, 137)),
            "{when}: {s:?}"
        );
        assert_eq!(phase(h).as_deref(), Some("Running"), "{when}");
    };
    check(&h, "corrected");
    h.rt.fail_container_listing_of(&uid, true);
    tokio::time::sleep(Duration::from_secs(30)).await;
    check(&h, "listing failing");
    h.rt.fail_container_listing_of(&uid, false);
    tokio::time::sleep(Duration::from_secs(30)).await;
    check(&h, "listing recovered");
    h.rt.fail_container_listing_of(&uid, true);
    restart(&mut h).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    check(&h, "restarted, listing failing");
    h.rt.fail_container_listing_of(&uid, false);
    tokio::time::sleep(Duration::from_secs(30)).await;
    check(&h, "restarted, listing recovered");
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ F330-5

/// The runtime still has exited attempt 0, but the running attempt 1 was
/// removed while the kubelet was down: the status reports the observed
/// attempt 0 exit — never the saved `running` attempt 1.
#[tokio::test(start_paused = true)]
async fn removed_running_attempt_is_not_restored_from_an_older_exit() {
    let mut h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    let first = container_id(&uid, "app", 0);
    wait_until("attempt 0 running", Duration::from_secs(30), || {
        h.containers_named(&uid, "app")
            .iter()
            .any(|c| c.id == first && c.is_running())
    })
    .await;
    h.rt.crash(&first, 1);
    let second = container_id(&uid, "app", 1);
    wait_until(
        "attempt 1 reported running",
        Duration::from_secs(120),
        || {
            app_status(&h, "app").is_some_and(|s| {
                s.state.running.is_some() && s.container_id.ends_with(second.as_str())
            })
        },
    )
    .await;
    h.kubelet.shutdown().await;
    remove(&h, &second).await;
    h.vols.fail_setups(FAILING_SETUPS);
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("restart");
    wait_until("vanished attempt dropped", Duration::from_secs(60), || {
        app_status(&h, "app").is_some_and(|s| s.state.running.is_none())
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let s = app_status(&h, "app").expect("status");
    assert!(s.state.running.is_none(), "{s:?}");
    assert_eq!(s.container_id, format!("rustkube://{first}"), "{s:?}");
    assert_eq!(
        s.state.terminated.as_deref().map(|t| t.exit_code),
        Some(1),
        "{s:?}"
    );
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ F330-6

/// A running `Never` app turns CRI-Unknown, then its record disappears,
/// across separate syncs and a kubelet restart: the Unknown state of a
/// previously running container is `terminated` / `ContainerStatusUnknown` /
/// 137 (upstream `kubelet_pods.go:2415-2436`), the pod fails, and the app
/// is never started a second time.
#[tokio::test(start_paused = true)]
async fn never_app_unknown_then_removed_is_not_rerun() {
    let mut h = Harness::start().await;
    let mut p = pod("web", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    p.spec.termination_grace_period_seconds = Some(1);
    let uid = h.create_pod(&p).metadata.uid;
    let id = container_id(&uid, "app", 0);
    wait_until("app running", Duration::from_secs(30), || {
        app_status(&h, "app").is_some_and(|s| s.state.running.is_some())
    })
    .await;
    h.rt.set_unknown(&id);
    wait_until("Failed", Duration::from_secs(60), || {
        phase(&h).as_deref() == Some("Failed")
    })
    .await;
    let s = app_status(&h, "app").expect("status");
    let t = s.state.terminated.as_deref().expect("terminated");
    assert_eq!(
        (t.reason.as_str(), t.exit_code, t.message.as_str()),
        (
            UNKNOWN,
            137,
            "The container could not be located when the pod was terminated"
        ),
        "{s:?}"
    );
    assert_eq!(s.restart_count, 1, "{s:?}");
    tokio::time::sleep(Duration::from_secs(5)).await;
    h.rt.resolve_unknown(&id, 137);
    h.kubelet.shutdown().await;
    let _gone = h.rt.remove_container(&id).await.is_err();
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("restart");
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(creates(&h, "app"), 1, "{:?}", h.rt.op_names());
    assert_eq!(phase(&h).as_deref(), Some("Failed"));
    assert!(
        status_of(&h.pod("web").expect("pod"), "app").is_some(),
        "status kept"
    );
    h.kubelet.shutdown().await;
}
