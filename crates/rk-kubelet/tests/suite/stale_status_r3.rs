//! F-330 r3 (module of the single `suite` test binary): the pod worker
//! generates the status from the runtime observation and the kubelet-LOCAL
//! status (upstream `SetPodStatus` / `GetPodStatus`, `kubelet_pods.go:1926-1933`)
//! and delivers it asynchronously (upstream status manager), so neither a
//! lagging API snapshot nor a `pods/status` outage decides reconciliation.
//! One test (or pair) per audit finding R2-1 … R2-7, then the status-manager
//! contract later pod-worker changes build on (ambiguous writes, no status
//! I/O on the kill path, deletion only after delivery).

use std::collections::BTreeMap;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_client_api::{ClientError, Identity, RequestContext};
use rk_kubelet::Kubelet;
use rk_kubelet::fake::{ContainerScript, FakeVerb};
use rk_kubelet::runtime::{PodRuntime as _, container_id};
use rk_kubelet::status::StatusManager;

use crate::harness::{Harness, NS, condition, config, container, pod, status_of, wait_until};
use crate::regressions_r5::{reported_old_image, set_image};
use crate::stale_status::{FAILING_SETUPS, app_status, imported_running};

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

fn ready(h: &Harness) -> bool {
    h.pod("web")
        .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
}

fn config_map(h: &Harness) {
    let mut cm = v1::ConfigMap::default();
    "app-config".clone_into(&mut cm.metadata.name);
    NS.clone_into(&mut cm.metadata.namespace);
    cm.data = Some(BTreeMap::from([("k".to_owned(), "v".to_owned())]));
    h.api.create(&cm).expect("cm");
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

fn internal_error() -> ClientError {
    ClientError::from_status(rk_api_meta::Status::internal_error("status outage"))
}

// ------------------------------------------------------------ R2-1

/// The API still holds an older `waiting` snapshot (the server stopped
/// between starting the `Never` app and publishing `Running`). After a
/// restart the first observation sees the app running; it vanishes while a
/// ConfigMap read delays setup (the ready sandbox stays). The same sync's
/// dispatch inventory is compared against the LOCAL status (`Running`), not
/// the stale snapshot: exactly one creation, then `Failed`.
#[tokio::test(start_paused = true)]
async fn never_app_removed_during_delayed_setup_from_a_waiting_snapshot_runs_once() {
    let mut h = Harness::start().await;
    config_map(&h);
    let mut p = pod("web", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    p.spec.volumes = vec![config_map_volume()];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("app running", Duration::from_secs(30), || {
        app_status(&h, "app").is_some_and(|s| s.state.running.is_some())
    })
    .await;
    h.kubelet.shutdown().await;
    let mut p = h.pod("web").expect("pod");
    for s in &mut p.status.container_statuses {
        s.container_id.clear();
        s.state = v1::ContainerState {
            waiting: Some(Box::new(v1::ContainerStateWaiting {
                reason: "ContainerCreating".to_owned(),
                message: String::new(),
            })),
            ..v1::ContainerState::default()
        };
        s.ready = false;
        s.started = Some(false);
    }
    p.status.phase = "Pending".to_owned();
    h.api.force_update_status(&p).expect("waiting snapshot");
    h.api.delay_gets("configmaps", Duration::from_secs(5));
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("restart");
    tokio::time::sleep(Duration::from_secs(1)).await;
    remove(&h, &container_id(&uid, "app", 0)).await;
    wait_until("Failed or recreated", Duration::from_secs(120), || {
        phase(&h).as_deref() == Some("Failed") || creates(&h, "app") > 1
    })
    .await;
    assert_eq!(creates(&h, "app"), 1, "{:?}", h.rt.op_names());
    assert_eq!(phase(&h).as_deref(), Some("Failed"));
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(creates(&h, "app"), 1, "{:?}", h.rt.op_names());
    assert!(h.containers_named(&uid, "app").is_empty());
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ R2-2

/// regressions_r6 `failed_volume_setup_before_adoption_keeps_the_owed_app_restart`
/// through a SECOND kubelet restart while volume setup still fails: the
/// owed spec-change replacement is reported pending (never a final exit
/// the next adoption would trust), so the new image eventually runs and
/// the `Never` pod never completes on the old container's clean exit.
#[tokio::test(start_paused = true)]
async fn owed_image_replacement_survives_a_second_restart_with_blocked_mounts() {
    let mut h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::default().exiting_cleanly_on_sigterm(),
    );
    let mut p = pod("web", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    p.spec.termination_grace_period_seconds = Some(1);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("Running", Duration::from_secs(10), || {
        phase(&h).as_deref() == Some("Running")
    })
    .await;
    h.rt.fail_starts("app", 1);
    set_image(&h, false, "registry.local/app:2.0");
    wait_until("replacement start failed", Duration::from_secs(60), || {
        !h.ops_matching("start_failed app").is_empty()
            && reported_old_image(&h, "app", "registry.local/app:1.0")
    })
    .await;
    for round in 0..2 {
        h.vols.fail_setups(FAILING_SETUPS);
        restart(&mut h).await;
        tokio::time::sleep(Duration::from_secs(10)).await;
        let s = app_status(&h, "app").expect("status");
        assert!(
            s.state.terminated.is_none(),
            "restart {round}: owed replacement reported as a final exit: {s:?}"
        );
        assert_eq!(phase(&h).as_deref(), Some("Running"), "restart {round}");
    }
    h.vols.fail_setups(0);
    wait_until("replacement running", Duration::from_secs(180), || {
        h.containers_named(&uid, "app")
            .iter()
            .any(|c| c.attempt >= 1 && c.is_running())
    })
    .await;
    let info = h.containers_named(&uid, "app").pop().expect("container");
    let cfg = h.rt.container_config(&info.id).expect("cfg");
    assert_eq!(cfg.image.image, "registry.local/app:2.0");
    assert_eq!(phase(&h).as_deref(), Some("Running"));
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ R2-3

/// Cold restart of a pod with a regular init and a running app whose CNI
/// record was lost meanwhile: the IP-less sandbox is replaced, and the
/// replacement runs the init container again before the app
/// (`kuberuntime_manager.go:1358-1363`) — the live app of the OLD sandbox
/// never vouches for initialization of the new one.
#[tokio::test(start_paused = true)]
async fn replaced_sandbox_after_cold_restart_reruns_init_before_app() {
    let mut h = Harness::start().await;
    h.rt.script(
        "init",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    let mut p = pod("web", vec![container("app")]);
    p.spec.init_containers = vec![container("init")];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("Ready", Duration::from_secs(30), || ready(&h)).await;
    assert_eq!(h.ops_matching("start init#").len(), 1);
    h.kubelet.shutdown().await;
    h.net.forget(&uid);
    h.restart_kubelet().await;
    // The app of the new sandbox started and is Ready (the stale `Ready`
    // of the old one may still be stored when the sandbox is recreated).
    wait_until("Ready on a new sandbox", Duration::from_secs(300), || {
        ready(&h)
            && h.ops_matching("create_sandbox").len() == 2
            && h.ops_matching("start app#").len() == 2
    })
    .await;
    let names = h.rt.op_names();
    let second = names
        .iter()
        .rposition(|o| o.starts_with("create_sandbox"))
        .expect("sandbox");
    let init_after = names
        .iter()
        .skip(second)
        .position(|o| o.starts_with("start init#"));
    let app_after = names
        .iter()
        .skip(second)
        .position(|o| o.starts_with("start app#"));
    assert!(init_after.is_some(), "init reran: {names:?}");
    assert!(app_after.is_some(), "app started: {names:?}");
    assert!(init_after < app_after, "init before app: {names:?}");
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ R2-4

/// Every stored version of `web` since version `from` keeps a pod IP and
/// `Ready=True` (Service endpoints keep the pod).
fn endpoint_kept_since(h: &Harness, from: usize, want_ip: Option<&str>) {
    for (i, p) in web_history(h).iter().enumerate().skip(from) {
        let s = &p.status;
        let ready = s
            .conditions
            .iter()
            .any(|c| c.type_ == "Ready" && c.status == "True");
        assert!(
            !s.pod_ip.is_empty() && !s.pod_ips.is_empty() && ready,
            "write {i} dropped the pod from its endpoints: {s:?}"
        );
        if let Some(ip) = want_ip {
            assert_eq!(s.pod_ip, ip, "write {i}");
        }
    }
}

fn web_history(h: &Harness) -> Vec<v1::Pod> {
    h.api.history::<v1::Pod>(NS, "web")
}

async fn ready_pod(h: &Harness, host_network: bool) -> (String, String) {
    let mut p = pod("web", vec![container("app")]);
    p.spec.host_network = host_network;
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("Ready", Duration::from_secs(30), || ready(h)).await;
    let ip = h.pod("web").expect("pod").status.pod_ip;
    assert!(!ip.is_empty());
    (uid, ip)
}

/// A healthy adopted pod whose volume setup is blocked after a restart
/// stays in its endpoints: the early status reports the observed sandbox
/// IPs and readiness (`kubelet_pods.go:2119-2129`), never an IP-less pod.
#[tokio::test(start_paused = true)]
async fn blocked_setup_after_restart_keeps_the_live_pod_in_its_endpoints() {
    let mut h = Harness::start().await;
    let (_uid, ip) = ready_pod(&h, false).await;
    let from = web_history(&h).len();
    h.vols.fail_setups(FAILING_SETUPS);
    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    endpoint_kept_since(&h, from, Some(&ip));
    assert!(ready(&h));
    h.kubelet.shutdown().await;
}

/// A successful cold adoption never removes and restores the pod's
/// address: no write in between drops it.
#[tokio::test(start_paused = true)]
async fn successful_cold_adoption_never_drops_the_pod_ip() {
    let mut h = Harness::start().await;
    let (_uid, ip) = ready_pod(&h, false).await;
    let from = web_history(&h).len();
    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    endpoint_kept_since(&h, from, Some(&ip));
    assert_eq!(h.ops_matching("create_sandbox").len(), 1, "adopted");
    h.kubelet.shutdown().await;
}

/// `hostNetwork`: the node IPs are the pod IPs (`kubelet_pods.go:2055-2066`)
/// in every status, also while setup is blocked after a restart.
#[tokio::test(start_paused = true)]
async fn host_network_pod_keeps_the_node_ip_while_setup_is_blocked() {
    let mut h = Harness::start().await;
    let (_uid, ip) = ready_pod(&h, true).await;
    let from = web_history(&h).len();
    h.vols.fail_setups(FAILING_SETUPS);
    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    endpoint_kept_since(&h, from, Some(&ip));
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ R2-5

fn fail_status_writes(h: &Harness) {
    for _ in 0..2_000 {
        h.api
            .inject_fault(FakeVerb::PatchStatus, "pods", internal_error());
    }
}

/// `pods/status` keeps failing while the `Always` app crashes: the local
/// restart still happens (status delivery never blocks reconciliation),
/// and the status is published once writes recover.
#[tokio::test(start_paused = true)]
async fn status_outage_never_blocks_a_local_crash_restart() {
    let h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("Ready", Duration::from_secs(30), || ready(&h)).await;
    fail_status_writes(&h);
    h.rt.crash(&container_id(&uid, "app", 0), 1);
    wait_until("restarted locally", Duration::from_secs(120), || {
        h.containers_named(&uid, "app")
            .iter()
            .any(|c| c.attempt == 1 && c.is_running())
    })
    .await;
    assert_eq!(
        app_status(&h, "app").map(|s| s.restart_count),
        Some(0),
        "nothing was published during the outage"
    );
    h.api.clear_faults();
    wait_until("published", Duration::from_secs(120), || {
        app_status(&h, "app").is_some_and(|s| s.restart_count == 1 && s.state.running.is_some())
    })
    .await;
    h.kubelet.shutdown().await;
}

/// The same outage for a `Never` app: it is never started again, and the
/// terminal status is published once writes recover.
#[tokio::test(start_paused = true)]
async fn status_outage_never_restarts_a_never_app() {
    let h = Harness::start().await;
    let mut p = pod("web", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("Running", Duration::from_secs(30), || {
        phase(&h).as_deref() == Some("Running")
    })
    .await;
    fail_status_writes(&h);
    h.rt.crash(&container_id(&uid, "app", 0), 1);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(creates(&h, "app"), 1, "{:?}", h.rt.op_names());
    h.api.clear_faults();
    wait_until("Failed", Duration::from_secs(120), || {
        phase(&h).as_deref() == Some("Failed")
    })
    .await;
    assert_eq!(creates(&h, "app"), 1, "{:?}", h.rt.op_names());
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ R2-6

fn term_volume_host(tag: &str, content: &[u8]) -> std::path::PathBuf {
    let host = std::env::temp_dir().join(format!(
        "rk-kubelet-suite-f330-termvol-{tag}-{}",
        std::process::id()
    ));
    std::fs::remove_dir_all(&host).ok();
    std::fs::create_dir_all(&host).expect("create_dir_all");
    std::fs::write(host.join("msg"), content).expect("write msg");
    host
}

fn term_volume_pod(host: &std::path::Path) -> v1::Pod {
    let mut c = v1::Container {
        termination_message_path: "/dev/termination-log".to_owned(),
        termination_message_policy: "File".to_owned(),
        ..container("app")
    };
    c.volume_mounts = vec![v1::VolumeMount {
        name: "tv".to_owned(),
        mount_path: "/dev/termination-log".to_owned(),
        sub_path: "msg".to_owned(),
        ..v1::VolumeMount::default()
    }];
    let mut p = pod("web", vec![c]);
    "Never".clone_into(&mut p.spec.restart_policy);
    p.spec.volumes = vec![v1::Volume {
        name: "tv".to_owned(),
        volume_source: v1::VolumeSource {
            host_path: Some(Box::new(v1::HostPathVolumeSource {
                path: host.to_string_lossy().into_owned(),
                type_: Some("Directory".to_owned()),
            })),
            ..v1::VolumeSource::default()
        },
    }];
    p
}

/// The `Never` app (volume-backed termination message) exits while the
/// kubelet is down, and volume setup fails after the restart: the message
/// is read from the RECORDED mount (`kuberuntime_container.go:552-565`),
/// read-only, with its recorded inode identity — or refused when the file
/// was replaced. Returns the published message.
async fn message_after_exit_during_downtime(tag: &str, replace: bool) -> String {
    let host = term_volume_host(tag, b"from-volume");
    let mut h = Harness::start().await;
    h.vols.with_termination_log_mounts();
    h.vols.with_pinned_host_paths();
    let uid = h.create_pod(&term_volume_pod(&host)).metadata.uid;
    wait_until("Running", Duration::from_secs(30), || {
        phase(&h).as_deref() == Some("Running")
    })
    .await;
    h.kubelet.shutdown().await;
    // Kept open so a replacement can never reuse the inode number.
    let orig = std::fs::File::open(host.join("msg")).expect("open msg");
    if replace {
        std::fs::remove_file(host.join("msg")).expect("unlink");
        std::fs::write(host.join("msg"), b"planted").expect("plant");
    }
    h.rt.crash(&container_id(&uid, "app", 0), 0);
    h.vols.fail_setups(FAILING_SETUPS);
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("restart");
    wait_until("Succeeded", Duration::from_secs(120), || {
        phase(&h).as_deref() == Some("Succeeded")
    })
    .await;
    let p = h.pod("web").expect("pod");
    let msg = status_of(&p, "app")
        .and_then(|s| s.state.terminated.clone())
        .expect("terminated")
        .message;
    drop(orig);
    h.kubelet.shutdown().await;
    std::fs::remove_dir_all(&host).ok();
    msg
}

#[tokio::test(start_paused = true)]
async fn volume_termination_message_of_an_exit_during_downtime_is_read_from_the_recorded_mount() {
    assert_eq!(
        message_after_exit_during_downtime("valid", false).await,
        "from-volume"
    );
}

#[tokio::test(start_paused = true)]
async fn replaced_volume_termination_file_of_an_exit_during_downtime_is_refused() {
    let msg = message_after_exit_during_downtime("replaced", true).await;
    assert!(
        !msg.contains("planted") && msg.contains("replaced"),
        "{msg}"
    );
}

// ------------------------------------------------------------ R2-7

/// stale_status_r2 `failed_listing_never_erases_the_recorded_termination`
/// through recovery: the runtime lost every record of the local `Always`
/// app but its log directory (`0.log` … `2.log`) survived. The replacement
/// starts at attempt 3 (`kuberuntime_container.go:223-244`) — never 0 — so
/// the recorded count is kept (counted once), the container ID and the log
/// file are new, and another restart keeps all of it.
#[tokio::test(start_paused = true)]
async fn replacement_after_lost_records_continues_the_attempts_from_the_logs() {
    let mut cfg = config();
    let logs = std::env::temp_dir().join(format!(
        "rk-kubelet-suite-f330-attempts-{}",
        std::process::id()
    ));
    std::fs::remove_dir_all(&logs).ok();
    cfg.log_root = logs.clone();
    let mut h = Harness::build(cfg);
    let mut p = pod("web", vec![container("app")]);
    p.status.phase = "Running".to_owned();
    p.status.container_statuses = vec![imported_running("app", 2)];
    let uid = h.create_pod(&p).metadata.uid;
    let dir = logs.join(format!("{NS}_web_{uid}")).join("app");
    std::fs::create_dir_all(&dir).expect("log dir");
    for n in 0..3 {
        std::fs::write(dir.join(format!("{n}.log")), b"old\n").expect("log");
    }
    h.vols.fail_setups(FAILING_SETUPS);
    h.kubelet.start().await.expect("start");
    wait_until("corrected", Duration::from_secs(60), || {
        app_status(&h, "app").is_some_and(|s| s.state.running.is_none() && s.restart_count == 3)
    })
    .await;
    h.rt.fail_container_listing_of(&uid, true);
    tokio::time::sleep(Duration::from_secs(10)).await;
    h.rt.fail_container_listing_of(&uid, false);
    h.vols.fail_setups(0);
    wait_until("replacement running", Duration::from_secs(120), || {
        h.containers_named(&uid, "app")
            .iter()
            .any(rk_kubelet::runtime::ContainerInfo::is_running)
    })
    .await;
    let check = |h: &Harness, when: &str| {
        let running: Vec<_> = h
            .containers_named(&uid, "app")
            .into_iter()
            .filter(rk_kubelet::runtime::ContainerInfo::is_running)
            .collect();
        assert_eq!(running.len(), 1, "{when}");
        assert_eq!(running.first().map(|c| c.attempt), Some(3), "{when}");
        let s = app_status(h, "app").expect("status");
        assert_eq!(s.restart_count, 3, "{when}: {s:?}");
        assert!(
            s.container_id.ends_with(&container_id(&uid, "app", 3)),
            "{when}: {s:?}"
        );
    };
    wait_until("published", Duration::from_secs(60), || {
        app_status(&h, "app").is_some_and(|s| s.state.running.is_some())
    })
    .await;
    check(&h, "replacement");
    assert!(
        h.ops_matching("create app#0").is_empty(),
        "{:?}",
        h.rt.op_names()
    );
    restart(&mut h).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    check(&h, "after another restart");
    assert_eq!(creates(&h, "app"), 1, "{:?}", h.rt.op_names());
    h.kubelet.shutdown().await;
    std::fs::remove_dir_all(&logs).ok();
}

// ------------------------------------------------- status-manager contract

/// A status write whose response is lost after the server committed it,
/// then the previous value again: the reversed value is written — the live
/// object is read and reconciled — never skipped as "unchanged" against the
/// last write known to succeed (upstream `status_manager.go:1212-1228,
/// 1276-1300`).
#[tokio::test(start_paused = true)]
async fn lost_status_response_then_reversed_value_is_reconciled_live() {
    let h = Harness::build(config());
    let created = h.create_pod(&pod("web", vec![container("app")]));
    let ctx = RequestContext::new(Identity::node(&h.config.node_name).expect("identity"));
    let sm = StatusManager::new(std::sync::Arc::new(h.api.clone()), ctx);
    let with_phase = |p: &str| v1::PodStatus {
        phase: p.to_owned(),
        ..v1::PodStatus::default()
    };
    Box::pin(sm.sync(&created, &with_phase("Pending")))
        .await
        .expect("first write");
    h.api
        .lose_next_response(FakeVerb::PatchStatus, "pods", internal_error());
    assert!(
        Box::pin(sm.sync(&created, &with_phase("Running")))
            .await
            .is_err(),
        "the response was lost"
    );
    assert_eq!(
        phase(&h).as_deref(),
        Some("Running"),
        "but it was committed"
    );
    Box::pin(sm.sync(&created, &with_phase("Pending")))
        .await
        .expect("reversed write");
    assert_eq!(
        phase(&h).as_deref(),
        Some("Pending"),
        "the reversed value reached the API"
    );
}

/// Status I/O that hangs (every `pods` GET of a status write delayed) never
/// delays the kill of a deleted pod: the worker only sets its status
/// locally, the publisher waits on the API.
#[tokio::test(start_paused = true)]
async fn hanging_status_io_never_delays_the_kill() {
    let h = Harness::start().await;
    let mut p = pod("web", vec![container("app"), container("side")]);
    p.spec.restart_policy = "Never".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("Ready", Duration::from_secs(30), || ready(&h)).await;
    let reads = h
        .api
        .delay_pod_status_retry("web", Duration::from_secs(600));
    // A status change (the side container exits) is reported while status
    // I/O hangs; `app` keeps running.
    h.rt.crash(&container_id(&uid, "side", 0), 1);
    tokio::time::sleep(Duration::from_secs(2)).await;
    wait_until(
        "publisher retry is reading live status",
        Duration::from_secs(3),
        || {
            h.api.faults_taken(FakeVerb::PatchStatus, "pods") > 0
                && h.api.count(FakeVerb::Get, "pods") > reads
        },
    )
    .await;
    h.api
        .delete::<v1::Pod>(NS, "web", Some(30))
        .expect("delete");
    wait_until("kill started", Duration::from_secs(5), || {
        !h.ops_matching("stop app#0").is_empty()
    })
    .await;
    h.api.delay_gets("pods", Duration::ZERO);
    h.kubelet.shutdown().await;
}

/// A deleted pod whose final status cannot be written yet keeps its API
/// object until the status is delivered (upstream `canBeDeleted` /
/// `PodResourcesAreReclaimed`); the kill itself is not held back. F-330 r4:
/// its sandbox and logs are only removed once its final outcome is durable
/// — while the per-pod record cannot be written either, nothing is removed;
/// once it is recorded, the removal proceeds without waiting for the API.
/// Once writes recover, the terminal status is published first, then the
/// pod is deleted.
#[tokio::test(start_paused = true)]
async fn deleted_pod_waits_for_its_final_status_before_removal() {
    let store = std::sync::Arc::new(rk_kubelet::checkpoint::CheckpointDir::in_memory());
    let mut cfg = config();
    cfg.checkpoints = Some(std::sync::Arc::clone(&store));
    let h = Harness::start_with(cfg).await;
    let mut p = pod("web", vec![container("app")]);
    p.spec.termination_grace_period_seconds = Some(1);
    h.create_pod(&p);
    wait_until("Ready", Duration::from_secs(30), || ready(&h)).await;
    fail_status_writes(&h);
    store.set_fail_writes(true);
    h.api.delete::<v1::Pod>(NS, "web", Some(1)).expect("delete");
    wait_until("killed", Duration::from_secs(30), || {
        !h.ops_matching("stop app#0").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert!(h.pod("web").is_some(), "deleted before its final status");
    assert!(
        h.ops_matching("remove_sandbox").is_empty(),
        "{:?}",
        h.rt.op_names()
    );
    store.set_fail_writes(false);
    wait_until("removed once recorded", Duration::from_secs(60), || {
        !h.ops_matching("remove_sandbox").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(h.pod("web").is_some(), "deleted before its final status");
    h.api.clear_faults();
    wait_until("deleted", Duration::from_secs(120), || {
        h.pod("web").is_none()
    })
    .await;
    let delivered = web_history(&h).iter().any(|p| {
        p.metadata.deletion_timestamp.is_some()
            && status_of(p, "app").is_some_and(|s| s.state.terminated.is_some())
    });
    assert!(
        delivered,
        "the final status was published before the delete"
    );
    h.kubelet.shutdown().await;
}

/// A pod whose sandbox is replaced initializes again: until the init
/// container of the new sandbox is done, the exited app of the old one does
/// not keep the pod `Running` (`kubelet_pods.go` `getPhase`: no regular
/// container of a pod that is initializing counts).
#[tokio::test(start_paused = true)]
async fn replaced_sandbox_reports_pending_until_init_reran() {
    let h = Harness::start().await;
    h.rt.script(
        "init",
        ContainerScript::exits_after(Duration::from_secs(20), 0),
    );
    let mut p = pod("web", vec![container("app")]);
    p.spec.init_containers = vec![container("init")];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("Ready", Duration::from_secs(60), || ready(&h)).await;

    h.rt.fail_sandbox_keeping_containers(&uid);
    wait_until("init reruns", Duration::from_secs(60), || {
        h.ops_matching("start init#").len() == 2
    })
    .await;
    wait_until("Pending", Duration::from_secs(10), || {
        phase(&h).as_deref() == Some("Pending")
    })
    .await;
    let web = h.pod("web").expect("pod");
    assert_eq!(condition(&web, "Initialized").as_deref(), Some("False"));
    assert_eq!(condition(&web, "Ready").as_deref(), Some("False"));
    assert_eq!(h.ops_matching("start app#").len(), 1);

    wait_until("Running again", Duration::from_secs(60), || {
        phase(&h).as_deref() == Some("Running") && ready(&h)
    })
    .await;
    let web = h.pod("web").expect("pod");
    assert_eq!(condition(&web, "Initialized").as_deref(), Some("True"));
    assert_eq!(h.ops_matching("start app#").len(), 2);
    h.kubelet.shutdown().await;
}
