//! F-330 r4 (module of the single `suite` test binary): decisions the
//! asynchronous status split left in RAM are kept in the durable per-pod
//! record (final outcome, owed replacement), and the upstream status-manager
//! checks are ported (`needsReconcile` drift, terminal-phase supersede,
//! `checkContainerStateTransition`, the readiness-gate snapshot). One test
//! per audit finding R3-1 … R3-10 (R3-6 and R3-7 also have unit tests in
//! `status.rs`).

use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_client_api::ClientError;
use rk_kubelet::checkpoint::CheckpointDir;
use rk_kubelet::fake::{ContainerScript, FakeVerb};
use rk_kubelet::node_shutdown::{NodeShutdownConfig, POD_REASON};
use rk_kubelet::runtime::{PodRuntime as _, container_id};
use rk_kubelet::{Kubelet, KubeletConfig};

use crate::harness::{Harness, NS, condition, config, container, pod, status_of, wait_until};
use crate::regressions_r5::set_image;
use crate::stale_status::app_status;

fn phase(h: &Harness) -> Option<String> {
    h.pod("web").map(|p| p.status.phase)
}

fn creates(h: &Harness, name: &str) -> usize {
    h.ops_matching(&format!("create {name}#")).len()
}

fn ready(h: &Harness) -> bool {
    h.pod("web")
        .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
}

fn internal_error() -> ClientError {
    ClientError::from_status(rk_api_meta::Status::internal_error("status outage"))
}

fn fail_status_writes(h: &Harness) {
    for _ in 0..2_000 {
        h.api
            .inject_fault(FakeVerb::PatchStatus, "pods", internal_error());
    }
}

fn status_writes(h: &Harness) -> usize {
    h.api
        .calls()
        .iter()
        .filter(|c| c.verb == FakeVerb::PatchStatus && c.resource == "pods")
        .count()
}

/// A kubelet config whose per-pod records (checkpoint directory) outlive a
/// kubelet process, like the on-disk directory does.
fn durable_config() -> (KubeletConfig, Arc<CheckpointDir>) {
    let store = Arc::new(CheckpointDir::in_memory());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&store));
    (cfg, store)
}

async fn restart(h: &mut Harness) {
    h.kubelet.shutdown().await;
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("restart");
}

fn web_history(h: &Harness) -> Vec<v1::Pod> {
    h.api.history::<v1::Pod>(NS, "web")
}

// ------------------------------------------------------------ R3-1

/// The node lifecycle controller marks a healthy pod `Ready=False` during
/// a node outage (`MarkPodsNotReady`). Nothing changed locally, so the local
/// status is at an acknowledged version; the drift check
/// (`status_manager.go:1353-1392`) still writes `Ready=True` back, without
/// restarting anything — and then stays quiet (no repeated writes).
#[tokio::test(start_paused = true)]
async fn node_lifecycle_not_ready_is_reconciled_without_a_restart() {
    let h = Harness::start().await;
    h.create_pod(&pod("web", vec![container("app")]));
    wait_until("Ready", Duration::from_secs(30), || ready(&h)).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let mut p = h.pod("web").expect("pod");
    for c in &mut p.status.conditions {
        if c.type_ == "Ready" {
            "False".clone_into(&mut c.status);
            "NodeNotReady".clone_into(&mut c.reason);
            c.last_transition_time = p.metadata.creation_timestamp;
        }
    }
    h.api.force_update_status(&p).expect("MarkPodsNotReady");
    assert!(!ready(&h));
    wait_until("Ready again", Duration::from_secs(60), || ready(&h)).await;
    assert_eq!(creates(&h, "app"), 1, "{:?}", h.rt.op_names());
    let writes = status_writes(&h);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(ready(&h));
    assert_eq!(status_writes(&h), writes, "stable: no repeated writes");
    h.kubelet.shutdown().await;
}

/// The controller marks the pod `Ready=False` again while the reply to the
/// kubelet's own correction is still on its way (a node coming back to an
/// overloaded API server). The watch delivers that change once, before the
/// kubelet knows its write succeeded: it must still be corrected.
#[tokio::test(start_paused = true)]
async fn not_ready_mark_that_overtakes_a_status_reply_is_reconciled() {
    let h = Harness::start().await;
    h.create_pod(&pod("web", vec![container("app")]));
    wait_until("Ready", Duration::from_secs(30), || ready(&h)).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let mark_not_ready = || {
        let mut p = h.pod("web").expect("pod");
        for c in p
            .status
            .conditions
            .iter_mut()
            .filter(|c| c.type_ == "Ready")
        {
            "False".clone_into(&mut c.status);
        }
        h.api.force_update_status(&p).expect("MarkPodsNotReady");
        assert!(!ready(&h));
    };
    h.api.hold_next_pod_status_reply(Duration::from_secs(5));
    mark_not_ready();
    wait_until("first correction applied", Duration::from_secs(30), || {
        !h.api.pod_status_reply_hold_armed() && ready(&h)
    })
    .await;
    // Its reply is still held: the second mark overtakes it.
    mark_not_ready();
    wait_until("Ready again", Duration::from_secs(120), || ready(&h)).await;
    assert_eq!(creates(&h, "app"), 1, "{:?}", h.rt.op_names());
    let writes = status_writes(&h);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(ready(&h));
    assert_eq!(status_writes(&h), writes, "stable: no repeated writes");
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ R3-2

/// An undeleted `Never` pod whose app wrote a `File` termination message
/// exits while `pods/status` fails. The final outcome is recorded durably
/// before the volumes (and the message file with them) are torn down, so a
/// kubelet restart before any delivery still publishes the original
/// message.
#[tokio::test(start_paused = true)]
async fn undelivered_termination_message_survives_volume_teardown_and_restart() {
    let (cfg, _store) = durable_config();
    let mut h = Harness::start_with(cfg).await;
    h.vols.with_termination_log_mounts();
    let mut app = container("app");
    "/dev/termination-log".clone_into(&mut app.termination_message_path);
    "File".clone_into(&mut app.termination_message_policy);
    let mut p = pod("web", vec![app]);
    p.spec.restart_policy = "Never".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("Running", Duration::from_secs(30), || {
        phase(&h).as_deref() == Some("Running")
    })
    .await;
    wait_until("termination file", Duration::from_secs(30), || {
        h.vols
            .termination_logs()
            .contains(&(uid.clone(), "app.0".to_owned()))
    })
    .await;
    h.vols.write_termination_log(&uid, "app.0", b"final-words");
    fail_status_writes(&h);
    h.rt.crash(&container_id(&uid, "app", 0), 3);
    wait_until("volumes torn down", Duration::from_secs(60), || {
        h.vols.teardowns().contains(&uid)
    })
    .await;
    assert_eq!(
        phase(&h).as_deref(),
        Some("Running"),
        "nothing delivered yet"
    );
    restart(&mut h).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    h.api.clear_faults();
    wait_until("Failed", Duration::from_secs(60), || {
        phase(&h).as_deref() == Some("Failed")
    })
    .await;
    let t = app_status(&h, "app")
        .and_then(|s| s.state.terminated)
        .expect("terminated");
    assert_eq!(
        (t.exit_code, t.message.as_str()),
        (3, "final-words"),
        "{t:?}"
    );
    assert_eq!(creates(&h, "app"), 1, "{:?}", h.rt.op_names());
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ R3-3

/// A deleting pod whose final outcome can neither be delivered nor recorded
/// keeps its records (removal deferred: `Stopped`, not cleaned). A force
/// delete and a same-name successor then wait at the predecessor gate until
/// the old sandbox removal really succeeded.
#[tokio::test(start_paused = true)]
async fn same_name_successor_waits_for_the_deferred_removal() {
    let (cfg, store) = durable_config();
    let h = Harness::start_with(cfg).await;
    let mut p = pod("web", vec![container("app")]);
    p.spec.termination_grace_period_seconds = Some(1);
    let old = h.create_pod(&p).metadata.uid;
    wait_until("Ready", Duration::from_secs(30), || ready(&h)).await;
    fail_status_writes(&h);
    store.set_fail_writes(true);
    h.rt.fail_sandbox_removals(1_000);
    h.api.delete::<v1::Pod>(NS, "web", Some(1)).expect("delete");
    wait_until("killed", Duration::from_secs(30), || {
        !h.ops_matching("stop app#0").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    h.api
        .delete::<v1::Pod>(NS, "web", Some(0))
        .expect("force delete");
    let new = h.create_pod(&p).metadata.uid;
    assert_ne!(old, new);
    store.set_fail_writes(false);
    h.api.clear_faults();
    wait_until("old removal attempted", Duration::from_secs(60), || {
        !h.ops_matching(&format!("remove_sandbox {old}")).is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(
        h.ops_matching(&format!("create_sandbox {new}")).is_empty(),
        "successor admitted while the old removal fails: {:?}",
        h.rt.op_names()
    );
    h.rt.fail_sandbox_removals(0);
    wait_until("successor sandbox", Duration::from_secs(120), || {
        !h.ops_matching(&format!("create_sandbox {new}")).is_empty()
    })
    .await;
    let ops = h.rt.op_names();
    let removed = ops
        .iter()
        .rposition(|o| *o == format!("remove_sandbox {old}"))
        .expect("removed");
    let created = ops
        .iter()
        .position(|o| *o == format!("create_sandbox {new}"))
        .expect("created");
    assert!(removed < created, "{ops:?}");
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ R3-4

/// A `Running` version waits for its delayed live GET when another writer
/// records `Failed` / `Evicted` for the same UID. The terminal phase (with
/// its reason and message) supersedes the pending delivery: the recorded
/// `Failed` never returns to `Running`, and the deleted pod — retained by a
/// finalizer, so the API does not remove the terminal pod at once — is
/// cleaned up (the shipped API refuses terminal → non-terminal, so a
/// pending `Running` delivery would wedge it).
#[tokio::test(start_paused = true)]
async fn external_terminal_phase_supersedes_a_pending_running_delivery() {
    let h = Harness::start().await;
    let mut p = pod("web", vec![container("a"), container("b")]);
    p.spec.restart_policy = "Never".to_owned();
    p.spec.termination_grace_period_seconds = Some(1);
    p.metadata.finalizers = vec!["test.rustkube.io/hold".to_owned()];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("Ready", Duration::from_secs(30), || ready(&h)).await;
    let reads = h.api.delay_pod_status_retry("web", Duration::from_secs(20));
    h.rt.crash(&container_id(&uid, "a", 0), 0);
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
    let mut evicted = h.pod("web").expect("pod");
    evicted.status.phase = "Failed".to_owned();
    evicted.status.reason = "Evicted".to_owned();
    evicted.status.message = "The node was low on resource: memory.".to_owned();
    h.api.force_update_status(&evicted).expect("evicted");
    tokio::time::sleep(Duration::from_secs(2)).await;
    h.api
        .delete::<v1::Pod>(NS, "web", Some(30))
        .expect("delete");
    h.api.delay_gets("pods", Duration::ZERO);
    wait_until("cleaned up", Duration::from_secs(120), || {
        !h.ops_matching("remove_sandbox").is_empty()
            && h.containers_named(&uid, "a").is_empty()
            && h.containers_named(&uid, "b").is_empty()
    })
    .await;
    let kept = h.pod("web").expect("retained by the finalizer");
    assert_eq!(
        (kept.status.phase.as_str(), kept.status.reason.as_str()),
        ("Failed", "Evicted"),
        "{:?}",
        kept.status
    );
    let history = web_history(&h);
    let first_failed = history
        .iter()
        .position(|p| p.status.phase == "Failed")
        .expect("Failed recorded");
    let after: Vec<(&str, &str)> = history
        .iter()
        .skip(first_failed)
        .map(|p| (p.status.phase.as_str(), p.status.reason.as_str()))
        .collect();
    assert!(
        after
            .iter()
            .all(|(ph, why)| *ph == "Failed" && *why == "Evicted"),
        "{after:?}"
    );
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ R3-5

/// stale_status_r3 R2-2 without any delivered status: `pods/status` fails
/// from before the `Never` pod is created, so no API status ever names the
/// old container's image. The spec changes, the replacement start fails,
/// and the kubelet restarts with the old clean exit still listed: the owed
/// replacement recorded before the stop (`kuberuntime_manager.go:1442-1446`)
/// still starts the new image — never `Succeeded` on the old exit.
#[tokio::test(start_paused = true)]
async fn owed_replacement_without_any_delivered_status_starts_the_new_image() {
    owed_replacement_without_any_delivered_status(false).await;
}

/// The same with the replacement's image pull failing, so no replacement
/// record exists at all (no `Created` container to retry): after the
/// kubelet restart only the durable journal obligation recorded before the
/// stop says the old clean exit is not final.
#[tokio::test(start_paused = true)]
async fn owed_replacement_survives_a_failed_pull_without_any_delivered_status() {
    owed_replacement_without_any_delivered_status(true).await;
}

async fn owed_replacement_without_any_delivered_status(fail_pull: bool) {
    const NEW: &str = "registry.local/app:2.0";
    let (cfg, _store) = durable_config();
    let mut h = Harness::start_with(cfg).await;
    h.rt.script(
        "app",
        ContainerScript::default().exiting_cleanly_on_sigterm(),
    );
    fail_status_writes(&h);
    let mut p = pod("web", vec![container("app")]);
    "Never".clone_into(&mut p.spec.restart_policy);
    p.spec.termination_grace_period_seconds = Some(1);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("started", Duration::from_secs(30), || {
        !h.ops_matching("start app#0").is_empty()
    })
    .await;
    if fail_pull {
        h.images.fail_pulls(NEW, u32::MAX);
    } else {
        h.rt.fail_starts("app", 1);
    }
    set_image(&h, false, NEW);
    if fail_pull {
        wait_until("old attempt stopped", Duration::from_secs(60), || {
            h.containers_named(&uid, "app")
                .iter()
                .all(|c| !c.is_running())
        })
        .await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(
            h.containers_named(&uid, "app")
                .iter()
                .all(|c| c.attempt == 0),
            "a replacement was created: {:?}",
            h.rt.op_names()
        );
    } else {
        wait_until("replacement start failed", Duration::from_secs(60), || {
            !h.ops_matching("start_failed app").is_empty()
        })
        .await;
    }
    restart(&mut h).await;
    h.api.clear_faults();
    h.images.fail_pulls(NEW, 0);
    wait_until("replacement running", Duration::from_secs(120), || {
        h.containers_named(&uid, "app")
            .iter()
            .any(|c| c.attempt >= 1 && c.is_running())
    })
    .await;
    let info = h.containers_named(&uid, "app").pop().expect("container");
    let cfg = h.rt.container_config(&info.id).expect("cfg");
    assert_eq!(cfg.image.image, NEW);
    assert!(
        web_history(&h)
            .iter()
            .all(|p| p.status.phase != "Succeeded"),
        "completed on the old exit"
    );
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ R3-6

/// A `Never` pod stays `Running` on its sibling after app `a` completed.
/// The runtime then reports `a` (same id) `CONTAINER_UNKNOWN`: the known
/// `Completed` exit stays (upstream refuses terminated → non-terminated,
/// `status_manager.go:850-927`).
#[tokio::test(start_paused = true)]
async fn completed_container_of_a_running_never_pod_stays_completed_on_cri_unknown() {
    let h = Harness::start().await;
    let mut p = pod("web", vec![container("a"), container("b")]);
    p.spec.restart_policy = "Never".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("Ready", Duration::from_secs(30), || ready(&h)).await;
    h.rt.crash(&container_id(&uid, "a", 0), 0);
    let completed = |h: &Harness| {
        h.pod("web")
            .and_then(|p| status_of(&p, "a").cloned())
            .is_some_and(|s| {
                s.state
                    .terminated
                    .as_ref()
                    .is_some_and(|t| t.reason == "Completed")
            })
    };
    wait_until("a Completed", Duration::from_secs(30), || completed(&h)).await;
    assert_eq!(phase(&h).as_deref(), Some("Running"));
    h.rt.set_unknown(&container_id(&uid, "a", 0));
    tokio::time::sleep(Duration::from_secs(30)).await;
    let a: Vec<_> = web_history(&h)
        .iter()
        .filter_map(|p| status_of(p, "a").cloned())
        .collect();
    let first = a
        .iter()
        .position(|s| s.state.terminated.is_some())
        .expect("terminated");
    assert!(
        a.iter().skip(first).all(|s| s.state.terminated.is_some()),
        "{:?}",
        a.last()
    );
    h.kubelet.shutdown().await;
}

/// The API holds `a` terminated as `ContainerStatusUnknown` (a lost
/// container reported by a previous run); after a restart the runtime
/// shows the same id running: `Running` is never published for it.
#[tokio::test(start_paused = true)]
async fn api_terminated_container_observed_running_after_restart_is_refused() {
    let mut h = Harness::start().await;
    let mut p = pod("web", vec![container("a"), container("b")]);
    p.spec.restart_policy = "Never".to_owned();
    h.create_pod(&p);
    wait_until("Ready", Duration::from_secs(30), || ready(&h)).await;
    h.kubelet.shutdown().await;
    let mut p = h.pod("web").expect("pod");
    for s in &mut p.status.container_statuses {
        if s.name == "a" {
            let started = s.state.running.as_ref().map(|r| r.started_at);
            s.state = v1::ContainerState {
                terminated: Some(Box::new(v1::ContainerStateTerminated {
                    exit_code: 137,
                    reason: "ContainerStatusUnknown".to_owned(),
                    message: "The container could not be located when the pod was terminated"
                        .to_owned(),
                    started_at: started.unwrap_or_default(),
                    ..v1::ContainerStateTerminated::default()
                })),
                ..v1::ContainerState::default()
            };
            s.ready = false;
            s.started = Some(false);
        }
    }
    h.api.force_update_status(&p).expect("lost a");
    let mark = web_history(&h).len();
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("restart");
    tokio::time::sleep(Duration::from_secs(30)).await;
    let republished: Vec<_> = web_history(&h)
        .iter()
        .skip(mark)
        .filter_map(|p| status_of(p, "a").map(|s| s.state.clone()))
        .collect();
    assert!(
        republished.iter().all(|s| s.running.is_none()),
        "{republished:?}"
    );
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ R3-8

/// A pod rejected at admission while its status GET hangs (600 s): the
/// rejection is set in the local status manager, so kubelet shutdown joins
/// the worker promptly (no in-flight GET / PATCH is awaited) and nothing is
/// started.
#[tokio::test(start_paused = true)]
async fn admission_rejection_never_holds_shutdown_on_status_io() {
    let h = Harness::start().await;
    let reads = h
        .api
        .delay_pod_status_retry("win", Duration::from_secs(600));
    let mut win = pod("win", vec![container("app")]);
    win.spec.os = Some(Box::new(v1::PodOS {
        name: "windows".to_owned(),
    }));
    h.create_pod(&win);
    wait_until("status GET in flight", Duration::from_secs(30), || {
        h.api.faults_taken(FakeVerb::PatchStatus, "pods") > 0
            && h.api.count(FakeVerb::Get, "pods") > reads
            && h.api
                .calls()
                .iter()
                .any(|c| c.verb == FakeVerb::Get && c.resource == "pods" && c.name == "win")
    })
    .await;
    tokio::time::timeout(Duration::from_secs(5), h.kubelet.shutdown())
        .await
        .expect("shutdown joined promptly");
    assert!(h.ops_matching("create_sandbox").is_empty());
}

// ------------------------------------------------------------ R3-9

/// A drain reports success while the status delivery is delayed (first
/// patch conflicts, 5 s GET latency); the kubelet is shut down right after the report
/// and restarted. The drain outcome survives (recorded before it counted
/// as terminated): `Failed` / `Terminated` is published and the `Always`
/// pod is never started again.
#[tokio::test(start_paused = true)]
async fn successful_drain_survives_an_immediate_restart() {
    let (cfg, _store) = durable_config();
    let mut h = Harness::start_with(cfg).await;
    h.create_pod(&pod("web", vec![container("web")]));
    wait_until("Ready", Duration::from_secs(30), || ready(&h)).await;
    let reads = h.api.delay_pod_status_retry("web", Duration::from_secs(5));
    let budget = NodeShutdownConfig::new(Duration::from_secs(30), Duration::from_secs(10));
    let report = h.kubelet.drain(&budget).await.expect("drain");
    assert_eq!((report.requested, report.terminated), (1, 1), "{report:?}");
    wait_until(
        "publisher retry is reading live status",
        Duration::from_secs(3),
        || {
            h.api.faults_taken(FakeVerb::PatchStatus, "pods") > 0
                && h.api.count(FakeVerb::Get, "pods") > reads
        },
    )
    .await;
    h.kubelet.shutdown().await;
    h.api.delay_gets("pods", Duration::ZERO);
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("restart");
    wait_until("drained outcome published", Duration::from_secs(60), || {
        phase(&h).as_deref() == Some("Failed")
    })
    .await;
    assert_eq!(h.pod("web").expect("web").status.reason, POD_REASON);
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(creates(&h, "web"), 1, "{:?}", h.rt.op_names());
    assert_eq!(phase(&h).as_deref(), Some("Failed"));
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ R3-10

/// R2-7 with diverging inputs: the local status counted restarts the API
/// never received (`pods/status` failing), then the runtime lost every
/// record of the running attempt 3 and only `0.log` survived. The
/// replacement continues from the kubelet's own count, never from the log
/// fallback (1, which would reuse attempt 1's id and log): the lost running
/// attempt 3 is counted once (kubelet_pods.go:2660-2676, the F-340 r4
/// journal rule), so the replacement is attempt 4 — attempt, container id,
/// log path and `restartCount` agree, also after another kubelet restart.
/// The state says the same: `lastState` is attempt 2's exit, as upstream
/// reports it — the missing running attempt 3 keeps the `lastState` of its
/// previous status (`kubelet_pods.go:2582-2590`; a termination already
/// there adds no 137 record, `:2660-2662`), and the replacement carries it
/// (`convertContainerStatus`, `RestartAllContainersOnContainerExits`,
/// `:2339-2350`; the runtime holds no older container, `:2733-2737`) — and
/// the surviving `0.log` is left as it was: no earlier attempt's log is
/// reused.
#[tokio::test(start_paused = true)]
async fn replacement_continues_from_the_local_count_not_the_log_fallback() {
    let (mut cfg, _store) = durable_config();
    let logs = std::env::temp_dir().join(format!(
        "rk-kubelet-suite-f330-r4-attempts-{}",
        std::process::id()
    ));
    std::fs::remove_dir_all(&logs).ok();
    cfg.log_root = logs.clone();
    let mut h = Harness::start_with(cfg).await;
    fail_status_writes(&h);
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    for n in 0..3u32 {
        let id = container_id(&uid, "app", n);
        wait_until("app running", Duration::from_secs(600), || {
            h.containers_named(&uid, "app")
                .iter()
                .any(|c| c.id == id && c.is_running())
        })
        .await;
        h.rt.crash(&id, 1);
    }
    let last = container_id(&uid, "app", 3);
    wait_until("attempt 3 running", Duration::from_secs(600), || {
        h.containers_named(&uid, "app")
            .iter()
            .any(|c| c.id == last && c.is_running())
    })
    .await;
    let dir = logs.join(format!("{NS}_web_{uid}")).join("app");
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).expect("log dir");
    std::fs::write(dir.join("0.log"), b"old\n").expect("log");
    for c in h.containers_named(&uid, "app") {
        h.rt.stop_container(&c.id, Duration::ZERO).await.ok();
        h.rt.remove_container(&c.id).await.expect("remove");
    }
    let next = container_id(&uid, "app", 4);
    wait_until("replacement running", Duration::from_secs(600), || {
        // A refused journal intent never starts anything: fail with the
        // refusal instead of waiting out the deadline.
        if let Some(e) = h
            .events()
            .iter()
            .find(|e| e.message.contains("failed to record container history"))
        {
            panic!("replacement refused: {}", e.message);
        }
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
        assert_eq!(
            running.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
            [next.as_str()],
            "{when}: {:?}",
            h.rt.op_names()
        );
        let cfg = h.rt.container_config(&next).expect("cfg");
        assert!(
            cfg.log_path.ends_with("app/4.log"),
            "{when}: {}",
            cfg.log_path
        );
    };
    check(&h, "replacement");
    let second = container_id(&uid, "app", 2);
    let lost = |h: &Harness, when: &str| {
        let s = app_status(h, "app").expect("status");
        let t = s.last_state.terminated.as_deref();
        assert!(
            t.is_some_and(|t| t.exit_code == 1
                && t.reason == "Error"
                && t.container_id.ends_with(&second)),
            "{when}: lastState is not attempt 2's exit: {s:?}"
        );
        assert_eq!(
            std::fs::read(dir.join("0.log")).expect("0.log"),
            b"old\n",
            "{when}: 0.log reused"
        );
    };
    assert!(
        h.ops_matching("create app#1").len() == 1,
        "attempt 1 reused: {:?}",
        h.rt.op_names()
    );
    h.api.clear_faults();
    wait_until("published", Duration::from_secs(60), || {
        app_status(&h, "app").is_some_and(|s| {
            s.state.running.is_some() && s.container_id.ends_with(&next) && s.restart_count == 4
        })
    })
    .await;
    lost(&h, "published");
    restart(&mut h).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    check(&h, "after another restart");
    let s = app_status(&h, "app").expect("status");
    assert_eq!(s.restart_count, 4, "{s:?}");
    lost(&h, "after another restart");
    h.kubelet.shutdown().await;
    std::fs::remove_dir_all(&logs).ok();
}

// An informer gate change must reach the shared local lookup even when
// generation cannot complete a runtime listing and API writes fail.
#[tokio::test(start_paused = true)]
async fn r4_gate_removal_updates_lookup_without_a_worker_write() {
    let h = Harness::start().await;
    let mut p = pod("web", vec![container("app")]);
    let gate = "example.com/admitted";
    p.spec.readiness_gates.push(v1::PodReadinessGate {
        condition_type: gate.to_owned(),
    });
    p.status.conditions.push(v1::PodCondition {
        type_: gate.to_owned(),
        status: "True".to_owned(),
        ..v1::PodCondition::default()
    });
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("initial Ready", Duration::from_secs(30), || ready(&h)).await;
    let lookup = h.kubelet.pod_lookup();
    h.rt.fail_container_listing_of(&uid, true);
    fail_status_writes(&h);
    let mut live = h.pod("web").expect("pod");
    live.status.conditions.retain(|c| c.type_ != gate);
    let removed = h.api.force_update_status(&live).expect("gate removed");
    wait_until("informer caught up", Duration::from_secs(30), || {
        lookup
            .pod_and_status(NS, "web")
            .is_some_and(|(p, _)| p.metadata.resource_version == removed.metadata.resource_version)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (_, cached) = lookup.pod_and_status(NS, "web").expect("cached");
    assert!(
        cached.conditions.iter().all(|c| c.type_ != gate),
        "stale gate"
    );
    assert!(
        cached.conditions.iter().any(|c| c.type_ == "Ready"
            && c.status == "False"
            && c.reason == "ReadinessGatesNotReady"),
        "{cached:?}"
    );
    h.rt.fail_container_listing_of(&uid, false);
    h.api.clear_faults();
    wait_until("Ready corrected", Duration::from_secs(60), || !ready(&h)).await;
    live = h.pod("web").expect("pod");
    live.status.conditions.push(v1::PodCondition {
        type_: gate.to_owned(),
        status: "True".to_owned(),
        ..v1::PodCondition::default()
    });
    h.api.force_update_status(&live).expect("gate restored");
    wait_until("Ready restored", Duration::from_secs(60), || ready(&h)).await;
    assert_eq!(creates(&h, "app"), 1);
    h.kubelet.shutdown().await;
}

// Completion reclaims resources while still retaining sandbox records
// and logs. A later deletion must remove both before the name is reused.
#[tokio::test(start_paused = true)]
async fn r4_retained_completion_gates_successor_until_removal_succeeds() {
    let (cfg, _store) = durable_config();
    let h = Harness::start_with(cfg).await;
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    let mut p = pod("web", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    let old = h.create_pod(&p).metadata.uid;
    wait_until(
        "completed, resources released",
        Duration::from_secs(60),
        || {
            phase(&h).as_deref() == Some("Succeeded")
                && h.vols.teardowns().contains(&old)
                && h.net.teardowns().contains(&old)
                && h.rt.sandbox_ready(&old) == Some(false)
        },
    )
    .await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert!(h.op_index(&format!("remove_sandbox {old}")).is_none());
    h.rt.fail_sandbox_removals(1_000);
    h.api
        .delete::<v1::Pod>(NS, "web", Some(0))
        .expect("forced deletion");
    h.rt.script("app", ContainerScript::default());
    let new = h.create_pod(&p).metadata.uid;
    assert_ne!(old, new);
    let registry = h.kubelet.registry();
    wait_until(
        "old removal retry and new worker",
        Duration::from_secs(60),
        || {
            h.ops_matching(&format!("remove_sandbox {old}")).len() >= 2
                && registry.stage(&new).is_some()
        },
    )
    .await;
    let cleaned = registry.wait_cleaned_up(&old);
    tokio::pin!(cleaned);
    let premature = tokio::time::timeout(Duration::from_secs(20), &mut cleaned).await;
    assert!(
        h.ops_matching(&format!("create_sandbox {new}")).is_empty(),
        "retained predecessor bypassed: {:?}",
        h.rt.op_names()
    );
    assert!(premature.is_err() && registry.is_gated(&new));
    h.rt.fail_sandbox_removals(0);
    tokio::time::timeout(Duration::from_secs(120), cleaned)
        .await
        .expect("cleanup signalled");
    wait_until("successor Ready", Duration::from_secs(60), || ready(&h)).await;
    assert!(!registry.is_gated(&new));
    assert_eq!(h.rt.sandbox_ready(&old), None);
    let ops = h.rt.op_names();
    let removed = ops
        .iter()
        .rposition(|o| *o == format!("remove_sandbox {old}"))
        .expect("removed");
    let created = ops
        .iter()
        .position(|o| *o == format!("create_sandbox {new}"))
        .expect("created");
    assert!(removed < created, "{ops:?}");
    h.kubelet.shutdown().await;
}

// A recorded outcome is sufficient for removal. API delivery and release
// of the final checkpoint can follow later.
#[tokio::test(start_paused = true)]
async fn r4_retained_completion_can_be_removed_before_status_delivery() {
    let (cfg, _store) = durable_config();
    let h = Harness::start_with(cfg).await;
    let mut p = pod("web", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    p.metadata.finalizers = vec!["test.rustkube.io/hold".to_owned()];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("ready", Duration::from_secs(30), || ready(&h)).await;
    fail_status_writes(&h);
    h.rt.crash(&container_id(&uid, "app", 0), 0);
    wait_until(
        "retained after durable recording",
        Duration::from_secs(60),
        || h.vols.teardowns().contains(&uid) && h.rt.sandbox_ready(&uid) == Some(false),
    )
    .await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(phase(&h).as_deref(), Some("Running"));
    h.api
        .delete::<v1::Pod>(NS, "web", Some(1))
        .expect("deletion requested");
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(
        h.rt.sandbox_ready(&uid),
        None,
        "retained sandbox while delivery blocked"
    );
    assert!(h.kubelet.registry().is_cleaned_up(&uid));
    assert_eq!(phase(&h).as_deref(), Some("Running"));
    h.api.clear_faults();
    wait_until(
        "recorded completion delivered",
        Duration::from_secs(120),
        || phase(&h).as_deref() == Some("Succeeded"),
    )
    .await;
    assert_eq!(creates(&h, "app"), 1);
    h.kubelet.shutdown().await;
}
