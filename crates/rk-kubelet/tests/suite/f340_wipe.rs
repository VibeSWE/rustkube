//! F-340 full wipe. User decision (rc17, 2026-12-14): when a pod's restart
//! history is completely lost — the runtime's records and the kubelet's
//! retained container history both gone — its `Never` and ephemeral
//! containers run again, as upstream does (`computePodActions` starts a
//! container with no runtime status). Runtime-only loss, a missing
//! inventory and any read error are no wipe: nothing completed is replayed.
//! A pod whose API phase is terminal is never restarted.

use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::Kubelet;
use rk_kubelet::checkpoint::{CheckpointDir, INVENTORY_FILE};
use rk_kubelet::fake::{ContainerScript, FakeRuntime};
use rk_kubelet::status::MESSAGE_MISSING_WAS_RUNNING;

use crate::harness::{Harness, NS, config, container, pod, status_of, wait_until};

fn starts(h: &Harness, name: &str) -> Vec<String> {
    h.ops_matching(&format!("start {name}#"))
        .into_iter()
        .map(|o| o.op)
        .collect()
}

/// A kubelet over a checkpoint directory that already held its state.
async fn present() -> Harness {
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::new(CheckpointDir::in_memory_fresh()));
    Harness::start_with(cfg).await
}

/// The node comes back with an empty runtime and kubelet checkpoint store
/// `store` (the kubelet is restarted over them).
async fn reboot(
    h: &mut Harness,
    store: Option<CheckpointDir>,
    scripts: &[(&str, ContainerScript)],
) {
    h.kubelet.shutdown().await;
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    for (name, s) in scripts {
        h.rt.script(name, s.clone());
    }
    if let Some(store) = store {
        h.config.checkpoints = Some(Arc::new(store));
    }
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("start");
}

fn running(h: &Harness, pod: &str, name: &str) -> bool {
    h.pod(pod)
        .and_then(|p| status_of(&p, name).map(|s| s.state.running.is_some()))
        == Some(true)
}

fn lost_event(h: &Harness) -> bool {
    h.has_event("ContainerHistoryLost", "")
}

/// A `Never` pod that is not terminal: `done` completed (exit 0), `slow`
/// never started (its image pull keeps failing).
async fn partly_done_never_pod(h: &Harness) {
    h.rt.script(
        "done",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    h.images.fail_pulls("registry.local/slow:1.0", u32::MAX);
    let mut p = pod("job", vec![container("done"), container("slow")]);
    "Never".clone_into(&mut p.spec.restart_policy);
    h.create_pod(&p);
    wait_until(
        "done completed, slow waiting on its image",
        Duration::from_secs(60),
        || {
            h.pod("job").is_some_and(|p| {
                status_of(&p, "done").is_some_and(|s| {
                    s.state
                        .terminated
                        .as_ref()
                        .is_some_and(|t| t.exit_code == 0)
                }) && status_of(&p, "slow").is_some_and(|s| s.state.waiting.is_some())
            })
        },
    )
    .await;
}

/// After a restart that is no full wipe the completed `Never` container
/// never runs again.
async fn assert_no_replay(h: &Harness, what: &str) {
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert!(
        starts(h, "done").is_empty(),
        "{what}: a completed Never container ran again: {:?}",
        h.rt.op_names()
    );
    assert!(!lost_event(h), "{what}: classified as a full wipe");
}

/// (a) Full wipe + `Never` (pod not terminal, as upstream generates it):
/// the completed container runs exactly once more, as attempt 0. Its
/// `running` state is never published: after the restart the status
/// manager compares against the API status (`done` terminated 0), and a
/// `Never` pod without restart rules may not move a terminated container
/// to a non-terminated state — upstream `checkContainerStateTransition`
/// (`status_manager.go:853-889`) aborts that update (`:951-955`). The rerun's
/// own completion is published: a fresh start (`startedAt` after the
/// reboot, `restartCount` 0, no `lastState`, attempt 0's id).
#[tokio::test(start_paused = true)]
async fn f340_wipe_a_never_container_runs_once_more() {
    let mut h = present().await;
    partly_done_never_pod(&h).await;
    let first_start = h
        .pod("job")
        .and_then(|p| status_of(&p, "done").and_then(|s| s.state.terminated.clone()))
        .map(|t| t.started_at)
        .expect("done completed once");
    let published_before = h.api.history::<v1::Pod>(NS, "job").len();
    reboot(
        &mut h,
        Some(CheckpointDir::in_memory_fresh()),
        &[(
            "done",
            ContainerScript::exits_after(Duration::from_secs(5), 0),
        )],
    )
    .await;
    wait_until(
        "done ran again and completed",
        Duration::from_secs(120),
        || {
            h.pod("job").is_some_and(|p| {
                status_of(&p, "done").is_some_and(|s| {
                    s.state
                        .terminated
                        .as_ref()
                        .is_some_and(|t| t.exit_code == 0 && t.started_at > first_start)
                })
            })
        },
    )
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    let done = h
        .pod("job")
        .and_then(|p| status_of(&p, "done").cloned())
        .expect("done");
    let t = done.state.terminated.as_ref().expect("terminated");
    assert!(
        t.reason == "Completed"
            && t.started_at > first_start
            && done.restart_count == 0
            && done.last_state.terminated.is_none()
            && done.container_id.ends_with("-0"),
        "the rerun's fresh completion: {done:?}"
    );
    let shown: Vec<v1::ContainerStatus> = h
        .api
        .history::<v1::Pod>(NS, "job")
        .into_iter()
        .skip(published_before)
        .filter_map(|p| status_of(&p, "done").cloned())
        .filter(|s| s.state.terminated.is_none())
        .collect();
    assert!(
        shown.is_empty(),
        "a non-terminated done was published (status_manager.go:853-889): {shown:?}"
    );
    assert_eq!(
        starts(&h, "done"),
        ["start done#0"],
        "{:?}",
        h.rt.op_names()
    );
    assert!(
        h.has_event("ContainerHistoryLost", "containers done run again"),
        "the full wipe was not reported"
    );
    h.kubelet.shutdown().await;
}

/// (a2) Full wipe + a `Never` container that was running: upstream
/// generates it `waiting` with `lastState` 137 (not restartable), the pod
/// `Failed`, and starts nothing (`SyncPod` returns on the terminal phase).
#[tokio::test(start_paused = true)]
async fn f340_wipe_a2_a_running_never_container_fails_as_upstream() {
    let mut h = present().await;
    let mut p = pod("job", vec![container("once")]);
    p.spec.restart_policy = "Never".to_owned();
    h.create_pod(&p);
    wait_until("once running", Duration::from_secs(30), || {
        running(&h, "job", "once")
    })
    .await;
    reboot(&mut h, Some(CheckpointDir::in_memory_fresh()), &[]).await;
    wait_until("job failed", Duration::from_secs(120), || {
        h.pod("job").is_some_and(|p| p.status.phase == "Failed")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(starts(&h, "once").is_empty(), "{:?}", h.rt.op_names());
    let p = h.pod("job").expect("pod");
    let s = status_of(&p, "once").expect("once");
    assert_eq!(
        s.last_state
            .terminated
            .as_ref()
            .map(|t| (t.exit_code, t.message.as_str())),
        Some((137, MESSAGE_MISSING_WAS_RUNNING))
    );
    h.kubelet.shutdown().await;
}

/// (b) Full wipe + ephemeral: the debug container runs again, once.
#[tokio::test(start_paused = true)]
async fn f340_wipe_b_an_ephemeral_container_runs_again() {
    let mut h = present().await;
    h.create_pod(&pod("web", vec![container("app")]));
    wait_until("app running", Duration::from_secs(30), || {
        running(&h, "web", "app")
    })
    .await;
    let mut p = h.pod("web").expect("pod");
    p.spec.ephemeral_containers.push(v1::EphemeralContainer {
        ephemeral_container_common: v1::EphemeralContainerCommon {
            name: "debugger".to_owned(),
            image: "registry.local/debug:1.0".to_owned(),
            ..v1::EphemeralContainerCommon::default()
        },
        target_container_name: String::new(),
    });
    p.metadata.generation += 1;
    h.api.force_update(&p).expect("add debugger");
    wait_until("debugger running", Duration::from_secs(30), || {
        h.pod("web").is_some_and(|p| {
            p.status
                .ephemeral_container_statuses
                .iter()
                .any(|s| s.name == "debugger" && s.state.running.is_some())
        })
    })
    .await;
    reboot(&mut h, Some(CheckpointDir::in_memory_fresh()), &[]).await;
    wait_until("debugger ran again", Duration::from_secs(120), || {
        !starts(&h, "debugger").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(
        starts(&h, "debugger"),
        ["start debugger#0"],
        "{:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// (c) Full wipe + `OnFailure` (unchanged): the container restarts under
/// its policy, with a warning.
#[tokio::test(start_paused = true)]
async fn f340_wipe_c_onfailure_restarts_with_a_warning() {
    let mut h = present().await;
    let mut p = pod("job", vec![container("a")]);
    p.spec.restart_policy = "OnFailure".to_owned();
    h.create_pod(&p);
    wait_until("a running", Duration::from_secs(30), || {
        running(&h, "job", "a")
    })
    .await;
    reboot(&mut h, Some(CheckpointDir::in_memory_fresh()), &[]).await;
    wait_until("a restarted", Duration::from_secs(120), || {
        !starts(&h, "a").is_empty() && running(&h, "job", "a")
    })
    .await;
    assert_eq!(starts(&h, "a").len(), 1, "{:?}", h.rt.op_names());
    assert!(
        h.has_event("ContainerHistoryLost", "containers a run again"),
        "no warning: {:?}",
        h.events()
            .iter()
            .map(|e| (e.reason.clone(), e.message.clone()))
            .collect::<Vec<_>>()
    );
    h.kubelet.shutdown().await;
}

/// (d) Ordinary reboot that keeps the runtime's records and the kubelet
/// history: nothing completed runs again.
#[tokio::test(start_paused = true)]
async fn f340_wipe_d_an_ordinary_reboot_replays_nothing() {
    let mut h = present().await;
    partly_done_never_pod(&h).await;
    let before = starts(&h, "done").len();
    h.kubelet.shutdown().await;
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("start");
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(
        starts(&h, "done").len(),
        before,
        "a Never container ran again: {:?}",
        h.rt.op_names()
    );
    assert!(!lost_event(&h), "classified as a full wipe");
    h.kubelet.shutdown().await;
}

/// (e) The inventory marker cannot be read when the kubelet opens it (the
/// runtime is empty): no wipe, nothing runs again, even once a retry could
/// read it (F340-R4-1: only a marker read at open is evidence).
#[tokio::test(start_paused = true)]
async fn f340_wipe_e_a_read_error_is_never_a_wipe() {
    let mut h = present().await;
    partly_done_never_pod(&h).await;
    let store = CheckpointDir::in_memory_fresh();
    store.fail_reads_of(INVENTORY_FILE, 1);
    reboot(&mut h, Some(store), &[]).await;
    assert_no_replay(&h, "read error").await;
    h.kubelet.shutdown().await;
}

/// (f) No inventory (a checkpoint directory the kubelet had to create, the
/// non-durable default) with an empty runtime: no wipe, nothing runs again.
#[tokio::test(start_paused = true)]
async fn f340_wipe_f_a_missing_inventory_is_never_a_wipe() {
    let mut h = present().await;
    partly_done_never_pod(&h).await;
    reboot(&mut h, Some(CheckpointDir::in_memory()), &[]).await;
    assert_no_replay(&h, "missing inventory").await;
    h.kubelet.shutdown().await;
}

/// (g) Runtime-only loss (the runtime's run directory is gone, the kubelet
/// history survives): no wipe, nothing runs again.
#[tokio::test(start_paused = true)]
async fn f340_wipe_g_runtime_only_loss_replays_nothing() {
    let mut h = present().await;
    partly_done_never_pod(&h).await;
    reboot(&mut h, None, &[]).await;
    assert_no_replay(&h, "runtime-only loss").await;
    h.kubelet.shutdown().await;
}

/// (h) Full wipe of a pod whose API phase is terminal (`Succeeded`):
/// upstream never restarts it; nothing runs.
#[tokio::test(start_paused = true)]
async fn f340_wipe_h_a_terminal_pod_is_never_restarted() {
    let mut h = present().await;
    h.rt.script(
        "once",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    let mut p = pod("job", vec![container("once")]);
    p.spec.restart_policy = "Never".to_owned();
    h.create_pod(&p);
    wait_until("job succeeded", Duration::from_secs(60), || {
        h.pod("job").is_some_and(|p| p.status.phase == "Succeeded")
    })
    .await;
    reboot(&mut h, Some(CheckpointDir::in_memory_fresh()), &[]).await;
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert!(
        starts(&h, "once").is_empty() && h.ops_matching("create_sandbox").is_empty(),
        "a terminal pod ran again: {:?}",
        h.rt.op_names()
    );
    assert_eq!(
        h.pod("job").map(|p| p.status.phase),
        Some("Succeeded".to_owned())
    );
    h.kubelet.shutdown().await;
}
