//! F-340 r4 (audit2 F340-R3-1..14 and the F-330 cross-ruling (a)-(c)):
//! every runtime listing reaches the durable journal before a status is
//! built from it; a published status is a hint, never evidence; rendering
//! is keyed on what the runtime reports; every stop that replaces a
//! container is recorded first; one effective restart policy decides.
//! (F340-R3-5 is in `advanced.rs`, F340-R3-12 in `apparmor_adopt.rs`;
//! F340-R3-4, R3-9 and R3-10 also have runtime / adapter tests; F340-R3-14
//! is the documented rollback contract of `prior_checkpoint` and
//! `container_journal`.)

use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_api_meta::Status;
use rk_client_api::ClientError;
use rk_kubelet::Kubelet;
use rk_kubelet::checkpoint::CheckpointDir;
use rk_kubelet::fake::{ContainerScript, FakeRuntime, FakeVerb};
use rk_kubelet::prior_checkpoint::PRIOR_FILE;
use rk_kubelet::runtime::{ContainerInfo, container_id};
/// NC only: the upstream text r4 adds as `status::MESSAGE_MISSING_WAS_RUNNING`.
const MESSAGE_MISSING_WAS_RUNNING: &str = "The container could not be located when the pod was deleted.  The container used to be Running";

use crate::harness::{Harness, NS, config, container, pod, status_of, wait_until};

fn starts(h: &Harness, name: &str) -> Vec<String> {
    h.ops_matching(&format!("start {name}#"))
        .into_iter()
        .map(|o| o.op)
        .collect()
}

/// A harness whose kubelets share one durable (in-memory) checkpoint store.
async fn durable() -> (Harness, Arc<CheckpointDir>) {
    let store = Arc::new(CheckpointDir::in_memory());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&store));
    (Harness::start_with(cfg).await, store)
}

/// A new kubelet over the same fakes (the old one is already shut down).
async fn start_kubelet(h: &mut Harness) {
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("start");
}

/// The node loses power: kubelet and runtime vanish, the runtime of the
/// next boot knows nothing.
async fn power_cut(h: &mut Harness, scripts: &[(&str, ContainerScript)]) {
    h.kubelet.shutdown().await;
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    for (name, s) in scripts {
        h.rt.script(name, s.clone());
    }
    start_kubelet(h).await;
}

fn running(h: &Harness, pod: &str, name: &str) -> bool {
    h.pod(pod)
        .and_then(|p| status_of(&p, name).map(|s| s.state.running.is_some()))
        == Some(true)
}

/// Every pod status update fails from now on.
fn block_status(h: &Harness) {
    for _ in 0..20_000 {
        h.api.inject_fault(
            FakeVerb::UpdateStatus,
            "pods",
            ClientError::from_status(Status::internal_error("status blocked")),
        );
    }
}

fn add_debugger(h: &Harness, pod: &str) {
    let mut p = h.pod(pod).expect("pod");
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
}

fn damage(store: &CheckpointDir) {
    store.store(PRIOR_FILE, b"v2\ntorn\n").expect("damage");
}

/// F340-R3-1: an `OnFailure` container exits 0 while no status reaches the
/// API; the kubelet saw the exit in a listing. Then the node loses power.
/// The observed exit was journaled before anything was published from it:
/// the completed container never runs again.
#[tokio::test(start_paused = true)]
async fn f340_r3_1_an_observed_exit_survives_a_power_cut() {
    let (mut h, _store) = durable().await;
    h.rt.script(
        "done",
        ContainerScript::exits_after(Duration::from_secs(5), 0),
    );
    let mut p = pod("mixed", vec![container("done"), container("work")]);
    p.spec.restart_policy = "OnFailure".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("done and work started", Duration::from_secs(30), || {
        !starts(&h, "done").is_empty() && !starts(&h, "work").is_empty()
    })
    .await;
    block_status(&h);
    wait_until("done exited 0", Duration::from_secs(30), || {
        h.containers_named(&uid, "done")
            .iter()
            .any(ContainerInfo::succeeded)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    power_cut(&mut h, &[]).await;
    wait_until("work replaced", Duration::from_secs(120), || {
        !starts(&h, "work").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(
        starts(&h, "done").is_empty(),
        "a completed container whose exit the kubelet had seen ran again: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// F340-R3-2: after a runtime wipe every sandbox creation fails. The app
/// and the debug container that ran are never reported running while the
/// runtime holds nothing: the app is reported as upstream reports a
/// vanished running container (`waiting`, `lastState` 137 /
/// `ContainerStatusUnknown`, `restartCount + 1`).
#[tokio::test(start_paused = true)]
async fn f340_r3_2_a_failed_replacement_setup_never_reports_running() {
    let (mut h, _store) = durable().await;
    h.create_pod(&pod("web", vec![container("app")]));
    wait_until("app running", Duration::from_secs(30), || {
        running(&h, "web", "app")
    })
    .await;
    add_debugger(&h, "web");
    wait_until("debugger running", Duration::from_secs(30), || {
        h.pod("web").is_some_and(|p| {
            p.status
                .ephemeral_container_statuses
                .iter()
                .any(|s| s.name == "debugger" && s.state.running.is_some())
        })
    })
    .await;
    h.kubelet.shutdown().await;
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    h.rt.fail_sandbox_creates(u32::MAX);
    start_kubelet(&mut h).await;
    wait_until("sandbox creations failing", Duration::from_secs(60), || {
        h.has_event("FailedCreatePodSandBox", "")
    })
    .await;
    wait_until(
        "the lost app reported as upstream",
        Duration::from_secs(60),
        || {
            h.pod("web").is_some_and(|p| {
                status_of(&p, "app").is_some_and(|s| {
                    s.state.waiting.is_some()
                        && s.restart_count == 1
                        && s.last_state.terminated.as_ref().is_some_and(|t| {
                            t.exit_code == 137 && t.message == MESSAGE_MISSING_WAS_RUNNING
                        })
                })
            })
        },
    )
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    let p = h.pod("web").expect("pod");
    assert!(
        status_of(&p, "app").is_some_and(|s| s.state.running.is_none()),
        "the lost app is reported running: {:?}",
        status_of(&p, "app")
    );
    assert!(
        p.status
            .ephemeral_container_statuses
            .iter()
            .all(|s| s.state.running.is_none()),
        "the lost debug container is reported running: {:?}",
        p.status.ephemeral_container_statuses
    );
    h.kubelet.shutdown().await;
}

/// F340-R3-3: a published `waiting` status of attempt 1 carries attempt 0's
/// clean exit in `lastState`. It is never imported as attempt 1's exit:
/// after a runtime wipe the `OnFailure` container runs, fails, and is
/// retried.
#[tokio::test(start_paused = true)]
async fn f340_r3_3_a_previous_exit_is_never_the_new_attempts() {
    let (mut h, _store) = durable().await;
    let mut p = pod("job", vec![container("a")]);
    p.spec.restart_policy = "OnFailure".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("a running", Duration::from_secs(30), || {
        running(&h, "job", "a")
    })
    .await;
    h.kubelet.shutdown().await;
    let mut p = h.pod("job").expect("pod");
    for s in &mut p.status.container_statuses {
        if s.name == "a" {
            s.restart_count = 1;
            s.container_id = String::new();
            s.state = v1::ContainerState {
                waiting: Some(Box::new(v1::ContainerStateWaiting {
                    reason: "ContainerCreating".to_owned(),
                    message: String::new(),
                })),
                ..v1::ContainerState::default()
            };
            s.last_state = v1::ContainerState {
                terminated: Some(Box::new(v1::ContainerStateTerminated {
                    exit_code: 0,
                    reason: "Completed".to_owned(),
                    container_id: format!("rustkube://{}", container_id(&uid, "a", 0)),
                    ..v1::ContainerStateTerminated::default()
                })),
                ..v1::ContainerState::default()
            };
        }
    }
    h.api.force_update_status(&p).expect("published waiting");
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    h.rt.script("a", ContainerScript::exits_after(Duration::from_secs(1), 1));
    start_kubelet(&mut h).await;
    wait_until("a failed and retried", Duration::from_secs(300), || {
        starts(&h, "a").len() >= 2
    })
    .await;
    assert!(
        !starts(&h, "a").iter().any(|s| s == "start a#0"),
        "an old attempt ran again: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// F340-R3-4: a start the runtime proves never launched (it stays
/// `Created`) is a retryable start failure: a `Never` app runs exactly
/// once. A start rolled back after a launcher ran (exit 128, no start
/// time) and a real exit 128 are kept as runs: the `Never` pod fails and
/// nothing runs again.
#[tokio::test(start_paused = true)]
async fn f340_r3_4_only_a_never_launched_start_is_retried() {
    let h = Harness::start().await;
    h.rt.fail_starts("once", 1);
    let mut p = pod("retry", vec![container("once")]);
    p.spec.restart_policy = "Never".to_owned();
    h.create_pod(&p);
    wait_until(
        "started after the failure",
        Duration::from_secs(120),
        || running(&h, "retry", "once"),
    )
    .await;
    assert_eq!(
        starts(&h, "once").len(),
        1,
        "the payload ran more than once: {:?}",
        h.rt.op_names()
    );
    for (name, rolled_back) in [("rolled", true), ("real", false)] {
        if rolled_back {
            h.rt.roll_back_starts(name, 1);
        } else {
            h.rt.script(
                name,
                ContainerScript::exits_after(Duration::from_secs(1), 128),
            );
        }
        let mut p = pod(name, vec![container(name)]);
        p.spec.restart_policy = "Never".to_owned();
        h.create_pod(&p);
        wait_until("Never pod failed", Duration::from_secs(120), || {
            h.pod(name).is_some_and(|p| p.status.phase == "Failed")
        })
        .await;
        tokio::time::sleep(Duration::from_secs(60)).await;
        let runs = h.ops_matching(&format!("create {name}#")).len();
        assert_eq!(
            runs,
            1,
            "{name}: a possible run was repeated: {:?}",
            h.rt.op_names()
        );
    }
    h.kubelet.shutdown().await;
}

/// F340-R3-6: an `OnFailure` app turns indeterminate (CRI unknown); the
/// kubelet stops it, then restarts, and the process exits 0 on that stop.
/// Upstream selected the restart before the stop: it is replaced once.
#[tokio::test(start_paused = true)]
async fn f340_r3_6_an_unknown_stop_is_replaced_even_after_a_clean_exit() {
    let (mut h, _store) = durable().await;
    let mut p = pod("svc", vec![container("app")]);
    p.spec.restart_policy = "OnFailure".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("app running", Duration::from_secs(30), || {
        running(&h, "svc", "app")
    })
    .await;
    let id = h.containers_named(&uid, "app")[0].id.clone();
    h.rt.set_unknown(&id);
    wait_until("unknown app stopped", Duration::from_secs(60), || {
        !h.ops_matching("stop_unknown app#0").is_empty()
    })
    .await;
    h.kubelet.shutdown().await;
    h.rt.resolve_unknown(&id, 0);
    start_kubelet(&mut h).await;
    wait_until("app replaced", Duration::from_secs(120), || {
        starts(&h, "app").iter().any(|s| s == "start app#1")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(starts(&h, "app").len(), 2, "{:?}", h.rt.op_names());
    h.kubelet.shutdown().await;
}

/// F340-R3-7: with a damaged history and an empty runtime, restartable work
/// is not held: a published failed `OnFailure` app is replaced, and an
/// interrupted regular init container of an `Always` pod runs again and
/// lets the app start.
#[tokio::test(start_paused = true)]
async fn f340_r3_7_damaged_history_never_strands_restartable_work() {
    let (mut h, store) = durable().await;
    h.rt.script("a", ContainerScript::exits_after(Duration::from_secs(1), 1));
    let mut job = pod("job", vec![container("a")]);
    job.spec.restart_policy = "OnFailure".to_owned();
    h.create_pod(&job);
    let mut init = pod("init", vec![container("app")]);
    init.spec.init_containers = vec![container("setup")];
    let init_uid = h.create_pod(&init).metadata.uid;
    wait_until(
        "a failed (published), setup running",
        Duration::from_secs(60),
        || {
            h.pod("job").is_some_and(|p| {
                status_of(&p, "a").is_some_and(|s| {
                    s.last_state
                        .terminated
                        .as_ref()
                        .or(s.state.terminated.as_ref())
                        .is_some_and(|t| t.exit_code == 1)
                })
            }) && h
                .containers_named(&init_uid, "setup")
                .iter()
                .any(ContainerInfo::is_running)
        },
    )
    .await;
    h.kubelet.shutdown().await;
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    h.rt.script("a", ContainerScript::exits_after(Duration::from_secs(1), 1));
    h.rt.script(
        "setup",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    damage(&store);
    start_kubelet(&mut h).await;
    wait_until("a replaced", Duration::from_secs(120), || {
        !starts(&h, "a").is_empty()
    })
    .await;
    wait_until("init ran again, app up", Duration::from_secs(120), || {
        running(&h, "init", "app")
    })
    .await;
    h.kubelet.shutdown().await;
}

/// F340-R3-8: a debug container ran while no status reached the API; then
/// the history is damaged and the runtime wiped. No log or status proves
/// it never ran: it is held, never created again.
#[tokio::test(start_paused = true)]
async fn f340_r3_8_no_log_is_no_proof_a_debug_container_never_ran() {
    let (mut h, store) = durable().await;
    h.create_pod(&pod("web", vec![container("app")]));
    wait_until("app running", Duration::from_secs(30), || {
        running(&h, "web", "app")
    })
    .await;
    block_status(&h);
    add_debugger(&h, "web");
    wait_until("debugger started", Duration::from_secs(60), || {
        !starts(&h, "debugger").is_empty()
    })
    .await;
    h.kubelet.shutdown().await;
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    damage(&store);
    start_kubelet(&mut h).await;
    wait_until("app restarted", Duration::from_secs(120), || {
        !starts(&h, "app").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(
        h.ops_matching("create debugger#").is_empty(),
        "a debug container that may have run was created again: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// F340-R3-11: under an `OnFailure` pod, an app whose own restart policy is
/// `Always` restarts after every exit: when its sandbox is lost while it
/// sits on a clean exit, the sandbox is re-created and it runs again.
#[tokio::test(start_paused = true)]
async fn f340_r3_11_a_container_restart_policy_overrides_the_pods() {
    let h = Harness::start().await;
    h.rt.script("a", ContainerScript::exits_after(Duration::from_secs(1), 0));
    let mut a = container("a");
    a.restart_policy = Some("Always".to_owned());
    let mut p = pod("over", vec![a]);
    p.spec.restart_policy = "OnFailure".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("a restarted after exit 0", Duration::from_secs(120), || {
        h.pod("over").is_some_and(|p| {
            status_of(&p, "a").is_some_and(|s| s.restart_count >= 1 && s.state.running.is_none())
        })
    })
    .await;
    let sandboxes = h.ops_matching("create_sandbox").len();
    let runs = starts(&h, "a").len();
    h.rt.lose_sandbox(&uid);
    wait_until(
        "sandbox re-created, a runs again",
        Duration::from_secs(120),
        || h.ops_matching("create_sandbox").len() > sandboxes && starts(&h, "a").len() > runs,
    )
    .await;
    assert_ne!(
        h.pod("over").map(|p| p.status.phase),
        Some("Succeeded".to_owned())
    );
    h.kubelet.shutdown().await;
}

/// F340-R3-13: a pod with 256 sequential init containers and one app: the
/// app starts (no record count caps a pod's history).
#[tokio::test(start_paused = true)]
async fn f340_r3_13_256_init_containers_then_the_app() {
    let h = Harness::start().await;
    let mut p = pod("many", vec![container("app")]);
    p.spec.init_containers = (0..256)
        .map(|i| {
            let name = format!("i{i}");
            h.rt.script(
                &name,
                ContainerScript::exits_after(Duration::from_millis(10), 0),
            );
            container(&name)
        })
        .collect();
    h.create_pod(&p);
    wait_until("app running", Duration::from_secs(3_000), || {
        running(&h, "many", "app")
    })
    .await;
    h.kubelet.shutdown().await;
}

/// F-330 cross-ruling (a): the journal is reconciled against the runtime
/// before any status is published, the first included. A container that
/// exited while the kubelet was down is never published running again.
#[tokio::test(start_paused = true)]
async fn f340_r4_a_the_first_status_is_reconciled() {
    let (mut h, _store) = durable().await;
    let mut p = pod("job", vec![container("a"), container("b")]);
    p.spec.restart_policy = "OnFailure".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("a and b running", Duration::from_secs(30), || {
        running(&h, "job", "a") && running(&h, "job", "b")
    })
    .await;
    h.kubelet.shutdown().await;
    let id = h.containers_named(&uid, "a")[0].id.clone();
    h.rt.crash(&id, 0);
    let before = h.api.history::<v1::Pod>(NS, "job").len();
    start_kubelet(&mut h).await;
    wait_until("a reported completed", Duration::from_secs(60), || {
        h.pod("job").is_some_and(|p| {
            status_of(&p, "a").is_some_and(|s| {
                s.state
                    .terminated
                    .as_ref()
                    .is_some_and(|t| t.exit_code == 0)
            })
        })
    })
    .await;
    let stale = h
        .api
        .history::<v1::Pod>(NS, "job")
        .into_iter()
        .skip(before)
        .any(|p| status_of(&p, "a").is_some_and(|s| s.state.running.is_some()));
    assert!(!stale, "an unreconciled running status was published");
    h.kubelet.shutdown().await;
}

/// F-330 cross-ruling (b): a published termination is a hint, never
/// evidence. After a runtime wipe an `OnFailure` app published `Completed`
/// with no other record is restarted (upstream: no runtime status), and no
/// status is computed from the hint or from a recovery (never 255).
#[tokio::test(start_paused = true)]
async fn f340_r4_b_a_published_status_is_only_a_hint() {
    let mut h = Harness::start().await;
    let mut p = pod("job", vec![container("a")]);
    p.spec.restart_policy = "OnFailure".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("a running", Duration::from_secs(30), || {
        running(&h, "job", "a")
    })
    .await;
    h.kubelet.shutdown().await;
    let mut p = h.pod("job").expect("pod");
    for s in &mut p.status.container_statuses {
        if s.name == "a" {
            s.state = v1::ContainerState {
                terminated: Some(Box::new(v1::ContainerStateTerminated {
                    exit_code: 0,
                    reason: "Completed".to_owned(),
                    container_id: format!("rustkube://{}", container_id(&uid, "a", 0)),
                    ..v1::ContainerStateTerminated::default()
                })),
                ..v1::ContainerState::default()
            };
        }
    }
    h.api.force_update_status(&p).expect("published completed");
    let before = h.api.history::<v1::Pod>(NS, "job").len();
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    start_kubelet(&mut h).await;
    wait_until("a restarted", Duration::from_secs(120), || {
        starts(&h, "a").iter().any(|s| s == "start a#1")
    })
    .await;
    let guessed = h
        .api
        .history::<v1::Pod>(NS, "job")
        .into_iter()
        .skip(before)
        .any(|p| {
            status_of(&p, "a").is_some_and(|s| {
                [&s.state, &s.last_state]
                    .iter()
                    .any(|st| st.terminated.as_ref().is_some_and(|t| t.exit_code == 255))
            })
        });
    assert!(!guessed, "a status was computed from a recovery guess");
    h.kubelet.shutdown().await;
}

/// F-330 cross-ruling (c): once the 137 representation added 1 to
/// `restartCount`, the lost attempt is `restartCount - 1`: the replacement
/// starts as `restartCount` (attempt 3 after attempt 2 was lost), never
/// counted twice, even when only the published status survives.
#[tokio::test(start_paused = true)]
async fn f340_r4_c_a_lost_attempt_is_counted_once() {
    let mut h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    for attempt in 0..2 {
        wait_until("app running", Duration::from_secs(120), || {
            h.containers_named(&uid, "app")
                .iter()
                .any(|c| c.attempt == attempt && c.is_running())
        })
        .await;
        let id = container_id(&uid, "app", attempt);
        h.rt.crash(&id, 1);
    }
    wait_until("app#2 running, published", Duration::from_secs(300), || {
        h.pod("web").is_some_and(|p| {
            status_of(&p, "app").is_some_and(|s| s.restart_count == 2 && s.state.running.is_some())
        })
    })
    .await;
    h.kubelet.shutdown().await;
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    h.rt.fail_sandbox_creates(u32::MAX);
    start_kubelet(&mut h).await;
    wait_until("lost attempt counted", Duration::from_secs(120), || {
        h.pod("web").is_some_and(|p| {
            status_of(&p, "app").is_some_and(|s| {
                s.restart_count == 3
                    && s.last_state
                        .terminated
                        .as_ref()
                        .is_some_and(|t| t.message == MESSAGE_MISSING_WAS_RUNNING)
            })
        })
    })
    .await;
    // A new kubelet (no journal survives here) over a working runtime.
    h.kubelet.shutdown().await;
    h.rt.fail_sandbox_creates(0);
    start_kubelet(&mut h).await;
    wait_until("app replaced", Duration::from_secs(300), || {
        !starts(&h, "app").is_empty()
    })
    .await;
    assert_eq!(starts(&h, "app")[0], "start app#3", "{:?}", h.rt.op_names());
    wait_until("restartCount 3", Duration::from_secs(120), || {
        h.pod("web").is_some_and(|p| {
            status_of(&p, "app").is_some_and(|s| s.restart_count == 3 && s.state.running.is_some())
        })
    })
    .await;
    h.kubelet.shutdown().await;
}
