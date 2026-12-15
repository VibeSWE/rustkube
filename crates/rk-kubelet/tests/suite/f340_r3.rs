//! F-340 r3 (audit2 F340-R2-1..8): the container journal is the one source
//! of a pod's container history — seeded from the published status before
//! anything can overwrite it, written before every start and stop, advanced
//! only by positive evidence, and carried across kubelet restarts, runtime
//! wipes and failed sandbox creations.

use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_api_meta::Status;
use rk_client_api::ClientError;
use rk_kubelet::Kubelet;
use rk_kubelet::checkpoint::CheckpointDir;
use rk_kubelet::fake::{ContainerScript, FakeRuntime, FakeVerb};
use rk_kubelet::prior_checkpoint::PRIOR_FILE;

use crate::harness::{Harness, config, container, pod, status_of, wait_until};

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

/// F340-R2-1: a `Never` pod whose init container completed while its app
/// never existed (image unavailable) loses its sandbox: no replacement
/// sandbox, and the completed init container never runs again.
#[tokio::test(start_paused = true)]
async fn f340_r2_1_a_partly_initialized_never_pod_runs_nothing_again() {
    let (h, _store) = durable().await;
    h.rt.script(
        "init",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    h.images.fail_pulls("registry.local/app:1.0", u32::MAX);
    let mut p = pod("job", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    p.spec.init_containers = vec![container("init")];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until(
        "init completed, app waiting on its image",
        Duration::from_secs(60),
        || {
            h.pod("job").is_some_and(|p| {
                p.status.init_container_statuses.iter().any(|s| {
                    s.state
                        .terminated
                        .as_ref()
                        .is_some_and(|t| t.exit_code == 0)
                }) && status_of(&p, "app").is_some_and(|s| s.state.waiting.is_some())
            })
        },
    )
    .await;
    h.rt.lose_sandbox(&uid);
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(
        starts(&h, "init"),
        ["start init#0"],
        "completed init ran again in a replacement sandbox: {:?}",
        h.rt.op_names()
    );
    assert_eq!(
        h.ops_matching(&format!("create_sandbox {uid}")).len(),
        1,
        "a replacement sandbox was created for a Never pod: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// F340-R2-2: after a power cut the first sandbox creation fails and its
/// status is published before the kubelet restarts again. That status
/// keeps the debug container's published history: it is never created
/// again.
#[tokio::test(start_paused = true)]
async fn f340_r2_2_a_failed_sandbox_creation_keeps_the_published_history() {
    let mut h = Harness::start().await;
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
    wait_until("first failed creation", Duration::from_secs(60), || {
        h.has_event("FailedCreatePodSandBox", "")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    h.kubelet.shutdown().await;
    h.rt.fail_sandbox_creates(0);
    start_kubelet(&mut h).await;
    wait_until("sandbox created again", Duration::from_secs(120), || {
        !h.ops_matching("create_sandbox").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(
        h.ops_matching("create debugger#").is_empty(),
        "debug container created again after a failed sandbox creation: {:?}",
        h.rt.op_names()
    );
    assert_eq!(
        starts(&h, "app"),
        ["start app#1"],
        "the app did not continue its published history: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// F340-R2-3: an `OnFailure` container completed in its second attempt
/// (after a sandbox loss) stays completed after a runtime wipe: the saved
/// history advanced past the older attempt.
#[tokio::test(start_paused = true)]
async fn f340_r2_3_a_newer_completed_attempt_wins_over_an_older_one() {
    let (mut h, _store) = durable().await;
    let mut p = pod("mixed", vec![container("a"), container("b")]);
    p.spec.restart_policy = "OnFailure".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("a and b running", Duration::from_secs(30), || {
        running(&h, "mixed", "a") && running(&h, "mixed", "b")
    })
    .await;
    h.rt.script("a", ContainerScript::exits_after(Duration::from_secs(1), 0));
    h.rt.lose_sandbox(&uid);
    wait_until(
        "a#1 completed, b#1 running, published",
        Duration::from_secs(120),
        || {
            h.pod("mixed").is_some_and(|p| {
                status_of(&p, "a").is_some_and(|s| {
                    s.restart_count == 1
                        && s.state
                            .terminated
                            .as_ref()
                            .is_some_and(|t| t.exit_code == 0)
                }) && status_of(&p, "b")
                    .is_some_and(|s| s.restart_count == 1 && s.state.running.is_some())
            })
        },
    )
    .await;
    power_cut(&mut h, &[]).await;
    wait_until(
        "b replaced after the wipe",
        Duration::from_secs(120),
        || !starts(&h, "b").is_empty(),
    )
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(
        starts(&h, "a").is_empty(),
        "completed OnFailure container ran again after the runtime wipe: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// F340-R2-4: the history checkpoint is damaged at kubelet start and the
/// kubelet crashes after the first recovery write. Neither one-shot
/// container of the uncertain `Never` pod (both published running, either
/// may have completed) runs again after the next start. (Since r4 an
/// uncertain `OnFailure` container restarts, as upstream: F340-R3-7.)
#[tokio::test(start_paused = true)]
async fn f340_r2_4_a_crash_during_recovery_keeps_the_pod_uncertain() {
    let (mut h, store) = durable().await;
    let mut p = pod("pair", vec![container("a"), container("b")]);
    p.spec.restart_policy = "Never".to_owned();
    h.create_pod(&p);
    wait_until("a and b running", Duration::from_secs(30), || {
        running(&h, "pair", "a") && running(&h, "pair", "b")
    })
    .await;
    h.kubelet.shutdown().await;
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    store.store(PRIOR_FILE, b"v2\ntorn\n").expect("damage");
    store.fail_writes_after(1);
    start_kubelet(&mut h).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    h.kubelet.shutdown().await;
    store.fail_writes_after(u32::MAX);
    start_kubelet(&mut h).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(
        starts(&h, "a").is_empty() && starts(&h, "b").is_empty(),
        "a container of an uncertain pod ran after a crash during recovery: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// F340-R2-6: the kubelet restarts over a not-ready sandbox whose
/// `OnFailure` app still runs and exits 0 on `SIGTERM`. The kubelet stopped
/// it while it ran: it is replaced.
#[tokio::test(start_paused = true)]
async fn f340_r2_6_a_running_app_stopped_with_its_stale_sandbox_is_replaced() {
    let (mut h, _store) = durable().await;
    h.rt.script(
        "app",
        ContainerScript::default().exiting_cleanly_on_sigterm(),
    );
    let mut p = pod("svc", vec![container("app")]);
    p.spec.restart_policy = "OnFailure".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("app running", Duration::from_secs(30), || {
        running(&h, "svc", "app")
    })
    .await;
    h.kubelet.shutdown().await;
    h.rt.fail_sandbox_keeping_containers(&uid);
    start_kubelet(&mut h).await;
    wait_until(
        "app replaced in a new sandbox",
        Duration::from_secs(120),
        || starts(&h, "app").iter().any(|s| s == "start app#1"),
    )
    .await;
    h.kubelet.shutdown().await;
}

/// F340-R2-7: a debug container starts while no status reaches the API;
/// then the runtime is wiped and the kubelet restarts over the old API
/// object. The start was recorded before it was issued: it never runs
/// again.
#[tokio::test(start_paused = true)]
async fn f340_r2_7_a_start_is_recorded_before_it_is_issued() {
    let (mut h, _store) = durable().await;
    h.create_pod(&pod("web", vec![container("app")]));
    wait_until("app running", Duration::from_secs(30), || {
        running(&h, "web", "app")
    })
    .await;
    for _ in 0..20_000 {
        h.api.inject_fault(
            FakeVerb::UpdateStatus,
            "pods",
            ClientError::from_status(Status::internal_error("status blocked")),
        );
    }
    add_debugger(&h, "web");
    wait_until("debugger started", Duration::from_secs(60), || {
        !starts(&h, "debugger").is_empty()
    })
    .await;
    power_cut(&mut h, &[]).await;
    wait_until("app restarted", Duration::from_secs(120), || {
        !starts(&h, "app").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(
        starts(&h, "debugger").is_empty() && h.ops_matching("create debugger#").is_empty(),
        "debug container ran again after a runtime wipe: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// F340-R2-8: an `OnFailure` container failed (#0); the node loses power
/// and the next boot recovers it from that failed attempt. The recovery
/// start of #1 commits, the container exits 0 at once, and the start reply
/// is lost: the runtime lists it exited. That real exit is kept, never
/// removed and run again from the failed #0.
#[tokio::test(start_paused = true)]
async fn f340_r2_8_an_ambiguous_start_keeps_the_real_exit() {
    let (mut h, _store) = durable().await;
    h.rt.script("a", ContainerScript::exits_after(Duration::from_secs(1), 1));
    let mut p = pod("job", vec![container("a")]);
    p.spec.restart_policy = "OnFailure".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("a#0 failed, published", Duration::from_secs(60), || {
        h.pod("job").is_some_and(|p| {
            status_of(&p, "a").is_some_and(|s| {
                s.last_state
                    .terminated
                    .as_ref()
                    .or(s.state.terminated.as_ref())
                    .is_some_and(|t| t.exit_code == 1)
            })
        })
    })
    .await;
    h.kubelet.shutdown().await;
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    h.rt.script("a", ContainerScript::exits_after(Duration::from_secs(1), 0));
    h.rt.exit_before_lost_start_replies("a", 1);
    start_kubelet(&mut h).await;
    wait_until("a recovered", Duration::from_secs(120), || {
        !starts(&h, "a").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(300)).await;
    let started = starts(&h, "a");
    assert_eq!(
        started.len(),
        1,
        "the completed attempt was removed and run again: {:?}",
        h.rt.op_names()
    );
    assert!(
        h.containers_named(&uid, "a")
            .iter()
            .any(|c| c.exit.as_ref().is_some_and(|e| e.code == 0)),
        "the real exit 0 of the recovery attempt was deleted: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}
