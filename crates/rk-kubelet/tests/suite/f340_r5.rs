//! F-340 r5 (audit2 r4 F340-R4-*, coordinator ruling r5): the inventory
//! marker, the published-state matrix of an uninitialized journal, and the
//! targeted fixes. Every test is named after the finding it proves.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rk_kubelet::Kubelet;
use rk_kubelet::checkpoint::{CheckpointDir, Origin};
use rk_kubelet::fake::{ContainerScript, FakeRuntime, FakeVerb};

use crate::harness::{Harness, config, container, pod, status_of, wait_until};

fn starts(h: &Harness, name: &str) -> Vec<String> {
    h.ops_matching(&format!("start {name}#"))
        .into_iter()
        .map(|o| o.op)
        .collect()
}

fn open(dir: &Path) -> CheckpointDir {
    CheckpointDir::open(dir).expect("checkpoint dir")
}

/// A kubelet over the real checkpoint directory `dir`.
async fn on_dir(dir: &Path) -> Harness {
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::new(open(dir)));
    Harness::start_with(cfg).await
}

/// The node comes back with an empty runtime; the kubelet is restarted over
/// `store` (none: the same store).
async fn reboot(h: &mut Harness, store: Option<CheckpointDir>) {
    h.kubelet.shutdown().await;
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    if let Some(store) = store {
        h.config.checkpoints = Some(Arc::new(store));
    }
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("start");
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
    p.spec.restart_policy = "Never".to_owned();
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

async fn assert_no_replay(h: &Harness, what: &str) {
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert!(
        starts(h, "done").is_empty(),
        "{what}: a completed Never container ran again: {:?}",
        h.rt.op_names()
    );
    assert!(
        !h.has_event("ContainerHistoryLost", ""),
        "{what}: classified as a full wipe"
    );
}

async fn assert_reran(h: &Harness, what: &str) {
    h.rt.script(
        "done",
        ContainerScript::exits_after(Duration::from_secs(5), 0),
    );
    wait_until(what, Duration::from_secs(120), || {
        !starts(h, "done").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(starts(h, "done"), ["start done#0"], "{what}");
    assert!(
        h.has_event("ContainerHistoryLost", "containers done run again"),
        "{what}: the full wipe was not reported"
    );
}

/// F340-R4-1 (ruling r5 (2), user decision): the whole checkpoint directory
/// is gone and the runtime is empty: the directory is created fresh and the
/// completed `Never` container runs once more.
#[tokio::test(start_paused = true)]
async fn f340_r4_1_an_absent_directory_reruns() {
    let tmp = tempfile::tempdir().unwrap();
    let mut h = on_dir(&tmp.path().join("a")).await;
    partly_done_never_pod(&h).await;
    reboot(&mut h, Some(open(&tmp.path().join("b")))).await;
    assert_reran(&h, "absent directory: done ran again").await;
    h.kubelet.shutdown().await;
}

/// F340-R4-1: a crash after the fresh directory (and its marker) was made
/// and before any pod was seeded, twice: the reopened directory is still
/// fresh, and the completed `Never` container runs once more.
#[tokio::test(start_paused = true)]
async fn f340_r4_1_a_crash_before_the_seed_stays_fresh() {
    let tmp = tempfile::tempdir().unwrap();
    let mut h = on_dir(&tmp.path().join("a")).await;
    partly_done_never_pod(&h).await;
    let fresh = tmp.path().join("b");
    drop(open(&fresh));
    drop(open(&fresh));
    reboot(&mut h, Some(open(&fresh))).await;
    assert_reran(&h, "crash before the seed: done ran again").await;
    h.kubelet.shutdown().await;
}

/// F340-R4-1: an earlier release's directory (present, no marker, no
/// history) with an empty runtime is conservative on every open: nothing
/// completed runs again across two reopens.
#[tokio::test(start_paused = true)]
async fn f340_r4_1_an_rc16_directory_never_reruns() {
    let tmp = tempfile::tempdir().unwrap();
    let mut h = on_dir(&tmp.path().join("a")).await;
    partly_done_never_pod(&h).await;
    let rc16 = tmp.path().join("rc16");
    std::fs::create_dir_all(&rc16).unwrap();
    for _ in 0..2 {
        reboot(&mut h, Some(open(&rc16))).await;
        assert_no_replay(&h, "rc16 directory").await;
    }
    h.kubelet.shutdown().await;
}

/// F340-R4-1: a checkpoint directory on `tmpfs` that is absent after the
/// reboot is no wipe: nothing completed runs again.
#[tokio::test(start_paused = true)]
async fn f340_r4_1_a_tmpfs_directory_never_reruns() {
    let Ok(shm) = tempfile::tempdir_in("/dev/shm") else {
        eprintln!("skipped: no /dev/shm");
        return;
    };
    let b = open(&shm.path().join("b"));
    if b.origin() != Origin::Volatile {
        eprintln!("skipped: /dev/shm is not tmpfs here");
        return;
    }
    let mut h = on_dir(&shm.path().join("a")).await;
    partly_done_never_pod(&h).await;
    reboot(&mut h, Some(b)).await;
    assert_no_replay(&h, "tmpfs directory").await;
    h.kubelet.shutdown().await;
}

fn running(h: &Harness, pod: &str, name: &str) -> bool {
    h.pod(pod)
        .and_then(|p| status_of(&p, name).map(|s| s.state.running.is_some()))
        == Some(true)
}

/// F340-R4-15: with a damaged history and an empty runtime, a completed
/// regular init container of an `OnFailure` pod is held (never run again,
/// `ContainerHistoryUncertain`), the interrupted app restarts under its
/// policy, and the hold survives another crash.
#[tokio::test(start_paused = true)]
async fn f340_r4_15_damaged_history_holds_a_completed_init() {
    let store = Arc::new(CheckpointDir::in_memory());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&store));
    let mut h = Harness::start_with(cfg).await;
    h.rt.script(
        "setup",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    let mut p = pod("init", vec![container("app")]);
    p.spec.restart_policy = "OnFailure".to_owned();
    p.spec.init_containers = vec![container("setup")];
    h.create_pod(&p);
    wait_until("setup done, app running", Duration::from_secs(60), || {
        running(&h, "init", "app")
            && h.pod("init").is_some_and(|p| {
                status_of(&p, "setup").is_some_and(|s| {
                    s.state
                        .terminated
                        .as_ref()
                        .is_some_and(|t| t.exit_code == 0)
                })
            })
    })
    .await;
    let held = |h: &Harness| {
        h.pod("init").is_some_and(|p| {
            p.status.conditions.iter().any(|c| {
                c.type_ == "rustkube.io/ContainerHistoryUncertain"
                    && c.status == "True"
                    && c.message.contains("setup")
            })
        })
    };
    for round in 0..2 {
        h.kubelet.shutdown().await;
        h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
        if round == 0 {
            // Damaged while the kubelet is down: the next start finds no
            // history (round 1 then reopens the history round 0 seeded).
            store
                .store(rk_kubelet::prior_checkpoint::PRIOR_FILE, b"v2\ntorn\n")
                .expect("damage");
        }
        h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
        h.kubelet.start().await.expect("start");
        wait_until("app restarted", Duration::from_secs(120), || {
            running(&h, "init", "app")
        })
        .await;
        for _ in 0..60 {
            if held(&h) {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(
            held(&h),
            "round {round}: setup not held: conditions {:?}, setup {:?}, app {:?}, \
             status writes {}, events {:?}, ops {:?}",
            h.pod("init").map(|p| p.status.conditions),
            h.pod("init").and_then(|p| status_of(&p, "setup").cloned()),
            h.pod("init").and_then(|p| status_of(&p, "app").cloned()),
            h.api.count(FakeVerb::UpdateStatus, "pods"),
            h.events()
                .iter()
                .map(|e| format!("{}: {}", e.reason, e.message))
                .collect::<Vec<_>>(),
            h.rt.op_names()
        );
        assert!(
            starts(&h, "setup").is_empty(),
            "round {round}: a completed init ran again: {:?}",
            h.rt.op_names()
        );
    }
    h.kubelet.shutdown().await;
}

/// Ruling r5 (1), matrix row `running` × one-shot: a pod with no journal
/// whose `Never` container was published running, with an empty runtime,
/// starts nothing; the missing container renders upstream's 137 and the
/// pod goes `Failed`.
#[tokio::test(start_paused = true)]
async fn f340_r5_matrix_a_running_never_container_is_never_restarted() {
    let mut h = Harness::start().await;
    let mut p = pod("job", vec![container("a")]);
    p.spec.restart_policy = "Never".to_owned();
    h.create_pod(&p);
    wait_until("a running", Duration::from_secs(30), || {
        running(&h, "job", "a")
    })
    .await;
    reboot(&mut h, Some(CheckpointDir::in_memory())).await;
    wait_until("job failed", Duration::from_secs(120), || {
        h.pod("job").is_some_and(|p| {
            p.status.phase == "Failed"
                && status_of(&p, "a").is_some_and(|s| {
                    s.last_state
                        .terminated
                        .as_ref()
                        .is_some_and(|t| t.exit_code == 137)
                })
        })
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    // The rebooted runtime's log: nothing was started again.
    assert!(starts(&h, "a").is_empty(), "{:?}", h.rt.op_names());
    h.kubelet.shutdown().await;
}

/// Ruling r5 (1), matrix rows `terminated` n ≠ 0: with no journal and an
/// empty runtime, a failed container overridden to `Never` is held, a
/// failed `OnFailure` one restarts, and a completed `Always` one restarts
/// (a hold never stops a container that always restarts).
#[tokio::test(start_paused = true)]
async fn f340_r5_matrix_published_exits_by_policy() {
    let mut h = Harness::start().await;
    for (name, code) in [("once", 1), ("again", 1)] {
        h.rt.script(
            name,
            ContainerScript::exits_after(Duration::from_secs(1), code),
        );
    }
    let mut once = container("once");
    once.restart_policy = Some("Never".to_owned());
    let mut p = pod("job", vec![once, container("again")]);
    p.spec.restart_policy = "OnFailure".to_owned();
    h.create_pod(&p);
    h.rt.script(
        "loop",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    h.create_pod(&pod("svc", vec![container("loop")]));
    wait_until("exits published", Duration::from_secs(60), || {
        h.pod("job")
            .is_some_and(|p| status_of(&p, "once").is_some_and(|s| s.state.terminated.is_some()))
            && h.pod("svc").is_some_and(|p| {
                status_of(&p, "loop").is_some_and(|s| {
                    s.state.terminated.is_some() || s.last_state.terminated.is_some()
                })
            })
    })
    .await;
    let before_again = starts(&h, "again").len();
    let before_loop = starts(&h, "loop").len();
    reboot(&mut h, Some(CheckpointDir::in_memory())).await;
    h.rt.script(
        "again",
        ContainerScript::exits_after(Duration::from_secs(600), 0),
    );
    h.rt.script(
        "loop",
        ContainerScript::exits_after(Duration::from_secs(600), 0),
    );
    wait_until("again and loop restarted", Duration::from_secs(600), || {
        !starts(&h, "again").is_empty() && !starts(&h, "loop").is_empty()
    })
    .await;
    assert!(
        starts(&h, "once").is_empty(),
        "a failed Never container ran again: {:?} (before: again {before_again}, loop {before_loop})",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}
