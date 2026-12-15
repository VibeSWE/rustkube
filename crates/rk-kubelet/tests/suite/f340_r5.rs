//! F-340 r5 (audit2 r4 F340-R4-*, coordinator ruling r5): the inventory
//! marker, the published-state matrix of an uninitialized journal, and the
//! targeted fixes. Every test is named after the finding it proves.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rk_kubelet::Kubelet;
use rk_kubelet::checkpoint::{CheckpointDir, Origin};
use rk_kubelet::fake::{ContainerScript, FakeRuntime};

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
