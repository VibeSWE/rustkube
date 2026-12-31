//! F-340 r5 (audit2 r4 F340-R4-*, coordinator ruling r5): the inventory
//! marker, the published-state matrix of an uninitialized journal, and the
//! targeted fixes. Every test is named after the finding it proves.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_api_meta::Status;
use rk_client_api::ClientError;
use rk_kubelet::Kubelet;
use rk_kubelet::checkpoint::{CheckpointDir, Origin};
use rk_kubelet::fake::{ContainerScript, FakeRuntime, FakeVerb};
use rk_kubelet::runtime::{ContainerInfo, PodRuntime};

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

// The scratch directory may itself be on tmpfs. Model an ext4 reboot
// explicitly for fresh inventory tests, leaving the tmpfs probe intact.
fn open_persistent(dir: &Path) -> CheckpointDir {
    CheckpointDir::open_with_statfs(dir, &|_| Ok(0xef53)).expect("persistent checkpoint dir")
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
    reboot(&mut h, Some(open_persistent(&tmp.path().join("b")))).await;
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
    drop(open_persistent(&fresh));
    drop(open_persistent(&fresh));
    reboot(&mut h, Some(open_persistent(&fresh))).await;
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
/// reboot is no wipe: nothing completed runs again. F340-R5-8: `/dev/shm`
/// is verified to be `tmpfs` independently of the kubelet's own probe
/// (required on CI; skipped elsewhere only when it is not).
#[tokio::test(start_paused = true)]
async fn f340_r4_1_a_tmpfs_directory_never_reruns() {
    let tmpfs = rk_mount::rustix::fs::statfs(Path::new("/dev/shm")).is_ok_and(|s| {
        #[allow(clippy::unnecessary_cast)]
        let t = s.f_type as i64;
        t == 0x0102_1994
    });
    if !tmpfs {
        assert!(
            std::env::var_os("CI").is_none(),
            "/dev/shm is not tmpfs on CI"
        );
        eprintln!("skipped: /dev/shm is not tmpfs here");
        return;
    }
    let shm = tempfile::tempdir_in("/dev/shm").expect("shm dir");
    let b = open(&shm.path().join("b"));
    assert_eq!(
        b.origin(),
        Origin::Volatile,
        "the kubelet's probe disagrees"
    );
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
            h.api.count(FakeVerb::PatchStatus, "pods"),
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

/// A container that restarts whatever it exits with (a sidecar).
fn sidecar(name: &str) -> v1::Container {
    let mut c = container(name);
    c.restart_policy = Some("Always".to_owned());
    c
}

/// Publishes `phase` and the given container states for pod `name`.
fn publish(h: &Harness, name: &str, phase: &str, states: &[(&str, v1::ContainerState)]) {
    let mut p = h.pod(name).expect("pod");
    phase.clone_into(&mut p.status.phase);
    for s in p
        .status
        .init_container_statuses
        .iter_mut()
        .chain(p.status.container_statuses.iter_mut())
    {
        if let Some((_, st)) = states.iter().find(|(n, _)| *n == s.name) {
            s.state = st.clone();
        }
    }
    h.api.force_update_status(&p).expect("publish");
}

fn terminated(code: i32) -> v1::ContainerState {
    v1::ContainerState {
        terminated: Some(Box::new(v1::ContainerStateTerminated {
            exit_code: code,
            reason: if code == 0 { "Completed" } else { "Error" }.to_owned(),
            ..v1::ContainerStateTerminated::default()
        })),
        ..v1::ContainerState::default()
    }
}

/// F340-R4-2: an `OnFailure` pod published `Running` whose only app
/// completed (0) and whose sidecar ran: with an empty runtime, its
/// generated phase is `Succeeded` — published before any sandbox or
/// container work, and nothing starts. Both with a fresh store (a full
/// wipe) and with a store without a marker (no journal for the pod).
#[tokio::test(start_paused = true)]
async fn f340_r4_2_a_generated_terminal_phase_starts_nothing() {
    for fresh in [true, false] {
        let mut h = Harness::start().await;
        let mut p = pod("job", vec![container("a")]);
        p.spec.restart_policy = "OnFailure".to_owned();
        p.spec.init_containers = vec![sidecar("side")];
        h.create_pod(&p);
        wait_until("a and side running", Duration::from_secs(60), || {
            running(&h, "job", "a") && running(&h, "job", "side")
        })
        .await;
        h.kubelet.shutdown().await;
        publish(&h, "job", "Running", &[("a", terminated(0))]);
        let store = if fresh {
            CheckpointDir::in_memory_fresh()
        } else {
            CheckpointDir::in_memory()
        };
        h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
        h.config.checkpoints = Some(Arc::new(store));
        h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
        h.kubelet.start().await.expect("start");
        wait_until("job succeeded", Duration::from_secs(120), || {
            h.pod("job").is_some_and(|p| p.status.phase == "Succeeded")
        })
        .await;
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(
            h.ops_matching("start ").is_empty() && h.ops_matching("create_sandbox").is_empty(),
            "fresh={fresh}: work started under a terminal phase: {:?}",
            h.rt.op_names()
        );
        h.kubelet.shutdown().await;
    }
}

/// F340-R4-3: a full wipe of a `Never` pod with a running sidecar, a
/// completed `done` and a never started `slow` (generated phase
/// `Pending`): the sandbox is created afresh, the sidecar and `done` run
/// once more.
#[tokio::test(start_paused = true)]
async fn f340_r4_3_a_sidecar_never_stalls_a_full_wipe() {
    let mut h = Harness::start_with({
        let mut cfg = config();
        cfg.checkpoints = Some(Arc::new(CheckpointDir::in_memory_fresh()));
        cfg
    })
    .await;
    h.rt.script(
        "done",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    h.images.fail_pulls("registry.local/slow:1.0", u32::MAX);
    let mut p = pod("job", vec![container("done"), container("slow")]);
    p.spec.restart_policy = "Never".to_owned();
    p.spec.init_containers = vec![sidecar("side")];
    h.create_pod(&p);
    wait_until(
        "done completed, side running",
        Duration::from_secs(60),
        || {
            running(&h, "job", "side")
                && h.pod("job").is_some_and(|p| {
                    status_of(&p, "done").is_some_and(|s| s.state.terminated.is_some())
                })
        },
    )
    .await;
    reboot(&mut h, Some(CheckpointDir::in_memory_fresh())).await;
    h.rt.script(
        "done",
        ContainerScript::exits_after(Duration::from_secs(600), 0),
    );
    wait_until("side and done ran again", Duration::from_secs(300), || {
        !starts(&h, "side").is_empty() && !starts(&h, "done").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(
        starts(&h, "done"),
        ["start done#0"],
        "{:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// F340-R4-4: an `OnFailure` job's exit 0 was journaled but its status
/// update failed; then the node lost power. With the API back and an empty
/// runtime, the durable real exit converges: `Succeeded`, nothing restarts.
#[tokio::test(start_paused = true)]
async fn f340_r4_4_a_durable_exit_converges_after_a_lost_publication() {
    let store = Arc::new(CheckpointDir::in_memory());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&store));
    let mut h = Harness::start_with(cfg).await;
    h.rt.script(
        "done",
        ContainerScript::exits_after(Duration::from_secs(5), 0),
    );
    let mut p = pod("job", vec![container("done")]);
    p.spec.restart_policy = "OnFailure".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("done running, published", Duration::from_secs(60), || {
        running(&h, "job", "done")
    })
    .await;
    for _ in 0..20_000 {
        h.api.inject_fault(
            FakeVerb::PatchStatus,
            "pods",
            ClientError::from_status(Status::internal_error("status blocked")),
        );
    }
    let writes = h.api.count(FakeVerb::PatchStatus, "pods");
    wait_until(
        "exit listed, a write tried",
        Duration::from_secs(60),
        || {
            h.containers_named(&uid, "done")
                .iter()
                .any(ContainerInfo::succeeded)
                && h.api.count(FakeVerb::PatchStatus, "pods") > writes + 1
        },
    )
    .await;
    assert!(running(&h, "job", "done"), "the exit was published");
    h.kubelet.shutdown().await;
    h.api.clear_faults();
    reboot(&mut h, None).await;
    wait_until("job succeeded", Duration::from_secs(120), || {
        h.pod("job").is_some_and(|p| {
            p.status.phase == "Succeeded"
                && status_of(&p, "done").is_some_and(|s| {
                    s.state
                        .terminated
                        .as_ref()
                        .is_some_and(|t| t.exit_code == 0)
                })
        })
    })
    .await;
    assert!(starts(&h, "done").is_empty(), "{:?}", h.rt.op_names());
    h.kubelet.shutdown().await;
}

/// F340-R4-5: `a` exits 0 right after its start reply, `b` loses its start
/// reply while running; the listing taken for `b`'s lost start shows `a`'s
/// exit. The node loses power while `c`'s image pull blocks (before any
/// end-of-sync write): `a` never runs again, `b` restarts.
#[tokio::test(start_paused = true)]
async fn f340_r4_5_a_lost_start_listing_keeps_a_siblings_exit() {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&store));
    let mut h = Harness::start_with(cfg).await;
    drop(h.rt.take_events());
    h.rt.script(
        "a",
        ContainerScript::exits_after(Duration::from_secs(3_600), 0),
    );
    h.rt.exit_after_start_replies("a", 1);
    h.rt.lose_start_replies("b", 1);
    h.images
        .delay_pulls("registry.local/c:1.0", Duration::from_secs(3_600));
    let mut p = pod("job", vec![container("a"), container("b"), container("c")]);
    p.spec.restart_policy = "OnFailure".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until(
        "a exited, b started, c pulling",
        Duration::from_secs(60),
        || {
            h.containers_named(&uid, "a")
                .iter()
                .any(ContainerInfo::succeeded)
                && !starts(&h, "b").is_empty()
                && h.images.pulls().iter().any(|i| i == "registry.local/c:1.0")
        },
    )
    .await;
    // The power cut: nothing written from here on is durable (a graceful
    // shutdown would let the blocked sync finish and write its status).
    store.set_fail_writes(true);
    h.kubelet.shutdown().await;
    store.set_fail_writes(false);
    h.images.delay_pulls("registry.local/c:1.0", Duration::ZERO);
    reboot(&mut h, None).await;
    wait_until("b restarted", Duration::from_secs(120), || {
        !starts(&h, "b").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(
        starts(&h, "a").is_empty(),
        "a sibling's listed exit was lost: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// F340-R4-6: `done` exits 0 right after its start reply; its intent was
/// written, the end-of-sync journal write fails. No status showing that
/// exit is published before a write succeeds; once storage is back the
/// exit is published, and after a power cut `done` never runs again.
#[tokio::test(start_paused = true)]
async fn f340_r4_6_a_failed_flush_publishes_nothing() {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&store));
    let mut h = Harness::start_with(cfg).await;
    h.rt.script(
        "done",
        ContainerScript::exits_after(Duration::from_secs(3_600), 0),
    );
    h.rt.exit_after_start_replies("done", 1);
    // The local intent is first durable as unissued, then spent before
    // Start. Fail the following write, which records the actual exit.
    store.fail_writes_of(rk_kubelet::prior_checkpoint::PRIOR_FILE, 2);
    let mut p = pod("job", vec![container("done")]);
    p.spec.restart_policy = "OnFailure".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("done started", Duration::from_secs(60), || {
        !starts(&h, "done").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(h.op_index("exited done#0 code=0").is_some());
    let saved = super::f340_r8::read_entry(&store, &uid, "done");
    assert_eq!(
        saved.current.phase,
        rk_kubelet::container_journal::Phase::Intent
    );
    assert!(!saved.unstarted && saved.current.exit.is_none());
    let published = |h: &Harness| {
        h.api
            .history::<v1::Pod>(crate::harness::NS, "job")
            .into_iter()
            .any(|p| {
                status_of(&p, "done").is_some_and(|s| {
                    s.state
                        .terminated
                        .as_ref()
                        .is_some_and(|t| t.exit_code == 0)
                })
            })
    };
    assert!(
        !published(&h),
        "an exit was published before it was durable"
    );
    store.fail_writes_of(rk_kubelet::prior_checkpoint::PRIOR_FILE, u32::MAX);
    wait_until("exit published", Duration::from_secs(300), || published(&h)).await;
    reboot(&mut h, None).await;
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(
        starts(&h, "done"),
        Vec::<String>::new(),
        "{:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// F340-R4-8: a `Never` app's record is left `Created` (never started)
/// while the kubelet is down; on recovery its image pull fails once. The
/// record (and its retry) survives the failed setup: once the image is
/// back the app runs, exactly once.
#[tokio::test(start_paused = true)]
async fn f340_r4_8_an_unstarted_orphan_keeps_its_retry() {
    use rk_kubelet::runtime::{ContainerConfig, ContainerRunState, PodRuntime, container_id};
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&store));
    let mut h = Harness::start_with(cfg).await;
    h.images.fail_pulls("registry.local/once:1.0", u32::MAX);
    let mut p = pod("job", vec![container("keep"), container("once")]);
    p.spec.restart_policy = "Never".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("keep running", Duration::from_secs(60), || {
        running(&h, "job", "keep")
    })
    .await;
    h.kubelet.shutdown().await;
    let id = container_id(&uid, "once", 0);
    h.rt.create_container(&ContainerConfig {
        pod_uid: uid.clone(),
        pod_name: "job".to_owned(),
        pod_namespace: crate::harness::NS.to_owned(),
        name: "once".to_owned(),
        attempt: 0,
        id: id.clone(),
        ..ContainerConfig::default()
    })
    .await
    .expect("created");
    assert!(
        h.containers_named(&uid, "once")
            .iter()
            .any(|x| x.state == ContainerRunState::Created)
    );
    h.images.fail_pulls("registry.local/once:1.0", 1);
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("start");
    wait_until("once runs", Duration::from_secs(300), || {
        running(&h, "job", "once")
    })
    .await;
    assert_eq!(
        starts(&h, "once"),
        ["start once#0"],
        "{:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

fn rule(action: &str, code: i32) -> v1::ContainerRestartRule {
    v1::ContainerRestartRule {
        action: action.to_owned(),
        exit_codes: Some(Box::new(v1::ContainerRestartRuleOnExitCodes {
            operator: "In".to_owned(),
            values: vec![code],
        })),
    }
}

/// F340-R4-12: an `OnFailure` pod's regular init container overridden to
/// `Never` turns CRI-unknown; on the stop it exits 0 at once (before the
/// stop returns). Upstream
/// counts the unknown init as failed (kuberuntime_container.go:1244-1262):
/// the app never starts and the pod fails — also with a `Restart` rule for
/// code 1 (no exit code is fabricated for the rule).
#[tokio::test(start_paused = true)]
async fn f340_r4_12_an_unknown_never_init_never_authorizes_the_app() {
    for with_rule in [false, true] {
        let h = Harness::start().await;
        let mut setup = container("setup");
        setup.restart_policy = Some("Never".to_owned());
        if with_rule {
            setup.restart_policy_rules = vec![rule("Restart", 1)];
        }
        let mut p = pod("init", vec![container("app")]);
        p.spec.restart_policy = "OnFailure".to_owned();
        p.spec.init_containers = vec![setup];
        let uid = h.create_pod(&p).metadata.uid;
        wait_until("setup running", Duration::from_secs(60), || {
            h.containers_named(&uid, "setup")
                .iter()
                .any(ContainerInfo::is_running)
        })
        .await;
        let id = h.containers_named(&uid, "setup")[0].id.clone();
        // CRI shows it unknown at the sync, and exited 0 at once on the
        // stop, before any relist (the audit's proof).
        h.rt.exit_unknown_on_stop(&id, 0);
        h.rt.set_unknown(&id);
        wait_until("unknown setup stopped", Duration::from_secs(60), || {
            !h.ops_matching("stop_unknown setup#0").is_empty()
        })
        .await;
        wait_until("pod failed", Duration::from_secs(120), || {
            h.pod("init").is_some_and(|p| p.status.phase == "Failed")
        })
        .await;
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert!(
            starts(&h, "app").is_empty() && starts(&h, "setup") == ["start setup#0"],
            "rule={with_rule}: {:?}",
            h.rt.op_names()
        );
        h.kubelet.shutdown().await;
    }
}

/// F340-R4-13: a pod-`Always` app overridden to `Never` with a
/// `RestartAllContainers` rule for exit 42 exits 42: never a final exit —
/// it runs again and the pod never fails.
#[tokio::test(start_paused = true)]
async fn f340_r4_13_a_restart_all_rule_is_a_restart() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(1), 42),
    );
    let mut app = container("app");
    app.restart_policy = Some("Never".to_owned());
    app.restart_policy_rules = vec![rule("RestartAllContainers", 42)];
    h.create_pod(&pod("svc", vec![app]));
    wait_until("app ran again", Duration::from_secs(300), || {
        starts(&h, "app").iter().any(|s| s == "start app#1")
    })
    .await;
    assert_ne!(
        h.pod("svc").map(|p| p.status.phase),
        Some("Failed".to_owned())
    );
    h.kubelet.shutdown().await;
}

/// F340-R5-FAILED-LISTING-SEED: an imported `Always` pod whose sandbox is
/// never created here (its volume setup keeps failing) is reported as
/// upstream reports a vanished running container: `waiting`, `lastState`
/// 137 `ContainerStatusUnknown`, `restartCount` 3. A kubelet restart with
/// no durable history, first over a failing runtime listing, then a
/// working one, never turns that counted lost attempt into an observed
/// exit (`terminated` 137, `restartCount` 2): upstream keeps a non-
/// terminated old status's `restartCount` and `lastState`
/// (kubelet_pods.go:2582-2590) and leaves it `waiting` (:2642).
#[tokio::test(start_paused = true)]
async fn f340_r5_a_counted_lost_attempt_is_never_seeded_as_an_exit() {
    use rk_api_meta::wellknown::Time;
    let mut h = Harness::build(config());
    let mut p = pod("web", vec![container("app")]);
    p.status.phase = "Running".to_owned();
    p.status.container_statuses = vec![v1::ContainerStatus {
        name: "app".to_owned(),
        image: "registry.local/app:1.0".to_owned(),
        container_id: "containerd://0123456789abcdef".to_owned(),
        restart_count: 2,
        ready: true,
        started: Some(true),
        state: v1::ContainerState {
            running: Some(Box::new(v1::ContainerStateRunning {
                started_at: Time::from_unix(1_600_000_000, 0),
            })),
            ..v1::ContainerState::default()
        },
        ..v1::ContainerStatus::default()
    }];
    let uid = h.create_pod(&p).metadata.uid;
    h.vols.fail_setups(1_000_000);
    // Hold this sync between its first publication and the status write
    // after failed setup. The worker still has the imported Running pod.
    h.vols.block_setups(true);
    h.kubelet.start().await.expect("start");
    let app = |h: &Harness| h.pod("web").and_then(|p| status_of(&p, "app").cloned());
    let counted = |h: &Harness| {
        app(h).is_some_and(|s| {
            s.restart_count == 3
                && s.state.waiting.is_some()
                && s.last_state
                    .terminated
                    .as_ref()
                    .is_some_and(|t| t.exit_code == 137 && t.reason == "ContainerStatusUnknown")
        })
    };
    let paused_after_count =
        h.vols.wait_setup_blocked(Duration::from_secs(60)).await && counted(&h);
    let failures = h.rt.list_containers_failures();
    h.rt.fail_container_listing_of(&uid, true);
    h.vols.block_setups(false);
    assert!(
        paused_after_count,
        "the lost attempt was not counted before setup"
    );
    wait_until("post-setup listing failed", Duration::from_secs(60), || {
        h.rt.list_containers_failures() > failures
    })
    .await;
    assert!(
        counted(&h),
        "failed relist restored stale status: {:?}",
        app(&h)
    );
    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(counted(&h), "listing failing: {:?}", app(&h));
    h.rt.fail_container_listing_of(&uid, false);
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(counted(&h), "listing recovered: {:?}", app(&h));
    assert_eq!(
        h.pod("web").map(|p| p.status.phase).as_deref(),
        Some("Running")
    );
    h.kubelet.shutdown().await;
}
