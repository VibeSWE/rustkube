//! F-340 r6 (audit2 r5 F340-R5-*): one failing-before test per finding,
//! each named after the finding it proves.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_api_meta::{Quantity, Status};
use rk_client_api::ClientError;
use rk_kubelet::Kubelet;
use rk_kubelet::checkpoint::CheckpointDir;
use rk_kubelet::fake::{ContainerScript, FakeRuntime, FakeVerb};
use rk_kubelet::runtime::{
    ContainerConfig, ContainerInfo, ContainerRunState, PodRuntime, container_id,
};

use crate::harness::{Harness, NS, condition, config, container, pod, status_of, wait_until};

pub(super) fn starts(h: &Harness, name: &str) -> Vec<String> {
    h.ops_matching(&format!("start {name}#"))
        .into_iter()
        .map(|o| o.op)
        .collect()
}

pub(super) fn running(h: &Harness, pod: &str, name: &str) -> bool {
    h.pod(pod)
        .and_then(|p| status_of(&p, name).map(|s| s.state.running.is_some()))
        == Some(true)
}

/// A kubelet over `store`, started.
pub(super) async fn on_store(store: &Arc<CheckpointDir>) -> Harness {
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(store));
    Harness::start_with(cfg).await
}

/// A new kubelet over the same fakes (the old one is already shut down).
pub(super) async fn start_kubelet(h: &mut Harness) {
    h.kubelet = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("start");
}

/// The node loses power while a sync is blocked: nothing written from here
/// on is durable (a graceful shutdown would let the blocked sync finish and
/// write), and the runtime of the next boot knows nothing.
pub(super) async fn power_cut(
    h: &mut Harness,
    store: &CheckpointDir,
    release: impl FnOnce(&Harness),
) {
    store.set_fail_writes(true);
    release(h);
    h.kubelet.shutdown().await;
    store.set_fail_writes(false);
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    start_kubelet(h).await;
}

/// A `Created` (never started) record of `name` attempt `attempt`, left
/// in the runtime while the kubelet is down.
pub(super) async fn leave_created(
    h: &Harness,
    uid: &str,
    pod_name: &str,
    name: &str,
    attempt: u32,
) {
    h.rt.create_container(&ContainerConfig {
        pod_uid: uid.to_owned(),
        pod_name: pod_name.to_owned(),
        pod_namespace: NS.to_owned(),
        name: name.to_owned(),
        attempt,
        id: container_id(uid, name, attempt),
        ..ContainerConfig::default()
    })
    .await
    .expect("created");
    assert!(
        h.containers_named(uid, name)
            .iter()
            .any(|x| x.state == ContainerRunState::Created)
    );
}

pub(super) fn block_status(h: &Harness) {
    for _ in 0..20_000 {
        h.api.inject_fault(
            FakeVerb::UpdateStatus,
            "pods",
            ClientError::from_status(Status::internal_error("status blocked")),
        );
    }
}

/// F340-R5-1: a `Never` app of an `Always` pod is left `Created` while the
/// kubelet is down. Recovery starts it (its payload runs: one start), then
/// blocks on a later app's image pull before any listing shows it running;
/// the node loses power. The retry permission was spent before the start
/// was issued: after the reboot it never runs again.
#[tokio::test(start_paused = true)]
async fn f340_r5_1_a_retried_payload_runs_once() {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut h = on_store(&store).await;
    h.images.fail_pulls("registry.local/once:1.0", u32::MAX);
    h.images.fail_pulls("registry.local/late:1.0", u32::MAX);
    let mut once = container("once");
    once.restart_policy = Some("Never".to_owned());
    let p = pod("svc", vec![container("keep"), once, container("late")]);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("keep running", Duration::from_secs(60), || {
        running(&h, "svc", "keep")
    })
    .await;
    h.kubelet.shutdown().await;
    leave_created(&h, &uid, "svc", "once", 0).await;
    h.images.fail_pulls("registry.local/once:1.0", 0);
    h.images.fail_pulls("registry.local/late:1.0", 0);
    h.images
        .delay_pulls("registry.local/late:1.0", Duration::from_secs(3_600));
    let late_pulls = |h: &Harness| {
        h.images
            .pulls()
            .iter()
            .filter(|i| *i == "registry.local/late:1.0")
            .count()
    };
    let before = late_pulls(&h);
    start_kubelet(&mut h).await;
    wait_until(
        "once started, late pulling",
        Duration::from_secs(120),
        || !starts(&h, "once").is_empty() && late_pulls(&h) > before,
    )
    .await;
    let first = starts(&h, "once");
    power_cut(&mut h, &store, |h| {
        h.images
            .delay_pulls("registry.local/late:1.0", Duration::ZERO);
    })
    .await;
    wait_until("keep restarted", Duration::from_secs(120), || {
        !starts(&h, "keep").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert!(
        starts(&h, "once").is_empty(),
        "the payload ran again after the power cut (before: {first:?}): {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

fn published(code: i32, waiting: bool) -> v1::ContainerStatus {
    let t = Some(Box::new(v1::ContainerStateTerminated {
        exit_code: code,
        reason: "Completed".to_owned(),
        container_id: "containerd://0123456789abcdef".to_owned(),
        ..v1::ContainerStateTerminated::default()
    }));
    let (state, last_state) = if waiting {
        (
            v1::ContainerState {
                waiting: Some(Box::new(v1::ContainerStateWaiting {
                    reason: "CrashLoopBackOff".to_owned(),
                    ..v1::ContainerStateWaiting::default()
                })),
                ..v1::ContainerState::default()
            },
            v1::ContainerState {
                terminated: t,
                ..v1::ContainerState::default()
            },
        )
    } else {
        (
            v1::ContainerState {
                terminated: t,
                ..v1::ContainerState::default()
            },
            v1::ContainerState::default(),
        )
    };
    v1::ContainerStatus {
        name: "app".to_owned(),
        image: "registry.local/app:1.0".to_owned(),
        container_id: "containerd://0123456789abcdef".to_owned(),
        restart_count: 0,
        state,
        last_state,
        ..v1::ContainerStatus::default()
    }
}

/// F340-R5-2: a `Running` pod whose only app (pod `Always`) was published
/// completed (`terminated` 0, and `waiting` with `lastState` 0), with no
/// history (an earlier release's directory, then a damaged one) and an
/// empty runtime: the sandbox is created and the app restarts — a hold
/// never withholds the sandbox of a container that always restarts.
#[tokio::test(start_paused = true)]
async fn f340_r5_2_an_always_service_gets_its_sandbox() {
    for (waiting, damaged) in [(false, false), (true, false), (false, true)] {
        let store = CheckpointDir::in_memory();
        if damaged {
            store
                .store(rk_kubelet::prior_checkpoint::PRIOR_FILE, b"v2\ntorn\n")
                .expect("damage");
        }
        let mut cfg = config();
        cfg.checkpoints = Some(Arc::new(store));
        let h = Harness::build(cfg);
        let mut p = pod("svc", vec![container("app")]);
        p.status.phase = "Running".to_owned();
        p.status.container_statuses = vec![published(0, waiting)];
        h.create_pod(&p);
        h.kubelet.start().await.expect("start");
        for _ in 0..120 {
            if !h.ops_matching("create_sandbox").is_empty() && !starts(&h, "app").is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(
            !h.ops_matching("create_sandbox").is_empty() && !starts(&h, "app").is_empty(),
            "waiting={waiting} damaged={damaged}: no sandbox / restart: {:?}, status {:?}",
            h.rt.op_names(),
            h.pod("svc").map(|p| p.status)
        );
        h.kubelet.shutdown().await;
    }
}

pub(super) fn add_debugger(h: &Harness) {
    let mut p = h.pod("web").expect("pod");
    p.spec.ephemeral_containers.push(v1::EphemeralContainer {
        ephemeral_container_common: v1::EphemeralContainerCommon {
            name: "debugger".to_owned(),
            image: "registry.local/debug:1.0".to_owned(),
            stdin: true,
            tty: true,
            ..v1::EphemeralContainerCommon::default()
        },
        target_container_name: "app".to_owned(),
    });
    p.metadata.generation += 1;
    h.api.force_update(&p).expect("update");
}

/// F340-R5-3: a debugger left `Created` while the kubelet is down; on
/// recovery its first image pull fails (then: its target is not running
/// yet). It still starts, exactly once, at an attempt above the orphan.
#[tokio::test(start_paused = true)]
async fn f340_r5_3_a_created_debugger_keeps_its_first_start() {
    for target_down in [false, true] {
        let mut h = Harness::start().await;
        let uid = h
            .create_pod(&pod("web", vec![container("app")]))
            .metadata
            .uid;
        wait_until("web ready", Duration::from_secs(60), || {
            h.pod("web")
                .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
        })
        .await;
        h.kubelet.shutdown().await;
        add_debugger(&h);
        leave_created(&h, &uid, "web", "debugger", 0).await;
        if target_down {
            let app = h.containers_named(&uid, "app")[0].id.clone();
            h.rt.crash(&app, 1);
        } else {
            h.images.fail_pulls("registry.local/debug:1.0", 1);
        }
        start_kubelet(&mut h).await;
        wait_until("debugger started", Duration::from_secs(300), || {
            !starts(&h, "debugger").is_empty()
        })
        .await;
        tokio::time::sleep(Duration::from_secs(60)).await;
        let s = starts(&h, "debugger");
        assert!(
            s.len() == 1 && s[0] != "start debugger#0",
            "target_down={target_down}: {:?}",
            h.rt.op_names()
        );
        h.kubelet.shutdown().await;
    }
}

/// F340-R5-4: a kubelet restarts over a ready `OnFailure` sandbox with `a`
/// and `b` running; `a` exits 0 just before the pre-adoption relist of the
/// no-start gate (the third listing of the pod) answers. Volume setup then
/// blocks and the node loses power: the relist's observation was durable —
/// only `b` restarts.
#[tokio::test(start_paused = true)]
async fn f340_r5_4_a_pre_adoption_relist_is_kept() {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut h = on_store(&store).await;
    let mut p = pod("job", vec![container("a"), container("b")]);
    p.spec.restart_policy = "OnFailure".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("a and b running", Duration::from_secs(60), || {
        running(&h, "job", "a") && running(&h, "job", "b")
    })
    .await;
    h.kubelet.shutdown().await;
    h.vols.block_setups(true);
    h.rt.exit_on_listing(&uid, "a", 3, 0);
    start_kubelet(&mut h).await;
    wait_until("volume setup blocked", Duration::from_secs(60), || {
        h.vols.setups_blocked() > 0
    })
    .await;
    assert!(
        h.containers_named(&uid, "a")
            .iter()
            .any(ContainerInfo::succeeded),
        "a did not exit on the relist: {:?}",
        h.rt.op_names()
    );
    power_cut(&mut h, &store, |h| h.vols.block_setups(false)).await;
    wait_until("b restarted", Duration::from_secs(120), || {
        !starts(&h, "b").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(
        starts(&h, "a").is_empty(),
        "the relist's exit was discarded: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

fn sized(name: &str, mem: &str) -> v1::Container {
    let list = |mem: &str| {
        let mut m = BTreeMap::new();
        m.insert("cpu".to_owned(), Quantity::parse("100m").expect("cpu"));
        m.insert("memory".to_owned(), Quantity::parse(mem).expect("memory"));
        Some(m)
    };
    let mut c = container(name);
    c.resources.requests = list(mem);
    c.resources.limits = list(mem);
    c
}

/// F340-R5-5: a `RestartContainer` resize stops `c1` cleanly (exit 0) and
/// creates its replacement, whose start is never issued (the runtime's
/// definite never-launched result: it stays `Created`); the kubelet
/// restarts over the same runtime (both records, the ready sandbox) and its
/// first image pull fails, so the replacement is still `Created`. The owed
/// replacement keeps the pod from ever completing on the old clean exit;
/// then it runs.
#[tokio::test(start_paused = true)]
async fn f340_r5_5_a_created_replacement_never_finalizes() {
    let store = Arc::new(CheckpointDir::in_memory());
    let mut h = on_store(&store).await;
    let mut c = sized("c1", "100Mi");
    // The first run cached this image. Recovery must actually try the pull.
    c.image_pull_policy = "Always".to_owned();
    c.resize_policy = vec![v1::ContainerResizePolicy {
        resource_name: "memory".to_owned(),
        restart_policy: "RestartContainer".to_owned(),
    }];
    let mut p = pod("job", vec![c]);
    p.spec.restart_policy = "OnFailure".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("c1 running", Duration::from_secs(60), || {
        running(&h, "job", "c1")
    })
    .await;
    let before = h.api.history::<v1::Pod>(NS, "job").len();
    h.rt.script(
        "c1",
        ContainerScript {
            sigterm_exit_code: 0,
            ..ContainerScript::default()
        },
    );
    h.rt.fail_starts("c1", 1_000_000);
    let mut p = h.pod("job").expect("pod");
    for c in p.spec.containers.iter_mut().flatten() {
        c.resources = sized("c1", "256Mi").resources;
    }
    p.metadata.generation += 1;
    h.api.force_update(&p).expect("resize");
    wait_until(
        "the replacement's start failed",
        Duration::from_secs(60),
        || !h.ops_matching("start_failed c1").is_empty(),
    )
    .await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    h.kubelet.shutdown().await;
    // A crash between the never-launched start and the record's removal
    // leaves the replacement `Created`.
    if !h
        .containers_named(&uid, "c1")
        .iter()
        .any(|x| x.attempt >= 1 && x.state == ContainerRunState::Created)
    {
        leave_created(&h, &uid, "job", "c1", 1).await;
    }
    h.rt.fail_starts("c1", 0);
    let recovery = h.api.history::<v1::Pod>(NS, "job").len();
    h.images.fail_pulls("registry.local/c1:1.0", 1);
    start_kubelet(&mut h).await;
    let replaced = |h: &Harness| {
        h.pod("job").is_some_and(|p| {
            status_of(&p, "c1").is_some_and(|s| s.restart_count >= 1 && s.state.running.is_some())
        })
    };
    for _ in 0..300 {
        if replaced(&h) {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let terminal = h
        .api
        .history::<v1::Pod>(NS, "job")
        .into_iter()
        .skip(before)
        .find(|p| p.status.phase == "Succeeded" || p.status.phase == "Failed");
    assert!(
        terminal.is_none(),
        "the old clean exit completed the pod: {:?}: {:?}",
        terminal.map(|p| p.status),
        h.rt.op_names()
    );
    assert!(
        replaced(&h),
        "the replacement never ran: {:?}",
        h.rt.op_names()
    );
    assert!(
        h.api
            .history::<v1::Pod>(NS, "job")
            .iter()
            .skip(recovery)
            .any(|p| {
                status_of(p, "c1").is_some_and(|s| {
                    s.restart_count == 1
                        && s.state
                            .waiting
                            .as_ref()
                            .is_some_and(|w| w.reason == "ErrImagePull")
                        && s.last_state
                            .terminated
                            .as_ref()
                            .is_some_and(|t| t.exit_code == 0)
                })
            }),
        "the recovery pull never deferred the replacement over the clean exit"
    );
    h.kubelet.shutdown().await;
}

pub(super) fn rule(action: &str, code: i32) -> v1::ContainerRestartRule {
    v1::ContainerRestartRule {
        action: action.to_owned(),
        exit_codes: Some(Box::new(v1::ContainerRestartRuleOnExitCodes {
            operator: "In".to_owned(),
            values: vec![code],
        })),
    }
}

/// F340-R5-6: an `OnFailure` pod's regular init container overridden to
/// `Never` with a `Restart` rule for 137 turns CRI-unknown; its stop exits
/// 0, then (second round) 137. Upstream ignores the rules for an unknown
/// container (kuberuntime_container.go:1244-1262): the pod fails, the init
/// is never set up again and the app never starts.
#[tokio::test(start_paused = true)]
async fn f340_r5_6_an_unknown_init_ignores_its_rules() {
    for code in [0, 137] {
        let h = Harness::start().await;
        let mut setup = container("setup");
        setup.restart_policy = Some("Never".to_owned());
        setup.restart_policy_rules = vec![rule("Restart", 137)];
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
        h.rt.exit_unknown_on_stop(&id, code);
        h.rt.set_unknown(&id);
        for _ in 0..180 {
            if h.pod("init").is_some_and(|p| p.status.phase == "Failed") {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert!(
            h.pod("init").is_some_and(|p| p.status.phase == "Failed")
                && starts(&h, "app").is_empty()
                && starts(&h, "setup") == ["start setup#0"],
            "stop exit {code}: phase {:?}: {:?}",
            h.pod("init").map(|p| p.status.phase),
            h.rt.op_names()
        );
        h.kubelet.shutdown().await;
    }
}

/// F340-R5-7: an `OnFailure` app failed (#0, 1), then succeeded (#1, 0);
/// that exit was journaled but its publication failed. While the kubelet is
/// down only #1's record is removed (#0's stays). The older listed record
/// never hides the newer durable exit: `Succeeded` with #1's exit 0, and
/// nothing restarts.
#[tokio::test(start_paused = true)]
async fn f340_r5_7_an_older_record_never_hides_a_durable_exit() {
    let store = Arc::new(CheckpointDir::in_memory());
    let mut h = on_store(&store).await;
    h.rt.script(
        "a",
        ContainerScript {
            exit_after: Some(Duration::from_secs(20)),
            exit_codes: vec![1, 0],
            ..ContainerScript::default()
        },
    );
    let mut p = pod("job", vec![container("a")]);
    p.spec.restart_policy = "OnFailure".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("#1 running, published", Duration::from_secs(120), || {
        h.pod("job").is_some_and(|p| {
            status_of(&p, "a").is_some_and(|s| s.restart_count == 1 && s.state.running.is_some())
        })
    })
    .await;
    block_status(&h);
    let writes = h.api.count(FakeVerb::UpdateStatus, "pods");
    wait_until("#1 exited, a write tried", Duration::from_secs(120), || {
        h.containers_named(&uid, "a")
            .iter()
            .any(|x| x.attempt == 1 && x.succeeded())
            && h.api.count(FakeVerb::UpdateStatus, "pods") > writes + 1
    })
    .await;
    h.kubelet.shutdown().await;
    h.api.clear_faults();
    let one = container_id(&uid, "a", 1);
    h.rt.remove_container(&one).await.expect("remove #1");
    assert!(
        h.containers_named(&uid, "a").iter().all(|x| x.attempt == 0),
        "only #0 is left"
    );
    let before = starts(&h, "a").len();
    start_kubelet(&mut h).await;
    for _ in 0..120 {
        if h.pod("job").is_some_and(|p| p.status.phase == "Succeeded") {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let p = h.pod("job").expect("pod");
    assert!(
        p.status.phase == "Succeeded"
            && status_of(&p, "a").is_some_and(|s| {
                s.state
                    .terminated
                    .as_ref()
                    .is_some_and(|t| t.exit_code == 0)
            })
            && starts(&h, "a").len() == before,
        "phase {:?}, a {:?}: {:?}",
        p.status.phase,
        status_of(&p, "a"),
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// The `statfs(2)` `f_type` of `/dev/shm`, read independently of the
/// kubelet's own probe.
fn shm_is_tmpfs() -> bool {
    rk_mount::rustix::fs::statfs(Path::new("/dev/shm")).is_ok_and(|s| {
        #[allow(clippy::unnecessary_cast)]
        let t = s.f_type as i64;
        t == 0x0102_1994
    })
}

/// F340-R5-8: after a reboot the checkpoint directory is absent on `tmpfs`
/// (verified independently; required on CI) and the parent probe fails
/// once (EINTR, injected for the probe alone). An inconclusive probe is
/// never a full wipe: the completed `Never` container never runs again.
#[tokio::test(start_paused = true)]
async fn f340_r5_8_a_failed_probe_never_replays() {
    let tmpfs = shm_is_tmpfs();
    assert!(
        tmpfs || std::env::var_os("CI").is_none(),
        "/dev/shm is not tmpfs on CI"
    );
    let base = if tmpfs {
        tempfile::tempdir_in("/dev/shm").expect("shm dir")
    } else {
        tempfile::tempdir().expect("dir")
    };
    let persistent = tempfile::tempdir().expect("dir");
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::new(
        CheckpointDir::open(&persistent.path().join("a")).expect("dir a"),
    ));
    let mut h = Harness::start_with(cfg).await;
    h.rt.script(
        "done",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    h.images.fail_pulls("registry.local/slow:1.0", u32::MAX);
    let mut p = pod("job", vec![container("done"), container("slow")]);
    p.spec.restart_policy = "Never".to_owned();
    h.create_pod(&p);
    wait_until("done completed", Duration::from_secs(60), || {
        h.pod("job").is_some_and(|p| {
            status_of(&p, "done").is_some_and(|s| {
                s.state
                    .terminated
                    .as_ref()
                    .is_some_and(|t| t.exit_code == 0)
            })
        })
    })
    .await;
    h.kubelet.shutdown().await;
    let eintr = |_: &Path| -> std::io::Result<i64> { Err(std::io::Error::from_raw_os_error(4)) };
    let store = CheckpointDir::open_with_statfs(&base.path().join("b"), &eintr).expect("dir b");
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    h.config.checkpoints = Some(Arc::new(store));
    start_kubelet(&mut h).await;
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert!(
        starts(&h, "done").is_empty(),
        "a completed Never container ran again: {:?}",
        h.rt.op_names()
    );
    assert!(
        !h.has_event("ContainerHistoryLost", ""),
        "classified as a full wipe"
    );
    h.kubelet.shutdown().await;
}
