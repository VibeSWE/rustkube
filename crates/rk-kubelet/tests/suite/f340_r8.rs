//! F-340 r8. Count actual payload launches and check the API and checkpoint
//! independently, including across multiple kubelet processes.
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::checkpoint::CheckpointDir;
use rk_kubelet::container_journal::{Entry, Phase};
use rk_kubelet::fake::{ContainerScript, FakeRuntime};
use rk_kubelet::prior_checkpoint::PriorCheckpoint;
use rk_kubelet::runtime::{PodRuntime, container_id};
use rk_kubelet::status::{REASON_STATUS_UNKNOWN, regular_containers_done};

use super::f340_r6::{leave_created, on_store, rule, running, start_kubelet, starts};
use super::f340_r7::orphan_debugger;
use crate::harness::{Harness, NS, container, pod, status_of, wait_until};
use crate::regressions_r5::set_image;

const LIMIT: Duration = Duration::from_secs(120);

pub(super) fn read_entry(store: &Arc<CheckpointDir>, uid: &str, name: &str) -> Entry {
    PriorCheckpoint::new(Arc::clone(store))
        .journal(uid)
        .into_iter()
        .find(|e| e.name == name)
        .expect("saved attempt")
}

fn debugger_completed(p: &v1::Pod) -> bool {
    p.status.ephemeral_container_statuses.iter().any(|s| {
        s.name == "debugger"
            && s.restart_count == 1
            && s.state
                .terminated
                .as_ref()
                .is_some_and(|t| t.exit_code == 0)
    })
}

pub(super) async fn twice(durable: bool, fail_setup: bool) {
    let (mut h, uid) = orphan_debugger().await;
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    if durable {
        h.config.checkpoints = Some(Arc::clone(&store));
    }
    h.rt.script(
        "debugger",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    start_kubelet(&mut h).await;
    wait_until("published #1", LIMIT, || {
        h.pod("web").as_ref().is_some_and(debugger_completed)
    })
    .await;
    h.kubelet.shutdown().await;
    let before = h.api.history::<v1::Pod>(NS, "web").len();
    leave_created(&h, &uid, "web", "debugger", 0).await;
    h.rt.remove_container(&container_id(&uid, "debugger", 1))
        .await
        .expect("remove #1");
    let mut still_done = Vec::new();
    for round in 0..2 {
        let blocked = fail_setup && round == 0;
        h.vols.fail_setups(if blocked { u32::MAX } else { 0 });
        let mut p = h.pod("web").expect("web");
        p.metadata.generation += 1;
        h.api.force_update(&p).expect("resync");
        start_kubelet(&mut h).await;
        wait_until("reconciled", LIMIT, || {
            h.pod("web")
                .is_some_and(|new| new.status.observed_generation == p.metadata.generation)
        })
        .await;
        if blocked {
            wait_until("refused setup", LIMIT, || {
                h.has_event("FailedMount", "injected volume setup failure")
            })
            .await;
            assert!(h.op_index("start debugger#0").is_none());
            assert_eq!(h.containers_named(&uid, "debugger").len(), 1);
            assert!(!h.has_event("ContainerHistoryLost", ""));
        }
        tokio::time::sleep(LIMIT).await;
        h.kubelet.shutdown().await;
        still_done.push(debugger_completed(&h.pod("web").expect("web")));
    }
    let history = h.api.history::<v1::Pod>(NS, "web");
    assert!(
        still_done == [true, true]
            && history.iter().skip(before).all(debugger_completed)
            && starts(&h, "debugger") == ["start debugger#1"],
        "debugger exit regressed, durable={durable}, published={still_done:?}, launches={:?}",
        starts(&h, "debugger")
    );
    if durable {
        let e = read_entry(&store, &uid, "debugger");
        assert_eq!(e.current.attempt, 1);
        assert_eq!(e.current.phase, Phase::Exited);
    }
}

#[tokio::test(start_paused = true)]
async fn f340_r7_1_second_recovery_keeps_debugger_exit() {
    twice(true, false).await;
    twice(false, false).await;
}

pub(super) fn ruled(name: &str) -> v1::Container {
    let mut c = container(name);
    c.restart_policy = Some("Never".to_owned());
    c.restart_policy_rules = vec![rule("Restart", 137)];
    c
}

async fn missing_or_exited(init: bool, lost: bool, real: bool) {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut h = on_store(&store).await;
    let mut p = if init {
        pod("job", vec![container("app")])
    } else {
        pod("job", vec![ruled("app")])
    };
    let name = if init {
        p.spec.init_containers = vec![ruled("setup")];
        "setup"
    } else {
        "app"
    };
    "OnFailure".clone_into(&mut p.spec.restart_policy);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("original running", LIMIT, || running(&h, "job", name)).await;
    h.kubelet.shutdown().await;
    let id = container_id(&uid, name, 0);
    if lost {
        h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    } else if real {
        h.rt.crash(&id, 137);
    } else {
        h.rt.lose_container_status(&id);
    }
    // Keep cleanup from releasing the journal until we have inspected
    // it alongside the terminal API status, then let cleanup complete.
    h.vols.fail_teardowns_of(&uid, !real);
    start_kubelet(&mut h).await;
    tokio::time::sleep(LIMIT).await;
    let job = h.pod("job").expect("job");
    if real {
        assert_eq!(
            starts(&h, name),
            [format!("start {name}#0"), format!("start {name}#1")]
        );
        assert!(running(&h, "job", name));
        assert!(
            !h.api
                .history::<v1::Pod>(NS, "job")
                .iter()
                .any(|p| p.status.phase == "Failed")
        );
    } else {
        assert_eq!(starts(&h, name).len(), usize::from(!lost));
        if init {
            assert!(starts(&h, "app").is_empty());
        }
        let e = read_entry(&store, &uid, name);
        assert_eq!(e.current.synthetic, lost);
        let s = status_of(&job, name).expect("lost status");
        let exit = s
            .state
            .terminated
            .as_ref()
            .or(s.last_state.terminated.as_ref())
            .expect("lost exit");
        assert_eq!(exit.exit_code, 137);
        assert_eq!(exit.reason, REASON_STATUS_UNKNOWN);
        assert_eq!(
            job.status.phase, "Failed",
            "synthetic exit stranded {name}, missing={lost}"
        );
        if !init {
            assert!(regular_containers_done(&job, &job.status));
        }
        h.vols.fail_teardowns_of(&uid, false);
        wait_until("released after cleanup", LIMIT, || {
            PriorCheckpoint::new(Arc::clone(&store))
                .journal(&uid)
                .is_empty()
        })
        .await;
        assert_eq!(h.pod("job").expect("job").status.phase, "Failed");
        assert_eq!(starts(&h, name).len(), usize::from(!lost));
    }
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r7_2_missing_app_finishes() {
    missing_or_exited(false, false, true).await;
    missing_or_exited(false, true, false).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r7_2_runtime_unknown_app_finishes() {
    missing_or_exited(false, false, false).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r7_2_missing_init_finishes() {
    missing_or_exited(true, false, true).await;
    missing_or_exited(true, true, false).await;
}

async fn fresh_init(succeeds: bool) {
    let mut h = on_store(&Arc::new(CheckpointDir::in_memory_fresh())).await;
    let mut p = pod("job", vec![container("app")]);
    "OnFailure".clone_into(&mut p.spec.restart_policy);
    let mut setup = ruled("setup");
    "Always".clone_into(&mut setup.image_pull_policy);
    let image = setup.image.clone();
    p.spec.init_containers = vec![setup];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("running init", LIMIT, || running(&h, "job", "setup")).await;
    h.kubelet.shutdown().await;
    assert_eq!(starts(&h, "setup"), ["start setup#0"]);
    let previous = h.pod("job").expect("job");
    assert_eq!(
        rk_kubelet::status::phase_over_empty_runtime(&previous),
        "Pending"
    );

    let fresh = Arc::new(CheckpointDir::in_memory_fresh());
    h.config.checkpoints = Some(Arc::clone(&fresh));
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    let before = h.images.pulls().len();
    h.images.fail_pulls(&image, u32::MAX);
    start_kubelet(&mut h).await;
    wait_until("replay decision", LIMIT, || {
        h.images.pulls().len() > before || h.pod("job").is_some_and(|p| p.status.phase == "Failed")
    })
    .await;
    let pending = h.pod("job").expect("job").status.phase;
    assert_eq!(
        pending, "Pending",
        "fresh init replay finalized before launch"
    );
    assert!(starts(&h, "setup").is_empty() && starts(&h, "app").is_empty());
    h.images.fail_pulls(&image, 0);
    wait_until("replayed init", LIMIT, || running(&h, "job", "setup")).await;
    assert!(starts(&h, "app").is_empty());
    assert!(
        h.api
            .history::<v1::Pod>(NS, "job")
            .iter()
            .all(|p| !matches!(p.status.phase.as_str(), "Failed" | "Succeeded"))
    );
    assert_eq!(
        read_entry(&fresh, &uid, "setup").current.phase,
        Phase::Running
    );

    let id = container_id(&uid, "setup", 0);
    if succeeds {
        h.rt.crash(&id, 0);
        wait_until("app after init", LIMIT, || running(&h, "job", "app")).await;
        assert!(
            h.op_index("exited setup#0 code=0").expect("exit")
                < h.op_index("start app#0").expect("app")
        );
        assert_eq!(starts(&h, "app"), ["start app#0"]);
    } else {
        // The replay exception must already have ended. A new unknown
        // exit is a failure under Never, despite the rule for real 137.
        h.rt.lose_container_status(&id);
        wait_until("new init failed", LIMIT, || {
            h.pod("job").is_some_and(|p| p.status.phase == "Failed")
        })
        .await;
        assert!(starts(&h, "app").is_empty());
    }
    assert_eq!(starts(&h, "setup"), ["start setup#0"]);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r7_2_full_wipe_replays_an_eligible_init() {
    fresh_init(true).await;
    fresh_init(false).await;
}

#[test]
fn f340_r7_2_completion_distinguishes_real_137() {
    let mut p = pod("job", vec![ruled("app")]);
    p.spec.restart_policy = "OnFailure".to_owned();
    for reason in ["Error", REASON_STATUS_UNKNOWN] {
        let mut s = v1::ContainerStatus {
            name: "app".to_owned(),
            ..v1::ContainerStatus::default()
        };
        s.state.terminated = Some(Box::new(v1::ContainerStateTerminated {
            exit_code: 137,
            reason: reason.to_owned(),
            ..v1::ContainerStateTerminated::default()
        }));
        p.status.container_statuses = vec![s];
        assert_eq!(rk_kubelet::status::phase_over_empty_runtime(&p), "Running");
        assert_eq!(
            regular_containers_done(&p, &p.status),
            reason == REASON_STATUS_UNKNOWN,
            "completion matched a fabricated code"
        );
    }
}

pub(super) async fn owed_init() -> (Harness, String, Arc<CheckpointDir>, &'static str) {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let h = on_store(&store).await;
    let mut setup = container("init");
    setup.restart_policy = Some("Never".to_owned());
    let mut p = pod("web", vec![container("app")]);
    p.spec.init_containers = vec![setup];
    "OnFailure".clone_into(&mut p.spec.restart_policy);
    p.spec.termination_grace_period_seconds = Some(1);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("init published", LIMIT, || running(&h, "web", "init")).await;
    let image = "registry.local/init:2.0";
    h.images.fail_pulls(image, u32::MAX);
    set_image(&h, true, image);
    wait_until("failed replacement pull", LIMIT, || {
        h.op_index("exited init#0 code=143").is_some()
            && h.images.pulls().iter().any(|i| i == image)
    })
    .await;
    h.kubelet.shutdown().await;
    let old = read_entry(&store, &uid, "init");
    assert!(old.forced && old.replace && old.current.exit.is_some_and(|x| x.code == 143));
    assert_eq!(h.pod("web").expect("pod").status.phase, "Pending");
    (h, uid, store, image)
}

async fn forced_init(lost: bool) {
    let (mut h, uid, store, image) = owed_init().await;
    if lost {
        h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    }
    h.images.fail_pulls(image, 0);
    h.rt.script(
        "init",
        ContainerScript::exits_after(Duration::from_secs(2), 0),
    );
    start_kubelet(&mut h).await;
    tokio::time::sleep(LIMIT).await;
    let history = h.api.history::<v1::Pod>(NS, "web");
    assert!(
        h.op_index("start init#1").is_some() && history.iter().all(|p| p.status.phase != "Failed"),
        "forced init abandoned, lost={lost}: phase={} {:?}",
        h.pod("web").expect("web").status.phase,
        h.rt.op_names()
    );
    let cfg =
        h.rt.container_config(&container_id(&uid, "init", 1))
            .expect("replacement");
    assert_eq!(cfg.image.image, image);
    assert!(
        h.op_index("exited init#1 code=0").expect("completed")
            < h.op_index("start app#0").expect("app")
    );
    assert!(running(&h, "web", "app"));
    let after = read_entry(&store, &uid, "init");
    assert!(!after.forced && !after.replace);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r7_3_forced_init_retained() {
    forced_init(false).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r7_3_forced_init_lost() {
    forced_init(true).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r7_4_cut_during_debugger_create() {
    let (mut h, uid) = orphan_debugger().await;
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    h.config.checkpoints = Some(Arc::clone(&store));
    h.rt.script(
        "debugger",
        ContainerScript {
            fail_create: true,
            ..ContainerScript::default()
        },
    );
    h.rt.delay_failed_creates(Duration::from_secs(90));
    start_kubelet(&mut h).await;
    wait_until("create in flight", LIMIT, || {
        h.op_index("create debugger#1").is_some()
    })
    .await;
    assert!(h.op_index("remove debugger#0").is_some());
    assert!(h.containers_named(&uid, "debugger").is_empty());
    let pending = read_entry(&store, &uid, "debugger");
    assert_eq!(
        (pending.current.attempt, pending.current.phase),
        (1, Phase::Intent)
    );
    store.set_fail_writes(true);
    h.kubelet.shutdown().await;
    store.set_fail_writes(false);
    h.rt.script("debugger", ContainerScript::default());
    start_kubelet(&mut h).await;
    tokio::time::sleep(LIMIT).await;
    let after = read_entry(&store, &uid, "debugger");
    assert!(
        pending.unstarted && starts(&h, "debugger").len() == 1,
        "unissued debugger consumed, unstarted={} launches={:?}",
        pending.unstarted,
        starts(&h, "debugger")
    );
    assert!(after.current.attempt > 1 && !after.unstarted && after.current.phase == Phase::Running);
    assert!(
        h.pod("web")
            .expect("web")
            .status
            .ephemeral_container_statuses
            .iter()
            .any(|s| s.state.running.is_some() && s.restart_count > 1)
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r7_4_cut_during_app_create_after_log_floor() {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut h = on_store(&store).await;
    let image = "registry.local/once:1.0";
    h.images.fail_pulls(image, u32::MAX);
    let mut once = container("once");
    once.restart_policy = Some("Never".to_owned());
    let uid = h
        .create_pod(&pod("web", vec![container("app"), once]))
        .metadata
        .uid;
    wait_until("sibling", LIMIT, || running(&h, "web", "app")).await;
    h.kubelet.shutdown().await;
    leave_created(&h, &uid, "web", "once", 0).await;
    h.rt.fail_sandbox_keeping_containers(&uid);
    h.images.fail_pulls(image, 0);
    let logs = tempfile::tempdir().expect("logs");
    h.config.log_root = logs.path().to_path_buf();
    let dir = logs.path().join(format!("{NS}_web_{uid}/once"));
    std::fs::create_dir_all(&dir).expect("log directory");
    std::fs::write(dir.join("0.log"), b"").expect("floor");
    h.rt.script(
        "once",
        ContainerScript {
            fail_create: true,
            ..ContainerScript::default()
        },
    );
    h.rt.delay_failed_creates(Duration::from_secs(90));
    start_kubelet(&mut h).await;
    wait_until("higher attempt in create", LIMIT, || {
        h.op_index("create once#1").is_some()
    })
    .await;
    let pending = read_entry(&store, &uid, "once");
    assert_eq!(
        (pending.current.attempt, pending.current.phase),
        (1, Phase::Intent)
    );
    assert!(h.containers_named(&uid, "once").is_empty());
    store.set_fail_writes(true);
    h.kubelet.shutdown().await;
    store.set_fail_writes(false);
    h.rt.script("once", ContainerScript::default());
    start_kubelet(&mut h).await;
    tokio::time::sleep(LIMIT).await;
    assert!(
        pending.unstarted && starts(&h, "once") == ["start once#1"],
        "unissued app consumed, unstarted={} launches={:?}",
        pending.unstarted,
        starts(&h, "once")
    );
    assert!(running(&h, "web", "once"));
    h.kubelet.shutdown().await;
}
