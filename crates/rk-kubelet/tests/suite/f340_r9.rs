//! F-340 r9. Distinguish what the API can still show from the attempt
//! whose delivery and outcome govern future work.
use std::sync::Arc;
use std::time::Duration;

use rk_kubelet::checkpoint::CheckpointDir;
use rk_kubelet::container_journal::Phase;
use rk_kubelet::fake::{ContainerScript, FakeRuntime};
use rk_kubelet::prior_checkpoint::PriorCheckpoint;
use rk_kubelet::runtime::{ContainerRunState, PodRuntime, container_id};
use rk_kubelet::status::regular_containers_done;

use super::f340_r6::{add_debugger, on_store, running, start_kubelet, starts};
use super::f340_r8::{owed_init, read_entry, ruled, twice};
use crate::harness::{NS, container, pod, status_of, wait_until};

const LIMIT: Duration = Duration::from_secs(120);

#[tokio::test(start_paused = true)]
async fn f340_r8_1_deferred_debugger_volatile() {
    twice(false, true).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r8_1_deferred_debugger_durable() {
    twice(true, true).await;
}

async fn lost_successor(init: bool) {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut h = on_store(&store).await;
    let mut p = if init {
        let mut p = pod("job", vec![container("app")]);
        p.spec.init_containers = vec![ruled("setup")];
        p
    } else {
        pod("job", vec![ruled("app")])
    };
    let name = if init { "setup" } else { "app" };
    "OnFailure".clone_into(&mut p.spec.restart_policy);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("original published", LIMIT, || running(&h, "job", name)).await;
    h.rt.crash(&container_id(&uid, name, 0), 137);
    wait_until("real 137 restarted", LIMIT, || {
        h.pod("job").is_some_and(|p| {
            status_of(&p, name).is_some_and(|s| {
                s.restart_count == 1
                    && s.state.running.is_some()
                    && s.last_state.terminated.is_some()
            })
        })
    })
    .await;
    h.kubelet.shutdown().await;
    let previous = h.pod("job").expect("job");
    let old = status_of(&previous, name)
        .expect("successor")
        .last_state
        .clone();
    let exit = old.terminated.as_ref().expect("previous exit");
    assert_eq!(exit.exit_code, 137);
    assert_eq!(exit.reason, "Error");
    assert_eq!(
        starts(&h, name),
        [format!("start {name}#0"), format!("start {name}#1")]
    );
    assert_eq!(read_entry(&store, &uid, name).current.phase, Phase::Running);
    let before = h.api.history::<rk_api_core::core_v1::Pod>(NS, "job");
    assert!(before.iter().all(|p| p.status.phase != "Failed"));
    h.vols.fail_teardowns_of(&uid, true);
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    start_kubelet(&mut h).await;
    tokio::time::sleep(LIMIT).await;
    let entry = read_entry(&store, &uid, name);
    assert!(entry.current.synthetic && entry.current.attempt == 1);
    assert!(
        entry
            .last
            .is_some_and(|last| !last.synthetic && last.attempt == 0)
    );
    assert!(starts(&h, name).is_empty() && starts(&h, "app").is_empty());
    let current = h.pod("job").expect("job");
    assert_eq!(
        current.status.phase, "Failed",
        "previous exit decided lost {name} successor"
    );
    let updates = h.api.history::<rk_api_core::core_v1::Pod>(NS, "job");
    assert!(updates.len() > before.len());
    for update in updates.iter().skip(before.len()) {
        let s = status_of(update, name).expect("status");
        assert_eq!(s.last_state, old);
        assert!(s.state.running.is_none());
        assert_eq!(s.restart_count, 1);
        assert_ne!(update.status.phase, "Succeeded");
    }
    if !init {
        assert!(regular_containers_done(&current, &current.status));
    }
    h.vols.fail_teardowns_of(&uid, false);
    wait_until("journal released", LIMIT, || {
        PriorCheckpoint::new(Arc::clone(&store))
            .journal(&uid)
            .is_empty()
    })
    .await;
    assert!(starts(&h, name).is_empty() && starts(&h, "app").is_empty());
    assert_eq!(h.pod("job").expect("job").status.phase, "Failed");
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r8_2_previous_exit_cannot_restart_lost_app() {
    lost_successor(false).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r8_2_previous_exit_cannot_restart_lost_init() {
    lost_successor(true).await;
}

async fn refused_init(cut: bool) {
    let (mut h, uid, store, image) = owed_init().await;
    h.images.fail_pulls(image, 0);
    let id = container_id(&uid, "init", 1);
    h.rt.script(
        "init",
        ContainerScript::exits_after(Duration::from_secs(2), 0),
    );
    h.rt.fail_starts("init", 1);
    h.rt.fail_removals(&id, 1);
    if cut {
        h.rt.outage_on_failed_removal();
    }
    start_kubelet(&mut h).await;
    wait_until("refusal and failed removal", LIMIT, || {
        h.op_index("remove_failed ").is_some()
    })
    .await;
    assert!(
        h.op_index("start_failed init").expect("refusal")
            < h.op_index("remove_failed ").expect("removal")
    );
    if cut {
        h.kubelet.shutdown().await;
        let saved = read_entry(&store, &uid, "init");
        assert!(saved.unstarted && saved.current.phase == Phase::Intent && saved.current.id == id);
        assert!(
            saved
                .last
                .is_some_and(|a| a.exit.is_some_and(|x| x.code == 143))
        );
        assert!(
            h.containers_named(&uid, "init")
                .iter()
                .any(|c| c.id == id && c.state == ContainerRunState::Created)
        );
        assert_eq!(starts(&h, "init"), ["start init#0"]);
        assert!(starts(&h, "app").is_empty());
        h.rt.fail_list_containers(0);
        // Hold the orphan through a recovered sync. A cache hit can
        // otherwise allow an immediate retry with no Waiting publication.
        h.rt.fail_removals(&id, u32::MAX);
        start_kubelet(&mut h).await;
        wait_until("recovered removal blocked", LIMIT, || {
            h.ops_matching("remove_failed ").len() >= 2
        })
        .await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(starts(&h, "init"), ["start init#0"]);
        assert!(starts(&h, "app").is_empty());
        h.rt.fail_removals(&id, 0);
    }
    tokio::time::sleep(LIMIT).await;
    let history = h.api.history::<rk_api_core::core_v1::Pod>(NS, "web");
    assert!(
        history
            .iter()
            .all(|p| !matches!(p.status.phase.as_str(), "Failed" | "Succeeded"))
            && starts(&h, "init") == ["start init#0", "start init#1"],
        "refusal finalized forced init, cut={cut}, phase={} launches={:?}",
        h.pod("web").expect("web").status.phase,
        starts(&h, "init")
    );
    assert!(
        history
            .iter()
            .any(|p| status_of(p, "init").is_some_and(|s| {
                s.state.waiting.is_some()
                    && s.restart_count == 1
                    && s.last_state
                        .terminated
                        .as_ref()
                        .is_some_and(|x| x.exit_code == 143)
            }))
    );
    assert_eq!(
        h.rt.container_config(&id).expect("new image").image.image,
        image
    );
    assert!(
        h.op_index("exited init#1 code=0").expect("completed")
            < h.op_index("start app#0").expect("app")
    );
    assert_eq!(starts(&h, "app"), ["start app#0"]);
    assert!(running(&h, "web", "app"));
    let saved = read_entry(&store, &uid, "init");
    assert!(!saved.forced && !saved.replace && !saved.unstarted);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r8_3_refused_init_keeps_retry() {
    refused_init(false).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r8_3_checkpointed_init_keeps_retry() {
    refused_init(true).await;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cut {
    Creating,
    Created,
    CleanAbort,
    LostReply,
}

async fn first_launch(debugger: bool, cut: Cut) {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut h = on_store(&store).await;
    let name = if debugger { "debugger" } else { "once" };
    let mut app = container("once");
    app.restart_policy = Some("Never".to_owned());
    let mut p = pod("web", vec![if debugger { container("app") } else { app }]);
    "OnFailure".clone_into(&mut p.spec.restart_policy);
    match cut {
        Cut::Creating => {
            h.rt.script(
                name,
                ContainerScript {
                    fail_create: true,
                    ..ContainerScript::default()
                },
            );
            h.rt.delay_failed_creates(Duration::from_secs(90));
        }
        Cut::LostReply => {
            h.rt.exit_before_lost_start_replies(name, 1);
            h.rt.list_outage_after_lost_start(10_000);
        }
        Cut::Created | Cut::CleanAbort => {}
    }
    let uid = h.create_pod(&p).metadata.uid;
    if debugger {
        wait_until("target", LIMIT, || running(&h, "web", "app")).await;
        if matches!(cut, Cut::Created | Cut::CleanAbort) {
            // Stay under `SHUTDOWN_WORKER_GRACE` so `shutdown()` lets the
            // in-flight create complete and exercise its post-create rollback.
            h.rt.delay_successful_creates(Duration::from_secs(1));
        }
        add_debugger(&h);
    }
    let id = container_id(&uid, name, 0);
    let issued = cut == Cut::LostReply;
    wait_until("first attempt", LIMIT, || {
        if issued {
            h.op_index(&format!("start_reply_lost {name}#0")).is_some()
                && h.rt.list_containers_failures() > 0
        } else {
            h.op_index(&format!("create {name}#0")).is_some()
        }
    })
    .await;
    let pending = read_entry(&store, &uid, name);
    assert_eq!(
        (pending.current.attempt, pending.current.phase),
        (0, Phase::Intent)
    );
    if !issued {
        assert!(starts(&h, name).is_empty());
        assert_eq!(
            h.containers_named(&uid, name).is_empty(),
            cut == Cut::Creating
        );
    }
    store.set_fail_writes(matches!(cut, Cut::Creating | Cut::Created));
    h.kubelet.shutdown().await;
    store.set_fail_writes(false);
    if issued {
        assert!(!pending.unstarted);
        // Inspect the spent record even if the missing app finalizes.
        h.vols.fail_teardowns_of(&uid, true);
        h.rt.fail_list_containers(0);
        h.rt.remove_container(&id)
            .await
            .expect("lose record after execution");
    } else if cut != Cut::Creating {
        assert!(h.op_index(&format!("remove {name}#0")).is_some());
    }
    assert!(h.containers_named(&uid, name).is_empty());
    if cut == Cut::CleanAbort {
        assert!(
            PriorCheckpoint::new(Arc::clone(&store))
                .journal(&uid)
                .iter()
                .all(|e| e.name != name)
        );
    } else {
        assert_eq!(read_entry(&store, &uid, name), pending);
    }
    h.rt.script(name, ContainerScript::default());
    h.rt.delay_successful_creates(Duration::ZERO);
    let mut pod = h.pod("web").expect("web");
    pod.metadata.generation += 1;
    h.api.force_update(&pod).expect("resync");
    start_kubelet(&mut h).await;
    tokio::time::sleep(LIMIT).await;
    let actual = starts(&h, name);
    if issued {
        assert_eq!(actual, [format!("start {name}#0")]);
        assert!(read_entry(&store, &uid, name).current.synthetic);
        h.vols.fail_teardowns_of(&uid, false);
        tokio::time::sleep(LIMIT).await;
        assert_eq!(starts(&h, name), actual);
    } else {
        assert!(
            actual.len() == 1 && (cut == Cut::CleanAbort || pending.unstarted),
            "first {name} spent during {cut:?}, unstarted={} launches={actual:?}",
            pending.unstarted
        );
        let saved = read_entry(&store, &uid, name);
        assert!(!saved.unstarted && saved.current.phase == Phase::Running);
        let api = h.pod("web").expect("web");
        assert!(
            api.status
                .ephemeral_container_statuses
                .iter()
                .chain(&api.status.container_statuses)
                .any(|s| s.name == name
                    && s.state.running.is_some()
                    && s.restart_count
                        == i32::try_from(saved.current.attempt).expect("small attempt"))
        );
        assert!(
            h.api
                .history::<rk_api_core::core_v1::Pod>(NS, "web")
                .iter()
                .all(|p| !matches!(p.status.phase.as_str(), "Failed" | "Succeeded"))
        );
    }
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r8_4_first_debugger_create() {
    first_launch(true, Cut::Creating).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r8_4_first_app_create() {
    first_launch(false, Cut::Creating).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r8_4_abort_after_create() {
    first_launch(true, Cut::CleanAbort).await;
    first_launch(true, Cut::Created).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r8_4_lost_reply_never_replays() {
    first_launch(true, Cut::LostReply).await;
    first_launch(false, Cut::LostReply).await;
}

/// Keep the one-write boundary too. A failed pre-Start spend must leave
/// the first attempt recoverable without a create/remove event loop.
#[tokio::test]
async fn f340_r8_4_failed_spend_backs_off_before_first_launch() {
    use rk_kubelet::prior_checkpoint::PRIOR_FILE;

    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let h = on_store(&store).await;
    store.fail_writes_of(PRIOR_FILE, 1);
    let mut once = container("once");
    once.restart_policy = Some("Never".to_owned());
    let uid = h.create_pod(&pod("web", vec![once])).metadata.uid;
    wait_until("spend failed", Duration::from_secs(10), || {
        h.has_event("Failed", "failed to record container history")
    })
    .await;
    // Use real time while a broken retry loop might starve virtual time.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let saved = read_entry(&store, &uid, "once");
    assert!(saved.unstarted && saved.current.phase == Phase::Intent);
    assert!(starts(&h, "once").is_empty());
    assert_eq!(
        h.ops_matching("create once#").len(),
        1,
        "failed spend bypassed retry delay"
    );
    assert!(
        h.containers_named(&uid, "once")
            .iter()
            .any(|x| x.state == ContainerRunState::Created)
    );
    assert!(
        h.api
            .history::<rk_api_core::core_v1::Pod>(NS, "web")
            .iter()
            .all(|p| {
                !matches!(p.status.phase.as_str(), "Failed" | "Succeeded")
                    && status_of(p, "once").is_none_or(|s| s.state.running.is_none())
            })
    );
    tokio::time::pause();
    store.fail_writes_of(PRIOR_FILE, u32::MAX);
    wait_until("journal writable", LIMIT, || running(&h, "web", "once")).await;
    assert_eq!(starts(&h, "once"), ["start once#0"]);
    let started = read_entry(&store, &uid, "once");
    assert!(!started.unstarted && started.current.phase == Phase::Running);
    h.kubelet.shutdown().await;
}
