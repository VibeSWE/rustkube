//! Recovery across a successful start, stale sandbox teardown and runtime record loss.
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::checkpoint::CheckpointDir;
use rk_kubelet::fake::ContainerScript;
use rk_kubelet::prior_checkpoint::PriorCheckpoint;
use rk_kubelet::runtime::{PodRuntime, container_id};

use super::f340_r6::{
    add_debugger, leave_created, on_store, power_cut, rule, running, start_kubelet, starts,
};
use crate::harness::{Harness, NS, container, exec_probe, pod, status_of, wait_until};

const LIMIT: Duration = Duration::from_secs(120);

fn once(name: &str) -> v1::Container {
    let mut c = container(name);
    c.restart_policy = Some("Never".to_owned());
    c
}

#[tokio::test(start_paused = true)]
async fn f340_r6_1_replacement_spent_before_the_next_listing() {
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    let mut h = on_store(&store).await;
    let uid = h
        .create_pod(&pod("svc", vec![once("once"), container("late")]))
        .metadata
        .uid;
    wait_until("both originals running", LIMIT, || {
        running(&h, "svc", "once") && running(&h, "svc", "late")
    })
    .await;
    let late = "registry.local/late:2.0";
    h.images.delay_pulls(late, Duration::from_secs(3600));
    let mut p = h.pod("svc").expect("pod");
    for c in p.spec.containers.iter_mut().flatten() {
        c.image = format!("registry.local/{}:2.0", c.name);
    }
    p.metadata.generation += 1;
    h.api.force_update(&p).expect("update");
    wait_until("new payload started, second pull blocked", LIMIT, || {
        h.op_index("start once#1").is_some() && h.images.pulls().iter().any(|i| i == late)
    })
    .await;
    let cfg =
        h.rt.container_config(&container_id(&uid, "once", 1))
            .expect("replacement");
    assert_eq!(cfg.image.image, "registry.local/once:2.0");
    assert_eq!(starts(&h, "once"), ["start once#0", "start once#1"]);
    power_cut(&mut h, &store, |h| {
        h.images.delay_pulls(late, Duration::ZERO);
    })
    .await;
    wait_until("late recovered", LIMIT, || !starts(&h, "late").is_empty()).await;
    tokio::time::sleep(LIMIT).await;
    assert!(
        starts(&h, "once").is_empty(),
        "forced replacement replayed: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

async fn stale_orphan(debugger: bool) {
    let mut h = Harness::start().await;
    let mut apps = vec![container("app")];
    let image = "registry.local/once:1.0";
    if !debugger {
        h.images.fail_pulls(image, u32::MAX);
        apps.push(once("once"));
    }
    let uid = h.create_pod(&pod("web", apps)).metadata.uid;
    wait_until("app running", LIMIT, || running(&h, "web", "app")).await;
    h.kubelet.shutdown().await;
    let name = if debugger {
        add_debugger(&h);
        "debugger"
    } else {
        "once"
    };
    leave_created(&h, &uid, "web", name, 0).await;
    h.images.fail_pulls(image, 0);
    h.rt.fail_sandbox_keeping_containers(&uid);
    start_kubelet(&mut h).await;
    wait_until("app replaced", LIMIT, || {
        h.op_index("start app#1").is_some()
    })
    .await;
    tokio::time::sleep(LIMIT).await;
    assert!(h.op_index(&format!("remove {name}#0")).is_some());
    let launches = starts(&h, name);
    assert_eq!(
        launches.len(),
        1,
        "stale teardown lost {name}: {:?}",
        h.rt.op_names()
    );
    if debugger {
        assert_eq!(launches, ["start debugger#1"]);
    }
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r6_2_stale_created_app() {
    stale_orphan(false).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r6_2_stale_created_debugger() {
    stale_orphan(true).await;
}

pub(super) async fn orphan_debugger() -> (Harness, String) {
    let h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("target running", LIMIT, || running(&h, "web", "app")).await;
    h.kubelet.shutdown().await;
    add_debugger(&h);
    leave_created(&h, &uid, "web", "debugger", 0).await;
    (h, uid)
}

#[tokio::test(start_paused = true)]
async fn f340_r6_3_failed_removal_blocks_create() {
    let (mut h, uid) = orphan_debugger().await;
    h.rt.fail_removals(&container_id(&uid, "debugger", 0), 1);
    start_kubelet(&mut h).await;
    wait_until("first launch", LIMIT, || !starts(&h, "debugger").is_empty()).await;
    let failed = h.op_index("remove_failed ").expect("injected failure");
    let create = h.op_index("create debugger#1").expect("fresh ID");
    assert!(
        h.op_index("remove debugger#0")
            .is_some_and(|at| failed < at && at < create),
        "created before removing orphan: {:?}",
        h.rt.op_names()
    );
    assert_eq!(starts(&h, "debugger"), ["start debugger#1"]);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r6_3_two_unstarted_debuggers() {
    let (mut h, uid) = orphan_debugger().await;
    leave_created(&h, &uid, "web", "debugger", 1).await;
    start_kubelet(&mut h).await;
    tokio::time::sleep(LIMIT).await;
    assert_eq!(
        starts(&h, "debugger"),
        ["start debugger#2"],
        "two Created records suppressed first start: {:?}",
        h.rt.op_names()
    );
    assert_eq!(h.containers_named(&uid, "debugger").len(), 1);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r6_3_old_created_never_supersedes_exit() {
    let (mut h, uid) = orphan_debugger().await;
    h.rt.script(
        "debugger",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    start_kubelet(&mut h).await;
    wait_until("published debugger exit", LIMIT, || {
        h.pod("web").is_some_and(|p| {
            p.status.ephemeral_container_statuses.iter().any(|s| {
                s.name == "debugger"
                    && s.restart_count == 1
                    && s.state
                        .terminated
                        .as_ref()
                        .is_some_and(|t| t.exit_code == 0)
            })
        })
    })
    .await;
    h.kubelet.shutdown().await;
    // Reconstruct the inventory left by an older kubelet ignoring a failed removal.
    leave_created(&h, &uid, "web", "debugger", 0).await;
    h.rt.remove_container(&container_id(&uid, "debugger", 1))
        .await
        .expect("remove #1");
    start_kubelet(&mut h).await;
    tokio::time::sleep(LIMIT).await;
    assert_eq!(
        starts(&h, "debugger"),
        ["start debugger#1"],
        "older orphan replayed debugger: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r6_4_every_pre_stop_observation_is_durable() {
    for nth in [1, 2] {
        let store = Arc::new(CheckpointDir::in_memory_fresh());
        let mut h = on_store(&store).await;
        let mut a = once("a");
        a.restart_policy_rules = vec![rule("Restart", 42)];
        let mut p = pod("svc", vec![a, container("b")]);
        p.spec.termination_grace_period_seconds = Some(90);
        let uid = h.create_pod(&p).metadata.uid;
        wait_until("both running", LIMIT, || {
            running(&h, "svc", "a") && running(&h, "svc", "b")
        })
        .await;
        h.kubelet.shutdown().await;
        h.rt.fail_sandbox_keeping_containers(&uid);
        h.rt.script("b", ContainerScript::default().ignoring_sigterm());
        h.vols.block_setups(true);
        start_kubelet(&mut h).await;
        assert!(
            h.vols.wait_setup_blocked(LIMIT).await,
            "no setup blocked before the stale release"
        );
        h.rt.exit_on_listing(&uid, "a", nth, 42);
        h.vols.block_setups(false);
        wait_until("sibling stopping", LIMIT, || {
            h.op_index("stop b#0").is_some()
        })
        .await;
        assert!(h.op_index("exited b#0").is_none());
        let observed = h.op_index("exited a#0 code=42").is_some();
        let durable = PriorCheckpoint::new(Arc::clone(&store))
            .journal(&uid)
            .iter()
            .any(|e| {
                e.name == "a"
                    && e.current.attempt == 0
                    && !e.current.synthetic
                    && e.current.exit.as_ref().is_some_and(|x| x.code == 42)
            });
        assert!(
            !observed || durable,
            "unrecorded exit during sibling stop: {:?}",
            h.rt.op_names()
        );
        assert_eq!(
            observed,
            nth == 1,
            "unexpected pre-kill inventory: {:?}",
            h.rt.op_names()
        );
        power_cut(&mut h, &store, |_| {}).await;
        wait_until("b recovered", LIMIT, || h.op_index("start b#1").is_some()).await;
        tokio::time::sleep(LIMIT).await;
        assert_eq!(
            starts(&h, "a").len(),
            usize::from(observed),
            "restart rule after power loss: {:?}",
            h.rt.op_names()
        );
        h.kubelet.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn f340_r6_5_probe_uses_only_real_exit_codes() {
    for code in [1, 0] {
        let h = Harness::start().await;
        h.rt.script(
            "app",
            ContainerScript {
                sigterm_exit_code: code,
                ..ContainerScript::default()
            }
            .with_exec(|_| (Duration::ZERO, 1, "dead".to_owned())),
        );
        let mut c = once("app");
        c.liveness_probe = Some(exec_probe(&["live"], 1, 1));
        c.restart_policy_rules = vec![rule("Restart", 1)];
        let mut p = pod("web", vec![c]);
        p.spec.restart_policy = "OnFailure".to_owned();
        p.spec.termination_grace_period_seconds = Some(1);
        h.create_pod(&p);
        wait_until("real probe exit", LIMIT, || {
            h.op_index(&format!("exited app#0 code={code}")).is_some()
        })
        .await;
        tokio::time::sleep(LIMIT).await;
        assert_eq!(
            h.op_index("start app#1").is_some(),
            code == 1,
            "invented probe exit for code={code}: {:?}",
            h.rt.op_names()
        );
        h.kubelet.shutdown().await;
    }
}

async fn lost_success(outage: u32) {
    let h = Harness::start().await;
    h.images.fail_pulls("registry.local/a:1.0", 1);
    h.rt.script(
        "a",
        ContainerScript::exits_after(Duration::from_secs(60), 0),
    );
    h.rt.exit_before_lost_start_replies("a", 1);
    h.rt.list_outage_after_lost_start(outage);
    let mut p = pod("job", vec![container("a")]);
    "OnFailure".clone_into(&mut p.spec.restart_policy);
    h.create_pod(&p);
    wait_until("terminal", Duration::from_secs(300), || {
        h.pod("job")
            .is_some_and(|p| matches!(p.status.phase.as_str(), "Failed" | "Succeeded"))
    })
    .await;
    tokio::time::sleep(LIMIT).await;
    let history = h.api.history::<v1::Pod>(NS, "job");
    assert!(history.iter().any(|p| status_of(p, "a").is_some_and(|s| {
        s.state
            .waiting
            .as_ref()
            .is_some_and(|w| w.reason == "ErrImagePull")
    })));
    assert_eq!(starts(&h, "a"), ["start a#0"]);
    assert!(h.op_index("start_reply_lost a#0").is_some());
    assert!(
        !history.iter().any(|p| p.status.phase == "Failed"),
        "stale waiting published Failed, outage={outage}"
    );
    let job = h.pod("job").expect("pod");
    assert_eq!(job.status.phase, "Succeeded");
    assert!(status_of(&job, "a").is_some_and(|s| {
        s.state
            .terminated
            .as_ref()
            .is_some_and(|t| t.exit_code == 0)
    }));
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r6_6_confirmed_success() {
    lost_success(0).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r6_6_delayed_success() {
    lost_success(1).await;
}

// A later issued attempt and its log survive, only the earlier Created
// orphan is still listed. Check both sides of the exit checkpoint write.
async fn retained_debugger(ambiguous: bool) {
    use rk_kubelet::container_journal::Phase;

    let (mut h, uid) = orphan_debugger().await;
    let store = Arc::new(CheckpointDir::in_memory_fresh());
    h.config.checkpoints = Some(Arc::clone(&store));
    h.rt.exit_before_lost_start_replies("debugger", 1);
    if ambiguous {
        h.rt.list_outage_after_lost_start(10_000);
    }
    start_kubelet(&mut h).await;
    wait_until("lost debugger reply", LIMIT, || {
        h.op_index("start_reply_lost debugger#1").is_some()
            && h.op_index("exited debugger#1 code=0").is_some()
            && if ambiguous {
                h.rt.list_containers_failures() > 0
            } else {
                h.pod("web").is_some_and(|p| {
                    p.status
                        .ephemeral_container_statuses
                        .iter()
                        .any(|s| s.restart_count == 1 && s.state.terminated.is_some())
                })
            }
    })
    .await;
    h.kubelet.shutdown().await;
    h.rt.fail_list_containers(0);
    let journal = PriorCheckpoint::new(Arc::clone(&store)).journal(&uid);
    let entry = journal
        .iter()
        .find(|e| e.name == "debugger")
        .expect("durable debugger");
    assert_eq!(entry.current.attempt, 1);
    assert!(!entry.unstarted && !entry.current.synthetic);
    if ambiguous {
        assert_eq!(entry.current.phase, Phase::Intent);
    } else {
        assert_eq!(entry.current.phase, Phase::Exited);
        assert!(entry.current.exit.as_ref().is_some_and(|x| x.code == 0));
        assert!(h.pod("web").is_some_and(|p| {
            p.status
                .ephemeral_container_statuses
                .iter()
                .any(|s| s.restart_count == 1 && s.state.terminated.is_some())
        }));
    }
    let logs = tempfile::tempdir().expect("logs");
    h.config.log_root = logs.path().to_path_buf();
    let dir = logs.path().join(format!("{NS}_web_{uid}/debugger"));
    std::fs::create_dir_all(&dir).expect("debugger directory");
    std::fs::write(dir.join("1.log"), b"ran").expect("log floor");
    leave_created(&h, &uid, "web", "debugger", 0).await;
    h.rt.remove_container(&container_id(&uid, "debugger", 1))
        .await
        .expect("remove #1");
    start_kubelet(&mut h).await;
    tokio::time::sleep(LIMIT).await;
    assert_eq!(
        starts(&h, "debugger"),
        ["start debugger#1"],
        "retained attempt replayed, ambiguous={ambiguous}: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn f340_r6_3_retained_real_exit() {
    retained_debugger(false).await;
}

#[tokio::test(start_paused = true)]
async fn f340_r6_3_retained_ambiguous_start() {
    retained_debugger(true).await;
}
