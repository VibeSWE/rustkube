//! Integration tests for `RestartAllContainersOnContainerExits` (all 5 upstream
//! v1.37.3 `sig-node` `e2e-extended` scenarios plus non-matching exits) and
//! resetting container restart back-off on image update.

use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::fake::ContainerScript;
use rk_kubelet::runtime::container_id;
use rk_kubelet::status::ALL_CONTAINERS_RESTARTING_CONDITION;
use tokio::time::Instant;

use crate::harness::{Harness, condition, container, pod, status_of, wait_until};

fn restart_all_rule(code: i32) -> Vec<v1::ContainerRestartRule> {
    vec![v1::ContainerRestartRule {
        action: "RestartAllContainers".to_owned(),
        exit_codes: Some(Box::new(v1::ContainerRestartRuleOnExitCodes {
            operator: "In".to_owned(),
            values: vec![code],
        })),
    }]
}

fn sidecar(name: &str) -> v1::Container {
    let mut c = container(name);
    c.restart_policy = Some("Always".to_owned());
    c
}

fn is_running(p: &v1::Pod, name: &str) -> bool {
    status_of(p, name).is_some_and(|s| s.state.running.is_some())
}

fn restarted_with_last_state(p: &v1::Pod, name: &str, min_count: i32) -> bool {
    status_of(p, name)
        .is_some_and(|s| s.restart_count >= min_count && s.last_state.terminated.is_some())
}

/// Upstream: `should restart all containers on regular container exit`.
#[tokio::test(start_paused = true)]
async fn restart_all_on_regular_container_exit() {
    let h = Harness::start().await;
    h.rt.script("init", ContainerScript::exits_after(Duration::ZERO, 0));
    let mut src = container("source-container");
    src.restart_policy = Some("Never".to_owned());
    src.restart_policy_rules = restart_all_rule(42);
    let mut p = pod("rac-reg", vec![src, container("regular")]);
    p.spec.restart_policy = "Never".to_owned();
    p.spec.init_containers = vec![container("init"), sidecar("sidecar")];
    let uid = h.create_pod(&p).metadata.uid;

    wait_until(
        "initial containers running",
        Duration::from_secs(30),
        || {
            h.pod("rac-reg").is_some_and(|p| {
                is_running(&p, "sidecar")
                    && is_running(&p, "source-container")
                    && is_running(&p, "regular")
            })
        },
    )
    .await;

    h.rt.crash(&container_id(&uid, "source-container", 0), 42);

    wait_until("all containers restarted", Duration::from_secs(60), || {
        h.pod("rac-reg").is_some_and(|p| {
            restarted_with_last_state(&p, "init", 1)
                && restarted_with_last_state(&p, "sidecar", 1)
                && restarted_with_last_state(&p, "source-container", 1)
                && restarted_with_last_state(&p, "regular", 1)
                && is_running(&p, "source-container")
                && is_running(&p, "regular")
        })
    })
    .await;

    let final_pod = h.pod("rac-reg").expect("pod");
    for name in ["init", "sidecar", "source-container", "regular"] {
        assert_eq!(
            status_of(&final_pod, name).expect(name).restart_count,
            1,
            "{name}"
        );
    }
    assert_eq!(
        condition(&final_pod, ALL_CONTAINERS_RESTARTING_CONDITION).as_deref(),
        Some("False")
    );
    assert_eq!(
        h.ops_matching("create_sandbox").len(),
        1,
        "sandbox must be reused in place"
    );
    h.kubelet.shutdown().await;
}

/// Upstream: `should restart all containers on sidecar container exit`.
#[tokio::test(start_paused = true)]
async fn restart_all_on_sidecar_container_exit() {
    let h = Harness::start().await;
    h.rt.script("init", ContainerScript::exits_after(Duration::ZERO, 0));
    let mut src_sc = sidecar("source-sidecar");
    src_sc.restart_policy_rules = restart_all_rule(42);
    let mut p = pod("rac-sc", vec![container("regular")]);
    p.spec.restart_policy = "Never".to_owned();
    p.spec.init_containers = vec![container("init"), sidecar("sidecar"), src_sc];
    let uid = h.create_pod(&p).metadata.uid;

    wait_until("initial pod running", Duration::from_secs(30), || {
        h.pod("rac-sc")
            .is_some_and(|p| is_running(&p, "source-sidecar") && is_running(&p, "regular"))
    })
    .await;

    h.rt.crash(&container_id(&uid, "source-sidecar", 0), 42);

    wait_until("all containers restarted", Duration::from_secs(60), || {
        h.pod("rac-sc").is_some_and(|p| {
            restarted_with_last_state(&p, "init", 1)
                && restarted_with_last_state(&p, "sidecar", 1)
                && restarted_with_last_state(&p, "source-sidecar", 1)
                && restarted_with_last_state(&p, "regular", 1)
                && is_running(&p, "regular")
                && is_running(&p, "source-sidecar")
        })
    })
    .await;
    assert_eq!(h.ops_matching("create_sandbox").len(), 1);
    h.kubelet.shutdown().await;
}

/// Upstream: `should restart init and sidecar containers on init container exit`.
#[tokio::test(start_paused = true)]
async fn restart_all_on_init_container_exit() {
    let h = Harness::start().await;
    h.rt.script("init", ContainerScript::exits_after(Duration::ZERO, 0));
    h.rt.script(
        "source-init",
        ContainerScript {
            exit_after: Some(Duration::ZERO),
            exit_codes: vec![42, 0],
            ..ContainerScript::default()
        },
    );
    let mut src_init = container("source-init");
    src_init.restart_policy = Some("Never".to_owned());
    src_init.restart_policy_rules = restart_all_rule(42);
    let mut p = pod("rac-init", vec![container("regular")]);
    p.spec.restart_policy = "Never".to_owned();
    p.spec.init_containers = vec![sidecar("sidecar"), container("init"), src_init];
    h.create_pod(&p);

    wait_until(
        "init/sidecar restarted and regular running",
        Duration::from_secs(60),
        || {
            h.pod("rac-init").is_some_and(|p| {
                restarted_with_last_state(&p, "sidecar", 1)
                    && restarted_with_last_state(&p, "init", 1)
                    && restarted_with_last_state(&p, "source-init", 1)
                    && is_running(&p, "regular")
            })
        },
    )
    .await;

    let final_pod = h.pod("rac-init").expect("pod");
    assert_eq!(
        status_of(&final_pod, "regular")
            .expect("regular")
            .restart_count,
        0
    );
    assert_eq!(h.ops_matching("create_sandbox").len(), 1);
    h.kubelet.shutdown().await;
}

/// Upstream: `should allow multiple RestartAllContainers actions and not introduce a loop`.
#[tokio::test(start_paused = true)]
async fn restart_all_multiple_rules_no_loop() {
    let h = Harness::start().await;
    let mut src = container("source-container");
    src.restart_policy = Some("Never".to_owned());
    src.restart_policy_rules = restart_all_rule(42);
    let mut reg = container("regular");
    reg.restart_policy = Some("Never".to_owned());
    reg.restart_policy_rules = restart_all_rule(42);
    let mut p = pod("rac-multi", vec![src, reg]);
    p.spec.restart_policy = "Never".to_owned();
    let uid = h.create_pod(&p).metadata.uid;

    wait_until("both running", Duration::from_secs(30), || {
        h.pod("rac-multi")
            .is_some_and(|p| is_running(&p, "source-container") && is_running(&p, "regular"))
    })
    .await;

    h.rt.crash(&container_id(&uid, "source-container", 0), 42);

    wait_until("both restarted once", Duration::from_secs(60), || {
        h.pod("rac-multi").is_some_and(|p| {
            restarted_with_last_state(&p, "source-container", 1)
                && restarted_with_last_state(&p, "regular", 1)
                && is_running(&p, "source-container")
                && is_running(&p, "regular")
        })
    })
    .await;

    // Wait long enough that a restart loop would clearly increment restartCount.
    tokio::time::sleep(Duration::from_secs(60)).await;
    let final_pod = h.pod("rac-multi").expect("pod");
    assert_eq!(
        status_of(&final_pod, "source-container")
            .expect("src")
            .restart_count,
        1
    );
    assert_eq!(
        status_of(&final_pod, "regular").expect("reg").restart_count,
        1
    );
    h.kubelet.shutdown().await;
}

/// Upstream: `should restart all containers on a previously restarted regular container exit`.
#[tokio::test(start_paused = true)]
async fn restart_all_on_previously_restarted_regular_container() {
    let h = Harness::start().await;
    let mut src = container("source-container");
    src.restart_policy = Some("Always".to_owned());
    src.restart_policy_rules = restart_all_rule(42);
    let p = pod("rac-prev", vec![src, container("regular")]);
    let uid = h.create_pod(&p).metadata.uid;

    wait_until("initial running", Duration::from_secs(30), || {
        h.pod("rac-prev")
            .is_some_and(|p| is_running(&p, "source-container") && is_running(&p, "regular"))
    })
    .await;

    // First exit (1): only source-container restarts.
    h.rt.crash(&container_id(&uid, "source-container", 0), 1);
    wait_until("source restarted once", Duration::from_secs(30), || {
        h.pod("rac-prev").is_some_and(|p| {
            status_of(&p, "source-container")
                .is_some_and(|s| s.restart_count == 1 && s.state.running.is_some())
        })
    })
    .await;
    assert_eq!(
        status_of(&h.pod("rac-prev").expect("pod"), "regular")
            .expect("regular")
            .restart_count,
        0,
        "regular must not restart on non-matching exit code 1"
    );

    // Second exit (42): triggers RestartAllContainers.
    h.rt.crash(&container_id(&uid, "source-container", 1), 42);
    wait_until(
        "all containers restarted after 42",
        Duration::from_secs(60),
        || {
            h.pod("rac-prev").is_some_and(|p| {
                restarted_with_last_state(&p, "source-container", 2)
                    && restarted_with_last_state(&p, "regular", 1)
                    && is_running(&p, "source-container")
                    && is_running(&p, "regular")
            })
        },
    )
    .await;
    h.kubelet.shutdown().await;
}

/// Upstream: `Pods should have their auto-restart back-off timer reset on image update`.
#[tokio::test(start_paused = true)]
async fn backoff_timer_resets_on_image_update() {
    let h = Harness::start().await;
    h.rt.script(
        "back-off",
        ContainerScript::exits_after(Duration::from_secs(5), 1),
    );
    h.create_pod(&pod("pod-back-off-image", vec![container("back-off")]));

    // Let backoff climb past 160s (attempt 0, 1 @0s, 2 @10s, 3 @20s, 4 @40s, 5 @80s, 6 @160s -> next is 300s).
    wait_until("attempt 5 started", Duration::from_secs(300), || {
        h.ops_matching("start back-off#5").len() == 1
    })
    .await;

    // Wait for attempt 5 to be running, then update the image (mirrors upstream pods.go:711).
    let updated_at = Instant::now();
    h.rt.script("back-off", ContainerScript::default());
    let mut p = h.pod("pod-back-off-image").expect("pod");
    if let Some(c) = p.spec.containers.as_mut().and_then(|cs| cs.first_mut()) {
        c.image = "registry.local/back-off:2.0".to_owned();
    }
    p.metadata.generation += 1;
    h.api.force_update(&p).expect("update image");

    wait_until(
        "attempt 6 started promptly after image update",
        Duration::from_secs(30),
        || h.ops_matching("start back-off#6").len() == 1,
    )
    .await;
    let start_op = h.ops_matching("start back-off#6").pop().expect("start op");
    assert!(
        start_op.at.duration_since(updated_at) < Duration::from_secs(15),
        "expected prompt restart after image update, elapsed={:?}",
        start_op.at.duration_since(updated_at)
    );
    h.kubelet.shutdown().await;
}

/// Image update clears an active `container_retry` gate after refused starts.
#[tokio::test(start_paused = true)]
async fn refused_start_retry_gate_clears_on_image_update() {
    let h = Harness::start().await;
    h.rt.fail_starts("app", u32::MAX);
    h.create_pod(&pod("gated", vec![container("app")]));

    // Drive backoff up to 160s/300s.
    tokio::time::sleep(Duration::from_secs(400)).await;
    assert!(h.ops_matching("start_failed app").len() >= 5);

    let updated_at = Instant::now();
    h.rt.fail_starts("app", 0);
    let mut p = h.pod("gated").expect("pod");
    if let Some(c) = p.spec.containers.as_mut().and_then(|cs| cs.first_mut()) {
        c.image = "registry.local/app:2.0".to_owned();
    }
    p.metadata.generation += 1;
    h.api.force_update(&p).expect("update image");

    wait_until(
        "app started immediately on new image",
        Duration::from_secs(15),
        || h.pod("gated").is_some_and(|p| is_running(&p, "app")),
    )
    .await;
    let elapsed = Instant::now().duration_since(updated_at);
    assert!(
        elapsed < Duration::from_secs(10),
        "retry gate should have cleared on image update, elapsed={elapsed:?}"
    );
    h.kubelet.shutdown().await;
}
