//! Kubelet restart: running containers are adopted (never restarted, hooks
//! not re-run, readiness not flapped), crashed-while-down containers are
//! restarted, and orphaned runtime pods are cleaned up.

use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::fake::ContainerScript;
use rk_kubelet::runtime::{ContainerConfig, PodRuntime, SandboxConfig, container_id};

use crate::harness::{
    Harness, condition, container, exec_handler, exec_probe, pod, status_of, wait_until,
};

fn probed_app() -> v1::Container {
    let mut c = container("app");
    c.readiness_probe = Some(exec_probe(&["ready"], 1, 1));
    c.liveness_probe = Some(exec_probe(&["live"], 5, 3));
    c.lifecycle = Some(Box::new(v1::Lifecycle {
        post_start: Some(Box::new(v1::LifecycleHandler {
            exec: exec_handler(&["hook"]),
            ..v1::LifecycleHandler::default()
        })),
        ..v1::Lifecycle::default()
    }));
    c
}

#[tokio::test(start_paused = true)]
async fn restart_adopts_running_pods_and_cleans_orphans() {
    let mut h = Harness::start().await;
    let created = h.create_pod(&pod("web", vec![probed_app()]));
    let uid = created.metadata.uid.clone();
    wait_until("Ready", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
    })
    .await;
    let before = h.pod("web").expect("pod");
    let cid_before = status_of(&before, "app").expect("app").container_id.clone();

    // An orphan: runtime pod whose API object no longer exists.
    let orphan = "orphan-uid-1";
    h.rt.create_sandbox(&SandboxConfig {
        pod_uid: orphan.to_owned(),
        name: "gone".to_owned(),
        namespace: "default".to_owned(),
        ..SandboxConfig::default()
    })
    .await
    .expect("sandbox");
    let oid = container_id(orphan, "app", 0);
    h.rt.create_container(&ContainerConfig {
        pod_uid: orphan.to_owned(),
        name: "app".to_owned(),
        id: oid.clone(),
        ..ContainerConfig::default()
    })
    .await
    .expect("create");
    h.rt.start_container(&oid).await.expect("start");

    let history_len = h.api.history::<v1::Pod>("default", "web").len();
    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(60)).await;

    assert_eq!(
        h.ops_matching("start app#").len(),
        2,
        "only the app + the orphan ever started"
    );
    assert_eq!(
        h.ops_matching("exec app hook").len(),
        1,
        "postStart is not re-run"
    );
    assert!(
        h.ops_matching("stop app#0")
            .iter()
            .all(|o| o.op.contains("grace=2s")),
        "only the orphan was stopped"
    );
    let after = h.pod("web").expect("pod");
    assert_eq!(
        status_of(&after, "app").expect("app").container_id,
        cid_before
    );
    assert_eq!(status_of(&after, "app").expect("app").restart_count, 0);
    let flapped = h.api.history::<v1::Pod>("default", "web")[history_len..]
        .iter()
        .any(|p| condition(p, "Ready").as_deref() == Some("False"));
    assert!(!flapped, "readiness seeded from the last reported status");
    assert!(!h.rt.sandbox_uids().contains(&orphan.to_owned()));
    assert_eq!(h.kubelet.stats().orphans_cleaned, 1);
    assert!(
        h.containers_named(&uid, "app")
            .iter()
            .all(|c| c.attempt == 0)
    );

    // The adopting kubelet fully owns the pod: graceful delete works.
    h.api
        .delete::<v1::Pod>("default", "web", Some(5))
        .expect("delete");
    wait_until("deleted", Duration::from_secs(30), || {
        h.pod("web").is_none()
    })
    .await;
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn containers_that_crashed_while_the_kubelet_was_down_are_restarted() {
    let mut h = Harness::start().await;
    let created = h.create_pod(&pod("web", vec![container("app")]));
    let uid = created.metadata.uid.clone();
    wait_until("running", Duration::from_secs(10), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    h.kubelet.shutdown().await;
    let id = h.containers_named(&uid, "app").pop().expect("app").id;
    h.rt.crash(&id, 137);
    h.restart_kubelet().await;
    wait_until("restarted", Duration::from_secs(30), || {
        h.pod("web")
            .and_then(|p| status_of(&p, "app").map(|s| s.restart_count))
            == Some(1)
    })
    .await;
    let p = h.pod("web").expect("pod");
    let last = status_of(&p, "app")
        .and_then(|s| s.last_state.terminated.clone())
        .expect("lastState");
    assert_eq!(last.exit_code, 137);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn pods_deleted_while_the_kubelet_was_down_are_torn_down() {
    let mut h = Harness::start().await;
    h.rt.script("app", ContainerScript::default());
    let created = h.create_pod(&pod("web", vec![container("app")]));
    let uid = created.metadata.uid.clone();
    wait_until("running", Duration::from_secs(10), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    h.kubelet.shutdown().await;
    h.api
        .delete::<v1::Pod>("default", "web", Some(0))
        .expect("force delete");
    h.restart_kubelet().await;
    assert!(!h.rt.sandbox_uids().contains(&uid));
    assert!(h.vols.teardowns().contains(&uid));
    assert!(h.net.teardowns().contains(&uid));
    h.kubelet.shutdown().await;
}

/// Astra R3 P1-1: a Ready sandbox of a `hostUsers: false` Pod left behind
/// by a kubelet that never checked isolation (running in the host user
/// namespace) is NOT adopted after the upgrade to a runtime that refuses
/// `hostUsers: false`: it is torn down with its containers and CNI
/// attachment, `FailedCreatePodSandBox` is reported, and no container is
/// ever started again (no new sandbox is created either).
#[tokio::test(start_paused = true)]
async fn upgrade_never_adopts_a_host_userns_sandbox_of_a_host_users_false_pod() {
    let mut h = Harness::start().await;
    h.rt.script("app", ContainerScript::default());
    let mut p = pod("web", vec![container("app")]);
    p.spec.host_users = Some(false);
    let created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    wait_until(
        "running before the upgrade",
        Duration::from_secs(10),
        || h.pod("web").is_some_and(|p| p.status.phase == "Running"),
    )
    .await;
    assert_eq!(h.rt.sandbox_ready(&uid), Some(true));
    assert!(h.net.attached().contains(&uid), "pod network attached");
    h.kubelet.shutdown().await;

    // Upgrade: the node runtime cannot establish user namespaces.
    h.rt.reject_user_namespaces(true);
    let starts = h.ops_matching("start ").len();
    let creates = h.ops_matching("create_sandbox").len();
    h.restart_kubelet().await;
    wait_until("adoption refused", Duration::from_secs(30), || {
        h.has_event("FailedCreatePodSandBox", "hostUsers")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(120)).await;

    assert_eq!(
        h.ops_matching("start ").len(),
        starts,
        "zero containers (re)started in the incompatible sandbox"
    );
    assert_eq!(
        h.ops_matching("create_sandbox").len(),
        creates,
        "no replacement sandbox is ever created"
    );
    assert_eq!(h.rt.sandbox_ready(&uid), None, "sandbox torn down");
    assert!(
        h.rt.containers()
            .iter()
            .all(|c| c.pod_uid != uid || !c.is_running()),
        "every container of the adopted-candidate sandbox stopped"
    );
    assert!(h.net.teardowns().contains(&uid), "CNI DEL ran");
    assert!(!h.net.attached().contains(&uid));
    h.kubelet.shutdown().await;
}

/// Astra R4 P1 (Rule 2): the fail-closed teardown of an incompatible
/// sandbox (a host-user-namespace sandbox of a `hostUsers: false` Pod) is a
/// **forced** stop. A Pod-selected `terminationGracePeriodSeconds: 300`
/// and a container that ignores `SIGTERM` never keep it running in the host
/// user namespace: the runtime gets zero grace (immediate `SIGKILL`) and no
/// `preStop` hook runs in the refused sandbox.
#[tokio::test(start_paused = true)]
async fn isolation_refusal_force_kills_ignoring_termination_grace() {
    let mut h = Harness::start().await;
    // Ignores SIGTERM: only SIGKILL stops it.
    let script = ContainerScript {
        sigterm_exit_after: None,
        ..ContainerScript::default()
    };
    h.rt.script("app", script);
    let mut app = container("app");
    app.lifecycle = Some(Box::new(v1::Lifecycle {
        pre_stop: Some(Box::new(v1::LifecycleHandler {
            exec: exec_handler(&["drain"]),
            ..v1::LifecycleHandler::default()
        })),
        ..v1::Lifecycle::default()
    }));
    let mut p = pod("web", vec![app]);
    p.spec.host_users = Some(false);
    p.spec.termination_grace_period_seconds = Some(300);
    let created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    wait_until(
        "running before the upgrade",
        Duration::from_secs(10),
        || h.pod("web").is_some_and(|p| p.status.phase == "Running"),
    )
    .await;
    h.kubelet.shutdown().await;

    // Upgrade: the node runtime cannot establish user namespaces.
    h.rt.reject_user_namespaces(true);
    let t0 = tokio::time::Instant::now();
    h.restart_kubelet().await;
    wait_until("adoption refused", Duration::from_secs(30), || {
        h.has_event("FailedCreatePodSandBox", "hostUsers")
    })
    .await;
    wait_until("app killed", Duration::from_secs(30), || {
        h.rt.containers()
            .iter()
            .all(|c| c.pod_uid != uid || !c.is_running())
    })
    .await;

    let stops: Vec<String> = h
        .ops_matching("stop app#")
        .into_iter()
        .map(|o| o.op)
        .collect();
    assert_eq!(
        stops,
        vec!["stop app#0 grace=0s".to_owned()],
        "forced stop: zero grace, never the Pod's 300s terminationGracePeriodSeconds \
         (nor the 2s graceful minimum)"
    );
    let killed = h.ops_matching("sigkill ");
    assert_eq!(killed.len(), 1, "the TERM-ignoring container was SIGKILLed");
    let killed_at = killed.first().map(|o| o.at).expect("sigkill op");
    assert!(
        killed_at.saturating_duration_since(t0) < Duration::from_secs(30),
        "killed right after the refusal, not after the Pod's grace: {:?}",
        killed_at.saturating_duration_since(t0)
    );
    assert!(
        h.ops_matching("exec app drain").is_empty(),
        "no preStop hook runs in the refused sandbox"
    );
    assert_eq!(h.rt.sandbox_ready(&uid), None, "sandbox torn down");
    assert!(h.net.teardowns().contains(&uid), "CNI DEL ran");
    h.kubelet.shutdown().await;
}
