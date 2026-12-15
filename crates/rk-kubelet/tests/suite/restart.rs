//! Kubelet restart: running containers are adopted (never restarted, hooks
//! not re-run, readiness not flapped), crashed-while-down containers are
//! restarted, and orphaned runtime pods are cleaned up.

use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_api_node::RuntimeClass;
use rk_kubelet::fake::{
    ContainerScript, FakeApiServer, FakeImages, FakeNetwork, FakeRuntime, FakeVolumes,
};
use rk_kubelet::router::RuntimeRouter;
use rk_kubelet::runtime::{
    ContainerConfig, IdMapping, PodRuntime, SandboxConfig, UserNamespaceMapping, container_id,
};
use rk_kubelet::{Deps, Kubelet, KubeletEnv, SharedClock, TokioClock};

use crate::harness::{
    Harness, NS, base_wall, condition, config, container, exec_handler, exec_probe, pod, status_of,
    wait_until,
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
    // Simulate a Pod left running in the host user namespace by an older
    // kubelet that never checked `hostUsers: false`.
    let p = pod("web", vec![container("app")]);
    let mut created = h.create_pod(&p);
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

    // Upgrade: Pod requires `hostUsers: false` and the node runtime cannot
    // establish user namespaces.
    created.spec.host_users = Some(false);
    h.api.force_update(&created).expect("set hostUsers: false");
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
    p.spec.termination_grace_period_seconds = Some(300);
    let mut created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    wait_until(
        "running before the upgrade",
        Duration::from_secs(10),
        || h.pod("web").is_some_and(|p| p.status.phase == "Running"),
    )
    .await;
    h.kubelet.shutdown().await;

    // Upgrade: Pod requires `hostUsers: false` and the node runtime cannot
    // establish user namespaces.
    created.spec.host_users = Some(false);
    h.api.force_update(&created).expect("set hostUsers: false");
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

fn runtime_class(name: &str, handler: &str) -> RuntimeClass {
    let mut rc = RuntimeClass {
        handler: handler.to_owned(),
        ..RuntimeClass::default()
    };
    rc.metadata.name = name.to_owned();
    rc
}

fn term_ignoring_prestop_app() -> v1::Container {
    let mut app = container("app");
    app.lifecycle = Some(Box::new(v1::Lifecycle {
        pre_stop: Some(Box::new(v1::LifecycleHandler {
            exec: exec_handler(&["drain"]),
            ..v1::LifecycleHandler::default()
        })),
        ..v1::Lifecycle::default()
    }));
    app
}

fn valid_userns_mapping() -> UserNamespaceMapping {
    UserNamespaceMapping {
        uids: vec![IdMapping {
            host_id: 100_000,
            container_id: 0,
            length: 65_536,
        }],
        gids: vec![IdMapping {
            host_id: 100_000,
            container_id: 0,
            length: 65_536,
        }],
    }
}

/// P1 #1 (restart adoption): when a `hostUsers: false` pod's existing sandbox
/// lacks a confirmed user namespace AND ALSO has a mismatched runtime handler,
/// teardown MUST still be `KillMode::Forced` (zero grace, no `preStop`), never
/// downgraded to graceful teardown by the handler-mismatch branch.
#[tokio::test(start_paused = true)]
async fn missing_userns_with_handler_mismatch_force_kills_on_restart() {
    let mut h = Harness::start().await;
    h.rt.allow_runtime_handler("h1");
    h.rt.allow_runtime_handler("h2");
    h.api
        .create(&runtime_class("rc", "h1"))
        .expect("runtimeclass");
    h.rt.script(
        "app",
        ContainerScript {
            sigterm_exit_after: None,
            ..ContainerScript::default()
        },
    );
    let mut p = pod("web", vec![term_ignoring_prestop_app()]);
    p.spec.runtime_class_name = Some("rc".to_owned());
    p.spec.termination_grace_period_seconds = Some(300);
    let mut created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    wait_until("running", Duration::from_secs(10), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    h.kubelet.shutdown().await;

    // Both handler mismatch (h1 != h2) and missing required user namespace.
    h.api
        .force_update(&runtime_class("rc", "h2"))
        .expect("re-point class");
    created.spec.host_users = Some(false);
    h.api.force_update(&created).expect("set hostUsers: false");

    h.restart_kubelet().await;
    wait_until("app force-killed", Duration::from_secs(30), || {
        h.rt.containers()
            .iter()
            .all(|c| c.pod_uid != uid || !c.is_running())
            && h.rt.sandbox_ready(&uid).is_none()
    })
    .await;

    let stops: Vec<String> = h
        .ops_matching("stop app#")
        .into_iter()
        .map(|o| o.op)
        .collect();
    assert_eq!(stops, vec!["stop app#0 grace=0s".to_owned()]);
    assert_eq!(h.ops_matching("sigkill ").len(), 1);
    assert!(h.ops_matching("exec app drain").is_empty());
    assert!(h.net.teardowns().contains(&uid));
    h.kubelet.shutdown().await;
}

/// P1 #1 (steady-state reconciliation): when a running `hostUsers: false`
/// pod's sandbox loses its confirmed user namespace AND its runtime handler
/// also mismatches, `reconcile_sandbox` MUST force-kill (`grace=0s`, no
/// `preStop`), never graceful teardown.
#[tokio::test(start_paused = true)]
async fn missing_userns_with_handler_mismatch_force_kills_in_steady_state() {
    let h = Harness::start().await;
    h.rt.allow_runtime_handler("h1");
    h.rt.manage_network(Some(vec!["10.244.0.8".to_owned()]));
    h.api
        .create(&runtime_class("rc", "h1"))
        .expect("runtimeclass");
    h.rt.script(
        "app",
        ContainerScript {
            sigterm_exit_after: None,
            ..ContainerScript::default()
        },
    );
    let mut p = pod("steady", vec![term_ignoring_prestop_app()]);
    p.spec.runtime_class_name = Some("rc".to_owned());
    p.spec.host_users = Some(false);
    p.spec.termination_grace_period_seconds = Some(300);
    let created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    // Pre-create a valid isolated sandbox so the pod adopts and reaches Running.
    h.rt.create_sandbox(&SandboxConfig {
        pod_uid: uid.clone(),
        name: "steady".to_owned(),
        namespace: NS.to_owned(),
        hostname: "steady".to_owned(),
        runtime_handler: "h1".to_owned(),
        user_namespace_required: true,
        user_namespace: Some(valid_userns_mapping()),
        ..SandboxConfig::default()
    })
    .await
    .expect("valid userns sandbox");
    wait_until("running", Duration::from_secs(30), || {
        h.pod("steady").is_some_and(|p| p.status.phase == "Running")
    })
    .await;

    // Steady-state drift: sandbox loses user namespace AND handler mismatches.
    h.rt.set_sandbox_handler_provenance(&uid, Some("other".to_owned()));
    h.rt.set_sandbox_user_namespace(&uid, None);

    wait_until("app force-killed", Duration::from_secs(60), || {
        h.rt.containers()
            .iter()
            .all(|c| c.pod_uid != uid || !c.is_running())
            && h.rt.sandbox_ready(&uid).is_none()
    })
    .await;

    let stops: Vec<String> = h
        .ops_matching("stop app#")
        .into_iter()
        .map(|o| o.op)
        .collect();
    assert_eq!(stops, vec!["stop app#0 grace=0s".to_owned()]);
    assert_eq!(h.ops_matching("sigkill ").len(), 1);
    assert!(h.ops_matching("exec app drain").is_empty());
    h.kubelet.shutdown().await;
}

/// P1 #2 (deleted `RuntimeClass`): on restart of a `hostUsers: false` pod,
/// an existing unisolated sandbox MUST be force-killed immediately even when
/// `RuntimeClass` lookup fails (deleted `RuntimeClass`).
#[tokio::test(start_paused = true)]
async fn deleted_runtime_class_does_not_defer_forced_teardown_of_unisolated_sandbox() {
    let mut h = Harness::start().await;
    h.rt.allow_runtime_handler("h1");
    h.api
        .create(&runtime_class("rc", "h1"))
        .expect("runtimeclass");
    h.rt.script(
        "app",
        ContainerScript {
            sigterm_exit_after: None,
            ..ContainerScript::default()
        },
    );
    let mut p = pod("web", vec![term_ignoring_prestop_app()]);
    p.spec.runtime_class_name = Some("rc".to_owned());
    p.spec.termination_grace_period_seconds = Some(300);
    let mut created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    wait_until("running", Duration::from_secs(10), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    h.kubelet.shutdown().await;

    // Delete the RuntimeClass while the kubelet is down and require hostUsers: false.
    h.api
        .delete::<RuntimeClass>("", "rc", None)
        .expect("delete rc");
    created.spec.host_users = Some(false);
    h.api.force_update(&created).expect("set hostUsers: false");

    h.restart_kubelet().await;
    wait_until(
        "app force-killed despite deleted RuntimeClass",
        Duration::from_secs(30),
        || {
            h.rt.containers()
                .iter()
                .all(|c| c.pod_uid != uid || !c.is_running())
                && h.rt.sandbox_ready(&uid).is_none()
                && h.has_event("FailedCreatePodSandBox", "runtimeClass \"rc\" not found")
        },
    )
    .await;

    let stops: Vec<String> = h
        .ops_matching("stop app#")
        .into_iter()
        .map(|o| o.op)
        .collect();
    assert_eq!(stops, vec!["stop app#0 grace=0s".to_owned()]);
    assert_eq!(h.ops_matching("sigkill ").len(), 1);
    assert!(h.ops_matching("exec app drain").is_empty());
    assert!(h.net.teardowns().contains(&uid));
    h.kubelet.shutdown().await;
}

/// P1 #2 (failing volume setup): on restart of a `hostUsers: false` pod, an
/// existing unisolated sandbox MUST be force-killed immediately even when
/// volume setup fails.
#[tokio::test(start_paused = true)]
async fn failing_volume_setup_does_not_defer_forced_teardown_of_unisolated_sandbox() {
    let mut h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript {
            sigterm_exit_after: None,
            ..ContainerScript::default()
        },
    );
    let mut p = pod("web", vec![term_ignoring_prestop_app()]);
    p.spec.termination_grace_period_seconds = Some(300);
    let mut created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    wait_until("running", Duration::from_secs(10), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    h.kubelet.shutdown().await;

    // Make volume setup fail on restart and require hostUsers: false.
    h.vols.fail_setups(10);
    created.spec.host_users = Some(false);
    h.api.force_update(&created).expect("set hostUsers: false");

    h.restart_kubelet().await;
    wait_until(
        "app force-killed despite volume setup failure",
        Duration::from_secs(30),
        || {
            h.rt.containers()
                .iter()
                .all(|c| c.pod_uid != uid || !c.is_running())
                && h.rt.sandbox_ready(&uid).is_none()
        },
    )
    .await;

    let stops: Vec<String> = h
        .ops_matching("stop app#")
        .into_iter()
        .map(|o| o.op)
        .collect();
    assert_eq!(stops, vec!["stop app#0 grace=0s".to_owned()]);
    assert_eq!(h.ops_matching("sigkill ").len(), 1);
    assert!(h.ops_matching("exec app drain").is_empty());
    assert!(h.net.teardowns().contains(&uid));
    h.kubelet.shutdown().await;
}

struct RouterEnv;

impl KubeletEnv for RouterEnv {
    type Client = FakeApiServer;
    type Runtime = RuntimeRouter<FakeRuntime, FakeRuntime>;
    type Images = FakeImages;
    type Volumes = FakeVolumes;
    type Network = FakeNetwork;
}

/// P1 (CRI restart adoption): `CriPodRuntime::list_sandboxes()` reports
/// `user_namespace: None` and only `pod_sandbox()` verifies the actual mapping.
/// Restarting a kubelet with a correctly isolated `hostUsers: false` pod MUST
/// consult `pod_sandbox()` and adopt the sandbox — never force-kill it based on
/// `list_sandboxes()`.
#[tokio::test(start_paused = true)]
async fn isolated_cri_pod_not_force_killed_when_list_sandboxes_omits_user_namespace() {
    let mut h = Harness::start().await;
    h.rt.manage_network(Some(vec!["10.244.0.11".to_owned()]));
    h.rt.omit_user_namespace_in_list(true);
    let mut p = pod("cri-userns", vec![container("app")]);
    p.spec.host_users = Some(false);
    let created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    h.rt.create_sandbox(&SandboxConfig {
        pod_uid: uid.clone(),
        name: "cri-userns".to_owned(),
        namespace: NS.to_owned(),
        hostname: "cri-userns".to_owned(),
        user_namespace_required: true,
        user_namespace: Some(valid_userns_mapping()),
        ..SandboxConfig::default()
    })
    .await
    .expect("valid userns sandbox");
    wait_until("running before restart", Duration::from_secs(30), || {
        h.pod("cri-userns")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let starts_before = h.ops_matching("start ").len();
    h.kubelet.shutdown().await;

    let listed = h.rt.list_sandboxes().await.expect("list");
    assert_eq!(listed.len(), 1);
    assert!(listed[0].user_namespace.is_none());
    let per_pod =
        h.rt.pod_sandbox(&uid, "")
            .await
            .expect("pod_sandbox")
            .expect("sandbox");
    assert!(per_pod.user_namespace.is_some());

    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(
        h.pod("cri-userns").map(|p| p.status.phase),
        Some("Running".to_owned())
    );
    assert!(h.ops_matching("stop app#").is_empty());
    assert!(h.ops_matching("sigkill ").is_empty());
    assert!(h.ops_matching(&format!("remove_sandbox {uid}")).is_empty());
    assert_eq!(h.ops_matching("start ").len(), starts_before);
    h.kubelet.shutdown().await;
}

/// P1 (CRI restart adoption through `RuntimeRouter`): cold-start restart with
/// an isolated `hostUsers: false` pod owned by an alternate CRI backend whose
/// `list_sandboxes()` returns `user_namespace: None` MUST call the owning
/// backend's `pod_sandbox()` and adopt the sandbox cleanly.
#[tokio::test(start_paused = true)]
async fn isolated_cri_pod_on_router_not_force_killed_when_list_sandboxes_omits_user_namespace() {
    let clock: SharedClock = Arc::new(TokioClock::new(base_wall()));
    let api = FakeApiServer::new(Arc::clone(&clock));
    api.create(&runtime_class("kata-rc", "kata"))
        .expect("runtimeclass");
    let native = Arc::new(FakeRuntime::new(Arc::clone(&clock)));
    let alt = Arc::new(FakeRuntime::new(Arc::clone(&clock)));
    alt.allow_runtime_handler("kata");
    alt.manage_network(Some(vec!["10.244.0.12".to_owned()]));
    alt.omit_user_namespace_in_list(true);
    let mut qp = pod("cri-router", vec![container("app")]);
    qp.spec.host_users = Some(false);
    qp.spec.runtime_class_name = Some("kata-rc".to_owned());
    let q_uid = api.create(&qp).expect("pod").metadata.uid;
    alt.create_sandbox(&SandboxConfig {
        pod_uid: q_uid.clone(),
        name: "cri-router".to_owned(),
        namespace: NS.to_owned(),
        hostname: "cri-router".to_owned(),
        runtime_handler: "kata".to_owned(),
        user_namespace_required: true,
        user_namespace: Some(valid_userns_mapping()),
        ..SandboxConfig::default()
    })
    .await
    .expect("valid userns sandbox on alt");

    let make_kubelet = || {
        let router = RuntimeRouter::new(Arc::clone(&native))
            .with_handler("kata", Arc::clone(&alt))
            .expect("kata");
        let deps = Deps::<RouterEnv> {
            client: Arc::new(api.clone()),
            runtime: Arc::new(router),
            images: Arc::new(FakeImages::default()),
            volumes: Arc::new(FakeVolumes::default()),
            network: Arc::new(FakeNetwork::default()),
            clock: Arc::clone(&clock),
        };
        Kubelet::new(deps, config()).expect("kubelet")
    };

    let k1 = make_kubelet();
    k1.start().await.expect("start 1");
    wait_until("router cri pod running", Duration::from_secs(30), || {
        api.get::<v1::Pod>(NS, "cri-router")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let alt_starts = alt
        .ops()
        .into_iter()
        .filter(|o| o.op.starts_with("start "))
        .count();
    k1.shutdown().await;

    let k2 = make_kubelet();
    k2.start().await.expect("start 2");
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(
        api.get::<v1::Pod>(NS, "cri-router").map(|p| p.status.phase),
        Some("Running".to_owned())
    );
    assert!(
        alt.ops()
            .into_iter()
            .all(|o| !o.op.starts_with("stop ") && !o.op.starts_with("sigkill ")),
        "isolated CRI pod on alternate backend must never be killed on restart"
    );
    assert_eq!(
        alt.ops()
            .into_iter()
            .filter(|o| o.op.starts_with("start "))
            .count(),
        alt_starts
    );
    k2.shutdown().await;
}

/// P1 (RuntimeRouter outage isolation): an unrelated alternate backend being
/// unavailable during cold-start restart MUST NOT prevent forced teardown of
/// an unisolated `hostUsers: false` sandbox owned by a healthy backend
/// (whether `Default` or another healthy `Alternate`).
#[tokio::test(start_paused = true)]
async fn unrelated_alternate_outage_does_not_prevent_forced_teardown_of_unisolated_sandbox() {
    let clock: SharedClock = Arc::new(TokioClock::new(base_wall()));
    let api = FakeApiServer::new(Arc::clone(&clock));
    api.create(&runtime_class("gvisor-rc", "gvisor"))
        .expect("gvisor rc");
    let native = Arc::new(FakeRuntime::new(Arc::clone(&clock)));
    let alt_down = Arc::new(FakeRuntime::new(Arc::clone(&clock)));
    let alt_healthy = Arc::new(FakeRuntime::new(Arc::clone(&clock)));
    alt_down.allow_runtime_handler("kata");
    alt_healthy.allow_runtime_handler("gvisor");
    for rt in [&native, &alt_healthy] {
        rt.script(
            "app",
            ContainerScript {
                sigterm_exit_after: None,
                ..ContainerScript::default()
            },
        );
    }
    let net = Arc::new(FakeNetwork::default());
    let vols = Arc::new(FakeVolumes::default());
    let images = Arc::new(FakeImages::default());

    let make_kubelet = || {
        let router = RuntimeRouter::new(Arc::clone(&native))
            .with_handler("kata", Arc::clone(&alt_down))
            .expect("kata")
            .with_handler("gvisor", Arc::clone(&alt_healthy))
            .expect("gvisor");
        Kubelet::new(
            Deps::<RouterEnv> {
                client: Arc::new(api.clone()),
                runtime: Arc::new(router),
                images: Arc::clone(&images),
                volumes: Arc::clone(&vols),
                network: Arc::clone(&net),
                clock: Arc::clone(&clock),
            },
            config(),
        )
        .expect("kubelet")
    };

    let mut p_def = pod("on-default", vec![term_ignoring_prestop_app()]);
    p_def.spec.termination_grace_period_seconds = Some(300);
    let mut c_def = api.create(&p_def).expect("default pod");
    let uid_def = c_def.metadata.uid.clone();

    let mut p_alt = pod("on-gvisor", vec![term_ignoring_prestop_app()]);
    p_alt.spec.runtime_class_name = Some("gvisor-rc".to_owned());
    p_alt.spec.termination_grace_period_seconds = Some(300);
    let mut c_alt = api.create(&p_alt).expect("alt pod");
    let uid_alt = c_alt.metadata.uid.clone();

    let k1 = make_kubelet();
    k1.start().await.expect("start 1");
    wait_until("both pods running", Duration::from_secs(30), || {
        api.get::<v1::Pod>(NS, "on-default")
            .is_some_and(|p| p.status.phase == "Running")
            && api
                .get::<v1::Pod>(NS, "on-gvisor")
                .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    k1.shutdown().await;

    // Require `hostUsers: false` on both pods while unrelated `kata` is DOWN.
    c_def.spec.host_users = Some(false);
    api.force_update(&c_def).expect("default hostUsers: false");
    c_alt.spec.host_users = Some(false);
    api.force_update(&c_alt).expect("alt hostUsers: false");
    alt_down.set_healthy(false);

    let k2 = make_kubelet();
    k2.start().await.expect("start 2");
    wait_until("both force-killed", Duration::from_secs(30), || {
        native.sandbox_ready(&uid_def).is_none()
            && native
                .containers()
                .iter()
                .all(|c| c.pod_uid != uid_def || !c.is_running())
            && alt_healthy.sandbox_ready(&uid_alt).is_none()
            && alt_healthy
                .containers()
                .iter()
                .all(|c| c.pod_uid != uid_alt || !c.is_running())
    })
    .await;

    for (label, rt, uid) in [
        ("default", &native, &uid_def),
        ("gvisor", &alt_healthy, &uid_alt),
    ] {
        let stops: Vec<String> = rt
            .ops()
            .into_iter()
            .filter(|o| o.op.starts_with("stop app#"))
            .map(|o| o.op)
            .collect();
        assert_eq!(stops, vec!["stop app#0 grace=0s".to_owned()], "{label}");
        assert_eq!(
            rt.ops()
                .into_iter()
                .filter(|o| o.op.starts_with("sigkill "))
                .count(),
            1,
            "{label}"
        );
        assert!(
            rt.ops()
                .into_iter()
                .all(|o| !o.op.starts_with("exec app drain")),
            "{label}"
        );
        assert!(net.teardowns().contains(uid), "{label}");
    }
    k2.shutdown().await;
}

/// P1 (RuntimeRouter wedged alternate): an earlier alternate backend whose
/// `list_sandboxes()` stays pending (`set_wedged(true)`) MUST NOT block cold-
/// start discovery and forced teardown of an unisolated `hostUsers: false`
/// sandbox owned by a healthy alternate later in the list; meanwhile an
/// unknown pod (owned by no healthy backend) still fails closed on timeout.
#[tokio::test(start_paused = true)]
async fn wedged_earlier_alternate_does_not_block_forced_teardown_on_later_healthy_alternate() {
    let clock: SharedClock = Arc::new(TokioClock::new(base_wall()));
    let api = FakeApiServer::new(Arc::clone(&clock));
    api.create(&runtime_class("gvisor-rc", "gvisor"))
        .expect("gvisor rc");
    let native = Arc::new(FakeRuntime::new(Arc::clone(&clock)));
    let alt_wedged = Arc::new(FakeRuntime::new(Arc::clone(&clock)));
    let alt_healthy = Arc::new(FakeRuntime::new(Arc::clone(&clock)));
    alt_wedged.allow_runtime_handler("kata");
    alt_healthy.allow_runtime_handler("gvisor");
    alt_healthy.script(
        "app",
        ContainerScript {
            sigterm_exit_after: None,
            ..ContainerScript::default()
        },
    );
    let net = Arc::new(FakeNetwork::default());
    let vols = Arc::new(FakeVolumes::default());
    let images = Arc::new(FakeImages::default());

    let make_router = || {
        RuntimeRouter::new(Arc::clone(&native))
            .with_inventory_timeout(Duration::from_secs(2))
            .with_handler("kata", Arc::clone(&alt_wedged))
            .expect("kata")
            .with_handler("gvisor", Arc::clone(&alt_healthy))
            .expect("gvisor")
    };
    let make_kubelet = || {
        Kubelet::new(
            Deps::<RouterEnv> {
                client: Arc::new(api.clone()),
                runtime: Arc::new(make_router()),
                images: Arc::clone(&images),
                volumes: Arc::clone(&vols),
                network: Arc::clone(&net),
                clock: Arc::clone(&clock),
            },
            config(),
        )
        .expect("kubelet")
    };

    // Start a pod on the LATER healthy alternate (`gvisor`) in the host userns.
    let mut p = pod("on-gvisor", vec![term_ignoring_prestop_app()]);
    p.spec.runtime_class_name = Some("gvisor-rc".to_owned());
    p.spec.termination_grace_period_seconds = Some(300);
    let mut created = api.create(&p).expect("pod");
    let uid = created.metadata.uid.clone();

    let k1 = make_kubelet();
    k1.start().await.expect("start 1");
    wait_until("running on gvisor", Duration::from_secs(30), || {
        api.get::<v1::Pod>(NS, "on-gvisor")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    k1.shutdown().await;

    // Require `hostUsers: false` and WEDGE the EARLIER alternate (`kata`).
    created.spec.host_users = Some(false);
    api.force_update(&created).expect("set hostUsers: false");
    alt_wedged.set_wedged(true);

    // Direct router check: an unknown pod still fails closed once the wedged
    // backend's probe times out.
    let probe_router = make_router();
    let unknown_err = probe_router
        .pod_sandbox("unknown-uid", "")
        .await
        .expect_err("unknown pod fails closed while earlier alternate is wedged");
    assert!(
        unknown_err.detail().contains("timed out"),
        "expected timeout error, got: {unknown_err}"
    );
    // And the healthy later alternate's inventory was already recorded.
    assert!(probe_router.pod_backend(&uid).is_some());

    // Cold-start kubelet restart with fresh un-inventoried router: forced
    // teardown on `gvisor` completes promptly despite wedged `kata`.
    let k2 = make_kubelet();
    k2.start().await.expect("start 2");
    wait_until(
        "unisolated gvisor sandbox force-killed despite wedged kata",
        Duration::from_secs(10),
        || {
            alt_healthy.sandbox_ready(&uid).is_none()
                && alt_healthy
                    .containers()
                    .iter()
                    .all(|c| c.pod_uid != uid || !c.is_running())
        },
    )
    .await;

    let stops: Vec<String> = alt_healthy
        .ops()
        .into_iter()
        .filter(|o| o.op.starts_with("stop app#"))
        .map(|o| o.op)
        .collect();
    assert_eq!(stops, vec!["stop app#0 grace=0s".to_owned()]);
    assert_eq!(
        alt_healthy
            .ops()
            .into_iter()
            .filter(|o| o.op.starts_with("sigkill "))
            .count(),
        1
    );
    assert!(
        alt_healthy
            .ops()
            .into_iter()
            .all(|o| !o.op.starts_with("exec app drain"))
    );
    assert!(net.teardowns().contains(&uid));
    k2.shutdown().await;
}

/// F-304 setup: a finished Job (cleanup pending: its volume teardown
/// fails) is restored by a kubelet restart while the runtime cannot list
/// its containers (its stop cannot be re-confirmed), and a pod `next` that
/// fits once the Job is inactive is bound meanwhile. `pods: 1`. Returns
/// `(job uid, next uid)`.
async fn restart_with_unreconciled_finished_job(
    h: &mut Harness,
    slow_list: bool,
) -> (String, String) {
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(5), 0),
    );
    let mut job = pod("job", vec![container("app")]);
    job.spec.restart_policy = "Never".to_owned();
    let uid = h.create_pod(&job).metadata.uid;
    h.vols.fail_teardowns_of(&uid, true);
    wait_until("job Succeeded", Duration::from_secs(60), || {
        h.pod("job").is_some_and(|p| p.status.phase == "Succeeded")
    })
    .await;
    wait_until("sandbox stopped", Duration::from_secs(30), || {
        h.rt.sandbox_ready(&uid) == Some(false)
    })
    .await;
    assert!(h.kubelet.allocation().allocated(&uid).is_some());
    h.kubelet.shutdown().await;
    h.rt.fail_container_listing_of(&uid, true);
    let next_uid = h
        .create_pod(&pod("next", vec![container("web")]))
        .metadata
        .uid;
    let grace = rk_kubelet::allocation::RECONCILE_GRACE;
    if slow_list {
        // No restored worker gets a chance to run until the first list succeeds.
        h.api.inject_fault(
            rk_kubelet::fake::FakeVerb::List,
            "pods",
            rk_client_api::ClientError::from_status(rk_api_meta::Status::too_many_requests(
                "retry initial pod list",
                i32::try_from(grace.as_secs() + 1).expect("retry fits in seconds"),
            )),
        );
    }
    let before = tokio::time::Instant::now();
    h.restart_kubelet().await;
    if slow_list {
        assert!(before.elapsed() > grace);
    }
    (uid, next_uid)
}

/// `pods: 1`, with checkpoints that survive [`Harness::restart_kubelet`]
/// (the default is a fresh in-memory directory per kubelet).
fn pods_one() -> rk_kubelet::KubeletConfig {
    let mut c = config();
    c.resources.pods = 1;
    c.checkpoints = Some(Arc::new(rk_kubelet::checkpoint::CheckpointDir::in_memory()));
    c
}

/// F-304 (rc12 Astra RC12-03): a finished Job still in cleanup is restored
/// from the allocation checkpoint after a kubelet restart and counts again
/// until its worker re-confirms that its containers are stopped. A pod bound
/// meanwhile that fits once the Job is known inactive must not be rejected
/// `OutOfpods` (terminal `Failed`, never revived) in that window: its
/// admission is deferred and it runs once the Job's stop is confirmed.
#[tokio::test(start_paused = true)]
async fn a_pod_that_fits_is_not_rejected_while_a_restored_finished_pod_reconciles() {
    check_finished_job_reconciliation(false).await;
}

#[tokio::test(start_paused = true)]
async fn slow_initial_list_does_not_consume_restart_reconciliation_grace() {
    check_finished_job_reconciliation(true).await;
}

async fn check_finished_job_reconciliation(slow_list: bool) {
    let mut h = Harness::start_with(pods_one()).await;
    let (uid, next_uid) = restart_with_unreconciled_finished_job(&mut h, slow_list).await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    let next = h.pod("next").expect("next");
    assert_ne!(
        next.status.phase, "Failed",
        "a pod that fits once the restored Job is reconciled was rejected: {} {}",
        next.status.reason, next.status.message
    );
    // F-307: the deferral is reported once, never as a generic sync error
    // per retry, and the retries are timed (2 s), not a spin.
    assert!(
        !h.has_event("FailedSync", "pod admission pending retry"),
        "F-307: a pending admission is not a sync error: {:?}",
        h.events()
    );
    let deferred: Vec<v1::Event> = h
        .events()
        .into_iter()
        .filter(|e| e.message.contains("admission deferred"))
        .collect();
    assert_eq!(deferred.len(), 1, "{deferred:?}");
    assert_eq!(deferred[0].count, 1, "{deferred:?}");
    let tries = h.kubelet.allocation().deferred_admissions();
    assert!(
        (5..=15).contains(&tries),
        "F-307: about one retry per 2 s over 20 s, got {tries}"
    );
    assert!(
        h.kubelet.allocation().allocated(&next_uid).is_none(),
        "next must not be admitted while the restored Job still counts"
    );
    assert!(h.kubelet.allocation().allocated(&uid).is_some());

    // The Job's stop is confirmed: it stops counting, `next` is admitted.
    h.rt.fail_container_listing_of(&uid, false);
    wait_until("next Running", Duration::from_secs(60), || {
        h.pod("next").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    assert!(
        h.kubelet.allocation().allocated(&uid).is_some(),
        "the Job keeps its allocation until its cleanup finished"
    );
    h.vols.fail_teardowns_of(&uid, false);
    wait_until("job cleaned up", Duration::from_secs(120), || {
        h.kubelet.allocation().allocated(&uid).is_none()
    })
    .await;
    h.kubelet.shutdown().await;
}

/// F-307: a finished Job restored by a kubelet restart is never
/// re-admitted (it is terminal), yet it keeps its host port until its
/// cleanup finishes, as it would without the restart. A pod bound meanwhile
/// that wants the same port is rejected `NodePorts`, not started onto it.
#[tokio::test(start_paused = true)]
async fn a_restored_finished_pod_keeps_its_host_port_until_its_cleanup() {
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::new(rk_kubelet::checkpoint::CheckpointDir::in_memory()));
    let mut h = Harness::start_with(cfg).await;
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(5), 0),
    );
    let with_port = |mut c: v1::Container| {
        c.ports = vec![v1::ContainerPort {
            host_port: 21017,
            container_port: 80,
            ..v1::ContainerPort::default()
        }];
        c
    };
    let mut job = pod("job", vec![with_port(container("app"))]);
    job.spec.restart_policy = "Never".to_owned();
    let uid = h.create_pod(&job).metadata.uid;
    h.vols.fail_teardowns_of(&uid, true);
    wait_until("job Succeeded", Duration::from_secs(60), || {
        h.pod("job").is_some_and(|p| p.status.phase == "Succeeded")
    })
    .await;
    h.restart_kubelet().await;
    h.create_pod(&pod("next", vec![with_port(container("web"))]));
    wait_until("next decided", Duration::from_secs(60), || {
        h.pod("next")
            .is_some_and(|p| p.status.phase == "Failed" || p.status.phase == "Running")
    })
    .await;
    let next = h.pod("next").expect("next");
    assert_eq!(
        (next.status.phase.as_str(), next.status.reason.as_str()),
        ("Failed", "NodePorts"),
        "F-307: next took the restored Job's host port before its cleanup: {}",
        next.status.message
    );
    assert!(h.kubelet.allocation().allocated(&uid).is_some());
    h.vols.fail_teardowns_of(&uid, false);
    h.kubelet.shutdown().await;
}

/// F-304: the deferral is bounded. When the restored Job never reconciles
/// (its stop is never confirmed), `next` waits at most
/// `RECONCILE_GRACE`, then gets its final admission decision with the Job
/// counted as active (upstream counts every pod it cannot prove
/// terminated): `Failed` / `OutOfpods`.
#[tokio::test(start_paused = true)]
async fn a_deferred_pod_gets_its_final_decision_when_the_reconcile_window_closes() {
    let mut h = Harness::start_with(pods_one()).await;
    let (uid, next_uid) = restart_with_unreconciled_finished_job(&mut h, false).await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert_ne!(h.pod("next").expect("next").status.phase, "Failed");
    let grace = rk_kubelet::allocation::RECONCILE_GRACE;
    wait_until("next rejected", grace + Duration::from_secs(60), || {
        h.pod("next").is_some_and(|p| p.status.phase == "Failed")
    })
    .await;
    let next = h.pod("next").expect("next");
    assert_eq!(next.status.reason, "OutOfpods", "{}", next.status.message);
    assert!(h.kubelet.allocation().allocated(&next_uid).is_none());
    assert!(h.kubelet.allocation().allocated(&uid).is_some());
    h.kubelet.shutdown().await;
}

/// F-336: a stopping kubelet abandons an in-flight graceful kill instead of
/// waiting its grace out (upstream returns from `run()` on its signal,
/// `cmd/kubelet/app/server.go:304,1004-1009`). The runtime outlives the
/// process (a detached managed runtime), so after the restart the pod is
/// still terminating with its `SIGTERM`-ignoring container still running,
/// and the new kubelet's worker kills it again — with the pod's full grace,
/// as upstream (`pkg/kubelet/pod_workers.go:1009-1020`: a fresh worker has
/// no recorded grace and takes `deletionGracePeriodSeconds`) — and never
/// restarts it.
#[tokio::test(start_paused = true)]
async fn shutdown_abandons_a_long_graceful_kill_and_the_next_kubelet_rekills() {
    let mut h = Harness::start().await;
    h.rt.script("app", ContainerScript::default().ignoring_sigterm());
    let mut p = pod("slow", vec![container("app")]);
    p.spec.termination_grace_period_seconds = Some(3600);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("app running", Duration::from_secs(30), || {
        h.containers_named(&uid, "app")
            .iter()
            .any(rk_kubelet::runtime::ContainerInfo::is_running)
    })
    .await;
    h.api.delete::<v1::Pod>(NS, "slow", None).expect("delete");
    wait_until("3600 s stop in flight", Duration::from_secs(30), || {
        h.op_index("stop app#0 grace=3600s").is_some()
            || h.op_index("stop app#0 grace=3599s").is_some()
    })
    .await;

    let stopping = tokio::time::Instant::now();
    h.kubelet.shutdown().await;
    let took = stopping.elapsed();
    assert!(
        took < Duration::from_secs(10),
        "kubelet stop waited the graceful kill out: {took:?}"
    );
    assert!(
        h.ops_matching("sigkill").is_empty(),
        "{:?}",
        h.rt.op_names()
    );
    let pod_now = h.pod("slow").expect("still in the API");
    assert!(pod_now.metadata.deletion_timestamp.is_some());
    assert!(
        h.containers_named(&uid, "app")
            .iter()
            .any(rk_kubelet::runtime::ContainerInfo::is_running),
        "the abandoned stop must not have killed the container"
    );

    let next = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet = next;
    h.kubelet.start().await.expect("restart");
    wait_until(
        "re-killed by the new kubelet",
        Duration::from_secs(30),
        || h.ops_matching("stop app#0 grace=").len() >= 2,
    )
    .await;
    let rekill = h.ops_matching("stop app#0 grace=");
    let last = rekill.last().expect("re-kill");
    assert!(
        last.op == "stop app#0 grace=3600s" || last.op == "stop app#0 grace=3599s",
        "{last:?}"
    );
    // The grace runs out (virtual time): SIGKILL, the pod is removed, and
    // the container was never recreated.
    wait_until("pod removed", Duration::from_secs(4000), || {
        h.pod("slow").is_none()
    })
    .await;
    assert!(!h.ops_matching("sigkill").is_empty());
    assert!(
        h.op_index("create app#1").is_none(),
        "{:?}",
        h.rt.op_names()
    );
    assert!(h.op_index("start app#1").is_none(), "{:?}", h.rt.op_names());
}

/// F-336 r2 tests: an app whose `postStart` exec (`hook`) exits 1, which
/// ignores `SIGTERM`, with an optional slow `preStop` exec (`drain`, 600 s).
fn f336_failing_post_start_app(h: &Harness, pre_stop: bool) -> v1::Container {
    h.rt.script(
        "app",
        ContainerScript::default()
            .ignoring_sigterm()
            .with_exec(|cmd| match cmd.first().map(String::as_str) {
                Some("hook") => (Duration::ZERO, 1, String::new()),
                Some("drain") => (Duration::from_secs(600), 0, String::new()),
                _ => (Duration::ZERO, 0, String::new()),
            }),
    );
    let mut c = container("app");
    c.lifecycle = Some(Box::new(v1::Lifecycle {
        post_start: Some(Box::new(v1::LifecycleHandler {
            exec: exec_handler(&["hook"]),
            ..v1::LifecycleHandler::default()
        })),
        pre_stop: pre_stop.then(|| {
            Box::new(v1::LifecycleHandler {
                exec: exec_handler(&["drain"]),
                ..v1::LifecycleHandler::default()
            })
        }),
        ..v1::Lifecycle::default()
    }));
    c
}

fn app_running(h: &Harness, uid: &str) -> bool {
    h.containers_named(uid, "app")
        .iter()
        .any(rk_kubelet::runtime::ContainerInfo::is_running)
}

/// F336-2 (ruling A2): the stop of a container whose `postStart` failed is
/// owed to no API object, so a stopping kubelet abandons only its WAIT:
/// shutdown returns once the runtime has the `StopContainer` request (well
/// inside 10 s of a 3600 s grace), the runtime's own deadline then kills the
/// `SIGTERM`-ignoring container, and the restarted kubelet applies the
/// restart policy to that exit.
#[tokio::test(start_paused = true)]
async fn f336_failed_post_start_stop_is_sent_before_shutdown_returns() {
    let mut h = Harness::start().await;
    let app = f336_failing_post_start_app(&h, false);
    let mut p = pod("hooked", vec![app]);
    p.spec.termination_grace_period_seconds = Some(3600);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("postStart failed", Duration::from_secs(30), || {
        h.op_index("exec app hook").is_some()
    })
    .await;
    wait_until("postStart stop sent", Duration::from_secs(30), || {
        h.op_index("stop app#0 grace=3600s").is_some()
            || h.op_index("stop app#0 grace=3599s").is_some()
    })
    .await;

    let stopping = tokio::time::Instant::now();
    h.kubelet.shutdown().await;
    let took = stopping.elapsed();
    assert!(
        took < Duration::from_secs(10),
        "kubelet stop waited the postStart kill out: {took:?}"
    );
    assert!(h.kubelet.stop_dispatch_failures().is_empty());
    assert!(
        h.ops_matching("sigkill").is_empty(),
        "{:?}",
        h.rt.op_names()
    );
    assert!(
        app_running(&h, &uid),
        "the stop's grace has not run out yet"
    );

    let next = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet = next;
    h.kubelet.start().await.expect("restart");
    // Past the grace (virtual time): the runtime's deadline SIGKILLs attempt
    // 0. Its exit, not "no app running": the restart policy replaces it at
    // once with attempt 1, whose own postStart fails the same way.
    let sent = h.ops_matching("stop app#0 grace=");
    assert_eq!(
        sent.len(),
        1,
        "stopped once, by the request the stopping kubelet sent: {:?}",
        h.rt.op_names()
    );
    let sent_at = sent[0].at;
    let grace: u64 = sent[0]
        .op
        .trim_start_matches("stop app#0 grace=")
        .trim_end_matches('s')
        .parse()
        .expect("grace");
    wait_until(
        "runtime deadline kill of app#0",
        Duration::from_secs(4000),
        || h.op_index("exited app#0 code=137").is_some(),
    )
    .await;
    let first_at = |prefix: &str| h.ops_matching(prefix).first().map(|o| o.at - sent_at);
    let killed = first_at("sigkill").expect("SIGKILL by the runtime deadline");
    let exited = first_at("exited app#0 code=137").expect("exit");
    // restartPolicy Always: the exit is restarted.
    wait_until(
        "restarted per restartPolicy",
        Duration::from_secs(120),
        || h.op_index("start app#1").is_some(),
    )
    .await;
    let restarted = first_at("start app#1").expect("start app#1");
    eprintln!(
        "F336-2 virtual timings from the stop request (grace {grace}s): \
         sigkill +{killed:?}, exited app#0 +{exited:?}, start app#1 +{restarted:?}"
    );
    assert!(
        killed >= Duration::from_secs(grace) && killed < Duration::from_secs(grace + 1),
        "the runtime deadline fires at the grace: {killed:?}"
    );
    assert_eq!(
        h.ops_matching("stop app#0 grace=").len(),
        1,
        "{:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// F336-2: a shutdown during the failed-`postStart` kill's `preStop` skips
/// the rest of the hook and sends `StopContainer` with the grace that is
/// left, before shutdown returns.
#[tokio::test(start_paused = true)]
async fn f336_shutdown_in_post_start_kill_pre_stop_sends_remaining_grace() {
    let h = Harness::start().await;
    let app = f336_failing_post_start_app(&h, true);
    let mut p = pod("hooked", vec![app]);
    p.spec.termination_grace_period_seconds = Some(3600);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until(
        "preStop of the postStart kill",
        Duration::from_secs(30),
        || h.op_index("exec app drain").is_some(),
    )
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(h.op_index("stop app#0").is_none(), "{:?}", h.rt.op_names());

    let stopping = tokio::time::Instant::now();
    h.kubelet.shutdown().await;
    let took = stopping.elapsed();
    assert!(took < Duration::from_secs(10), "shutdown took {took:?}");
    let stops: Vec<String> = h
        .ops_matching("stop app#0 grace=")
        .into_iter()
        .map(|o| o.op)
        .collect();
    assert_eq!(stops.len(), 1, "{:?}", h.rt.op_names());
    let grace: u64 = stops
        .first()
        .and_then(|s| s.strip_prefix("stop app#0 grace="))
        .and_then(|s| s.strip_suffix('s'))
        .and_then(|s| s.parse().ok())
        .expect("grace");
    assert!(
        (3580..3600).contains(&grace),
        "the remaining grace, not a fresh 3600 s: {grace}"
    );
    assert!(
        h.op_index("exec app drain")
            .is_some_and(|d| { h.op_index("stop app#0").is_some_and(|s| s > d) })
    );
    assert!(h.kubelet.stop_dispatch_failures().is_empty());
    wait_until("runtime deadline kill", Duration::from_secs(4000), || {
        !app_running(&h, &uid)
    })
    .await;
    assert!(
        !h.ops_matching("sigkill").is_empty(),
        "{:?}",
        h.rt.op_names()
    );
}

/// F336-2: when the stop request cannot be written (a broken runtime
/// socket), shutdown stays bounded, records the container id with the
/// reason (the server logs it at warn) and retries nothing.
#[tokio::test(start_paused = true)]
async fn f336_unsent_post_start_stop_is_recorded_and_shutdown_stays_bounded() {
    let h = Harness::start().await;
    let app = f336_failing_post_start_app(&h, true);
    let mut p = pod("hooked", vec![app]);
    p.spec.termination_grace_period_seconds = Some(3600);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until(
        "preStop of the postStart kill",
        Duration::from_secs(30),
        || h.op_index("exec app drain").is_some(),
    )
    .await;
    h.rt.fail_stop_dispatches("app", 1);

    let stopping = tokio::time::Instant::now();
    h.kubelet.shutdown().await;
    let took = stopping.elapsed();
    assert!(took < Duration::from_secs(10), "shutdown took {took:?}");
    let failures = h.kubelet.stop_dispatch_failures();
    let app_id = h
        .containers_named(&uid, "app")
        .first()
        .map(|c| c.id.clone())
        .expect("app");
    assert_eq!(failures.len(), 1, "{failures:?}");
    let (id, reason) = failures.first().expect("failure");
    assert_eq!(id, &app_id);
    assert!(reason.contains("could not be sent"), "{reason}");
    assert_eq!(h.ops_matching("stop_unsent app#0").len(), 1);
    assert!(h.op_index("stop app#0").is_none(), "{:?}", h.rt.op_names());
    assert!(app_running(&h, &uid));
}

/// F336-3: only a graceful stop may be abandoned. The forced zero-grace
/// stop of an incompatible sandbox (a `hostUsers: false` Pod in a
/// host-user-namespace sandbox) completes even when shutdown begins while
/// its inventory is in flight: `stop app#0 grace=0s`, no `preStop`, and no
/// live app when the kubelet detaches.
#[tokio::test(start_paused = true)]
async fn f336_forced_stop_completes_when_shutdown_races_it() {
    let mut h = Harness::start().await;
    h.rt.script("app", ContainerScript::default().ignoring_sigterm());
    let mut app = container("app");
    app.lifecycle = Some(Box::new(v1::Lifecycle {
        pre_stop: Some(Box::new(v1::LifecycleHandler {
            exec: exec_handler(&["drain"]),
            ..v1::LifecycleHandler::default()
        })),
        ..v1::Lifecycle::default()
    }));
    let mut p = pod("web", vec![app]);
    p.spec.termination_grace_period_seconds = Some(300);
    let mut created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    wait_until(
        "running before the upgrade",
        Duration::from_secs(10),
        || h.pod("web").is_some_and(|p| p.status.phase == "Running"),
    )
    .await;
    h.kubelet.shutdown().await;

    created.spec.host_users = Some(false);
    h.api.force_update(&created).expect("set hostUsers: false");
    h.rt.reject_user_namespaces(true);
    // Holds the pod's container inventories (the forced kill's included).
    h.rt.script_container_listing(
        &uid,
        &[rk_kubelet::fake::ListingStep::Slow(Duration::from_secs(20)); 6],
    );
    let next = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet = next;
    h.kubelet.start().await.expect("restart");
    wait_until(
        "incompatible sandbox detected",
        Duration::from_secs(60),
        || h.events().iter().any(|e| e.message.contains("hostUsers")),
    )
    .await;
    assert!(
        h.op_index("stop app#").is_none(),
        "shutdown must begin before the forced stop: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;

    let stops: Vec<String> = h
        .ops_matching("stop app#")
        .into_iter()
        .map(|o| o.op)
        .collect();
    assert_eq!(
        stops,
        vec!["stop app#0 grace=0s".to_owned()],
        "{:?}",
        h.rt.op_names()
    );
    assert!(h.ops_matching("exec app drain").is_empty(), "no preStop");
    assert!(!app_running(&h, &uid), "no live app at detach");
}
