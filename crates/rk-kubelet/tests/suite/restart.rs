//! Kubelet restart: running containers are adopted (never restarted, hooks
//! not re-run, readiness not flapped), crashed-while-down containers are
//! restarted, and orphaned runtime pods are cleaned up.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rk_api_core::core_v1 as v1;
use rk_api_node::RuntimeClass;
use rk_kubelet::fake::{
    ContainerScript, FakeApiServer, FakeImages, FakeNetwork, FakeRuntime, FakeVolumes,
};
use rk_kubelet::router::RuntimeRouter;
use rk_kubelet::runtime::{
    ContainerConfig, IdMapping, PodRuntime, SandboxConfig, UserNamespaceMapping, container_id,
};
use rk_kubelet::status::MESSAGE_MISSING_WAS_RUNNING;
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
    name.clone_into(&mut rc.metadata.name);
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
    "Never".clone_into(&mut job.spec.restart_policy);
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

/// F-340: an UNGRACEFUL node reboot on the default layout (runtime run dir
/// on tmpfs, no graceful node shutdown): the kubelet comes back over an
/// EMPTY runtime while the API still says the pod is Running. Like upstream
/// `convertToAPIContainerStatuses` (`kubelet_pods.go:2642-2677`) the
/// vanished container is first reported `waiting` with `lastState` 137 /
/// `ContainerStatusUnknown` / [`MESSAGE_MISSING_WAS_RUNNING`] and
/// `restartCount + 1`; like `calcRestartCountByLogDir` it promptly creates
/// a new sandbox and restarts the container as that attempt (`0.log` →
/// attempt 1, counted once), never reusing the old attempt's container id
/// or log file. The new container has no older incarnation in the runtime;
/// its `lastState` is the lost attempt's 137 record carried from the
/// previous status (F-330, upstream `convertContainerStatus` with
/// `RestartAllContainersOnContainerExits`, Beta and on by default since 1.36,
/// `kube_features.go:2077-2080`, `kubelet_pods.go:2339-2350`; the record is
/// `:2668`'s).
#[tokio::test(start_paused = true)]
async fn ungraceful_reboot_with_a_wiped_runtime_restarts_with_bumped_count() {
    let mut cfg = config();
    cfg.log_root = std::env::temp_dir().join(format!(
        "rk-kubelet-f340-logs-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let mut h = Harness::start_with(cfg).await;
    let created = h.create_pod(&pod("web", vec![container("app"), container("side")]));
    let uid = created.metadata.uid.clone();
    wait_until("running", Duration::from_secs(10), || {
        h.pod("web")
            .and_then(|p| status_of(&p, "app").map(|s| s.state.running.is_some()))
            == Some(true)
    })
    .await;
    let app_started = h
        .pod("web")
        .and_then(|p| {
            status_of(&p, "app")
                .and_then(|s| s.state.running.as_ref())
                .map(|r| r.started_at)
        })
        .expect("app startedAt");
    // What attempt 0 left on the persistent log root.
    let logs = h
        .config
        .log_root
        .join(format!("{NS}_web_{uid}"))
        .join("app");
    std::fs::create_dir_all(&logs).expect("log dir");
    std::fs::write(logs.join("0.log"), b"attempt 0\n").expect("0.log");
    // A rotated generation (rustkube-rt's `<live>.<YYYYMMDD-HHMMSS.nnnnnnnnn>`).
    std::fs::write(logs.join("0.log.20261214-120000.000000001"), b"older\n").expect("rotated");

    // Power cut: the kubelet and the runtime vanish; the new boot's
    // runtime (fresh run dir) knows nothing. Its first sandbox creation
    // fails, so the status of the vanished container is published before
    // anything replaces it.
    h.kubelet.shutdown().await;
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    h.rt.fail_sandbox_creates(1);
    h.restart_kubelet().await;
    wait_until(
        "restarted with restartCount 1",
        Duration::from_secs(30),
        || {
            h.pod("web").and_then(|p| {
                status_of(&p, "app").map(|s| (s.restart_count, s.state.running.is_some()))
            }) == Some((1, true))
        },
    )
    .await;
    let lost = h
        .api
        .history::<v1::Pod>(NS, "web")
        .into_iter()
        .find_map(|p| {
            status_of(&p, "app")
                .filter(|s| s.state.waiting.is_some())
                .and_then(|s| Some((s.restart_count, s.last_state.terminated.clone()?)))
        });
    let (lost_rc, lost) = lost.expect("the vanished container was reported waiting");
    assert_eq!(lost_rc, 1, "restartCount + 1 for the lost attempt");
    assert_eq!(
        (lost.exit_code, lost.reason.as_str(), lost.message.as_str()),
        (137, "ContainerStatusUnknown", MESSAGE_MISSING_WAS_RUNNING)
    );
    assert!(lost.finished_at.is_zero(), "no time is invented");
    let p = h.pod("web").expect("pod");
    let st = status_of(&p, "app").expect("app");
    assert_eq!(st.restart_count, 1, "the lost attempt is counted once");
    assert_eq!(
        st.container_id,
        format!("rustkube://{}", container_id(&uid, "app", 1)),
        "a new container id, never attempt 0 again"
    );
    let last = st.last_state.terminated.clone();
    assert_eq!(
        last.as_ref()
            .map(|t| (t.exit_code, t.reason.as_str(), t.message.as_str())),
        Some((137, "ContainerStatusUnknown", MESSAGE_MISSING_WAS_RUNNING)),
        "lastState carries the lost attempt's record (kubelet_pods.go:2339-2350)"
    );
    assert!(!app_started.is_zero(), "app was running before the cut");
    let ids: Vec<u32> = h
        .containers_named(&uid, "app")
        .iter()
        .map(|c| c.attempt)
        .collect();
    assert_eq!(ids, [1], "one new container, attempt 1");
    assert!(h.rt.sandbox_uids().contains(&uid), "new sandbox");
    assert_eq!(
        std::fs::read(logs.join("0.log")).expect("0.log kept"),
        b"attempt 0\n",
        "the old attempt's log is never reused or truncated"
    );

    // F340-4 (audit2): a kubelet-only restart (same boot, same runtime:
    // attempt 1 keeps running, its older incarnation is gone) and a forced
    // status write (another container crashes) keep the reconstructed
    // `lastState` and the container id.
    h.restart_kubelet().await;
    let side = h
        .containers_named(&uid, "side")
        .last()
        .map(|c| c.id.clone())
        .expect("side running");
    let side_rc = status_of(&p, "side").map_or(0, |s| s.restart_count);
    h.rt.crash(&side, 1);
    wait_until(
        "status rewritten after side crashed",
        Duration::from_secs(60),
        || {
            h.pod("web")
                .and_then(|p| status_of(&p, "side").map(|s| s.restart_count))
                == Some(side_rc + 1)
        },
    )
    .await;
    let p = h.pod("web").expect("pod");
    let again = status_of(&p, "app").expect("app");
    assert_eq!(
        again.container_id, st.container_id,
        "same container adopted"
    );
    assert_eq!(again.restart_count, 1);
    assert_eq!(
        again.last_state.terminated, last,
        "kubelet restart changed lastState"
    );
    h.kubelet.shutdown().await;
    drop(std::fs::remove_dir_all(&h.config.log_root));
}

/// A log root of its own for one F-340 test.
fn f340_log_root(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "rk-kubelet-f340-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ))
}

fn f340_starts(h: &Harness, name: &str) -> Vec<String> {
    h.ops_matching(&format!("start {name}#"))
        .into_iter()
        .map(|o| o.op)
        .collect()
}

/// Seeds `<attempt>.log` of `container` (what that attempt wrote) with an
/// old modification time: the logs of a silent long-runner.
fn f340_seed_log(h: &Harness, pod: &str, uid: &str, container: &str, attempt: u32) -> Vec<u8> {
    let dir = h
        .config
        .log_root
        .join(format!("{NS}_{pod}_{uid}"))
        .join(container);
    std::fs::create_dir_all(&dir).expect("log dir");
    let body = format!("{container} attempt {attempt}\n").into_bytes();
    let f = dir.join(format!("{attempt}.log"));
    std::fs::write(&f, &body).expect("log");
    std::fs::File::options()
        .write(true)
        .open(&f)
        .and_then(|f| f.set_modified(UNIX_EPOCH + Duration::from_secs(1_600_000_000)))
        .expect("mtime");
    body
}

/// Power cut over the default layout: kubelet and runtime vanish, the new
/// boot's runtime (fresh tmpfs run dir) knows nothing; `scripts` are set on
/// it before the kubelet comes back.
async fn f340_power_cut(h: &mut Harness, scripts: &[(&str, ContainerScript)]) {
    h.kubelet.shutdown().await;
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    for (name, s) in scripts {
        h.rt.script(name, s.clone());
    }
    h.restart_kubelet().await;
}

/// F340-1 (audit2): a dead sandbox (persistent run dir, dead pins: the
/// runtime kept the records, `A` exited 0, `B` lost) is re-created. Under
/// `OnFailure` the completed container is NOT run again (upstream
/// `computePodActions` decides from the statuses before the teardown); the
/// lost one restarts as `previous + 1` with its recorded exit as
/// `lastState`.
#[tokio::test(start_paused = true)]
async fn f340_recreated_sandbox_never_reruns_completed_onfailure_work() {
    let h = Harness::start().await;
    h.rt.script(
        "done",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    let mut p = pod("mixed", vec![container("done"), container("work")]);
    p.spec.restart_policy = "OnFailure".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until(
        "done exited 0, work running",
        Duration::from_secs(30),
        || {
            h.pod("mixed").is_some_and(|p| {
                status_of(&p, "done")
                    .and_then(|s| s.state.terminated.as_ref())
                    .is_some_and(|t| t.exit_code == 0)
                    && status_of(&p, "work").is_some_and(|s| s.state.running.is_some())
            })
        },
    )
    .await;
    h.rt.lose_sandbox(&uid);
    wait_until(
        "a start in the new sandbox",
        Duration::from_secs(60),
        || f340_starts(&h, "done").len() + f340_starts(&h, "work").len() > 2,
    )
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(
        f340_starts(&h, "done"),
        ["start done#0"],
        "completed OnFailure container ran again"
    );
    let p = h.pod("mixed").expect("pod");
    let done = status_of(&p, "done").expect("done");
    let t = done.state.terminated.as_ref().expect("done terminated");
    assert_eq!((t.exit_code, done.restart_count), (0, 0));
    let work = status_of(&p, "work").expect("work");
    let last = work.last_state.terminated.as_ref().expect("work lastState");
    assert_eq!(
        last.exit_code, 137,
        "the recorded exit, not an invented one"
    );
    assert_eq!(f340_starts(&h, "work"), ["start work#0", "start work#1"]);
    h.kubelet.shutdown().await;
}

/// F340-1 (audit2): a running `Never` Job whose sandbox died is not run
/// again; the pod fails.
#[tokio::test(start_paused = true)]
async fn f340_recreated_sandbox_never_reruns_a_never_job() {
    let h = Harness::start().await;
    let mut p = pod("job", vec![container("job")]);
    p.spec.restart_policy = "Never".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("job running", Duration::from_secs(30), || {
        h.pod("job")
            .and_then(|p| status_of(&p, "job").map(|s| s.state.running.is_some()))
            == Some(true)
    })
    .await;
    h.rt.lose_sandbox(&uid);
    wait_until("Never pod Failed", Duration::from_secs(60), || {
        h.pod("job").is_some_and(|p| p.status.phase == "Failed")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(
        f340_starts(&h, "job"),
        ["start job#0"],
        "Never job ran again"
    );
    h.kubelet.shutdown().await;
}

/// F340-2 (audit2): an ephemeral container that ran before a power cut
/// over the default layout is one-shot: never started again, its old id
/// and log never reused.
#[tokio::test(start_paused = true)]
async fn f340_ephemeral_container_is_not_rerun_after_a_power_cut() {
    let mut cfg = config();
    cfg.log_root = f340_log_root("eph");
    let mut h = Harness::start_with(cfg).await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("app running", Duration::from_secs(30), || {
        h.pod("web")
            .and_then(|p| status_of(&p, "app").map(|s| s.state.running.is_some()))
            == Some(true)
    })
    .await;
    let mut p = h.pod("web").expect("pod");
    p.spec.ephemeral_containers.push(v1::EphemeralContainer {
        ephemeral_container_common: v1::EphemeralContainerCommon {
            name: "debugger".to_owned(),
            image: "registry.local/debug:1.0".to_owned(),
            ..v1::EphemeralContainerCommon::default()
        },
        target_container_name: String::new(),
    });
    p.metadata.generation += 1;
    h.api.force_update(&p).expect("add debugger");
    wait_until("debugger running", Duration::from_secs(30), || {
        h.pod("web").is_some_and(|p| {
            p.status
                .ephemeral_container_statuses
                .iter()
                .any(|s| s.name == "debugger" && s.state.running.is_some())
        })
    })
    .await;
    let log = f340_seed_log(&h, "web", &uid, "debugger", 0);
    f340_seed_log(&h, "web", &uid, "app", 0);
    f340_power_cut(&mut h, &[]).await;
    wait_until("app restarted", Duration::from_secs(60), || {
        h.pod("web")
            .and_then(|p| status_of(&p, "app").map(|s| s.restart_count))
            == Some(1)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(
        f340_starts(&h, "debugger").is_empty() && h.ops_matching("create debugger#").is_empty(),
        "ephemeral container ran again after the power cut: {:?}",
        h.rt.op_names()
    );
    let dir = h
        .config
        .log_root
        .join(format!("{NS}_web_{uid}"))
        .join("debugger");
    assert_eq!(std::fs::read(dir.join("0.log")).expect("0.log"), log);
    h.kubelet.shutdown().await;
    drop(std::fs::remove_dir_all(&h.config.log_root));
}

/// F340-3 (audit2), F-340 r5 published-state matrix: after a power cut over
/// the default layout (no durable container history: an uninitialized
/// journal) the logs give only the attempt count. A published completed
/// init container is held (never run again, never reported as a failure);
/// a real prior failure keeps its published exit 1 and restarts; a silent
/// long-runner (last log line long ago) is reported as upstream reports a
/// vanished running container (137 / `ContainerStatusUnknown` /
/// [`MESSAGE_MISSING_WAS_RUNNING`], no times) before it restarts, never
/// with an exit or a time taken from its log.
#[tokio::test(start_paused = true)]
async fn f340_power_cut_history_comes_from_the_published_status_not_logs() {
    let mut cfg = config();
    cfg.log_root = f340_log_root("hist");
    let mut h = Harness::start_with(cfg).await;
    h.rt.script(
        "init",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    h.rt.script(
        "crash",
        ContainerScript::exits_after(Duration::from_secs(1), 1),
    );
    let mut p = pod("web", vec![container("app"), container("crash")]);
    p.spec.init_containers = vec![container("init")];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until(
        "app running, crash backing off",
        Duration::from_secs(60),
        || {
            h.pod("web").is_some_and(|p| {
                status_of(&p, "app").is_some_and(|s| s.state.running.is_some())
                    && status_of(&p, "crash").is_some_and(|s| {
                        s.state
                            .waiting
                            .as_ref()
                            .is_some_and(|w| w.reason == "CrashLoopBackOff")
                    })
            })
        },
    )
    .await;
    let before = h.pod("web").expect("pod");
    let app_started = status_of(&before, "app")
        .and_then(|s| s.state.running.as_ref())
        .map(|r| r.started_at)
        .expect("app startedAt");
    let crash_rc = status_of(&before, "crash").expect("crash").restart_count;
    f340_seed_log(&h, "web", &uid, "init", 0);
    f340_seed_log(&h, "web", &uid, "app", 0);
    for a in 0..=u32::try_from(crash_rc).expect("rc") {
        f340_seed_log(&h, "web", &uid, "crash", a);
    }
    // Hold the replacement until the asynchronous publisher has sent
    // the missing status. Otherwise it may coalesce it with Running.
    h.vols.block_setups(true);
    let cut = h.clock.now();
    f340_power_cut(
        &mut h,
        &[
            (
                "init",
                ContainerScript::exits_after(Duration::from_secs(1), 0),
            ),
            (
                "crash",
                ContainerScript::exits_after(Duration::from_secs(1), 1),
            ),
        ],
    )
    .await;
    wait_until(
        "vanished app published before setup completes",
        Duration::from_secs(60),
        || {
            h.vols.setups_blocked() > 0
                && h.pod("web").is_some_and(|p| {
                    status_of(&p, "app").is_some_and(|s| {
                        s.state.waiting.is_some() && s.last_state.terminated.is_some()
                    })
                })
        },
    )
    .await;
    h.vols.block_setups(false);
    wait_until(
        "app restarted as attempt 1",
        Duration::from_secs(60),
        || {
            h.pod("web").is_some_and(|p| {
                status_of(&p, "app")
                    .is_some_and(|s| s.restart_count == 1 && s.state.running.is_some())
            })
        },
    )
    .await;
    let history = h.api.history::<v1::Pod>(NS, "web");
    let lost = history.iter().find_map(|p| {
        status_of(p, "app")
            .filter(|s| s.state.waiting.is_some())
            .and_then(|s| Some((s.restart_count, s.last_state.terminated.clone()?)))
    });
    let (lost_rc, lost) = lost.expect("the vanished app was reported waiting");
    assert_eq!(lost_rc, 1);
    assert_eq!(
        (lost.exit_code, lost.reason.as_str(), lost.message.as_str()),
        (137, "ContainerStatusUnknown", MESSAGE_MISSING_WAS_RUNNING),
        "never an exit taken from the log"
    );
    assert!(
        lost.finished_at.is_zero() && lost.started_at.is_zero(),
        "no time taken from the log (cut at {cut:?}, app started {app_started:?})"
    );
    let init_failed = history.iter().any(|p| {
        status_of(p, "init").is_some_and(|s| {
            [&s.state, &s.last_state]
                .iter()
                .any(|st| st.terminated.as_ref().is_some_and(|t| t.exit_code != 0))
        })
    });
    assert!(!init_failed, "completed init reported as a failure");
    let p = h.pod("web").expect("pod");
    let init = status_of(&p, "init").expect("init");
    assert!(
        f340_starts(&h, "init").is_empty(),
        "a published completed init ran again: {:?}",
        h.rt.op_names()
    );
    assert_eq!(init.restart_count, 0, "the held init keeps its status");
    assert_eq!(
        init.state.terminated.as_ref().map(|t| t.exit_code),
        Some(0),
        "init stays completed"
    );
    // The crashing container runs again as a new attempt (never an old
    // one) and reports that attempt's exit.
    wait_until(
        "crash failed again as a new attempt",
        Duration::from_secs(120),
        || {
            h.pod("web").is_some_and(|p| {
                status_of(&p, "crash").is_some_and(|s| {
                    s.restart_count > crash_rc
                        && s.last_state
                            .terminated
                            .as_ref()
                            .or(s.state.terminated.as_ref())
                            .is_some_and(|t| t.exit_code == 1)
                })
            })
        },
    )
    .await;
    h.kubelet.shutdown().await;
    drop(std::fs::remove_dir_all(&h.config.log_root));
}

/// Publishes `container` of pod `name` as still running (the status of an
/// exit that never reached the API before a crash).
fn f340_publish_running(h: &Harness, name: &str, container: &str) {
    let mut p = h.pod(name).expect("pod");
    for s in &mut p.status.container_statuses {
        if s.name == container {
            s.state = v1::ContainerState {
                running: Some(Box::new(v1::ContainerStateRunning {
                    started_at: rk_kubelet::api::ns_to_time(1_700_000_000_000_000_000),
                })),
                ..v1::ContainerState::default()
            };
        }
    }
    h.api.force_update_status(&p).expect("lagging status");
}

async fn f340_mixed_onfailure(h: &Harness) -> String {
    h.rt.script(
        "done",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    let mut p = pod("mixed", vec![container("done"), container("work")]);
    "OnFailure".clone_into(&mut p.spec.restart_policy);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until(
        "done exited 0, work running",
        Duration::from_secs(30),
        || {
            h.pod("mixed").is_some_and(|p| {
                status_of(&p, "done")
                    .and_then(|s| s.state.terminated.as_ref())
                    .is_some_and(|t| t.exit_code == 0)
                    && status_of(&p, "work").is_some_and(|s| s.state.running.is_some())
            })
        },
    )
    .await;
    uid
}

async fn f340_start_kubelet(h: &mut Harness) {
    let next = Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet = next;
    h.kubelet.start().await.expect("restart");
}

/// F340-1 durability (coordinator condition on the kubelet-side history):
/// the kubelet crashes after it released the dead sandbox (its container
/// records are gone) and before anything started again, while the API
/// still shows the completed container running. The durable history wins
/// over that lagging status: the completed `OnFailure` container is not run
/// again. Once the pod is deleted its history is released.
#[tokio::test(start_paused = true)]
async fn f340_history_survives_a_kubelet_crash_between_release_and_start() {
    let store = Arc::new(rk_kubelet::checkpoint::CheckpointDir::in_memory());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&store));
    let mut h = Harness::start_with(cfg).await;
    let uid = f340_mixed_onfailure(&h).await;
    h.rt.fail_sandbox_creates(u32::MAX);
    h.rt.lose_sandbox(&uid);
    wait_until("old sandbox released", Duration::from_secs(60), || {
        !h.rt.sandbox_uids().contains(&uid) && h.containers_named(&uid, "done").is_empty()
    })
    .await;
    h.kubelet.shutdown().await;
    f340_publish_running(&h, "mixed", "done");
    h.rt.fail_sandbox_creates(0);
    f340_start_kubelet(&mut h).await;
    wait_until(
        "a start in the new sandbox",
        Duration::from_secs(120),
        || f340_starts(&h, "done").len() + f340_starts(&h, "work").len() > 2,
    )
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(
        f340_starts(&h, "done"),
        ["start done#0"],
        "completed OnFailure container ran again after the kubelet crash"
    );
    assert_eq!(f340_starts(&h, "work"), ["start work#0", "start work#1"]);
    let body = store
        .load(rk_kubelet::prior_checkpoint::PRIOR_FILE)
        .expect("load")
        .expect("history recorded");
    assert!(String::from_utf8_lossy(&body).contains(&uid));
    h.api
        .delete::<v1::Pod>(NS, "mixed", Some(0))
        .expect("delete");
    wait_until("history released", Duration::from_secs(120), || {
        store
            .load(rk_kubelet::prior_checkpoint::PRIOR_FILE)
            .ok()
            .flatten()
            .is_some_and(|b| !String::from_utf8_lossy(&b).contains(&uid))
    })
    .await;
    h.kubelet.shutdown().await;
}

/// F-340 / F340-R3-7: the history checkpoint is corrupt when the kubelet
/// comes back after a power cut and the API status lags. An `OnFailure`
/// container whose last attempt then rests only on the published status may
/// run more than once (upstream at-least-once): its lost attempt restarts,
/// with a Warning naming the set-aside file; nothing is held, so the pod
/// reports no `rustkube.io/ContainerHistoryUncertain` condition.
#[tokio::test(start_paused = true)]
async fn f340_corrupt_history_restarts_onfailure_work_and_reports() {
    let store = Arc::new(rk_kubelet::checkpoint::CheckpointDir::in_memory());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&store));
    let mut h = Harness::start_with(cfg).await;
    let uid = f340_mixed_onfailure(&h).await;
    h.kubelet.shutdown().await;
    h.rt = Arc::new(FakeRuntime::new(Arc::clone(&h.clock)));
    store
        .store(rk_kubelet::prior_checkpoint::PRIOR_FILE, b"v1\ntorn")
        .expect("corrupt");
    f340_publish_running(&h, "mixed", "done");
    f340_start_kubelet(&mut h).await;
    wait_until("reported", Duration::from_secs(60), || {
        h.has_event(
            "ContainerHistoryUnknown",
            "restart under their restart policy",
        ) && h.has_event("ContainerHistoryUnknown", "damaged-")
    })
    .await;
    wait_until("done restarted", Duration::from_secs(120), || {
        !f340_starts(&h, "done").is_empty()
    })
    .await;
    let p = h.pod("mixed").expect("pod");
    assert!(
        !p.status
            .conditions
            .iter()
            .any(|c| c.type_ == rk_kubelet::status::HISTORY_CONDITION),
        "nothing is held: {:?}",
        p.status.conditions
    );
    let body = store
        .load(rk_kubelet::prior_checkpoint::PRIOR_FILE)
        .expect("valid again")
        .expect("history recorded");
    assert!(String::from_utf8_lossy(&body).contains(&uid));
    h.kubelet.shutdown().await;
}
