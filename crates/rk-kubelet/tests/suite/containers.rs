//! Restart policies, CrashLoopBackOff, image pull policies / back-off,
//! env / envFrom / command resolution, status conflict retries and
//! `activeDeadlineSeconds`.

use std::collections::BTreeMap;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_client_api::ClientError;
use rk_kubelet::fake::{ContainerScript, FakeVerb};

use crate::harness::{Harness, container, pod, status_of, wait_until, waiting_reason};

#[tokio::test(start_paused = true)]
async fn crash_loop_back_off_doubles_from_ten_seconds() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(1), 1),
    );
    let created = h.create_pod(&pod("web", vec![container("app")]));
    let uid = created.metadata.uid.clone();
    wait_until("4 attempts", Duration::from_secs(200), || {
        h.ops_matching("start app#").len() >= 5
    })
    .await;
    let starts = h.ops_matching("start app#");
    let exits = h.ops_matching("exited app#");
    // Attempt 1 restarts immediately after the first crash; afterwards the
    // restart waits 10s, 20s, 40s after each exit.
    let gaps: Vec<u64> = (1..5)
        .map(|i| starts[i].at.duration_since(exits[i - 1].at).as_secs())
        .collect();
    assert_eq!(gaps, vec![0, 10, 20, 40], "back-off sequence");

    wait_until("CrashLoopBackOff", Duration::from_secs(10), || {
        h.pod("web")
            .is_some_and(|p| waiting_reason(&p, "app").as_deref() == Some("CrashLoopBackOff"))
    })
    .await;
    let p = h.pod("web").expect("pod");
    let s = status_of(&p, "app").expect("status");
    let w = s.state.waiting.as_ref().expect("waiting");
    assert!(
        w.message.starts_with("back-off ")
            && w.message
                .contains("restarting failed container=app pod=web_default("),
        "{}",
        w.message
    );
    assert!(w.message.contains(&uid));
    let last = s.last_state.terminated.as_ref().expect("lastState");
    assert_eq!((last.exit_code, last.reason.as_str()), (1, "Error"));
    assert!(s.restart_count >= 4);
    assert!(!s.ready);
    assert_eq!(p.status.phase, "Running");
    assert!(h.has_event(
        "BackOff",
        "Back-off restarting failed container app in pod web_default"
    ));
    // Old incarnations are garbage-collected (current + previous kept).
    assert!(h.containers_named(&uid, "app").len() <= 2);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn back_off_caps_at_five_minutes() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_millis(100), 2),
    );
    h.create_pod(&pod("web", vec![container("app")]));
    wait_until("9 starts", Duration::from_secs(2000), || {
        h.ops_matching("start app#").len() >= 9
    })
    .await;
    let starts = h.ops_matching("start app#");
    let exits = h.ops_matching("exited app#");
    let gaps: Vec<u64> = (1..9)
        .map(|i| starts[i].at.duration_since(exits[i - 1].at).as_secs())
        .collect();
    assert_eq!(gaps, vec![0, 10, 20, 40, 80, 160, 300, 300]);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn back_off_resets_after_ten_minutes_of_healthy_running() {
    let h = Harness::start().await;
    // Every incarnation runs 11 minutes, then crashes.
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(660), 1),
    );
    h.create_pod(&pod("web", vec![container("app")]));
    wait_until("4 starts", Duration::from_secs(3600), || {
        h.ops_matching("start app#").len() >= 4
    })
    .await;
    let starts = h.ops_matching("start app#");
    let exits = h.ops_matching("exited app#");
    for i in 1..4 {
        assert_eq!(
            starts[i].at.duration_since(exits[i - 1].at).as_secs(),
            0,
            "restart {i} is immediate after a long healthy run"
        );
    }
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn restart_policies_never_and_on_failure() {
    let h = Harness::start().await;
    h.rt.script(
        "ok",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    h.rt.script(
        "bad",
        ContainerScript::exits_after(Duration::from_secs(1), 3),
    );

    let mut never = pod("never", vec![container("bad")]);
    never.spec.restart_policy = "Never".to_owned();
    h.create_pod(&never);
    let mut onf = pod("onfailure", vec![container("ok")]);
    onf.spec.restart_policy = "OnFailure".to_owned();
    h.create_pod(&onf);
    let mut onf_bad = pod("onfailure-bad", vec![container("bad")]);
    onf_bad.spec.restart_policy = "OnFailure".to_owned();
    h.create_pod(&onf_bad);

    wait_until("terminal phases", Duration::from_secs(60), || {
        h.pod("never").is_some_and(|p| p.status.phase == "Failed")
            && h.pod("onfailure")
                .is_some_and(|p| p.status.phase == "Succeeded")
    })
    .await;
    let failed = h.pod("never").expect("pod");
    let t = status_of(&failed, "bad")
        .and_then(|s| s.state.terminated.clone())
        .expect("terminated");
    assert_eq!(t.exit_code, 3);
    assert_eq!(t.reason, "Error");
    wait_until(
        "OnFailure restarts a failing container",
        Duration::from_secs(60),
        || {
            h.pod("onfailure-bad")
                .and_then(|p| status_of(&p, "bad").map(|s| s.restart_count))
                .is_some_and(|n| n >= 1)
        },
    )
    .await;
    assert_eq!(
        h.ops_matching("start ok#").len(),
        1,
        "OnFailure never restarts exit 0"
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn failed_init_container_with_restart_never_fails_the_pod() {
    let h = Harness::start().await;
    h.rt.script(
        "init",
        ContainerScript::exits_after(Duration::from_secs(1), 7),
    );
    let mut p = pod("web", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    p.spec.init_containers = vec![container("init")];
    h.create_pod(&p);
    wait_until("Failed", Duration::from_secs(30), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Failed")
    })
    .await;
    assert!(h.ops_matching("start app#").is_empty(), "app never started");
    let p = h.pod("web").expect("pod");
    assert_eq!(
        waiting_reason(&p, "app").as_deref(),
        Some("PodInitializing"),
        "app container waiting on init"
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn image_pull_policies_and_pull_back_off() {
    let h = Harness::start().await;
    // IfNotPresent + present: no pull.
    h.images.preload("registry.local/cached:1.0");
    let mut cached = container("cached");
    cached.image = "registry.local/cached:1.0".to_owned();
    h.create_pod(&pod("cached", vec![cached]));
    // Never + absent: ErrImageNeverPull.
    let mut never = container("never");
    never.image_pull_policy = "Never".to_owned();
    h.create_pod(&pod("never", vec![never]));
    // Always + 2 failures: ErrImagePull → ImagePullBackOff → success.
    h.images.fail_pulls("registry.local/flaky:1.0", 2);
    let mut flaky = container("flaky");
    flaky.image = "registry.local/flaky:1.0".to_owned();
    flaky.image_pull_policy = "Always".to_owned();
    h.create_pod(&pod("flaky", vec![flaky]));

    wait_until("cached running", Duration::from_secs(10), || {
        h.pod("cached").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    assert!(h.has_event(
        "Pulled",
        "Container image \"registry.local/cached:1.0\" already present on machine"
    ));
    assert!(
        !h.images
            .pulls()
            .contains(&"registry.local/cached:1.0".to_owned())
    );

    wait_until("ErrImageNeverPull", Duration::from_secs(10), || {
        h.pod("never")
            .is_some_and(|p| waiting_reason(&p, "never").as_deref() == Some("ErrImageNeverPull"))
    })
    .await;

    wait_until("flaky running", Duration::from_secs(120), || {
        h.pod("flaky").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let mut seen: Vec<String> = Vec::new();
    for r in h
        .api
        .history::<v1::Pod>("default", "flaky")
        .iter()
        .filter_map(|p| waiting_reason(p, "flaky"))
    {
        if seen.last() != Some(&r) {
            seen.push(r);
        }
    }
    let pos = |r: &str| seen.iter().position(|s| s == r);
    assert!(
        pos("ErrImagePull").is_some_and(|a| pos("ImagePullBackOff").is_some_and(|b| a < b)),
        "ErrImagePull then ImagePullBackOff: {seen:?}"
    );
    assert_eq!(
        h.images
            .pulls()
            .iter()
            .filter(|i| *i == "registry.local/flaky:1.0")
            .count(),
        3
    );
    assert!(h.has_event(
        "Failed",
        "Failed to pull image \"registry.local/flaky:1.0\""
    ));
    assert!(h.has_event(
        "BackOff",
        "Back-off pulling image \"registry.local/flaky:1.0\""
    ));
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn env_env_from_command_args_and_security_context() {
    let h = Harness::start().await;
    let mut cm = v1::ConfigMap::default();
    cm.metadata.name = "cfg".to_owned();
    cm.metadata.namespace = "default".to_owned();
    cm.data = Some(BTreeMap::from([
        ("MODE".to_owned(), "prod".to_owned()),
        ("PORT".to_owned(), "8080".to_owned()),
    ]));
    h.api.create(&cm).expect("cm");
    let mut c = container("app");
    c.env_from = vec![v1::EnvFromSource {
        config_map_ref: Some(Box::new(v1::ConfigMapEnvSource {
            local_object_reference: v1::LocalObjectReference {
                name: "cfg".to_owned(),
            },
            ..v1::ConfigMapEnvSource::default()
        })),
        ..v1::EnvFromSource::default()
    }];
    c.env = vec![
        v1::EnvVar {
            name: "URL".to_owned(),
            value: "http://localhost:$(PORT)/$(MODE)".to_owned(),
            ..v1::EnvVar::default()
        },
        v1::EnvVar {
            name: "POD_NAME".to_owned(),
            value_from: Some(Box::new(v1::EnvVarSource {
                field_ref: Some(Box::new(v1::ObjectFieldSelector {
                    field_path: "metadata.name".to_owned(),
                    ..v1::ObjectFieldSelector::default()
                })),
                ..v1::EnvVarSource::default()
            })),
            ..v1::EnvVar::default()
        },
    ];
    c.command = vec!["/bin/server".to_owned()];
    c.args = vec!["--url=$(URL)".to_owned()];
    c.working_dir = "/srv".to_owned();
    c.security_context = Some(Box::new(v1::SecurityContext {
        run_as_user: Some(1000),
        read_only_root_filesystem: Some(true),
        allow_privilege_escalation: Some(false),
        ..v1::SecurityContext::default()
    }));
    let created = h.create_pod(&pod("web", vec![c]));
    wait_until("running", Duration::from_secs(10), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let info = h
        .containers_named(&created.metadata.uid, "app")
        .pop()
        .expect("container");
    let cfg = h.rt.container_config(&info.id).expect("config");
    let env: BTreeMap<String, String> = cfg.env.iter().cloned().collect();
    assert_eq!(env.get("MODE").map(String::as_str), Some("prod"));
    assert_eq!(
        env.get("URL").map(String::as_str),
        Some("http://localhost:8080/prod")
    );
    assert_eq!(env.get("POD_NAME").map(String::as_str), Some("web"));
    assert!(env.contains_key("PATH"), "image env is the base layer");
    assert_eq!(
        cfg.argv,
        vec!["/bin/server", "--url=http://localhost:8080/prod"]
    );
    assert_eq!(cfg.working_dir, "/srv");
    assert_eq!(cfg.security.uid, 1000);
    assert!(cfg.security.readonly_rootfs && cfg.security.no_new_privs);
    assert!(cfg.log_path.ends_with("/app/0.log"));
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn missing_config_map_is_create_container_config_error_until_created() {
    let h = Harness::start().await;
    let mut c = container("app");
    c.env = vec![v1::EnvVar {
        name: "K".to_owned(),
        value_from: Some(Box::new(v1::EnvVarSource {
            config_map_key_ref: Some(Box::new(v1::ConfigMapKeySelector {
                local_object_reference: v1::LocalObjectReference {
                    name: "late".to_owned(),
                },
                key: "k".to_owned(),
                ..v1::ConfigMapKeySelector::default()
            })),
            ..v1::EnvVarSource::default()
        })),
        ..v1::EnvVar::default()
    }];
    h.create_pod(&pod("web", vec![c]));
    wait_until(
        "CreateContainerConfigError",
        Duration::from_secs(10),
        || {
            h.pod("web").is_some_and(|p| {
                waiting_reason(&p, "app").as_deref() == Some("CreateContainerConfigError")
            })
        },
    )
    .await;
    assert!(h.has_event("Failed", "Error: configmap \"late\" not found"));
    let mut cm = v1::ConfigMap::default();
    cm.metadata.name = "late".to_owned();
    cm.metadata.namespace = "default".to_owned();
    cm.data = Some(BTreeMap::from([("k".to_owned(), "v".to_owned())]));
    h.api.create(&cm).expect("cm");
    wait_until(
        "running after configmap appears",
        Duration::from_secs(30),
        || h.pod("web").is_some_and(|p| p.status.phase == "Running"),
    )
    .await;
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn status_write_conflicts_are_retried_with_a_fresh_resource_version() {
    let h = Harness::start().await;
    for _ in 0..3 {
        h.api.inject_fault(
            FakeVerb::UpdateStatus,
            "pods",
            ClientError::from_status(rk_api_meta::Status::conflict(
                rk_api_meta::GroupResource {
                    group: "",
                    resource: "pods",
                },
                "web",
                "injected",
            )),
        );
    }
    h.create_pod(&pod("web", vec![container("app")]));
    wait_until("running despite conflicts", Duration::from_secs(10), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    assert!(h.api.count(FakeVerb::UpdateStatus, "pods") >= 4);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn active_deadline_fails_the_pod() {
    let h = Harness::start().await;
    let mut p = pod("web", vec![container("app")]);
    p.spec.active_deadline_seconds = Some(20);
    h.create_pod(&p);
    wait_until("Failed", Duration::from_secs(60), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Failed")
    })
    .await;
    let p = h.pod("web").expect("pod");
    assert_eq!(p.status.reason, "DeadlineExceeded");
    assert!(h.op_index("stop app#0").is_some());
    h.kubelet.shutdown().await;
}
