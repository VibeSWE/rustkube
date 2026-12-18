//! Regression tests for the `rk-kubelet-core` review findings: terminal
//! pods across restarts, the UID cleanup gate, observed-state teardown,
//! sandbox loss, token / payload refresh, image credential provenance, the
//! independent Lease heartbeat, event validity + hook redaction,
//! `runAsNonRoot`, node registration races, image-change restarts,
//! `OnFailure` probe kills, startup-probe adoption, deletes during slow
//! pulls, shutdown ordering, forced read-only payload volumes and the
//! race-free orphan sweep.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use rk_api_coordination::Lease;
use rk_api_core::core_v1 as v1;
use rk_api_meta::wellknown::{Format, Quantity};
use rk_api_meta::{GroupResource, Status};
use rk_client_api::ClientError;
use rk_kubelet::events::validate_legacy_event;
use rk_kubelet::fake::{ContainerScript, FakeImages, FakeVerb};
use rk_kubelet::runtime::{PodRuntime, SandboxConfig};
use rk_kubelet::volumes::VolumeKind;

use crate::harness::{
    Harness, NODE, NS, condition, config, container, exec_handler, exec_probe, pod, status_of,
    wait_until, waiting_reason,
};

fn ready(h: &Harness, name: &str) -> bool {
    h.pod(name)
        .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
}

fn running(h: &Harness, name: &str) -> bool {
    h.pod(name).is_some_and(|p| p.status.phase == "Running")
}

fn plan_has(h: &Harness, uid: &str, needle: &[u8]) -> bool {
    h.vols.plans(uid).is_some_and(|ps| {
        ps.iter().any(|p| match &p.kind {
            VolumeKind::Payload { payload, .. } => payload.values().any(|f| f.data == needle),
            _ => false,
        })
    })
}

fn node_cond(n: &v1::Node, ty: &str) -> Option<v1::NodeCondition> {
    n.status.conditions.iter().find(|c| c.type_ == ty).cloned()
}

// ---------------------------------------------------------------- P1 #4

#[tokio::test(start_paused = true)]
async fn terminal_job_pod_is_never_resurrected_after_kubelet_restart() {
    let mut h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(2), 0),
    );
    let mut p = pod("job", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("Succeeded", Duration::from_secs(30), || {
        h.pod("job").is_some_and(|p| p.status.phase == "Succeeded")
    })
    .await;
    wait_until(
        "sandbox stopped and network detached",
        Duration::from_secs(30),
        || h.rt.sandbox_ready(&uid) == Some(false) && !h.net.attached().contains(&uid),
    )
    .await;
    let before = h.pod("job").expect("pod");
    let sandboxes = h.ops_matching("create_sandbox").len();

    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(
        h.ops_matching("create_sandbox").len(),
        sandboxes,
        "a terminal pod never gets a new sandbox"
    );
    assert_eq!(h.ops_matching("start app#").len(), 1);
    let after = h.pod("job").expect("terminal pods are kept");
    assert_eq!(after.status.phase, "Succeeded");
    assert_eq!(
        after.status.container_statuses, before.status.container_statuses,
        "recorded terminal status is preserved verbatim"
    );
    let app = status_of(&after, "app").expect("app");
    assert_eq!(
        app.state.terminated.as_ref().map(|t| t.reason.as_str()),
        Some("Completed")
    );
    h.kubelet.shutdown().await;
}

// ---------------------------------------------------------------- P1 #5

#[tokio::test(start_paused = true)]
async fn failed_teardown_is_retried_and_holds_the_uid_until_it_succeeds() {
    let h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("running", Duration::from_secs(10), || running(&h, "web")).await;
    h.rt.fail_sandbox_removals(2);
    h.net.fail_teardowns(1);
    h.api.delete::<v1::Pod>(NS, "web", Some(1)).expect("delete");
    let first = format!("remove_sandbox {uid}");
    wait_until("first teardown attempt", Duration::from_secs(10), || {
        !h.ops_matching(&first).is_empty()
    })
    .await;
    assert!(
        h.pod("web").is_some(),
        "the API object is not released while teardown fails: {:?}",
        h.rt.op_names()
    );
    wait_until("deleted after retries", Duration::from_secs(120), || {
        h.pod("web").is_none()
    })
    .await;
    assert!(h.ops_matching(&first).len() >= 3, "{:?}", h.rt.op_names());
    assert!(h.rt.sandbox_uids().is_empty());
    assert!(!h.net.attached().contains(&uid));
    assert!(h.vols.teardowns().contains(&uid));
    assert!(h.has_event("FailedKillPod", "injected"));
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn pods_already_deleting_at_startup_get_cni_and_volume_teardown() {
    let mut h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("running", Duration::from_secs(10), || running(&h, "web")).await;
    h.kubelet.shutdown().await;
    h.api
        .delete::<v1::Pod>(NS, "web", Some(30))
        .expect("graceful delete");
    assert!(
        h.pod("web")
            .is_some_and(|p| p.metadata.deletion_timestamp.is_some())
    );
    assert!(h.net.attached().contains(&uid));

    h.restart_kubelet().await;
    wait_until("deleted", Duration::from_secs(120), || {
        h.pod("web").is_none()
    })
    .await;
    assert!(
        h.net.teardowns().contains(&uid),
        "CNI DEL from observed state"
    );
    assert!(!h.net.attached().contains(&uid));
    assert!(h.vols.teardowns().contains(&uid));
    assert!(h.rt.sandbox_uids().is_empty());
    h.kubelet.shutdown().await;
}

// ---------------------------------------------------------------- P1 #6

#[tokio::test(start_paused = true)]
async fn lost_sandbox_is_recreated_with_a_fresh_network_attachment() {
    let h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("Ready", Duration::from_secs(10), || ready(&h, "web")).await;
    let setups = h.net.setups().len();
    h.rt.lose_sandbox(&uid);
    wait_until("SandboxChanged", Duration::from_secs(30), || {
        h.has_event("SandboxChanged", "will be killed and re-created")
    })
    .await;
    wait_until("Ready on a new sandbox", Duration::from_secs(120), || {
        ready(&h, "web") && h.ops_matching("create_sandbox").len() == 2
    })
    .await;
    assert!(
        h.net.teardowns().contains(&uid),
        "stale CNI attachment released"
    );
    assert!(h.net.setups().len() > setups, "CNI ADD re-run");
    assert_eq!(
        h.ops_matching("start app#").len(),
        2,
        "app restarted in the new sandbox"
    );
    h.kubelet.shutdown().await;
}

// ---------------------------------------------------------------- P1 #7

#[tokio::test(start_paused = true)]
async fn tokens_refresh_at_eighty_percent_and_payload_volumes_are_rematerialised() {
    let h = Harness::start().await;
    let mut cm = v1::ConfigMap::default();
    cm.metadata.name = "app-config".to_owned();
    cm.metadata.namespace = NS.to_owned();
    cm.data = Some(BTreeMap::from([("mode".to_owned(), "v1".to_owned())]));
    h.api.create(&cm).expect("cm");

    let mut c = container("app");
    c.volume_mounts = vec![
        v1::VolumeMount {
            name: "config".to_owned(),
            mount_path: "/etc/app".to_owned(),
            ..v1::VolumeMount::default()
        },
        v1::VolumeMount {
            name: "token".to_owned(),
            mount_path: "/var/run/token".to_owned(),
            ..v1::VolumeMount::default()
        },
    ];
    let mut p = pod("web", vec![c]);
    p.spec.service_account_name = "default".to_owned();
    p.spec.volumes = vec![
        v1::Volume {
            name: "config".to_owned(),
            volume_source: v1::VolumeSource {
                config_map: Some(Box::new(v1::ConfigMapVolumeSource {
                    local_object_reference: v1::LocalObjectReference {
                        name: "app-config".to_owned(),
                    },
                    ..v1::ConfigMapVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        },
        v1::Volume {
            name: "token".to_owned(),
            volume_source: v1::VolumeSource {
                projected: Some(Box::new(v1::ProjectedVolumeSource {
                    sources: Some(vec![v1::VolumeProjection {
                        service_account_token: Some(Box::new(v1::ServiceAccountTokenProjection {
                            audience: "api".to_owned(),
                            expiration_seconds: Some(3600),
                            path: "token".to_owned(),
                            user: None,
                        })),
                        ..v1::VolumeProjection::default()
                    }]),
                    ..v1::ProjectedVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        },
    ];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("running", Duration::from_secs(10), || running(&h, "web")).await;
    let tokens = || h.api.count(FakeVerb::CreateSubresource, "serviceaccounts");
    assert_eq!(tokens(), 1);
    assert!(plan_has(&h, &uid, b"v1"));

    let mut cm = h.api.get::<v1::ConfigMap>(NS, "app-config").expect("cm");
    cm.data = Some(BTreeMap::from([("mode".to_owned(), "v2".to_owned())]));
    h.api.force_update(&cm).expect("update cm");
    wait_until("ConfigMap re-projected", Duration::from_secs(180), || {
        plan_has(&h, &uid, b"v2")
    })
    .await;
    assert_eq!(tokens(), 1, "a fresh token is reused by periodic refreshes");

    // 80 % of a 3600 s token is 2880 s.
    tokio::time::sleep(Duration::from_secs(2600)).await;
    assert_eq!(tokens(), 1, "not refreshed before 80 % of its lifetime");
    tokio::time::sleep(Duration::from_secs(500)).await;
    assert!(tokens() >= 2, "refreshed after 80 % of its lifetime");
    assert_eq!(
        h.ops_matching("start app#").len(),
        1,
        "refreshes never restart containers"
    );
    h.kubelet.shutdown().await;
}

// ---------------------------------------------------------------- P1 #8

#[tokio::test(start_paused = true)]
async fn cached_private_images_require_the_credentials_they_were_pulled_with() {
    let h = Harness::start().await;
    let image = "registry.local/private:1.0";
    h.images.preload(image);
    h.images.make_private(image, b"secret-a");
    let app = |policy: &str| v1::Container {
        image: image.to_owned(),
        image_pull_policy: policy.to_owned(),
        ..container("app")
    };

    h.create_pod(&pod("never", vec![app("Never")]));
    wait_until("ErrImageNeverPull", Duration::from_secs(10), || {
        h.pod("never")
            .is_some_and(|p| waiting_reason(&p, "app").as_deref() == Some("ErrImageNeverPull"))
    })
    .await;
    assert!(h.has_event("ErrImageNeverPull", "does not have the proper auth"));

    let mut secret = v1::Secret::default();
    secret.metadata.name = "regcred".to_owned();
    secret.metadata.namespace = NS.to_owned();
    secret.type_ = "kubernetes.io/dockerconfigjson".to_owned();
    secret.data = Some(BTreeMap::from([(
        ".dockerconfigjson".to_owned(),
        Some(b"secret-a".to_vec()),
    )]));
    h.api.create(&secret).expect("secret");
    let mut authed = pod("authed", vec![app("IfNotPresent")]);
    authed.spec.image_pull_secrets = vec![v1::LocalObjectReference {
        name: "regcred".to_owned(),
    }];
    h.create_pod(&authed);
    wait_until("authorised pod runs", Duration::from_secs(10), || {
        running(&h, "authed")
    })
    .await;
    assert!(h.images.pulls().is_empty(), "authorised cache hit: no pull");

    h.create_pod(&pod("anon", vec![app("IfNotPresent")]));
    wait_until(
        "anonymous pod must re-pull",
        Duration::from_secs(10),
        || h.images.pulls().iter().any(|i| i == image),
    )
    .await;
    wait_until("pull denied", Duration::from_secs(10), || {
        h.pod("anon").is_some_and(|p| {
            matches!(
                waiting_reason(&p, "app").as_deref(),
                Some("ErrImagePull" | "ImagePullBackOff")
            )
        })
    })
    .await;
    assert!(!running(&h, "anon"));
    h.kubelet.shutdown().await;
}

// ---------------------------------------------------------------- P1 #9

#[tokio::test(start_paused = true)]
async fn lease_heartbeat_starts_immediately_and_retries_with_back_off() {
    let h = Harness::build(config());
    for _ in 0..3 {
        h.api.inject_fault(
            FakeVerb::Get,
            "leases",
            ClientError::transport("apiserver unavailable"),
        );
    }
    h.kubelet
        .start()
        .await
        .expect("lease failures never block startup");
    // Back-off 200 ms + 400 ms + 800 ms, far below the 10 s renew interval.
    wait_until("lease created", Duration::from_secs(3), || {
        h.api.get::<Lease>("kube-node-lease", NODE).is_some()
    })
    .await;
    assert!(h.kubelet.stats().lease_failures >= 3);
    h.kubelet.shutdown().await;
    let renewals = h.kubelet.stats().lease_renewals;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(
        h.kubelet.stats().lease_renewals,
        renewals,
        "heartbeat stopped on shutdown"
    );
}

// ---------------------------------------------------------------- P1 #10

#[tokio::test(start_paused = true)]
async fn events_are_valid_and_hook_failures_never_leak_argv_or_output() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::default().with_exec(|cmd| {
            if cmd.iter().any(|a| a.contains("hunter2")) {
                (Duration::ZERO, 1, "login failed for hunter2".to_owned())
            } else {
                (Duration::ZERO, 0, String::new())
            }
        }),
    );
    let hook = || {
        Some(Box::new(v1::LifecycleHandler {
            exec: exec_handler(&["/bin/login", "--password=hunter2"]),
            ..v1::LifecycleHandler::default()
        }))
    };
    let mut post = container("app");
    post.lifecycle = Some(Box::new(v1::Lifecycle {
        post_start: hook(),
        ..v1::Lifecycle::default()
    }));
    h.create_pod(&pod("post", vec![post]));
    let mut pre = container("app");
    pre.lifecycle = Some(Box::new(v1::Lifecycle {
        pre_stop: hook(),
        ..v1::Lifecycle::default()
    }));
    h.create_pod(&pod("pre", vec![pre]));
    wait_until("FailedPostStartHook", Duration::from_secs(30), || {
        h.has_event("FailedPostStartHook", "")
    })
    .await;
    wait_until("pre running", Duration::from_secs(30), || {
        running(&h, "pre")
    })
    .await;
    h.api.delete::<v1::Pod>(NS, "pre", Some(5)).expect("delete");
    wait_until("FailedPreStopHook", Duration::from_secs(30), || {
        h.has_event("FailedPreStopHook", "")
    })
    .await;
    let events = h.events();
    assert!(!events.is_empty());
    for ev in &events {
        validate_legacy_event(ev).unwrap_or_else(|e| panic!("invalid event {ev:?}: {e}"));
        assert!(!ev.message.contains("hunter2"), "leaked: {}", ev.message);
        assert!(!ev.message.contains("/bin/login"), "leaked: {}", ev.message);
    }
    h.kubelet.shutdown().await;
}

// ---------------------------------------------------------------- P1 #2

#[tokio::test(start_paused = true)]
async fn image_user_is_honoured_and_run_as_non_root_is_verified() {
    let h = Harness::start().await;
    let mut root = FakeImages::image_ref("registry.local/rootimg:1");
    root.user = String::new();
    h.images.preload_ref(root);
    let mut user = FakeImages::image_ref("registry.local/userimg:1");
    user.user = "1000:2000".to_owned();
    h.images.preload_ref(user);
    let non_root = |image: &str| v1::Container {
        image: image.to_owned(),
        security_context: Some(Box::new(v1::SecurityContext {
            run_as_non_root: Some(true),
            ..v1::SecurityContext::default()
        })),
        ..container("app")
    };

    h.create_pod(&pod("root", vec![non_root("registry.local/rootimg:1")]));
    wait_until(
        "CreateContainerConfigError",
        Duration::from_secs(10),
        || {
            h.pod("root").is_some_and(|p| {
                waiting_reason(&p, "app").as_deref() == Some("CreateContainerConfigError")
            })
        },
    )
    .await;
    let p = h.pod("root").expect("pod");
    let msg = status_of(&p, "app")
        .and_then(|s| s.state.waiting.as_ref())
        .map(|w| w.message.clone())
        .unwrap_or_default();
    assert!(
        msg.contains("runAsNonRoot and image will run as root"),
        "{msg}"
    );
    assert!(h.ops_matching("create app").is_empty());

    let uid = h
        .create_pod(&pod("user", vec![non_root("registry.local/userimg:1")]))
        .metadata
        .uid;
    wait_until("image USER pod runs", Duration::from_secs(10), || {
        running(&h, "user")
    })
    .await;
    let info = h.containers_named(&uid, "app").pop().expect("container");
    let cfg = h.rt.container_config(&info.id).expect("cfg");
    assert_eq!((cfg.security.uid, cfg.security.gid), (1000, 2000));
    h.kubelet.shutdown().await;
}

// ---------------------------------------------------------------- P2 #1

#[tokio::test(start_paused = true)]
async fn node_registration_races_and_foreign_status_are_handled() {
    let h = Harness::build(config());
    let mut n = v1::Node::default();
    n.metadata.name = NODE.to_owned();
    let gpu = BTreeMap::from([(
        "example.com/gpu".to_owned(),
        Quantity::new(2, Format::DecimalSI),
    )]);
    n.status.capacity = Some(gpu.clone());
    n.status.allocatable = Some(gpu);
    n.status.conditions = vec![v1::NodeCondition {
        type_: "NetworkUnavailable".to_owned(),
        status: "False".to_owned(),
        reason: "RouteCreated".to_owned(),
        message: "RouteController created a route".to_owned(),
        ..v1::NodeCondition::default()
    }];
    h.api.create(&n).expect("node");
    // The node disappears between `AlreadyExists` and the follow-up GET.
    h.api.inject_fault(
        FakeVerb::Get,
        "nodes",
        ClientError::from_status(Status::not_found(
            GroupResource {
                group: "",
                resource: "nodes",
            },
            NODE,
        )),
    );
    h.kubelet.start().await.expect("registration retried");
    wait_until("status posted", Duration::from_secs(30), || {
        h.kubelet.stats().node_status_updates >= 1
    })
    .await;
    let node = h.api.get::<v1::Node>("", NODE).expect("node");
    for m in [&node.status.capacity, &node.status.allocatable] {
        let m = m.as_ref().expect("resources");
        assert!(m.contains_key("example.com/gpu"), "extended resource kept");
        assert!(m.contains_key("cpu") && m.contains_key("pods"));
    }
    let net = node_cond(&node, "NetworkUnavailable").expect("cond");
    assert_eq!(
        net.reason, "RouteCreated",
        "network controller condition kept"
    );

    h.api
        .delete::<v1::Node>("", NODE, None)
        .expect("delete node");
    wait_until("re-registered", Duration::from_secs(60), || {
        h.api.get::<v1::Node>("", NODE).is_some() && h.kubelet.stats().node_reregistrations >= 1
    })
    .await;
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn node_is_not_ready_until_runtime_and_network_are_verified() {
    let h = Harness::build(config());
    h.net.set_ready(false);
    h.kubelet.start().await.expect("start");
    let ready_cond = || {
        h.api
            .get::<v1::Node>("", NODE)
            .and_then(|n| node_cond(&n, "Ready"))
    };
    let first = ready_cond().expect("registered");
    assert_eq!(first.status, "False");
    assert!(first.message.contains("network not ready"), "{first:?}");
    h.net.set_ready(true);
    wait_until("Ready=True", Duration::from_secs(30), || {
        ready_cond().is_some_and(|c| c.status == "True")
    })
    .await;
    h.rt.set_healthy(false);
    wait_until(
        "Ready=False (runtime down)",
        Duration::from_secs(30),
        || ready_cond().is_some_and(|c| c.status == "False" && c.message.contains("runtime")),
    )
    .await;
    h.kubelet.shutdown().await;
}

// ---------------------------------------------------------------- P2 #2

#[tokio::test(start_paused = true)]
async fn spec_image_change_restarts_the_container_with_the_new_image() {
    let h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("Ready", Duration::from_secs(10), || ready(&h, "web")).await;
    let mut p = h.pod("web").expect("pod");
    if let Some(c) = p.spec.containers.as_mut().and_then(|c| c.first_mut()) {
        c.image = "registry.local/app:2.0".to_owned();
    }
    h.api.force_update(&p).expect("update");
    wait_until("restarted", Duration::from_secs(60), || {
        h.containers_named(&uid, "app")
            .iter()
            .any(|c| c.attempt == 1 && c.is_running())
    })
    .await;
    assert!(h.has_event("Killing", "definition changed"));
    let info = h.containers_named(&uid, "app").pop().expect("container");
    let cfg = h.rt.container_config(&info.id).expect("cfg");
    assert_eq!(cfg.image.image, "registry.local/app:2.0");
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn spec_image_change_keeps_ready_true_between_stop_and_start() {
    let h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("Ready", Duration::from_secs(10), || ready(&h, "web")).await;

    // Pause container creation so the pod worker sits between `kill_for_restart`
    // and starting the replacement — matching the window where conformance
    // `Pods should run through the lifecycle of Pods and PodStatus` retries
    // `UpdateStatus` after patching the container image.
    h.rt.delay_successful_creates(Duration::from_secs(5));
    let mut p = h.pod("web").expect("pod");
    if let Some(c) = p.spec.containers.as_mut().and_then(|c| c.first_mut()) {
        c.image = "registry.local/app:2.0".to_owned();
    }
    h.api.force_update(&p).expect("update");
    wait_until("attempt #0 stopped", Duration::from_secs(10), || {
        !h.ops_matching("stop app#0").is_empty()
    })
    .await;

    let until = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < until {
        let cur = h.pod("web").expect("pod");
        assert_eq!(
            condition(&cur, "Ready").as_deref(),
            Some("True"),
            "in-place restart must not publish transient Ready=False before replacement starts"
        );
        assert_eq!(
            condition(&cur, "ContainersReady").as_deref(),
            Some("True"),
            "in-place restart must not publish transient ContainersReady=False before replacement starts"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    wait_until(
        "restarted attempt #1 ready",
        Duration::from_secs(30),
        || {
            h.containers_named(&uid, "app")
                .iter()
                .any(|c| c.attempt == 1 && c.is_running())
                && h.pod("web")
                    .and_then(|p| status_of(&p, "app").cloned())
                    .is_some_and(|s| s.restart_count == 1 && s.ready)
        },
    )
    .await;
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn spec_image_change_marks_unready_when_replacement_fails_to_start() {
    let h = Harness::start().await;
    h.create_pod(&pod("web", vec![container("app")]));
    wait_until("Ready", Duration::from_secs(10), || ready(&h, "web")).await;

    h.rt.fail_starts("app", 5);
    let mut p = h.pod("web").expect("pod");
    if let Some(c) = p.spec.containers.as_mut().and_then(|c| c.first_mut()) {
        c.image = "registry.local/app:2.0".to_owned();
    }
    h.api.force_update(&p).expect("update");
    wait_until(
        "Ready=False after failed restart",
        Duration::from_secs(15),
        || {
            h.pod("web").is_some_and(|cur| {
                condition(&cur, "Ready").as_deref() == Some("False")
                    && condition(&cur, "ContainersReady").as_deref() == Some("False")
            })
        },
    )
    .await;
    h.kubelet.shutdown().await;
}

// ---------------------------------------------------------------- P2 #3

#[tokio::test(start_paused = true)]
async fn on_failure_probe_kill_restarts_even_after_a_clean_exit() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::default()
            .exiting_cleanly_on_sigterm()
            .with_exec(|cmd| {
                if cmd.first().map(String::as_str) == Some("live") {
                    (Duration::ZERO, 1, "dead".to_owned())
                } else {
                    (Duration::ZERO, 0, String::new())
                }
            }),
    );
    let mut c = container("app");
    c.liveness_probe = Some(exec_probe(&["live"], 1, 1));
    let mut p = pod("web", vec![c]);
    p.spec.restart_policy = "OnFailure".to_owned();
    p.spec.termination_grace_period_seconds = Some(1);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until(
        "probe-killed container restarted",
        Duration::from_secs(120),
        || {
            h.containers_named(&uid, "app")
                .iter()
                .any(|c| c.attempt >= 1)
        },
    )
    .await;
    assert!(h.ops_matching("exited app#0 code=0").len() == 1);
    assert_ne!(
        h.pod("web").map(|p| p.status.phase),
        Some("Succeeded".to_owned())
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn succeeded_startup_probe_is_not_rerun_after_adoption() {
    let mut h = Harness::start().await;
    let calls = Arc::new(AtomicU32::new(0));
    let seen = Arc::clone(&calls);
    h.rt.script(
        "app",
        ContainerScript::default().with_exec(move |cmd| {
            if cmd.first().map(String::as_str) == Some("startup") {
                seen.fetch_add(1, Ordering::SeqCst);
            }
            (Duration::ZERO, 0, String::new())
        }),
    );
    let mut c = container("app");
    c.startup_probe = Some(exec_probe(&["startup"], 1, 3));
    h.create_pod(&pod("web", vec![c]));
    wait_until("Ready", Duration::from_secs(30), || ready(&h, "web")).await;
    let n = calls.load(Ordering::SeqCst);
    assert!(n >= 1);
    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(calls.load(Ordering::SeqCst), n, "startup probe not re-run");
    assert!(ready(&h, "web"));
    h.kubelet.shutdown().await;
}

// ---------------------------------------------------------------- P2 #4

#[tokio::test(start_paused = true)]
async fn delete_during_a_slow_pull_never_creates_the_container() {
    let h = Harness::start().await;
    h.images
        .delay_pulls("registry.local/app:1.0", Duration::from_secs(30));
    h.create_pod(&pod("web", vec![container("app")]));
    wait_until("pull started", Duration::from_secs(10), || {
        !h.images.pulls().is_empty()
    })
    .await;
    h.api.delete::<v1::Pod>(NS, "web", Some(1)).expect("delete");
    wait_until("deleted", Duration::from_secs(120), || {
        h.pod("web").is_none()
    })
    .await;
    assert!(
        h.ops_matching("create app").is_empty(),
        "{:?}",
        h.rt.op_names()
    );
    assert!(h.ops_matching("start app").is_empty());
    assert!(h.rt.sandbox_uids().is_empty());
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn shutdown_joins_workers_before_stopping_probes() {
    let h = Harness::start().await;
    let mut c = container("app");
    c.readiness_probe = Some(exec_probe(&["ready"], 1, 1));
    let uid = h.create_pod(&pod("web", vec![c])).metadata.uid;
    wait_until("Ready", Duration::from_secs(10), || ready(&h, "web")).await;
    let cid = h.containers_named(&uid, "app").pop().expect("c").id;
    assert!(h.kubelet.probes().is_probing(&cid));
    h.kubelet.shutdown().await;
    assert!(
        !h.kubelet.probes().is_probing(&cid),
        "no probe outlives shutdown"
    );
    let execs = h.ops_matching("exec app").len();
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(h.ops_matching("exec app").len(), execs);
    assert!(
        h.rt.containers()
            .iter()
            .any(|c| c.id == cid && c.is_running()),
        "containers keep running across a kubelet shutdown"
    );
}

// ---------------------------------------------------------------- P2 #6

#[tokio::test(start_paused = true)]
async fn payload_volumes_are_always_mounted_read_only() {
    let h = Harness::start().await;
    let mut cm = v1::ConfigMap::default();
    cm.metadata.name = "cfg".to_owned();
    cm.metadata.namespace = NS.to_owned();
    h.api.create(&cm).expect("cm");
    let mut c = container("app");
    c.volume_mounts = vec![
        v1::VolumeMount {
            name: "config".to_owned(),
            mount_path: "/etc/app".to_owned(),
            read_only: false,
            ..v1::VolumeMount::default()
        },
        v1::VolumeMount {
            name: "scratch".to_owned(),
            mount_path: "/tmp/scratch".to_owned(),
            ..v1::VolumeMount::default()
        },
    ];
    let mut p = pod("web", vec![c]);
    p.spec.volumes = vec![
        v1::Volume {
            name: "config".to_owned(),
            volume_source: v1::VolumeSource {
                config_map: Some(Box::new(v1::ConfigMapVolumeSource {
                    local_object_reference: v1::LocalObjectReference {
                        name: "cfg".to_owned(),
                    },
                    ..v1::ConfigMapVolumeSource::default()
                })),
                ..v1::VolumeSource::default()
            },
        },
        v1::Volume {
            name: "scratch".to_owned(),
            volume_source: v1::VolumeSource {
                empty_dir: Some(Box::default()),
                ..v1::VolumeSource::default()
            },
        },
    ];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("running", Duration::from_secs(10), || running(&h, "web")).await;
    let info = h.containers_named(&uid, "app").pop().expect("container");
    let cfg = h.rt.container_config(&info.id).expect("cfg");
    let ro = |path: &str| {
        cfg.mounts
            .iter()
            .find(|m| m.container_path == path)
            .map(|m| m.read_only)
    };
    assert_eq!(ro("/etc/app"), Some(true), "configMap forced read-only");
    assert_eq!(ro("/tmp/scratch"), Some(false));
    h.kubelet.shutdown().await;
}

// ---------------------------------------------------------------- P1 #3

#[tokio::test(start_paused = true)]
async fn orphan_sweep_never_reaps_a_uid_the_api_still_knows() {
    let mut h = Harness::start().await;
    // A pod the API knows but this node's cache does not (e.g. mid-bind).
    let mut other = pod("elsewhere", vec![container("app")]);
    other.spec.node_name = "node-2".to_owned();
    let known = h.create_pod(&other).metadata.uid;
    for (uid, name) in [(known.as_str(), "elsewhere"), ("orphan-x", "gone")] {
        h.rt.create_sandbox(&SandboxConfig {
            pod_uid: uid.to_owned(),
            name: name.to_owned(),
            namespace: NS.to_owned(),
            ..SandboxConfig::default()
        })
        .await
        .expect("sandbox");
    }
    h.restart_kubelet().await;
    let left = h.rt.sandbox_uids();
    assert!(left.contains(&known), "live GET found the UID: spared");
    assert!(!left.contains(&"orphan-x".to_owned()), "true orphan reaped");
    assert!(h.kubelet.stats().orphans_cleaned >= 1);
    h.kubelet.shutdown().await;
}

// ---------------------------------------------------------------- Homelab Finding #4

/// [`rk_kubelet::volumes::VolumeManager`] that blocks inside `setup` (or
/// `teardown`) for up to 60 s to simulate a pod stuck in CSI `MountVolume` /
/// unmount on an unready volume.
struct StalledVolumes {
    inner: rk_kubelet::fake::FakeVolumes,
    stall_setup: std::sync::atomic::AtomicBool,
    stall_teardown: std::sync::atomic::AtomicBool,
    wake_on_shutdown: bool,
    entered: Arc<tokio::sync::Notify>,
    exited: Arc<tokio::sync::Notify>,
    shutdown_called: std::sync::atomic::AtomicBool,
    gate: (std::sync::Mutex<bool>, std::sync::Condvar),
}

impl StalledVolumes {
    fn new(stall_setup: bool, stall_teardown: bool, wake_on_shutdown: bool) -> Arc<Self> {
        Arc::new(Self {
            inner: rk_kubelet::fake::FakeVolumes::default(),
            stall_setup: std::sync::atomic::AtomicBool::new(stall_setup),
            stall_teardown: std::sync::atomic::AtomicBool::new(stall_teardown),
            wake_on_shutdown,
            entered: Arc::new(tokio::sync::Notify::new()),
            exited: Arc::new(tokio::sync::Notify::new()),
            shutdown_called: std::sync::atomic::AtomicBool::new(false),
            gate: (std::sync::Mutex::new(false), std::sync::Condvar::new()),
        })
    }

    fn release(&self) {
        let mut released = self.gate.0.lock().expect("gate");
        *released = true;
        self.gate.1.notify_all();
    }

    fn wait_stalled(&self) -> bool {
        self.entered.notify_one();
        let guard = self.gate.0.lock().expect("gate");
        let (guard, _) = self
            .gate
            .1
            .wait_timeout_while(guard, Duration::from_secs(60), |released| !*released)
            .expect("condvar");
        let was_released = *guard;
        drop(guard);
        self.exited.notify_one();
        was_released
    }
}

impl rk_kubelet::volumes::VolumeManager for StalledVolumes {
    fn setup(
        &self,
        pod_uid: &str,
        plans: &[rk_kubelet::volumes::VolumePlan],
    ) -> rk_kubelet::Result<rk_kubelet::volumes::PodVolumes> {
        if self.stall_setup.load(std::sync::atomic::Ordering::Acquire) {
            self.wait_stalled();
            return Err(rk_kubelet::error::Error::new(
                rk_kubelet::error::ErrorKind::Volume,
                "stalled mount cancelled",
            ));
        }
        self.inner.setup(pod_uid, plans)
    }

    fn teardown(&self, pod_uid: &str) -> rk_kubelet::Result<()> {
        if self
            .stall_teardown
            .load(std::sync::atomic::Ordering::Acquire)
        {
            self.wait_stalled();
            return Err(rk_kubelet::error::Error::new(
                rk_kubelet::error::ErrorKind::Volume,
                "stalled teardown cancelled",
            ));
        }
        self.inner.teardown(pod_uid)
    }

    fn list_pods(&self) -> rk_kubelet::Result<Vec<String>> {
        self.inner.list_pods()
    }

    fn shutdown(&self) {
        self.shutdown_called
            .store(true, std::sync::atomic::Ordering::Release);
        if self.wake_on_shutdown {
            self.release();
        }
    }
}

struct StalledVolEnv;

impl rk_kubelet::KubeletEnv for StalledVolEnv {
    type Client = rk_kubelet::fake::FakeApiServer;
    type Runtime = rk_kubelet::fake::FakeRuntime;
    type Images = rk_kubelet::fake::FakeImages;
    type Volumes = StalledVolumes;
    type Network = rk_kubelet::fake::FakeNetwork;
}

fn pod_with_empty_dir(name: &str) -> v1::Pod {
    let mut c = container("app");
    c.volume_mounts = vec![v1::VolumeMount {
        name: "data".to_owned(),
        mount_path: "/data".to_owned(),
        ..v1::VolumeMount::default()
    }];
    let mut p = pod(name, vec![c]);
    p.spec.volumes = vec![v1::Volume {
        name: "data".to_owned(),
        volume_source: v1::VolumeSource {
            empty_dir: Some(Box::default()),
            ..v1::VolumeSource::default()
        },
    }];
    p
}

/// Homelab Finding #4: a pod worker blocked inside a 60 s volume-mount wait
/// must not stall `Kubelet::shutdown()` on `SIGTERM`. Covers both:
/// 1. Cooperative `VolumeManager::shutdown()` waking the blocking mount thread
///    (as `NodeCsi` / `rk-volume-manager` does).
/// 2. An uninterruptible blocking mount that ignores `VolumeManager::shutdown()`:
///    the worker's `select!` against `shutdown_rx` still exits promptly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_cancels_stalled_volume_mount_promptly() {
    for wake_on_shutdown in [true, false] {
        let clock: rk_kubelet::SharedClock = Arc::new(rk_kubelet::SystemClock);
        let api = rk_kubelet::fake::FakeApiServer::new(Arc::clone(&clock));
        let rt = Arc::new(rk_kubelet::fake::FakeRuntime::new(Arc::clone(&clock)));
        let images = Arc::new(rk_kubelet::fake::FakeImages::default());
        let vols = StalledVolumes::new(true, false, wake_on_shutdown);
        let net = Arc::new(rk_kubelet::fake::FakeNetwork::default());
        let deps = rk_kubelet::Deps::<StalledVolEnv> {
            client: Arc::new(api.clone()),
            runtime: Arc::clone(&rt),
            images,
            volumes: Arc::clone(&vols),
            network: net,
            clock,
        };
        let kubelet = rk_kubelet::Kubelet::new(deps, config()).expect("kubelet");
        kubelet.start().await.expect("start");

        api.create(&pod_with_empty_dir("stuck-mount"))
            .expect("create pod");
        tokio::time::timeout(Duration::from_secs(5), vols.entered.notified())
            .await
            .expect("worker entered stalled volume setup");

        let started = std::time::Instant::now();
        kubelet.shutdown().await;
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_secs(2),
            "shutdown hung for {elapsed:?} with wake_on_shutdown={wake_on_shutdown}"
        );
        assert!(
            vols.shutdown_called
                .load(std::sync::atomic::Ordering::Acquire),
            "Kubelet::shutdown must notify VolumeManager::shutdown"
        );
        if wake_on_shutdown {
            tokio::time::timeout(Duration::from_secs(2), vols.exited.notified())
                .await
                .expect("blocking mount thread exited cleanly on VolumeManager::shutdown");
        } else {
            // Unblock the detached blocking thread so the test runtime exits cleanly.
            vols.release();
            tokio::time::timeout(Duration::from_secs(2), vols.exited.notified())
                .await
                .expect("detached thread released");
        }
        let events = api.list::<v1::Event>();
        assert!(
            !events
                .iter()
                .any(|e| e.reason == "FailedMount" || e.reason == "FailedSync"),
            "unexpected mount/sync warning events during clean shutdown: {events:?}"
        );
    }
}

/// Homelab Finding #4: a pod worker blocked inside a 60 s volume teardown
/// during pod deletion also exits promptly on `Kubelet::shutdown()` without
/// emitting a bogus `FailedUnmount` event.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_cancels_stalled_volume_teardown_promptly() {
    let clock: rk_kubelet::SharedClock = Arc::new(rk_kubelet::SystemClock);
    let api = rk_kubelet::fake::FakeApiServer::new(Arc::clone(&clock));
    let rt = Arc::new(rk_kubelet::fake::FakeRuntime::new(Arc::clone(&clock)));
    let images = Arc::new(rk_kubelet::fake::FakeImages::default());
    let vols = StalledVolumes::new(false, true, true);
    let net = Arc::new(rk_kubelet::fake::FakeNetwork::default());
    let deps = rk_kubelet::Deps::<StalledVolEnv> {
        client: Arc::new(api.clone()),
        runtime: Arc::clone(&rt),
        images,
        volumes: Arc::clone(&vols),
        network: net,
        clock,
    };
    let kubelet = rk_kubelet::Kubelet::new(deps, config()).expect("kubelet");
    kubelet.start().await.expect("start");

    api.create(&pod_with_empty_dir("stuck-unmount"))
        .expect("create pod");
    wait_until("running", Duration::from_secs(5), || {
        api.get::<v1::Pod>(NS, "stuck-unmount")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;

    api.delete::<v1::Pod>(NS, "stuck-unmount", Some(0))
        .expect("delete pod");
    tokio::time::timeout(Duration::from_secs(5), vols.entered.notified())
        .await
        .expect("worker entered stalled volume teardown");

    let started = std::time::Instant::now();
    kubelet.shutdown().await;
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(2),
        "shutdown hung for {elapsed:?} during stalled teardown"
    );
    tokio::time::timeout(Duration::from_secs(2), vols.exited.notified())
        .await
        .expect("blocking teardown thread exited cleanly on VolumeManager::shutdown");
    let events = api.list::<v1::Event>();
    assert!(
        !events.iter().any(|e| e.reason == "FailedUnmount"),
        "unexpected FailedUnmount warning event during clean shutdown: {events:?}"
    );
}

/// Homelab Finding #4 (fallback): a pod worker wedged inside an uninterruptible
/// runtime RPC (90 s `create_container`) is cleanly aborted after
/// `SHUTDOWN_WORKER_GRACE` instead of hanging `Kubelet::shutdown()` until the
/// RPC timeout.
#[tokio::test(start_paused = true)]
async fn shutdown_aborts_worker_wedged_in_uninterruptible_rpc_after_grace() {
    let h = Harness::start().await;
    h.rt.delay_successful_creates(Duration::from_secs(90));
    h.create_pod(&pod("wedged-create", vec![container("app")]));
    wait_until("create in flight", Duration::from_secs(10), || {
        h.op_index("create app#0").is_some()
    })
    .await;

    let started = tokio::time::Instant::now();
    h.kubelet.shutdown().await;
    let elapsed = started.elapsed();

    assert!(
        elapsed <= rk_kubelet::manager::SHUTDOWN_WORKER_GRACE + Duration::from_secs(1),
        "shutdown waited {elapsed:?}, expected bounded abort at {:?}",
        rk_kubelet::manager::SHUTDOWN_WORKER_GRACE
    );
}
