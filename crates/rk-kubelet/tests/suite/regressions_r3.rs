//! Regression tests for the R2 review of `rk-kubelet-core`: fail-closed
//! image provenance, winning-credential crediting, redacted exec probe
//! events with a non-empty `action`, unresolved image groups, exclusive
//! orphan claims, terminal pods behind the same-name gate, CNI / sandbox
//! teardown ordering, init reruns after sandbox replacement, IP-less
//! adoption, granted-lifetime token refresh with retry back-off, Lease
//! owner references after re-registration, kill markers that survive
//! transient pull failures, and desired-state / shutdown races.

use std::collections::BTreeMap;
use std::time::Duration;

use rk_api_coordination::Lease;
use rk_api_core::core_v1 as v1;
use rk_api_meta::OwnerReference;
use rk_client_api::{ClientError, Identity, RequestContext, RkClient, UpdateOptions};
use rk_kubelet::api::Typed;
use rk_kubelet::events::validate_legacy_event;
use rk_kubelet::fake::{ContainerScript, FakeApiServer, FakeImages, FakeVerb};
use rk_kubelet::lease::LeaseController;
use rk_kubelet::runtime::{ImageAccess, PodRuntime, SandboxConfig};
use rk_kubelet::{ManualClock, SharedClock};

use crate::harness::{
    Harness, NODE, NS, base_wall, condition, container, exec_probe, pod, status_of, wait_until,
    waiting_reason,
};

fn ready(h: &Harness, name: &str) -> bool {
    h.pod(name)
        .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
}

fn running(h: &Harness, name: &str) -> bool {
    h.pod(name).is_some_and(|p| p.status.phase == "Running")
}

fn waiting_is(h: &Harness, name: &str, reason: &str) -> bool {
    h.pod(name)
        .is_some_and(|p| waiting_reason(&p, "app").as_deref() == Some(reason))
}

fn ctx() -> RequestContext {
    RequestContext::new(Identity::node(NODE).expect("identity"))
}

fn pull_secret(h: &Harness, name: &str, payload: &[u8]) {
    let mut s = v1::Secret::default();
    name.clone_into(&mut s.metadata.name);
    NS.clone_into(&mut s.metadata.namespace);
    "kubernetes.io/dockerconfigjson".clone_into(&mut s.type_);
    s.data = Some(BTreeMap::from([(
        ".dockerconfigjson".to_owned(),
        Some(payload.to_vec()),
    )]));
    h.api.create(&s).expect("secret");
}

fn with_secrets(mut p: v1::Pod, names: &[&str]) -> v1::Pod {
    p.spec.image_pull_secrets = names
        .iter()
        .map(|n| v1::LocalObjectReference {
            name: (*n).to_owned(),
        })
        .collect();
    p
}

// ------------------------------------------------------------ P1.8a

#[tokio::test(start_paused = true)]
async fn on_disk_image_without_provenance_is_never_served_from_the_cache() {
    let h = Harness::start().await;
    let image = "registry.local/unverified:1.0";
    let mut r = FakeImages::image_ref(image);
    r.access = ImageAccess::Unknown;
    h.images.preload_ref(r);
    let app = |policy: &str| v1::Container {
        image: image.to_owned(),
        image_pull_policy: policy.to_owned(),
        ..container("app")
    };

    h.create_pod(&pod("never", vec![app("Never")]));
    wait_until("ErrImageNeverPull", Duration::from_secs(10), || {
        waiting_is(&h, "never", "ErrImageNeverPull")
    })
    .await;
    assert!(h.ops_matching("create app").is_empty(), "never served");
    assert!(h.images.pulls().is_empty());

    // IfNotPresent re-authenticates with the registry (records provenance).
    h.create_pod(&pod("ifnp", vec![app("IfNotPresent")]));
    wait_until("re-pulled", Duration::from_secs(10), || {
        h.images.pulls().iter().any(|i| i == image)
    })
    .await;
    wait_until(
        "runs after a verified pull",
        Duration::from_secs(30),
        || running(&h, "ifnp"),
    )
    .await;
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P1.8b

#[tokio::test(start_paused = true)]
async fn only_the_winning_pull_secret_unlocks_the_cached_image() {
    let h = Harness::start().await;
    let image = "registry.local/private:2.0";
    h.images.make_private(image, b"good");
    pull_secret(&h, "bad", b"bad");
    pull_secret(&h, "good", b"good");
    let app = |policy: &str| v1::Container {
        image: image.to_owned(),
        image_pull_policy: policy.to_owned(),
        ..container("app")
    };

    // First (invalid) then second (valid) Secret: the later one wins and
    // authenticates the pull.
    h.create_pod(&with_secrets(
        pod("first", vec![app("IfNotPresent")]),
        &["bad", "good"],
    ));
    wait_until(
        "pulled with the winning secret",
        Duration::from_secs(30),
        || running(&h, "first"),
    )
    .await;
    assert_eq!(h.images.pulls().len(), 1);

    // A later pod holding only the overridden (invalid) Secret is denied.
    h.create_pod(&with_secrets(pod("stale", vec![app("Never")]), &["bad"]));
    wait_until("denied", Duration::from_secs(10), || {
        waiting_is(&h, "stale", "ErrImageNeverPull")
    })
    .await;
    assert!(h.has_event("ErrImageNeverPull", "does not have the proper auth"));
    h.create_pod(&with_secrets(
        pod("stale2", vec![app("IfNotPresent")]),
        &["bad"],
    ));
    wait_until("re-auth denied", Duration::from_secs(30), || {
        h.pod("stale2").is_some_and(|p| {
            matches!(
                waiting_reason(&p, "app").as_deref(),
                Some("ErrImagePull" | "ImagePullBackOff")
            )
        })
    })
    .await;
    assert!(!running(&h, "stale2"));
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P1.10

#[tokio::test(start_paused = true)]
async fn exec_probe_unhealthy_events_are_redacted_and_carry_an_action() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::default().with_exec(|cmd| {
            if cmd.iter().any(|a| a.contains("hunter2")) {
                (
                    Duration::ZERO,
                    1,
                    "stdout: token=hunter2\nstderr: denied".to_owned(),
                )
            } else {
                (Duration::ZERO, 0, String::new())
            }
        }),
    );
    let mut c = container("app");
    c.readiness_probe = Some(exec_probe(&["/check", "--password=hunter2"], 1, 1));
    h.create_pod(&pod("web", vec![c]));
    wait_until("Unhealthy", Duration::from_secs(30), || {
        h.has_event("Unhealthy", "")
    })
    .await;
    let events = h.events();
    let unhealthy: Vec<&v1::Event> = events.iter().filter(|e| e.reason == "Unhealthy").collect();
    assert!(!unhealthy.is_empty());
    for ev in &unhealthy {
        assert_eq!(
            ev.message, "Readiness probe failed: command exited with status 1",
            "generic, redacted message"
        );
    }
    for ev in &events {
        assert!(!ev.message.contains("hunter2"), "leaked: {}", ev.message);
        assert!(
            !ev.message.contains("/check"),
            "leaked argv: {}",
            ev.message
        );
        assert!(
            !ev.message.contains("stderr"),
            "leaked output: {}",
            ev.message
        );
        assert!(!ev.action.is_empty(), "action assigned: {ev:?}");
        validate_legacy_event(ev).unwrap_or_else(|e| panic!("invalid {ev:?}: {e}"));
        let mut stamped = ev.clone();
        stamped.event_time = rk_kubelet::api::to_micro_time(base_wall());
        validate_legacy_event(&stamped)
            .unwrap_or_else(|e| panic!("invalid with eventTime {ev:?}: {e}"));
    }
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P1.2

#[tokio::test(start_paused = true)]
async fn named_image_group_without_run_as_group_is_a_config_error() {
    let h = Harness::start().await;
    let mut img = FakeImages::image_ref("registry.local/grouped:1");
    img.user = "1001:app".to_owned();
    h.images.preload_ref(img);
    let c = v1::Container {
        image: "registry.local/grouped:1".to_owned(),
        ..container("app")
    };
    h.create_pod(&pod("web", vec![c]));
    wait_until(
        "CreateContainerConfigError",
        Duration::from_secs(10),
        || waiting_is(&h, "web", "CreateContainerConfigError"),
    )
    .await;
    let p = h.pod("web").expect("pod");
    let msg = status_of(&p, "app")
        .and_then(|s| s.state.waiting.as_ref())
        .map(|w| w.message.clone())
        .unwrap_or_default();
    assert!(msg.contains("image group \"app\""), "{msg}");
    assert!(
        h.ops_matching("create app").is_empty(),
        "never runs as GID 0"
    );
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P1.3

#[tokio::test(start_paused = true)]
async fn concurrent_orphan_sweeps_claim_each_uid_exactly_once() {
    let h = Harness::start().await;
    h.rt.create_sandbox(&SandboxConfig {
        pod_uid: "orphan-y".to_owned(),
        name: "gone".to_owned(),
        namespace: NS.to_owned(),
        ..SandboxConfig::default()
    })
    .await
    .expect("sandbox");
    // The first claimant's teardown stays in flight while the second sweep
    // (whose inventory still lists the orphan) reaches its claim.
    h.vols.delay_teardowns(Duration::from_millis(300));
    let (a, b) = tokio::join!(
        h.kubelet.recover_existing_pods(),
        h.kubelet.recover_existing_pods()
    );
    assert_eq!(a.expect("sweep a") + b.expect("sweep b"), 1);
    assert_eq!(
        h.ops_matching("remove_sandbox orphan-y").len(),
        1,
        "never double-claimed: {:?}",
        h.rt.op_names()
    );
    assert_eq!(h.ops_matching("stop_sandbox orphan-y").len(), 1);
    assert!(!h.rt.sandbox_uids().contains(&"orphan-y".to_owned()));
    h.vols.delay_teardowns(Duration::ZERO);
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P1.4

#[tokio::test(start_paused = true)]
async fn pod_turning_terminal_behind_the_predecessor_gate_never_starts() {
    let h = Harness::start().await;
    h.rt.script("app", ContainerScript::default().ignoring_sigterm());
    let mut p1 = pod("web", vec![container("app")]);
    p1.spec.termination_grace_period_seconds = Some(5);
    let old_uid = h.create_pod(&p1).metadata.uid;
    wait_until("old running", Duration::from_secs(30), || {
        running(&h, "web")
    })
    .await;
    h.api.delete::<v1::Pod>(NS, "web", Some(5)).expect("delete");
    tokio::task::yield_now().await;
    h.api.delete::<v1::Pod>(NS, "web", Some(0)).expect("force");
    let new_uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    // While gated behind the old UID, the new pod is marked Failed.
    let mut failed = h.pod("web").expect("new pod");
    failed.status.phase = "Failed".to_owned();
    failed.status.reason = "Evicted".to_owned();
    h.api
        .update_status(&ctx(), &Typed(failed), &UpdateOptions::default())
        .await
        .expect("status");
    wait_until("old torn down", Duration::from_secs(60), || {
        !h.ops_matching(&format!("remove_sandbox {old_uid}"))
            .is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(
        h.ops_matching(&format!("create_sandbox {new_uid}"))
            .is_empty(),
        "terminal pod got a sandbox: {:?}",
        h.rt.op_names()
    );
    assert!(h.rt.containers().iter().all(|c| c.pod_uid != new_uid));
    let p = h.pod("web").expect("terminal pods are kept");
    assert_eq!(p.status.phase, "Failed");
    assert_eq!(p.status.reason, "Evicted", "recorded status preserved");
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P1.5

#[tokio::test(start_paused = true)]
async fn sandbox_is_kept_until_cni_del_succeeds() {
    let h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("running", Duration::from_secs(10), || running(&h, "web")).await;
    // First DEL is interrupted midway (committed record gone, deleting
    // intent left), the second fails outright.
    h.net.fail_teardowns_midway(1);
    h.net.fail_teardowns(1);
    h.api.delete::<v1::Pod>(NS, "web", Some(1)).expect("delete");
    wait_until("deleted", Duration::from_secs(120), || {
        h.pod("web").is_none()
    })
    .await;
    let dels = h.net.teardowns().iter().filter(|u| **u == uid).count();
    assert!(dels >= 3, "DEL retried until it succeeded ({dels})");
    assert_eq!(
        h.ops_matching(&format!("remove_sandbox {uid}")).len(),
        1,
        "sandbox removed only once, after DEL succeeded: {:?}",
        h.rt.op_names()
    );
    assert!(h.net.deleting().is_empty() && !h.net.attached().contains(&uid));
    assert!(h.rt.sandbox_uids().is_empty());
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P1.6

#[tokio::test(start_paused = true)]
async fn sandbox_loss_with_failed_cni_del_never_adds_over_stale_state() {
    let h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("Ready", Duration::from_secs(10), || ready(&h, "web")).await;
    let adds = h.net.setups().len();
    h.net.fail_teardowns_midway(1);
    h.rt.lose_sandbox(&uid);
    wait_until("recreated", Duration::from_secs(300), || {
        ready(&h, "web") && h.ops_matching("create_sandbox").len() == 2
    })
    .await;
    assert_eq!(h.net.stale_adds(), 0, "ADD only after DEL succeeded");
    assert!(h.net.deleting().is_empty());
    assert!(h.net.setups().len() > adds);
    assert!(h.has_event("FailedKillPod", "failed to tear down pod network"));
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn regular_init_containers_rerun_in_a_replacement_sandbox() {
    let h = Harness::start().await;
    h.rt.script(
        "init",
        ContainerScript::exits_after(Duration::from_secs(1), 0),
    );
    let mut p = pod("web", vec![container("app")]);
    p.spec.init_containers = vec![container("init")];
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("Ready", Duration::from_secs(30), || ready(&h, "web")).await;
    assert_eq!(h.ops_matching("start init#").len(), 1);
    h.rt.lose_sandbox(&uid);
    wait_until("Ready on a new sandbox", Duration::from_secs(300), || {
        ready(&h, "web") && h.ops_matching("create_sandbox").len() == 2
    })
    .await;
    let names = h.rt.op_names();
    let second_sandbox = names
        .iter()
        .rposition(|o| o.starts_with("create_sandbox"))
        .expect("sandbox");
    let init_after = names
        .iter()
        .skip(second_sandbox)
        .position(|o| o.starts_with("start init#"));
    let app_after = names
        .iter()
        .skip(second_sandbox)
        .position(|o| o.starts_with("start app#"));
    assert!(init_after.is_some(), "init reran: {names:?}");
    assert!(init_after < app_after, "init before app: {names:?}");
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn adopted_ready_sandbox_without_ips_is_recreated_not_readded() {
    let mut h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("Ready", Duration::from_secs(10), || ready(&h, "web")).await;
    h.kubelet.shutdown().await;
    // CNI state wiped while the kubelet was down: the sandbox is still
    // Ready but has no observable IP.
    h.net.forget(&uid);
    let adds = h.net.setups().len();
    h.restart_kubelet().await;
    wait_until("recreated", Duration::from_secs(120), || {
        ready(&h, "web") && h.ops_matching("create_sandbox").len() == 2
    })
    .await;
    let names = h.rt.op_names();
    let removed = names
        .iter()
        .position(|o| *o == format!("remove_sandbox {uid}"))
        .expect("stale sandbox removed");
    let recreated = names
        .iter()
        .rposition(|o| *o == format!("create_sandbox {uid}"))
        .expect("recreated");
    assert!(removed < recreated, "{names:?}");
    assert_eq!(
        h.net.setups().len(),
        adds + 1,
        "one ADD, on the new sandbox"
    );
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P1.7

fn token_pod(expiration: i64) -> v1::Pod {
    let mut c = container("app");
    c.volume_mounts = vec![v1::VolumeMount {
        name: "token".to_owned(),
        mount_path: "/var/run/token".to_owned(),
        ..v1::VolumeMount::default()
    }];
    let mut p = pod("web", vec![c]);
    "default".clone_into(&mut p.spec.service_account_name);
    p.spec.volumes = vec![v1::Volume {
        name: "token".to_owned(),
        volume_source: v1::VolumeSource {
            projected: Some(Box::new(v1::ProjectedVolumeSource {
                sources: Some(vec![v1::VolumeProjection {
                    service_account_token: Some(Box::new(v1::ServiceAccountTokenProjection {
                        audience: "api".to_owned(),
                        expiration_seconds: Some(expiration),
                        path: "token".to_owned(),
                        user: None,
                    })),
                    ..v1::VolumeProjection::default()
                }]),
                ..v1::ProjectedVolumeSource::default()
            })),
            ..v1::VolumeSource::default()
        },
    }];
    p
}

#[tokio::test(start_paused = true)]
async fn token_refresh_follows_the_granted_lifetime_and_backs_off() {
    let h = Harness::start().await;
    // Requested 24 h, the server grants 1 h: refresh at ~48 min.
    h.api.cap_token_ttl(3600);
    h.create_pod(&token_pod(24 * 3600));
    wait_until("running", Duration::from_secs(10), || running(&h, "web")).await;
    let tokens = || h.api.count(FakeVerb::CreateSubresource, "serviceaccounts");
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(tokens(), 1, "deadline is not in the past");
    tokio::time::sleep(Duration::from_secs(2700 - 600)).await;
    assert_eq!(tokens(), 1, "not refreshed before 80 % of the granted hour");
    tokio::time::sleep(Duration::from_secs(200)).await;
    assert_eq!(tokens(), 2, "refreshed at ~48 min");

    // Next deadline ~48 min later; every refresh then fails transiently.
    for _ in 0..1000 {
        h.api.inject_fault(
            FakeVerb::CreateSubresource,
            "serviceaccounts",
            ClientError::transport("apiserver unavailable"),
        );
    }
    tokio::time::sleep(Duration::from_secs(2880 - 100)).await;
    let before = tokens();
    assert_eq!(before, 2, "still fresh");
    tokio::time::sleep(Duration::from_secs(220)).await;
    let attempts = tokens() - before;
    assert!(
        (3..=25).contains(&attempts),
        "exponential 1 s → 30 s back-off, not a tight loop ({attempts} attempts in 2 min)"
    );
    assert!(running(&h, "web"));
    assert_eq!(h.ops_matching("start app#").len(), 1);
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P2.1

#[tokio::test(start_paused = true)]
async fn lease_owner_reference_follows_the_reregistered_node() {
    let h = Harness::start().await;
    let first = h.api.get::<v1::Node>("", NODE).expect("node").metadata.uid;
    let owner_uids = || {
        h.api
            .get::<Lease>("kube-node-lease", NODE)
            .map(|l| {
                l.metadata
                    .owner_references
                    .iter()
                    .filter(|r| r.kind == "Node")
                    .map(|r| r.uid.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };
    wait_until("lease owned by the node", Duration::from_secs(30), || {
        owner_uids() == vec![first.clone()]
    })
    .await;
    h.api
        .delete::<v1::Node>("", NODE, None)
        .expect("delete node");
    wait_until("re-registered", Duration::from_secs(60), || {
        h.api
            .get::<v1::Node>("", NODE)
            .is_some_and(|n| n.metadata.uid != first)
    })
    .await;
    let second = h.api.get::<v1::Node>("", NODE).expect("node").metadata.uid;
    wait_until("lease re-owned", Duration::from_secs(60), || {
        owner_uids() == vec![second.clone()]
    })
    .await;
    h.kubelet.shutdown().await;
}

#[tokio::test]
async fn lease_controller_rewrites_a_stale_node_owner_reference() {
    let clock: SharedClock = std::sync::Arc::new(ManualClock::new(base_wall()));
    let api = FakeApiServer::new(std::sync::Arc::clone(&clock));
    let lc = LeaseController::new(NODE, 40, clock);
    lc.set_node_uid("node-uid-1");
    lc.renew(&api, &ctx()).await.expect("create");
    // A foreign (non-Node) owner reference is preserved.
    let mut l = api.get::<Lease>("kube-node-lease", NODE).expect("lease");
    l.metadata.owner_references.push(OwnerReference {
        api_version: "example.com/v1".to_owned(),
        kind: "Keeper".to_owned(),
        name: "k".to_owned(),
        uid: "keeper-uid".to_owned(),
        controller: None,
        block_owner_deletion: None,
    });
    api.force_update(&l).expect("foreign owner");
    lc.set_node_uid("node-uid-2");
    lc.renew(&api, &ctx()).await.expect("renew");
    let l = api.get::<Lease>("kube-node-lease", NODE).expect("lease");
    let mut uids: Vec<(&str, &str)> = l
        .metadata
        .owner_references
        .iter()
        .map(|r| (r.kind.as_str(), r.uid.as_str()))
        .collect();
    uids.sort_unstable();
    assert_eq!(uids, vec![("Keeper", "keeper-uid"), ("Node", "node-uid-2")]);
}

// ------------------------------------------------------------ P2.2 / P2.3

#[tokio::test(start_paused = true)]
async fn probe_kill_marker_survives_a_failed_replacement_pull() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::default()
            .exiting_cleanly_on_sigterm()
            .with_exec(|cmd| {
                if cmd.first().map(String::as_str) == Some("live") {
                    (Duration::ZERO, 1, String::new())
                } else {
                    (Duration::ZERO, 0, String::new())
                }
            }),
    );
    let image = "registry.local/app:1.0";
    let mut c = container("app");
    c.image_pull_policy = "Always".to_owned();
    let mut probe = exec_probe(&["live"], 1, 1);
    probe.initial_delay_seconds = 5;
    c.liveness_probe = Some(probe);
    let mut p = pod("web", vec![c]);
    p.spec.restart_policy = "OnFailure".to_owned();
    p.spec.termination_grace_period_seconds = Some(1);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("first pull", Duration::from_secs(10), || {
        h.images.pulls().len() == 1
    })
    .await;
    h.images.fail_pulls(image, 2);
    wait_until(
        "replacement started despite failed pulls",
        Duration::from_secs(900),
        || {
            h.containers_named(&uid, "app")
                .iter()
                .any(|c| c.attempt == 1 && c.is_running())
        },
    )
    .await;
    assert!(h.has_event("Failed", "Failed to pull image"));
    assert_eq!(h.ops_matching("exited app#0 code=0").len(), 1);
    assert_ne!(
        h.pod("web").map(|p| p.status.phase),
        Some("Succeeded".to_owned())
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn spec_change_marker_survives_a_failed_replacement_pull_under_never() {
    let h = Harness::start().await;
    let mut p = pod("web", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("Ready", Duration::from_secs(10), || ready(&h, "web")).await;
    let next = "registry.local/app:2.0";
    h.images.fail_pulls(next, 2);
    let mut p = h.pod("web").expect("pod");
    if let Some(c) = p.spec.containers.as_mut().and_then(|c| c.first_mut()) {
        c.image = next.to_owned();
    }
    h.api.force_update(&p).expect("update");
    wait_until(
        "restarted with the new image",
        Duration::from_secs(900),
        || {
            h.containers_named(&uid, "app")
                .iter()
                .any(|c| c.attempt == 1 && c.is_running())
        },
    )
    .await;
    assert!(h.has_event("Failed", "Failed to pull image \"registry.local/app:2.0\""));
    let info = h.containers_named(&uid, "app").pop().expect("container");
    let cfg = h.rt.container_config(&info.id).expect("cfg");
    assert_eq!(cfg.image.image, next);
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P2.4

#[tokio::test(start_paused = true)]
async fn delete_during_pull_secret_lookup_never_pulls() {
    let h = Harness::start().await;
    pull_secret(&h, "regcred", b"cred");
    h.api.delay_gets("secrets", Duration::from_secs(10));
    h.create_pod(&with_secrets(
        pod("web", vec![container("app")]),
        &["regcred"],
    ));
    wait_until("secret lookup in flight", Duration::from_secs(10), || {
        h.api.count(FakeVerb::Get, "secrets") >= 1
    })
    .await;
    h.api.delete::<v1::Pod>(NS, "web", Some(1)).expect("delete");
    wait_until("deleted", Duration::from_secs(120), || {
        h.pod("web").is_none()
    })
    .await;
    assert!(h.images.pulls().is_empty(), "no registry pull after delete");
    assert!(h.ops_matching("create app").is_empty());
    h.api.delay_gets("secrets", Duration::ZERO);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn delete_during_source_refetch_never_creates_the_container() {
    let h = Harness::start().await;
    let mut c = container("app");
    c.env = vec![v1::EnvVar {
        name: "MODE".to_owned(),
        value_from: Some(Box::new(v1::EnvVarSource {
            config_map_key_ref: Some(Box::new(v1::ConfigMapKeySelector {
                local_object_reference: v1::LocalObjectReference {
                    name: "cfg".to_owned(),
                },
                key: "mode".to_owned(),
                optional: None,
            })),
            ..v1::EnvVarSource::default()
        })),
        ..v1::EnvVar::default()
    }];
    h.create_pod(&pod("web", vec![c]));
    wait_until(
        "CreateContainerConfigError",
        Duration::from_secs(10),
        || waiting_is(&h, "web", "CreateContainerConfigError"),
    )
    .await;
    let before = h.api.count(FakeVerb::Get, "configmaps");
    h.api.delay_gets("configmaps", Duration::from_secs(20));
    let mut cm = v1::ConfigMap::default();
    cm.metadata.name = "cfg".to_owned();
    cm.metadata.namespace = NS.to_owned();
    cm.data = Some(BTreeMap::from([("mode".to_owned(), "x".to_owned())]));
    h.api.create(&cm).expect("cm");
    wait_until(
        "sources re-fetch in flight",
        Duration::from_secs(30),
        || h.api.count(FakeVerb::Get, "configmaps") > before,
    )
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
    h.api.delay_gets("configmaps", Duration::ZERO);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn no_worker_survives_a_shutdown_racing_pod_creation() {
    let h = Harness::start().await;
    let create = async {
        for i in 0..40 {
            h.create_pod(&pod(&format!("p{i}"), vec![container("app")]));
            tokio::task::yield_now().await;
        }
    };
    tokio::join!(create, h.kubelet.shutdown());
    assert_eq!(h.kubelet.worker_count(), 0, "every handle drained");
    let ops = h.rt.op_names().len();
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(h.rt.op_names().len(), ops, "nothing runs after shutdown");
    assert_eq!(h.kubelet.worker_count(), 0);
}
