//! Regression tests for the R3 review of `rk-kubelet-core`: CNI `DEL`
//! strictly before `stop_sandbox` (normal and orphan teardown), sandboxes
//! kept on a failed `ADD` rollback, running containers stopped before a
//! stale sandbox is removed, marker-only leaked rootfs in the orphan sweep,
//! token refresh deadlines committed only once materialised, the named
//! group `root` failing closed, and kill markers / spec-changed init
//! containers that survive a failed or clean-exit replacement.

use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::fake::{ContainerScript, FakeImages, FakeVerb};
use rk_kubelet::runtime::{NetworkAttachment, PodNetwork, PodRuntime, SandboxConfig};

use crate::harness::{
    Harness, NS, condition, config, container, pod, status_of, wait_until, waiting_reason,
};

fn running(h: &Harness, name: &str) -> bool {
    h.pod(name).is_some_and(|p| p.status.phase == "Running")
}

fn ready(h: &Harness, name: &str) -> bool {
    h.pod(name)
        .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
}

/// Index of the first op starting with `prefix` (after `from`).
fn op_after(h: &Harness, prefix: &str, from: usize) -> Option<usize> {
    h.rt.op_names()
        .iter()
        .enumerate()
        .skip(from)
        .find(|(_, o)| o.starts_with(prefix))
        .map(|(i, _)| i)
}

// ------------------------------------------------------------ P1.5

#[tokio::test(start_paused = true)]
async fn pod_termination_completes_cni_del_before_stop_sandbox() {
    let h = Harness::start().await;
    h.net.log_ops_to(Arc::clone(&h.rt));
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("running", Duration::from_secs(10), || running(&h, "web")).await;
    h.api.delete::<v1::Pod>(NS, "web", Some(1)).expect("delete");
    wait_until("removed", Duration::from_secs(60), || {
        h.pod("web").is_none()
    })
    .await;
    let ops = h.rt.op_names();
    let del = op_after(&h, &format!("cni_del {uid}"), 0).expect("cni del");
    let stop_app = op_after(&h, "stop app#0", 0).expect("app stopped");
    let stop_sb = op_after(&h, &format!("stop_sandbox {uid}"), 0).expect("stop_sandbox");
    let rm_sb = op_after(&h, &format!("remove_sandbox {uid}"), 0).expect("remove_sandbox");
    assert!(
        stop_app < del && del < stop_sb && stop_sb < rm_sb,
        "containers → CNI DEL → stop_sandbox → remove_sandbox: {ops:?}"
    );
    assert!(
        ops.get(del).is_some_and(|o| o.ends_with("sandbox=live")),
        "DEL runs while the sandbox netns is still pinned and live: {ops:?}"
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn orphan_cleanup_completes_cni_del_before_stop_sandbox() {
    let h = Harness::start().await;
    let uid = "orphan-net";
    h.rt.create_sandbox(&SandboxConfig {
        pod_uid: uid.to_owned(),
        name: "gone".to_owned(),
        namespace: NS.to_owned(),
        ..SandboxConfig::default()
    })
    .await
    .expect("sandbox");
    h.net
        .setup(&NetworkAttachment {
            pod_uid: uid.to_owned(),
            ..NetworkAttachment::default()
        })
        .await
        .expect("attached");
    h.net.log_ops_to(Arc::clone(&h.rt));
    assert_eq!(h.kubelet.recover_existing_pods().await.expect("sweep"), 1);
    let ops = h.rt.op_names();
    let del = op_after(&h, &format!("cni_del {uid}"), 0).expect("cni del");
    let stop_sb = op_after(&h, &format!("stop_sandbox {uid}"), 0).expect("stop_sandbox");
    let rm_sb = op_after(&h, &format!("remove_sandbox {uid}"), 0).expect("remove_sandbox");
    assert!(del < stop_sb && stop_sb < rm_sb, "{ops:?}");
    assert!(
        ops.get(del).is_some_and(|o| o.ends_with("sandbox=live")),
        "{ops:?}"
    );
    assert!(!h.net.attached().contains(uid));
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P1.5 / P1.6

#[tokio::test(start_paused = true)]
async fn failed_add_rollback_keeps_the_sandbox_until_del_succeeds() {
    let h = Harness::start().await;
    h.net.log_ops_to(Arc::clone(&h.rt));
    // ADD fails partway (unfinished CNI state left behind) and the DEL
    // rollback fails too.
    h.net.fail_setups_partially(1);
    h.net.fail_teardowns(1);
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("running", Duration::from_secs(120), || running(&h, "web")).await;
    let ops = h.rt.op_names();
    let first_del = op_after(&h, &format!("cni_del {uid}"), 0).expect("rollback DEL");
    let second_del = op_after(&h, &format!("cni_del {uid}"), first_del + 1).expect("retried DEL");
    let first_rm = op_after(&h, &format!("remove_sandbox {uid}"), 0).expect("removed");
    assert!(
        first_rm > second_del,
        "the sandbox is kept while the rollback DEL keeps failing: {ops:?}"
    );
    assert!(
        ops.get(first_del..second_del)
            .is_some_and(|w| !w.iter().any(|o| o.starts_with("cni_add"))),
        "no ADD before the failed teardown was retried: {ops:?}"
    );
    assert!(h.has_event("FailedKillPod", "roll back pod network"));
    assert_eq!(h.net.stale_adds(), 0, "never ADD over unfinished CNI state");
    assert!(h.net.deleting().is_empty());
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn stale_ready_sandbox_without_ips_stops_running_containers_before_removal() {
    let mut h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("running", Duration::from_secs(10), || running(&h, "web")).await;
    // The CNI result is lost: the sandbox is Ready but has no IPs, and its
    // container is still running.
    h.net.forget(&uid);
    let mark = h.rt.op_names().len();
    h.restart_kubelet().await;
    wait_until("replacement running", Duration::from_secs(120), || {
        op_after(&h, &format!("create_sandbox {uid}"), mark).is_some()
            && h.containers_named(&uid, "app")
                .iter()
                .any(rk_kubelet::runtime::ContainerInfo::is_running)
    })
    .await;
    let ops = h.rt.op_names();
    let stop_app = op_after(&h, "stop app#0", mark).expect("old container stopped");
    let rm_app = op_after(&h, "remove app#0", mark).expect("old container removed");
    let rm_sb = op_after(&h, &format!("remove_sandbox {uid}"), mark).expect("sandbox removed");
    let create_sb = op_after(&h, &format!("create_sandbox {uid}"), mark).expect("recreated");
    assert!(
        stop_app < rm_app && rm_app < rm_sb && rm_sb < create_sb,
        "running containers stopped and removed before the stale sandbox: {ops:?}"
    );
    let live: Vec<_> =
        h.rt.containers()
            .into_iter()
            .filter(|c| c.pod_uid == uid && c.is_running())
            .collect();
    assert_eq!(live.len(), 1, "no detached workload: {live:?}");
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P1.5 (rootfs)

#[tokio::test(start_paused = true)]
async fn marker_only_leaked_rootfs_is_released_by_the_startup_orphan_sweep() {
    let h = Harness::build(config());
    // Crash after the runtime sandbox and the volumes were already removed:
    // only the overlay rootfs with its `pod-uid` marker is left.
    h.rt.leak_rootfs("leaked-uid");
    assert!(h.rt.sandbox_uids().is_empty());
    assert!(h.vols.teardowns().is_empty());
    h.kubelet.start().await.expect("start");
    wait_until("released", Duration::from_secs(10), || {
        h.rt.leaked_rootfs().is_empty()
    })
    .await;
    assert_eq!(h.ops_matching("remove_sandbox leaked-uid").len(), 1);
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P1.7

fn token_pod() -> v1::Pod {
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
    }];
    p
}

#[tokio::test(start_paused = true)]
async fn token_deadline_is_committed_only_after_the_token_is_materialised() {
    let mut cfg = config();
    // No periodic rematerialisation to mask a missed retry.
    cfg.volume_refresh_interval = Duration::from_secs(24 * 3600);
    let h = Harness::start_with(cfg).await;
    let uid = h.create_pod(&token_pod()).metadata.uid;
    wait_until("running", Duration::from_secs(10), || running(&h, "web")).await;
    let tokens = || h.api.count(FakeVerb::CreateSubresource, "serviceaccounts");
    assert_eq!(tokens(), 1);
    let base = h.vols.setup_count(&uid);
    tokio::time::sleep(Duration::from_secs(2870)).await;
    assert_eq!(tokens(), 1, "not yet due (refresh at 80 % = 48 min)");
    // The refresh fetches a new token, but writing it fails.
    h.vols.fail_setups(1);
    wait_until("refresh attempted", Duration::from_secs(30), || {
        tokens() >= 2
    })
    .await;
    assert_eq!(
        h.vols.setup_count(&uid),
        base,
        "the new token is not on disk"
    );
    // The old (due) deadline is kept: the short retry back-off rematerialises
    // promptly instead of waiting for the unmaterialised token's deadline.
    wait_until("retried promptly", Duration::from_secs(10), || {
        h.vols.setup_count(&uid) > base
    })
    .await;
    let after = tokens();
    // Once on disk, the new deadline holds: no further refresh for ~48 min.
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(
        tokens(),
        after,
        "committed deadline is the materialised token's"
    );
    assert!(h.has_event("FailedMount", "MountVolume.SetUp failed"));
    assert!(running(&h, "web"));
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P1.2

#[tokio::test(start_paused = true)]
async fn named_group_root_without_run_as_group_is_a_config_error() {
    let h = Harness::start().await;
    let mut img = FakeImages::image_ref("registry.local/rootgroup:1");
    img.user = "1001:root".to_owned();
    h.images.preload_ref(img);
    let c = v1::Container {
        image: "registry.local/rootgroup:1".to_owned(),
        ..container("app")
    };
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
    let p = h.pod("web").expect("pod");
    let msg = status_of(&p, "app")
        .and_then(|s| s.state.waiting.as_ref())
        .map(|w| w.message.clone())
        .unwrap_or_default();
    assert!(msg.contains("image group \"root\""), "{msg}");
    assert!(
        h.ops_matching("create app").is_empty(),
        "never guesses GID 0 for a named group"
    );
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P2.2 / P2.3

#[tokio::test(start_paused = true)]
async fn spec_change_marker_survives_a_failed_start_under_never() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::default().exiting_cleanly_on_sigterm(),
    );
    let mut p = pod("web", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    p.spec.termination_grace_period_seconds = Some(1);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("Ready", Duration::from_secs(10), || ready(&h, "web")).await;
    // The replacement's `start_container` fails once.
    h.rt.fail_starts("app", 1);
    let mut p = h.pod("web").expect("pod");
    if let Some(c) = p.spec.containers.as_mut().and_then(|c| c.first_mut()) {
        c.image = "registry.local/app:2.0".to_owned();
    }
    h.api.force_update(&p).expect("update");
    wait_until("start failed once", Duration::from_secs(60), || {
        !h.ops_matching("start_failed app").is_empty()
    })
    .await;
    // Despite the clean exit 0 under `Never`, the required restart is
    // retried: the kill marker was not cleared by the failed start.
    wait_until("replacement running", Duration::from_secs(600), || {
        h.containers_named(&uid, "app")
            .iter()
            .any(|c| c.attempt == 1 && c.is_running())
    })
    .await;
    let info = h.containers_named(&uid, "app").pop().expect("container");
    let cfg = h.rt.container_config(&info.id).expect("cfg");
    assert_eq!(cfg.image.image, "registry.local/app:2.0");
    assert!(running(&h, "web"), "never completed on the clean exit");
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn spec_changed_init_container_reruns_even_after_a_clean_sigterm_exit() {
    let h = Harness::start().await;
    // A long-running regular init container that exits 0 on SIGTERM.
    h.rt.script(
        "init",
        ContainerScript::default().exiting_cleanly_on_sigterm(),
    );
    let mut p = pod("web", vec![container("app")]);
    p.spec.init_containers = vec![container("init")];
    p.spec.termination_grace_period_seconds = Some(1);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("init running", Duration::from_secs(10), || {
        h.containers_named(&uid, "init")
            .iter()
            .any(|c| c.attempt == 0 && c.is_running())
    })
    .await;
    let mut p = h.pod("web").expect("pod");
    if let Some(c) = p.spec.init_containers.first_mut() {
        c.image = "registry.local/init:2.0".to_owned();
    }
    h.api.force_update(&p).expect("update");
    wait_until("changed init rerun", Duration::from_secs(120), || {
        h.containers_named(&uid, "init")
            .iter()
            .any(|c| c.attempt == 1 && c.is_running())
    })
    .await;
    let info = h.containers_named(&uid, "init").pop().expect("init");
    let cfg = h.rt.container_config(&info.id).expect("cfg");
    assert_eq!(cfg.image.image, "registry.local/init:2.0");
    let first = h.containers_named(&uid, "init");
    assert!(
        first
            .iter()
            .any(|c| c.attempt == 0 && c.exit.as_ref().is_some_and(|e| e.code == 0)),
        "the old init container exited 0 on SIGTERM: {first:?}"
    );
    assert!(
        h.ops_matching("start app").is_empty(),
        "app containers never start before the changed init container ran"
    );
    h.kubelet.shutdown().await;
}
