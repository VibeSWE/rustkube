//! Regression tests for the R4 review of `rk-kubelet-core`: restart
//! adoption over an interrupted CNI `DEL` (real `rk-cni` journal), a
//! transient CNI `status` error never killing a healthy pod, idempotent
//! `DEL` for a stale sandbox without journal state, a failed pod kill
//! keeping network and volumes, orphan cleanup retried until clean, an owed
//! spec-change restart surviving a kubelet restart (app and init), and a
//! backward wall-clock step never turning a token retry into a spin.

use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_client_api::ClientError;
use rk_cni::{
    Attachment, CniRuntime, CniRuntimeConfig, FailPoint, MtuPolicy, derive_sandbox_container_id,
};
use rk_kubelet::adapters::{CniNetwork, sandbox_journal_entries};
use rk_kubelet::fake::{
    ContainerScript, FakeApiServer, FakeImages, FakeRuntime, FakeVerb, FakeVolumes,
};
use rk_kubelet::runtime::{PodRuntime, SandboxConfig};
use rk_kubelet::{Deps, Kubelet, KubeletEnv, SharedClock, TokioClock};

use crate::harness::{
    Harness, NS, SteppedClock, base_wall, condition, config, container, pod, status_of, wait_until,
};

fn ready(h: &Harness, name: &str) -> bool {
    h.pod(name)
        .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
}

fn running(h: &Harness, name: &str) -> bool {
    h.pod(name).is_some_and(|p| p.status.phase == "Running")
}

/// Index of the first op starting with `prefix` (at or after `from`).
fn op_after(h: &Harness, prefix: &str, from: usize) -> Option<usize> {
    h.rt.op_names()
        .iter()
        .enumerate()
        .skip(from)
        .find(|(_, o)| o.starts_with(prefix))
        .map(|(i, _)| i)
}

// ------------------------------------------------------------ P1-2

/// Fakes everywhere except the pod network: the real `rk-cni` runtime and
/// its durable journal, driven through [`CniNetwork`].
pub struct CniEnv;

impl KubeletEnv for CniEnv {
    type Client = FakeApiServer;
    type Runtime = FakeRuntime;
    type Images = FakeImages;
    type Volumes = FakeVolumes;
    type Network = CniNetwork;
}

pub fn write_plugin(path: &std::path::Path, tag: &str, ip: &str, trace: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let script = format!(
        r#"#!/bin/sh
if [ "$CNI_COMMAND" = "VERSION" ]; then
  echo '{{"cniVersion":"1.1.0","supportedVersions":["1.0.0","1.1.0"]}}'
  exit 0
fi
cat >/dev/null
echo "{tag}:$CNI_COMMAND" >> "{trace}"
if [ "$CNI_COMMAND" = "ADD" ]; then
  echo '{{"cniVersion":"1.1.0","ips":[{{"address":"{ip}/24"}}]}}'
fi
exit 0
"#,
        trace = trace.display()
    );
    std::fs::write(path, script).expect("plugin");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

pub fn pod_ip(api: &FakeApiServer) -> String {
    api.get::<v1::Pod>(NS, "web")
        .map(|p| p.status.pod_ip)
        .unwrap_or_default()
}

pub fn api_ready(api: &FakeApiServer) -> bool {
    api.get::<v1::Pod>(NS, "web")
        .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
}

/// Full pod-worker restart adoption: a kubelet crash in the middle of CNI
/// `DEL` (a plugin already ran its `DEL`), then a restart with a different
/// default network. The worker must not adopt the still-Ready sandbox with
/// its stale IP: it replays `DEL` on the recorded network, recreates the
/// sandbox and runs a fresh `ADD` on the new default network.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_adoption_replays_an_interrupted_cni_del_instead_of_adopting_the_stale_ip() {
    let dir = std::env::temp_dir().join(format!("rk-kubelet-r5-cni-{}", std::process::id()));
    let _fresh = std::fs::remove_dir_all(&dir).is_err();
    let (conf, bin) = (dir.join("net.d"), dir.join("bin"));
    std::fs::create_dir_all(&conf).expect("mkdir");
    std::fs::create_dir_all(&bin).expect("mkdir");
    let trace = dir.join("trace.log");
    write_plugin(&bin.join("plug-a"), "a", "10.66.0.7", &trace);
    write_plugin(&bin.join("plug-b"), "b", "10.77.0.9", &trace);
    std::fs::write(
        conf.join("10-a.conflist"),
        r#"{"cniVersion":"1.1.0","name":"net-a","plugins":[{"type":"plug-a"}]}"#,
    )
    .expect("conflist a");
    let cni_cfg = || CniRuntimeConfig {
        conf_dir: conf.clone(),
        bin_dirs: vec![bin.clone()],
        state_dir: dir.join("results"),
        netns_dir: dir.join("netns"),
        mtu_policy: MtuPolicy::Disabled,
        sysfs_net_dir: dir.join("sysfs"),
        flannel_net_conf_path: dir.join("flannel.json"),
        ..CniRuntimeConfig::default()
    };

    let clock: SharedClock = Arc::new(TokioClock::new(base_wall()));
    let api = FakeApiServer::new(Arc::clone(&clock));
    let rt = Arc::new(FakeRuntime::new(Arc::clone(&clock)));
    let images = Arc::new(FakeImages::default());
    let vols = Arc::new(FakeVolumes::default());
    let build = |net: CniNetwork| {
        Kubelet::<CniEnv>::new(
            Deps {
                client: Arc::new(api.clone()),
                runtime: Arc::clone(&rt),
                images: Arc::clone(&images),
                volumes: Arc::clone(&vols),
                network: Arc::new(net),
                clock: Arc::clone(&clock),
            },
            config(),
        )
        .expect("kubelet")
    };

    let first = build(CniNetwork::new(CniRuntime::new(cni_cfg())));
    first.start().await.expect("start");
    let uid = api
        .create(&pod("web", vec![container("app")]))
        .expect("create")
        .metadata
        .uid;
    wait_until("Ready on net-a", Duration::from_secs(30), || {
        api_ready(&api) && pod_ip(&api) == "10.66.0.7"
    })
    .await;
    first.shutdown().await;

    // The kubelet crashed in the middle of DEL: plugin A already released
    // its part of the network, the teardown never finished.
    let cni = CniRuntime::new(cni_cfg());
    let cfg_a = cni.discover_default_network().expect("net-a");
    let att = Attachment::new(derive_sandbox_container_id(&uid, 0), rt.sandbox_netns(&uid))
        .with_ifname("eth0");
    assert!(
        cni.del_with_failpoint(&cfg_a, &att, FailPoint::AfterPluginDel(0))
            .is_err()
    );
    // ... and the default network changed while it was down.
    std::fs::remove_file(conf.join("10-a.conflist")).expect("rm a");
    std::fs::write(
        conf.join("10-b.conflist"),
        r#"{"cniVersion":"1.1.0","name":"net-b","plugins":[{"type":"plug-b"}]}"#,
    )
    .expect("conflist b");
    std::fs::write(&trace, "").expect("reset trace");
    let creates_before = rt
        .op_names()
        .iter()
        .filter(|o| o.starts_with("create_sandbox"))
        .count();

    let second = build(CniNetwork::new(CniRuntime::new(cni_cfg())));
    second.start().await.expect("restart");
    wait_until("re-ADDed on net-b", Duration::from_secs(30), || {
        api_ready(&api) && pod_ip(&api) == "10.77.0.9"
    })
    .await;
    let lines: Vec<String> = std::fs::read_to_string(&trace)
        .expect("trace")
        .lines()
        .map(str::to_owned)
        .collect();
    let del_a = lines
        .iter()
        .position(|l| l == "a:DEL")
        .expect("the interrupted DEL is replayed on the recorded network");
    let add_b = lines
        .iter()
        .position(|l| l == "b:ADD")
        .expect("fresh ADD on the new default network");
    assert!(del_a < add_b, "DEL replay strictly before ADD: {lines:?}");
    assert_eq!(
        lines.iter().filter(|l| *l == "b:ADD").count(),
        1,
        "{lines:?}"
    );
    assert!(!lines.iter().any(|l| l == "a:ADD"), "{lines:?}");
    let ops = rt.op_names();
    let removed = ops
        .iter()
        .position(|o| *o == format!("remove_sandbox {uid}"))
        .expect("stale sandbox removed, not adopted");
    let recreated = ops
        .iter()
        .rposition(|o| *o == format!("create_sandbox {uid}"))
        .expect("recreated");
    assert!(removed < recreated, "{ops:?}");
    assert_eq!(
        ops.iter()
            .filter(|o| o.starts_with("create_sandbox"))
            .count(),
        creates_before + 1
    );
    let left = sandbox_journal_entries(&CniRuntime::new(cni_cfg()), &att.container_id, "eth0")
        .expect("journal");
    assert!(
        left.iter().all(|e| e.network_name == "net-b"),
        "nothing left on net-a: {left:?}"
    );
    second.shutdown().await;
    let _c = std::fs::remove_dir_all(&dir).is_err();
}

// ------------------------------------------------------------ P1-3

#[tokio::test(start_paused = true)]
async fn transient_cni_status_error_never_kills_a_healthy_adopted_pod() {
    let mut h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("Ready", Duration::from_secs(10), || ready(&h, "web")).await;
    h.kubelet.shutdown().await;
    let from = h.rt.op_names().len();
    let adds = h.net.setups().len();
    // The CNI journal read fails transiently right after the restart.
    h.net.fail_status(3);
    h.restart_kubelet().await;
    wait_until("transient sync failure", Duration::from_secs(30), || {
        h.has_event("FailedSync", "inconclusive")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    let ops: Vec<String> = h.rt.op_names().into_iter().skip(from).collect();
    for bad in [
        "stop ",
        "remove_sandbox",
        "stop_sandbox",
        "create_sandbox",
        "sigkill",
    ] {
        assert!(
            !ops.iter().any(|o| o.starts_with(bad)),
            "an inconclusive observation never tears the pod down ({bad}): {ops:?}"
        );
    }
    assert_eq!(h.net.setups().len(), adds, "no re-ADD");
    assert!(ready(&h, "web"), "adopted once observation succeeded");
    let app = h.containers_named(&uid, "app");
    assert!(
        app.len() == 1 && app.iter().all(|c| c.attempt == 0 && c.is_running()),
        "{app:?}"
    );
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P2-1

#[tokio::test(start_paused = true)]
async fn stale_ready_sandbox_without_journal_still_runs_idempotent_cni_del() {
    let mut h = Harness::start().await;
    h.net.log_ops_to(Arc::clone(&h.rt));
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("Ready", Duration::from_secs(10), || ready(&h, "web")).await;
    h.kubelet.shutdown().await;
    // CNI journal / cache lost: `attached` = false, `status` = None.
    h.net.forget(&uid);
    let from = h.rt.op_names().len();
    h.restart_kubelet().await;
    wait_until("recreated", Duration::from_secs(120), || {
        ready(&h, "web") && h.ops_matching("create_sandbox").len() == 2
    })
    .await;
    let ops = h.rt.op_names();
    let del = op_after(&h, &format!("cni_del {uid}"), from)
        .expect("idempotent DEL even without journal state");
    let stop = op_after(&h, &format!("stop_sandbox {uid}"), from).expect("stop_sandbox");
    let add = op_after(&h, &format!("cni_add {uid}"), from).expect("fresh ADD");
    assert!(del < stop && stop < add, "{ops:?}");
    assert!(
        ops.get(del).is_some_and(|o| o.ends_with("sandbox=live")),
        "DEL while the netns is still pinned: {ops:?}"
    );
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P2-2

#[tokio::test(start_paused = true)]
async fn failed_kill_keeps_network_and_volumes_until_the_container_stopped() {
    let h = Harness::start().await;
    h.net.log_ops_to(Arc::clone(&h.rt));
    let mut p = pod("web", vec![container("app")]);
    p.spec.termination_grace_period_seconds = Some(1);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("Ready", Duration::from_secs(10), || ready(&h, "web")).await;
    // The container is still running after the stop timeout (once).
    h.rt.fail_stops("app", 1);
    h.api.delete::<v1::Pod>(NS, "web", Some(1)).expect("delete");
    wait_until("kill failed", Duration::from_secs(30), || {
        !h.ops_matching("stop_failed app").is_empty()
    })
    .await;
    let failed = h.op_index("stop_failed app").expect("failed stop");
    assert!(
        op_after(&h, &format!("cni_del {uid}"), 0).is_none(),
        "netns kept under a live workload: {:?}",
        h.rt.op_names()
    );
    assert!(op_after(&h, &format!("stop_sandbox {uid}"), 0).is_none());
    assert!(
        !h.vols.teardowns().contains(&uid),
        "projected files kept under a live workload"
    );
    wait_until("removed", Duration::from_secs(120), || {
        h.pod("web").is_none()
    })
    .await;
    let ops = h.rt.op_names();
    let restop = op_after(&h, "stop app#0", failed + 1).expect("kill retried");
    let del = op_after(&h, &format!("cni_del {uid}"), 0).expect("DEL");
    assert!(restop < del, "{ops:?}");
    assert!(h.vols.teardowns().contains(&uid));
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P2-3

#[tokio::test(start_paused = true)]
async fn failed_orphan_cleanup_and_unreadable_inventory_are_retried_until_clean() {
    let h = Harness::build(config());
    // An orphan sandbox whose first removal fails ...
    h.rt.create_sandbox(&SandboxConfig {
        pod_uid: "orphan-retry".to_owned(),
        name: "gone".to_owned(),
        namespace: NS.to_owned(),
        ..SandboxConfig::default()
    })
    .await
    .expect("sandbox");
    h.rt.fail_sandbox_removals(1);
    // ... and a leaked rootfs behind an unreadable owner marker.
    h.rt.leak_rootfs("leaked-retry");
    h.rt.fail_leaked_listing(1);
    h.kubelet
        .start()
        .await
        .expect("a failed orphan sweep never blocks startup");
    assert!(h.kubelet.orphans_pending(), "the failure is not forgotten");
    assert!(h.rt.sandbox_uids().contains(&"orphan-retry".to_owned()));
    assert!(h.rt.leaked_rootfs().contains(&"leaked-retry".to_owned()));
    wait_until(
        "orphans released by a retry",
        Duration::from_secs(120),
        || {
            !h.kubelet.orphans_pending()
                && h.rt.sandbox_uids().is_empty()
                && h.rt.leaked_rootfs().is_empty()
        },
    )
    .await;
    assert_eq!(h.kubelet.stats().orphans_cleaned, 2);
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P2-6

pub fn set_image(h: &Harness, init: bool, image: &str) {
    let mut p = h.pod("web").expect("pod");
    let c = if init {
        p.spec.init_containers.first_mut()
    } else {
        p.spec.containers.as_mut().and_then(|c| c.first_mut())
    };
    if let Some(c) = c {
        image.clone_into(&mut c.image);
    }
    h.api.force_update(&p).expect("update");
}

/// Status reports the image the exited, restart-pending container ran.
pub fn reported_old_image(h: &Harness, name: &str, old: &str) -> bool {
    h.pod("web")
        .is_some_and(|p| status_of(&p, name).is_some_and(|s| s.image == old))
}

#[tokio::test(start_paused = true)]
async fn owed_spec_change_restart_of_an_exited_app_container_survives_a_kubelet_restart() {
    let mut h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::default().exiting_cleanly_on_sigterm(),
    );
    let mut p = pod("web", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    p.spec.termination_grace_period_seconds = Some(1);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("Ready", Duration::from_secs(10), || ready(&h, "web")).await;
    // The old container exits 0 on the spec-change kill; its replacement
    // fails to start once, and the kubelet restarts before retrying.
    h.rt.fail_starts("app", 1);
    set_image(&h, false, "registry.local/app:2.0");
    wait_until("replacement start failed", Duration::from_secs(60), || {
        !h.ops_matching("start_failed app").is_empty()
            && reported_old_image(&h, "app", "registry.local/app:1.0")
    })
    .await;
    h.restart_kubelet().await;
    wait_until("replacement running", Duration::from_secs(120), || {
        h.containers_named(&uid, "app")
            .iter()
            .any(|c| c.attempt >= 1 && c.is_running())
    })
    .await;
    let info = h.containers_named(&uid, "app").pop().expect("container");
    let cfg = h.rt.container_config(&info.id).expect("cfg");
    assert_eq!(cfg.image.image, "registry.local/app:2.0");
    assert!(running(&h, "web"), "never Succeeded on the clean exit");
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn owed_spec_change_rerun_of_an_exited_init_container_survives_a_kubelet_restart() {
    let mut h = Harness::start().await;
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
    h.rt.fail_starts("init", 1);
    set_image(&h, true, "registry.local/init:2.0");
    wait_until("replacement start failed", Duration::from_secs(60), || {
        !h.ops_matching("start_failed init").is_empty()
            && reported_old_image(&h, "init", "registry.local/init:1.0")
    })
    .await;
    h.restart_kubelet().await;
    wait_until("changed init rerun", Duration::from_secs(120), || {
        h.containers_named(&uid, "init")
            .iter()
            .any(|c| c.attempt >= 1 && c.is_running())
    })
    .await;
    let info = h.containers_named(&uid, "init").pop().expect("init");
    let cfg = h.rt.container_config(&info.id).expect("cfg");
    assert_eq!(cfg.image.image, "registry.local/init:2.0");
    assert!(
        h.ops_matching("start app").is_empty(),
        "app containers never start before the changed init container ran"
    );
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P2-8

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

/// A failed token refresh arms a retry; then the wall clock is stepped back
/// an hour (the token is no longer due) and the retry instant elapses. The
/// worker must sleep until the deadline instead of waking immediately over
/// and over (each wake-up shows up as a `list_containers` call).
#[tokio::test(start_paused = true)]
async fn backward_wall_clock_after_a_failed_token_refresh_never_spins() {
    let clock = Arc::new(SteppedClock::new());
    let h = Harness::build_with_clock(config(), Arc::clone(&clock) as SharedClock);
    h.kubelet.start().await.expect("start");
    h.api.cap_token_ttl(3600);
    h.create_pod(&token_pod(3600));
    wait_until("running", Duration::from_secs(10), || running(&h, "web")).await;
    for _ in 0..1000 {
        h.api.inject_fault(
            FakeVerb::CreateSubresource,
            "serviceaccounts",
            ClientError::transport("apiserver unavailable"),
        );
    }
    // Past the ~48 min refresh deadline: refreshes fail, a retry is armed.
    tokio::time::sleep(Duration::from_secs(2890)).await;
    let tokens = h.api.count(FakeVerb::CreateSubresource, "serviceaccounts");
    assert!(
        tokens >= 2,
        "the refresh was attempted and failed ({tokens})"
    );
    clock.step_back(Duration::from_secs(3600));
    // Let the armed retry instant elapse without idling the runtime.
    tokio::time::advance(Duration::from_secs(31)).await;
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    let before = h.rt.list_calls();
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
    let wakes = h.rt.list_calls() - before;
    assert!(
        wakes < 5,
        "the worker sleeps until the deadline instead of spinning ({wakes} syncs)"
    );
    assert!(running(&h, "web"));
    h.kubelet.shutdown().await;
}
