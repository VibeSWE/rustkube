//! Regression tests for the R5 review of `rk-kubelet-core` (module of the
//! single `suite` test binary): a malformed committed CNI journal record
//! never kills an adopted pod, a corrupt default-network config with no
//! journal never lets the stale sandbox be stopped, saved container
//! statuses survive a failed volume setup before adoption, unreadable
//! orphan inventories still arm retry, and overlapping orphan sweeps never
//! clear a failed sibling's retry.

use std::sync::Arc;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_cni::{CniRuntime, CniRuntimeConfig, MtuPolicy, derive_sandbox_container_id};
use rk_kubelet::adapters::CniNetwork;
use rk_kubelet::fake::{ContainerScript, FakeApiServer, FakeImages, FakeRuntime, FakeVolumes};
use rk_kubelet::volumes::VolumeManager as _;
use rk_kubelet::{Deps, Kubelet, SharedClock, TokioClock};

use crate::harness::{Harness, NS, base_wall, config, container, pod, status_of, wait_until};
use crate::regressions_r5::{
    CniEnv, api_ready, pod_ip, reported_old_image, set_image, write_plugin,
};

/// A kubelet over fakes except the pod network (real `rk-cni` journal).
pub struct CniFixture {
    pub dir: std::path::PathBuf,
    pub api: FakeApiServer,
    pub rt: Arc<FakeRuntime>,
    pub images: Arc<FakeImages>,
    pub vols: Arc<FakeVolumes>,
    pub clock: SharedClock,
}

impl CniFixture {
    pub fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("rk-kubelet-r6-{tag}-{}", std::process::id()));
        let _fresh = std::fs::remove_dir_all(&dir).is_err();
        std::fs::create_dir_all(dir.join("net.d")).expect("mkdir");
        std::fs::create_dir_all(dir.join("bin")).expect("mkdir");
        write_plugin(
            &dir.join("bin").join("plug-a"),
            "a",
            "10.66.0.7",
            &dir.join("trace.log"),
        );
        std::fs::write(
            dir.join("net.d").join("10-a.conflist"),
            r#"{"cniVersion":"1.1.0","name":"net-a","plugins":[{"type":"plug-a"}]}"#,
        )
        .expect("conflist");
        let clock: SharedClock = Arc::new(TokioClock::new(base_wall()));
        Self {
            api: FakeApiServer::new(Arc::clone(&clock)),
            rt: Arc::new(FakeRuntime::new(Arc::clone(&clock))),
            images: Arc::new(FakeImages::default()),
            vols: Arc::new(FakeVolumes::default()),
            clock,
            dir,
        }
    }

    pub fn cni_cfg(&self) -> CniRuntimeConfig {
        CniRuntimeConfig {
            conf_dir: self.dir.join("net.d"),
            bin_dirs: vec![self.dir.join("bin")],
            state_dir: self.dir.join("results"),
            netns_dir: self.dir.join("netns"),
            mtu_policy: MtuPolicy::Disabled,
            sysfs_net_dir: self.dir.join("sysfs"),
            flannel_net_conf_path: self.dir.join("flannel.json"),
            ..CniRuntimeConfig::default()
        }
    }

    pub fn kubelet(&self) -> Kubelet<CniEnv> {
        Kubelet::<CniEnv>::new(
            Deps {
                client: Arc::new(self.api.clone()),
                runtime: Arc::clone(&self.rt),
                images: Arc::clone(&self.images),
                volumes: Arc::clone(&self.vols),
                network: Arc::new(CniNetwork::new(CniRuntime::new(self.cni_cfg()))),
                clock: Arc::clone(&self.clock),
            },
            config(),
        )
        .expect("kubelet")
    }

    pub fn has_event(&self, reason: &str, needle: &str) -> bool {
        self.api
            .list::<v1::Event>()
            .iter()
            .any(|e| e.reason == reason && e.message.contains(needle))
    }

    /// Starts a kubelet, runs pod `web` to Ready on `net-a`, shuts it down.
    pub async fn ready_pod(&self) -> String {
        let k = self.kubelet();
        k.start().await.expect("start");
        let uid = self
            .api
            .create(&pod("web", vec![container("app")]))
            .expect("create")
            .metadata
            .uid;
        wait_until("Ready on net-a", Duration::from_secs(30), || {
            api_ready(&self.api) && pod_ip(&self.api) == "10.66.0.7"
        })
        .await;
        k.shutdown().await;
        uid
    }

    pub fn committed_record(&self, uid: &str) -> std::path::PathBuf {
        CniRuntime::new(self.cni_cfg()).journal().committed_path(
            "net-a",
            &derive_sandbox_container_id(uid, 0),
            "eth0",
        )
    }

    pub fn ops_since(&self, from: usize) -> Vec<String> {
        self.rt.op_names().into_iter().skip(from).collect()
    }
}

impl Drop for CniFixture {
    fn drop(&mut self) {
        let _c = std::fs::remove_dir_all(&self.dir).is_err();
    }
}

// ------------------------------------------------------------ P1-3

/// A malformed committed CNI journal record of a running, Ready sandbox is
/// an inconclusive observation: the restarted kubelet keeps the sandbox and
/// its containers (no kill, no `DEL`, no re-create) and adopts the pod once
/// the record is readable again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_committed_cni_record_never_kills_a_ready_pod_on_restart() {
    let fx = CniFixture::new("corrupt-committed");
    let uid = fx.ready_pod().await;
    let record = fx.committed_record(&uid);
    let good = std::fs::read(&record).expect("committed record");
    std::fs::write(&record, b"{\"schema_version\":1,\"state\":\"commi").expect("corrupt");
    std::fs::write(fx.dir.join("trace.log"), "").expect("reset trace");
    let from = fx.rt.op_names().len();

    let k = fx.kubelet();
    k.start().await.expect("restart");
    wait_until("inconclusive sync", Duration::from_secs(30), || {
        fx.has_event("FailedSync", "inconclusive")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let ops = fx.ops_since(from);
    for bad in [
        "stop ",
        "sigkill",
        "stop_sandbox",
        "remove_sandbox",
        "create_sandbox",
    ] {
        assert!(
            !ops.iter().any(|o| o.starts_with(bad)),
            "a corrupt committed record never tears the pod down ({bad}): {ops:?}"
        );
    }
    let trace = std::fs::read_to_string(fx.dir.join("trace.log")).expect("trace");
    assert!(trace.is_empty(), "no CNI DEL / ADD: {trace:?}");
    assert!(record.exists(), "the record is never dropped");

    // The record becomes readable again: the pod is adopted as-is.
    std::fs::write(&record, good).expect("repair");
    wait_until("adopted", Duration::from_secs(30), || {
        api_ready(&fx.api) && pod_ip(&fx.api) == "10.66.0.7"
    })
    .await;
    let ops = fx.ops_since(from);
    assert!(
        !ops.iter()
            .any(|o| o.starts_with("create_sandbox") || o.starts_with("sigkill")),
        "{ops:?}"
    );
    let app: Vec<_> = fx
        .rt
        .containers()
        .into_iter()
        .filter(|c| c.pod_uid == uid && c.name == "app")
        .collect();
    assert!(
        app.len() == 1 && app.iter().all(|c| c.attempt == 0 && c.is_running()),
        "{app:?}"
    );
    k.shutdown().await;
}

// ------------------------------------------------------------ P2-3

/// No journal state and a default network config that cannot be parsed:
/// the idempotent `DEL` of the stale sandbox fails, so the sandbox is
/// **not** stopped or removed (its netns stays pinned until `DEL` succeeds,
/// and IPAM is never leaked).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_cni_config_without_journal_never_stops_the_stale_sandbox() {
    let fx = CniFixture::new("corrupt-conf");
    let uid = fx.ready_pod().await;
    // Journal lost and the only network config corrupted while down.
    std::fs::remove_dir_all(fx.dir.join("results")).expect("rm journal");
    std::fs::write(fx.dir.join("net.d").join("10-a.conflist"), b"{ not json")
        .expect("corrupt conflist");
    let from = fx.rt.op_names().len();

    let k = fx.kubelet();
    k.start().await.expect("restart");
    wait_until("failed DEL", Duration::from_secs(30), || {
        fx.has_event("FailedKillPod", "failed to tear down pod network")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let ops = fx.ops_since(from);
    for bad in [
        format!("stop_sandbox {uid}"),
        format!("remove_sandbox {uid}"),
        format!("create_sandbox {uid}"),
    ] {
        assert!(
            !ops.contains(&bad),
            "teardown failed: the sandbox is kept ({bad}): {ops:?}"
        );
    }
    assert_eq!(fx.rt.sandbox_ready(&uid), Some(true), "{ops:?}");
    k.shutdown().await;
}

// ------------------------------------------------------------ P2-1

/// Volume setup failures injected after a kubelet restart: the fast
/// not-ready retries need ~4.5 s to burn 8 of them, so setup is still
/// failing at the "before adoption" check 1 s after the first `FailedMount`.
const FAILED_SETUPS_PAST_THE_CHECK: u32 = 8;

/// The saved status of `name` still carries a container id and `image`.
fn saved_status_intact(h: &Harness, name: &str, image: &str) -> bool {
    h.pod("web").is_some_and(|p| {
        status_of(&p, name).is_some_and(|s| !s.container_id.is_empty() && s.image == image)
    })
}

/// Volume setup fails on the first syncs after a kubelet restart (before
/// adoption): the saved app container status (id + the image the exited
/// container ran) is never clobbered, so once volumes recover the owed
/// spec-change restart still runs — even under `restartPolicy: Never`.
#[tokio::test(start_paused = true)]
async fn failed_volume_setup_before_adoption_keeps_the_owed_app_restart() {
    let mut h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript::default().exiting_cleanly_on_sigterm(),
    );
    let mut p = pod("web", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    p.spec.termination_grace_period_seconds = Some(1);
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("Ready", Duration::from_secs(10), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Running")
            && saved_status_intact(&h, "app", "registry.local/app:1.0")
    })
    .await;
    h.rt.fail_starts("app", 1);
    set_image(&h, false, "registry.local/app:2.0");
    wait_until("replacement start failed", Duration::from_secs(60), || {
        !h.ops_matching("start_failed app").is_empty()
            && reported_old_image(&h, "app", "registry.local/app:1.0")
    })
    .await;
    // Restart; the first volume setups fail. Enough failures that the
    // fast not-ready retries (100/200/400/800 ms, then 1 s) are still
    // failing at the check 1 s after the first `FailedMount`; with only 3
    // they recover (and the owed restart legitimately runs) before it.
    h.vols.fail_setups(FAILED_SETUPS_PAST_THE_CHECK);
    h.restart_kubelet().await;
    wait_until("volume setup failed", Duration::from_secs(60), || {
        h.has_event("FailedMount", "MountVolume.SetUp failed")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        saved_status_intact(&h, "app", "registry.local/app:1.0"),
        "saved container status clobbered before adoption: {:?}",
        h.pod("web").map(|p| p.status.container_statuses)
    );
    assert_eq!(
        h.pod("web").map(|p| p.status.phase),
        Some("Running".to_owned()),
        "never back to Pending"
    );
    wait_until("replacement running", Duration::from_secs(180), || {
        h.containers_named(&uid, "app")
            .iter()
            .any(|c| c.attempt >= 1 && c.is_running())
    })
    .await;
    let info = h.containers_named(&uid, "app").pop().expect("container");
    let cfg = h.rt.container_config(&info.id).expect("cfg");
    assert_eq!(cfg.image.image, "registry.local/app:2.0");
    assert!(
        h.pod("web").is_some_and(|p| p.status.phase == "Running"),
        "never Succeeded on the clean exit"
    );
    h.kubelet.shutdown().await;
}

/// Same for an init container: the owed rerun of a changed, exited init
/// container survives volume setup failures before adoption.
#[tokio::test(start_paused = true)]
async fn failed_volume_setup_before_adoption_keeps_the_owed_init_rerun() {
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
            && saved_status_intact(&h, "init", "registry.local/init:1.0")
    })
    .await;
    h.rt.fail_starts("init", 1);
    set_image(&h, true, "registry.local/init:2.0");
    wait_until("replacement start failed", Duration::from_secs(60), || {
        !h.ops_matching("start_failed init").is_empty()
            && reported_old_image(&h, "init", "registry.local/init:1.0")
    })
    .await;
    h.vols.fail_setups(FAILED_SETUPS_PAST_THE_CHECK);
    h.restart_kubelet().await;
    wait_until("volume setup failed", Duration::from_secs(60), || {
        h.has_event("FailedMount", "MountVolume.SetUp failed")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        saved_status_intact(&h, "init", "registry.local/init:1.0"),
        "saved init status clobbered before adoption: {:?}",
        h.pod("web").map(|p| p.status.init_container_statuses)
    );
    wait_until("changed init rerun", Duration::from_secs(180), || {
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

// ------------------------------------------------------------ P2-4

/// One leaked rootfs with an unreadable owner marker beside a live,
/// unrelated pod and a readable orphan: the readable orphan is released,
/// the sweep stays pending for the unreadable one, and the unrelated pod
/// still terminates cleanly.
#[tokio::test(start_paused = true)]
async fn unreadable_rootfs_marker_never_hides_readable_orphans_or_wedges_other_pods() {
    let h = Harness::start().await;
    let uid = h
        .create_pod(&pod("web", vec![container("app")]))
        .metadata
        .uid;
    wait_until("Running", Duration::from_secs(10), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    h.rt.leak_rootfs("leaked-readable");
    h.rt.set_unreadable_markers(1);
    let cleaned = h.kubelet.recover_existing_pods().await.expect("sweep");
    assert_eq!(cleaned, 1, "the readable orphan is released by this pass");
    assert!(h.rt.leaked_rootfs().is_empty());
    assert!(
        h.kubelet.orphans_pending(),
        "the unreadable marker keeps the sweep pending"
    );
    // The unrelated pod terminates cleanly despite the foreign marker.
    h.api.delete::<v1::Pod>(NS, "web", Some(1)).expect("delete");
    wait_until("deleted", Duration::from_secs(60), || {
        h.pod("web").is_none()
    })
    .await;
    assert_eq!(h.ops_matching(&format!("remove_sandbox {uid}")).len(), 1);
    // Retried in the background while the marker stays unreadable ...
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(h.kubelet.orphans_pending());
    // ... and settled once it is readable / gone.
    h.rt.set_unreadable_markers(0);
    wait_until("settled", Duration::from_secs(120), || {
        !h.kubelet.orphans_pending()
    })
    .await;
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P2-5

/// A failed volume-directory inventory arms the orphan retry; the volume
/// orphan it hid is released by the retry.
#[tokio::test(start_paused = true)]
async fn failed_volume_inventory_arms_orphan_retry() {
    let h = Harness::build(config());
    h.vols
        .setup("vol-orphan", &[])
        .expect("leftover volume dir");
    h.vols.fail_list_pods(1);
    h.kubelet.start().await.expect("start");
    assert!(
        h.kubelet.orphans_pending(),
        "an unreadable volume inventory is never 'no orphans'"
    );
    assert!(h.vols.teardowns().is_empty());
    wait_until("released by the retry", Duration::from_secs(120), || {
        !h.kubelet.orphans_pending() && h.vols.teardowns().contains(&"vol-orphan".to_owned())
    })
    .await;
    h.kubelet.shutdown().await;
}

// ------------------------------------------------------------ P2-6

/// Two overlapping sweeps: the later one would skip the failing orphan
/// (claimed by the earlier one) and, finishing last, clear the `pending`
/// flag the failure set. Sweeps are serialised, so a failed orphan always
/// keeps the retry pending — and the retry releases it once it can.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overlapping_orphan_sweeps_never_clear_a_failed_siblings_retry() {
    let h = Harness::start().await;
    assert!(!h.kubelet.orphans_pending());
    // `a-fail` sorts first, fails slowly; `b-slow` succeeds even slower.
    h.vols.setup("a-fail", &[]).expect("orphan a");
    h.vols.setup("b-slow", &[]).expect("orphan b");
    h.vols
        .delay_teardown_of("a-fail", Duration::from_millis(300));
    h.vols.fail_teardowns_of("a-fail", true);
    h.vols
        .delay_teardown_of("b-slow", Duration::from_millis(600));
    let (first, second) = tokio::join!(h.kubelet.recover_existing_pods(), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        h.kubelet.recover_existing_pods().await
    });
    assert!(first.is_ok() && second.is_ok(), "{first:?} {second:?}");
    assert!(
        h.kubelet.orphans_pending(),
        "a failed orphan always keeps the retry pending"
    );
    let left = h.vols.list_pods().expect("ls");
    assert_eq!(
        left,
        vec!["a-fail".to_owned()],
        "only the failing orphan is left"
    );
    // Once the teardown can succeed, the next sweep releases it and only
    // then clears `pending`.
    h.vols.fail_teardowns_of("a-fail", false);
    h.kubelet.recover_existing_pods().await.expect("sweep");
    assert!(!h.kubelet.orphans_pending());
    assert!(h.vols.list_pods().is_ok_and(|l| l.is_empty()));
    h.kubelet.shutdown().await;
}
