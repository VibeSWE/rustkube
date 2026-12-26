//! F-300 device plugins through the kubelet: admission allocates and
//! checkpoints, every container creation rebuilds the same devices from the
//! checkpoint (a failed start, as when the runtime lost a created
//! container's device fds, recreates it without a new `Allocate`), and the
//! plugin service runs only while the runtime can create device nodes.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_api_meta::Quantity;
use rk_device_plugin::api::{
    ContainerAllocateResponse, ContainerPreferredAllocationRequest, DeviceSpec,
};
use rk_kubelet::checkpoint::CheckpointDir;
use rk_kubelet::devices::{
    DeviceCall, DevicePluginHost, DevicePlugins, DevicePluginsHandle, PluginResource,
};
use rk_kubelet::runtime::DeviceMapping;

use crate::harness::{
    Harness, NODE, config, container, pod, status_of, wait_until, waiting_reason,
};

const GPU: &str = "example.com/gpu";

struct Plugin {
    healthy: Mutex<Vec<String>>,
    unhealthy: Mutex<Vec<String>>,
    lists: tokio::sync::watch::Sender<u64>,
    allocs: AtomicUsize,
    pre_starts: AtomicUsize,
    pause_next: Mutex<Option<Arc<tokio::sync::Notify>>>,
}

impl Plugin {
    fn new(ids: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            healthy: Mutex::new(ids.iter().map(|s| (*s).to_owned()).collect()),
            unhealthy: Mutex::default(),
            lists: tokio::sync::watch::channel(0).0,
            allocs: AtomicUsize::new(0),
            pre_starts: AtomicUsize::new(0),
            pause_next: Mutex::new(None),
        })
    }

    /// Moves every device between the healthy and unhealthy lists.
    fn set_healthy(&self, healthy: bool) {
        let mut good = self.healthy.lock().expect("healthy");
        let mut bad = self.unhealthy.lock().expect("unhealthy");
        if healthy {
            good.append(&mut bad);
        } else {
            bad.append(&mut good);
        }
        drop((good, bad));
        self.lists.send_modify(|v| *v += 1);
    }
}

impl DevicePlugins for Plugin {
    fn resource(&self, name: &str) -> Option<PluginResource> {
        (name == GPU).then(|| PluginResource {
            healthy: self.healthy.lock().expect("healthy").clone(),
            unhealthy: self.unhealthy.lock().expect("unhealthy").clone(),
            capacity: 2,
            usable: true,
            preferred_allocation: false,
            pre_start_required: true,
        })
    }

    fn preferred<'a>(
        &'a self,
        _resource: &'a str,
        _req: ContainerPreferredAllocationRequest,
    ) -> DeviceCall<'a, Vec<String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn allocate<'a>(
        &'a self,
        _resource: &'a str,
        ids: Vec<String>,
    ) -> DeviceCall<'a, ContainerAllocateResponse> {
        self.allocs.fetch_add(1, Ordering::SeqCst);
        let mut resp = ContainerAllocateResponse::default();
        resp.envs.insert("GPU".to_owned(), ids.join(","));
        resp.envs.insert("MODE".to_owned(), "plugin".to_owned());
        for id in ids {
            resp.devices.push(DeviceSpec {
                container_path: format!("/dev/{id}"),
                host_path: format!("/dev/{id}"),
                permissions: "rw".to_owned(),
            });
        }
        let pause = self.pause_next.lock().expect("pause").take();
        Box::pin(async move {
            if let Some(gate) = pause {
                gate.notified().await;
            }
            Ok(resp)
        })
    }

    fn pre_start<'a>(&'a self, _resource: &'a str, _ids: Vec<String>) -> DeviceCall<'a, ()> {
        self.pre_starts.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }

    fn resource_names(&self) -> Vec<String> {
        vec![GPU.to_owned()]
    }

    fn changes(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        Some(self.lists.subscribe())
    }
}

fn gpu_app() -> v1::Container {
    let mut c = container("app");
    c.resources.limits = Some(BTreeMap::from([(
        GPU.to_owned(),
        Quantity::parse("1").expect("quantity"),
    )]));
    c.env = vec![v1::EnvVar {
        name: "MODE".to_owned(),
        value: "pod".to_owned(),
        ..v1::EnvVar::default()
    }];
    c.command = vec!["run".to_owned(), "$(GPU)".to_owned()];
    c
}

/// Serves `plugin` on every start: the service runs while the kubelet holds
/// a third reference (the test's, the host's, the running service's).
struct Host(Arc<Plugin>);

impl DevicePluginHost for Host {
    fn start(&self) -> std::io::Result<Arc<dyn DevicePlugins>> {
        Ok(self.0.clone())
    }
}

fn running(plugin: &Arc<Plugin>) -> bool {
    Arc::strong_count(plugin) == 3
}

/// The Node's `(capacity, allocatable)` of [`GPU`].
fn node_gpus(h: &Harness) -> Option<(Quantity, Quantity)> {
    let n = h.api.get::<v1::Node>("", NODE)?;
    let get = |m: Option<BTreeMap<String, Quantity>>| m?.remove(GPU);
    Some((get(n.status.capacity)?, get(n.status.allocatable)?))
}

fn gpus(n: i64) -> Option<(Quantity, Quantity)> {
    let q = Quantity::new(n, rk_api_meta::wellknown::Format::DecimalSI);
    Some((q.clone(), q))
}

fn with_plugin(plugin: &Arc<Plugin>) -> rk_kubelet::KubeletConfig {
    let mut c = config();
    c.checkpoints = Some(Arc::new(CheckpointDir::in_memory()));
    c.device_plugins = Some(DevicePluginsHandle(Arc::new(Host(plugin.clone()))));
    c
}

fn registration_config(dir: &std::path::Path) -> rk_kubelet::KubeletConfig {
    let mut c = config();
    let host = rk_device_plugin::DevicePluginConfig::new(dir);
    c.device_plugins = Some(DevicePluginsHandle(Arc::new(host)));
    c
}

#[tokio::test(start_paused = true)]
async fn foreign_kubelet_socket_disables_plugins_but_node_stays_ready() {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join(rk_device_plugin::api::KUBELET_SOCKET);
    let foreign = UnixListener::bind(&path).expect("foreign listener");
    foreign.set_nonblocking(true).expect("nonblocking");
    let sibling = dir.path().join("gpu.intel.com-i915.sock");
    let _sibling_srv = UnixListener::bind(&sibling).expect("foreign plugin socket");
    let sibling_ino = std::fs::symlink_metadata(&sibling).expect("sibling").ino();
    let ino = || path.metadata().expect("socket").ino();
    let original = ino();
    let mut cfg = registration_config(dir.path());
    cfg.device_plugins = Some(DevicePluginsHandle::serve_dir_with_cleanup(
        dir.path(),
        true,
    ));
    let h = Harness::start_with(cfg).await;
    assert_eq!(ino(), original);
    assert_eq!(
        std::fs::symlink_metadata(&sibling)
            .expect("sibling kept")
            .ino(),
        sibling_ino
    );
    drop(foreign.accept().expect("connect probe"));
    assert!(h.has_event("DevicePluginService", "live server"));
    h.create_pod(&pod("web", vec![container("app")]));
    wait_until(
        "ordinary pod and node ready",
        Duration::from_secs(30),
        || {
            h.kubelet.last_published_ready()
                && h.pod("web").is_some_and(|p| p.status.phase == "Running")
        },
    )
    .await;
    let _client = UnixStream::connect(&path).expect("still listening");
    drop(foreign.accept().expect("same listener accepts"));
    assert_eq!(ino(), original);

    // The other kubelet can go away briefly during a restart. Health
    // checks must not take over the registration path in that window.
    drop(foreign);
    tokio::time::sleep(h.config.node_status_update_frequency * 3).await;
    assert!(!h.has_event("DevicePluginService", "service started"));
    assert!(h.has_event("DevicePluginService", "disabled until kubelet restart"));
    assert!(h.kubelet.last_published_ready());
    h.kubelet.shutdown().await;
    assert_eq!(ino(), original);
}

#[tokio::test(start_paused = true)]
async fn stale_kubelet_socket_is_served_after_connection_refused() {
    use std::os::unix::net::{UnixListener, UnixStream};

    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join(rk_device_plugin::api::KUBELET_SOCKET);
    drop(UnixListener::bind(&path).expect("stale socket"));
    assert_eq!(
        UnixStream::connect(&path).expect_err("stale").kind(),
        std::io::ErrorKind::ConnectionRefused
    );
    let mut cfg = registration_config(dir.path());
    cfg.device_plugins = Some(DevicePluginsHandle::serve_dir_with_cleanup(
        dir.path(),
        true,
    ));
    let h = Harness::start_with(cfg).await;
    assert!(h.has_event("DevicePluginService", "service started"));
    drop(UnixStream::connect(&path).expect("new registration listener"));
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_failed_start_recreates_the_container_with_the_checkpointed_devices() {
    let plugin = Plugin::new(&["g0", "g1"]);
    let mut h = Harness::start_with(with_plugin(&plugin)).await;
    h.rt.fail_starts("app", 1);
    let uid = h.create_pod(&pod("gpu", vec![gpu_app()])).metadata.uid;
    wait_until("running", Duration::from_secs(60), || {
        h.pod("gpu").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    assert_eq!(plugin.allocs.load(Ordering::SeqCst), 1);
    assert_eq!(plugin.pre_starts.load(Ordering::SeqCst), 2);
    let created = h.ops_matching("create app#");
    assert_eq!(created.len(), 2, "{created:?}");
    let id = h.containers_named(&uid, "app").pop().expect("app").id;
    let cfg = h.rt.container_config(&id).expect("config");
    assert_eq!(
        cfg.devices,
        [DeviceMapping {
            host_path: "/dev/g0".to_owned(),
            container_path: "/dev/g0".to_owned(),
            permissions: "rw".to_owned(),
        }]
    );
    // Plugin envs first; the container's own value wins on a clash, and the
    // command sees the plugin's.
    let pos = |k: &str| cfg.env.iter().position(|(n, _)| n == k);
    assert!(pos("GPU") < pos("MODE"), "{:?}", cfg.env);
    let modes: Vec<&str> = cfg
        .env
        .iter()
        .filter(|(n, _)| n == "MODE")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(modes, ["pod"]);
    assert_eq!(cfg.argv, ["run", "g0"]);
    // A kubelet restart re-admits from the checkpoint: no new Allocate.
    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(plugin.allocs.load(Ordering::SeqCst), 1);
    assert_eq!(h.containers_named(&uid, "app").len(), 1);
}

#[tokio::test(start_paused = true)]
async fn devices_need_a_runtime_that_can_create_them() {
    let plugin = Plugin::new(&["g0"]);
    let h = Harness::start_with(with_plugin(&plugin)).await;
    assert!(running(&plugin));
    // Rolled back since the last health check: the create-time probe
    // refuses the container.
    h.rt.set_device_mappings(false);
    h.create_pod(&pod("gpu", vec![gpu_app()]));
    wait_until(
        "CreateContainerConfigError",
        Duration::from_secs(30),
        || {
            h.pod("gpu").is_some_and(|p| {
                waiting_reason(&p, "app").as_deref() == Some("CreateContainerConfigError")
            })
        },
    )
    .await;
    assert!(h.ops_matching("create app#").is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_pod_whose_devices_cannot_be_allocated_is_rejected() {
    let plugin = Plugin::new(&[]);
    let h = Harness::start_with(with_plugin(&plugin)).await;
    h.create_pod(&pod("gpu", vec![gpu_app()]));
    wait_until("Failed", Duration::from_secs(30), || {
        h.pod("gpu").is_some_and(|p| {
            p.status.phase == "Failed" && p.status.reason == "UnexpectedAdmissionError"
        })
    })
    .await;
    assert!(h.has_event(
        "UnexpectedAdmissionError",
        "requested number of devices unavailable for example.com/gpu"
    ));
    assert_eq!(plugin.allocs.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn the_plugin_service_follows_the_runtime() {
    let plugin = Plugin::new(&["g0", "g1"]);
    let h = Harness::build(with_plugin(&plugin));
    h.rt.set_device_mappings(false);
    h.kubelet.start().await.expect("start");
    assert_eq!(
        Arc::strong_count(&plugin),
        2,
        "started for an incapable runtime"
    );
    // The runtime restarted onto newer bytes: a health check starts it.
    h.rt.set_device_mappings(true);
    wait_until("service started", Duration::from_secs(60), || {
        running(&plugin)
    })
    .await;
    assert!(h.has_event("DevicePluginService", "service started"));
    // S4: the Node advertises the served devices.
    wait_until("node capacity", Duration::from_secs(60), || {
        node_gpus(&h) == gpus(2)
    })
    .await;
    let uid = h.create_pod(&pod("gpu", vec![gpu_app()])).metadata.uid;
    wait_until("running", Duration::from_secs(60), || {
        h.pod("gpu").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    // Rolled back: the service stops, new device pods are refused, the
    // running one keeps its devices.
    h.rt.set_device_mappings(false);
    wait_until("service stopped", Duration::from_secs(60), || {
        Arc::strong_count(&plugin) == 2
    })
    .await;
    assert!(h.has_event("DevicePluginService", "service stopped"));
    // ... and none once they cannot be used.
    wait_until("node capacity 0", Duration::from_secs(60), || {
        node_gpus(&h) == gpus(0)
    })
    .await;
    h.create_pod(&pod("gpu2", vec![gpu_app()]));
    wait_until("gpu2 rejected", Duration::from_secs(30), || {
        h.pod("gpu2").is_some_and(|p| {
            p.status.phase == "Failed" && p.status.reason == "UnexpectedAdmissionError"
        })
    })
    .await;
    assert_eq!(plugin.allocs.load(Ordering::SeqCst), 1);
    assert_eq!(
        h.pod("gpu").map(|p| p.status.phase).as_deref(),
        Some("Running")
    );
    assert_eq!(h.containers_named(&uid, "app").len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_node_that_turned_device_plugins_off_stops_advertising_them() {
    let plugin = Plugin::new(&["g0", "g1"]);
    let mut h = Harness::start_with(with_plugin(&plugin)).await;
    wait_until("node capacity", Duration::from_secs(60), || {
        node_gpus(&h) == gpus(2)
    })
    .await;
    // Restarted without --device-plugin-dir: the checkpointed names are
    // still reported, as zero.
    h.config.device_plugins = None;
    h.restart_kubelet().await;
    wait_until("node capacity 0", Duration::from_secs(60), || {
        node_gpus(&h) == gpus(0)
    })
    .await;
}

/// The health changes of device `g0` reach the status of the container `app`
/// holding it, in both directions and long before the periodic resync.
async fn assert_device_health_is_reported(h: &Harness, plugin: &Plugin) {
    let reported = |health: &str| {
        vec![v1::ResourceStatus {
            name: GPU.to_owned(),
            resources: vec![v1::ResourceHealth {
                resource_id: "g0".to_owned(),
                health: health.to_owned(),
                message: None,
            }],
        }]
    };
    let status = || {
        let pod = h.pod("gpu").expect("pod");
        let app = status_of(&pod, "app").expect("status");
        app.allocated_resources_status.clone()
    };
    assert_eq!(status(), reported("Healthy"));
    for (healthy, name) in [(false, "Unhealthy"), (true, "Healthy")] {
        plugin.set_healthy(healthy);
        wait_until(name, Duration::from_secs(5), || status() == reported(name)).await;
    }
}

/// Upstream e2e "will report a Healthy and then Unhealthy single device in
/// the pod status".
#[tokio::test(start_paused = true)]
async fn device_health_reaches_the_status_of_a_running_container() {
    let plugin = Plugin::new(&["g0"]);
    let h = Harness::start_with(with_plugin(&plugin)).await;
    h.create_pod(&pod("gpu", vec![gpu_app()]));
    wait_until("running", Duration::from_secs(60), || {
        h.pod("gpu").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    assert_device_health_is_reported(&h, &plugin).await;
}

/// Upstream e2e "will report a Device Status for the failed pod in the pod
/// status": the container never started.
#[tokio::test(start_paused = true)]
async fn device_health_reaches_the_status_of_a_container_without_an_image() {
    let plugin = Plugin::new(&["g0"]);
    let h = Harness::start_with(with_plugin(&plugin)).await;
    let mut app = gpu_app();
    "registry.local/missing:1.0".clone_into(&mut app.image);
    h.images.fail_pulls(&app.image, u32::MAX);
    h.create_pod(&pod("gpu", vec![app]));
    wait_until("ImagePullBackOff", Duration::from_secs(60), || {
        h.pod("gpu")
            .is_some_and(|p| waiting_reason(&p, "app").as_deref() == Some("ImagePullBackOff"))
    })
    .await;
    assert_device_health_is_reported(&h, &plugin).await;
}

/// RC15-01: isolate device admission from CPU and Pod slot pressure.
async fn stopped_job(pending_cleanup: bool) -> (Harness, Arc<Plugin>, String) {
    use rk_kubelet::fake::ContainerScript;
    let plugin = Plugin::new(&["g0"]);
    let h = Harness::start_with(with_plugin(&plugin)).await;
    h.rt.script(
        "app",
        ContainerScript::exits_after(Duration::from_secs(5), 0),
    );
    let mut job = pod("job", vec![gpu_app()]);
    "Never".clone_into(&mut job.spec.restart_policy);
    let uid = h.create_pod(&job).metadata.uid;
    h.vols.fail_teardowns_of(&uid, pending_cleanup);
    wait_until("job succeeded", Duration::from_secs(60), || {
        h.pod("job").is_some_and(|p| p.status.phase == "Succeeded")
    })
    .await;
    wait_until("job stopped", Duration::from_secs(60), || {
        if pending_cleanup {
            h.rt.sandbox_ready(&uid) == Some(false)
        } else {
            h.kubelet.allocation().allocated(&uid).is_none()
        }
    })
    .await;
    assert_eq!(plugin.allocs.load(Ordering::SeqCst), 1);
    assert_eq!(
        h.kubelet.allocation().allocated(&uid).is_some(),
        pending_cleanup
    );
    h.kubelet.shutdown().await;
    h.rt.fail_container_listing_of(&uid, pending_cleanup);
    (h, plugin, uid)
}

async fn replacement_after_restart(pending_cleanup: bool, timeout: bool, split: bool) {
    let (mut h, plugin, uid) = stopped_job(pending_cleanup).await;
    if split {
        // Older kubelets could crash between removing fit and device records.
        h.kubelet
            .allocation()
            .remove_pod(&uid)
            .expect("remove fit only");
    }
    let mut replacement = gpu_app();
    "replacement".clone_into(&mut replacement.name);
    let next_uid = h
        .create_pod(&pod("next", vec![replacement.clone()]))
        .metadata
        .uid;
    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    if pending_cleanup {
        assert!(h.kubelet.allocation().deferred_admissions() > 0);
        assert!(h.kubelet.allocation().allocated(&next_uid).is_none());
        assert!(h.containers_named(&next_uid, "replacement").is_empty());
        assert_eq!(plugin.allocs.load(Ordering::SeqCst), 1);
        assert_ne!(h.pod("next").expect("waiting").status.phase, "Failed");
    }
    if timeout {
        wait_until(
            "deferral expires",
            rk_kubelet::allocation::RECONCILE_GRACE,
            || {
                h.pod("next")
                    .is_some_and(|p| p.status.reason == "UnexpectedAdmissionError")
            },
        )
        .await;
        assert_eq!(plugin.allocs.load(Ordering::SeqCst), 1);
    }
    h.rt.fail_container_listing_of(&uid, false);
    if !timeout {
        wait_until("original replacement runs", Duration::from_secs(60), || {
            h.pod("next")
                .is_some_and(|p| p.metadata.uid == next_uid && p.status.phase == "Running")
        })
        .await;
        // Only stop confirmation matters. Volume cleanup can still be pending.
        assert_eq!(plugin.allocs.load(Ordering::SeqCst), 2);
        let c = h
            .containers_named(&next_uid, "replacement")
            .pop()
            .expect("replacement");
        assert_eq!(
            h.rt.container_config(&c.id).expect("config").devices.len(),
            1
        );
    }
    h.vols.fail_teardowns_of(&uid, false);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn rc15_replacement_pending() {
    replacement_after_restart(true, false, false).await;
}

#[tokio::test(start_paused = true)]
async fn rc15_replacement_clean_control() {
    replacement_after_restart(false, false, false).await;
}

#[tokio::test(start_paused = true)]
async fn rc15_unconfirmed_device_holder_has_bounded_grace() {
    replacement_after_restart(true, true, false).await;
}

/// RC15-02: interrupt the first registration checkpoint only. On reboot
/// the plugin service is enabled but the plugin has yet to re-register.
async fn registration_after_restart(fail: bool) {
    use rk_kubelet::devices::CHECKPOINT_FILE;
    let plugin = Plugin::new(&["g0", "g1"]);
    let cfg = with_plugin(&plugin);
    let store = cfg.checkpoints.clone().expect("checkpoints");
    let mut h = Harness::build(cfg);
    h.rt.set_device_mappings(false);
    h.kubelet.start().await.expect("start");
    store.set_fail_writes(fail);
    h.rt.set_device_mappings(true);
    wait_until("plugin up", Duration::from_secs(60), || running(&plugin)).await;
    tokio::time::sleep(h.config.node_status_update_frequency * 3).await;
    assert_eq!(node_gpus(&h), gpus(if fail { 0 } else { 2 }));
    h.kubelet.shutdown().await;
    store.set_fail_writes(false);
    let persisted = store.load(CHECKPOINT_FILE).expect("checkpoint").is_some();
    assert_eq!(persisted, !fail);
    let dir = tempfile::tempdir().expect("dir");
    h.config.device_plugins = Some(DevicePluginsHandle::serve_dir(dir.path()));
    h.restart_kubelet().await;
    tokio::time::sleep(h.config.node_status_update_frequency * 3).await;
    assert!(h.kubelet.last_published_ready());
    assert_eq!(node_gpus(&h), gpus(0));
    // The harness binds directly, even when scheduling would refuse.
    let uid = h.create_pod(&pod("missing", vec![gpu_app()])).metadata.uid;
    wait_until("rejected", Duration::from_secs(30), || {
        h.pod("missing").is_some_and(|p| {
            p.status.phase == "Failed" && p.status.reason == "UnexpectedAdmissionError"
        })
    })
    .await;
    assert!(h.containers_named(&uid, "app").is_empty());
    assert!(h.ops_matching("create app#").is_empty());
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn rc15_registration_failed_checkpoint() {
    registration_after_restart(true).await;
}

#[tokio::test(start_paused = true)]
async fn rc15_registration_persisted_control() {
    registration_after_restart(false).await;
}

#[tokio::test(start_paused = true)]
async fn rc16_device_only_checkpoint_defers_replacement() {
    replacement_after_restart(true, false, true).await;
}

#[tokio::test(start_paused = true)]
async fn rc16_concurrent_replacements_wait_for_confirmed_release() {
    let (mut h, plugin, uid) = stopped_job(true).await;
    plugin
        .healthy
        .lock()
        .expect("healthy")
        .push("g1".to_owned());
    let gate = Arc::new(tokio::sync::Notify::new());
    *plugin.pause_next.lock().expect("pause") = Some(gate.clone());
    let mut app = gpu_app();
    app.name = "replacement".to_owned();
    h.create_pod(&pod("first", vec![app.clone()]));
    h.restart_kubelet().await;
    wait_until("first Allocate in flight", Duration::from_secs(15), || {
        plugin.allocs.load(Ordering::SeqCst) == 2
    })
    .await;
    let second = h.create_pod(&pod("second", vec![app])).metadata.uid;
    tokio::time::sleep(Duration::from_secs(3)).await;
    gate.notify_one();
    tokio::time::sleep(Duration::from_secs(10)).await;
    let pending = h.pod("second").expect("second");
    assert_ne!(pending.status.phase, "Failed", "{}", pending.status.message);
    assert!(h.kubelet.allocation().allocated(&second).is_none());
    assert_eq!(plugin.allocs.load(Ordering::SeqCst), 2);
    h.rt.fail_container_listing_of(&uid, false);
    wait_until("both replacements run", Duration::from_secs(60), || {
        ["first", "second"]
            .iter()
            .all(|name| h.pod(name).is_some_and(|p| p.status.phase == "Running"))
    })
    .await;
    assert_eq!(plugin.allocs.load(Ordering::SeqCst), 3);
    let mappings = ["first", "second"].map(|name| {
        let id = h.pod(name).expect("running").metadata.uid;
        let c = h
            .containers_named(&id, "replacement")
            .pop()
            .expect("started");
        h.rt.container_config(&c.id).expect("config").devices
    });
    let [first, next] = mappings;
    assert_eq!((first.len(), next.len()), (1, 1));
    assert_ne!(first, next);
    h.vols.fail_teardowns_of(&uid, false);
    h.kubelet.shutdown().await;
}

async fn stale_positive_after_restart(corrupt: bool) {
    let plugin = Plugin::new(&["g0", "g1"]);
    let mut h = Harness::start_with(with_plugin(&plugin)).await;
    wait_until("advertised", Duration::from_secs(60), || {
        node_gpus(&h) == gpus(2)
    })
    .await;
    h.kubelet.shutdown().await;
    if corrupt {
        h.config
            .checkpoints
            .as_ref()
            .expect("store")
            .store(rk_kubelet::devices::CHECKPOINT_FILE, b"v9\n")
            .expect("damage checkpoint");
    } else {
        // Pre-fix Node with a positive device count and no local registration.
        h.config.checkpoints = Some(Arc::new(CheckpointDir::in_memory()));
    }
    let dir = tempfile::tempdir().expect("dir");
    h.config.device_plugins = Some(DevicePluginsHandle::serve_dir(dir.path()));
    h.restart_kubelet().await;
    let uid = h.create_pod(&pod("bound", vec![gpu_app()])).metadata.uid;
    tokio::time::sleep(h.config.node_status_update_frequency * 3).await;
    assert!(
        h.containers_named(&uid, "app").is_empty(),
        "created a container without its requested device"
    );
    assert_eq!(node_gpus(&h), gpus(0));
    assert!(
        h.pod("bound")
            .is_some_and(|p| p.status.reason == "UnexpectedAdmissionError")
    );
    h.kubelet.shutdown().await;
    h.config.device_plugins = Some(DevicePluginsHandle(Arc::new(Host(plugin.clone()))));
    h.restart_kubelet().await;
    wait_until("capacity recovered", Duration::from_secs(60), || {
        node_gpus(&h) == gpus(2)
    })
    .await;
    h.create_pod(&pod("after", vec![gpu_app()]));
    wait_until("allocated", Duration::from_secs(60), || {
        h.pod("after").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    assert_eq!(plugin.allocs.load(Ordering::SeqCst), 1);
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn rc16_corrupt_checkpoint_never_admits_using_stale_capacity() {
    stale_positive_after_restart(true).await;
}

#[tokio::test(start_paused = true)]
async fn rc16_legacy_missing_registration_never_admits_using_stale_capacity() {
    stale_positive_after_restart(false).await;
}

struct UdsGpuPlugin {
    allocs: Arc<AtomicUsize>,
    /// Health listed for every device; a change sends a new list.
    health: tokio::sync::watch::Receiver<&'static str>,
}

impl rk_csi_node::server::GrpcHandler for UdsGpuPlugin {
    fn call(
        &self,
        method: &str,
        req: bytes::Bytes,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, rk_csi_node::Status>> + Send {
        use rk_csi_node::proto::Message as _;
        use rk_device_plugin::api::{
            ALLOCATE, AllocateRequest, AllocateResponse, DevicePluginOptions,
            GET_DEVICE_PLUGIN_OPTIONS,
        };

        let calls = (method == ALLOCATE)
            .then(|| rk_csi_node::server::decode_request::<AllocateRequest>(&req));
        let is_opts = method == GET_DEVICE_PLUGIN_OPTIONS;
        if calls.as_ref().is_some_and(Result::is_ok) {
            self.allocs.fetch_add(1, Ordering::SeqCst);
        }
        async move {
            if is_opts {
                return Ok(DevicePluginOptions::default().encode_to_vec());
            }
            let Some(parsed) = calls else {
                return Err(rk_csi_node::Status::new(
                    rk_csi_node::Code::Unimplemented,
                    "unknown",
                ));
            };
            let container_responses = parsed?
                .container_requests
                .into_iter()
                .map(|cr| ContainerAllocateResponse {
                    devices: cr
                        .devices_ids
                        .into_iter()
                        .map(|id| DeviceSpec {
                            container_path: format!("/dev/{id}"),
                            host_path: format!("/dev/{id}"),
                            permissions: "rw".to_owned(),
                        })
                        .collect(),
                    ..ContainerAllocateResponse::default()
                })
                .collect();
            Ok(AllocateResponse {
                container_responses,
            }
            .encode_to_vec())
        }
    }

    fn is_streaming(&self, method: &str) -> bool {
        method == rk_device_plugin::api::LIST_AND_WATCH
    }

    fn call_streaming(
        &self,
        _method: &str,
        _req: bytes::Bytes,
    ) -> impl std::future::Future<
        Output = Result<rk_csi_node::server::MessageStream, rk_csi_node::Status>,
    > + Send {
        use rk_csi_node::proto::Message as _;
        use rk_device_plugin::api::{Device, ListAndWatchResponse};

        let mut health = self.health.clone();
        async move {
            let (tx, rx) = tokio::sync::mpsc::channel(2);
            let list = |health: &str| ListAndWatchResponse {
                devices: ["g0", "g1"]
                    .into_iter()
                    .map(|id| Device {
                        id: id.into(),
                        health: health.into(),
                        topology: None,
                    })
                    .collect(),
            };
            let first = list(*health.borrow_and_update()).encode_to_vec();
            let _sent = tx.send(Ok(first)).await;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        () = tx.closed() => return,
                        Ok(()) = health.changed() => {
                            let next = list(*health.borrow_and_update()).encode_to_vec();
                            let _sent = tx.send(Ok(next)).await;
                        }
                    }
                }
            });
            Ok(rx)
        }
    }
}

fn spawn_uds_gpu_plugin(
    dp_dir: std::path::PathBuf,
    allocs: Arc<AtomicUsize>,
    registrations: Arc<AtomicUsize>,
    health: tokio::sync::watch::Receiver<&'static str>,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    use rk_csi_node::grpc::UdsChannel;
    use rk_device_plugin::api::{Empty, KUBELET_SOCKET, REGISTER, RegisterRequest, VERSION};

    const ENDPOINT: &str = "example.com-gpu.sock";
    let plugin_sock = dp_dir.join(ENDPOINT);
    tokio::spawn(async move {
        let mut first_boot = true;
        while !*stop_rx.borrow_and_update() {
            let srv = rk_csi_node::server::serve_uds(
                &plugin_sock,
                Arc::new(UdsGpuPlugin {
                    allocs: Arc::clone(&allocs),
                    health: health.clone(),
                }),
            )
            .expect("serve plugin");
            if first_boot {
                while !dp_dir.join(KUBELET_SOCKET).exists() && !*stop_rx.borrow_and_update() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                first_boot = false;
            }
            if *stop_rx.borrow_and_update() {
                break;
            }
            let req = RegisterRequest {
                version: VERSION.into(),
                endpoint: ENDPOINT.into(),
                resource_name: GPU.into(),
                options: None,
            };
            UdsChannel::new(dp_dir.join(KUBELET_SOCKET))
                .unary::<_, Empty>(REGISTER, &req, Duration::from_secs(5))
                .await
                .expect("register with kubelet");
            registrations.fetch_add(1, Ordering::SeqCst);
            // Watch only our own plugin socket (never kubelet.sock).
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow_and_update() {
                            return;
                        }
                    }
                    () = tokio::time::sleep(Duration::from_millis(10)) => {
                        if std::fs::symlink_metadata(&plugin_sock).is_err() {
                            break;
                        }
                    }
                }
            }
            srv.shutdown(Duration::from_secs(1)).await;
        }
    })
}

/// Real UDS `DevicePluginManager` across a kubelet-only restart with an
/// Intel-style plugin that watches only its own socket for removal (never
/// `kubelet.sock`): capacity/allocatable recover without restarting the plugin,
/// the running consumer keeps its container and checkpointed device with no
/// second `Allocate`, and a subsequent pod gets the other device.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_recovers_intel_style_plugin_and_preserves_allocation() {
    let dir = tempfile::tempdir().expect("dir");
    let dp_dir = dir.path().to_path_buf();
    let mut cfg = registration_config(&dp_dir);
    cfg.device_plugins = Some(DevicePluginsHandle::serve_dir_with_cleanup(&dp_dir, true));
    cfg.checkpoints = Some(Arc::new(CheckpointDir::in_memory()));
    cfg.node_status_update_frequency = Duration::from_millis(50);
    let mut h = Harness::start_with(cfg).await;

    let allocs = Arc::new(AtomicUsize::new(0));
    let registrations = Arc::new(AtomicUsize::new(0));
    let (_health, health_rx) = tokio::sync::watch::channel(rk_device_plugin::api::HEALTHY);
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let plugin_task = spawn_uds_gpu_plugin(
        dp_dir,
        Arc::clone(&allocs),
        Arc::clone(&registrations),
        health_rx,
        stop_rx,
    );

    wait_until("initial 2 GPUs advertised", Duration::from_secs(10), || {
        node_gpus(&h) == gpus(2)
    })
    .await;

    let first_uid = h.create_pod(&pod("first", vec![gpu_app()])).metadata.uid;
    wait_until("first running", Duration::from_secs(10), || {
        h.pod("first").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let first_cid = h
        .containers_named(&first_uid, "app")
        .pop()
        .expect("first container")
        .id;
    let first_dev = h.rt.container_config(&first_cid).expect("cfg").devices;
    assert_eq!(first_dev.len(), 1);
    assert_eq!(allocs.load(Ordering::SeqCst), 1);

    h.restart_kubelet().await;
    wait_until(
        "plugin re-registered after kubelet restart",
        Duration::from_secs(10),
        || registrations.load(Ordering::SeqCst) == 2 && node_gpus(&h) == gpus(2),
    )
    .await;

    let first_after = h.containers_named(&first_uid, "app");
    assert_eq!(first_after.len(), 1);
    assert_eq!(first_after.first().expect("one").id, first_cid);
    assert_eq!(allocs.load(Ordering::SeqCst), 1);

    let second_uid = h.create_pod(&pod("second", vec![gpu_app()])).metadata.uid;
    wait_until("second running", Duration::from_secs(10), || {
        h.pod("second").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let second_cid = h
        .containers_named(&second_uid, "app")
        .pop()
        .expect("second container")
        .id;
    let second_dev = h.rt.container_config(&second_cid).expect("cfg").devices;
    assert_eq!(second_dev.len(), 1);
    assert_eq!(allocs.load(Ordering::SeqCst), 2);
    assert_ne!(
        first_dev, second_dev,
        "preserved device allocation was double-allocated after restart"
    );

    stop_tx.send_replace(true);
    plugin_task.await.expect("plugin task");
    h.kubelet.shutdown().await;
}

/// Upstream e2e_node "Device Plugin Failures Pod Status": over the real
/// registration socket, a running pod and one stuck in `ImagePullBackOff`
/// report their devices `Healthy`, then `Unhealthy` once the plugin says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plugin_device_health_reaches_the_container_status() {
    use rk_device_plugin::api::{HEALTHY, UNHEALTHY};

    let dir = tempfile::tempdir().expect("dir");
    let mut cfg = registration_config(dir.path());
    cfg.checkpoints = Some(Arc::new(CheckpointDir::in_memory()));
    cfg.node_status_update_frequency = Duration::from_millis(50);
    let h = Harness::start_with(cfg).await;
    let (health, health_rx) = tokio::sync::watch::channel(HEALTHY);
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let plugin_task = spawn_uds_gpu_plugin(
        dir.path().to_path_buf(),
        Arc::default(),
        Arc::default(),
        health_rx,
        stop_rx,
    );
    let limit = Duration::from_secs(10);
    wait_until("2 GPUs advertised", limit, || node_gpus(&h) == gpus(2)).await;

    let mut stuck = gpu_app();
    stuck.image = "registry.local/missing:1.0".to_owned();
    h.images.fail_pulls(&stuck.image, u32::MAX);
    h.create_pod(&pod("first", vec![gpu_app()]));
    wait_until("first running", limit, || {
        h.pod("first").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    h.create_pod(&pod("stuck", vec![stuck]));
    wait_until("image pull back-off", limit, || {
        h.pod("stuck")
            .is_some_and(|p| waiting_reason(&p, "app").as_deref() == Some("ImagePullBackOff"))
    })
    .await;

    let reports = |name: &str, id: &str, health: &str| {
        let pod = h.pod(name).expect("pod");
        let app = status_of(&pod, "app").expect("status");
        app.allocated_resources_status
            == [v1::ResourceStatus {
                name: GPU.to_owned(),
                resources: vec![v1::ResourceHealth {
                    resource_id: id.to_owned(),
                    health: health.to_owned(),
                    message: None,
                }],
            }]
    };
    assert!(reports("first", "g0", HEALTHY));
    assert!(reports("stuck", "g1", HEALTHY));
    for state in [UNHEALTHY, HEALTHY] {
        health.send_replace(state);
        wait_until(state, limit, || {
            reports("first", "g0", state) && reports("stuck", "g1", state)
        })
        .await;
    }

    stop_tx.send_replace(true);
    plugin_task.await.expect("plugin task");
    h.kubelet.shutdown().await;
}
