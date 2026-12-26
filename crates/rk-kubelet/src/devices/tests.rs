#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use rk_api_meta::Quantity;
use rk_device_plugin::api::DeviceSpec;

use super::*;

pub(super) const GPU: &str = "example.com/gpu";

#[derive(Default)]
pub(super) struct Fake {
    pub(super) resources: Mutex<BTreeMap<String, PluginResource>>,
    pub(super) preferred: Mutex<Vec<String>>,
    pub(super) allocs: AtomicUsize,
    pub(super) pre_starts: AtomicUsize,
    pub(super) fail_allocate: AtomicBool,
    /// Extra fields of every response.
    pub(super) shape: Mutex<ContainerAllocateResponse>,
    pub(super) lists: tokio::sync::watch::Sender<u64>,
}

impl Fake {
    pub(super) fn with(ids: &[&str]) -> Arc<Self> {
        let f = Self::default();
        f.resources.lock().unwrap().insert(
            GPU.to_owned(),
            PluginResource {
                healthy: ids.iter().map(|s| (*s).to_owned()).collect(),
                unhealthy: Vec::new(),
                capacity: ids.len(),
                usable: true,
                preferred_allocation: false,
                pre_start_required: false,
            },
        );
        Arc::new(f)
    }

    pub(super) fn edit(&self, f: impl FnOnce(&mut PluginResource)) {
        f(self.resources.lock().unwrap().get_mut(GPU).unwrap());
        self.lists.send_modify(|v| *v += 1);
    }

    /// The plugin lists these devices.
    pub(super) fn list(&self, healthy: &[&str], unhealthy: &[&str]) {
        let own = |ids: &[&str]| ids.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        self.edit(|r| {
            r.healthy = own(healthy);
            r.unhealthy = own(unhealthy);
            r.capacity = healthy.len() + unhealthy.len();
        });
    }
}

impl DevicePlugins for Fake {
    fn resource(&self, name: &str) -> Option<PluginResource> {
        self.resources.lock().unwrap().get(name).cloned()
    }

    fn preferred<'a>(
        &'a self,
        _resource: &'a str,
        _req: ContainerPreferredAllocationRequest,
    ) -> DeviceCall<'a, Vec<String>> {
        let ids = self.preferred.lock().unwrap().clone();
        Box::pin(async move { Ok(ids) })
    }

    fn allocate<'a>(
        &'a self,
        _resource: &'a str,
        ids: Vec<String>,
    ) -> DeviceCall<'a, ContainerAllocateResponse> {
        self.allocs.fetch_add(1, Ordering::SeqCst);
        let fail = self.fail_allocate.load(Ordering::SeqCst);
        let mut resp = self.shape.lock().unwrap().clone();
        for id in &ids {
            resp.devices.push(DeviceSpec {
                container_path: format!("/dev/{id}"),
                host_path: format!("/dev/{id}"),
                permissions: "rw".to_owned(),
            });
        }
        Box::pin(async move {
            if fail {
                return Err("plugin said no".to_owned());
            }
            Ok(resp)
        })
    }

    fn pre_start<'a>(&'a self, _resource: &'a str, _ids: Vec<String>) -> DeviceCall<'a, ()> {
        self.pre_starts.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }

    fn resource_names(&self) -> Vec<String> {
        self.resources.lock().unwrap().keys().cloned().collect()
    }

    fn changes(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        Some(self.lists.subscribe())
    }
}

pub(super) fn ctr(name: &str, gpus: &str) -> v1::Container {
    let mut c = v1::Container {
        name: name.to_owned(),
        ..v1::Container::default()
    };
    let mut limits = BTreeMap::new();
    limits.insert(GPU.to_owned(), Quantity::parse(gpus).unwrap());
    c.resources.limits = Some(limits);
    c
}

pub(super) fn pod(uid: &str, init: Vec<v1::Container>, main: Vec<v1::Container>) -> v1::Pod {
    let mut p = v1::Pod::default();
    p.metadata.uid = uid.to_owned();
    p.spec.init_containers = init;
    p.spec.containers = Some(main);
    p
}

pub(super) fn mgr(plugins: &Arc<Fake>, store: &Arc<CheckpointDir>) -> DeviceManager {
    let plugins: Arc<dyn DevicePlugins> = plugins.clone();
    DeviceManager::new(plugins, Arc::clone(store), Vec::new())
}

fn ids(m: &DeviceManager, uid: &str, c: &str) -> Vec<String> {
    m.lock().pods[uid][c][GPU].ids.clone()
}

fn rejection(r: std::result::Result<(), DeviceAdmitError>) -> String {
    match r {
        Err(DeviceAdmitError::Rejected(reason, msg)) => {
            assert_eq!(reason, REASON_UNEXPECTED_ADMISSION);
            msg
        }
        other => panic!("expected a rejection, got {other:?}"),
    }
}

#[tokio::test]
async fn admission_allocates_free_healthy_devices_and_checkpoints_them() {
    let f = Fake::with(&["g0", "g1", "g2"]);
    f.edit(|r| r.healthy.retain(|id| id != "g0"));
    let store = Arc::new(CheckpointDir::in_memory());
    let m = mgr(&f, &store);
    m.allocate_pod(&pod("a", vec![], vec![ctr("c", "1")]))
        .await
        .unwrap();
    m.allocate_pod(&pod("b", vec![], vec![ctr("c", "1")]))
        .await
        .unwrap();
    assert_eq!(ids(&m, "a", "c"), ["g1"]);
    assert_eq!(ids(&m, "b", "c"), ["g2"]);
    assert_eq!(f.allocs.load(Ordering::SeqCst), 2);
    assert_eq!(m.in_use(GPU), 2);
    let msg = rejection(m.allocate_pod(&pod("x", vec![], vec![ctr("c", "1")])).await);
    assert_eq!(
        msg,
        "Allocate failed due to requested number of devices unavailable for example.com/gpu. \
         Requested: 1, Available: 0, which is unexpected"
    );
    // Durable before admission returned: a new manager over the same store
    // sees both allocations.
    let again = mgr(&f, &store);
    assert_eq!(ids(&again, "a", "c"), ["g1"]);
    assert_eq!(ids(&again, "b", "c"), ["g2"]);
    // A terminated pod's devices are free for others.
    m.deactivate("a");
    m.allocate_pod(&pod("x", vec![], vec![ctr("c", "1")]))
        .await
        .unwrap();
    assert_eq!(ids(&m, "x", "c"), ["g1"]);
}

#[tokio::test]
async fn preferred_allocation_and_init_container_reuse_follow_upstream() {
    let f = Fake::with(&["g0", "g1", "g2", "g3"]);
    f.edit(|r| r.preferred_allocation = true);
    *f.preferred.lock().unwrap() = vec!["g3".to_owned(), "nope".to_owned(), "g1".to_owned()];
    let m = mgr(&f, &Arc::new(CheckpointDir::in_memory()));
    m.allocate_pod(&pod("p", vec![], vec![ctr("c", "2")]))
        .await
        .unwrap();
    assert_eq!(ids(&m, "p", "c"), ["g3", "g1"]);
    // A finished init container's device is reused by the next container;
    // a sidecar keeps what it takes (upstream `devicesToReuse`).
    let mut sidecar = ctr("side", "1");
    sidecar.restart_policy = Some("Always".to_owned());
    *f.preferred.lock().unwrap() = Vec::new();
    let p = pod("q", vec![ctr("init", "1"), sidecar], vec![ctr("app", "1")]);
    m.allocate_pod(&p).await.unwrap();
    assert_eq!(ids(&m, "q", "init"), ["g0"]);
    assert_eq!(ids(&m, "q", "side"), ["g0"]);
    assert_eq!(ids(&m, "q", "app"), ["g2"]);
    // One device serves an init container and then the app container.
    let one = Fake::with(&["g0"]);
    let m = mgr(&one, &Arc::new(CheckpointDir::in_memory()));
    let p = pod("r", vec![ctr("init", "1")], vec![ctr("app", "1")]);
    m.allocate_pod(&p).await.unwrap();
    assert_eq!(ids(&m, "r", "init"), ["g0"]);
    assert_eq!(ids(&m, "r", "app"), ["g0"]);
    assert_eq!(one.allocs.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn re_admission_never_allocates_again() {
    let f = Fake::with(&["g0", "g1"]);
    f.edit(|r| r.pre_start_required = true);
    let store = Arc::new(CheckpointDir::in_memory());
    let p = pod("p", vec![], vec![ctr("c", "1")]);
    mgr(&f, &store).allocate_pod(&p).await.unwrap();
    // Kubelet restart: the pod is re-admitted from the checkpoint.
    let m = mgr(&f, &store);
    m.allocate_pod(&p).await.unwrap();
    assert_eq!(f.allocs.load(Ordering::SeqCst), 1);
    // A changed request is refused, as upstream.
    let msg = rejection(m.allocate_pod(&pod("p", vec![], vec![ctr("c", "2")])).await);
    assert!(
        msg.contains("changed request for resource example.com/gpu from 1 to 2"),
        "{msg}"
    );
}

#[tokio::test]
async fn failures_reject_or_retry_without_recording_anything() {
    let f = Fake::with(&["g0"]);
    let store = Arc::new(CheckpointDir::in_memory());
    let m = mgr(&f, &store);
    let mut userns = pod("u", vec![], vec![ctr("c", "1")]);
    userns.spec.host_users = Some(false);
    let msg = rejection(m.allocate_pod(&userns).await);
    assert!(
        msg.contains("not supported in a pod with hostUsers: false"),
        "{msg}"
    );
    f.fail_allocate.store(true, Ordering::SeqCst);
    let msg = rejection(m.allocate_pod(&pod("a", vec![], vec![ctr("c", "1")])).await);
    assert_eq!(
        msg,
        "Allocate failed due to plugin said no, which is unexpected"
    );
    f.fail_allocate.store(false, Ordering::SeqCst);
    store.set_fail_writes(true);
    let r = m.allocate_pod(&pod("a", vec![], vec![ctr("c", "1")])).await;
    assert!(matches!(r, Err(DeviceAdmitError::Persist(_))), "{r:?}");
    assert_eq!(m.in_use(GPU), 0);
    store.set_fail_writes(false);
    m.allocate_pod(&pod("a", vec![], vec![ctr("c", "1")]))
        .await
        .unwrap();
    assert_eq!(ids(&m, "a", "c"), ["g0"]);
    // A pod without device requests never needs the plugins.
    m.allocate_pod(&pod("plain", vec![], vec![v1::Container::default()]))
        .await
        .unwrap();
}

#[tokio::test]
async fn an_unreadable_checkpoint_closes_device_admission_until_old_pods_are_gone() {
    let f = Fake::with(&["g0", "g1"]);
    let store = Arc::new(CheckpointDir::in_memory());
    store.store(CHECKPOINT_FILE, b"v9\n").unwrap();
    let plugins: Arc<dyn DevicePlugins> = f.clone();
    let m = DeviceManager::new(
        plugins,
        Arc::clone(&store),
        ["old".to_owned(), "plain".to_owned()],
    );
    assert!(m.load_error().unwrap().contains("unknown version"));
    assert!(m.is_closed());
    let msg = rejection(
        m.allocate_pod(&pod("new", vec![], vec![ctr("c", "1")]))
            .await,
    );
    assert!(msg.contains("device allocations are unknown"), "{msg}");
    // The old device pod is re-admitted without an allocation.
    let old = pod("old", vec![], vec![ctr("c", "1")]);
    m.allocate_pod(&old).await.unwrap();
    // A re-admitted pod without extended resources holds no devices.
    m.allocate_pod(&pod("plain", vec![], vec![v1::Container::default()]))
        .await
        .unwrap();
    assert!(m.is_closed());
    m.remove_pod("old").unwrap();
    assert!(!m.is_closed());
    m.allocate_pod(&pod("new", vec![], vec![ctr("c", "1")]))
        .await
        .unwrap();
    assert_eq!(f.allocs.load(Ordering::SeqCst), 1);
    assert!(mgr(&f, &store).load_error().is_none());
    // A torn file is corrupt too.
    store.store(CHECKPOINT_FILE, b"v1\nA\tzz\n").unwrap();
    assert!(mgr(&f, &store).load_error().is_some());
}

#[tokio::test]
async fn a_registered_resource_without_its_plugin_has_no_devices() {
    let f = Fake::with(&["g0"]);
    let store = Arc::new(CheckpointDir::in_memory());
    mgr(&f, &store).sync_registered().unwrap();
    // Kubelet restart before the plugin re-registers: a new pod asking for
    // the resource is refused, never admitted without devices.
    f.resources.lock().unwrap().clear();
    let m = mgr(&f, &store);
    let msg = rejection(m.allocate_pod(&pod("p", vec![], vec![ctr("c", "1")])).await);
    assert_eq!(
        msg,
        "Allocate failed due to requested number of devices unavailable for example.com/gpu. \
         Requested: 1, Available: 0, which is unexpected"
    );
    // A resource no plugin ever registered is not a device resource.
    let mut other = ctr("c", "1");
    other.resources.limits = Some(BTreeMap::from([(
        "example.com/other".to_owned(),
        Quantity::parse("1").unwrap(),
    )]));
    m.allocate_pod(&pod("q", vec![], vec![other]))
        .await
        .unwrap();
    // Never written while the checkpoint is unreadable.
    store.store(CHECKPOINT_FILE, b"v9\n").unwrap();
    let plugins: Arc<dyn DevicePlugins> = Fake::with(&["g0"]);
    let closed = DeviceManager::new(plugins, Arc::clone(&store), ["old".to_owned()]);
    closed.sync_registered().unwrap();
    assert_eq!(closed.node_resources(), [(GPU.to_owned(), 0, 0)]);
    assert_eq!(store.load(CHECKPOINT_FILE).unwrap().unwrap(), b"v9\n");
}

#[test]
fn node_resources_report_served_and_formerly_served_devices() {
    let f = Fake::with(&["g0", "g1", "g2"]);
    // One device went unhealthy: still capacity, not allocatable.
    f.edit(|r| r.healthy.retain(|id| id != "g1"));
    let store = Arc::new(CheckpointDir::in_memory());
    let m = mgr(&f, &store);
    assert_eq!(m.node_resources(), [(GPU.to_owned(), 3, 2)]);
    // A disconnected plugin (within its grace): nothing allocatable.
    f.edit(|r| r.usable = false);
    assert_eq!(m.node_resources(), [(GPU.to_owned(), 3, 0)]);
    // Gone (or the service stopped): zero, once it was registered.
    m.sync_registered().unwrap();
    f.resources.lock().unwrap().clear();
    assert_eq!(m.node_resources(), [(GPU.to_owned(), 0, 0)]);
    // Across a restart too (the names are checkpointed).
    assert_eq!(mgr(&f, &store).node_resources(), [(GPU.to_owned(), 0, 0)]);
    // And with device plugins turned off.
    assert_eq!(
        DeviceManager::former_node_resources(&store),
        [(GPU.to_owned(), 0, 0)]
    );
    let empty = CheckpointDir::in_memory();
    assert!(DeviceManager::former_node_resources(&empty).is_empty());
    empty.store(CHECKPOINT_FILE, b"v9\n").unwrap();
    assert!(DeviceManager::former_node_resources(&empty).is_empty());
}

#[test]
fn node_resources_distinguish_absent_unhealthy_recovery_and_stopped_retention() {
    // 1. Never registered (e.g. GetDevicePluginOptions failed): absent, not (0, 0).
    let empty_plugins = Arc::new(Fake::default());
    let store = Arc::new(CheckpointDir::in_memory());
    let m = mgr(&empty_plugins, &store);
    assert!(m.node_resources().is_empty());

    // 2. Single healthy device -> (1, 1); unhealthy -> (1, 0); healthy again -> (1, 1).
    let f = Fake::with(&["d0"]);
    let m = mgr(&f, &store);
    assert_eq!(m.node_resources(), [(GPU.to_owned(), 1, 1)]);
    f.edit(|r| r.healthy.clear());
    assert_eq!(m.node_resources(), [(GPU.to_owned(), 1, 0)]);
    f.edit(|r| r.healthy = vec!["d0".to_owned()]);
    assert_eq!(m.node_resources(), [(GPU.to_owned(), 1, 1)]);

    // 3. Plugin stopped: allocatable=0 while capacity stays 1 during grace,
    //    then retained (0, 0) once removed from the live registry.
    f.edit(|r| r.usable = false);
    assert_eq!(m.node_resources(), [(GPU.to_owned(), 1, 0)]);
    f.resources.lock().unwrap().clear();
    assert_eq!(m.node_resources(), [(GPU.to_owned(), 0, 0)]);
}

#[test]
fn checkpoint_records_round_trip_any_bytes() {
    let mut pods: BTreeMap<String, PodDevices> = BTreeMap::new();
    pods.entry("u\t1".to_owned())
        .or_default()
        .entry("c".to_owned())
        .or_default()
        .insert(
            GPU.to_owned(),
            Entry {
                ids: vec!["a,b".to_owned(), "c\nd".to_owned()],
                resp: vec![0, 1, 255],
            },
        );
    let registered = BTreeSet::from([GPU.to_owned()]);
    let text = encode(&pods, &registered);
    assert!(text.starts_with("v1\nR\t"));
    let saved = decode(text.as_bytes()).unwrap();
    assert_eq!(saved.pods, pods);
    assert_eq!(saved.registered, registered);
    assert!(decode(b"v1\nB\t\t\t\t\t\n").is_err());
    assert!(decode(b"").is_err());
}

#[test]
fn a_late_registration_needs_a_durable_name_before_publication() {
    let f = Fake::with(&["g0"]);
    let store = Arc::new(CheckpointDir::in_memory());
    let m = mgr(&f, &store);
    m.sync_registered().unwrap();
    // Registration between the health check and Node status calculation.
    let late = "vendor.example/late";
    let resource = f.resource(GPU).unwrap();
    f.resources
        .lock()
        .unwrap()
        .insert(late.to_owned(), resource);
    store.set_fail_writes(true);
    assert_eq!(
        m.node_resources(),
        [(GPU.to_owned(), 1, 1), (late.to_owned(), 0, 0)]
    );
    assert!(!mgr(&f, &store).lock().registered.contains(late));
    store.set_fail_writes(false);
    assert_eq!(
        m.node_resources(),
        [(GPU.to_owned(), 1, 1), (late.to_owned(), 1, 1)]
    );
    f.resources.lock().unwrap().clear();
    assert_eq!(
        mgr(&f, &store).node_resources(),
        [(GPU.to_owned(), 0, 0), (late.to_owned(), 0, 0)]
    );
}

#[tokio::test]
async fn restored_device_deferral_requires_enough_healthy_reclaimable_ids() {
    let f = Fake::with(&["g0", "g1"]);
    let store = Arc::new(CheckpointDir::in_memory());
    let m = mgr(&f, &store);
    for uid in ["active", "done"] {
        m.allocate_pod(&pod(uid, vec![], vec![ctr("a", "1")]))
            .await
            .unwrap();
    }
    let restored = mgr(&f, &store);
    restored
        .allocate_pod(&pod("active", vec![], vec![ctr("a", "1")]))
        .await
        .unwrap();
    let replacement = pod("new", vec![ctr("init", "1")], vec![ctr("a", "1")]);
    assert!(restored.waiting_for_devices(&replacement));
    assert!(
        !restored.waiting_for_devices(&pod("new", vec![], vec![ctr("a", "1"), ctr("b", "1")]),)
    );
    f.edit(|r| r.healthy.retain(|id| id == "g0"));
    assert!(!restored.waiting_for_devices(&replacement));
    f.edit(|r| r.healthy.push("g1".to_owned()));
    restored
        .allocate_pod(&pod("done", vec![], vec![ctr("a", "1")]))
        .await
        .unwrap();
    assert!(!restored.waiting_for_devices(&replacement));
    assert_eq!(f.allocs.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn restart_between_fit_and_device_checkpoints_preserves_the_fit() {
    use crate::allocation::{AdmitError, AllocationManager};
    use crate::api::Typed;
    let f = Fake::with(&["g0"]);
    let store = Arc::new(CheckpointDir::in_memory());
    let res = crate::KubeletConfig::new("node").resources;
    let owner = Arc::new(Typed(pod("old", vec![], vec![ctr("a", "1")])));
    let new = Arc::new(Typed(pod("new", vec![], vec![ctr("a", "1")])));
    let before = AllocationManager::new(&res, store.clone()).unwrap();
    before.add_pod(&owner).unwrap();
    let devices = mgr(&f, &store);
    devices.allocate_pod(&owner).await.unwrap();
    devices.deactivate("old");
    before.deactivate("old");
    before.add_pod(&new).unwrap();
    // Restart before allocating the replacement's device.
    let after = AllocationManager::new(&res, store.clone()).unwrap();
    let restored = mgr(&f, &store);
    assert!(matches!(
        after.add_pod_with_devices(&new, Some(&restored)),
        Err(AdmitError::Deferred(_))
    ));
    assert!(after.allocated("new").is_some());
    restored.deactivate("old");
    after.deactivate("old");
    after.add_pod_with_devices(&new, Some(&restored)).unwrap();
    restored.allocate_pod(&new).await.unwrap();
    assert_eq!(ids(&restored, "new", "a"), ["g0"]);
}

#[tokio::test]
async fn unreadable_checkpoint_cannot_turn_missing_devices_into_empty_options() {
    let f = Fake::default();
    let store = Arc::new(CheckpointDir::in_memory());
    store.store(CHECKPOINT_FILE, b"v9\n").unwrap();
    let m = DeviceManager::new(Arc::new(f), store, ["old".to_owned()]);
    let old = pod("old", vec![], vec![ctr("c", "1")]);
    m.allocate_pod(&old).await.unwrap();
    assert!(m.run_options(&old, &ctr("c", "1")).await.is_err());
    let next = pod("new", vec![], vec![ctr("c", "1")]);
    assert!(rejection(m.allocate_pod(&next).await).contains("unknown"));
}

#[tokio::test]
async fn rc16_failed_device_release_must_be_retried_durably() {
    let f = Fake::with(&["g0"]);
    let store = Arc::new(CheckpointDir::in_memory());
    let m = mgr(&f, &store);
    m.allocate_pod(&pod("old", vec![], vec![ctr("app", "1")]))
        .await
        .unwrap();
    m.deactivate("old");
    store.set_fail_writes(true);
    assert!(m.remove_pod("old").is_err());
    store.set_fail_writes(false);
    m.remove_pod("old").unwrap();
    assert!(
        mgr(&f, &store).uids().is_empty(),
        "removed UID came back after reboot"
    );
}

#[tokio::test]
async fn rc16_plain_pod_recovery_does_not_drop_resource_ownership() {
    let f = Fake::with(&["g0"]);
    let store = Arc::new(CheckpointDir::in_memory());
    mgr(&f, &store).sync_registered().unwrap();
    store.store(CHECKPOINT_FILE, b"v9\n").unwrap();
    f.resources.lock().unwrap().clear();
    let m = DeviceManager::new(f.clone(), store.clone(), ["plain".to_owned()]);
    m.allocate_pod(&pod("plain", vec![], vec![v1::Container::default()]))
        .await
        .unwrap();
    assert!(!m.is_closed());
    for current in [&m, &mgr(&f, &store)] {
        assert_eq!(current.node_resources(), [(GPU.to_owned(), 0, 0)]);
        let req = pod("new", vec![], vec![ctr("a", "1")]);
        assert!(current.allocate_pod(&req).await.is_err());
        assert!(current.run_options(&req, &ctr("a", "1")).await.is_err());
    }
}

#[tokio::test]
async fn rc16_legacy_ownership_preserves_declared_admin_resources() {
    let f = Arc::new(Fake::default());
    let store = Arc::new(CheckpointDir::in_memory());
    let admin = "example.com/tickets";
    let mut node = v1::Node::default();
    let one = Quantity::parse("1").unwrap();
    node.status.allocatable = Some(BTreeMap::from([
        (GPU.to_owned(), one.clone()),
        (admin.to_owned(), one.clone()),
    ]));
    node.metadata.annotations = Some(BTreeMap::from([(
        ADMIN_RESOURCES.to_owned(),
        admin.to_owned(),
    )]));
    for _ in 0..2 {
        let m = mgr(&f, &store);
        m.adopt_node_resources(&node);
        assert_eq!(m.node_resources(), [(GPU.to_owned(), 0, 0)]);
        let mut c = ctr("c", "1");
        c.resources.limits = Some(BTreeMap::from([(admin.to_owned(), one.clone())]));
        let plain = pod("admin", vec![], vec![c.clone()]);
        m.allocate_pod(&plain).await.unwrap();
        assert!(m.run_options(&plain, &c).await.unwrap().devices.is_empty());
        assert!(
            m.allocate_pod(&pod("gpu", vec![], vec![ctr("c", "1")]))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn rc16_declared_admin_only_holders_do_not_block_gpu_recovery() {
    let f = Fake::with(&["g0"]);
    let store = Arc::new(CheckpointDir::in_memory());
    mgr(&f, &store).sync_registered().unwrap();
    let gpu = f.resources.lock().unwrap().remove(GPU).unwrap();
    store.store(CHECKPOINT_FILE, b"corrupt").unwrap();
    let admin = "example.com/tickets";
    let mut node = v1::Node::default();
    // An annotation cannot revoke established plugin ownership.
    node.metadata.annotations = Some(BTreeMap::from([(
        ADMIN_RESOURCES.to_owned(),
        format!("{admin}, {GPU}"),
    )]));
    let one = Quantity::parse("1").unwrap();
    node.status.allocatable = Some(BTreeMap::from([
        (GPU.to_owned(), one.clone()),
        (admin.to_owned(), one.clone()),
    ]));
    let m = DeviceManager::new(f.clone(), store.clone(), ["old".to_owned()]);
    m.adopt_node_resources(&node);
    let mut c = ctr("c", "1");
    c.resources.limits = Some(BTreeMap::from([(admin.to_owned(), one)]));
    let new = pod("new", vec![], vec![c.clone()]);
    let request = pod("gpu", vec![], vec![ctr("a", "1")]);
    assert!(m.is_closed());
    assert!(m.allocate_pod(&request).await.is_err());
    m.allocate_pod(&new).await.unwrap();
    assert!(m.run_options(&new, &c).await.unwrap().devices.is_empty());
    assert!(
        m.is_closed(),
        "unrelated admission must not release the old holder"
    );
    f.resources.lock().unwrap().insert(GPU.to_owned(), gpu);
    assert_eq!(m.node_resources(), [(GPU.to_owned(), 0, 0)]);
    let old = pod("old", vec![], vec![c.clone()]);
    m.allocate_pod(&old).await.unwrap();
    assert!(!m.is_closed());
    assert!(m.run_options(&old, &c).await.unwrap().devices.is_empty());
    assert_eq!(m.node_resources(), [(GPU.to_owned(), 1, 1)]);
    m.allocate_pod(&request).await.unwrap();
    assert_eq!(ids(&m, "gpu", "a"), ["g0"]);
    assert_eq!(f.allocs.load(Ordering::SeqCst), 1);
    assert_eq!(ids(&mgr(&f, &store), "gpu", "a"), ["g0"]);
}

#[tokio::test]
async fn rc16_plugin_reclaims_declared_name_without_releasing_mixed_holder() {
    let f = Fake::with(&["g0"]);
    let store = Arc::new(CheckpointDir::in_memory());
    store.store(CHECKPOINT_FILE, b"corrupt").unwrap();
    let m = DeviceManager::new(f.clone(), store.clone(), ["mixed".to_owned()]);
    let mut node = v1::Node::default();
    let admin = "example.com/tickets";
    node.metadata.annotations = Some(BTreeMap::from([(
        ADMIN_RESOURCES.to_owned(),
        format!("{admin}, {GPU}"),
    )]));
    m.adopt_node_resources(&node);
    let mut app = ctr("main", "1");
    app.resources.limits = Some(BTreeMap::from([(
        admin.to_owned(),
        Quantity::parse("1").unwrap(),
    )]));
    let init = ctr("init", "1");
    let mixed = pod("mixed", vec![init.clone()], vec![app.clone()]);
    m.allocate_pod(&mixed).await.unwrap();
    assert!(m.is_closed());
    assert!(m.run_options(&mixed, &init).await.is_err());
    assert!(
        m.run_options(&mixed, &app)
            .await
            .unwrap()
            .devices
            .is_empty()
    );
    assert_eq!(m.node_resources(), [(GPU.to_owned(), 0, 0)]);
    f.resources.lock().unwrap().clear();
    m.deactivate("mixed");
    assert!(!m.is_closed());
    let next = pod("next", vec![], vec![ctr("app", "1")]);
    assert!(m.allocate_pod(&next).await.is_err());
    assert_eq!(f.allocs.load(Ordering::SeqCst), 0);
}

/// Upstream e2e "process extended resources after device plugin uninstall":
/// the plugin is gone but its resource name is still known, and the scheduler
/// satisfied the request with a `ResourceClaim` instead.
#[tokio::test]
async fn a_dra_backed_resource_never_asks_the_device_plugin() {
    let f = Fake::with(&["g0"]);
    let m = mgr(&f, &Arc::new(CheckpointDir::in_memory()));
    m.sync_registered().unwrap();
    f.resources.lock().unwrap().clear();
    let mut p = pod("p", vec![], vec![ctr("dra", "1")]);
    p.status.extended_resource_claim_status = Some(Box::new(v1::PodExtendedResourceClaimStatus {
        resource_claim_name: "claim".to_owned(),
        request_mappings: Some(vec![v1::ContainerExtendedResourceRequest {
            container_name: "dra".to_owned(),
            resource_name: GPU.to_owned(),
            request_name: "container-0-request-0".to_owned(),
        }]),
    }));
    m.allocate_pod(&p).await.unwrap();
    assert!(m.unknown_requests(&p).is_empty());
    let c = &p.spec.containers.as_ref().unwrap()[0];
    let opts = m.run_options(&p, c).await.unwrap();
    assert_eq!(opts, DeviceRunOptions::default());
    assert_eq!(f.allocs.load(Ordering::SeqCst), 0);
    // The mapping covers one container only: any other still needs the plugin.
    p.metadata.uid = "q".to_owned();
    p.spec.containers.as_mut().unwrap().push(ctr("plain", "1"));
    let msg = rejection(m.allocate_pod(&p).await);
    assert!(msg.contains("Requested: 1, Available: 0"), "{msg}");
}
