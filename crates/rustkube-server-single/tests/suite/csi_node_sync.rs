//! External CSI drivers → the node's `CSINode` through the shipped server
//! (real apiserver: validation, Node authorizer, `NodeRestriction`,
//! `resourceVersion` conflicts) and the production wiring
//! (`NodeCsi::start_with_driver_synced` over the server's loopback as
//! `system:node:<node>`), next to the built-in `local.csi.rustkube.io`
//! entry the in-process provisioner owns:
//!
//! * a stock-registrar registration is acknowledged only once `CSINode`
//!   lists the driver with its exact `nodeID` / `topologyKeys` /
//!   `allocatable`, the built-in entry untouched, and (F-321, upstream
//!   `nodeInfoManager`) the `Node` carries its `NodeGetInfo` topology
//!   segments as labels and its `nodeID` in the
//!   `csi.volume.kubernetes.io/nodeid` annotation;
//! * deregistration removes only that driver (its `CSINode` entry and
//!   nodeid annotation entry; topology labels stay, as upstream); a deleted
//!   `CSINode` is healed
//!   (provisioner + sync converge without clobbering each other); a plugin
//!   claiming the built-in name is refused; after a restart live drivers
//!   re-register and entries of drivers that never registered again are
//!   removed once the watcher's initial scan completed (F-321 r6 start-up
//!   fence; races are covered by the crate's own
//!   `csi_node_sync::server_tests`).
//!
//! * external drivers work on joined workers (mTLS `system:node:<worker>`
//!   clients) whose built-in driver failed to open or is disabled, which
//!   never advertise it; a worker whose built-in driver is ready publishes
//!   and heals its entry itself on a `--disable-agent` control plane
//!   (RC16FC-01-A / RC16FC-01-B); restarted disabled or failed, the entry
//!   is removed from the same persisted `CSINode` (RC16FC-01-B-R3-1).
//!
//! Conflict / outage / `413` / immutable-change fault injection lives in the
//! crate's own `csi_node_sync::server_tests` (the sync constructor that
//! accepts an arbitrary client is crate-internal).

use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::Path;

use rk_api_storage::{CSINode, CSINodeDriver};
use rk_controller_manager::Kube;
use rk_csi_node::mock::{GrpcServerHandle, MockCsiConfig, MockCsiDriver, MockRegistrar};
use rustkube_server_single::csi::{
    LocalCsi, NodeCsi, csi_root, node_csi_host_node_client, node_csi_host_synced,
    plugins_registry_dir,
};
use rustkube_server_single::{AgentJoin, ControlPlaneServer, ControlPlaneStore};

const NODE: &str = "csi-sync-node";
const BUILTIN: &str = "local.csi.rustkube.io";
const WAIT: Duration = Duration::from_secs(40);
const STATUS_WAIT: Duration = Duration::from_secs(20);

fn admin() -> RequestContext {
    RequestContext::new(Identity::default())
}

/// Polls `f` until it yields `Some`, failing after [`WAIT`].
async fn eventually<T, F, Fut>(what: &str, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(v) = f().await {
            return v;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn csi_node(r: &RemoteClient) -> Option<CSINode> {
    match r
        .get_typed::<Kube<CSINode>>(
            &admin(),
            NamespaceScope::Cluster,
            NODE,
            &GetOptions::default(),
        )
        .await
    {
        Ok(c) => Some(c.0),
        Err(e) if e.is_not_found() => None,
        Err(e) => panic!("get CSINode: {e}"),
    }
}

async fn node(r: &RemoteClient) -> Option<Node> {
    r.get_typed::<Kube<Node>>(
        &admin(),
        NamespaceScope::Cluster,
        NODE,
        &GetOptions::default(),
    )
    .await
    .ok()
    .map(|n| n.0)
}

fn drivers(c: &CSINode) -> Vec<CSINodeDriver> {
    c.spec.drivers.clone().unwrap_or_default()
}

fn names(c: &CSINode) -> BTreeSet<String> {
    drivers(c).into_iter().map(|d| d.name).collect()
}

fn find(c: &CSINode, name: &str) -> Option<CSINodeDriver> {
    drivers(c).into_iter().find(|d| d.name == name)
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

/// The `Node`'s `csi.volume.kubernetes.io/nodeid` map (empty when absent).
fn node_ids(n: &Node) -> BTreeMap<String, String> {
    n.metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get("csi.volume.kubernetes.io/nodeid"))
        .map(|v| serde_json::from_str(v).expect("nodeid annotation is a JSON map"))
        .unwrap_or_default()
}

fn label(n: &Node, key: &str) -> Option<String> {
    n.metadata.labels.as_ref().and_then(|l| l.get(key)).cloned()
}

/// Starts the server (fake runtime, controllers on: the built-in provisioner
/// publishes its `CSINode` entry) and waits for the Node and that entry.
async fn start_server(data: &Path) -> (ServerHandle, RemoteClient, CSINodeDriver) {
    Box::pin(start_server_with(data, false)).await
}

/// [`start_server`], with agent join enabled when `join` (what a cluster
/// with joined workers runs: the Node authorizer then serves every
/// `system:node:<name>`, not only the server's own node).
async fn start_server_with(data: &Path, join: bool) -> (ServerHandle, RemoteClient, CSINodeDriver) {
    let (handle, remote) = Box::pin(boot_server(data, join, true)).await;
    let r = &remote;
    let builtin = eventually("CSINode lists the built-in driver", move || async move {
        csi_node(r).await.and_then(|c| find(&c, BUILTIN))
    })
    .await;
    assert_eq!(builtin.node_id, NODE);
    (handle, remote, builtin)
}

/// Boots the server (agent join when `join`, the built-in driver and its
/// provisioner only when `local_csi`) and waits for its Node.
async fn boot_server(data: &Path, join: bool, local_csi: bool) -> (ServerHandle, RemoteClient) {
    let mut cfg = ServerConfig::for_tests(data);
    if join {
        cfg.agent_join = Some(AgentJoin::default());
    }
    cfg.local_csi = local_csi;
    cfg.storage = StorageMode::Ephemeral;
    NODE.clone_into(&mut cfg.node_name);
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let r = &remote;
    eventually("Node registered", move || node(r)).await;
    (handle, remote)
}

/// Creates `CSINode/<name>` (as an admin) listing `drivers`: what a ready
/// earlier boot left behind.
async fn admin_create_csi_node(r: &RemoteClient, name: &str, drivers: Vec<CSINodeDriver>) {
    let obj = CSINode {
        type_meta: rk_api_meta::TypeMeta {
            api_version: "storage.k8s.io/v1".to_owned(),
            kind: "CSINode".to_owned(),
        },
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        spec: rk_api_storage::CSINodeSpec {
            drivers: Some(drivers),
            ..rk_api_storage::CSINodeSpec::default()
        },
        ..CSINode::default()
    };
    r.create_typed(&admin(), &Kube::new(obj), &CreateOptions::default())
        .await
        .expect("create the CSINode");
}

/// The built-in driver's canonical entry on `node`.
fn builtin_entry(node: &str) -> CSINodeDriver {
    CSINodeDriver {
        name: BUILTIN.to_owned(),
        node_id: node.to_owned(),
        topology_keys: Some(vec![rk_csi_local::TOPOLOGY_KEY.to_owned()]),
        allocatable: None,
    }
}

/// A third-party driver installed on the node: its CSI socket plus a stock
/// `node-driver-registrar` socket in `plugins_registry`.
struct Plugin {
    registrar: MockRegistrar,
    reg: Option<GrpcServerHandle>,
    _csi: GrpcServerHandle,
}

/// A registrar announcing `name` at `endpoint` with CSI version `1.1.0`
/// (newer than [`MockRegistrar::csi`]'s `1.0.0`): a re-registration
/// through another socket then passes upstream `ValidatePlugin` (F-321
/// r10, R9-3) and fails, if at all, during registration.
fn newer_registrar(name: &str, endpoint: &Path) -> MockRegistrar {
    MockRegistrar::new(rk_csi_node::registration::PluginInfo {
        r#type: rk_csi_node::registration::CSI_PLUGIN_TYPE.to_owned(),
        name: name.to_owned(),
        endpoint: endpoint.to_string_lossy().into_owned(),
        supported_versions: vec!["1.1.0".to_owned()],
    })
}

fn install_plugin(
    plugins: &Path,
    reg_dir: &Path,
    name: &str,
    node_id: &str,
    max: i64,
    topology: &[(&str, &str)],
) -> Plugin {
    let dir = plugins.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let endpoint = dir.join("csi.sock");
    let mut cfg = MockCsiConfig::new(name);
    node_id.clone_into(&mut cfg.node_id);
    cfg.max_volumes_per_node = max;
    cfg.topology = topology
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    let csi = MockCsiDriver::new(cfg).serve(&endpoint).unwrap();
    let registrar = MockRegistrar::csi(name, &endpoint);
    let reg = registrar
        .serve(&reg_dir.join(format!("{name}-reg.sock")))
        .unwrap();
    Plugin {
        registrar,
        reg: Some(reg),
        _csi: csi,
    }
}

impl Plugin {
    async fn status(&self) -> rk_csi_node::registration::RegistrationStatus {
        self.registrar
            .wait_for_status(STATUS_WAIT)
            .await
            .expect("NotifyRegistrationStatus")
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn external_csi_drivers_sync_into_csinode_next_to_the_builtin_driver() {
    const SWFS: &str = "seaweedfs-csi-driver";
    const OTHER: &str = "b.csi.example.com";
    const TOPO_KEY: &str = "topology.seaweedfs.example/dc";
    let dir = TempDir::new().unwrap();
    let data = dir.path().to_path_buf();
    let (handle, remote, builtin) = Box::pin(start_server(&data)).await;
    let r = &remote;
    let driver = handle
        .local_csi_driver()
        .expect("built-in driver open")
        .clone();
    let kubelet_root = data.join("node-csi-kubelet");
    let reg_dir = plugins_registry_dir(&kubelet_root);
    let plugins = kubelet_root.join("plugins");
    let start = || {
        NodeCsi::start_with_driver_synced(
            driver.clone(),
            &csi_root(&kubelet_root),
            &reg_dir,
            NODE,
            handle.loopback(),
        )
        .expect("node CSI stack")
    };
    let csi = start();
    assert!(csi.syncs_csi_node());

    // 1. Registration: acknowledged only once published — no polling.
    let swfs = install_plugin(
        &plugins,
        &reg_dir,
        SWFS,
        "swfs-node-1",
        7,
        &[(TOPO_KEY, "dc1")],
    );
    let st = swfs.status().await;
    assert!(st.plugin_registered, "{st:?}");
    let c = csi_node(r).await.expect("CSINode");
    assert_eq!(names(&c), set(&[BUILTIN, SWFS]));
    assert_eq!(
        find(&c, BUILTIN),
        Some(builtin.clone()),
        "built-in untouched"
    );
    let e = find(&c, SWFS).unwrap();
    assert_eq!(e.node_id, "swfs-node-1");
    assert_eq!(e.topology_keys.as_deref(), Some(&[TOPO_KEY.to_owned()][..]));
    assert_eq!(e.allocatable.as_ref().and_then(|a| a.count), Some(7));
    let n = node(r).await.unwrap();
    assert_eq!(
        label(&n, TOPO_KEY).as_deref(),
        Some("dc1"),
        "F-321: the NodeGetInfo topology segment is a Node label"
    );
    assert_eq!(
        node_ids(&n),
        BTreeMap::from([(SWFS.to_owned(), "swfs-node-1".to_owned())])
    );

    // 2. A second driver (no topology, unlimited volumes).
    let other = install_plugin(&plugins, &reg_dir, OTHER, "b-1", 0, &[]);
    assert!(other.status().await.plugin_registered);
    let c = csi_node(r).await.unwrap();
    assert_eq!(names(&c), set(&[BUILTIN, SWFS, OTHER]));
    let b = find(&c, OTHER).unwrap();
    assert_eq!(b.node_id, "b-1");
    assert!(b.topology_keys.as_deref().unwrap_or_default().is_empty());
    assert!(b.allocatable.is_none());
    assert_eq!(
        node_ids(&node(r).await.unwrap()),
        BTreeMap::from([
            (OTHER.to_owned(), "b-1".to_owned()),
            (SWFS.to_owned(), "swfs-node-1".to_owned()),
        ])
    );

    // 3. Deregistration (registrar socket removed) drops only that driver.
    let mut swfs = swfs;
    drop(swfs.reg.take());
    let c = eventually(
        "CSINode drops the deregistered driver",
        move || async move { csi_node(r).await.filter(|c| !names(c).contains(SWFS)) },
    )
    .await;
    assert_eq!(names(&c), set(&[BUILTIN, OTHER]));
    assert_eq!(find(&c, BUILTIN), Some(builtin.clone()));
    assert_eq!(find(&c, OTHER), Some(b.clone()));
    let n = eventually(
        "the nodeid entry of the deregistered driver goes",
        move || async move { node(r).await.filter(|n| !node_ids(n).contains_key(SWFS)) },
    )
    .await;
    assert_eq!(
        node_ids(&n),
        BTreeMap::from([(OTHER.to_owned(), "b-1".to_owned())])
    );
    assert_eq!(label(&n, TOPO_KEY).as_deref(), Some("dc1"), "labels stay");

    // 4. A deleted CSINode is healed: the provisioner re-adds the built-in
    //    entry, the sync the external one, neither clobbering the other.
    remote
        .delete_typed::<Kube<CSINode>>(
            &admin(),
            NamespaceScope::Cluster,
            NODE,
            &DeleteOptions::default(),
        )
        .await
        .expect("delete CSINode");
    let c = eventually("CSINode healed with both drivers", move || async move {
        csi_node(r)
            .await
            .filter(|c| names(c) == set(&[BUILTIN, OTHER]))
    })
    .await;
    assert_eq!(find(&c, OTHER), Some(b.clone()));
    assert_eq!(find(&c, BUILTIN).map(|d| d.node_id), Some(NODE.to_owned()));

    // 5. A plugin claiming the built-in name is refused and changes nothing.
    let forged = install_plugin(&plugins, &reg_dir, BUILTIN, "evil", 1, &[]);
    let st = forged.status().await;
    assert!(!st.plugin_registered, "{st:?}");
    assert!(st.error.contains("reserved"), "{}", st.error);
    let c = csi_node(r).await.unwrap();
    assert_eq!(find(&c, BUILTIN).map(|d| d.node_id), Some(NODE.to_owned()));
    drop(forged);

    // 6. Restart (F-321 r6 start-up fence): the live driver re-registers
    //    and stays; an entry left behind by a driver that never registers
    //    again (in both objects) is removed once the watcher's initial scan
    //    completed, and nothing else is.
    csi.shutdown();
    assert!(!csi.syncs_csi_node());
    drop(csi);
    let mut live = csi_node(r).await.unwrap();
    live.spec
        .drivers
        .get_or_insert_with(Vec::new)
        .push(CSINodeDriver {
            name: "stale.csi.example.com".to_owned(),
            node_id: "gone".to_owned(),
            ..CSINodeDriver::default()
        });
    remote
        .update_typed(&admin(), &Kube::new(live), &UpdateOptions::default())
        .await
        .expect("plant stale entry");
    let mut ids = node_ids(&node(r).await.unwrap());
    ids.insert("stale.csi.example.com".to_owned(), "gone".to_owned());
    let patch = serde_json::json!({"metadata": {"annotations": {
        "csi.volume.kubernetes.io/nodeid": serde_json::to_string(&ids).unwrap(),
    }}});
    remote
        .patch_typed::<Kube<Node>>(
            &admin(),
            NamespaceScope::Cluster,
            NODE,
            PatchBody::merge_patch(patch.to_string().into_bytes()),
            &PatchOptions::default(),
        )
        .await
        .expect("plant stale nodeid entry");
    let csi = start();
    let c = eventually("the stale entry is removed", move || async move {
        csi_node(r)
            .await
            .filter(|c| names(c) == set(&[BUILTIN, OTHER]))
    })
    .await;
    assert!(csi.plugin_registry().get(OTHER).is_some());
    assert_eq!(find(&c, OTHER), Some(b));
    let n = eventually("the stale nodeid entry is removed", move || async move {
        node(r)
            .await
            .filter(|n| !node_ids(n).contains_key("stale.csi.example.com"))
    })
    .await;
    assert_eq!(
        node_ids(&n),
        BTreeMap::from([(OTHER.to_owned(), "b-1".to_owned())])
    );
    assert_eq!(label(&n, TOPO_KEY).as_deref(), Some("dc1"), "labels stay");

    csi.shutdown();
    drop(other);
    handle.shutdown().await.unwrap();
}

/// F-321 r8b: a failed `NotifyRegistrationStatus(true)` deregisters the
/// name outright, the earlier registration of the same driver included, as
/// the kubelet does (v1.37.3 `pluginmanager` calls `DeRegisterPlugin(name)`
/// when the success notification fails; `csi_plugin` then runs
/// `unregisterDriver(name)` with no endpoint or prior-registration check).
/// End state: the driver is gone from the registry, the `CSINode` and the
/// nodeid annotation; its topology label stays (A2-2: upstream
/// `UninstallCSIDriver` never removes labels). Registration is retried
/// while the socket exists and succeeds once the plugin acknowledges.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8b_failed_reregistration_ack_deregisters_the_name_outright() {
    const X: &str = "x.csi.example.com";
    const KEY: &str = "topology.x.example/zone";
    let dir = TempDir::new().unwrap();
    let data = dir.path().to_path_buf();
    let (handle, remote, _builtin) = Box::pin(start_server(&data)).await;
    let r = &remote;
    let driver = handle
        .local_csi_driver()
        .expect("built-in driver open")
        .clone();
    let kubelet_root = data.join("node-csi-kubelet");
    let reg_dir = plugins_registry_dir(&kubelet_root);
    let plugins = kubelet_root.join("plugins");
    let csi = NodeCsi::start_with_driver_synced(
        driver,
        &csi_root(&kubelet_root),
        &reg_dir,
        NODE,
        handle.loopback(),
    )
    .expect("node CSI stack");
    let registry = csi.plugin_registry().clone();

    // 1. x registers and is published.
    let x = install_plugin(&plugins, &reg_dir, X, "x-1", 3, &[(KEY, "z1")]);
    assert!(x.status().await.plugin_registered);
    assert!(find(&csi_node(r).await.unwrap(), X).is_some());
    let n = node(r).await.unwrap();
    assert_eq!(node_ids(&n).get(X).map(String::as_str), Some("x-1"));
    assert_eq!(label(&n, KEY).as_deref(), Some("z1"));

    // 2. x re-registers through a new registrar socket (a newer CSI version:
    //    it passes validation, R9-3); the plugin never takes the
    //    acknowledgement.
    let again = newer_registrar(X, &plugins.join(X).join("csi.sock"));
    again.fail_notify(usize::MAX);
    let again_srv = again
        .serve(&reg_dir.join(format!("{X}-reg-2.sock")))
        .unwrap();
    eventually("the re-registration's failed ack", || {
        let n = again.failed_notifies();
        async move { (n > 0).then_some(()) }
    })
    .await;
    eventually("x to leave the registry after the failed ack", || {
        let gone = registry.get(X).is_none();
        async move { gone.then_some(()) }
    })
    .await;
    let c = eventually("x unpublished from the CSINode", move || async move {
        csi_node(r).await.filter(|c| find(c, X).is_none())
    })
    .await;
    assert!(names(&c).contains(BUILTIN), "built-in entry untouched");
    let n = eventually("x's nodeid entry removed", move || async move {
        node(r).await.filter(|n| !node_ids(n).contains_key(X))
    })
    .await;
    assert_eq!(label(&n, KEY).as_deref(), Some("z1"), "labels stay (A2-2)");

    // 3. The plugin acknowledges again: the retry registers and publishes x.
    again.fail_notify(0);
    eventually("x registered again once acknowledged", || {
        let back = registry.get(X).is_some();
        async move { back.then_some(()) }
    })
    .await;
    eventually("x published again", move || async move {
        csi_node(r).await.filter(|c| find(c, X).is_some())
    })
    .await;

    csi.shutdown();
    drop((x, again_srv));
    handle.shutdown().await.unwrap();
}

/// The shipped stack for [`NODE`] on `data`: the server, its client, and
/// the node CSI stack (real plugin watcher, sync over the loopback as
/// `system:node:<node>`) started by `start`.
async fn node_stack(data: &Path) -> (ServerHandle, RemoteClient, PathBuf, PathBuf, PathBuf) {
    let (handle, remote, _builtin) = Box::pin(start_server(data)).await;
    let kubelet_root = data.join("node-csi-kubelet");
    let reg_dir = plugins_registry_dir(&kubelet_root);
    let plugins = kubelet_root.join("plugins");
    (handle, remote, kubelet_root, reg_dir, plugins)
}

fn start_stack(handle: &ServerHandle, kubelet_root: &Path, reg_dir: &Path) -> NodeCsi {
    let driver = handle
        .local_csi_driver()
        .expect("built-in driver open")
        .clone();
    NodeCsi::start_with_driver_synced(
        driver,
        &csi_root(kubelet_root),
        reg_dir,
        NODE,
        handle.loopback(),
    )
    .expect("node CSI stack")
}

/// F-321-A2-4-R8-1 (R9-A): a re-registration of a working driver that the
/// apiserver refuses (a `NodeRestriction`-protected topology label the
/// node may not set: `403`) unregisters the name outright, the working
/// registration included, as upstream `RegisterPlugin` does
/// (`unregisterDriver(name)` on an `InstallCSIDriver` error): the driver
/// is absent from the registry, the `CSINode` and the nodeid annotation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_1_refused_re_registration_unregisters_the_driver_everywhere() {
    const X: &str = "x.csi.example.com";
    const ZONE: &str = "node-restriction.kubernetes.io/zone";
    let dir = TempDir::new().unwrap();
    let (handle, remote, kubelet_root, reg_dir, plugins) = Box::pin(node_stack(dir.path())).await;
    let r = &remote;
    let csi = start_stack(&handle, &kubelet_root, &reg_dir);
    let registry = csi.plugin_registry().clone();
    let x = install_plugin(&plugins, &reg_dir, X, "x-1", 0, &[]);
    assert!(x.status().await.plugin_registered);
    assert!(find(&csi_node(r).await.unwrap(), X).is_some());

    let endpoint = plugins.join("x-2").join("csi.sock");
    std::fs::create_dir_all(endpoint.parent().unwrap()).unwrap();
    let mut cfg = MockCsiConfig::new(X);
    cfg.node_id = "x-2".to_owned();
    cfg.topology = BTreeMap::from([(ZONE.to_owned(), "z1".to_owned())]);
    let _csi2 = MockCsiDriver::new(cfg).serve(&endpoint).unwrap();
    let again = newer_registrar(X, &endpoint);
    let again_srv = again
        .serve(&reg_dir.join(format!("{X}-reg-2.sock")))
        .unwrap();
    let st = again
        .wait_for_status(STATUS_WAIT)
        .await
        .expect("NotifyRegistrationStatus");
    assert!(!st.plugin_registered, "{st:?}");
    eventually("x to leave the registry after the refusal", || {
        let gone = registry.get(X).is_none();
        async move { gone.then_some(()) }
    })
    .await;
    eventually("x unpublished from the CSINode", move || async move {
        csi_node(r).await.filter(|c| find(c, X).is_none())
    })
    .await;
    let n = eventually("x's nodeid entry removed", move || async move {
        node(r).await.filter(|n| !node_ids(n).contains_key(X))
    })
    .await;
    assert_eq!(label(&n, ZONE), None, "the refused label never written");

    csi.shutdown();
    drop((x, again_srv));
    handle.shutdown().await.unwrap();
}

/// F-321-A2-4-R8-5 (R9-A): before the initial scan completed (two plugins
/// whose `NodeGetInfo` hangs hold it for the 10 s handshake deadline each),
/// a plugin identified as `x` whose `NodeGetInfo` fails unregisters `x`
/// (upstream `RegisterPlugin`: `unregisterDriver(name)`): an earlier
/// process's `x` entries leave both objects while the scan is still
/// running; the unscanned `z` stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_5_node_get_info_failure_unpublishes_before_the_scan() {
    Box::pin(node_get_info_failure_before_the_scan(false)).await;
}

/// F-321-A2-4-R9-1: as [`r8_5_node_get_info_failure_unpublishes_before_the_scan`]
/// with the string `{` as nodeid annotation (unparsable): `x` is still
/// withdrawn from the `CSINode` before the scan completed (upstream
/// uninstalls from the `CSINode` before parsing the annotation), the
/// unscanned `z` and the built-in entry stay, and the annotation is left
/// byte for byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r9_1_unparsable_annotation_never_keeps_a_failed_driver_advertised() {
    Box::pin(node_get_info_failure_before_the_scan(true)).await;
}

/// The raw nodeid annotation of `n`.
fn raw_node_ids(n: &Node) -> Option<String> {
    n.metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get("csi.volume.kubernetes.io/nodeid"))
        .cloned()
}

async fn node_get_info_failure_before_the_scan(malformed: bool) {
    const X: &str = "x.csi.example.com";
    const Z: &str = "z.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, kubelet_root, reg_dir, plugins) = Box::pin(node_stack(dir.path())).await;
    let r = &remote;
    let mut live = csi_node(r).await.expect("CSINode");
    for (name, id) in [(X, "x-0"), (Z, "z-1")] {
        live.spec
            .drivers
            .get_or_insert_with(Vec::new)
            .push(CSINodeDriver {
                name: name.to_owned(),
                node_id: id.to_owned(),
                ..CSINodeDriver::default()
            });
    }
    remote
        .update_typed(&admin(), &Kube::new(live), &UpdateOptions::default())
        .await
        .expect("seed the CSINode entries");
    let ids = if malformed {
        "{".to_owned()
    } else {
        serde_json::json!({X: "x-0", Z: "z-1"}).to_string()
    };
    let patch = serde_json::json!({"metadata": {"annotations": {
        "csi.volume.kubernetes.io/nodeid": ids,
    }}});
    remote
        .patch_typed::<Kube<Node>>(
            &admin(),
            NamespaceScope::Cluster,
            NODE,
            PatchBody::merge_patch(patch.to_string().into_bytes()),
            &PatchOptions::default(),
        )
        .await
        .expect("seed the nodeid entries");

    let plugin = |name: &str, socket: &str, fault: Option<rk_csi_node::mock::Fault>| {
        let endpoint = plugins.join(name).join("csi.sock");
        std::fs::create_dir_all(endpoint.parent().unwrap()).unwrap();
        let driver = MockCsiDriver::new(MockCsiConfig::new(name));
        if let Some(fault) = fault {
            driver.inject(rk_csi_node::csi::NODE_GET_INFO, fault);
        }
        let csi = driver.serve(&endpoint).unwrap();
        let registrar = MockRegistrar::csi(name, &endpoint);
        let reg = registrar.serve(&reg_dir.join(socket)).unwrap();
        (registrar, reg, csi)
    };
    std::fs::create_dir_all(&reg_dir).unwrap();
    let failed = rk_csi_node::mock::Fault::Fail(
        rk_csi_node::Code::FailedPrecondition,
        "no node info".to_owned(),
    );
    let x = plugin(X, "a-x-reg.sock", Some(failed));
    let hung: Vec<_> = (1..=2)
        .map(|i| {
            plugin(
                &format!("h{i}.csi.example.com"),
                &format!("b-hang-{i}-reg.sock"),
                Some(rk_csi_node::mock::Fault::Hang),
            )
        })
        .collect();
    let csi = start_stack(&handle, &kubelet_root, &reg_dir);
    let st = x.0.wait_for_status(STATUS_WAIT).await.expect("x's status");
    assert!(!st.plugin_registered, "{st:?}");
    assert!(st.error.contains("no node info"), "{}", st.error);
    let unpublished = async {
        loop {
            let c = csi_node(r).await.unwrap();
            let n = node(r).await.unwrap();
            let id_gone = malformed || !node_ids(&n).contains_key(X);
            if find(&c, X).is_none() && id_gone {
                return (c, n);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let (c, n) = tokio::time::timeout(Duration::from_secs(8), unpublished)
        .await
        .expect("x unpublished before the scan completed");
    assert!(
        !csi.plugin_registry().initial_scan_complete(),
        "still before the scan"
    );
    assert_eq!(find(&c, Z).map(|d| d.node_id).as_deref(), Some("z-1"));
    assert!(names(&c).contains(BUILTIN), "the built-in entry stays");
    if malformed {
        assert_eq!(raw_node_ids(&n).as_deref(), Some("{"), "left byte for byte");
    } else {
        assert_eq!(node_ids(&n).get(Z).map(String::as_str), Some("z-1"));
    }

    csi.shutdown();
    drop((x, hung));
    handle.shutdown().await.unwrap();
}

const AGENT_NODE: &str = "csi-agent-node";
const AGENT_NODE_OFF: &str = "csi-agent-no-local-csi";

async fn node_named(r: &RemoteClient, name: &str) -> Option<Node> {
    r.get_typed::<Kube<Node>>(
        &admin(),
        NamespaceScope::Cluster,
        name,
        &GetOptions::default(),
    )
    .await
    .ok()
    .map(|n| n.0)
}

async fn csi_node_named(r: &RemoteClient, name: &str) -> Option<CSINode> {
    r.get_typed::<Kube<CSINode>>(
        &admin(),
        NamespaceScope::Cluster,
        name,
        &GetOptions::default(),
    )
    .await
    .ok()
    .map(|c| c.0)
}

/// A joined worker `name`: its `Node` (created by the admin, as the agent's
/// registration would) and a real mTLS client authenticating as
/// `system:node:<name>` (group `system:nodes`), what `rustkube agent` uses.
async fn join_worker<S>(handle: &ServerHandle<S>, remote: &RemoteClient, name: &str) -> RemoteClient
where
    S: ControlPlaneStore,
    S::Watch: 'static,
{
    remote
        .create_typed(
            &admin(),
            &Kube::new(Node {
                metadata: ObjectMeta {
                    name: name.to_owned(),
                    ..ObjectMeta::default()
                },
                ..Node::default()
            }),
            &CreateOptions::default(),
        )
        .await
        .expect("create the worker's Node");
    let cert = handle
        .pki()
        .issue_client_cert(
            &format!("system:node:{name}"),
            vec!["system:nodes".to_owned()],
        )
        .unwrap();
    RemoteClient::from_config(
        rk_client_remote::RemoteClientConfig::new(handle.server_url().to_owned())
            .unwrap()
            .with_ca_pem(handle.pki().ca_cert_pem().as_bytes().to_vec())
            .with_client_cert_pem(cert.cert_pem.clone(), cert.key_pem.as_bytes().to_vec()),
    )
    .unwrap()
}

/// F-321 A2-1: external CSI drivers publish their topology whatever the
/// built-in driver's state, through the hosts the shipped entry points
/// install: the server kubelet's [`node_csi_host_synced`] with
/// `--no-local-csi` (over the loopback as `system:node:<node>`), and a
/// joined worker's [`node_csi_host_node_client`] with a built-in driver that
/// failed to open, over a real mTLS `system:node:<worker>` client (Node
/// authorizer + `NodeRestriction` over the wire). A stock registrar
/// registers, the Node gains the topology label and nodeid entry and
/// `CSINode` the entry; unregistration removes the nodeid entry (labels
/// stay, as upstream).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn external_csi_drivers_publish_without_the_builtin_driver() {
    const DRV: &str = "hostpath.csi.k8s.io";
    const KEY: &str = "topology.hostpath.csi/node";
    let dir = TempDir::new().unwrap();
    let data = dir.path().to_path_buf();
    let (handle, remote) = Box::pin(boot_server(&data, true, false)).await;
    let r = &remote;

    // 1. The server's kubelet with --no-local-csi, after a ready boot that
    //    advertised the built-in driver (RC16FC-01-B-R3-1).
    Box::pin(admin_create_csi_node(r, NODE, vec![builtin_entry(NODE)])).await;
    let kubelet_root = data.join("server-kubelet");
    let (_host, csi) =
        node_csi_host_synced(&LocalCsi::Disabled, &kubelet_root, NODE, handle.loopback());
    let csi = csi.expect("the node CSI stack runs without the built-in driver");
    assert!(csi.syncs_csi_node());
    let reg_dir = plugins_registry_dir(&kubelet_root);
    let mut p = install_plugin(
        &kubelet_root.join("plugins").join("srv"),
        &reg_dir,
        DRV,
        NODE,
        0,
        &[(KEY, NODE)],
    );
    let st = p.status().await;
    assert!(st.plugin_registered, "{st:?}");
    eventually(
        "the disabled built-in driver is unadvertised",
        move || async move { csi_node(r).await.filter(|c| names(c) == set(&[DRV])) },
    )
    .await;
    let n = node(r).await.unwrap();
    assert_eq!(label(&n, KEY).as_deref(), Some(NODE), "topology label");
    assert_eq!(node_ids(&n).get(DRV).map(String::as_str), Some(NODE));
    assert_eq!(
        find(&csi_node(r).await.unwrap(), DRV).map(|d| d.topology_keys),
        Some(Some(vec![KEY.to_owned()]))
    );
    drop(p.reg.take());
    let n = eventually("the server's nodeid entry goes", move || async move {
        node(r).await.filter(|n| !node_ids(n).contains_key(DRV))
    })
    .await;
    assert_eq!(label(&n, KEY).as_deref(), Some(NODE), "labels stay");
    assert!(find(&csi_node(r).await.unwrap(), DRV).is_none());
    csi.shutdown();

    // 2. Joined workers through their own mTLS node clients (RC16FC-01-A):
    //    a built-in driver that failed to open (an existing K3s root without
    //    adoption), and `--no-local-csi`.
    let failed = LocalCsi::Failed(Arc::from("K3s local-path storage exists"));
    for (worker, local) in [(AGENT_NODE, failed), (AGENT_NODE_OFF, LocalCsi::Disabled)] {
        let node_client = Box::pin(join_worker(&handle, &remote, worker)).await;
        let agent_root = data.join(worker).join("kubelet");
        let (_host, csi) = node_csi_host_node_client(&local, &agent_root, worker, node_client);
        let csi = csi.expect("the worker's node CSI stack runs without the built-in driver");
        assert!(csi.syncs_csi_node(), "{worker}");
        let reg_dir = plugins_registry_dir(&agent_root);
        let mut p = install_plugin(
            &agent_root.join("plugins").join(worker),
            &reg_dir,
            DRV,
            worker,
            0,
            &[(KEY, worker)],
        );
        let st = p.status().await;
        assert!(st.plugin_registered, "{worker}: {st:?}");
        let n = node_named(r, worker).await.unwrap();
        assert_eq!(label(&n, KEY).as_deref(), Some(worker), "worker label");
        assert_eq!(node_ids(&n).get(DRV).map(String::as_str), Some(worker));
        let c = csi_node_named(r, worker).await.expect("worker CSINode");
        assert_eq!(
            find(&c, DRV).map(|d| d.topology_keys),
            Some(Some(vec![KEY.to_owned()])),
            "{worker}"
        );
        assert!(
            find(&c, BUILTIN).is_none(),
            "{worker}: an unavailable built-in driver is never advertised"
        );
        drop(p.reg.take());
        let n = eventually("the worker's nodeid entry goes", move || async move {
            node_named(r, worker)
                .await
                .filter(|n| !node_ids(n).contains_key(DRV))
        })
        .await;
        assert_eq!(label(&n, KEY).as_deref(), Some(worker), "labels stay");
        csi.shutdown();
    }

    handle.shutdown().await.unwrap();
}

/// RC16FC-01-B: on a `--disable-agent` control plane (no server kubelet, so
/// no provisioner ever publishes a node's built-in entry) a joined worker
/// whose built-in driver is ready publishes `local.csi.rustkube.io` in its
/// own `CSINode` through its mTLS `system:node:<worker>` client, next to an
/// external driver, and heals both the entry's removal and the object's
/// deletion while keeping the external entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn joined_worker_publishes_and_heals_its_builtin_driver_entry() {
    const DRV: &str = "hostpath.csi.k8s.io";
    let dir = TempDir::new().unwrap();
    let data = dir.path().to_path_buf();
    let mut cfg = ServerConfig::for_tests(data.join("server"));
    cfg.disable_agent = true;
    cfg.enable_controllers = true;
    cfg.agent_join = Some(AgentJoin::default());
    let handle = Box::pin(ControlPlaneServer::start(cfg)).await.unwrap();
    assert!(handle.disable_agent());
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let r = &remote;

    let node_client = Box::pin(join_worker(&handle, &remote, AGENT_NODE)).await;
    let agent_data = data.join("agent");
    let local = LocalCsi::open_node(&agent_data, AGENT_NODE, false, &agent_data.join("no-k3s"));
    assert!(local.driver().is_some(), "{local:?}");
    let (_host, csi) =
        node_csi_host_node_client(&local, &agent_data.join("kubelet"), AGENT_NODE, node_client);
    let csi = csi.expect("the worker's node CSI stack");
    let want = CSINodeDriver {
        name: BUILTIN.to_owned(),
        node_id: AGENT_NODE.to_owned(),
        topology_keys: Some(vec![rk_csi_local::TOPOLOGY_KEY.to_owned()]),
        allocatable: None,
    };
    let c = eventually(
        "the worker's CSINode lists the built-in driver",
        move || async move {
            csi_node_named(r, AGENT_NODE)
                .await
                .filter(|c| find(c, BUILTIN).is_some())
        },
    )
    .await;
    assert_eq!(find(&c, BUILTIN), Some(want.clone()));
    let n = node_named(r, AGENT_NODE).await.unwrap();
    assert!(
        c.metadata
            .owner_references
            .iter()
            .any(|o| o.kind == "Node" && o.uid == n.metadata.uid),
        "{:?}",
        c.metadata.owner_references
    );

    let mut p = install_plugin(
        &agent_data.join("kubelet").join("plugins"),
        &plugins_registry_dir(&agent_data.join("kubelet")),
        DRV,
        AGENT_NODE,
        0,
        &[],
    );
    let st = p.status().await;
    assert!(st.plugin_registered, "{st:?}");
    let both = set(&[BUILTIN, DRV]);
    assert_eq!(names(&csi_node_named(r, AGENT_NODE).await.unwrap()), both);

    // The built-in entry removed by someone else: healed, `DRV` kept.
    let mut c = csi_node_named(r, AGENT_NODE).await.unwrap();
    c.spec.drivers = Some(
        drivers(&c)
            .into_iter()
            .filter(|d| d.name != BUILTIN)
            .collect(),
    );
    remote
        .update_typed(&admin(), &Kube::new(c), &UpdateOptions::default())
        .await
        .expect("remove the built-in entry");
    let c = eventually("the built-in entry is healed", move || async move {
        csi_node_named(r, AGENT_NODE)
            .await
            .filter(|c| find(c, BUILTIN).is_some())
    })
    .await;
    assert_eq!(names(&c), both);
    assert_eq!(find(&c, BUILTIN), Some(want.clone()));

    // The whole `CSINode` deleted: recreated with both entries.
    remote
        .delete_typed::<Kube<CSINode>>(
            &admin(),
            NamespaceScope::Cluster,
            AGENT_NODE,
            &DeleteOptions::default(),
        )
        .await
        .expect("delete the worker's CSINode");
    let both_ref = &both;
    let c = eventually(
        "the CSINode is recreated with both entries",
        move || async move {
            csi_node_named(r, AGENT_NODE)
                .await
                .filter(|c| names(c) == *both_ref)
        },
    )
    .await;
    assert_eq!(find(&c, BUILTIN), Some(want));

    drop(p.reg.take());
    csi.shutdown();
    handle.shutdown().await.unwrap();
}

/// RC16FC-01-B-R3-1: the same joined worker restarted with its built-in
/// driver ready, disabled (`--no-local-csi`), ready again, failed to open
/// (an existing K3s root) and ready again, over the SAME persisted `Node`
/// and `CSINode`, with an external plugin registered throughout: the
/// built-in entry is listed exactly while the driver is ready (a stale
/// advertisement never survives a restart); the external entry and its
/// nodeid stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn worker_reconciles_its_builtin_entry_across_restarts() {
    const DRV: &str = "hostpath.csi.k8s.io";
    const WORKER: &str = "csi-restarting-worker";
    let dir = TempDir::new().unwrap();
    let data = dir.path().to_path_buf();
    let (handle, remote, _) = Box::pin(start_server_with(&data.join("server"), true)).await;
    let r = &remote;
    let agent_data = data.join("agent");
    let kubelet_root = agent_data.join("kubelet");
    let ready = LocalCsi::open_node(&agent_data, WORKER, false, &agent_data.join("no-k3s"));
    assert!(ready.driver().is_some(), "{ready:?}");
    let failed = LocalCsi::Failed(Arc::from("K3s local-path storage exists"));
    let node_client = Box::pin(join_worker(&handle, &remote, WORKER)).await;
    // Installed before the first boot (its socket is found by every boot's
    // initial scan).
    let reg_dir = plugins_registry_dir(&kubelet_root);
    std::fs::create_dir_all(&reg_dir).unwrap();
    let _plugin = install_plugin(&kubelet_root.join("plugins"), &reg_dir, DRV, WORKER, 0, &[]);
    let boots = [
        ready.clone(),
        LocalCsi::Disabled,
        ready.clone(),
        failed,
        ready,
    ];
    for (boot, local) in boots.into_iter().enumerate() {
        let advertised = local.driver().is_some();
        let (host, csi) =
            node_csi_host_node_client(&local, &kubelet_root, WORKER, node_client.clone());
        let csi = csi.expect("the worker's node CSI stack");
        let want = if advertised {
            set(&[BUILTIN, DRV])
        } else {
            set(&[DRV])
        };
        let want_ref = &want;
        let c = eventually(
            "the worker's CSINode follows its built-in driver",
            move || async move {
                csi_node_named(r, WORKER)
                    .await
                    .filter(|c| names(c) == *want_ref)
            },
        )
        .await;
        if advertised {
            assert_eq!(
                find(&c, BUILTIN),
                Some(builtin_entry(WORKER)),
                "boot {boot}"
            );
        }
        let n = node_named(r, WORKER).await.unwrap();
        assert_eq!(
            node_ids(&n).get(DRV).map(String::as_str),
            Some(WORKER),
            "boot {boot}"
        );
        csi.shutdown();
        drop((host, csi, local));
    }
    handle.shutdown().await.unwrap();
}
