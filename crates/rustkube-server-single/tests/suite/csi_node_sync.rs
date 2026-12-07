//! External CSI drivers → the node's `CSINode` through the shipped server
//! (real apiserver: validation, Node authorizer, `NodeRestriction`,
//! `resourceVersion` conflicts) and the production wiring
//! (`NodeCsi::start_with_driver_synced` over the server's loopback as
//! `system:node:<node>`), next to the built-in `local.csi.rustkube.io`
//! entry the in-process provisioner owns:
//!
//! * a stock-registrar registration is acknowledged only once `CSINode`
//!   lists the driver with its exact `nodeID` / `topologyKeys` /
//!   `allocatable` (plus `Node` topology labels and the `nodeid`
//!   annotation), the built-in entry untouched;
//! * deregistration removes only that driver; a deleted `CSINode` is healed
//!   (provisioner + sync converge without clobbering each other); a plugin
//!   claiming the built-in name is refused; stale entries from a previous
//!   run are pruned after restart while live drivers stay, but only once no
//!   registration socket awaits a transient retry.
//!
//! Conflict / outage / `413` / restore fault injection lives in the crate's
//! own `csi_node_sync::server_tests` (the sync constructor that accepts an
//! arbitrary client is crate-internal).

use super::*;
use std::collections::BTreeSet;
use std::future::Future;
use std::path::Path;

use rk_api_storage::{CSINode, CSINodeDriver};
use rk_controller_manager::Kube;
use rk_csi_node::Code;
use rk_csi_node::csi::NODE_GET_INFO;
use rk_csi_node::mock::{GrpcServerHandle, MockCsiConfig, MockCsiDriver, MockRegistrar};
use rustkube_server_single::csi::{NodeCsi, csi_root, plugins_registry_dir};
use rustkube_server_single::csi_node_sync::ANN_NODE_ID;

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

fn node_ids(n: &Node) -> BTreeMap<String, String> {
    n.metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(ANN_NODE_ID))
        .map(|s| serde_json::from_str(s).expect("nodeid annotation is JSON"))
        .unwrap_or_default()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

/// Starts the server (fake runtime, controllers on: the built-in provisioner
/// publishes its `CSINode` entry) and waits for the Node and that entry.
async fn start_server(data: &Path) -> (ServerHandle, RemoteClient, CSINodeDriver) {
    let mut cfg = ServerConfig::for_tests(data);
    cfg.storage = StorageMode::Ephemeral;
    cfg.node_name = NODE.to_owned();
    cfg.enable_controllers = true;
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let r = &remote;
    eventually("Node registered", move || node(r)).await;
    let builtin = eventually("CSINode lists the built-in driver", move || async move {
        csi_node(r).await.and_then(|c| find(&c, BUILTIN))
    })
    .await;
    assert_eq!(builtin.node_id, NODE);
    (handle, remote, builtin)
}

/// A third-party driver installed on the node: its CSI socket plus a stock
/// `node-driver-registrar` socket in `plugins_registry`.
struct Plugin {
    registrar: MockRegistrar,
    reg: Option<GrpcServerHandle>,
    driver: MockCsiDriver,
    _csi: GrpcServerHandle,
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
    cfg.node_id = node_id.to_owned();
    cfg.max_volumes_per_node = max;
    cfg.topology = topology
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    let driver = MockCsiDriver::new(cfg);
    let csi = driver.serve(&endpoint).unwrap();
    let registrar = MockRegistrar::csi(name, &endpoint);
    let reg = registrar
        .serve(&reg_dir.join(format!("{name}-reg.sock")))
        .unwrap();
    Plugin {
        registrar,
        reg: Some(reg),
        driver,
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
    const WARMING: &str = "w.csi.example.com";
    let dir = TempDir::new().unwrap();
    let data = dir.path().to_path_buf();
    let (handle, remote, builtin) = start_server(&data).await;
    let r = &remote;
    let driver = handle
        .local_csi_driver()
        .expect("built-in driver open")
        .clone();
    let kubelet_root = data.join("node-csi-kubelet");
    let reg_dir = plugins_registry_dir(&kubelet_root);
    let plugins = data.join("plugins");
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
        n.metadata
            .labels
            .as_ref()
            .and_then(|l| l.get(TOPO_KEY))
            .map(String::as_str),
        Some("dc1"),
        "topology segment labels the Node"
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
    let n = eventually("nodeid annotation drops it", move || async move {
        node(r).await.filter(|n| !node_ids(n).contains_key(SWFS))
    })
    .await;
    assert_eq!(
        node_ids(&n),
        BTreeMap::from([(OTHER.to_owned(), "b-1".to_owned())])
    );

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
    assert!(!node_ids(&node(r).await.unwrap()).contains_key(BUILTIN));
    drop(forged);

    // 6. Restart: a stale external entry left behind while no sync ran is
    //    pruned only once the new watcher is settled (initial scan done and
    //    no socket awaiting a transient retry — Astra R1 P1-3: here a
    //    driver whose `NodeGetInfo` is still warming up); the live driver
    //    re-registers and stays.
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
    let warming = install_plugin(&plugins, &reg_dir, WARMING, "w-1", 0, &[]);
    warming
        .driver
        .fail_next(NODE_GET_INFO, Code::Unavailable, "warming up", 100_000);
    let csi = start();
    let rc = &csi;
    eventually("the live driver re-registers", move || async move {
        rc.plugin_registry().get(OTHER).map(drop)
    })
    .await;
    // Several transient retries of the warming socket later, the stale
    // entry is still published: no pruning while unsettled.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let c = csi_node(r).await.unwrap();
    assert!(names(&c).contains("stale.csi.example.com"), "{c:?}");
    assert_eq!(find(&c, OTHER), Some(b.clone()));
    assert!(rc.plugin_registry().get(WARMING).is_none());
    warming.driver.clear_faults();
    eventually("the warmed-up driver registers", move || async move {
        rc.plugin_registry().get(WARMING).map(drop)
    })
    .await;
    let c = eventually("stale entry pruned once settled", move || async move {
        csi_node(r)
            .await
            .filter(|c| !names(c).contains("stale.csi.example.com"))
    })
    .await;
    assert_eq!(names(&c), set(&[BUILTIN, OTHER, WARMING]));
    assert_eq!(find(&c, OTHER), Some(b));
    assert!(csi.plugin_registry().get(OTHER).is_some());

    csi.shutdown();
    drop(other);
    drop(warming);
    handle.shutdown().await.unwrap();
}
