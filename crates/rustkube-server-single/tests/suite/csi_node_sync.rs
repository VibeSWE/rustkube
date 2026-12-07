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
//!   run are pruned after restart while live drivers stay;
//! * racing writers (genuine `409 Conflict`), transient API failures and
//!   definite rejections never drop or corrupt other drivers' entries.

use super::*;
use std::collections::BTreeSet;
use std::future::Future;
use std::path::Path;

use rk_api_storage::{CSINode, CSINodeDriver};
use rk_client_api::{
    CollectionRef, DeleteCollectionOptions, DeleteCollectionResult, DeleteResult, ListResult,
    RawObject, WatchOptions,
};
use rk_controller_manager::Kube;
use rk_csi_node::mock::{GrpcServerHandle, MockCsiConfig, MockCsiDriver, MockRegistrar};
use rk_csi_node::{CsiNodeClient, CsiPluginRegistry, NodeCapabilities, RegisteredCsiDriver};
use rustkube_server_single::csi::{NodeCsi, csi_root, plugins_registry_dir};
use rustkube_server_single::csi_node_sync::{ANN_NODE_ID, CsiNodeSync};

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
    //    pruned once the new watcher's initial scan completed; the live
    //    driver re-registers and stays.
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
    let csi = start();
    let c = eventually("stale entry pruned after restart", move || async move {
        csi_node(r)
            .await
            .filter(|c| !names(c).contains("stale.csi.example.com"))
    })
    .await;
    assert_eq!(names(&c), set(&[BUILTIN, OTHER]));
    assert_eq!(find(&c, OTHER), Some(b));
    assert!(csi.plugin_registry().get(OTHER).is_some());

    csi.shutdown();
    drop(other);
    handle.shutdown().await.unwrap();
}

// ------------------------------------------------------------ fault injection

#[derive(Default)]
struct Faults {
    /// Racing writes still to inject before `csinodes` updates.
    races: AtomicUsize,
    /// Racing writes performed.
    raced: AtomicUsize,
    /// Fail every `csinodes` update with a transport error.
    outage: AtomicBool,
    /// `csinodes` update attempts that reached the wrapper.
    updates: AtomicUsize,
}

/// Loopback wrapper: before a `csinodes` update it can let a concurrent
/// writer add another driver first (the update then carries a stale
/// `resourceVersion`: a genuine `409` from the apiserver), or simulate an
/// apiserver outage for `csinodes` updates.
#[derive(Clone)]
struct Racing<C> {
    inner: C,
    faults: Arc<Faults>,
}

impl<C: RkClient> RkClient for Racing<C> {
    type Watch = C::Watch;
    type TypedWatch<T: ResourceObject> = C::TypedWatch<T>;

    fn preferred_format(&self) -> ContentFormat {
        self.inner.preferred_format()
    }

    fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get(ctx, target, opts)
    }

    fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> impl Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
        self.inner.list(ctx, collection, opts)
    }

    fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.create(ctx, collection, body, opts)
    }

    fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        let csinodes = target.gvr.resource == "csinodes";
        async move {
            if csinodes {
                self.faults.updates.fetch_add(1, Ordering::SeqCst);
                if self.faults.outage.load(Ordering::SeqCst) {
                    return Err(ClientError::transport("simulated apiserver outage"));
                }
                let race = self
                    .faults
                    .races
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_ok();
                if race {
                    let i = self.faults.raced.fetch_add(1, Ordering::SeqCst);
                    let mut live = self
                        .inner
                        .get_typed::<Kube<CSINode>>(
                            ctx,
                            NamespaceScope::Cluster,
                            &target.name,
                            &GetOptions::default(),
                        )
                        .await?;
                    live.0
                        .spec
                        .drivers
                        .get_or_insert_with(Vec::new)
                        .push(CSINodeDriver {
                            name: format!("race-{i}.csi.example.com"),
                            node_id: format!("race-{i}"),
                            ..CSINodeDriver::default()
                        });
                    self.inner
                        .update_typed(ctx, &live, &UpdateOptions::default())
                        .await?;
                }
            }
            self.inner.update(ctx, target, body, opts).await
        }
    }

    fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.patch(ctx, target, patch, opts)
    }

    fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> impl Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send {
        self.inner.delete(ctx, target, opts)
    }

    fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> impl Future<Output = Result<DeleteCollectionResult, ClientError>> + Send {
        self.inner.delete_collection(ctx, collection, opts)
    }

    fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::Watch, ClientError>> + Send {
        self.inner.watch(ctx, collection, opts)
    }

    fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get_subresource(ctx, target, subresource, opts)
    }

    fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .update_subresource(ctx, target, subresource, body, opts)
    }

    fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .patch_subresource(ctx, target, subresource, patch, opts)
    }

    fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .create_subresource(ctx, target, subresource, body, opts)
    }

    fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        self.inner.watch_typed(ctx, namespace, opts)
    }
}

fn registered(
    name: &str,
    node_id: &str,
    max: Option<i64>,
    topology: &[(&str, &str)],
) -> RegisteredCsiDriver {
    RegisteredCsiDriver {
        name: name.to_owned(),
        endpoint: PathBuf::from("/nonexistent/csi.sock"),
        registration_socket: PathBuf::from(format!("/nonexistent/{name}-reg.sock")),
        supported_versions: vec!["1.0.0".to_owned()],
        vendor_version: String::new(),
        node_id: node_id.to_owned(),
        max_volumes_per_node: max,
        topology: topology
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        capabilities: NodeCapabilities::STAGE_UNSTAGE_VOLUME,
        client: CsiNodeClient::new("/nonexistent/csi.sock", Duration::from_secs(1)),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csinode_conflicts_and_api_errors_never_clobber_other_drivers() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().to_path_buf();
    let (handle, remote, builtin) = start_server(&data).await;
    let r = &remote;
    let faults = Arc::new(Faults::default());
    let client = Racing {
        inner: handle.loopback(),
        faults: Arc::clone(&faults),
    };
    let registry = CsiPluginRegistry::new();
    let sync = CsiNodeSync::new(client, NODE, registry.clone()).unwrap();

    // 1. Two racing writers in a row: each of our PUTs carries a stale
    //    resourceVersion (genuine 409); the retry re-reads and merges.
    faults.races.store(2, Ordering::SeqCst);
    let a = registered(
        "a.csi.example.com",
        "a-1",
        Some(3),
        &[("topology.example.com/rack", "r1")],
    );
    registry.register(a.clone());
    assert!(
        Box::pin(sync.install(&a))
            .await
            .expect("install despite conflicts")
    );
    assert_eq!(faults.raced.load(Ordering::SeqCst), 2);
    assert!(
        faults.updates.load(Ordering::SeqCst) >= 3,
        "retried after 409s"
    );
    let c = csi_node(r).await.unwrap();
    assert_eq!(
        names(&c),
        set(&[
            BUILTIN,
            "race-0.csi.example.com",
            "race-1.csi.example.com",
            "a.csi.example.com"
        ])
    );
    assert_eq!(find(&c, BUILTIN), Some(builtin.clone()));
    assert_eq!(find(&c, "a.csi.example.com"), Some(a.to_csi_node_driver()));

    // 2. Re-registration with a new node id: removed, then re-added (the
    //    in-place change would fail `ValidateCSINodeUpdate`).
    let a2 = registered(
        "a.csi.example.com",
        "a-2",
        Some(5),
        &[("topology.example.com/rack", "r1")],
    );
    registry.register(a2.clone());
    assert!(Box::pin(sync.install(&a2)).await.expect("node id change"));
    let c = csi_node(r).await.unwrap();
    assert_eq!(find(&c, "a.csi.example.com"), Some(a2.to_csi_node_driver()));
    assert_eq!(find(&c, BUILTIN), Some(builtin.clone()));
    assert!(names(&c).contains("race-1.csi.example.com"));

    // 3. Apiserver outage for CSINode writes: a bounded, transient failure;
    //    CSINode untouched.
    let before = csi_node(r).await.unwrap();
    faults.outage.store(true, Ordering::SeqCst);
    let b = registered("b.csi.example.com", "b-1", None, &[]);
    registry.register(b.clone());
    let err = Box::pin(sync.install(&b)).await.expect_err("outage");
    assert!(err.is_transient(), "{err}");
    assert!(
        err.message().contains("simulated apiserver outage"),
        "{err}"
    );
    assert_eq!(csi_node(r).await.unwrap().spec, before.spec);
    faults.outage.store(false, Ordering::SeqCst);

    // 4. Definite rejection (an invalid topology label key: Node validation
    //    refuses it): not transient, nothing written anywhere.
    let bad = registered(
        "bad.csi.example.com",
        "x",
        None,
        &[("not a valid key!", "v")],
    );
    registry.register(bad.clone());
    let err = Box::pin(sync.install(&bad))
        .await
        .expect_err("invalid label");
    assert!(!err.is_transient(), "{err}");
    let c = csi_node(r).await.unwrap();
    assert!(!names(&c).contains("bad.csi.example.com"));
    assert!(!node_ids(&node(r).await.unwrap()).contains_key("bad.csi.example.com"));
    registry.deregister("bad.csi.example.com", None);

    // 5. Uninstall removes exactly that driver; others (built-in, racing
    //    writers' entries, other externals) stay.
    assert!(
        Box::pin(sync.install(&b))
            .await
            .expect("b after the outage")
    );
    registry.deregister("a.csi.example.com", None);
    assert!(
        Box::pin(sync.uninstall("a.csi.example.com"))
            .await
            .expect("uninstall")
    );
    let c = csi_node(r).await.unwrap();
    assert_eq!(
        names(&c),
        set(&[
            BUILTIN,
            "race-0.csi.example.com",
            "race-1.csi.example.com",
            "b.csi.example.com"
        ])
    );
    assert_eq!(find(&c, BUILTIN), Some(builtin.clone()));
    // A registered driver is never uninstalled; the built-in never.
    assert!(!Box::pin(sync.uninstall("b.csi.example.com")).await.unwrap());
    assert!(!Box::pin(sync.uninstall(BUILTIN)).await.unwrap());
    assert_eq!(names(&csi_node(r).await.unwrap()), names(&c));

    // 6. A full pass with pruning removes every unregistered external entry
    //    (the racing writers' too) but never the built-in one.
    let mut removals = BTreeSet::new();
    let errors = Box::pin(sync.pass(true, &mut removals)).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    assert!(removals.is_empty());
    let c = csi_node(r).await.unwrap();
    assert_eq!(names(&c), set(&[BUILTIN, "b.csi.example.com"]));
    assert_eq!(find(&c, BUILTIN), Some(builtin));
    assert_eq!(
        node_ids(&node(r).await.unwrap()),
        BTreeMap::from([("b.csi.example.com".to_owned(), "b-1".to_owned())])
    );

    handle.shutdown().await.unwrap();
}
