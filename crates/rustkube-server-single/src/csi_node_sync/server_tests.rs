//! [`CsiNodeSync`] against the shipped server (real apiserver validation,
//! Node authorizer, `NodeRestriction`, `resourceVersion` conflicts) through
//! a fault-injecting wrapper of the loopback: racing writers (genuine
//! `409 Conflict`), outages, `413` and failed second steps never drop or
//! corrupt other drivers' entries, invalid candidates are refused before
//! anything is written, and the `Node` owner reference is reconciled.
//! (Crate-internal: [`CsiNodeSync::new`] only accepts arbitrary clients
//! inside the crate.)

#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rk_api_core::{Namespace, Node};
use rk_api_meta::OwnerReference;
use rk_api_storage::{CSINode, CSINodeDriver};
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteCollectionOptions,
    DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody, GetOptions, Identity,
    ListOptions, ListResult, NamespaceScope, ObjectRef, PatchBody, PatchOptions, RawObject,
    RequestContext, ResourceObject, RkClient, Subresource, UpdateOptions, WatchOptions,
};
use rk_client_remote::RemoteClient;
use rk_controller_manager::Kube;
use rk_csi_node::{CsiNodeClient, CsiPluginRegistry, NodeCapabilities, RegisteredCsiDriver};
use tempfile::TempDir;

use super::{ANN_NODE_ID, CsiNodeSync, WRITE_ATTEMPTS};
use crate::{ServerConfig, ServerHandle, SingleNodeServer, StorageMode};

const NODE: &str = "csi-sync-node";
const BUILTIN: &str = rk_csi_local::DRIVER_NAME;
const WAIT: Duration = Duration::from_secs(40);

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
        .map(|s| serde_json::from_str(s).expect("nodeid annotation is a string map"))
        .unwrap_or_default()
}

fn label(n: &Node, key: &str) -> Option<String> {
    n.metadata.labels.as_ref().and_then(|l| l.get(key)).cloned()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

/// Starts the server (fake runtime: no kubelet-side sync of its own;
/// controllers on: the built-in provisioner publishes its `CSINode` entry)
/// and waits for the Node and that entry.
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

// ------------------------------------------------------------ fault injection

/// A scripted outcome of one `csinodes` update.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// Reaches the apiserver.
    Pass,
    /// Transport error (apiserver unreachable): never reaches it.
    Transport,
    /// An API `Status` with this HTTP code: never reaches the apiserver.
    Status(i32),
}

#[derive(Default)]
struct Faults {
    /// Racing writes still to inject before `csinodes` updates.
    races: AtomicUsize,
    /// Racing writes performed.
    raced: AtomicUsize,
    /// Fail every `csinodes` update with a transport error.
    outage: AtomicBool,
    /// Outcomes of the next `csinodes` updates (then [`Fault::Pass`]).
    script: Mutex<VecDeque<Fault>>,
    /// `csinodes` update attempts that reached the wrapper.
    updates: AtomicUsize,
    /// Create / update / patch attempts of any resource.
    writes: AtomicUsize,
}

impl Faults {
    fn script(&self, faults: impl IntoIterator<Item = Fault>) {
        self.script
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(faults);
    }

    fn next_scripted(&self) -> Option<ClientError> {
        let next = self
            .script
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front();
        match next? {
            Fault::Pass => None,
            Fault::Transport => Some(ClientError::transport("scripted transport failure")),
            Fault::Status(code) => Some(ClientError::from_status(rk_api_meta::Status {
                code,
                reason: "RequestEntityTooLarge".to_owned(),
                message: format!("scripted HTTP {code}"),
                ..rk_api_meta::Status::default()
            })),
        }
    }
}

/// Loopback wrapper: before a `csinodes` update it can let a concurrent
/// writer add another driver first (the update then carries a stale
/// `resourceVersion`: a genuine `409` from the apiserver), simulate an
/// apiserver outage, or play a script of failures.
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
        self.faults.writes.fetch_add(1, Ordering::SeqCst);
        self.inner.create(ctx, collection, body, opts)
    }

    fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send {
        self.faults.writes.fetch_add(1, Ordering::SeqCst);
        let csinodes = target.gvr.resource == "csinodes";
        async move {
            if csinodes {
                self.faults.updates.fetch_add(1, Ordering::SeqCst);
                if self.faults.outage.load(Ordering::SeqCst) {
                    return Err(ClientError::transport("simulated apiserver outage"));
                }
                if let Some(e) = self.faults.next_scripted() {
                    return Err(e);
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
        self.faults.writes.fetch_add(1, Ordering::SeqCst);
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csinode_conflicts_and_api_errors_never_clobber_other_drivers() {
    let dir = TempDir::new().unwrap();
    let (handle, remote, builtin) = start_server(dir.path()).await;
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
    //    CSINode untouched and the Node change of this install reverted.
    let before = csi_node(r).await.unwrap();
    faults.outage.store(true, Ordering::SeqCst);
    let b = registered("b.csi.example.com", "b-1", None, &[]);
    let err = Box::pin(sync.install(&b)).await.expect_err("outage");
    assert!(err.is_transient(), "{err}");
    assert!(
        err.message().contains("simulated apiserver outage"),
        "{err}"
    );
    assert_eq!(csi_node(r).await.unwrap().spec, before.spec);
    assert!(
        !node_ids(&node(r).await.unwrap()).contains_key("b.csi.example.com"),
        "nodeid entry of the failed install reverted"
    );
    faults.outage.store(false, Ordering::SeqCst);

    // 4. Definite rejection (an invalid topology label key): refused before
    //    anything is written, not transient.
    let writes = faults.writes.load(Ordering::SeqCst);
    let bad = registered(
        "bad.csi.example.com",
        "x",
        None,
        &[("not a valid key!", "v")],
    );
    let err = Box::pin(sync.install(&bad))
        .await
        .expect_err("invalid label");
    assert!(!err.is_transient(), "{err}");
    assert_eq!(faults.writes.load(Ordering::SeqCst), writes, "no write");
    let c = csi_node(r).await.unwrap();
    assert!(!names(&c).contains("bad.csi.example.com"));
    assert!(!node_ids(&node(r).await.unwrap()).contains_key("bad.csi.example.com"));

    // 5. Uninstall removes exactly that driver; others (built-in, racing
    //    writers' entries, other externals) stay.
    registry.register(b.clone());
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

/// Astra R1 P1-2: an invalid candidate (`nodeID` over 256 bytes) replacing
/// a working driver is refused before the `Node` labels / annotation or
/// the existing `CSINode` entry are touched; a re-add that fails after the
/// old entry was removed restores it (and reverts the `Node` changes).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_or_failed_replacements_keep_the_published_driver() {
    const TOPO: &str = "topology.example.com/zone";
    const NEW_TOPO: &str = "topology.example.com/rack";
    let dir = TempDir::new().unwrap();
    let (handle, remote, builtin) = start_server(dir.path()).await;
    let r = &remote;
    let faults = Arc::new(Faults::default());
    let client = Racing {
        inner: handle.loopback(),
        faults: Arc::clone(&faults),
    };
    let registry = CsiPluginRegistry::new();
    let sync = CsiNodeSync::new(client, NODE, registry.clone()).unwrap();
    let a = registered("a.csi.example.com", "a-1", Some(3), &[(TOPO, "z1")]);
    registry.register(a.clone());
    assert!(Box::pin(sync.install(&a)).await.expect("install a"));
    let published = csi_node(r).await.unwrap();
    let node_before = node(r).await.unwrap();
    assert_eq!(label(&node_before, TOPO).as_deref(), Some("z1"));

    // Oversized nodeID with a new topology segment: nothing written.
    let writes = faults.writes.load(Ordering::SeqCst);
    let long_id = "x".repeat(300);
    let huge = registered(
        "a.csi.example.com",
        &long_id,
        Some(3),
        &[(TOPO, "z1"), (NEW_TOPO, "r9")],
    );
    let err = Box::pin(sync.install(&huge))
        .await
        .expect_err("nodeID over 256 bytes");
    assert!(!err.is_transient(), "{err}");
    assert_eq!(faults.writes.load(Ordering::SeqCst), writes, "no write");
    let n = node(r).await.unwrap();
    assert_eq!(n.metadata.labels, node_before.metadata.labels);
    assert_eq!(n.metadata.annotations, node_before.metadata.annotations);
    assert_eq!(
        find(&csi_node(r).await.unwrap(), "a.csi.example.com"),
        Some(a.to_csi_node_driver())
    );

    // A valid immutable change whose re-add keeps failing: the first PUT
    // (removal) passes, every re-add attempt fails, then the restore passes.
    let a3 = registered(
        "a.csi.example.com",
        "a-3",
        Some(3),
        &[(TOPO, "z1"), (NEW_TOPO, "r9")],
    );
    let attempts = usize::try_from(WRITE_ATTEMPTS).unwrap();
    faults.script(
        std::iter::once(Fault::Pass).chain(std::iter::repeat_n(Fault::Transport, attempts)),
    );
    let err = Box::pin(sync.install(&a3))
        .await
        .expect_err("re-add keeps failing");
    assert!(err.is_transient(), "{err}");
    let c = csi_node(r).await.unwrap();
    assert_eq!(
        find(&c, "a.csi.example.com"),
        Some(a.to_csi_node_driver()),
        "previous entry restored"
    );
    assert_eq!(names(&c), names(&published));
    assert_eq!(find(&c, BUILTIN), Some(builtin));
    let n = node(r).await.unwrap();
    assert_eq!(
        node_ids(&n).get("a.csi.example.com").map(String::as_str),
        Some("a-1"),
        "nodeid entry reverted"
    );
    assert_eq!(label(&n, NEW_TOPO), None, "added topology label reverted");
    assert_eq!(label(&n, TOPO).as_deref(), Some("z1"), "kept label stays");

    handle.shutdown().await.unwrap();
}

/// Astra R1 P2-2 / P2-3: a `CSINode` missing its `Node` owner reference
/// gets it on the next write (unrelated owner references kept); `413` is a
/// definite failure (one attempt, not transient).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn owner_reference_is_reconciled_and_413_is_permanent() {
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = start_server(dir.path()).await;
    let r = &remote;
    let faults = Arc::new(Faults::default());
    let client = Racing {
        inner: handle.loopback(),
        faults: Arc::clone(&faults),
    };
    let registry = CsiPluginRegistry::new();
    let sync = CsiNodeSync::new(client, NODE, registry.clone()).unwrap();
    let a = registered("a.csi.example.com", "a-1", None, &[]);
    registry.register(a.clone());
    assert!(Box::pin(sync.install(&a)).await.expect("install a"));

    // Strip the Node owner, plant an unrelated one.
    let ns = remote
        .get_typed::<Kube<Namespace>>(
            &admin(),
            NamespaceScope::Cluster,
            "default",
            &GetOptions::default(),
        )
        .await
        .expect("default namespace");
    let unrelated = OwnerReference {
        api_version: "v1".to_owned(),
        kind: "Namespace".to_owned(),
        name: "default".to_owned(),
        uid: ns.0.metadata.uid.clone(),
        ..OwnerReference::default()
    };
    let mut c = csi_node(r).await.unwrap();
    c.metadata.owner_references = vec![unrelated.clone()];
    remote
        .update_typed(&admin(), &Kube::new(c), &UpdateOptions::default())
        .await
        .expect("strip owner");

    // Nothing else to change: the owner fix alone is a write.
    assert!(Box::pin(sync.install(&a)).await.expect("owner fix"));
    let n = node(r).await.unwrap();
    let c = csi_node(r).await.unwrap();
    let refs = &c.metadata.owner_references;
    assert!(refs.contains(&unrelated), "{refs:?}");
    assert!(
        refs.iter()
            .any(|o| o.kind == "Node" && o.name == NODE && o.uid == n.metadata.uid),
        "{refs:?}"
    );
    assert_eq!(refs.len(), 2, "{refs:?}");
    assert!(
        !Box::pin(sync.install(&a)).await.unwrap(),
        "converged: no further write"
    );

    // 413 on the CSINode write: one attempt, definite; the Node change of
    // this install is reverted.
    let updates = faults.updates.load(Ordering::SeqCst);
    faults.script([Fault::Status(413)]);
    let big = registered("big.csi.example.com", "big-1", None, &[]);
    let err = Box::pin(sync.install(&big)).await.expect_err("413");
    assert!(!err.is_transient(), "{err}");
    assert_eq!(faults.updates.load(Ordering::SeqCst), updates + 1);
    assert!(!names(&csi_node(r).await.unwrap()).contains("big.csi.example.com"));
    assert!(!node_ids(&node(r).await.unwrap()).contains_key("big.csi.example.com"));

    handle.shutdown().await.unwrap();
}
