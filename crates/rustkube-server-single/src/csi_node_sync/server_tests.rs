//! [`CsiNodeSync`] against the shipped server (real apiserver validation,
//! Node authorizer, `NodeRestriction`, `resourceVersion` conflicts) through
//! a fault-injecting wrapper of the loopback: racing writers (genuine
//! `409 Conflict`), outages and `413` never drop or corrupt other drivers'
//! entries; invalid candidates and immutable changes are refused before
//! anything is written; unregistered entries are never pruned; the loop
//! never re-applies an older registration over a newer publication; the
//! `Node` owner reference is reconciled. (Crate-internal:
//! [`CsiNodeSync::new`] only accepts arbitrary clients inside the crate.)

#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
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
use rk_csi_node::{
    CsiNodeClient, CsiPluginRegistry, NodeCapabilities, RegisteredCsiDriver, RegistrationHook,
    RegistryEvent,
};
use tempfile::TempDir;

use super::{BuiltinDriverState, CsiNodeSync, UninstallOutcome, builtin_driver_entry};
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

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

/// Upstream kubelet's `annotationKeyNodeID` (spelled out, not the crate
/// constant: the negative control runs these tests on the unfixed base).
const NODE_ID_KEY: &str = "csi.volume.kubernetes.io/nodeid";

/// The `Node`'s driver → `nodeID` annotation map (empty when absent).
fn node_ids(n: &Node) -> BTreeMap<String, String> {
    n.metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(NODE_ID_KEY))
        .map(|v| serde_json::from_str(v).expect("nodeid annotation is a JSON map"))
        .unwrap_or_default()
}

fn label(n: &Node, key: &str) -> Option<String> {
    n.metadata.labels.as_ref().and_then(|l| l.get(key)).cloned()
}

/// Admin JSON merge patch of the `Node` (no `resourceVersion`: never
/// conflicts with the fake kubelet's status writes).
async fn admin_patch_node(r: &RemoteClient, patch: serde_json::Value) {
    r.patch_typed::<Kube<Node>>(
        &admin(),
        NamespaceScope::Cluster,
        NODE,
        PatchBody::merge_patch(patch.to_string().into_bytes()),
        &PatchOptions::default(),
    )
    .await
    .expect("admin patch of the Node");
}

/// Starts the server (fake runtime: no kubelet-side sync of its own;
/// controllers on: the built-in provisioner publishes its `CSINode` entry)
/// and waits for the Node and that entry.
async fn start_server(data: &Path) -> (ServerHandle, RemoteClient, CSINodeDriver) {
    Box::pin(start_server_with(data, false)).await
}

/// [`start_server`] with agent join when `join`: the Node authorizer then
/// serves every `system:node:<name>`, so syncs of other (admin-created)
/// nodes, which no provisioner serves, can run.
async fn start_server_with(data: &Path, join: bool) -> (ServerHandle, RemoteClient, CSINodeDriver) {
    let mut cfg = ServerConfig::for_tests(data);
    if join {
        cfg.agent_join = Some(crate::AgentJoin::default());
    }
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

#[derive(Default)]
struct Faults {
    /// Racing writes still to inject before `csinodes` updates.
    races: AtomicUsize,
    /// Racing writes performed.
    raced: AtomicUsize,
    /// Fail every `csinodes` update with a transport error.
    outage: AtomicBool,
    /// HTTP status codes failing the next `csinodes` updates.
    script: Mutex<VecDeque<i32>>,
    /// `csinodes` update attempts that reached the wrapper.
    updates: AtomicUsize,
    /// Create / update / patch attempts of any resource.
    writes: AtomicUsize,
    /// Merge patches applied to the `Node` (as the node) right before the
    /// next `nodes/status` patches (after their `GET`: a genuine `409`).
    node_races: Mutex<VecDeque<serde_json::Value>>,
    /// Fail every `nodes/status` patch with a transport error.
    node_outage: AtomicBool,
    /// `Some(n)`: `n` more `nodes/status` patches succeed (a retried
    /// conflict does not count), every later one fails with a transport
    /// error (until reset).
    node_outage_after: Mutex<Option<usize>>,
    /// `nodes/status` patch attempts that reached the wrapper.
    node_patches: AtomicUsize,
    /// `csinodes` updates hang (never answer) while set.
    stall_csinode: AtomicBool,
    /// The next `csinodes` update (once past the script) is held: see
    /// [`Racing::held`].
    barrier: AtomicBool,
    /// Likewise the next `csinodes` creation (once past the script).
    create_barrier: AtomicBool,
    /// Likewise the next `nodes/status` patch.
    node_barrier: AtomicBool,
    barrier_arrived: tokio::sync::Notify,
    barrier_release: tokio::sync::Notify,
    /// Fires once a held write completed.
    held_landed: tokio::sync::Notify,
    /// Whether the last held or late write succeeded (it must not be
    /// refused, e.g. by a write it raced, for its test to mean anything).
    landed_ok: AtomicBool,
    /// The next `csinodes` update answers an uncertain `504` at once and is
    /// dispatched only on [`Self::barrier_release`] (a queued write that
    /// commits after its request ended); [`Self::late_landed`] then fires.
    late: AtomicBool,
    late_landed: tokio::sync::Notify,
    /// HTTP status codes failing the next `csinodes` `GET`s.
    get_script: Mutex<VecDeque<i32>>,
}

fn status_error(code: i32, reason: &str) -> ClientError {
    ClientError::from_status(rk_api_meta::Status {
        code,
        reason: reason.to_owned(),
        message: format!("scripted HTTP {code}"),
        ..rk_api_meta::Status::default()
    })
}

impl Faults {
    fn fail_next_with(&self, code: i32) {
        self.script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(code);
    }

    fn next_scripted(&self) -> Option<ClientError> {
        let code = self
            .script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()?;
        Some(status_error(code, "RequestEntityTooLarge"))
    }

    fn fail_next_csinode_get_with(&self, code: i32) {
        self.get_script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(code);
    }

    fn next_get_scripted(&self) -> Option<ClientError> {
        let code = self
            .get_script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()?;
        Some(status_error(code, "InternalError"))
    }

    fn node_outage_after(&self, n: Option<usize>) {
        *self
            .node_outage_after
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = n;
    }

    /// Whether this `nodes/status` patch falls in an outage.
    fn node_down(&self) -> bool {
        if self.node_outage.load(Ordering::SeqCst) {
            return true;
        }
        let mut after = self
            .node_outage_after
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *after == Some(0)
    }

    /// Counts a successful `nodes/status` patch against
    /// [`Self::node_outage_after`].
    fn node_patched(&self) {
        let mut after = self
            .node_outage_after
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = after.as_mut() {
            *n = n.saturating_sub(1);
        }
    }

    fn writes(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }

    fn updates(&self) -> usize {
        self.updates.load(Ordering::SeqCst)
    }

    fn race_node_with(&self, patch: serde_json::Value) {
        self.node_races
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(patch);
    }

    fn next_node_race(&self) -> Option<serde_json::Value> {
        self.node_races
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
    }

    fn node_patches(&self) -> usize {
        self.node_patches.load(Ordering::SeqCst)
    }
}

type TestSync = CsiNodeSync<Racing<crate::audit::AuditingLoopback>>;

fn racing_sync(handle: &ServerHandle) -> (Arc<Faults>, CsiPluginRegistry, TestSync) {
    racing_sync_for(handle, NODE)
}

/// [`racing_sync`] of node `node`.
fn racing_sync_for(
    handle: &ServerHandle,
    node: &str,
) -> (Arc<Faults>, CsiPluginRegistry, TestSync) {
    let faults = Arc::new(Faults::default());
    let client = Racing {
        inner: handle.loopback(),
        faults: Arc::clone(&faults),
    };
    let registry = CsiPluginRegistry::new();
    let sync = CsiNodeSync::new(client, node, registry.clone()).unwrap();
    (faults, registry, sync)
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

impl<C> Racing<C> {
    /// A held write: dispatched as its own task (like a write queued in the
    /// store's writer, it completes even if the caller's future is
    /// dropped), which signals [`Faults::barrier_arrived`] and runs `write`
    /// only on [`Faults::barrier_release`] ([`Faults::held_landed`] then
    /// fires); the caller awaits its outcome.
    async fn held<T, W>(&self, write: W) -> Result<T, ClientError>
    where
        T: Send + 'static,
        W: Future<Output = Result<T, ClientError>> + Send + 'static,
    {
        let faults = Arc::clone(&self.faults);
        let task = tokio::spawn(async move {
            faults.barrier_arrived.notify_one();
            faults.barrier_release.notified().await;
            let outcome = write.await;
            faults.landed_ok.store(outcome.is_ok(), Ordering::SeqCst);
            faults.held_landed.notify_one();
            outcome
        });
        match task.await {
            Ok(r) => r,
            Err(e) => Err(ClientError::transport(format!("held write task: {e}"))),
        }
    }
}

impl<C: RkClient + Clone + Send + Sync + 'static> RkClient for Racing<C> {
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
        let scripted = if target.gvr.resource == "csinodes" {
            self.faults.next_get_scripted()
        } else {
            None
        };
        let get = self.inner.get(ctx, target, opts);
        async move {
            if let Some(e) = scripted {
                return Err(e);
            }
            get.await
        }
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
        let csinodes = collection.gvr.resource == "csinodes";
        async move {
            if csinodes {
                if self.faults.outage.load(Ordering::SeqCst) {
                    return Err(ClientError::transport("simulated apiserver outage"));
                }
                if let Some(e) = self.faults.next_scripted() {
                    return Err(e);
                }
                if self.faults.create_barrier.swap(false, Ordering::SeqCst) {
                    let (inner, ctx, collection, opts) = (
                        self.inner.clone(),
                        ctx.clone(),
                        collection.clone(),
                        opts.clone(),
                    );
                    return self
                        .held(async move { inner.create(&ctx, &collection, body, &opts).await })
                        .await;
                }
            }
            self.inner.create(ctx, collection, body, opts).await
        }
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
                if self.faults.stall_csinode.load(Ordering::SeqCst) {
                    std::future::pending::<()>().await;
                }
                if self.faults.late.swap(false, Ordering::SeqCst) {
                    let (inner, ctx, target, opts, faults) = (
                        self.inner.clone(),
                        ctx.clone(),
                        target.clone(),
                        opts.clone(),
                        Arc::clone(&self.faults),
                    );
                    drop(tokio::spawn(async move {
                        faults.barrier_release.notified().await;
                        let landed = inner.update(&ctx, &target, body, &opts).await;
                        faults.landed_ok.store(landed.is_ok(), Ordering::SeqCst);
                        faults.late_landed.notify_one();
                    }));
                    return Err(status_error(504, "Timeout"));
                }
                if self.faults.outage.load(Ordering::SeqCst) {
                    return Err(ClientError::transport("simulated apiserver outage"));
                }
                if let Some(e) = self.faults.next_scripted() {
                    return Err(e);
                }
                if self.faults.barrier.swap(false, Ordering::SeqCst) {
                    let (inner, ctx, target, opts) = (
                        self.inner.clone(),
                        ctx.clone(),
                        target.clone(),
                        opts.clone(),
                    );
                    return self
                        .held(async move { inner.update(&ctx, &target, body, &opts).await })
                        .await;
                }
                #[allow(deprecated)]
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
        self.faults.writes.fetch_add(1, Ordering::SeqCst);
        let nodes = target.gvr.resource == "nodes";
        async move {
            if nodes {
                self.faults.node_patches.fetch_add(1, Ordering::SeqCst);
                if self.faults.node_down() {
                    return Err(ClientError::transport("simulated Node patch outage"));
                }
                if self.faults.node_barrier.swap(false, Ordering::SeqCst) {
                    let (inner, ctx, target, subresource, opts) = (
                        self.inner.clone(),
                        ctx.clone(),
                        target.clone(),
                        subresource.clone(),
                        opts.clone(),
                    );
                    return self
                        .held(async move {
                            inner
                                .patch_subresource(&ctx, &target, &subresource, patch, &opts)
                                .await
                        })
                        .await;
                }
                if let Some(race) = self.faults.next_node_race() {
                    // As the node itself (the loopback authorizes the
                    // context identity): allowed labels / annotations.
                    self.inner
                        .patch_typed::<Kube<Node>>(
                            ctx,
                            NamespaceScope::Cluster,
                            &target.name,
                            PatchBody::merge_patch(race.to_string().into_bytes()),
                            &PatchOptions::default(),
                        )
                        .await?;
                }
            }
            let outcome = self
                .inner
                .patch_subresource(ctx, target, subresource, patch, opts)
                .await;
            if nodes && outcome.is_ok() {
                self.faults.node_patched();
            }
            outcome
        }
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
    let (handle, remote, builtin) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let (faults, registry, sync) = racing_sync(&handle);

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
    assert!(faults.updates() >= 3, "retried after 409s");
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

    // 2. A new attach limit: one in-place write (`allocatable` is mutable).
    let a5 = registered(
        "a.csi.example.com",
        "a-1",
        Some(5),
        &[("topology.example.com/rack", "r1")],
    );
    registry.register(a5.clone());
    let updates = faults.updates();
    assert!(Box::pin(sync.install(&a5)).await.expect("allocatable"));
    assert_eq!(faults.updates(), updates + 1, "a single write");
    let c = csi_node(r).await.unwrap();
    assert_eq!(find(&c, "a.csi.example.com"), Some(a5.to_csi_node_driver()));
    assert_eq!(find(&c, BUILTIN), Some(builtin.clone()));

    // 3. A new node id (immutable): refused, nothing written, the published
    //    entry stays.
    let writes = faults.writes();
    let a2 = registered(
        "a.csi.example.com",
        "a-2",
        Some(5),
        &[("topology.example.com/rack", "r1")],
    );
    let err = Box::pin(sync.install(&a2))
        .await
        .expect_err("immutable change");
    assert!(!err.is_transient(), "{err}");
    assert!(err.message().contains("deregister"), "{err}");
    assert_eq!(faults.writes(), writes, "no write");
    assert_eq!(
        find(&csi_node(r).await.unwrap(), "a.csi.example.com"),
        Some(a5.to_csi_node_driver())
    );

    // 4. Apiserver outage for CSINode writes: a bounded, transient failure;
    //    CSINode untouched.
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
    faults.outage.store(false, Ordering::SeqCst);
    // F-321 A2-4: the failed attempt (no working registration) is undone
    // by the next pass: the nodeid entry its Node step wrote goes.
    assert!(node_ids(&node(r).await.unwrap()).contains_key("b.csi.example.com"));
    let errors = Box::pin(sync.pass(&mut BTreeSet::new())).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    assert!(
        !node_ids(&node(r).await.unwrap()).contains_key("b.csi.example.com"),
        "the nodeid entry written before the CSINode step is undone"
    );
    assert_eq!(csi_node(r).await.unwrap().spec, before.spec);

    // 5. Definite rejection (an invalid topology key): refused before
    //    anything is written, not transient.
    let writes = faults.writes();
    let bad = registered(
        "bad.csi.example.com",
        "x",
        None,
        &[("not a valid key!", "v")],
    );
    let err = Box::pin(sync.install(&bad))
        .await
        .expect_err("invalid topology key");
    assert!(!err.is_transient(), "{err}");
    assert_eq!(faults.writes(), writes, "no write");
    assert!(!names(&csi_node(r).await.unwrap()).contains("bad.csi.example.com"));

    // 6. Uninstall removes exactly that driver; others (built-in, racing
    //    writers' entries, other externals) stay.
    registry.register(b.clone());
    assert!(
        Box::pin(sync.install(&b))
            .await
            .expect("b after the outage")
    );
    registry.deregister("a.csi.example.com", None);
    assert_eq!(
        Box::pin(sync.uninstall("a.csi.example.com"))
            .await
            .expect("uninstall"),
        UninstallOutcome::Done { wrote: true }
    );
    let c = csi_node(r).await.unwrap();
    let expected = set(&[
        BUILTIN,
        "race-0.csi.example.com",
        "race-1.csi.example.com",
        "b.csi.example.com",
    ]);
    assert_eq!(names(&c), expected);
    assert_eq!(find(&c, BUILTIN), Some(builtin.clone()));
    // A registered driver is never uninstalled; the built-in never.
    assert_eq!(
        Box::pin(sync.uninstall("b.csi.example.com")).await.unwrap(),
        UninstallOutcome::Registered
    );
    assert_eq!(
        Box::pin(sync.uninstall(BUILTIN)).await.unwrap(),
        UninstallOutcome::Done { wrote: false }
    );

    // 7. A full pass re-applies registered drivers and removes only the
    //    drivers seen deregistering: entries of drivers that never
    //    registered here (the racing writers') are left alone.
    let mut removals = BTreeSet::new();
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    assert_eq!(names(&csi_node(r).await.unwrap()), expected);
    // F-321 A2-4-R3-2: removal is by identity, never by name: a removal
    // of a driver this sync never published nor found published (a racing
    // writer's entry) completes without touching it.
    let mut removals = BTreeSet::from(["race-0.csi.example.com".to_owned()]);
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    assert!(removals.is_empty());
    let c = csi_node(r).await.unwrap();
    assert_eq!(names(&c), expected);
    assert_eq!(find(&c, BUILTIN), Some(builtin));

    handle.shutdown().await.unwrap();
}

/// Astra R1 P1-2 / R2 P1-4 / R3 P1-1, P1-2, P2-1: an invalid candidate
/// (`nodeID` over 256 bytes) is refused before anything is written; while a
/// candidate the hook published awaits its commit, the loop never
/// re-applies the registry's older entry over it (not even after a delayed
/// `Registered` event of that older registration), and afterwards it
/// re-applies what is registered (read under the operation lock). A
/// deregistration whose event was lost (`Lagged`) is still removed; a
/// removal deferred by a pending candidate is retried once that candidate
/// is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_loop_never_republishes_an_older_registration() {
    let dir = TempDir::new().unwrap();
    let (handle, remote, builtin) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let (faults, registry, sync) = racing_sync(&handle);
    let a3 = registered("a.csi.example.com", "a-1", Some(3), &[]);
    registry.register(a3.clone());
    assert!(Box::pin(sync.install(&a3)).await.expect("install a"));

    // Oversized nodeID through the hook: refused, nothing written, not
    // left pending.
    let writes = faults.writes();
    let huge = registered("a.csi.example.com", &"x".repeat(300), Some(3), &[]);
    let st = sync
        .before_commit(Arc::new(huge))
        .await
        .expect_err("nodeID over 256 bytes");
    assert!(!st.is_transient(), "{st:?}");
    assert_eq!(faults.writes(), writes, "no write");
    assert!(!sync.inner.is_pending("a.csi.example.com"));
    assert_eq!(
        find(&csi_node(r).await.unwrap(), "a.csi.example.com"),
        Some(a3.to_csi_node_driver())
    );

    // A re-registration with a new attach limit: published by the hook,
    // not committed yet (the registry still holds the limit-3 entry).
    let a9 = Arc::new(registered("a.csi.example.com", "a-1", Some(9), &[]));
    sync.before_commit(Arc::clone(&a9))
        .await
        .expect("published");
    let want = a9.to_csi_node_driver();
    assert_eq!(
        find(&csi_node(r).await.unwrap(), "a.csi.example.com"),
        Some(want.clone())
    );
    // A background pass meanwhile leaves it alone.
    let mut removals = BTreeSet::new();
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    assert_eq!(
        find(&csi_node(r).await.unwrap(), "a.csi.example.com"),
        Some(want.clone()),
        "not overwritten by the older registration"
    );
    // A delayed `Registered` event of the older registration does not end
    // the protection of the newer, uncommitted candidate.
    sync.observe(
        RegistryEvent::Registered("a.csi.example.com".to_owned()),
        &mut removals,
    );
    assert!(sync.inner.is_pending("a.csi.example.com"));
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    assert_eq!(
        find(&csi_node(r).await.unwrap(), "a.csi.example.com"),
        Some(want.clone()),
        "attach limit 9 not overwritten by the older limit 3"
    );
    // Committed: the loop sees the event and re-applies the new entry.
    registry.register_arc(Arc::clone(&a9));
    sync.observe(
        RegistryEvent::Registered("a.csi.example.com".to_owned()),
        &mut removals,
    );
    assert!(!sync.inner.is_pending("a.csi.example.com"));
    let updates = faults.updates();
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    assert_eq!(faults.updates(), updates, "already converged");
    let c = csi_node(r).await.unwrap();
    assert_eq!(find(&c, "a.csi.example.com"), Some(want));
    assert_eq!(find(&c, BUILTIN), Some(builtin.clone()));

    // Deregistered, but the event is lost (`Lagged`: never observed): the
    // next pass still removes it, as a driver known registered earlier.
    assert!(registry.deregister("a.csi.example.com", None));
    let mut removals = BTreeSet::new();
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    assert!(removals.is_empty());
    assert!(!sync.is_known("a.csi.example.com"));
    assert!(!names(&csi_node(r).await.unwrap()).contains("a.csi.example.com"));

    // A removal while a candidate of that name awaits its commit is
    // deferred (kept for the next pass), not dropped ...
    let d = Arc::new(registered("d.csi.example.com", "d-1", None, &[]));
    sync.before_commit(Arc::clone(&d)).await.expect("published");
    assert_eq!(
        Box::pin(sync.uninstall("d.csi.example.com")).await.unwrap(),
        UninstallOutcome::Deferred
    );
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    assert_eq!(removals, set(&["d.csi.example.com"]));
    assert!(names(&csi_node(r).await.unwrap()).contains("d.csi.example.com"));
    // ... so once that candidate is gone without committing (its hook
    // failed / timed out / the grace expired), the next pass removes it.
    sync.inner.pending().remove("d.csi.example.com");
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    assert!(removals.is_empty());
    let c = csi_node(r).await.unwrap();
    assert!(!names(&c).contains("d.csi.example.com"));
    assert_eq!(find(&c, BUILTIN), Some(builtin));

    handle.shutdown().await.unwrap();
}

/// Astra R1 P2-2 / P2-3: a `CSINode` missing its `Node` owner reference
/// gets it on the next write (unrelated owner references kept); `413` is a
/// definite failure (one attempt, not transient).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn owner_reference_is_reconciled_and_413_is_permanent() {
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let (faults, registry, sync) = racing_sync(&handle);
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

    // 413 on the CSINode write: one attempt, definite (Node patch, CSINode
    // update); the nodeid entry the Node step wrote is undone by the next
    // pass.
    let (writes, updates) = (faults.writes(), faults.updates());
    faults.fail_next_with(413);
    let big = registered("big.csi.example.com", "big-1", None, &[]);
    let err = Box::pin(sync.install(&big)).await.expect_err("413");
    assert!(!err.is_transient(), "{err}");
    assert_eq!(faults.updates(), updates + 1);
    assert_eq!(faults.writes(), writes + 2);
    assert!(!names(&csi_node(r).await.unwrap()).contains("big.csi.example.com"));
    let errors = Box::pin(sync.pass(&mut BTreeSet::new())).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    assert_eq!(
        node_ids(&node(r).await.unwrap()),
        BTreeMap::from([("a.csi.example.com".to_owned(), "a-1".to_owned())])
    );

    handle.shutdown().await.unwrap();
}

/// F-321: like the kubelet's `nodeInfoManager`, installing an external
/// driver puts its `NodeGetInfo` topology segments on the `Node` as labels
/// and its `nodeID` into the `csi.volume.kubernetes.io/nodeid` annotation,
/// as `system:node:<node>` through the real Node authorizer and
/// `NodeRestriction`; a label collision or a restricted label is refused
/// with nothing written; a pass heals a removed label; uninstalling drops
/// the annotation entry (the annotation with its last entry) and keeps the
/// topology labels, as upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn topology_labels_and_node_id_annotation_follow_registration() {
    const HP_KEY: &str = "topology.hostpath.csi/node";
    const ZONE_KEY: &str = "topology.example.com/zone";
    let dir = TempDir::new().unwrap();
    let (handle, remote, builtin) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let (faults, registry, sync) = racing_sync(&handle);

    // 1. A topology-aware driver: label + annotation, then the CSINode entry.
    let hp = registered("hostpath.csi.k8s.io", NODE, Some(3), &[(HP_KEY, NODE)]);
    registry.register(hp.clone());
    assert!(Box::pin(sync.install(&hp)).await.expect("install hostpath"));
    let n = node(r).await.unwrap();
    assert_eq!(
        label(&n, HP_KEY).as_deref(),
        Some(NODE),
        "topology label on the Node"
    );
    assert_eq!(
        n.metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(NODE_ID_KEY))
            .map(String::as_str),
        Some(r#"{"hostpath.csi.k8s.io":"csi-sync-node"}"#)
    );
    let c = csi_node(r).await.unwrap();
    assert_eq!(
        find(&c, "hostpath.csi.k8s.io"),
        Some(hp.to_csi_node_driver())
    );
    assert_eq!(find(&c, BUILTIN), Some(builtin.clone()));
    // Converged: no further write.
    let writes = faults.writes();
    assert!(!Box::pin(sync.install(&hp)).await.unwrap());
    assert_eq!(faults.writes(), writes, "no write");

    // 2. A second driver without topology: its nodeid entry joins.
    let b = registered("b.csi.example.com", "b-1", None, &[]);
    registry.register(b.clone());
    assert!(Box::pin(sync.install(&b)).await.expect("install b"));
    let ids = node_ids(&node(r).await.unwrap());
    assert_eq!(
        ids,
        BTreeMap::from([
            ("b.csi.example.com".to_owned(), "b-1".to_owned()),
            ("hostpath.csi.k8s.io".to_owned(), NODE.to_owned()),
        ])
    );

    // 3. Collision: the Node already carries the key with another value.
    //    Refused (definite), nothing written: no label change, no nodeid
    //    entry, no CSINode entry.
    admin_patch_node(
        r,
        serde_json::json!({"metadata": {"labels": {ZONE_KEY: "z1"}}}),
    )
    .await;
    let writes = faults.writes();
    let z = registered("z.csi.example.com", "z-1", None, &[(ZONE_KEY, "z2")]);
    let err = Box::pin(sync.install(&z)).await.expect_err("collision");
    assert!(!err.is_transient(), "{err}");
    assert!(err.message().contains("collision"), "{err}");
    assert_eq!(faults.writes(), writes, "no write");
    let n = node(r).await.unwrap();
    assert_eq!(
        label(&n, ZONE_KEY).as_deref(),
        Some("z1"),
        "never overwritten"
    );
    assert!(!node_ids(&n).contains_key("z.csi.example.com"));
    assert!(!names(&csi_node(r).await.unwrap()).contains("z.csi.example.com"));

    // 4. A label NodeRestriction forbids the node to set: the node's own
    //    identity is refused (403, definite), nothing else written.
    let writes = faults.writes();
    let bad = registered(
        "restricted.csi.example.com",
        "x-1",
        None,
        &[("node-restriction.kubernetes.io/zone", "z1")],
    );
    let err = Box::pin(sync.install(&bad))
        .await
        .expect_err("NodeRestriction");
    assert!(!err.is_transient(), "{err}");
    assert_eq!(faults.writes(), writes + 1, "the refused patch only");
    let n = node(r).await.unwrap();
    assert_eq!(label(&n, "node-restriction.kubernetes.io/zone"), None);
    assert!(!node_ids(&n).contains_key("restricted.csi.example.com"));
    assert!(!names(&csi_node(r).await.unwrap()).contains("restricted.csi.example.com"));

    // 5. F-321 A2-2: labels are written by registrations only. A label an
    //    admin removes stays removed across events and passes (which keep
    //    the CSINode and nodeid entries converged); a fresh registration
    //    publishes it again (upstream re-evaluates on registration).
    admin_patch_node(
        r,
        serde_json::json!({"metadata": {"labels": {HP_KEY: null}}}),
    )
    .await;
    let mut removals = BTreeSet::new();
    for _ in 0..2 {
        sync.observe(
            RegistryEvent::Registered("hostpath.csi.k8s.io".to_owned()),
            &mut removals,
        );
        let errors = Box::pin(sync.pass(&mut removals)).await;
        assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    }
    let n = node(r).await.unwrap();
    assert_eq!(label(&n, HP_KEY), None, "an admin removal sticks");
    assert!(node_ids(&n).contains_key("hostpath.csi.k8s.io"));
    assert!(Box::pin(sync.install(&hp)).await.expect("register again"));
    assert_eq!(
        label(&node(r).await.unwrap(), HP_KEY).as_deref(),
        Some(NODE)
    );
    // A shared, admin-supplied zone a driver also reports: deleted after
    // the registration, it stays deleted.
    let shared = registered("shared.csi.example.com", "s-1", None, &[(ZONE_KEY, "z1")]);
    registry.register(shared.clone());
    assert!(
        Box::pin(sync.install(&shared))
            .await
            .expect("install shared")
    );
    admin_patch_node(
        r,
        serde_json::json!({"metadata": {"labels": {ZONE_KEY: null}}}),
    )
    .await;
    for _ in 0..2 {
        sync.observe(
            RegistryEvent::Registered("shared.csi.example.com".to_owned()),
            &mut removals,
        );
        let errors = Box::pin(sync.pass(&mut removals)).await;
        assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    }
    assert_eq!(label(&node(r).await.unwrap(), ZONE_KEY), None);
    assert!(registry.deregister("shared.csi.example.com", None));
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());

    // 6. Uninstall: the CSINode entry and the nodeid entry go, the topology
    //    label stays (upstream `UninstallCSIDriver`).
    assert!(registry.deregister("hostpath.csi.k8s.io", None));
    assert_eq!(
        Box::pin(sync.uninstall("hostpath.csi.k8s.io"))
            .await
            .unwrap(),
        UninstallOutcome::Done { wrote: true }
    );
    let n = node(r).await.unwrap();
    assert_eq!(
        node_ids(&n),
        BTreeMap::from([("b.csi.example.com".to_owned(), "b-1".to_owned())])
    );
    assert_eq!(label(&n, HP_KEY).as_deref(), Some(NODE), "labels stay");
    assert!(!names(&csi_node(r).await.unwrap()).contains("hostpath.csi.k8s.io"));

    // 7. The last entry: the annotation itself is removed.
    assert!(registry.deregister("b.csi.example.com", None));
    assert_eq!(
        Box::pin(sync.uninstall("b.csi.example.com")).await.unwrap(),
        UninstallOutcome::Done { wrote: true }
    );
    let n = node(r).await.unwrap();
    assert!(
        n.metadata
            .annotations
            .as_ref()
            .is_none_or(|a| !a.contains_key(NODE_ID_KEY)),
        "annotation removed with its last entry"
    );
    assert_eq!(find(&csi_node(r).await.unwrap(), BUILTIN), Some(builtin));

    handle.shutdown().await.unwrap();
}

/// The `Node`'s nodeid annotation value with `extra` added (sorted keys).
fn ids_with(n: &Node, extra: &[(&str, &str)]) -> String {
    let mut ids = node_ids(n);
    for (k, v) in extra {
        ids.insert((*k).to_owned(), (*v).to_owned());
    }
    serde_json::to_string(&ids).unwrap()
}

/// F-321 A2-5: the `nodes/status` patch carries the read
/// `resourceVersion`. A concurrent edit between the `GET` and the `PATCH`
/// (a genuine `409`) is retried on fresh state: another driver's nodeid
/// entry written meanwhile is kept, and a conflicting label that appeared
/// meanwhile is refused with nothing published.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_patch_conflicts_retry_on_fresh_state() {
    const RACK_KEY: &str = "topology.example.com/rack";
    let dir = TempDir::new().unwrap();
    let (handle, remote, builtin) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let (faults, registry, sync) = racing_sync(&handle);

    // 1. A concurrent nodeid map edit (another driver's entry) lands after
    //    our GET: 409, re-read, both entries survive.
    let n = node(r).await.unwrap();
    faults.race_node_with(serde_json::json!({"metadata": {"annotations": {
        NODE_ID_KEY: ids_with(&n, &[("other.csi.example.com", "o-1")]),
    }}}));
    let p = registered("p.csi.example.com", "p-1", None, &[(RACK_KEY, "r1")]);
    registry.register(p.clone());
    let patches = faults.node_patches();
    assert!(
        Box::pin(sync.install(&p))
            .await
            .expect("install despite 409")
    );
    assert_eq!(faults.node_patches(), patches + 2, "409, then the retry");
    let n = node(r).await.unwrap();
    assert_eq!(
        node_ids(&n),
        BTreeMap::from([
            ("other.csi.example.com".to_owned(), "o-1".to_owned()),
            ("p.csi.example.com".to_owned(), "p-1".to_owned()),
        ])
    );
    assert_eq!(label(&n, RACK_KEY).as_deref(), Some("r1"));
    assert_eq!(
        find(&csi_node(r).await.unwrap(), "p.csi.example.com"),
        Some(p.to_csi_node_driver())
    );

    // 2. A conflicting label appears after our GET: 409, re-read, the
    //    collision is refused and nothing of the candidate is published.
    const ZONE_KEY: &str = "topology.example.com/zone";
    faults.race_node_with(serde_json::json!({"metadata": {"labels": {ZONE_KEY: "admin"}}}));
    let q = registered("q.csi.example.com", "q-1", None, &[(ZONE_KEY, "q1")]);
    let err = Box::pin(sync.install(&q)).await.expect_err("collision");
    assert!(!err.is_transient(), "{err}");
    assert!(err.message().contains("collision"), "{err}");
    let n = node(r).await.unwrap();
    assert_eq!(label(&n, ZONE_KEY).as_deref(), Some("admin"));
    assert!(!node_ids(&n).contains_key("q.csi.example.com"));
    let c = csi_node(r).await.unwrap();
    assert!(!names(&c).contains("q.csi.example.com"));
    assert_eq!(find(&c, BUILTIN), Some(builtin));

    handle.shutdown().await.unwrap();
}

/// Publishes `x` (with a zone label) and `y` from a first process
/// lifetime (its sync dropped: a restart follows).
async fn first_lifetime(handle: &ServerHandle) -> (RegisteredCsiDriver, RegisteredCsiDriver) {
    let (_, registry1, sync1) = racing_sync(handle);
    let x = registered("x.csi.example.com", "x-1", None, &[(RESTART_ZONE, "z1")]);
    let y = registered("y.csi.example.com", "y-1", None, &[]);
    for d in [&x, &y] {
        registry1.register(d.clone());
        assert!(Box::pin(sync1.install(d)).await.expect("install"));
    }
    (x, y)
}

const RESTART_ZONE: &str = "topology.example.com/zone";

/// F-321 A2-3: like upstream `RegisterPlugin` (which uninstalls a driver
/// whose install failed), a re-registration after a restart that is
/// refused (a label an admin changed meanwhile now collides) leaves no
/// stale advertisement: the loop removes the persisted CSINode entry,
/// then the nodeid entry. Labels and unrelated entries stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_re_registration_after_restart_is_unpublished() {
    let dir = TempDir::new().unwrap();
    let (handle, remote, builtin) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let (x, y) = Box::pin(first_lifetime(&handle)).await;

    admin_patch_node(
        r,
        serde_json::json!({"metadata": {"labels": {RESTART_ZONE: "z9"}}}),
    )
    .await;
    let (_, _registry, sync) = racing_sync(&handle);
    let st = sync
        .before_commit(Arc::new(x.clone()))
        .await
        .expect_err("collision on re-registration");
    assert!(!st.is_transient(), "{st:?}");
    assert!(find(&csi_node(r).await.unwrap(), "x.csi.example.com").is_some());
    let errors = Box::pin(sync.pass(&mut BTreeSet::new())).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    let c = csi_node(r).await.unwrap();
    assert!(
        !names(&c).contains("x.csi.example.com"),
        "stale CSINode entry of the refused driver removed"
    );
    assert_eq!(find(&c, "y.csi.example.com"), Some(y.to_csi_node_driver()));
    assert_eq!(find(&c, BUILTIN), Some(builtin));
    let n = node(r).await.unwrap();
    assert_eq!(
        node_ids(&n),
        BTreeMap::from([("y.csi.example.com".to_owned(), "y-1".to_owned())])
    );
    assert_eq!(
        label(&n, RESTART_ZONE).as_deref(),
        Some("z9"),
        "labels stay"
    );

    handle.shutdown().await.unwrap();
}

/// F-321 A2-4: cleanup never depends on the hook future: a hook cancelled
/// between its Node and CSINode writes, and an undo that fails at first,
/// are both unpublished by the loop (retried until done); a failed attempt
/// replaced by a working registration before the loop runs keeps the
/// replacement.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_and_failed_attempts_are_unpublished_by_the_loop() {
    let dir = TempDir::new().unwrap();
    let (handle, remote, builtin) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let (faults, registry, sync) = racing_sync(&handle);
    let mut removals = BTreeSet::new();
    // 1. A hook cancelled (timed out) between its Node write and its
    //    CSINode write: the nodeid entry it wrote is removed by the loop,
    //    though the hook never ran its error path.
    let z = registered("z.csi.example.com", "z-1", None, &[]);
    faults.stall_csinode.store(true, Ordering::SeqCst);
    let hook = sync.before_commit(Arc::new(z));
    assert!(
        tokio::time::timeout(Duration::from_secs(2), hook)
            .await
            .is_err(),
        "the stalled hook is cancelled"
    );
    faults.stall_csinode.store(false, Ordering::SeqCst);
    assert!(node_ids(&node(r).await.unwrap()).contains_key("z.csi.example.com"));
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    assert!(!node_ids(&node(r).await.unwrap()).contains_key("z.csi.example.com"));

    // 2. The undo fails at first (Node patches unavailable): kept and
    //    retried until it succeeds.
    faults.fail_next_with(413);
    let w = registered("w.csi.example.com", "w-1", None, &[]);
    assert!(sync.before_commit(Arc::new(w)).await.is_err());
    assert!(node_ids(&node(r).await.unwrap()).contains_key("w.csi.example.com"));
    faults.node_outage.store(true, Ordering::SeqCst);
    let errors = Box::pin(sync.pass(&mut removals)).await;
    let e = errors.get("w.csi.example.com").expect("undo failed");
    assert!(e.is_transient(), "{e}");
    assert!(removals.contains("w.csi.example.com"), "kept for retry");
    faults.node_outage.store(false, Ordering::SeqCst);
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    assert!(!node_ids(&node(r).await.unwrap()).contains_key("w.csi.example.com"));

    // 3. A failed attempt replaced by a working registration before the
    //    loop runs: the replacement is kept.
    faults.fail_next_with(413);
    let v1 = registered("v.csi.example.com", "v-1", None, &[]);
    assert!(sync.before_commit(Arc::new(v1)).await.is_err());
    let v2 = Arc::new(registered("v.csi.example.com", "v-2", None, &[]));
    sync.before_commit(Arc::clone(&v2)).await.expect("v-2");
    registry.register_arc(Arc::clone(&v2));
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    assert_eq!(
        find(&csi_node(r).await.unwrap(), "v.csi.example.com"),
        Some(v2.to_csi_node_driver())
    );
    assert_eq!(
        node_ids(&node(r).await.unwrap()).get("v.csi.example.com"),
        Some(&"v-2".to_owned())
    );

    assert_eq!(find(&csi_node(r).await.unwrap(), BUILTIN), Some(builtin));

    handle.shutdown().await.unwrap();
}

/// F-321 A2-3 / A2-4: state does not survive a restart, so once the
/// start-up grace has passed, published external drivers (CSINode entries
/// and nodeid entries, an interrupted publication included) that did not
/// register again are removed; within the grace they stay. Labels and the
/// built-in entry always stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unregistered_publications_are_removed_after_the_startup_grace() {
    let dir = TempDir::new().unwrap();
    let (handle, remote, builtin) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let (_x, y) = Box::pin(first_lifetime(&handle)).await;
    // An interrupted publication: a nodeid entry without a CSINode entry.
    let n = node(r).await.unwrap();
    admin_patch_node(
        r,
        serde_json::json!({"metadata": {"annotations": {
            NODE_ID_KEY: ids_with(&n, &[("orphan.csi.example.com", "o-1")]),
        }}}),
    )
    .await;

    // Within the grace: nothing is removed.
    let (_, _registry, sync) = racing_sync(&handle);
    let errors = Box::pin(sync.pass(&mut BTreeSet::new())).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    let n = node(r).await.unwrap();
    assert!(node_ids(&n).contains_key("orphan.csi.example.com"));
    assert!(names(&csi_node(r).await.unwrap()).contains("x.csi.example.com"));
    drop(sync);

    // Past the grace: y registered again and stays; x and the orphan go.
    let (_, registry, sync) = racing_sync(&handle);
    let sync = sync.with_startup_grace(Duration::ZERO);
    registry.register(y.clone());
    let errors = Box::pin(sync.pass(&mut BTreeSet::new())).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    let c = csi_node(r).await.unwrap();
    assert_eq!(names(&c), set(&[BUILTIN, "y.csi.example.com"]));
    assert_eq!(find(&c, BUILTIN), Some(builtin));
    let n = node(r).await.unwrap();
    assert_eq!(
        node_ids(&n),
        BTreeMap::from([("y.csi.example.com".to_owned(), "y-1".to_owned())])
    );
    assert_eq!(
        label(&n, RESTART_ZONE).as_deref(),
        Some("z1"),
        "labels stay"
    );

    handle.shutdown().await.unwrap();
}

/// RC16FC-01-B: with the node's built-in driver ready
/// ([`CsiNodeSync::with_builtin_driver`]) each pass publishes the built-in
/// entry itself (the provisioner's exact entry), healing its removal while
/// external entries stay; without it the pass never writes that entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ready_builtin_driver_is_published_by_the_pass() {
    let dir = TempDir::new().unwrap();
    let (handle, remote, builtin) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let (_, registry, sync) = racing_sync(&handle);
    let a = registered("a.csi.example.com", "a-1", Some(2), &[]);
    registry.register(a.clone());
    assert!(Box::pin(sync.install(&a)).await.expect("install a"));

    let strip_builtin = || async move {
        let mut c = csi_node(r).await.unwrap();
        c.spec.drivers = Some(
            drivers(&c)
                .into_iter()
                .filter(|d| d.name != BUILTIN)
                .collect(),
        );
        r.update_typed(&admin(), &Kube::new(c), &UpdateOptions::default())
            .await
            .expect("remove the built-in entry");
    };

    // Not ready: the built-in entry is never written by the node's sync.
    strip_builtin().await;
    let errors = Box::pin(sync.pass(&mut BTreeSet::new())).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());

    // Ready: published (and healed) right in the pass, `a` kept.
    let sync = sync.with_builtin_driver(BuiltinDriverState::Ready);
    strip_builtin().await;
    let errors = Box::pin(sync.pass(&mut BTreeSet::new())).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    let c = csi_node(r).await.unwrap();
    assert_eq!(find(&c, BUILTIN), Some(builtin.clone()));
    assert_eq!(find(&c, "a.csi.example.com"), Some(a.to_csi_node_driver()));
    let errors = Box::pin(sync.pass(&mut BTreeSet::new())).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    assert_eq!(
        names(&csi_node(r).await.unwrap()),
        set(&[BUILTIN, "a.csi.example.com"])
    );

    handle.shutdown().await.unwrap();
}

// --------------------------------------------- built-in entry (RC16FC-01-B)

async fn csi_node_named(r: &RemoteClient, name: &str) -> Option<CSINode> {
    match r
        .get_typed::<Kube<CSINode>>(
            &admin(),
            NamespaceScope::Cluster,
            name,
            &GetOptions::default(),
        )
        .await
    {
        Ok(c) => Some(c.0),
        Err(e) if e.is_not_found() => None,
        Err(e) => panic!("get CSINode {name}: {e}"),
    }
}

/// An admin-created `Node` `name` (a joined node no provisioner serves)
/// and a racing sync for it; needs an agent-join server.
async fn other_node_sync(
    handle: &ServerHandle,
    r: &RemoteClient,
    name: &str,
) -> (Arc<Faults>, CsiPluginRegistry, TestSync) {
    r.create_typed(
        &admin(),
        &Kube::new(Node {
            metadata: rk_api_meta::ObjectMeta {
                name: name.to_owned(),
                ..rk_api_meta::ObjectMeta::default()
            },
            ..Node::default()
        }),
        &CreateOptions::default(),
    )
    .await
    .expect("create the Node");
    racing_sync_for(handle, name)
}

/// Replaces `CSINode/<name>` (as an admin) by one listing `drivers`: what an
/// earlier boot, another writer or a recreated object left behind.
async fn admin_replace_csi_node(r: &RemoteClient, name: &str, drivers: Vec<CSINodeDriver>) {
    match r
        .delete_typed::<Kube<CSINode>>(
            &admin(),
            NamespaceScope::Cluster,
            name,
            &DeleteOptions::default(),
        )
        .await
    {
        Ok(_) => {}
        Err(e) if e.is_not_found() => {}
        Err(e) => panic!("delete CSINode {name}: {e}"),
    }
    let obj = CSINode {
        type_meta: rk_api_meta::TypeMeta {
            api_version: "storage.k8s.io/v1".to_owned(),
            kind: "CSINode".to_owned(),
        },
        metadata: rk_api_meta::ObjectMeta {
            name: name.to_owned(),
            ..rk_api_meta::ObjectMeta::default()
        },
        spec: rk_api_storage::CSINodeSpec {
            drivers: Some(drivers),
        },
        ..CSINode::default()
    };
    r.create_typed(&admin(), &Kube::new(obj), &CreateOptions::default())
        .await
        .expect("create the CSINode");
}

/// One pass converges `CSINode/<name>` to exactly `want` (by name), and the
/// next pass writes nothing.
async fn assert_pass_converges(
    sync: &TestSync,
    faults: &Faults,
    r: &RemoteClient,
    name: &str,
    want: &[CSINodeDriver],
) {
    let errors = Box::pin(sync.pass(&mut BTreeSet::new())).await;
    assert!(errors.is_empty(), "{errors:?}");
    let c = csi_node_named(r, name).await.expect("CSINode");
    let mut have = drivers(&c);
    have.sort_by(|a, b| a.name.cmp(&b.name));
    let mut want = want.to_vec();
    want.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(have, want);
    let writes = faults.writes();
    let errors = Box::pin(sync.pass(&mut BTreeSet::new())).await;
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(faults.writes(), writes, "converged: no further write");
}

/// RC16FC-01-B-R3-2: a ready built-in driver converges an existing entry
/// with drift to the canonical one through the apiserver's validation:
/// `allocatable` in place (mutable); other topology keys or another `nodeID`
/// (immutable: an in-place change is refused) by removing the entry, then
/// appending the canonical one over a fresh read. The external entry stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ready_builtin_entry_converges_drift_through_api_validation() {
    const DRIFT: &str = "csi-drift-node";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server_with(dir.path(), true)).await;
    let r = &remote;
    let (faults, registry, sync) = Box::pin(other_node_sync(&handle, r, DRIFT)).await;
    let sync = sync.with_builtin_driver(BuiltinDriverState::Ready);
    let e = registered("e.csi.example.com", "e-1", Some(3), &[]);
    registry.register(e.clone());
    assert!(Box::pin(sync.install(&e)).await.expect("install e"));
    let canonical = builtin_driver_entry(DRIFT);
    let want = [canonical.clone(), e.to_csi_node_driver()];
    Box::pin(assert_pass_converges(&sync, &faults, r, DRIFT, &want)).await;

    // 1. A volume limit set on the built-in entry (a valid update).
    let mut c = csi_node_named(r, DRIFT).await.unwrap();
    for d in c.spec.drivers.iter_mut().flatten() {
        if d.name == BUILTIN {
            d.allocatable = Some(Box::new(rk_api_storage::VolumeNodeResources {
                count: Some(5),
            }));
        }
    }
    remote
        .update_typed(&admin(), &Kube::new(c), &UpdateOptions::default())
        .await
        .expect("allocatable is mutable");
    Box::pin(assert_pass_converges(&sync, &faults, r, DRIFT, &want)).await;

    // 2. A recreated CSINode: the right nodeID, bogus topology keys.
    let mut keys = canonical.clone();
    keys.topology_keys = Some(vec!["topology.example.com/zone".to_owned()]);
    Box::pin(admin_replace_csi_node(
        r,
        DRIFT,
        vec![e.to_csi_node_driver(), keys],
    ))
    .await;
    Box::pin(assert_pass_converges(&sync, &faults, r, DRIFT, &want)).await;

    // 3. An old nodeID.
    let mut old = canonical.clone();
    old.node_id = "old-node".to_owned();
    Box::pin(admin_replace_csi_node(
        r,
        DRIFT,
        vec![old, e.to_csi_node_driver()],
    ))
    .await;
    Box::pin(assert_pass_converges(&sync, &faults, r, DRIFT, &want)).await;

    handle.shutdown().await.unwrap();
}

/// RC16FC-01-B-R3-1: with the built-in driver unavailable (disabled or
/// failed to open) the pass never creates a `CSINode` for it and removes
/// the entry a ready earlier boot published (`resourceVersion`-guarded),
/// keeping the external entries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unavailable_builtin_driver_is_never_advertised() {
    const OFF: &str = "csi-off-node";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server_with(dir.path(), true)).await;
    let r = &remote;
    let (faults, _registry, sync) = Box::pin(other_node_sync(&handle, r, OFF)).await;
    let sync = sync.with_builtin_driver(BuiltinDriverState::Unavailable);
    let errors = Box::pin(sync.pass(&mut BTreeSet::new())).await;
    assert!(errors.is_empty(), "{errors:?}");
    assert!(
        csi_node_named(r, OFF).await.is_none(),
        "never created for it"
    );

    // What a ready earlier boot left: the canonical entry + an external one.
    let ext = CSINodeDriver {
        name: "e.csi.example.com".to_owned(),
        node_id: "e-1".to_owned(),
        ..CSINodeDriver::default()
    };
    Box::pin(admin_replace_csi_node(
        r,
        OFF,
        vec![builtin_driver_entry(OFF), ext.clone()],
    ))
    .await;
    Box::pin(assert_pass_converges(&sync, &faults, r, OFF, &[ext])).await;

    handle.shutdown().await.unwrap();
}

// ---------------------------------------- claims and identity (F-321 A2-4)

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

/// F-321 A2-4-R3-1: an older removal overlapping a newer attempt never
/// discards the newer attempt's cleanup. After start-up reconciliation,
/// `uninstall(x)` pauses inside its `CSINode` write while a second hook for
/// `x` waits; that hook's `Node` write lands and its `CSINode` write fails;
/// further passes still remove the failed attempt's nodeid entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_uninstall_never_discards_a_newer_attempts_cleanup() {
    const X: &str = "x.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, builtin) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let (faults, registry, sync) = racing_sync(&handle);
    let sync = sync.with_startup_grace(Duration::ZERO);
    let x1 = registered(X, "x-1", None, &[]);
    registry.register(x1.clone());
    assert!(Box::pin(sync.install(&x1)).await.expect("install x-1"));
    let mut removals = BTreeSet::new();
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{errors:?}");
    assert!(registry.deregister(X, None));

    // The older removal pauses inside its CSINode write (holding the
    // operation lock).
    faults.barrier.store(true, Ordering::SeqCst);
    let older = tokio::spawn({
        let sync = sync.clone();
        async move { Box::pin(sync.uninstall(X)).await }
    });
    faults.barrier_arrived.notified().await;
    // A newer attempt starts meanwhile and waits for the lock.
    let x2 = Arc::new(registered(X, "x-2", None, &[]));
    let hook = tokio::spawn({
        let sync = sync.clone();
        let x2 = Arc::clone(&x2);
        async move { sync.before_commit(x2).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Its CSINode write will fail; the older removal resumes.
    faults.fail_next_with(413);
    faults.barrier_release.notify_one();
    let outcome = older.await.unwrap().expect("older uninstall");
    assert!(
        matches!(outcome, UninstallOutcome::Done { wrote: true }),
        "{outcome:?}"
    );
    assert!(
        hook.await.unwrap().is_err(),
        "the newer CSINode write fails"
    );
    assert_eq!(
        node_ids(&node(r).await.unwrap()).get(X).map(String::as_str),
        Some("x-2"),
        "the failed attempt's Node write landed"
    );

    for _ in 0..2 {
        let errors = Box::pin(sync.pass(&mut removals)).await;
        assert!(errors.is_empty(), "{errors:?}");
    }
    assert!(
        !node_ids(&node(r).await.unwrap()).contains_key(X),
        "the newer attempt's nodeid entry is removed"
    );
    let c = csi_node(r).await.unwrap();
    assert!(!names(&c).contains(X));
    assert_eq!(find(&c, BUILTIN), Some(builtin));

    handle.shutdown().await.unwrap();
}

/// F-321 A2-4-R3-2: a delayed undo removes only what the attempt itself
/// published (or found published), never a replacement: (1) another
/// `nodeID` written through the API while the undo keeps failing stays, in
/// the `Node` and in `CSINode`; (2) likewise across a same-name `Node`
/// recreated (new UID) carrying the very same `nodeID`, with its own
/// `CSINode` entry. The old registry never learns of either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delayed_compensation_never_removes_a_replacement() {
    const W: &str = "w.csi.example.com";
    const Q: &str = "q.csi.example.com";
    const RECREATED: &str = "csi-recreated-node";
    let dir = TempDir::new().unwrap();
    let (handle, remote, builtin) = Box::pin(start_server_with(dir.path(), true)).await;
    let r = &remote;

    // 1. Another nodeID injected through the API during a failed undo.
    let (faults, _registry, sync) = racing_sync(&handle);
    let mut removals = BTreeSet::new();
    faults.fail_next_with(413);
    let w = registered(W, "w-1", None, &[]);
    assert!(sync.before_commit(Arc::new(w)).await.is_err());
    assert_eq!(
        node_ids(&node(r).await.unwrap()).get(W).map(String::as_str),
        Some("w-1")
    );
    faults.node_outage.store(true, Ordering::SeqCst);
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.contains_key(W), "the undo fails at first");
    let n = node(r).await.unwrap();
    admin_patch_node(
        r,
        serde_json::json!({"metadata": {"annotations": {
            NODE_ID_KEY: ids_with(&n, &[(W, "w-9")]),
        }}}),
    )
    .await;
    let replacement = CSINodeDriver {
        name: W.to_owned(),
        node_id: "w-9".to_owned(),
        ..CSINodeDriver::default()
    };
    let mut c = csi_node(r).await.unwrap();
    c.spec
        .drivers
        .get_or_insert_with(Vec::new)
        .push(replacement.clone());
    remote
        .update_typed(&admin(), &Kube::new(c), &UpdateOptions::default())
        .await
        .expect("another writer's CSINode entry");
    faults.node_outage.store(false, Ordering::SeqCst);
    for _ in 0..2 {
        let errors = Box::pin(sync.pass(&mut removals)).await;
        assert!(errors.is_empty(), "{errors:?}");
    }
    assert_eq!(
        node_ids(&node(r).await.unwrap()).get(W).map(String::as_str),
        Some("w-9"),
        "the replacement nodeid stays"
    );
    let c = csi_node(r).await.unwrap();
    assert_eq!(find(&c, W), Some(replacement));
    assert_eq!(find(&c, BUILTIN), Some(builtin));

    // 2. The same across a same-name Node recreation.
    let (faults, _registry, sync) = Box::pin(other_node_sync(&handle, r, RECREATED)).await;
    let mut removals = BTreeSet::new();
    faults.fail_next_with(413); // the CSINode creation
    let q = registered(Q, "q-1", None, &[]);
    assert!(sync.before_commit(Arc::new(q.clone())).await.is_err());
    let old = node_named(r, RECREATED).await.unwrap();
    assert_eq!(node_ids(&old).get(Q).map(String::as_str), Some("q-1"));
    assert!(csi_node_named(r, RECREATED).await.is_none());
    faults.node_outage.store(true, Ordering::SeqCst);
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.contains_key(Q), "the undo fails at first");
    remote
        .delete_typed::<Kube<Node>>(
            &admin(),
            NamespaceScope::Cluster,
            RECREATED,
            &DeleteOptions::default(),
        )
        .await
        .expect("delete the Node");
    eventually("the old Node is gone", move || async move {
        node_named(r, RECREATED).await.is_none().then_some(())
    })
    .await;
    let new = remote
        .create_typed(
            &admin(),
            &Kube::new(Node {
                metadata: rk_api_meta::ObjectMeta {
                    name: RECREATED.to_owned(),
                    annotations: Some(BTreeMap::from([(
                        NODE_ID_KEY.to_owned(),
                        r#"{"q.csi.example.com":"q-1"}"#.to_owned(),
                    )])),
                    ..rk_api_meta::ObjectMeta::default()
                },
                ..Node::default()
            }),
            &CreateOptions::default(),
        )
        .await
        .expect("recreate the Node")
        .0;
    assert_ne!(new.metadata.uid, old.metadata.uid);
    let mut csi = CSINode {
        type_meta: rk_api_meta::TypeMeta {
            api_version: "storage.k8s.io/v1".to_owned(),
            kind: "CSINode".to_owned(),
        },
        metadata: rk_api_meta::ObjectMeta {
            name: RECREATED.to_owned(),
            ..rk_api_meta::ObjectMeta::default()
        },
        spec: rk_api_storage::CSINodeSpec {
            drivers: Some(vec![q.to_csi_node_driver()]),
        },
        ..CSINode::default()
    };
    csi.metadata.owner_references = vec![OwnerReference {
        api_version: "v1".to_owned(),
        kind: "Node".to_owned(),
        name: RECREATED.to_owned(),
        uid: new.metadata.uid.clone(),
        ..OwnerReference::default()
    }];
    remote
        .create_typed(&admin(), &Kube::new(csi), &CreateOptions::default())
        .await
        .expect("the recreated Node's CSINode");
    faults.node_outage.store(false, Ordering::SeqCst);
    for _ in 0..2 {
        let errors = Box::pin(sync.pass(&mut removals)).await;
        assert!(errors.is_empty(), "{errors:?}");
    }
    assert_eq!(
        node_ids(&node_named(r, RECREATED).await.unwrap())
            .get(Q)
            .map(String::as_str),
        Some("q-1"),
        "the recreated Node's nodeid stays"
    );
    assert_eq!(
        find(&csi_node_named(r, RECREATED).await.unwrap(), Q),
        Some(q.to_csi_node_driver()),
        "the recreated Node's CSINode entry stays"
    );

    handle.shutdown().await.unwrap();
}

/// How the attempt waiting behind an older removal fails before any write.
#[derive(Clone, Copy, Debug)]
enum EarlyFailure {
    /// Refused by validation (an oversized `nodeID`): no API read at all.
    Invalid,
    /// Its first `GET` (of the `CSINode`) fails.
    FirstRead,
}

/// F-321 A2-4-R4-1: an attempt queued behind an older removal of the same
/// driver that fails before its first read never makes that removal skip
/// or forget anything: once more passes ran, both of the older
/// registration's entries are gone. The older removal pauses inside its
/// `CSINode` write while the attempt is queued (its remaining `Node` step
/// reads only the `Node`).
async fn early_failure_behind_an_older_removal(failure: EarlyFailure) {
    const X: &str = "x.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, builtin) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let (faults, registry, sync) = racing_sync(&handle);
    let sync = sync.with_startup_grace(Duration::ZERO);
    let x1 = registered(X, "x-1", None, &[]);
    registry.register(x1.clone());
    assert!(Box::pin(sync.install(&x1)).await.expect("install x-1"));
    let mut removals = BTreeSet::new();
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{errors:?}");
    assert!(registry.deregister(X, None));

    faults.barrier.store(true, Ordering::SeqCst);
    let older = tokio::spawn({
        let sync = sync.clone();
        async move { Box::pin(sync.uninstall(X)).await }
    });
    faults.barrier_arrived.notified().await;
    let node_id = match failure {
        EarlyFailure::Invalid => "x".repeat(300),
        EarlyFailure::FirstRead => "x-3".to_owned(),
    };
    let hook = tokio::spawn({
        let sync = sync.clone();
        let attempt = Arc::new(registered(X, &node_id, None, &[]));
        async move { sync.before_commit(attempt).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    if matches!(failure, EarlyFailure::FirstRead) {
        faults.fail_next_csinode_get_with(500);
    }
    faults.barrier_release.notify_one();
    older.await.unwrap().expect("older uninstall");
    let st = hook.await.unwrap().expect_err("the attempt fails early");
    assert_eq!(
        st.is_transient(),
        matches!(failure, EarlyFailure::FirstRead),
        "{st:?}"
    );
    for _ in 0..2 {
        let errors = Box::pin(sync.pass(&mut removals)).await;
        assert!(errors.is_empty(), "{errors:?}");
    }
    assert!(
        !node_ids(&node(r).await.unwrap()).contains_key(X),
        "the older registration's nodeid entry is removed ({failure:?})"
    );
    let c = csi_node(r).await.unwrap();
    assert!(
        !names(&c).contains(X),
        "the older registration's CSINode entry is removed ({failure:?})"
    );
    assert_eq!(find(&c, BUILTIN), Some(builtin));

    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rejected_attempt_never_strands_an_older_removal() {
    Box::pin(early_failure_behind_an_older_removal(EarlyFailure::Invalid)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_first_read_never_strands_an_older_removal() {
    Box::pin(early_failure_behind_an_older_removal(
        EarlyFailure::FirstRead,
    ))
    .await;
}

/// After a held write of `name` landed: once its operation ended and after
/// two more passes, neither the `CSINode` entry nor the nodeid entry of
/// `name` is listed and the sync owns nothing of it.
async fn assert_undone(
    sync: &TestSync,
    r: &RemoteClient,
    name: &str,
    removals: &mut BTreeSet<String>,
) {
    sync.idle(name).await;
    for _ in 0..2 {
        let errors = Box::pin(sync.pass(removals)).await;
        assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    }
    assert!(
        !csi_node_named(r, sync.node())
            .await
            .is_some_and(|c| names(&c).contains(name)),
        "the CSINode entry that landed after the hook ended is undone"
    );
    assert!(
        !node_named(r, sync.node())
            .await
            .is_some_and(|n| node_ids(&n).contains_key(name)),
        "the nodeid entry that landed after the hook ended is undone"
    );
    assert!(!sync.owns(name));
}

/// Another writer's `x` entry with `node_id` on both objects of [`NODE`]
/// (admin writes), replacing what is there.
async fn replace_with(r: &RemoteClient, name: &str, node_id: &str) -> CSINodeDriver {
    let n = node(r).await.unwrap();
    admin_patch_node(
        r,
        serde_json::json!({"metadata": {"annotations": {
            NODE_ID_KEY: ids_with(&n, &[(name, node_id)]),
        }}}),
    )
    .await;
    let replacement = CSINodeDriver {
        name: name.to_owned(),
        node_id: node_id.to_owned(),
        ..CSINodeDriver::default()
    };
    let mut c = csi_node(r).await.unwrap();
    let drivers = c.spec.drivers.get_or_insert_with(Vec::new);
    drivers.retain(|d| d.name != name);
    drivers.push(replacement.clone());
    r.update_typed(&admin(), &Kube::new(c), &UpdateOptions::default())
        .await
        .expect("another writer's CSINode entry");
    replacement
}

async fn assert_replacement_kept(r: &RemoteClient, replacement: &CSINodeDriver, why: &str) {
    assert_eq!(
        node_ids(&node(r).await.unwrap())
            .get(&replacement.name)
            .map(String::as_str),
        Some(replacement.node_id.as_str()),
        "the replacement nodeid entry stays ({why})"
    );
    assert_eq!(
        find(&csi_node(r).await.unwrap(), &replacement.name).as_ref(),
        Some(replacement),
        "the replacement CSINode entry stays ({why})"
    );
}

/// F-321 A2-4-R4-2: a same-name writer publishing another `nodeID` on both
/// objects while the attempt's `CSINode` `PUT` is held (which then fails
/// with a genuine `409`, and the retry with the immutable conflict) owns
/// its replacement: the failed attempt's undo removes only the `nodeID` it
/// wrote, and later passes, the start-up grace (snapshot taken before)
/// expired, never reclaim it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_written_during_an_attempt_survives_its_undo() {
    const X: &str = "x.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, builtin) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let (faults, _registry, sync) = racing_sync(&handle);
    let sync = sync.with_startup_grace(Duration::from_secs(2));
    let mut removals = BTreeSet::new();
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{errors:?}");

    faults.barrier.store(true, Ordering::SeqCst);
    let hook = tokio::spawn({
        let sync = sync.clone();
        async move {
            sync.before_commit(Arc::new(registered(X, "x-1", None, &[])))
                .await
        }
    });
    faults.barrier_arrived.notified().await;
    assert_eq!(
        node_ids(&node(r).await.unwrap()).get(X).map(String::as_str),
        Some("x-1"),
        "the attempt's Node write landed"
    );
    let replacement = Box::pin(replace_with(r, X, "x-2")).await;
    faults.barrier_release.notify_one();
    let st = hook.await.unwrap().expect_err("immutable conflict");
    assert!(!st.is_transient(), "{st:?}");
    for _ in 0..2 {
        let errors = Box::pin(sync.pass(&mut removals)).await;
        assert!(errors.is_empty(), "{errors:?}");
    }
    Box::pin(assert_replacement_kept(r, &replacement, "undo")).await;

    tokio::time::sleep(Duration::from_millis(2500)).await;
    for _ in 0..2 {
        let errors = Box::pin(sync.pass(&mut removals)).await;
        assert!(errors.is_empty(), "{errors:?}");
    }
    Box::pin(assert_replacement_kept(
        r,
        &replacement,
        "past the start-up grace",
    ))
    .await;
    assert_eq!(find(&csi_node(r).await.unwrap(), BUILTIN), Some(builtin));

    handle.shutdown().await.unwrap();
}

/// F-321 A2-4-R4-2: start-up reconciliation reclaims only what its
/// start-up snapshot listed: a driver another writer publishes after the
/// first pass is never reclaimed once the grace expired, while one the
/// snapshot listed (not registered) is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_startup_snapshot_never_reclaims_a_later_publication() {
    const OLD: &str = "old.csi.example.com";
    const LATER: &str = "later.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, builtin) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let stale = Box::pin(replace_with(r, OLD, "old-1")).await;
    let (_, _registry, sync) = racing_sync(&handle);
    let sync = sync.with_startup_grace(Duration::from_secs(2));
    let mut removals = BTreeSet::new();
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{errors:?}");
    Box::pin(assert_replacement_kept(r, &stale, "within the grace")).await;
    let later = Box::pin(replace_with(r, LATER, "later-1")).await;

    tokio::time::sleep(Duration::from_millis(2500)).await;
    for _ in 0..2 {
        let errors = Box::pin(sync.pass(&mut removals)).await;
        assert!(errors.is_empty(), "{errors:?}");
    }
    Box::pin(assert_replacement_kept(
        r,
        &later,
        "published after start-up",
    ))
    .await;
    let c = csi_node(r).await.unwrap();
    assert!(!names(&c).contains(OLD), "the snapshot's stale entry goes");
    assert!(!node_ids(&node(r).await.unwrap()).contains_key(OLD));
    assert_eq!(find(&c, BUILTIN), Some(builtin));

    handle.shutdown().await.unwrap();
}

/// Polls the hook (`hook`) until a 2 s deadline cancels it, as the
/// watcher's would; by then the attempt's write must be held.
async fn cancel_at_barrier<F: Future>(faults: &Faults, hook: F) {
    let cancelled = tokio::time::timeout(Duration::from_secs(2), hook).await;
    assert!(cancelled.is_err(), "the hook is cancelled");
    tokio::time::timeout(Duration::from_secs(5), faults.barrier_arrived.notified())
        .await
        .expect("the attempt's write is held");
}

/// Releases the held write and waits until it landed.
async fn release_held(faults: &Faults) {
    faults.barrier_release.notify_one();
    tokio::time::timeout(Duration::from_secs(30), faults.held_landed.notified())
        .await
        .expect("the held write completed");
    assert!(
        faults.landed_ok.load(Ordering::SeqCst),
        "the held write landed"
    );
}

/// F-321 A2-4-R4-3: the attempt's `CSINode` `PUT` is held (dispatched as
/// its own task: it lands even though the hook is cancelled meanwhile); a
/// pass runs before it lands; once it landed, the attempt is undone, with no
/// socket retrying the registration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_csinode_update_landing_after_cancellation_is_undone() {
    const Z: &str = "z.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, builtin) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let (faults, _registry, sync) = racing_sync(&handle);
    let mut removals = BTreeSet::new();

    faults.barrier.store(true, Ordering::SeqCst);
    let hook = sync.before_commit(Arc::new(registered(Z, "z-1", None, &[])));
    cancel_at_barrier(&faults, hook).await;
    assert!(node_ids(&node(r).await.unwrap()).contains_key(Z));
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    assert!(!names(&csi_node(r).await.unwrap()).contains(Z));
    release_held(&faults).await;
    Box::pin(assert_undone(&sync, r, Z, &mut removals)).await;
    assert_eq!(find(&csi_node(r).await.unwrap(), BUILTIN), Some(builtin));

    handle.shutdown().await.unwrap();
}

/// F-321 A2-4-R4-3: the attempt's `Node` patch is held (dispatched as its
/// own task: it lands even though the hook is cancelled meanwhile); a pass
/// runs before it lands; once it landed, the attempt is undone, with no
/// socket retrying the registration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_write_landing_after_cancellation_is_undone() {
    const X: &str = "x.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, builtin) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let (faults, _registry, sync) = racing_sync(&handle);
    let mut removals = BTreeSet::new();

    faults.node_barrier.store(true, Ordering::SeqCst);
    let hook = sync.before_commit(Arc::new(registered(X, "x-1", None, &[])));
    cancel_at_barrier(&faults, hook).await;
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    assert!(!node_ids(&node(r).await.unwrap()).contains_key(X));
    release_held(&faults).await;
    Box::pin(assert_undone(&sync, r, X, &mut removals)).await;
    assert_eq!(find(&csi_node(r).await.unwrap(), BUILTIN), Some(builtin));

    handle.shutdown().await.unwrap();
}

/// F-321 A2-4-R4-3: likewise a held `CSINode` creation (a node without a
/// `CSINode` yet): it lands after the cancellation and a pass, and the
/// attempt is undone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_csinode_creation_landing_after_cancellation_is_undone() {
    const X: &str = "x.csi.example.com";
    const OTHER: &str = "csi-held-create-node";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _builtin) = Box::pin(start_server_with(dir.path(), true)).await;
    let r = &remote;
    let (faults, _registry, sync) = Box::pin(other_node_sync(&handle, r, OTHER)).await;
    let mut removals = BTreeSet::new();
    assert!(csi_node_named(r, OTHER).await.is_none());

    faults.create_barrier.store(true, Ordering::SeqCst);
    let hook = sync.before_commit(Arc::new(registered(X, "x-1", None, &[])));
    cancel_at_barrier(&faults, hook).await;
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    assert!(csi_node_named(r, OTHER).await.is_none());
    release_held(&faults).await;
    Box::pin(assert_undone(&sync, r, X, &mut removals)).await;

    handle.shutdown().await.unwrap();
}

/// F-321 A2-4-R4-3: a `CSINode` `PUT` answered with an uncertain `504`
/// that commits only later (after the attempt failed, its undo ran and a
/// pass found nothing to remove): the undo owns the driver until the
/// `CSINode` moved past that write's `resourceVersion`, then removes the
/// late entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_uncertain_write_committing_late_is_undone() {
    const X: &str = "x.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, builtin) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let (faults, registry, sync) = racing_sync(&handle);
    let mut removals = BTreeSet::new();
    // A registered driver first: its write gives the `CSINode` its `Node`
    // owner reference, so the undo below writes no `CSINode` (which would
    // make the late write's precondition stale: it could never commit).
    let y = registered("y.csi.example.com", "y-1", None, &[]);
    registry.register(y.clone());
    assert!(Box::pin(sync.install(&y)).await.expect("install y"));

    // The PUT answers 504 (its commit deferred); the retry is refused.
    faults.late.store(true, Ordering::SeqCst);
    faults.fail_next_with(413);
    let st = sync
        .before_commit(Arc::new(registered(X, "x-1", None, &[])))
        .await
        .expect_err("refused after the uncertain write");
    assert!(!st.is_transient(), "{st:?}");
    assert!(!names(&csi_node(r).await.unwrap()).contains(X));
    let errors = Box::pin(sync.pass(&mut removals)).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    assert!(!node_ids(&node(r).await.unwrap()).contains_key(X));
    assert!(!names(&csi_node(r).await.unwrap()).contains(X));
    // The uncertain write commits now.
    faults.barrier_release.notify_one();
    tokio::time::timeout(Duration::from_secs(30), faults.late_landed.notified())
        .await
        .expect("the late write completed");
    assert!(
        faults.landed_ok.load(Ordering::SeqCst),
        "the late write landed"
    );
    assert!(
        names(&csi_node(r).await.unwrap()).contains(X),
        "committed late"
    );
    for _ in 0..2 {
        let errors = Box::pin(sync.pass(&mut removals)).await;
        assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    }
    let c = csi_node(r).await.unwrap();
    assert!(
        !names(&c).contains(X),
        "the entry an uncertain write committed late is undone"
    );
    assert_eq!(find(&c, BUILTIN), Some(builtin));
    assert!(!sync.owns(X));

    handle.shutdown().await.unwrap();
}
