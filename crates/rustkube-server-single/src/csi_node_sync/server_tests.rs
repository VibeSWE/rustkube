//! [`CsiNodeSync`] against the shipped server (real apiserver validation,
//! Node authorizer, `NodeRestriction`, `resourceVersion` conflicts) through
//! a fault-injecting wrapper of the loopback: racing writers (genuine
//! `409 Conflict`), outages and `413` never drop or corrupt other drivers'
//! entries; invalid candidates and topology collisions are refused with
//! nothing of them written; the `Node` owner reference is reconciled. F-321
//! r6: after every race (held, late and cancelled writes, a restart, a
//! recreated `Node`, a replaced or unregistered registration, an expired hook, a hung
//! call) one pass converges both objects to the registry, unrelated entries
//! kept. (Crate-internal: [`CsiNodeSync::new`] only accepts arbitrary
//! clients inside the crate.)

#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rk_api_core::{Namespace, Node};
use rk_api_meta::OwnerReference;
use rk_api_storage::{CSINode, CSINodeDriver, CSINodeSpec};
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
    Status,
};
use tempfile::TempDir;

use super::reconcile::CsiNodeSync;
use super::reconcile::test_clock::{self, Nap};
use super::{BuiltinDriverState, builtin_driver_entry};
use crate::{ServerConfig, ServerHandle, SingleNodeServer, StorageMode};

const NODE: &str = "csi-sync-node";
const BUILTIN: &str = rk_csi_local::DRIVER_NAME;
const WAIT: Duration = Duration::from_secs(40);
/// Test deadlines: per API call, resync, registration budget.
const CALL: Duration = Duration::from_secs(3);
const RESYNC: Duration = Duration::from_millis(500);
const BUDGET: Duration = Duration::from_secs(10);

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
    // The fixture needs the built-in provisioner even on development hosts
    // with a real K3s data directory. Never inspect or adopt the host path.
    cfg.k3s_storage_root = data.join("absent-k3s-storage");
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
        legacy_kubelet_paths: false,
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
    /// The next `csinodes` update (once past the script) is held: see
    /// [`Racing::held`].
    barrier: AtomicBool,
    /// Likewise the next `csinodes` creation (once past the script).
    create_barrier: AtomicBool,
    /// What the held `csinodes` creation answered (its object: the garbage
    /// collector may delete it right after).
    held_created: Mutex<Option<RawObject>>,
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
    /// Likewise the next `nodes` `GET`s (`None`: that one passes).
    node_get_script: Mutex<VecDeque<Option<i32>>>,
    /// The next `csinodes` `GET` waits for [`Self::barrier_release`]
    /// (signalling [`Self::barrier_arrived`]), then reads.
    get_barrier: AtomicBool,
    /// Every `Node` watch open hangs (never answers).
    watch_stall: AtomicBool,
    /// `Node` watch opens that reached the wrapper.
    watch_opens: AtomicUsize,
    /// `WatchOptions` recorded on each `watch_typed` call (for `Node` watches).
    watch_opts_log: Mutex<Vec<WatchOptions>>,
    /// A competing writer changes the `Node` right before every
    /// `nodes/status` patch (each one a genuine `409`).
    compete: AtomicBool,
    competed: AtomicUsize,
    /// Runs once right after the next successful `csinodes` update (F-321
    /// r9: a registry change between two writes of one pass).
    after_update: Mutex<Option<Box<dyn FnOnce() + Send>>>,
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

    /// The next scripted `csinodes` update failure (a scripted `0` lets
    /// that update through).
    fn next_scripted(&self) -> Option<ClientError> {
        let code = self
            .script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()?;
        (code != 0).then(|| status_error(code, "RequestEntityTooLarge"))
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

    fn fail_next_node_get_with(&self, code: i32) {
        self.fail_node_get_after(0, code);
    }

    /// The next `skip` `nodes` `GET`s pass, the one after fails with `code`.
    fn fail_node_get_after(&self, skip: usize, code: i32) {
        let mut script = self
            .node_get_script
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        script.extend(std::iter::repeat_n(None, skip));
        script.push_back(Some(code));
    }

    fn next_node_get_scripted(&self) -> Option<ClientError> {
        let code = self
            .node_get_script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()??;
        Some(status_error(code, "InternalError"))
    }

    /// Whether this `nodes/status` patch falls in an outage.
    fn node_down(&self) -> bool {
        if self.node_outage.load(Ordering::SeqCst) {
            return true;
        }
        let after = self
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
    let sync = CsiNodeSync::new(client, node, registry.clone())
        .unwrap()
        .with_timing(CALL, RESYNC, BUDGET);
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
        let csinodes = target.gvr.resource == "csinodes";
        let scripted = match target.gvr.resource.as_str() {
            "csinodes" => self.faults.next_get_scripted(),
            "nodes" => self.faults.next_node_get_scripted(),
            _ => None,
        };
        async move {
            if let Some(e) = scripted {
                return Err(e);
            }
            if csinodes && self.faults.get_barrier.swap(false, Ordering::SeqCst) {
                self.faults.barrier_arrived.notify_one();
                self.faults.barrier_release.notified().await;
            }
            self.inner.get(ctx, target, opts).await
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
                    let (inner, ctx, collection, opts, faults) = (
                        self.inner.clone(),
                        ctx.clone(),
                        collection.clone(),
                        opts.clone(),
                        Arc::clone(&self.faults),
                    );
                    // Recorded by the held task itself: its caller may be
                    // gone by the time it lands.
                    return self
                        .held(async move {
                            let created = inner.create(&ctx, &collection, body, &opts).await;
                            if let Ok(obj) = &created {
                                *faults
                                    .held_created
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner) = Some(obj.clone());
                            }
                            created
                        })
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
                let updated = self.inner.update(ctx, target, body, opts).await;
                let then = self
                    .faults
                    .after_update
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take_if(|_| updated.is_ok());
                if let Some(then) = then {
                    then();
                }
                return updated;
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
                if self.faults.compete.load(Ordering::SeqCst) {
                    let n = self.faults.competed.fetch_add(1, Ordering::SeqCst);
                    let race = serde_json::json!({"metadata": {"annotations": {
                        "test.rustkube.io/competing-writer": n.to_string(),
                    }}});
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
        self.faults.watch_opens.fetch_add(1, Ordering::SeqCst);
        self.faults
            .watch_opts_log
            .lock()
            .unwrap()
            .push(opts.clone());
        async move {
            if self.faults.watch_stall.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            self.inner.watch_typed(ctx, namespace, opts).await
        }
    }
}

/// What the plugin watcher does with a candidate: the hook, then on
/// success the commit into the registry, on failure the unregistration of
/// the name (F-321 r9, upstream `unregisterDriver`).
async fn register(
    sync: &TestSync,
    registry: &CsiPluginRegistry,
    d: &RegisteredCsiDriver,
) -> Result<(), Status> {
    let d = Arc::new(d.clone());
    if let Err(e) = sync.before_commit(Arc::clone(&d)).await {
        let _removed = registry.deregister(&d.name, None);
        return Err(e);
    }
    registry.register_arc(d);
    Ok(())
}

/// One reconcile pass that must succeed.
async fn pass_ok(sync: &TestSync) {
    let errors = Box::pin(sync.pass()).await;
    assert!(
        errors.is_empty(),
        "{:?}",
        errors
            .iter()
            .map(|(k, e)| format!("{k}: {e}"))
            .collect::<Vec<_>>()
    );
}

/// Racing writers (genuine `409`s), an outage, `413`, invalid candidates and
/// immutable changes through the registration hook: it answers `Ok` only
/// once its candidate is published, and other drivers' entries are never
/// clobbered. Before the start-up fence a pass removes nothing; past it,
/// exactly what the registry does not list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csinode_conflicts_and_api_errors_never_clobber_other_drivers() {
    const A: &str = "a.csi.example.com";
    const B: &str = "b.csi.example.com";
    const RACK: &str = "topology.example.com/rack";
    let dir = TempDir::new().unwrap();
    let (handle, remote, builtin) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let (faults, registry, sync) = racing_sync(&handle);
    let races = set(&[
        BUILTIN,
        "race-0.csi.example.com",
        "race-1.csi.example.com",
        A,
    ]);

    // 1. Two racing writers in a row: each of our PUTs carries a stale
    //    resourceVersion (genuine 409); the retry re-reads and merges.
    faults.races.store(2, Ordering::SeqCst);
    let a = registered(A, "a-1", Some(3), &[(RACK, "r1")]);
    Box::pin(register(&sync, &registry, &a))
        .await
        .expect("published despite conflicts");
    assert_eq!(faults.raced.load(Ordering::SeqCst), 2);
    assert!(faults.updates() >= 3, "retried after 409s");
    let c = csi_node(r).await.unwrap();
    assert_eq!(names(&c), races);
    assert_eq!(find(&c, BUILTIN), Some(builtin.clone()));
    assert_eq!(find(&c, A), Some(a.to_csi_node_driver()));

    // 2. A new attach limit: one in-place write (`allocatable` is mutable).
    let a5 = registered(A, "a-1", Some(5), &[(RACK, "r1")]);
    let updates = faults.updates();
    Box::pin(register(&sync, &registry, &a5))
        .await
        .expect("allocatable");
    assert_eq!(faults.updates(), updates + 1, "a single write");
    assert_eq!(
        find(&csi_node(r).await.unwrap(), A),
        Some(a5.to_csi_node_driver())
    );

    // 3. A new node id (immutable): one write removes the entry, the next
    //    adds the new one; the nodeid entry follows; nothing else changes.
    let a2 = registered(A, "a-2", Some(5), &[(RACK, "r1")]);
    let updates = faults.updates();
    Box::pin(register(&sync, &registry, &a2))
        .await
        .expect("replaced");
    assert_eq!(faults.updates(), updates + 2, "removal, then addition");
    let c = csi_node(r).await.unwrap();
    assert_eq!(names(&c), races);
    assert_eq!(find(&c, A), Some(a2.to_csi_node_driver()));
    assert_eq!(
        node_ids(&node(r).await.unwrap()).get(A).map(String::as_str),
        Some("a-2")
    );

    // 4. Apiserver outage for CSINode writes: a transient failure, the
    //    CSINode untouched (the Node step, first, landed).
    let before = csi_node(r).await.unwrap();
    faults.outage.store(true, Ordering::SeqCst);
    let b = registered(B, "b-1", None, &[]);
    let st = Box::pin(register(&sync, &registry, &b))
        .await
        .expect_err("outage");
    assert!(st.is_transient(), "{st:?}");
    assert!(
        st.message().contains("simulated apiserver outage"),
        "{st:?}"
    );
    assert_eq!(csi_node(r).await.unwrap().spec, before.spec);
    faults.outage.store(false, Ordering::SeqCst);
    assert!(node_ids(&node(r).await.unwrap()).contains_key(B));

    // 5. Definite rejection (an invalid topology key): refused before
    //    anything is written.
    let writes = faults.writes();
    let bad = registered("bad.csi.example.com", "x", None, &[("not a key!", "v")]);
    let st = Box::pin(register(&sync, &registry, &bad))
        .await
        .expect_err("invalid topology key");
    assert!(!st.is_transient(), "{st:?}");
    assert_eq!(faults.writes(), writes, "no write");

    // 6. Before the start-up fence a pass prunes only what this process
    //    knows is absent (F-321 r7, R6-1): the failed attempt's nodeid
    //    entry goes, the racing writers' entries (never registered here)
    //    stay.
    pass_ok(&sync).await;
    assert!(!node_ids(&node(r).await.unwrap()).contains_key(B));
    assert_eq!(csi_node(r).await.unwrap().spec, before.spec);

    // 7. Past the fence the pass converges to the registry: entries of
    //    drivers it does not list go (both objects), the registered and the
    //    built-in entries and the labels stay.
    registry.mark_initial_scan_complete();
    pass_ok(&sync).await;
    let c = csi_node(r).await.unwrap();
    assert_eq!(names(&c), set(&[BUILTIN, A]));
    assert_eq!(find(&c, BUILTIN), Some(builtin.clone()));
    let n = node(r).await.unwrap();
    assert_eq!(
        node_ids(&n),
        BTreeMap::from([(A.to_owned(), "a-2".to_owned())])
    );
    assert_eq!(label(&n, RACK).as_deref(), Some("r1"));

    // 8. Deregistered: both entries go, the label stays; converged after.
    assert!(registry.deregister(A, None));
    pass_ok(&sync).await;
    assert_eq!(names(&csi_node(r).await.unwrap()), set(&[BUILTIN]));
    let n = node(r).await.unwrap();
    assert!(node_ids(&n).is_empty());
    assert_eq!(label(&n, RACK).as_deref(), Some("r1"), "labels stay");
    let writes = faults.writes();
    pass_ok(&sync).await;
    assert_eq!(faults.writes(), writes, "converged: no write");

    handle.shutdown().await.unwrap();
}

/// Astra R1 P2-2 / P2-3: a `CSINode` missing its `Node` owner reference
/// gets it from the next pass (unrelated owner references kept); `413` is a
/// definite failure (one attempt, not transient).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn owner_reference_is_reconciled_and_413_is_permanent() {
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let (faults, registry, sync) = racing_sync(&handle);
    let a = registered("a.csi.example.com", "a-1", None, &[]);
    Box::pin(register(&sync, &registry, &a))
        .await
        .expect("register a");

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
    pass_ok(&sync).await;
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
    let writes = faults.writes();
    pass_ok(&sync).await;
    assert_eq!(faults.writes(), writes, "converged: no further write");

    // 413 on the CSINode write: one attempt, definite (Node patch, CSINode
    // update); past the fence the next pass removes the nodeid entry the
    // Node step wrote.
    let (writes, updates) = (faults.writes(), faults.updates());
    faults.fail_next_with(413);
    let big = registered("big.csi.example.com", "big-1", None, &[]);
    let st = Box::pin(register(&sync, &registry, &big))
        .await
        .expect_err("413");
    assert!(!st.is_transient(), "{st:?}");
    assert_eq!(faults.updates(), updates + 1);
    assert_eq!(faults.writes(), writes + 2);
    assert!(!names(&csi_node(r).await.unwrap()).contains("big.csi.example.com"));
    registry.mark_initial_scan_complete();
    pass_ok(&sync).await;
    assert_eq!(
        node_ids(&node(r).await.unwrap()),
        BTreeMap::from([("a.csi.example.com".to_owned(), "a-1".to_owned())])
    );

    handle.shutdown().await.unwrap();
}

/// F-321: like the kubelet's `nodeInfoManager`, a registration puts its
/// `NodeGetInfo` topology segments on the `Node` as labels and its `nodeID`
/// into the `csi.volume.kubernetes.io/nodeid` annotation, as
/// `system:node:<node>` through the real Node authorizer and
/// `NodeRestriction`; a label collision or a restricted label is refused
/// with nothing of it written; a label an admin removed stays removed
/// until the driver registers again (F-321-A2-2); a deregistration drops the annotation entry (the annotation with
/// its last entry) and keeps the topology labels, as upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn topology_labels_and_node_id_annotation_follow_registration() {
    const HP: &str = "hostpath.csi.k8s.io";
    const HP_KEY: &str = "topology.hostpath.csi/node";
    const ZONE_KEY: &str = "topology.example.com/zone";
    let dir = TempDir::new().unwrap();
    let (handle, remote, builtin) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let (faults, registry, sync) = racing_sync(&handle);
    registry.mark_initial_scan_complete();

    // 1. A topology-aware driver: label + annotation, then the CSINode entry.
    let hp = registered(HP, NODE, Some(3), &[(HP_KEY, NODE)]);
    Box::pin(register(&sync, &registry, &hp))
        .await
        .expect("register hostpath");
    let n = node(r).await.unwrap();
    assert_eq!(label(&n, HP_KEY).as_deref(), Some(NODE), "topology label");
    assert_eq!(
        n.metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(NODE_ID_KEY))
            .map(String::as_str),
        Some(r#"{"hostpath.csi.k8s.io":"csi-sync-node"}"#)
    );
    let c = csi_node(r).await.unwrap();
    assert_eq!(find(&c, HP), Some(hp.to_csi_node_driver()));
    assert_eq!(find(&c, BUILTIN), Some(builtin.clone()));
    let writes = faults.writes();
    pass_ok(&sync).await;
    assert_eq!(faults.writes(), writes, "converged: no write");

    // 2. A second driver without topology: its nodeid entry joins.
    let b = registered("b.csi.example.com", "b-1", None, &[]);
    Box::pin(register(&sync, &registry, &b))
        .await
        .expect("register b");
    assert_eq!(
        node_ids(&node(r).await.unwrap()),
        BTreeMap::from([
            ("b.csi.example.com".to_owned(), "b-1".to_owned()),
            (HP.to_owned(), NODE.to_owned()),
        ])
    );

    // 3. Collision: the Node already carries the key with another value.
    //    Refused (definite), nothing written.
    admin_patch_node(
        r,
        serde_json::json!({"metadata": {"labels": {ZONE_KEY: "z1"}}}),
    )
    .await;
    let writes = faults.writes();
    let z = registered("z.csi.example.com", "z-1", None, &[(ZONE_KEY, "z2")]);
    let st = Box::pin(register(&sync, &registry, &z))
        .await
        .expect_err("collision");
    assert!(!st.is_transient(), "{st:?}");
    assert!(st.message().contains("collision"), "{st:?}");
    assert_eq!(faults.writes(), writes, "no write");
    let n = node(r).await.unwrap();
    assert_eq!(
        label(&n, ZONE_KEY).as_deref(),
        Some("z1"),
        "never overwritten"
    );
    assert!(!node_ids(&n).contains_key("z.csi.example.com"));
    assert!(!names(&csi_node(r).await.unwrap()).contains("z.csi.example.com"));

    // 4. A label NodeRestriction forbids the node to set: refused (403,
    //    definite), nothing else written.
    let writes = faults.writes();
    let bad = registered(
        "restricted.csi.example.com",
        "x-1",
        None,
        &[("node-restriction.kubernetes.io/zone", "z1")],
    );
    let st = Box::pin(register(&sync, &registry, &bad))
        .await
        .expect_err("NodeRestriction");
    assert!(!st.is_transient(), "{st:?}");
    assert_eq!(faults.writes(), writes + 1, "the refused patch only");
    let n = node(r).await.unwrap();
    assert_eq!(label(&n, "node-restriction.kubernetes.io/zone"), None);
    assert!(!node_ids(&n).contains_key("restricted.csi.example.com"));
    assert!(!names(&csi_node(r).await.unwrap()).contains("restricted.csi.example.com"));

    // 5. F-321-A2-2: a label an admin removed is never re-added by a pass
    //    (upstream writes labels at registration only); the driver's next
    //    registration (as after a restart) adds it again.
    admin_patch_node(
        r,
        serde_json::json!({"metadata": {"labels": {HP_KEY: null}}}),
    )
    .await;
    pass_ok(&sync).await;
    assert_eq!(label(&node(r).await.unwrap(), HP_KEY), None, "not re-added");
    sync.before_commit(Arc::new(hp.clone()))
        .await
        .expect("re-registration");
    assert_eq!(
        label(&node(r).await.unwrap(), HP_KEY).as_deref(),
        Some(NODE)
    );

    // 6. Deregistered: the CSINode entry and the nodeid entry go, the
    //    topology label stays (upstream `UninstallCSIDriver`).
    assert!(registry.deregister(HP, None));
    pass_ok(&sync).await;
    let n = node(r).await.unwrap();
    assert_eq!(
        node_ids(&n),
        BTreeMap::from([("b.csi.example.com".to_owned(), "b-1".to_owned())])
    );
    assert_eq!(label(&n, HP_KEY).as_deref(), Some(NODE), "labels stay");
    assert!(!names(&csi_node(r).await.unwrap()).contains(HP));

    // 7. The last entry: the annotation itself is removed.
    assert!(registry.deregister("b.csi.example.com", None));
    pass_ok(&sync).await;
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
    let patches = faults.node_patches();
    Box::pin(register(&sync, &registry, &p))
        .await
        .expect("published despite 409");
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
    let st = Box::pin(register(&sync, &registry, &q))
        .await
        .expect_err("collision");
    assert!(!st.is_transient(), "{st:?}");
    assert!(st.message().contains("collision"), "{st:?}");
    let n = node(r).await.unwrap();
    assert_eq!(label(&n, ZONE_KEY).as_deref(), Some("admin"));
    assert!(!node_ids(&n).contains_key("q.csi.example.com"));
    let c = csi_node(r).await.unwrap();
    assert!(!names(&c).contains("q.csi.example.com"));
    assert_eq!(find(&c, BUILTIN), Some(builtin));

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
    Box::pin(register(&sync, &registry, &a))
        .await
        .expect("register a");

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
    let errors = Box::pin(sync.pass()).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());

    // Ready: published (and healed) right in the pass, `a` kept.
    let sync = sync.with_builtin_driver(BuiltinDriverState::Ready);
    strip_builtin().await;
    let errors = Box::pin(sync.pass()).await;
    assert!(errors.is_empty(), "{:?}", errors.keys().collect::<Vec<_>>());
    let c = csi_node(r).await.unwrap();
    assert_eq!(find(&c, BUILTIN), Some(builtin.clone()));
    assert_eq!(find(&c, "a.csi.example.com"), Some(a.to_csi_node_driver()));
    let errors = Box::pin(sync.pass()).await;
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
            ..rk_api_storage::CSINodeSpec::default()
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
    let errors = Box::pin(sync.pass()).await;
    assert!(errors.is_empty(), "{errors:?}");
    let c = csi_node_named(r, name).await.expect("CSINode");
    let mut have = drivers(&c);
    have.sort_by(|a, b| a.name.cmp(&b.name));
    let mut want = want.to_vec();
    want.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(have, want);
    let writes = faults.writes();
    let errors = Box::pin(sync.pass()).await;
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
    Box::pin(register(&sync, &registry, &e))
        .await
        .expect("register e");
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
    let (faults, registry, sync) = Box::pin(other_node_sync(&handle, r, OFF)).await;
    let sync = sync.with_builtin_driver(BuiltinDriverState::Unavailable);
    // Removals only past the start-up fence.
    registry.mark_initial_scan_complete();
    let errors = Box::pin(sync.pass()).await;
    assert!(errors.is_empty(), "{errors:?}");
    assert!(
        csi_node_named(r, OFF).await.is_none(),
        "never created for it"
    );

    // What a ready earlier boot left: the canonical entry + the entry of
    // an external driver registered again since.
    let e = registered("e.csi.example.com", "e-1", None, &[]);
    registry.register(e.clone());
    let ext = e.to_csi_node_driver();
    Box::pin(admin_replace_csi_node(
        r,
        OFF,
        vec![builtin_driver_entry(OFF), ext.clone()],
    ))
    .await;
    Box::pin(assert_pass_converges(&sync, &faults, r, OFF, &[ext])).await;

    handle.shutdown().await.unwrap();
}

// ------------------------------- end states after races (F-321 A2-4 r5/r6)

const UNRELATED: &str = "example.com/unrelated";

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

/// Plants an annotation of [`NODE`] no pass may touch.
async fn plant_unrelated(r: &RemoteClient) {
    admin_patch_node(
        r,
        serde_json::json!({"metadata": {"annotations": {UNRELATED: "keep"}}}),
    )
    .await;
}

/// F-321 r6 end state of `name`: both objects publish exactly what
/// `registry` lists (exact `CSINode` entries, `nodeID`s, topology labels),
/// next to `others` (`CSINode` entries the sync leaves alone: the built-in
/// one); on [`NODE`] the unrelated annotation survives.
async fn assert_converged(
    r: &RemoteClient,
    name: &str,
    registry: &CsiPluginRegistry,
    others: &[&str],
) {
    let n = node_named(r, name).await.expect("Node");
    let c = csi_node_named(r, name).await;
    let mut want_names = set(others);
    let mut want_ids = BTreeMap::new();
    for driver in registry.names() {
        let d = registry.get(&driver).expect("registered");
        assert_eq!(
            c.as_ref().and_then(|c| find(c, &driver)),
            Some(d.to_csi_node_driver()),
            "the CSINode entry of {driver}"
        );
        for (k, v) in &d.topology {
            assert_eq!(label(&n, k).as_ref(), Some(v), "label {k} of {driver}");
        }
        want_ids.insert(driver.clone(), d.node_id.clone());
        want_names.insert(driver);
    }
    assert_eq!(
        c.as_ref().map(names).unwrap_or_default(),
        want_names,
        "CSINode lists the registry (and {others:?}) only"
    );
    assert_eq!(
        node_ids(&n),
        want_ids,
        "the nodeid annotation maps the registry only"
    );
    if name == NODE {
        assert_eq!(
            n.metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get(UNRELATED))
                .map(String::as_str),
            Some("keep"),
            "the unrelated annotation stays"
        );
    }
}

/// Polls the hook (`hook`) until a 1 s deadline cancels it, as the
/// watcher's would; by then the attempt's write must be held.
async fn cancel_at_barrier<F: Future>(faults: &Faults, hook: F) {
    let cancelled = tokio::time::timeout(Duration::from_secs(1), hook).await;
    assert!(cancelled.is_err(), "the hook is cancelled");
    tokio::time::timeout(Duration::from_secs(5), faults.barrier_arrived.notified())
        .await
        .expect("the attempt's write is held");
}

/// Releases the held write and waits until it completed; returns whether
/// it landed.
async fn release_held(faults: &Faults) -> bool {
    faults.barrier_release.notify_one();
    tokio::time::timeout(Duration::from_secs(30), faults.held_landed.notified())
        .await
        .expect("the held write completed");
    faults.landed_ok.load(Ordering::SeqCst)
}

/// Another writer's `name` entry with `node_id` on both objects of [`NODE`]
/// (admin writes), replacing what is there.
async fn replace_with(r: &RemoteClient, name: &str, node_id: &str) {
    let n = node(r).await.unwrap();
    admin_patch_node(
        r,
        serde_json::json!({"metadata": {"annotations": {
            NODE_ID_KEY: ids_with(&n, &[(name, node_id)]),
        }}}),
    )
    .await;
    let mut c = csi_node(r).await.unwrap();
    let drivers = c.spec.drivers.get_or_insert_with(Vec::new);
    drivers.retain(|d| d.name != name);
    drivers.push(CSINodeDriver {
        name: name.to_owned(),
        node_id: node_id.to_owned(),
        ..CSINodeDriver::default()
    });
    r.update_typed(&admin(), &Kube::new(c), &UpdateOptions::default())
        .await
        .expect("another writer's CSINode entry");
}

/// Starts a server with `y` registered and published on [`NODE`], the
/// unrelated annotation planted and the start-up fence open.
async fn converged_with_y(
    dir: &Path,
) -> (
    ServerHandle,
    RemoteClient,
    Arc<Faults>,
    CsiPluginRegistry,
    TestSync,
) {
    let (handle, remote, _) = Box::pin(start_server(dir)).await;
    plant_unrelated(&remote).await;
    let (faults, registry, sync) = racing_sync(&handle);
    registry.mark_initial_scan_complete();
    let y = registered("y.csi.example.com", "y-1", None, &[]);
    Box::pin(register(&sync, &registry, &y))
        .await
        .expect("register y");
    (handle, remote, faults, registry, sync)
}

/// F-321-A2-4-R5-1: an attempt whose `Node` patch is held while another
/// writer replaces its driver's entries (the patch then fails with a
/// genuine `409`) never erases or rewrites other entries: one pass later
/// both objects match the registry (the unregistered name gone from both),
/// `y` and the unrelated annotation kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_1_a_node_conflict_converges_to_the_registry() {
    const X: &str = "x.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, faults, registry, sync) = Box::pin(converged_with_y(dir.path())).await;
    let r = &remote;
    faults.node_barrier.store(true, Ordering::SeqCst);
    let hook = sync.before_commit(Arc::new(registered(X, "x-1", None, &[])));
    cancel_at_barrier(&faults, hook).await;
    Box::pin(replace_with(r, X, "x-2")).await;
    assert!(!release_held(&faults).await, "the held patch conflicts");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _errors = Box::pin(sync.pass()).await;
    Box::pin(assert_converged(r, NODE, &registry, &[BUILTIN])).await;

    handle.shutdown().await.unwrap();
}

/// F-321-A2-4-R5-2: a failed first pass (`CSINode` read error) changes
/// nothing about what later passes do: an attempt cancelled while its
/// `CSINode` `PUT` is held, a newer registration of the same driver
/// committed meanwhile (with its entries written by another writer), and
/// one pass later both objects carry the newer registration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_2_a_failed_first_pass_never_adopts_a_replacement() {
    const X: &str = "x.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    plant_unrelated(r).await;
    let (faults, registry, sync) = racing_sync(&handle);
    registry.mark_initial_scan_complete();
    faults.fail_next_csinode_get_with(500);
    let errors = Box::pin(sync.pass()).await;
    assert!(!errors.is_empty(), "the first pass fails");

    faults.barrier.store(true, Ordering::SeqCst);
    let hook = sync.before_commit(Arc::new(registered(X, "x-1", None, &[])));
    cancel_at_barrier(&faults, hook).await;
    registry.register(registered(X, "x-2", None, &[]));
    Box::pin(replace_with(r, X, "x-2")).await;
    let _landed = release_held(&faults).await;
    let _errors = Box::pin(sync.pass()).await;
    Box::pin(assert_converged(r, NODE, &registry, &[BUILTIN])).await;

    handle.shutdown().await.unwrap();
}

/// F-321-A2-4-R5-3 / R6-4 (r8: repaired, not prevented): a removal
/// answered with an uncertain `504` that commits only after the same driver
/// registered again (its hook found nothing to write) lands and unpublishes
/// it; the loop's next periodic pass restores it (the node identity cannot
/// watch `CSINode`s, so the resync is the trigger: within one resync of
/// the write, [`super::reconcile::RESYNC`] = 10 s in production).
/// R9-EVIDENCE: the write is released while the loop sleeps after an idle
/// pass, `Node` wakes are off, and exactly the pass that follows the
/// released resync sleep repairs it (r10: the sleep after that pass is
/// held through the read and the loop stopped first, so no later pass can
/// do the repair).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_3_a_stale_removal_is_repaired_by_the_next_pass() {
    const X: &str = "x.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, faults, registry, sync) = Box::pin(converged_with_y(dir.path())).await;
    let sync = sync.with_timing(CALL, EVIDENCE_RESYNC, BUDGET);
    let r = &remote;
    let x = registered(X, "x-1", None, &[]);
    Box::pin(register(&sync, &registry, &x))
        .await
        .expect("register x");
    assert!(registry.deregister(X, None));
    faults.late.store(true, Ordering::SeqCst);
    let _errors = Box::pin(sync.pass()).await;
    assert!(names(&csi_node(r).await.unwrap()).contains(X), "deferred");
    Box::pin(register(&sync, &registry, &x))
        .await
        .expect("registered again");
    faults.watch_stall.store(true, Ordering::SeqCst);
    let (looping, mut clock) = run_clocked(&sync);
    let held = Box::pin(observe(async {
        let idle = clock.idle(EVIDENCE_RESYNC).await;
        faults.barrier_release.notify_one();
        faults.late_landed.notified().await;
        assert!(
            faults.landed_ok.load(Ordering::SeqCst),
            "the late removal landed"
        );
        assert!(
            !names(&csi_node(r).await.unwrap()).contains(X),
            "unpublished"
        );
        let next = clock.one_pass(idle, EVIDENCE_RESYNC).await;
        assert!(
            names(&csi_node(r).await.unwrap()).contains(X),
            "x restored by the periodic pass"
        );
        next
    }))
    .await;
    stop_clocked(looping, held).await;
    let _errors = Box::pin(sync.pass()).await;
    Box::pin(assert_converged(r, NODE, &registry, &[BUILTIN])).await;

    handle.shutdown().await.unwrap();
}

/// F-321-A2-4-R5-4: on a node without a built-in entry, an attempt's
/// `CSINode` creation held past its cancellation, a pass, and an unrelated
/// `CSINode` created and deleted meanwhile: once the creation lands, the
/// next pass removes what it advertised.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_4_a_creation_landing_late_is_reconciled() {
    const X: &str = "x.csi.example.com";
    const OTHER: &str = "csi-late-create-node";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server_with(dir.path(), true)).await;
    let r = &remote;
    let (faults, registry, sync) = Box::pin(other_node_sync(&handle, r, OTHER)).await;
    registry.mark_initial_scan_complete();
    faults.create_barrier.store(true, Ordering::SeqCst);
    let hook = sync.before_commit(Arc::new(registered(X, "x-1", None, &[])));
    cancel_at_barrier(&faults, hook).await;
    let unrelated = CSINodeDriver {
        name: "u.csi.example.com".to_owned(),
        node_id: "u-1".to_owned(),
        ..CSINodeDriver::default()
    };
    Box::pin(admin_replace_csi_node(r, OTHER, vec![unrelated])).await;
    let _errors = Box::pin(sync.pass()).await;
    r.delete_typed::<Kube<CSINode>>(
        &admin(),
        NamespaceScope::Cluster,
        OTHER,
        &DeleteOptions::default(),
    )
    .await
    .expect("delete the CSINode");
    assert!(release_held(&faults).await, "the held creation landed");
    let _errors = Box::pin(sync.pass()).await;
    Box::pin(assert_converged(r, OTHER, &registry, &[])).await;

    handle.shutdown().await.unwrap();
}

/// F-321-A2-4-R5-5 / R6-5 (r8: repaired, not prevented): a `CSINode` write
/// of a previous process (answered `504`, landing only after the restart
/// and the new process's first passes) adds a driver this process does not
/// have; its loop's next periodic pass removes it (within one resync of
/// the write, [`super::reconcile::RESYNC`] = 10 s in production); `y`
/// stays. R9-EVIDENCE: as in R5-3, exactly the pass after the released
/// resync sleep repairs it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_5_a_late_write_of_a_previous_process_is_reconciled() {
    const X: &str = "x.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, old_faults, _old_registry, old) =
        Box::pin(converged_with_y(dir.path())).await;
    let r = &remote;
    old_faults.late.store(true, Ordering::SeqCst);
    let st = old
        .before_commit(Arc::new(registered(X, "x-1", None, &[])))
        .await
        .expect_err("uncertain write");
    assert!(st.is_transient(), "{st:?}");
    drop(old);

    let (faults, registry, sync) = racing_sync(&handle);
    let sync = sync.with_timing(CALL, EVIDENCE_RESYNC, BUDGET);
    let y = registered("y.csi.example.com", "y-1", None, &[]);
    Box::pin(register(&sync, &registry, &y))
        .await
        .expect("y registers again");
    registry.mark_initial_scan_complete();
    let _errors = Box::pin(sync.pass()).await;
    faults.watch_stall.store(true, Ordering::SeqCst);
    let (looping, mut clock) = run_clocked(&sync);
    let held = Box::pin(observe(async {
        let idle = clock.idle(EVIDENCE_RESYNC).await;
        old_faults.barrier_release.notify_one();
        old_faults.late_landed.notified().await;
        assert!(
            old_faults.landed_ok.load(Ordering::SeqCst),
            "the previous process's write landed"
        );
        assert!(names(&csi_node(r).await.unwrap()).contains(X), "x added");
        let next = clock.one_pass(idle, EVIDENCE_RESYNC).await;
        assert!(
            !names(&csi_node(r).await.unwrap()).contains(X),
            "x removed by the periodic pass"
        );
        next
    }))
    .await;
    stop_clocked(looping, held).await;
    let _errors = Box::pin(sync.pass()).await;
    Box::pin(assert_converged(r, NODE, &registry, &[BUILTIN])).await;

    handle.shutdown().await.unwrap();
}

/// F-321-A2-4-R5-6, end state changed by the r9 ruling (upstream
/// `DeRegisterPlugin(name)` on a failed notification drops the earlier
/// registration too): a replacement published by the hook whose
/// notification fails is unregistered with its predecessor, and the next
/// pass removes the driver from both objects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_6_a_failed_notification_unregisters_the_replaced_driver() {
    const X: &str = "x.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _faults, registry, sync) = Box::pin(converged_with_y(dir.path())).await;
    let r = &remote;
    let one = registered(X, "x-1", None, &[]);
    Box::pin(register(&sync, &registry, &one))
        .await
        .expect("register x-1");
    let mut c = csi_node(r).await.unwrap();
    c.spec
        .drivers
        .get_or_insert_with(Vec::new)
        .retain(|d| d.name != X);
    r.update_typed(&admin(), &Kube::new(c), &UpdateOptions::default())
        .await
        .expect("remove the x entry");
    let mut two = registered(X, "x-2", None, &[]);
    two.registration_socket = PathBuf::from("/nonexistent/x-b-reg.sock");
    let two = Arc::new(two);
    sync.before_commit(Arc::clone(&two))
        .await
        .expect("x-2 published");
    let _prev = registry.register_arc(Arc::clone(&two));
    assert!(registry.deregister(X, None), "notification failed");
    let _errors = Box::pin(sync.pass()).await;
    Box::pin(assert_converged(r, NODE, &registry, &[BUILTIN])).await;
    assert!(registry.get(X).is_none());
    assert!(!names(&csi_node(r).await.unwrap()).contains(X));
    assert!(!node_ids(&node(r).await.unwrap()).contains_key(X));

    handle.shutdown().await.unwrap();
}

/// F-321-A2-4-R5-7 (hung API call): with the loop running, a `CSINode`
/// write held indefinitely never stalls the other drivers or the built-in
/// entry: removed meanwhile, they are published again within a bounded
/// time while the write is still held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_7_a_hung_call_never_stalls_other_drivers_or_the_builtin_entry() {
    const OTHER: &str = "csi-hung-call-node";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server_with(dir.path(), true)).await;
    let r = &remote;
    let (faults, registry, sync) = Box::pin(other_node_sync(&handle, r, OTHER)).await;
    let sync = sync.with_builtin_driver(BuiltinDriverState::Ready);
    registry.mark_initial_scan_complete();
    for d in [
        registered("a.csi.example.com", "a-1", None, &[]),
        registered("b.csi.example.com", "b-1", None, &[]),
    ] {
        Box::pin(register(&sync, &registry, &d))
            .await
            .expect("register");
    }
    let looping = tokio::spawn(sync.clone().run());
    let strip = move |keep: &'static [&'static str]| async move {
        let mut c = csi_node_named(r, OTHER).await.unwrap();
        c.spec
            .drivers
            .get_or_insert_with(Vec::new)
            .retain(|d| keep.contains(&d.name.as_str()));
        r.update_typed(&admin(), &Kube::new(c), &UpdateOptions::default())
            .await
            .expect("remove entries");
    };
    faults.barrier.store(true, Ordering::SeqCst);
    strip(&[BUILTIN]).await;
    tokio::time::timeout(Duration::from_secs(10), faults.barrier_arrived.notified())
        .await
        .expect("the loop's repair is held");
    strip(&[]).await;
    let healed = tokio::time::timeout(
        Duration::from_secs(15),
        eventually("b and the built-in entry healed", move || async move {
            csi_node_named(r, OTHER).await.filter(|c| {
                let n = names(c);
                n.contains("b.csi.example.com") && n.contains(BUILTIN)
            })
        }),
    )
    .await;
    assert!(healed.is_ok(), "healed while the write is still held");
    assert!(!faults.landed_ok.load(Ordering::SeqCst), "still held");
    let _stale = release_held(&faults).await;
    looping.abort();
    let _errors = Box::pin(sync.pass()).await;
    Box::pin(assert_converged(r, OTHER, &registry, &[BUILTIN])).await;

    handle.shutdown().await.unwrap();
}

/// F-321-A2-4-R5-8: a registration whose deadline passes while it waits for
/// a pass in progress (an older removal holding its `CSINode` write) writes
/// nothing: no label of it appears, and a later registration with another
/// value of that label succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_8_an_expired_registration_writes_nothing() {
    const X: &str = "x.csi.example.com";
    const ZONE: &str = "topology.example.com/zone";
    let dir = TempDir::new().unwrap();
    let (handle, remote, faults, registry, sync) = Box::pin(converged_with_y(dir.path())).await;
    let r = &remote;
    let one = registered(X, "x-1", None, &[]);
    Box::pin(register(&sync, &registry, &one))
        .await
        .expect("register x-1");
    assert!(registry.deregister(X, None));
    faults.barrier.store(true, Ordering::SeqCst);
    let removal = tokio::spawn({
        let sync = sync.clone();
        async move { Box::pin(sync.pass()).await.len() }
    });
    tokio::time::timeout(Duration::from_secs(5), faults.barrier_arrived.notified())
        .await
        .expect("the removal is held");
    let two = Arc::new(registered(X, "x-2", None, &[(ZONE, "z2")]));
    let expired = tokio::time::timeout(Duration::from_millis(500), sync.before_commit(two)).await;
    assert!(expired.is_err(), "the hook expired");
    let _released = release_held(&faults).await;
    let _removed = removal.await;
    assert_eq!(label(&node(r).await.unwrap(), ZONE), None, "no label");
    let three = registered(X, "x-3", None, &[(ZONE, "z3")]);
    Box::pin(register(&sync, &registry, &three))
        .await
        .expect("x-3 registers");
    let _errors = Box::pin(sync.pass()).await;
    Box::pin(assert_converged(r, NODE, &registry, &[BUILTIN])).await;

    handle.shutdown().await.unwrap();
}

/// F-321-A2-4-R5-9: a `CSINode` created for an earlier `Node` (a held
/// creation landing after the `Node` was deleted and recreated with a new
/// UID) is never adopted: the next pass replaces it by one owned by the
/// current `Node` listing the registry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r5_9_a_csinode_of_an_earlier_node_is_never_adopted() {
    const X: &str = "x.csi.example.com";
    const OTHER: &str = "csi-recreated-node";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server_with(dir.path(), true)).await;
    let r = &remote;
    let (faults, registry, sync) = Box::pin(other_node_sync(&handle, r, OTHER)).await;
    registry.mark_initial_scan_complete();
    faults.create_barrier.store(true, Ordering::SeqCst);
    let hook = sync.before_commit(Arc::new(registered(X, "x-1", None, &[])));
    cancel_at_barrier(&faults, hook).await;
    let (old_uid, new_uid) = Box::pin(recreate_node(r, OTHER)).await;
    assert!(release_held(&faults).await, "the held creation landed");
    let held = faults
        .held_created
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .expect("the held creation answered its object");
    let stale = Kube::<CSINode>::decode(&held.body)
        .expect("decode the late CSINode")
        .0;
    assert!(
        stale
            .metadata
            .owner_references
            .iter()
            .any(|o| o.kind == "Node" && o.uid == old_uid),
        "created for the earlier Node: {:?}",
        stale.metadata.owner_references
    );
    registry.register(registered("y.csi.example.com", "y-1", None, &[]));
    let _errors = Box::pin(sync.pass()).await;
    Box::pin(assert_converged(r, OTHER, &registry, &[])).await;
    let c = csi_node_named(r, OTHER).await.expect("CSINode");
    assert_ne!(c.metadata.uid, stale.metadata.uid, "replaced, not adopted");
    let refs = &c.metadata.owner_references;
    assert!(!refs.is_empty(), "owned");
    assert!(
        refs.iter().all(|o| o.kind != "Node" || o.uid == new_uid)
            && refs.iter().any(|o| o.kind == "Node" && o.uid == new_uid),
        "owned by the current Node only: {refs:?}"
    );

    handle.shutdown().await.unwrap();
}

/// F-321 r4/r5 held writes (`CSINode` update, `Node` patch) of an attempt
/// cancelled meanwhile land after a pass: the next pass converges both
/// objects to the registry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_writes_landing_after_cancellation_converge_to_the_registry() {
    let dir = TempDir::new().unwrap();
    let (handle, remote, faults, registry, sync) = Box::pin(converged_with_y(dir.path())).await;
    let r = &remote;
    for (barrier, name) in [
        (&faults.barrier, "u.csi.example.com"),
        (&faults.node_barrier, "p.csi.example.com"),
    ] {
        barrier.store(true, Ordering::SeqCst);
        let hook = sync.before_commit(Arc::new(registered(name, "1", None, &[])));
        cancel_at_barrier(&faults, hook).await;
        let _errors = Box::pin(sync.pass()).await;
        let _landed = release_held(&faults).await;
        let _errors = Box::pin(sync.pass()).await;
        Box::pin(assert_converged(r, NODE, &registry, &[BUILTIN])).await;
    }

    handle.shutdown().await.unwrap();
}

/// F-321-A2-4-R4-1: a registration of a deregistered driver that fails at
/// its first read, with no registration after it, never strands the older
/// registration: one pass later neither object lists the driver. Two
/// first reads: the `Node` `GET` (the attempt's first read of all), and
/// the first `CSINode` `GET` (after its `Node` step) of an attempt queued
/// behind the older removal's held `CSINode` write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r4_1_a_failed_first_read_never_strands_an_older_removal() {
    for node_read in [true, false] {
        Box::pin(failed_first_read_after_a_removal(node_read)).await;
    }
}

async fn failed_first_read_after_a_removal(node_read: bool) {
    const X: &str = "x.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, faults, registry, sync) = Box::pin(converged_with_y(dir.path())).await;
    let r = &remote;
    let x1 = registered(X, "x-1", None, &[]);
    Box::pin(register(&sync, &registry, &x1))
        .await
        .expect("register x-1");
    assert!(registry.deregister(X, None));
    let attempt = Arc::new(registered(X, "x-3", None, &[]));
    let st = if node_read {
        faults.fail_next_node_get_with(500);
        sync.before_commit(attempt).await
    } else {
        faults.barrier.store(true, Ordering::SeqCst);
        let older = tokio::spawn({
            let sync = sync.clone();
            async move { Box::pin(sync.pass()).await.len() }
        });
        tokio::time::timeout(Duration::from_secs(5), faults.barrier_arrived.notified())
            .await
            .expect("the older removal is held");
        let hook = tokio::spawn({
            let sync = sync.clone();
            async move { sync.before_commit(attempt).await }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        faults.fail_next_csinode_get_with(500);
        assert!(release_held(&faults).await, "the older removal landed");
        let _older = older.await.unwrap();
        hook.await.unwrap()
    }
    .expect_err("the attempt fails at its first read");
    assert!(st.is_transient(), "{st:?}");
    let _errors = Box::pin(sync.pass()).await;
    let n = node(r).await.unwrap();
    assert!(
        !node_ids(&n).contains_key(X),
        "no nodeid entry of the driver (node_read={node_read})"
    );
    let c = csi_node(r).await.unwrap();
    assert!(
        !names(&c).contains(X),
        "no CSINode entry of the driver (node_read={node_read})"
    );
    Box::pin(assert_converged(r, NODE, &registry, &[BUILTIN])).await;

    handle.shutdown().await.unwrap();
}

// ------------------------------------------------------------------ r7

/// Deletes `Node/<name>` and creates it again (a new UID); returns the old
/// and the new UID.
async fn recreate_node(r: &RemoteClient, name: &str) -> (String, String) {
    let old_uid = node_named(r, name).await.expect("Node").metadata.uid;
    r.delete_typed::<Kube<Node>>(
        &admin(),
        NamespaceScope::Cluster,
        name,
        &DeleteOptions::default(),
    )
    .await
    .expect("delete the Node");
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
    .expect("recreate the Node");
    let new_uid = node_named(r, name).await.expect("Node").metadata.uid;
    assert_ne!(old_uid, new_uid);
    (old_uid, new_uid)
}

/// F-321-A2-4-R6-1: with the initial scan not complete (a failed
/// enumeration), a registration that fails partway (its `Node` step wrote
/// the `nodeID`, its `CSINode` write failed; r8 reads both objects before
/// writing) leaves no `nodeID`: this process resolved the driver, so the
/// next pass prunes it before the scan.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_1_a_partial_registration_before_the_scan_leaves_no_nodeid() {
    const X: &str = "x.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    let (faults, registry, sync) = racing_sync(&handle);
    faults.fail_next_with(500);
    let st = sync
        .before_commit(Arc::new(registered(X, "x-1", None, &[])))
        .await
        .expect_err("the CSINode write fails");
    assert!(st.is_transient(), "{st:?}");
    // What the watcher does with a failed registration (F-321 r9).
    assert!(!registry.deregister(X, None));
    assert!(
        node_ids(&node(r).await.unwrap()).contains_key(X),
        "the Node step wrote the nodeID"
    );
    assert!(!registry.initial_scan_complete());
    let _errors = Box::pin(sync.pass()).await;
    assert!(
        !node_ids(&node(r).await.unwrap()).contains_key(X),
        "pruned before the scan: known absent"
    );

    handle.shutdown().await.unwrap();
}

/// F-321-A2-4-R6-1: before the initial scan, a registration adds its
/// entries (replacing its own immutable predecessor) and never removes a
/// driver not scanned yet; neither does a pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_1_b_pre_scan_additions_keep_unscanned_entries() {
    const X: &str = "x.csi.example.com";
    const Z: &str = "z.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    Box::pin(replace_with(r, Z, "z-1")).await;
    Box::pin(replace_with(r, X, "x-0")).await;
    let (_faults, registry, sync) = racing_sync(&handle);
    let x = registered(X, "x-1", None, &[]);
    Box::pin(register(&sync, &registry, &x))
        .await
        .expect("register x before the scan");
    for when in ["after the registration", "after a pass"] {
        let c = csi_node(r).await.unwrap();
        assert_eq!(find(&c, X), Some(x.to_csi_node_driver()), "{when}");
        assert_eq!(
            find(&c, Z).map(|d| d.node_id),
            Some("z-1".to_owned()),
            "{when}"
        );
        let ids = node_ids(&node(r).await.unwrap());
        assert_eq!(ids.get(Z).map(String::as_str), Some("z-1"), "{when}");
        assert_eq!(ids.get(X).map(String::as_str), Some("x-1"), "{when}");
        let _errors = Box::pin(sync.pass()).await;
    }
    assert!(!registry.initial_scan_complete());

    handle.shutdown().await.unwrap();
}

/// F-321-A2-3: after a restart, a refused re-registration of a driver an
/// earlier process published unpublishes it (both objects) without
/// waiting for the initial scan: this process knows it is absent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a2_3_a_refused_re_registration_after_restart_is_unpublished() {
    const X: &str = "x.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    {
        let (_faults, registry, old) = racing_sync(&handle);
        let x = registered(X, "x-1", None, &[]);
        Box::pin(register(&old, &registry, &x))
            .await
            .expect("the earlier process publishes x");
    }
    let (_faults, registry, sync) = racing_sync(&handle);
    let refused = Arc::new(registered(X, &"x".repeat(300), None, &[]));
    let st = sync.before_commit(refused).await.expect_err("refused");
    assert!(!st.is_transient(), "{st:?}");
    // What the watcher does with a failed registration (F-321 r9).
    assert!(!registry.deregister(X, None));
    let _errors = Box::pin(sync.pass()).await;
    assert!(!registry.initial_scan_complete());
    assert!(!node_ids(&node(r).await.unwrap()).contains_key(X));
    assert!(!names(&csi_node(r).await.unwrap()).contains(X));

    handle.shutdown().await.unwrap();
}

/// F-321-A2-4-R6-2: the `Node` is recreated between a pass's `Node` read
/// and its `CSINode` read, and the new `Node`'s own `CSINode` exists by
/// then: the pass re-reads the `Node` before deleting anything (upstream
/// `nodeinfomanager.go`), so that `CSINode` survives (same UID, sentinel
/// annotation kept).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_2_a_stale_node_read_never_deletes_the_current_csinode() {
    const X: &str = "x.csi.example.com";
    const OTHER: &str = "csi-reread-node";
    const SENTINEL: &str = "test.rustkube.io/sentinel";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server_with(dir.path(), true)).await;
    let r = &remote;
    let (faults, registry, sync) = Box::pin(other_node_sync(&handle, r, OTHER)).await;
    registry.mark_initial_scan_complete();
    let x = registered(X, "x-1", None, &[]);
    Box::pin(register(&sync, &registry, &x))
        .await
        .expect("register x");

    faults.get_barrier.store(true, Ordering::SeqCst);
    let pass = tokio::spawn({
        let sync = sync.clone();
        async move { Box::pin(sync.pass()).await.len() }
    });
    tokio::time::timeout(Duration::from_secs(5), faults.barrier_arrived.notified())
        .await
        .expect("the CSINode read is paused");
    let (_old, new_uid) = Box::pin(recreate_node(r, OTHER)).await;
    let gone = r
        .delete_typed::<Kube<CSINode>>(
            &admin(),
            NamespaceScope::Cluster,
            OTHER,
            &DeleteOptions::default(),
        )
        .await;
    assert!(gone.is_ok() || gone.is_err_and(|e| e.is_not_found()));
    let current = r
        .create_typed(
            &admin(),
            &Kube::new(CSINode {
                metadata: rk_api_meta::ObjectMeta {
                    name: OTHER.to_owned(),
                    annotations: Some([(SENTINEL.to_owned(), "keep".to_owned())].into()),
                    owner_references: vec![OwnerReference {
                        api_version: "v1".to_owned(),
                        kind: "Node".to_owned(),
                        name: OTHER.to_owned(),
                        uid: new_uid,
                        ..OwnerReference::default()
                    }],
                    ..rk_api_meta::ObjectMeta::default()
                },
                spec: CSINodeSpec {
                    drivers: Some(vec![x.to_csi_node_driver()]),
                    ..CSINodeSpec::default()
                },
                ..CSINode::default()
            }),
            &CreateOptions::default(),
        )
        .await
        .expect("the new Node's CSINode");
    faults.barrier_release.notify_one();
    let _failures = pass.await.unwrap();
    let c = csi_node_named(r, OTHER).await.expect("CSINode");
    assert_eq!(c.metadata.uid, current.0.metadata.uid, "never deleted");
    assert_eq!(
        c.metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(SENTINEL))
            .map(String::as_str),
        Some("keep")
    );

    handle.shutdown().await.unwrap();
}

/// F-321-A2-4-R6-3: the `Node` is recreated while a registration's
/// `CSINode` creation is held (it lands owned by the earlier `Node`; the
/// garbage collector may delete it at any time): the hook either fails
/// transiently or acknowledges with a live `CSINode` owned by the new
/// `Node`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_3_a_a_registration_never_acks_across_node_incarnations() {
    const X: &str = "x.csi.example.com";
    const OTHER: &str = "csi-incarnation-node";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server_with(dir.path(), true)).await;
    let r = &remote;
    let (faults, registry, sync) = Box::pin(other_node_sync(&handle, r, OTHER)).await;
    registry.mark_initial_scan_complete();
    faults.create_barrier.store(true, Ordering::SeqCst);
    let hook = tokio::spawn({
        let sync = sync.clone();
        async move {
            sync.before_commit(Arc::new(registered(X, "x-1", None, &[])))
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), faults.barrier_arrived.notified())
        .await
        .expect("the creation is held");
    let (_old, new_uid) = Box::pin(recreate_node(r, OTHER)).await;
    assert!(release_held(&faults).await, "the held creation landed");
    match hook.await.unwrap() {
        Ok(()) => {
            let c = csi_node_named(r, OTHER)
                .await
                .expect("acknowledged with a live CSINode");
            assert!(
                c.metadata
                    .owner_references
                    .iter()
                    .any(|o| o.kind == "Node" && o.uid == new_uid),
                "acknowledged with the new Node's CSINode: {:?}",
                c.metadata.owner_references
            );
            assert!(node_ids(&node_named(r, OTHER).await.unwrap()).contains_key(X));
        }
        Err(st) => assert!(st.is_transient(), "{st:?}"),
    }

    handle.shutdown().await.unwrap();
}

/// F-321-A2-4-R6-3: a registration whose final `Node` read fails never
/// acknowledges (a transient failure), however much it published.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_3_b_a_failed_final_node_read_never_acks() {
    const X: &str = "x.csi.example.com";
    const OTHER: &str = "csi-final-read-node";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server_with(dir.path(), true)).await;
    let r = &remote;
    let (faults, registry, sync) = Box::pin(other_node_sync(&handle, r, OTHER)).await;
    registry.mark_initial_scan_complete();
    faults.fail_node_get_after(1, 500);
    let st = sync
        .before_commit(Arc::new(registered(X, "x-1", None, &[])))
        .await
        .expect_err("no acknowledgement without the final observation");
    assert!(st.is_transient(), "{st:?}");

    handle.shutdown().await.unwrap();
}

/// F-321-A2-4-R6-5 (r8: repaired, not prevented): a previous process's
/// `nodes/status` patch adding a driver's `nodeID` and topology label lands
/// after the restart (on a quiet `Node`, nothing refuses it). With the
/// watch up and a 30 s resync, the new loop removes the `nodeID` on that
/// write's watch event: its resync sleeps are never released, so only
/// wakes start passes; with the watch down, the pass after the released
/// resync sleep does (R9-EVIDENCE).
/// The label stays: labels are never removed (upstream; they may be
/// shared, F-321-A2-2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_5_a_late_topology_patch_of_a_previous_process_is_repaired() {
    for watch_up in [true, false] {
        Box::pin(late_topology_patch_is_repaired(watch_up)).await;
    }
}

async fn late_topology_patch_is_repaired(watch_up: bool) {
    const X: &str = "x.csi.example.com";
    const ZONE: &str = "topology.example.com/zone";
    const OTHER: &str = "csi-late-label-node";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server_with(dir.path(), true)).await;
    let r = &remote;
    let (faults, old_registry, old) = Box::pin(other_node_sync(&handle, r, OTHER)).await;
    old_registry.mark_initial_scan_complete();
    quiet_node(r, OTHER).await;
    faults.node_barrier.store(true, Ordering::SeqCst);
    let hook = old.before_commit(Arc::new(registered(X, "x-1", None, &[(ZONE, "z2")])));
    cancel_at_barrier(&faults, hook).await;
    drop(old);

    let (new_faults, registry, sync) = racing_sync_for(&handle, OTHER);
    let resync = if watch_up {
        Duration::from_secs(30)
    } else {
        new_faults.watch_stall.store(true, Ordering::SeqCst);
        EVIDENCE_RESYNC
    };
    let sync = sync.with_timing(CALL, resync, BUDGET);
    registry.mark_initial_scan_complete();
    let (looping, mut clock) = run_clocked(&sync);
    let held = Box::pin(observe(async {
        let idle = clock.idle(resync).await;
        while new_faults.watch_opens.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            release_held(&faults).await,
            "the old process's patch landed"
        );
        let has_x = |n: &Node| node_ids(n).contains_key(X);
        let n = node_named(r, OTHER).await.unwrap();
        assert_eq!(
            label(&n, ZONE).as_deref(),
            Some("z2"),
            "watch_up={watch_up}"
        );
        if watch_up {
            // Only wakes start passes (no sleep is released): one of
            // them, after the write, removes the `nodeID`.
            let mut held = vec![idle];
            while has_x(&node_named(r, OTHER).await.unwrap()) {
                held.push(clock.nap().await);
            }
            held
        } else {
            assert!(has_x(&n), "the old process's nodeID landed");
            let next = clock.one_pass(idle, resync).await;
            assert!(
                !has_x(&node_named(r, OTHER).await.unwrap()),
                "x's nodeID removed by the periodic pass"
            );
            vec![next]
        }
    }))
    .await;
    stop_clocked(looping, held).await;
    let n = node_named(r, OTHER).await.unwrap();
    assert_eq!(label(&n, ZONE).as_deref(), Some("z2"), "labels stay");
    assert!(
        csi_node_named(r, OTHER)
            .await
            .is_none_or(|c| !names(&c).contains(X))
    );

    handle.shutdown().await.unwrap();
}

/// F-321-A2-4-R6-6: a pass planned while `x-2` was registered has its
/// repair write held; meanwhile `x-1` registers again (replacing `x-2`)
/// and is republished on both objects. The held write conflicts and the pass
/// drops its stale plan: when it returns both objects still carry `x-1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r6_6_a_re_registration_during_a_conflict_retry_keeps_the_current_driver() {
    const X: &str = "x.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, faults, registry, sync) = Box::pin(converged_with_y(dir.path())).await;
    let r = &remote;
    let one = registered(X, "x-1", None, &[]);
    Box::pin(register(&sync, &registry, &one))
        .await
        .expect("register x-1");
    let one = registry.get(X).expect("x-1 registered");
    let two = Arc::new(registered(X, "x-2", None, &[]));
    let _prev = registry.register_arc(Arc::clone(&two));
    let mut c = csi_node(r).await.unwrap();
    c.spec
        .drivers
        .get_or_insert_with(Vec::new)
        .retain(|d| d.name != X);
    r.update_typed(&admin(), &Kube::new(c), &UpdateOptions::default())
        .await
        .expect("strip x");
    faults.barrier.store(true, Ordering::SeqCst);
    let pass = tokio::spawn({
        let sync = sync.clone();
        async move { Box::pin(sync.pass()).await.len() }
    });
    tokio::time::timeout(Duration::from_secs(5), faults.barrier_arrived.notified())
        .await
        .expect("the repair write is held");
    assert!(registry.register_arc(one).is_some(), "x-1 replaces x-2");
    Box::pin(replace_with(r, X, "x-1")).await;
    assert!(!release_held(&faults).await, "the held write conflicts");
    let _failures = pass.await.unwrap();
    assert_eq!(
        node_ids(&node(r).await.unwrap()).get(X).map(String::as_str),
        Some("x-1")
    );
    assert_eq!(
        find(&csi_node(r).await.unwrap(), X).map(|d| d.node_id),
        Some("x-1".to_owned())
    );

    handle.shutdown().await.unwrap();
}

/// F-321-R6-WATCH: every `Node` watch open hangs: the loop's watch gives up
/// on each open at the call deadline and reconnects, and periodic passes
/// keep repairing drift meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn watch_a_stuck_open_reconnects_and_passes_continue() {
    const Y: &str = "y.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, faults, registry, sync) = Box::pin(converged_with_y(dir.path())).await;
    let r = &remote;
    faults.watch_stall.store(true, Ordering::SeqCst);
    let run = tokio::spawn(sync.clone().run());
    let mut c = csi_node(r).await.unwrap();
    c.spec
        .drivers
        .get_or_insert_with(Vec::new)
        .retain(|d| d.name != Y);
    r.update_typed(&admin(), &Kube::new(c), &UpdateOptions::default())
        .await
        .expect("drift");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let healed = names(&csi_node(r).await.unwrap()).contains(Y);
        if healed && faults.watch_opens.load(Ordering::SeqCst) >= 2 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "healed={healed} opens={}",
            faults.watch_opens.load(Ordering::SeqCst)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    run.abort();
    drop(run.await);
    assert_eq!(registry.names().len(), 1);

    handle.shutdown().await.unwrap();
}

/// F-321-R6-BACKOFF: a competing writer changes the `Node` before every
/// one of the loop's patches (each a genuine `409`, each also a watch
/// event waking the loop): exhausted passes are throttled regardless of
/// those wakes. Over 6 s: at most 30 patches (6 per pass, passes 1 s, 2 s,
/// 4 s apart); without the throttle the wakes drive passes back to back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backoff_conflicts_are_throttled_against_a_competing_node_writer() {
    const OTHER: &str = "csi-contended-node";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server_with(dir.path(), true)).await;
    let r = &remote;
    let (faults, registry, sync) = Box::pin(other_node_sync(&handle, r, OTHER)).await;
    let sync = sync.with_timing(CALL, super::reconcile::RESYNC, BUDGET);
    registry.mark_initial_scan_complete();
    registry.register(registered("x.csi.example.com", "x-1", None, &[]));
    faults.compete.store(true, Ordering::SeqCst);
    let run = tokio::spawn(sync.clone().run());
    tokio::time::sleep(Duration::from_secs(6)).await;
    run.abort();
    drop(run.await);
    let patches = faults.node_patches();
    println!(
        "F-321-R6-BACKOFF: {patches} Node patches in 6 s against a competing writer \
         ({} competing writes)",
        faults.competed.load(Ordering::SeqCst)
    );
    assert!(patches <= 30, "throttled: {patches} patches in 6 s");

    handle.shutdown().await.unwrap();
}

// ------------------------------------------------------------------ r8

/// R9-EVIDENCE: the resync of the repair proofs; an idle wait (this long)
/// is told apart from an error backoff (1 s first).
const EVIDENCE_RESYNC: Duration = Duration::from_secs(2);

/// The loop's sleeps under the controlled clock ([`test_clock`]).
struct Clock(tokio::sync::mpsc::Receiver<Nap>);

impl Clock {
    /// The loop's next sleep (it ends a pass).
    async fn nap(&mut self) -> Nap {
        self.0.recv().await.expect("the loop runs")
    }

    /// The next sleep, which must follow a pass without failures (it lasts
    /// the resync).
    async fn idle(&mut self, resync: Duration) -> Nap {
        let nap = self.nap().await;
        assert_eq!(nap.dur, resync, "a completed idle pass");
        nap
    }

    /// Ends `idle` (its resync elapsed) and waits until the pass it starts
    /// completed.
    async fn next_pass(&mut self, idle: Nap) -> Nap {
        assert!(idle.release.send(()).is_ok(), "the loop still sleeps");
        self.nap().await
    }

    /// F-321 r10 (R9-EVIDENCE): ends `idle` and returns the sleep that
    /// ends exactly the pass it started, which must be clean (it lasts
    /// `resync`). The caller holds it through its assertion reads and
    /// stops the loop before dropping it ([`stop_clocked`]): no second
    /// pass can run first, so a missed or failed repair fails the test.
    async fn one_pass(&mut self, idle: Nap, resync: Duration) -> Nap {
        let next = self.next_pass(idle).await;
        assert_eq!(next.dur, resync, "a clean pass");
        next
    }
}

/// Stops a clocked loop, then releases the sleeps the test still holds.
async fn stop_clocked<T>(looping: tokio::task::JoinHandle<()>, held: T) {
    looping.abort();
    let _stopped = looping.await;
    drop(held);
}

/// The loop of `sync` under the controlled clock.
fn run_clocked(sync: &TestSync) -> (tokio::task::JoinHandle<()>, Clock) {
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    let looping = tokio::spawn(test_clock::scope(tx, Box::pin(sync.clone().run())));
    (looping, Clock(rx))
}

/// R9-EVIDENCE: the whole observation bounded by one deadline; returns
/// what it still holds (the loop's sleeps).
async fn observe<T, F: Future<Output = T>>(f: F) -> T {
    let deadline = tokio::time::Instant::now() + WAIT;
    tokio::time::timeout_at(deadline, f)
        .await
        .expect("observed before the deadline")
}

/// Waits until `Node/<name>` kept its `resourceVersion` for a second (the
/// controllers' first writes done): a held write over it then lands unless
/// the sync itself writes the `Node`.
async fn quiet_node(r: &RemoteClient, name: &str) {
    let deadline = Instant::now() + WAIT;
    let (mut last, mut since) = (String::new(), Instant::now());
    loop {
        let rv = node_named(r, name)
            .await
            .expect("Node")
            .metadata
            .resource_version;
        if rv != last {
            (last, since) = (rv, Instant::now());
        } else if since.elapsed() >= Duration::from_secs(1) {
            return;
        }
        assert!(Instant::now() < deadline, "Node {name} never settled");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// F-321-A2-4-R7-3: `x-1` registers again (replacing `x-2`) while a pass
/// planned from `x-2` waits for its first `CSINode` read: the pass is
/// discarded before any write (no `CSINode` `PUT`, no `Node` patch of the
/// stale plan); both objects keep `x-1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_3_a_a_registry_change_before_the_first_write_discards_the_stale_pass() {
    const X: &str = "x.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, faults, registry, sync) = Box::pin(converged_with_y(dir.path())).await;
    let r = &remote;
    let one = registered(X, "x-1", None, &[]);
    Box::pin(register(&sync, &registry, &one))
        .await
        .expect("register x-1");
    let one = registry.get(X).expect("x-1 registered");
    let two = Arc::new(registered(X, "x-2", None, &[]));
    let _prev = registry.register_arc(Arc::clone(&two));
    let (updates, patches) = (faults.updates(), faults.node_patches());
    faults.get_barrier.store(true, Ordering::SeqCst);
    let pass = tokio::spawn({
        let sync = sync.clone();
        async move { Box::pin(sync.pass()).await.len() }
    });
    tokio::time::timeout(Duration::from_secs(5), faults.barrier_arrived.notified())
        .await
        .expect("the pass's first CSINode read is held");
    assert!(registry.register_arc(one).is_some(), "x-1 replaces x-2");
    faults.barrier_release.notify_one();
    let _failures = pass.await.unwrap();
    assert_eq!(
        faults.updates(),
        updates,
        "no CSINode write of the stale plan"
    );
    assert_eq!(
        faults.node_patches(),
        patches,
        "no Node write of the stale plan"
    );
    assert_eq!(
        node_ids(&node(r).await.unwrap()).get(X).map(String::as_str),
        Some("x-1")
    );
    assert_eq!(
        find(&csi_node(r).await.unwrap(), X).map(|d| d.node_id),
        Some("x-1".to_owned())
    );

    handle.shutdown().await.unwrap();
}

/// F-321-A2-4-R7-4: before the initial scan, a registration the hook
/// published whose `NotifyRegistrationStatus` then fails (the watcher
/// unregisters the name, as upstream) is unpublished from both objects by the
/// next passes; a driver not scanned yet stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_4_a_a_failed_notification_unpublishes_before_the_scan() {
    Box::pin(pre_scan_withdrawal_unpublishes(false)).await;
}

/// F-321-A2-4-R7-4: likewise for a registration deregistered (its socket
/// removed) before the initial scan.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_4_b_a_pre_scan_deregistration_unpublishes() {
    Box::pin(pre_scan_withdrawal_unpublishes(true)).await;
}

async fn pre_scan_withdrawal_unpublishes(deregister: bool) {
    const X: &str = "x.csi.example.com";
    const Z: &str = "z.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server(dir.path())).await;
    let r = &remote;
    Box::pin(replace_with(r, Z, "z-1")).await;
    let (_faults, registry, sync) = racing_sync(&handle);
    let x = Arc::new(registered(X, "x-1", None, &[]));
    sync.before_commit(Arc::clone(&x))
        .await
        .expect("x published");
    let _replaced = registry.register_arc(Arc::clone(&x));
    if deregister {
        // Its socket removed.
        assert!(registry.deregister(X, Some(&x.registration_socket)));
    } else {
        // F-321 r9: a failed notification unregisters the name.
        assert!(registry.deregister(X, None));
    }
    pass_ok(&sync).await;
    pass_ok(&sync).await;
    let c = csi_node(r).await.unwrap();
    assert!(!names(&c).contains(X), "x unpublished from the CSINode");
    assert!(names(&c).contains(Z), "the unscanned z stays");
    let ids = node_ids(&node(r).await.unwrap());
    assert!(!ids.contains_key(X), "x's nodeID removed");
    assert_eq!(ids.get(Z).map(String::as_str), Some("z-1"));
    assert!(!registry.initial_scan_complete());

    handle.shutdown().await.unwrap();
}

/// F-321-A2-4-R7-5: a `Node` at the exact annotation budget (256 KiB of
/// keys and values) holding only a stale `nodeID`: the pass's first `Node`
/// write is the shrinking removal (no `422`); the padding stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r7_5_a_a_full_annotation_budget_still_prunes_a_stale_id() {
    const OTHER: &str = "csi-full-budget-node";
    const PAD: &str = "example.com/pad";
    const IDS: &str = r#"{"x.csi.example.com":"x-1"}"#;
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server_with(dir.path(), true)).await;
    let r = &remote;
    let pad = "p".repeat(262_144 - NODE_ID_KEY.len() - IDS.len() - PAD.len());
    r.create_typed(
        &admin(),
        &Kube::new(Node {
            metadata: rk_api_meta::ObjectMeta {
                name: OTHER.to_owned(),
                annotations: Some(BTreeMap::from([
                    (NODE_ID_KEY.to_owned(), IDS.to_owned()),
                    (PAD.to_owned(), pad.clone()),
                ])),
                ..rk_api_meta::ObjectMeta::default()
            },
            ..Node::default()
        }),
        &CreateOptions::default(),
    )
    .await
    .expect("create the full Node");
    let (_faults, registry, sync) = racing_sync_for(&handle, OTHER);
    registry.mark_initial_scan_complete();
    pass_ok(&sync).await;
    pass_ok(&sync).await;
    let n = node_named(r, OTHER).await.unwrap();
    assert!(node_ids(&n).is_empty(), "the stale nodeID is pruned");
    assert_eq!(
        n.metadata.annotations.as_ref().and_then(|a| a.get(PAD)),
        Some(&pad),
        "the padding stays"
    );

    handle.shutdown().await.unwrap();
}

/// F-321 r8: a stale write changing the value of a topology label a
/// registered driver claims is restored by the next pass; a label removed
/// meanwhile stays removed (F-321-A2-2) and a key no registered driver
/// claims is left as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_a_changed_topology_value_of_a_registered_driver_is_restored() {
    const X: &str = "x.csi.example.com";
    const ZONE: &str = "topology.example.com/zone";
    const RACK: &str = "topology.example.com/rack";
    const UNCLAIMED: &str = "example.com/unclaimed";
    let dir = TempDir::new().unwrap();
    let (handle, remote, faults, registry, sync) = Box::pin(converged_with_y(dir.path())).await;
    let r = &remote;
    let x = registered(X, "x-1", None, &[(ZONE, "z1"), (RACK, "r1")]);
    Box::pin(register(&sync, &registry, &x))
        .await
        .expect("register x");
    admin_patch_node(
        r,
        serde_json::json!({"metadata": {"labels": {ZONE: "z2", RACK: null, UNCLAIMED: "u2"}}}),
    )
    .await;
    let patches = faults.node_patches();
    pass_ok(&sync).await;
    let n = node(r).await.unwrap();
    assert_eq!(label(&n, ZONE).as_deref(), Some("z1"), "restored");
    assert_eq!(label(&n, RACK), None, "a removed label stays removed");
    assert_eq!(label(&n, UNCLAIMED).as_deref(), Some("u2"), "left alone");
    assert_eq!(faults.node_patches(), patches + 1, "one Node write");

    handle.shutdown().await.unwrap();
}

// ------------------------------------------------------------------ r9

/// Admin JSON merge patch of `Node/<name>`.
async fn admin_patch_node_named(r: &RemoteClient, name: &str, patch: serde_json::Value) {
    r.patch_typed::<Kube<Node>>(
        &admin(),
        NamespaceScope::Cluster,
        name,
        PatchBody::merge_patch(patch.to_string().into_bytes()),
        &PatchOptions::default(),
    )
    .await
    .expect("admin patch of the Node");
}

/// F-321-A2-4-R8-2 (R9-B): a driver registered with a protected topology
/// label the `Node` already carried (no label write needed), whose value an
/// admin then changes, never blocks another driver: `y`'s registration
/// patch carries `y`'s keys only and succeeds; the background restore of
/// `x`'s value is refused (`403`, logged against `x`), the protected `z2`
/// stays, and it is retried at most once per resync.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_2_a_protected_label_of_one_driver_never_blocks_another() {
    const X: &str = "x.csi.example.com";
    const Y: &str = "y2.csi.example.com";
    const ZONE: &str = "node-restriction.kubernetes.io/zone";
    let dir = TempDir::new().unwrap();
    let (handle, remote, faults, registry, sync) = Box::pin(converged_with_y(dir.path())).await;
    let sync = sync.with_timing(CALL, Duration::from_secs(30), BUDGET);
    let r = &remote;
    admin_patch_node(r, serde_json::json!({"metadata": {"labels": {ZONE: "z1"}}})).await;
    let x = registered(X, "x-1", None, &[(ZONE, "z1")]);
    Box::pin(register(&sync, &registry, &x))
        .await
        .expect("x registers: its label is already there");
    admin_patch_node(r, serde_json::json!({"metadata": {"labels": {ZONE: "z2"}}})).await;
    let y = registered(Y, "y2-1", None, &[]);
    Box::pin(register(&sync, &registry, &y))
        .await
        .expect("y registers despite x's protected label");
    let n = node(r).await.unwrap();
    assert_eq!(node_ids(&n).get(Y).map(String::as_str), Some("y2-1"));
    assert_eq!(
        find(&csi_node(r).await.unwrap(), Y),
        Some(y.to_csi_node_driver())
    );
    assert_eq!(label(&n, ZONE).as_deref(), Some("z2"));
    let patches = faults.node_patches();
    pass_ok(&sync).await;
    assert_eq!(faults.node_patches(), patches + 1, "one refused restore");
    pass_ok(&sync).await;
    assert_eq!(
        faults.node_patches(),
        patches + 1,
        "not again within the resync"
    );
    let n = node(r).await.unwrap();
    assert_eq!(
        label(&n, ZONE).as_deref(),
        Some("z2"),
        "the protected label stays"
    );
    assert_eq!(node_ids(&n).get(Y).map(String::as_str), Some("y2-1"));

    handle.shutdown().await.unwrap();
}

/// A joined node with a ready built-in driver, the external drivers `live`
/// registered, the initial scan complete; its `Node` carries the string
/// `{` as nodeid annotation (valid metadata, unparsable JSON) and its
/// `CSINode` holds `drivers` (none: no `CSINode`).
async fn builtin_with_bad_annotation(
    dir: &Path,
    live: &[RegisteredCsiDriver],
    drivers: Option<Vec<CSINodeDriver>>,
) -> (ServerHandle, RemoteClient, Arc<Faults>, TestSync) {
    const OTHER: &str = "csi-bad-annotation-node";
    let (handle, remote, _) = Box::pin(start_server_with(dir, true)).await;
    let (faults, registry, sync) = Box::pin(other_node_sync(&handle, &remote, OTHER)).await;
    let sync = sync.with_builtin_driver(BuiltinDriverState::Ready);
    for d in live {
        registry.register(d.clone());
    }
    registry.mark_initial_scan_complete();
    admin_patch_node_named(
        &remote,
        OTHER,
        serde_json::json!({"metadata": {"annotations": {NODE_ID_KEY: "{"}}}),
    )
    .await;
    if let Some(drivers) = drivers {
        Box::pin(admin_replace_csi_node(&remote, OTHER, drivers)).await;
    }
    (handle, remote, faults, sync)
}

/// RC16FC-01-B-R8-3 (R9-C): an unparsable external nodeid annotation is
/// reported and left alone, and the built-in entry, planned from local
/// state only, is still published (no `CSINode` before), or converged from
/// an old `nodeID` (its removal and re-addition, two writes) and never
/// left absent; a registered external driver's entry stays (R9-1: an
/// unregistered one is withdrawn, see
/// `r9_1_a_unparsable_annotation_never_keeps_an_unregistered_driver_advertised`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_3_a_unparsable_annotation_never_blocks_the_builtin_entry() {
    const OTHER: &str = "csi-bad-annotation-node";
    let mut old = builtin_driver_entry(OTHER);
    old.node_id = "old-node".to_owned();
    let external = CSINodeDriver {
        name: "e.csi.example.com".to_owned(),
        node_id: "e-1".to_owned(),
        ..CSINodeDriver::default()
    };
    for drivers in [None, Some(vec![old, external.clone()])] {
        let dir = TempDir::new().unwrap();
        let had = drivers.is_some();
        let live = [registered("e.csi.example.com", "e-1", None, &[])];
        let (handle, remote, _faults, sync) =
            Box::pin(builtin_with_bad_annotation(dir.path(), &live, drivers)).await;
        let r = &remote;
        for _ in 0..2 {
            let errors = Box::pin(sync.pass()).await;
            let e = errors
                .get(super::reconcile::NODE_KEY)
                .expect("the Node error");
            assert!(e.message().contains(NODE_ID_KEY), "{e}");
            assert!(
                !errors.contains_key(super::reconcile::CSI_NODE_KEY),
                "{errors:?}"
            );
        }
        let n = node_named(r, OTHER).await.unwrap();
        let ann = n
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(NODE_ID_KEY));
        assert_eq!(ann.map(String::as_str), Some("{"), "left alone");
        let c = csi_node_named(r, OTHER)
            .await
            .expect("the built-in entry is published");
        assert_eq!(
            find(&c, BUILTIN),
            Some(builtin_driver_entry(OTHER)),
            "the canonical built-in entry (old nodeID: {had})"
        );
        if had {
            assert_eq!(find(&c, "e.csi.example.com"), Some(external.clone()));
        }
        handle.shutdown().await.unwrap();
    }
}

/// F-321 r9 (R9-C): a built-in `nodeID` change is two consecutive writes;
/// a registry change between them discards the pass, which is planned
/// again at once and adds the entry; a failed addition leaves it absent
/// only until the next pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r9_c_builtin_replacement_replans_and_retries_its_addition() {
    const OTHER: &str = "csi-builtin-swap-node";
    for fail_add in [false, true] {
        let dir = TempDir::new().unwrap();
        let (handle, remote, _) = Box::pin(start_server_with(dir.path(), true)).await;
        let r = &remote;
        let (faults, registry, sync) = Box::pin(other_node_sync(&handle, r, OTHER)).await;
        let sync = sync.with_builtin_driver(BuiltinDriverState::Ready);
        registry.mark_initial_scan_complete();
        let mut old = builtin_driver_entry(OTHER);
        old.node_id = "old-node".to_owned();
        Box::pin(admin_replace_csi_node(r, OTHER, vec![old])).await;
        let g = registered("g.csi.example.com", "g-1", None, &[]);
        if fail_add {
            faults.fail_next_with(0);
            faults.fail_next_with(500);
        } else {
            let (registry, g) = (registry.clone(), g.clone());
            *faults.after_update.lock().unwrap() = Some(Box::new(move || {
                registry.register(g);
            }));
        }
        let errors = Box::pin(sync.pass()).await;
        let c = csi_node_named(r, OTHER).await.unwrap();
        if fail_add {
            assert!(
                errors.contains_key(super::reconcile::CSI_NODE_KEY),
                "{errors:?}"
            );
            assert_eq!(find(&c, BUILTIN), None, "removed, its addition failed");
            pass_ok(&sync).await;
        } else {
            assert!(errors.is_empty(), "{errors:?}");
            assert_eq!(find(&c, "g.csi.example.com"), Some(g.to_csi_node_driver()));
        }
        let c = csi_node_named(r, OTHER).await.unwrap();
        assert_eq!(
            find(&c, BUILTIN),
            Some(builtin_driver_entry(OTHER)),
            "fail_add={fail_add}"
        );
        handle.shutdown().await.unwrap();
    }
}

/// F-321-A2-4-R8-4 (R9-D): under sustained contention the conflict
/// throttle doubles to the production resync and stays there (1, 2, 4, 8,
/// 10, 10 s on the controlled clock); once the contention stops, a stale
/// `nodeID` injected during the sixth wait is repaired by the pass that
/// ends it, at the next 10 s mark.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r8_4_a_conflict_backoff_is_capped_at_the_resync() {
    const OTHER: &str = "csi-backoff-cap-node";
    const X: &str = "x.csi.example.com";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server_with(dir.path(), true)).await;
    let r = &remote;
    let (faults, registry, sync) = Box::pin(other_node_sync(&handle, r, OTHER)).await;
    let sync = sync.with_timing(CALL, super::reconcile::RESYNC, BUDGET);
    registry.mark_initial_scan_complete();
    registry.register(registered(X, "x-1", None, &[]));
    faults.compete.store(true, Ordering::SeqCst);
    let (looping, mut clock) = run_clocked(&sync);
    let held = Box::pin(observe(async {
        let mut waits = Vec::new();
        let mut sixth = None;
        for i in 0..6 {
            let nap = clock.nap().await;
            waits.push(nap.dur);
            if i < 5 {
                assert!(nap.release.send(()).is_ok());
            } else {
                sixth = Some(nap);
            }
        }
        let s = Duration::from_secs;
        assert_eq!(
            waits,
            [s(1), s(2), s(4), s(8), s(10), s(10)],
            "throttle capped at the resync"
        );
        faults.compete.store(false, Ordering::SeqCst);
        admin_patch_node_named(
            r,
            OTHER,
            serde_json::json!({"metadata": {"annotations": {
                NODE_ID_KEY: r#"{"stale.csi.example.com":"s-1"}"#,
            }}}),
        )
        .await;
        let next = clock
            .one_pass(sixth.expect("sixth wait"), super::reconcile::RESYNC)
            .await;
        assert_eq!(
            node_ids(&node_named(r, OTHER).await.unwrap()),
            BTreeMap::from([(X.to_owned(), "x-1".to_owned())]),
            "the stale nodeID repaired by that pass"
        );
        next
    }))
    .await;
    stop_clocked(looping, held).await;

    handle.shutdown().await.unwrap();
}

/// F-321 r9 (3): unregistering a name nothing published (before and past
/// the initial scan) writes neither object.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r9_unregistering_an_unpublished_name_writes_nothing() {
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server(dir.path())).await;
    let (faults, registry, sync) = racing_sync(&handle);
    let y = registered("y.csi.example.com", "y-1", None, &[]);
    Box::pin(register(&sync, &registry, &y))
        .await
        .expect("register y");
    pass_ok(&sync).await;
    for scanned in [false, true] {
        if scanned {
            registry.mark_initial_scan_complete();
            pass_ok(&sync).await;
        }
        let writes = faults.writes();
        assert!(!registry.deregister("never.csi.example.com", None));
        pass_ok(&sync).await;
        pass_ok(&sync).await;
        assert_eq!(faults.writes(), writes, "no write (scanned={scanned})");
    }
    assert!(names(&csi_node(&remote).await.unwrap()).contains("y.csi.example.com"));

    handle.shutdown().await.unwrap();
}

// ------------------------------------------------------------------ r10

/// F-321-A2-4-R9-1: with the string `{` as nodeid annotation, an explicitly
/// unregistered `x` is still withdrawn from the `CSINode` (upstream
/// uninstalls from the `CSINode` before the annotation is parsed): before
/// the initial scan (`x` resolved, the unscanned `z` kept) and past it (`z`
/// registered and kept). The annotation is reported and left byte for
/// byte; the built-in entry stays canonical.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r9_1_a_unparsable_annotation_never_keeps_an_unregistered_driver_advertised() {
    const OTHER: &str = "csi-bad-annotation-node";
    const X: &str = "x.csi.example.com";
    const Z: &str = "z.csi.example.com";
    let entry = |name: &str, id: &str| CSINodeDriver {
        name: name.to_owned(),
        node_id: id.to_owned(),
        ..CSINodeDriver::default()
    };
    for scanned in [false, true] {
        let dir = TempDir::new().unwrap();
        let (handle, remote, _) = Box::pin(start_server_with(dir.path(), true)).await;
        let r = &remote;
        let (_faults, registry, sync) = Box::pin(other_node_sync(&handle, r, OTHER)).await;
        let sync = sync.with_builtin_driver(BuiltinDriverState::Ready);
        registry.register(registered(X, "x-1", None, &[]));
        assert!(registry.deregister(X, None), "x explicitly unregistered");
        if scanned {
            registry.register(registered(Z, "z-1", None, &[]));
            registry.mark_initial_scan_complete();
        }
        admin_patch_node_named(
            r,
            OTHER,
            serde_json::json!({"metadata": {"annotations": {NODE_ID_KEY: "{"}}}),
        )
        .await;
        let drivers = vec![
            builtin_driver_entry(OTHER),
            entry(X, "x-1"),
            entry(Z, "z-1"),
        ];
        Box::pin(admin_replace_csi_node(r, OTHER, drivers)).await;
        let errors = Box::pin(sync.pass()).await;
        let e = errors
            .get(super::reconcile::NODE_KEY)
            .expect("the Node error");
        assert!(e.message().contains(NODE_ID_KEY), "{e}");
        let c = csi_node_named(r, OTHER).await.unwrap();
        assert_eq!(find(&c, X), None, "x withdrawn (scanned={scanned})");
        assert_eq!(find(&c, Z), Some(entry(Z, "z-1")), "scanned={scanned}");
        assert_eq!(find(&c, BUILTIN), Some(builtin_driver_entry(OTHER)));
        let n = node_named(r, OTHER).await.unwrap();
        let ann = n
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(NODE_ID_KEY));
        assert_eq!(ann.map(String::as_str), Some("{"), "left byte for byte");
        handle.shutdown().await.unwrap();
    }
}

/// F-321-A2-4-R9-4: replacing the registered `x-1` by `x-2` (another
/// `nodeID`: an immutable change) leaves the live `CSINode` entry listed
/// while the candidate's `Node` patch is in flight (upstream
/// `InstallCSIDriver` updates the `Node` first): no `CSINode` write before
/// it. Accepted, both objects carry `x-2`; refused (`403`: a
/// `NodeRestriction`-protected topology label), the name is unregistered
/// (R9-A) and the next pass withdraws it from both objects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r9_4_a_a_replacement_keeps_the_live_entry_during_its_node_write() {
    const X: &str = "x.csi.example.com";
    const ZONE: &str = "node-restriction.kubernetes.io/zone";
    for refused in [false, true] {
        let dir = TempDir::new().unwrap();
        let (handle, remote, faults, registry, sync) = Box::pin(converged_with_y(dir.path())).await;
        let r = &remote;
        let one = registered(X, "x-1", None, &[]);
        Box::pin(register(&sync, &registry, &one))
            .await
            .expect("register x-1");
        let topology: &[(&str, &str)] = if refused { &[(ZONE, "z1")] } else { &[] };
        let two = registered(X, "x-2", None, topology);
        let updates = faults.updates();
        faults.node_barrier.store(true, Ordering::SeqCst);
        let hook = tokio::spawn({
            let (sync, registry, two) = (sync.clone(), registry.clone(), two.clone());
            async move { Box::pin(register(&sync, &registry, &two)).await }
        });
        tokio::time::timeout(Duration::from_secs(5), faults.barrier_arrived.notified())
            .await
            .expect("the candidate's Node patch is held");
        assert_eq!(
            faults.updates(),
            updates,
            "no CSINode write before the Node patch (refused={refused})"
        );
        assert_eq!(
            find(&csi_node(r).await.unwrap(), X).map(|d| d.node_id),
            Some("x-1".to_owned()),
            "the live entry stays listed (refused={refused})"
        );
        assert_eq!(release_held(&faults).await, !refused, "the Node patch");
        let outcome = hook.await.unwrap();
        let c = if refused {
            assert!(outcome.is_err(), "{outcome:?}");
            assert!(registry.get(X).is_none(), "unregistered (R9-A)");
            pass_ok(&sync).await;
            let c = csi_node(r).await.unwrap();
            assert_eq!(find(&c, X), None, "withdrawn from the CSINode");
            assert!(!node_ids(&node(r).await.unwrap()).contains_key(X));
            c
        } else {
            outcome.expect("x-2 registered");
            let c = csi_node(r).await.unwrap();
            assert_eq!(find(&c, X), Some(two.to_csi_node_driver()));
            assert_eq!(
                node_ids(&node(r).await.unwrap()).get(X).map(String::as_str),
                Some("x-2")
            );
            c
        };
        assert!(names(&c).contains("y.csi.example.com"), "y kept");
        handle.shutdown().await.unwrap();
    }
}

/// F-321-A2-2-R9-2: `a` and `b` claim `example.com/a` and `example.com/b`
/// (both `one`), whose values an admin changes to `two`; right before the
/// restore of `a`, a concurrent write deletes `example.com/b` (`a`'s
/// patch then conflicts). The restores are planned again from the fresh
/// `Node`: two passes restore `a=one` and never re-add the removed `b`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r9_2_a_a_conflicting_restore_never_re_adds_a_removed_label() {
    const A: &str = "a.csi.example.com";
    const B: &str = "b.csi.example.com";
    const KA: &str = "example.com/a";
    const KB: &str = "example.com/b";
    let dir = TempDir::new().unwrap();
    let (handle, remote, faults, registry, sync) = Box::pin(converged_with_y(dir.path())).await;
    let r = &remote;
    for d in [
        registered(A, "a-1", None, &[(KA, "one")]),
        registered(B, "b-1", None, &[(KB, "one")]),
    ] {
        Box::pin(register(&sync, &registry, &d))
            .await
            .expect("register");
    }
    admin_patch_node(
        r,
        serde_json::json!({"metadata": {"labels": {KA: "two", KB: "two"}}}),
    )
    .await;
    faults.race_node_with(serde_json::json!({"metadata": {"labels": {KB: null}}}));
    pass_ok(&sync).await;
    pass_ok(&sync).await;
    let n = node(r).await.unwrap();
    assert_eq!(label(&n, KA).as_deref(), Some("one"), "a restored");
    assert_eq!(label(&n, KB), None, "the removed b is not re-added");

    handle.shutdown().await.unwrap();
}

/// F-321-R9-BACKOFF: `x` fully published with its topology label, whose
/// value alone then drifts; a competing writer changes the `Node` before
/// every one of the loop's patches (each restore a genuine `409`, each
/// competing write a watch event). The restore conflicts are backed off
/// per driver regardless of those wakes: over 6 s at most 8 restore
/// patches. Once the contention stops, the value is restored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r9_backoff_label_restore_conflicts_are_throttled_per_driver() {
    const OTHER: &str = "csi-contended-label-node";
    const X: &str = "x.csi.example.com";
    const ZONE: &str = "topology.example.com/zone";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server_with(dir.path(), true)).await;
    let r = &remote;
    let (faults, registry, sync) = Box::pin(other_node_sync(&handle, r, OTHER)).await;
    let sync = sync.with_timing(CALL, super::reconcile::RESYNC, BUDGET);
    registry.mark_initial_scan_complete();
    let x = registered(X, "x-1", None, &[(ZONE, "z1")]);
    Box::pin(register(&sync, &registry, &x))
        .await
        .expect("x published");
    admin_patch_node_named(
        r,
        OTHER,
        serde_json::json!({"metadata": {"labels": {ZONE: "z2"}}}),
    )
    .await;
    let before = faults.node_patches();
    faults.compete.store(true, Ordering::SeqCst);
    let run = tokio::spawn(sync.clone().run());
    tokio::time::sleep(Duration::from_secs(6)).await;
    faults.compete.store(false, Ordering::SeqCst);
    let patches = faults.node_patches() - before;
    println!(
        "F-321-R9-BACKOFF: {patches} label restore patches in 6 s against a competing writer \
         ({} competing writes)",
        faults.competed.load(Ordering::SeqCst)
    );
    assert!(patches <= 8, "throttled: {patches} restore patches in 6 s");
    eventually("the drifted value restored", move || async move {
        node_named(r, OTHER)
            .await
            .filter(|n| label(n, ZONE).as_deref() == Some("z1"))
    })
    .await;
    run.abort();
    drop(run.await);

    handle.shutdown().await.unwrap();
}

/// F-321-A2-2-R9-2 under a stalled `Node` watch (no event delivered; the
/// verifier cannot stall it outside the binary): `a` and `b` claim
/// `example.com/a` and `example.com/b` (both `one`), an admin changes both
/// to `two`, and the loop's next periodic pass restores. While `a`'s
/// restore patch is in flight the admin removes `example.com/b` (`a`'s
/// patch then conflicts). Exactly that pass (its next sleep held through
/// the reads, the loop stopped before it is released) restores `a=one`
/// and never recreates `b`. Once the watch recovers, a new drift of `a` is
/// repaired on its watch event (no sleep released), `b` still absent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r9_2_b_label_contention_under_a_stalled_watch() {
    const OTHER: &str = "csi-stalled-label-node";
    const A: &str = "a.csi.example.com";
    const B: &str = "b.csi.example.com";
    const KA: &str = "example.com/a";
    const KB: &str = "example.com/b";
    let dir = TempDir::new().unwrap();
    let (handle, remote, _) = Box::pin(start_server_with(dir.path(), true)).await;
    let r = &remote;
    let (faults, registry, sync) = Box::pin(other_node_sync(&handle, r, OTHER)).await;
    let sync = sync.with_timing(CALL, EVIDENCE_RESYNC, BUDGET);
    registry.mark_initial_scan_complete();
    for d in [
        registered(A, "a-1", None, &[(KA, "one")]),
        registered(B, "b-1", None, &[(KB, "one")]),
    ] {
        Box::pin(register(&sync, &registry, &d))
            .await
            .expect("register");
    }
    faults.watch_stall.store(true, Ordering::SeqCst);
    let (looping, mut clock) = run_clocked(&sync);
    let held = Box::pin(observe(async {
        let idle = clock.idle(EVIDENCE_RESYNC).await;
        admin_patch_node_named(
            r,
            OTHER,
            serde_json::json!({"metadata": {"labels": {KA: "two", KB: "two"}}}),
        )
        .await;
        faults.node_barrier.store(true, Ordering::SeqCst);
        assert!(idle.release.send(()).is_ok(), "the loop still sleeps");
        tokio::time::timeout(Duration::from_secs(5), faults.barrier_arrived.notified())
            .await
            .expect("the periodic pass's restore patch is held");
        admin_patch_node_named(
            r,
            OTHER,
            serde_json::json!({"metadata": {"labels": {KB: null}}}),
        )
        .await;
        assert!(!release_held(&faults).await, "the restore conflicts");
        let next = clock.nap().await;
        assert_eq!(next.dur, EVIDENCE_RESYNC, "a clean pass");
        let n = node_named(r, OTHER).await.unwrap();
        assert_eq!(
            label(&n, KB),
            None,
            "[F-321-A2-2-R9-2] the removed label is never recreated"
        );
        assert_eq!(label(&n, KA).as_deref(), Some("one"), "a restored");

        // The watch recovers: repairs follow its events again.
        let opens = faults.watch_opens.load(Ordering::SeqCst);
        faults.watch_stall.store(false, Ordering::SeqCst);
        while faults.watch_opens.load(Ordering::SeqCst) == opens {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        admin_patch_node_named(
            r,
            OTHER,
            serde_json::json!({"metadata": {"labels": {KA: "three"}}}),
        )
        .await;
        // No sleep is released from here on: only watch events start
        // passes; each one's next sleep is held.
        let mut held = vec![next];
        let n = loop {
            let n = node_named(r, OTHER).await.unwrap();
            if label(&n, KA).as_deref() == Some("one") {
                break n;
            }
            let woken = clock.nap().await;
            assert_eq!(woken.dur, EVIDENCE_RESYNC, "a clean, event-driven pass");
            held.push(woken);
        };
        assert_eq!(
            label(&n, KB),
            None,
            "[F-321-A2-2-R9-2] the removed label is never recreated"
        );
        held
    }))
    .await;
    stop_clocked(looping, held).await;

    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn watch_node_enables_bookmarks_and_resumes_resource_version() {
    let dir = TempDir::new().unwrap();
    let (handle, remote, faults, _registry, sync) = Box::pin(converged_with_y(dir.path())).await;
    // Short resync (150ms) -> idle = 150ms * 12 = 1.8s so the watch reconnects
    // naturally after receiving its initial `Added` event.
    let sync = sync.with_timing(
        Duration::from_secs(2),
        Duration::from_millis(150),
        Duration::from_secs(10),
    );
    let run = tokio::spawn(sync.clone().run());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let node_opts = loop {
        let recorded: Vec<WatchOptions> = faults
            .watch_opts_log
            .lock()
            .unwrap()
            .iter()
            .filter(|o| o.field_selector.contains("metadata.name="))
            .cloned()
            .collect();
        if recorded.len() >= 2 {
            break recorded;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected at least 2 Node watch opens, got {recorded:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    run.abort();
    drop(run.await);
    assert!(
        node_opts[0].allow_watch_bookmarks,
        "initial watch must request bookmarks: {:?}",
        node_opts[0]
    );
    assert!(
        node_opts[1].allow_watch_bookmarks,
        "reconnected watch must request bookmarks: {:?}",
        node_opts[1]
    );
    assert!(
        !node_opts[1].resource_version.is_empty(),
        "reconnected watch must resume from observed resourceVersion: {:?}",
        node_opts[1]
    );
    // Keep remote alive until shutdown.
    let _ = remote;
    handle.shutdown().await.unwrap();
}
