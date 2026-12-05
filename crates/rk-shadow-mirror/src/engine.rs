//! Phased bootstrap, dynamic CRD watcher, per-GVR list+watch mirror loops,
//! `410 Gone` relist reconciliation, and target orphan pruning.

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use rk_client_api::{
    ClientError, ClientWatchEvent, GroupVersionResource, ObjectRef, WatchStream as _,
};
use rk_informer::{BackoffConfig, ObjectKey, ShutdownController, ShutdownSignal};
use serde_json::Value;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use crate::discovery::{
    DiscoveredResource, DiscoveryFilter, discover_source, namespace_gvr, resource_from_crd_json,
};
use crate::error::MirrorError;
use crate::metrics::{MetricsSnapshot, MirrorMetrics, StatusServerHandle, spawn_status_server};
use crate::normalize::extract_identity;
use crate::source::{DEFAULT_MAX_OBJECTS_PER_GVR, ReadOnlySource};
use crate::target::TargetClient;

/// Default maximum concurrent replay/sync workers.
pub const DEFAULT_MAX_CONCURRENCY: usize = 16;
/// Default page size for paginated `LIST` calls.
pub const DEFAULT_LIST_PAGE_LIMIT: i64 = 500;
/// Default watch server-side timeout in seconds.
pub const DEFAULT_WATCH_TIMEOUT_SECS: i64 = 300;
/// Default periodic full-reconcile interval (5 minutes).
pub const DEFAULT_RECONCILE_INTERVAL: Duration = Duration::from_secs(300);
/// Default timeout waiting for a mirrored CRD to reach `Established=True`.
pub const DEFAULT_CRD_ESTABLISHED_TIMEOUT: Duration = Duration::from_secs(30);

/// Runtime configuration for [`MirrorEngine`].
#[derive(Clone, Debug)]
pub struct MirrorConfig {
    /// GVR exclusion/inclusion filter.
    pub filter: DiscoveryFilter,
    /// Maximum concurrent per-GVR sync or replay operations (`>= 1`).
    pub max_concurrency: usize,
    /// Page size for paginated `LIST` requests (`0` disables chunking).
    pub list_page_limit: i64,
    /// Bounded in-memory object cap per GVR list snapshot.
    pub max_objects_per_gvr: usize,
    /// Optional server-side `timeoutSeconds` for source watches.
    pub watch_timeout_seconds: Option<i64>,
    /// Optional periodic full-relist + orphan-pruning interval.
    pub reconcile_interval: Option<Duration>,
    /// Maximum wait for each mirrored CRD to report `Established=True` on target.
    pub crd_established_timeout: Duration,
    /// Exponential backoff with jitter for transient watch/relist errors.
    pub backoff: BackoffConfig,
    /// Optional bind address for `/healthz`, `/readyz`, and `/metrics`.
    pub status_addr: Option<SocketAddr>,
}

impl Default for MirrorConfig {
    fn default() -> Self {
        Self {
            filter: DiscoveryFilter::default(),
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            list_page_limit: DEFAULT_LIST_PAGE_LIMIT,
            max_objects_per_gvr: DEFAULT_MAX_OBJECTS_PER_GVR,
            watch_timeout_seconds: Some(DEFAULT_WATCH_TIMEOUT_SECS),
            reconcile_interval: Some(DEFAULT_RECONCILE_INTERVAL),
            crd_established_timeout: DEFAULT_CRD_ESTABLISHED_TIMEOUT,
            backoff: BackoffConfig::default(),
            status_addr: None,
        }
    }
}

/// Summary returned after one-shot synchronization (`--once`).
#[derive(Clone, Debug)]
pub struct SyncSummary {
    /// Number of CRDs mirrored and established on target.
    pub crds_mirrored: usize,
    /// Number of GVRs synchronized across all phases.
    pub synced_gvrs: usize,
    /// Snapshot of all observability counters at completion.
    pub metrics: MetricsSnapshot,
}

/// Shared immutable context cloned into every watcher task.
#[derive(Clone)]
struct MirrorContext {
    source: ReadOnlySource,
    target: TargetClient,
    config: Arc<MirrorConfig>,
    metrics: Arc<MirrorMetrics>,
    permits: Arc<Semaphore>,
    watchers: Arc<WatcherRegistry>,
    root_shutdown: ShutdownSignal,
}

/// Tracks active per-GVR watcher shutdown controllers and join handles.
struct WatcherRegistry {
    inner: Mutex<BTreeMap<GroupVersionResource, ActiveWatcher>>,
}

struct ActiveWatcher {
    shutdown: ShutdownController,
    handle: JoinHandle<()>,
}

impl WatcherRegistry {
    fn new() -> Self {
        Self {
            inner: Mutex::new(BTreeMap::new()),
        }
    }

    fn contains(&self, gvr: &GroupVersionResource) -> bool {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.contains_key(gvr)
    }

    fn insert(
        &self,
        gvr: GroupVersionResource,
        shutdown: ShutdownController,
        handle: JoinHandle<()>,
    ) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(prev) = guard.insert(gvr, ActiveWatcher { shutdown, handle }) {
            prev.shutdown.shutdown();
            prev.handle.abort();
        }
    }

    fn cancel_and_remove(&self, gvr: &GroupVersionResource) -> Option<JoinHandle<()>> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.remove(gvr).map(|w| {
            w.shutdown.shutdown();
            w.handle
        })
    }

    fn drain_all(&self) -> Vec<ActiveWatcher> {
        let taken = {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            core::mem::take(&mut *guard)
        };
        let mut drained = Vec::with_capacity(taken.len());
        for (_k, w) in taken {
            w.shutdown.shutdown();
            drained.push(w);
        }
        drained
    }
}

/// State handed off from phased bootstrap into live watch mode.
struct BootstrapState {
    crd_phase: Option<(DiscoveredResource, String)>,
    ns_phase: Option<(DiscoveredResource, String)>,
    gvr_phases: Vec<(DiscoveredResource, String)>,
    crds_mirrored: usize,
    synced_gvrs: usize,
}

/// Running handle for continuous shadow mirroring ([`MirrorEngine::start`]).
pub struct MirrorHandle {
    shutdown: ShutdownController,
    metrics: Arc<MirrorMetrics>,
    watchers: Arc<WatcherRegistry>,
    core_tasks: Vec<JoinHandle<()>>,
    status_server: Option<StatusServerHandle>,
}

impl MirrorHandle {
    /// Returns the shared observability metrics handle.
    #[must_use]
    pub fn metrics(&self) -> Arc<MirrorMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Returns the bound address of the optional `/healthz` + `/metrics` server.
    #[must_use]
    pub fn status_addr(&self) -> Option<SocketAddr> {
        self.status_server
            .as_ref()
            .map(StatusServerHandle::local_addr)
    }

    /// Gracefully stops all watch tasks and the optional status HTTP server.
    pub async fn shutdown(mut self) {
        self.shutdown.shutdown();
        let active = self.watchers.drain_all();
        for w in active {
            drop(w.handle.await);
        }
        for h in self.core_tasks.drain(..) {
            drop(h.await);
        }
        if let Some(srv) = self.status_server.take() {
            srv.join().await;
        }
    }
}

/// One-way K3s-to-RustKube shadow mirror engine.
pub struct MirrorEngine {
    source: ReadOnlySource,
    target: TargetClient,
    config: MirrorConfig,
    metrics: Arc<MirrorMetrics>,
}

impl MirrorEngine {
    /// Constructs a new [`MirrorEngine`] with a strictly read-only source and
    /// target client.
    #[must_use]
    pub fn new(source: ReadOnlySource, target: TargetClient, config: MirrorConfig) -> Self {
        let metrics = MirrorMetrics::new();
        let source = source.with_metrics(Arc::clone(&metrics));
        Self {
            source,
            target,
            config,
            metrics,
        }
    }

    /// Returns the shared observability metrics handle.
    #[must_use]
    pub fn metrics(&self) -> Arc<MirrorMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Performs a single phased mirror pass (CRDs -> wait Established ->
    /// Namespaces -> all remaining GVRs + orphan pruning) and returns.
    pub async fn sync_once(&self) -> Result<SyncSummary, MirrorError> {
        let shutdown = ShutdownController::new();
        let ctx = self.build_context(shutdown.signal());
        let state = Box::pin(run_phased_bootstrap(&ctx)).await?;
        Ok(SyncSummary {
            crds_mirrored: state.crds_mirrored,
            synced_gvrs: state.synced_gvrs,
            metrics: self.metrics.snapshot(),
        })
    }

    /// Runs phased bootstrap and spawns continuous live watch loops for CRDs,
    /// Namespaces, and all discovered GVRs (plus optional `/healthz` + `/metrics`).
    pub async fn start(self) -> Result<MirrorHandle, MirrorError> {
        let shutdown = ShutdownController::new();
        let status_server = match self.config.status_addr {
            Some(addr) => {
                Some(spawn_status_server(addr, Arc::clone(&self.metrics), shutdown.signal()).await?)
            }
            None => None,
        };

        let ctx = self.build_context(shutdown.signal());
        let state = match Box::pin(run_phased_bootstrap(&ctx)).await {
            Ok(s) => s,
            Err(err) => {
                shutdown.shutdown();
                if let Some(srv) = status_server {
                    srv.join().await;
                }
                return Err(err);
            }
        };

        let mut core_tasks = Vec::new();
        if let Some((ns_res, ns_rv)) = state.ns_phase {
            core_tasks.push(spawn_core_watcher(ctx.clone(), ns_res, ns_rv));
        }
        if let Some((crd_res, crd_rv)) = state.crd_phase {
            core_tasks.push(spawn_crd_watcher(ctx.clone(), crd_res, crd_rv));
        }
        for (res, rv) in state.gvr_phases {
            start_gvr_watcher(&ctx, res, rv);
        }

        Ok(MirrorHandle {
            shutdown,
            metrics: Arc::clone(&self.metrics),
            watchers: Arc::clone(&ctx.watchers),
            core_tasks,
            status_server,
        })
    }

    fn build_context(&self, root_shutdown: ShutdownSignal) -> MirrorContext {
        let concurrency = self.config.max_concurrency.max(1);
        MirrorContext {
            source: self.source.clone(),
            target: self.target.clone(),
            config: Arc::new(self.config.clone()),
            metrics: Arc::clone(&self.metrics),
            permits: Arc::new(Semaphore::new(concurrency)),
            watchers: Arc::new(WatcherRegistry::new()),
            root_shutdown,
        }
    }
}

/// Runs the strict 3-phase bootstrap sequence:
/// 1. Mirror CRDs and wait for each CRD to reach `Established=True` + discovery.
/// 2. Mirror Namespaces so namespaced resources never race missing namespaces.
/// 3. Re-discover all served GVRs (built-ins + CRDs) and synchronize every GVR
///    with bounded concurrency and orphan pruning.
async fn run_phased_bootstrap(ctx: &MirrorContext) -> Result<BootstrapState, MirrorError> {
    let initial = discover_source(&ctx.source, &ctx.config.filter).await?;

    // Phase 1: CustomResourceDefinitions.
    let mut crds_mirrored = 0usize;
    let crd_phase = if let Some(crd_res) = initial.crds.clone() {
        let (rv, count) = Box::pin(reconcile_crds_full(ctx, &crd_res)).await?;
        crds_mirrored = count;
        ctx.metrics
            .crds_mirrored
            .set(i64::try_from(count).unwrap_or(i64::MAX));
        Some((crd_res, rv))
    } else {
        None
    };

    // Phase 2: Namespaces.
    let ns_phase = if let Some(ns_res) = initial.namespaces.clone() {
        let rv = Box::pin(reconcile_gvr_full(ctx, &ns_res)).await?;
        Some((ns_res, rv))
    } else {
        None
    };

    // Phase 3: Re-discover source & target served GVRs now that all CRDs are established.
    let refreshed = discover_source(&ctx.source, &ctx.config.filter).await?;
    let target_gvrs = ctx.target.discover_served_gvrs(&ctx.config.filter).await?;

    let mut targets_to_sync = Vec::new();
    for res in refreshed.resources {
        if target_gvrs.contains(&res.gvr) {
            targets_to_sync.push(res);
        }
    }

    let gvr_phases = sync_gvrs_bounded(ctx, targets_to_sync).await?;
    let synced_gvrs =
        gvr_phases.len() + usize::from(crd_phase.is_some()) + usize::from(ns_phase.is_some());
    ctx.metrics
        .synced_gvrs
        .set(i64::try_from(synced_gvrs).unwrap_or(i64::MAX));
    ctx.metrics.set_bootstrap_complete(true);

    Ok(BootstrapState {
        crd_phase,
        ns_phase,
        gvr_phases,
        crds_mirrored,
        synced_gvrs,
    })
}

async fn sync_gvrs_bounded(
    ctx: &MirrorContext,
    resources: Vec<DiscoveredResource>,
) -> Result<Vec<(DiscoveredResource, String)>, MirrorError> {
    let mut handles = Vec::with_capacity(resources.len());
    for res in resources {
        handles.push(spawn_initial_sync_task(ctx.clone(), res));
    }

    let mut synced = Vec::with_capacity(handles.len());
    for handle in handles {
        let res = handle
            .await
            .map_err(|e| MirrorError::codec(format!("initial sync worker join error: {e}")))??;
        synced.push(res);
    }
    Ok(synced)
}

fn spawn_initial_sync_task(
    ctx: MirrorContext,
    res: DiscoveredResource,
) -> JoinHandle<Result<(DiscoveredResource, String), MirrorError>> {
    tokio::spawn(async move {
        let _permit = ctx
            .permits
            .acquire()
            .await
            .map_err(|e| MirrorError::cancelled(format!("semaphore closed: {e}")))?;
        let rv = Box::pin(reconcile_gvr_full(&ctx, &res)).await?;
        Ok((res, rv))
    })
}

/// Phase-1 CRD reconciliation: applies all source CRDs, waits for every CRD to
/// become `Established=True` and discoverable on target, and prunes orphan CRDs
/// on target (deleting their custom resources first).
async fn reconcile_crds_full(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
) -> Result<(String, usize), MirrorError> {
    ctx.metrics.relists_total.inc();
    let src_listed = ctx
        .source
        .list_all_json(
            &crd_res.gvr,
            ctx.config.list_page_limit,
            ctx.config.max_objects_per_gvr,
        )
        .await?;

    let mut source_names = BTreeSet::new();
    let mut expected_resources = Vec::with_capacity(src_listed.items.len());
    for crd in &src_listed.items {
        let id = extract_identity(crd, false)?;
        ctx.target
            .apply_object(crd_res, crd, false, &ctx.metrics)
            .await?;
        source_names.insert(id.name.clone());
        expected_resources.push((id.name, resource_from_crd_json(crd)));
    }

    // Wait for every mirrored CRD to reach Established=True + appear in target discovery.
    for (crd_name, expected_res) in &expected_resources {
        ctx.target
            .wait_crd_established(
                crd_name,
                expected_res.as_ref(),
                ctx.config.crd_established_timeout,
            )
            .await?;
    }

    // Prune orphan CRDs present on target that no longer exist on source.
    let tgt_listed = ctx
        .target
        .list_all_json(
            &crd_res.gvr,
            ctx.config.list_page_limit,
            ctx.config.max_objects_per_gvr,
        )
        .await?;
    for tgt_crd in &tgt_listed.items {
        let id = extract_identity(tgt_crd, false)?;
        if !source_names.contains(&id.name) {
            if let Some(cr_res) = resource_from_crd_json(tgt_crd) {
                drop(delete_all_target_instances(ctx, &cr_res).await);
            }
            let deleted = ctx
                .target
                .delete_object(crd_res, None, &id.name, &ctx.metrics)
                .await?;
            if deleted {
                ctx.metrics.orphan_prunes_total.inc();
            }
        }
    }

    Ok((src_listed.resource_version, source_names.len()))
}

/// Performs a full source-to-target reconciliation for one GVR:
/// 1. Lists all live objects from source (`LIST`).
/// 2. Replays every source object into target (create/update + `/status`).
/// 3. Lists all live objects from target and deletes any orphans absent from source.
async fn reconcile_gvr_full(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
) -> Result<String, MirrorError> {
    ctx.metrics.relists_total.inc();
    let src_listed = ctx
        .source
        .list_all_json(
            &res.gvr,
            ctx.config.list_page_limit,
            ctx.config.max_objects_per_gvr,
        )
        .await?;

    let mut source_keys = BTreeSet::new();
    for item in &src_listed.items {
        let id = extract_identity(item, res.namespaced)?;
        source_keys.insert(id.key());
        apply_with_namespace_guard(ctx, res, item, false).await?;
    }

    prune_target_orphans(ctx, res, &source_keys).await?;
    Ok(src_listed.resource_version)
}

async fn prune_target_orphans(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    source_keys: &BTreeSet<ObjectKey>,
) -> Result<(), MirrorError> {
    let tgt_listed = ctx
        .target
        .list_all_json(
            &res.gvr,
            ctx.config.list_page_limit,
            ctx.config.max_objects_per_gvr,
        )
        .await?;

    for item in &tgt_listed.items {
        let id = extract_identity(item, res.namespaced)?;
        let key = id.key();
        if !source_keys.contains(&key) {
            let ns = (!key.namespace().is_empty()).then_some(key.namespace());
            let deleted = ctx
                .target
                .delete_object(res, ns, key.name(), &ctx.metrics)
                .await?;
            if deleted {
                ctx.metrics.orphan_prunes_total.inc();
            }
        }
    }
    Ok(())
}

async fn delete_all_target_instances(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
) -> Result<(), MirrorError> {
    let Ok(tgt_listed) = ctx
        .target
        .list_all_json(
            &res.gvr,
            ctx.config.list_page_limit,
            ctx.config.max_objects_per_gvr,
        )
        .await
    else {
        return Ok(());
    };
    for item in &tgt_listed.items {
        if let Ok(id) = extract_identity(item, res.namespaced) {
            drop(
                ctx.target
                    .delete_object(res, id.namespace.as_deref(), &id.name, &ctx.metrics)
                    .await,
            );
        }
    }
    Ok(())
}

/// Applies an object to target, transparently mirroring its namespace first if
/// a newly created namespace raced ahead on the namespaced object's watch stream.
async fn apply_with_namespace_guard(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    source_obj: &Value,
    prefer_update: bool,
) -> Result<(), MirrorError> {
    match ctx
        .target
        .apply_object(res, source_obj, prefer_update, &ctx.metrics)
        .await
    {
        Ok(_) => Ok(()),
        Err(err) if res.namespaced && err.client_error().is_some_and(ClientError::is_not_found) => {
            let id = extract_identity(source_obj, true)?;
            if let Some(ns) = id.namespace.as_deref() {
                ensure_namespace_mirrored(ctx, ns).await?;
                let _ = ctx
                    .target
                    .apply_object(res, source_obj, prefer_update, &ctx.metrics)
                    .await?;
                return Ok(());
            }
            Err(err)
        }
        Err(err) => Err(err),
    }
}

async fn ensure_namespace_mirrored(
    ctx: &MirrorContext,
    namespace: &str,
) -> Result<(), MirrorError> {
    let ns_ref = ObjectRef::cluster(namespace_gvr(), namespace);
    let ns_obj = ctx.source.get_json(&ns_ref).await?;
    let ns_res = DiscoveredResource {
        gvr: namespace_gvr(),
        kind: "Namespace".to_owned(),
        namespaced: false,
        has_status: true,
        has_finalize: true,
    };
    let _ = ctx
        .target
        .apply_object(&ns_res, &ns_obj, false, &ctx.metrics)
        .await?;
    Ok(())
}

fn spawn_core_watcher(
    ctx: MirrorContext,
    res: DiscoveredResource,
    initial_rv: String,
) -> JoinHandle<()> {
    let signal = ctx.root_shutdown.clone();
    tokio::spawn(async move {
        Box::pin(run_gvr_watch_loop(ctx, res, initial_rv, signal)).await;
    })
}

fn start_gvr_watcher(ctx: &MirrorContext, res: DiscoveredResource, initial_rv: String) {
    if ctx.watchers.contains(&res.gvr) {
        return;
    }
    let controller = ShutdownController::new();
    let per_gvr_sig = controller.signal();
    let gvr_key = res.gvr.clone();
    let task_ctx = ctx.clone();
    let handle = tokio::spawn(async move {
        Box::pin(run_gvr_watch_loop(task_ctx, res, initial_rv, per_gvr_sig)).await;
    });
    ctx.watchers.insert(gvr_key, controller, handle);
}

fn spawn_crd_watcher(
    ctx: MirrorContext,
    crd_res: DiscoveredResource,
    initial_rv: String,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        Box::pin(run_crd_watch_loop(ctx, crd_res, initial_rv)).await;
    })
}

/// Live watch + `410 Gone` relist + orphan-pruning loop for one GVR.
async fn run_gvr_watch_loop(
    ctx: MirrorContext,
    res: DiscoveredResource,
    mut last_rv: String,
    mut local_shutdown: ShutdownSignal,
) {
    ctx.metrics.active_watchers.inc();
    let mut root_shutdown = ctx.root_shutdown.clone();
    let mut backoff = ctx.config.backoff.state();
    let mut last_reconcile = Instant::now();
    let mut needs_relist = false;

    loop {
        if root_shutdown.is_triggered() || local_shutdown.is_triggered() {
            break;
        }

        let periodic_due = ctx
            .config
            .reconcile_interval
            .is_some_and(|interval| last_reconcile.elapsed() >= interval);
        if needs_relist || periodic_due {
            match Box::pin(reconcile_gvr_full(&ctx, &res)).await {
                Ok(new_rv) => {
                    last_rv = new_rv;
                    last_reconcile = Instant::now();
                    needs_relist = false;
                    backoff.reset();
                }
                Err(_) => {
                    ctx.metrics.errors_total.inc();
                    if wait_backoff(&mut backoff, &mut root_shutdown, &mut local_shutdown).await {
                        break;
                    }
                    continue;
                }
            }
        }

        let watch_res = tokio::select! {
            () = root_shutdown.cancelled() => break,
            () = local_shutdown.cancelled() => break,
            w = ctx.source.watch(&res.gvr, &last_rv, ctx.config.watch_timeout_seconds) => w,
        };

        let mut stream = match watch_res {
            Ok(s) => {
                backoff.reset();
                s
            }
            Err(err) => {
                ctx.metrics.errors_total.inc();
                if err.client_error().is_some_and(ClientError::is_gone) {
                    needs_relist = true;
                    continue;
                }
                needs_relist = true;
                if wait_backoff(&mut backoff, &mut root_shutdown, &mut local_shutdown).await {
                    break;
                }
                continue;
            }
        };

        let outcome = Box::pin(drive_gvr_stream(
            &ctx,
            &res,
            &mut stream,
            &mut last_rv,
            &mut root_shutdown,
            &mut local_shutdown,
        ))
        .await;

        match outcome {
            StreamOutcome::Shutdown => break,
            StreamOutcome::CleanEof => {}
            StreamOutcome::RelistNow => {
                needs_relist = true;
            }
            StreamOutcome::BackoffAndRelist => {
                needs_relist = true;
                if wait_backoff(&mut backoff, &mut root_shutdown, &mut local_shutdown).await {
                    break;
                }
            }
        }
    }

    ctx.metrics.active_watchers.dec();
}

enum StreamOutcome {
    Shutdown,
    CleanEof,
    RelistNow,
    BackoffAndRelist,
}

async fn drive_gvr_stream(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    stream: &mut rk_client_remote::RemoteWatch,
    last_rv: &mut String,
    root_shutdown: &mut ShutdownSignal,
    local_shutdown: &mut ShutdownSignal,
) -> StreamOutcome {
    loop {
        let next = tokio::select! {
            () = root_shutdown.cancelled() => return StreamOutcome::Shutdown,
            () = local_shutdown.cancelled() => return StreamOutcome::Shutdown,
            ev = stream.next_event() => ev,
        };

        match next {
            None => return StreamOutcome::CleanEof,
            Some(Err(err)) => {
                ctx.metrics.errors_total.inc();
                if err.is_gone() {
                    return StreamOutcome::RelistNow;
                }
                return StreamOutcome::BackoffAndRelist;
            }
            Some(Ok(event)) => {
                if let Some(outcome) = handle_gvr_watch_event(ctx, res, event, last_rv).await {
                    return outcome;
                }
            }
        }
    }
}

async fn handle_gvr_watch_event(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    event: ClientWatchEvent<rk_client_api::RawObject>,
    last_rv: &mut String,
) -> Option<StreamOutcome> {
    match event {
        ClientWatchEvent::Bookmark {
            resource_version, ..
        } => {
            ctx.metrics.bookmarks_total.inc();
            if !resource_version.is_empty() {
                *last_rv = resource_version;
            }
            None
        }
        ClientWatchEvent::Error(status) => {
            ctx.metrics.errors_total.inc();
            let gone = status.code == 410 || status.reason == "Expired" || status.reason == "Gone";
            Some(if gone {
                StreamOutcome::RelistNow
            } else {
                StreamOutcome::BackoffAndRelist
            })
        }
        ClientWatchEvent::Added(raw) => {
            replay_watch_upsert(ctx, res, raw.body.as_slice(), false, last_rv).await
        }
        ClientWatchEvent::Modified(raw) => {
            replay_watch_upsert(ctx, res, raw.body.as_slice(), true, last_rv).await
        }
        ClientWatchEvent::Deleted(raw) => {
            replay_watch_delete(ctx, res, raw.body.as_slice(), last_rv).await
        }
    }
}

async fn replay_watch_upsert(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    bytes: &[u8],
    prefer_update: bool,
    last_rv: &mut String,
) -> Option<StreamOutcome> {
    let Ok(val) = serde_json::from_slice::<Value>(bytes) else {
        ctx.metrics.errors_total.inc();
        return Some(StreamOutcome::BackoffAndRelist);
    };
    let Ok(id) = extract_identity(&val, res.namespaced) else {
        ctx.metrics.errors_total.inc();
        return Some(StreamOutcome::BackoffAndRelist);
    };
    if !id.resource_version.is_empty() {
        *last_rv = id.resource_version;
    }
    if apply_with_namespace_guard(ctx, res, &val, prefer_update)
        .await
        .is_err()
    {
        ctx.metrics.errors_total.inc();
        return Some(StreamOutcome::BackoffAndRelist);
    }
    None
}

async fn replay_watch_delete(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    bytes: &[u8],
    last_rv: &mut String,
) -> Option<StreamOutcome> {
    let Ok(val) = serde_json::from_slice::<Value>(bytes) else {
        ctx.metrics.errors_total.inc();
        return Some(StreamOutcome::BackoffAndRelist);
    };
    let Ok(id) = extract_identity(&val, res.namespaced) else {
        ctx.metrics.errors_total.inc();
        return Some(StreamOutcome::BackoffAndRelist);
    };
    if !id.resource_version.is_empty() {
        *last_rv = id.resource_version;
    }
    if ctx
        .target
        .delete_object(res, id.namespace.as_deref(), &id.name, &ctx.metrics)
        .await
        .is_err()
    {
        ctx.metrics.errors_total.inc();
        return Some(StreamOutcome::BackoffAndRelist);
    }
    None
}

/// Live watch loop for `CustomResourceDefinition`s: dynamically establishes new
/// CRDs and spawns per-GVR watchers for their custom resources, and cleanly
/// stops watchers + deletes custom resources + deletes the CRD on CRD removal.
async fn run_crd_watch_loop(ctx: MirrorContext, crd_res: DiscoveredResource, mut last_rv: String) {
    ctx.metrics.active_watchers.inc();
    let mut root_shutdown = ctx.root_shutdown.clone();
    let mut backoff = ctx.config.backoff.state();
    let mut needs_relist = false;

    loop {
        if root_shutdown.is_triggered() {
            break;
        }

        if needs_relist {
            match Box::pin(reconcile_crds_and_spawn_watchers(&ctx, &crd_res)).await {
                Ok(new_rv) => {
                    last_rv = new_rv;
                    needs_relist = false;
                    backoff.reset();
                }
                Err(_) => {
                    ctx.metrics.errors_total.inc();
                    if wait_backoff_root(&mut backoff, &mut root_shutdown).await {
                        break;
                    }
                    continue;
                }
            }
        }

        let watch_res = tokio::select! {
            () = root_shutdown.cancelled() => break,
            w = ctx.source.watch(&crd_res.gvr, &last_rv, ctx.config.watch_timeout_seconds) => w,
        };

        let mut stream = match watch_res {
            Ok(s) => {
                backoff.reset();
                s
            }
            Err(err) => {
                ctx.metrics.errors_total.inc();
                needs_relist = true;
                if err.client_error().is_some_and(ClientError::is_gone) {
                    continue;
                }
                if wait_backoff_root(&mut backoff, &mut root_shutdown).await {
                    break;
                }
                continue;
            }
        };

        loop {
            let next = tokio::select! {
                () = root_shutdown.cancelled() => {
                    ctx.metrics.active_watchers.dec();
                    return;
                }
                ev = stream.next_event() => ev,
            };

            match next {
                None => break,
                Some(Err(err)) => {
                    ctx.metrics.errors_total.inc();
                    needs_relist = true;
                    if !err.is_gone() && wait_backoff_root(&mut backoff, &mut root_shutdown).await {
                        ctx.metrics.active_watchers.dec();
                        return;
                    }
                    break;
                }
                Some(Ok(event)) => {
                    if let Some(outcome) =
                        handle_crd_watch_event(&ctx, &crd_res, event, &mut last_rv).await
                    {
                        match outcome {
                            StreamOutcome::Shutdown => {
                                ctx.metrics.active_watchers.dec();
                                return;
                            }
                            StreamOutcome::CleanEof => break,
                            StreamOutcome::RelistNow => {
                                needs_relist = true;
                                break;
                            }
                            StreamOutcome::BackoffAndRelist => {
                                needs_relist = true;
                                if wait_backoff_root(&mut backoff, &mut root_shutdown).await {
                                    ctx.metrics.active_watchers.dec();
                                    return;
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    ctx.metrics.active_watchers.dec();
}

async fn handle_crd_watch_event(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    event: ClientWatchEvent<rk_client_api::RawObject>,
    last_rv: &mut String,
) -> Option<StreamOutcome> {
    match event {
        ClientWatchEvent::Bookmark {
            resource_version, ..
        } => {
            ctx.metrics.bookmarks_total.inc();
            if !resource_version.is_empty() {
                *last_rv = resource_version;
            }
            None
        }
        ClientWatchEvent::Error(status) => {
            ctx.metrics.errors_total.inc();
            let gone = status.code == 410 || status.reason == "Expired" || status.reason == "Gone";
            Some(if gone {
                StreamOutcome::RelistNow
            } else {
                StreamOutcome::BackoffAndRelist
            })
        }
        ClientWatchEvent::Added(raw) | ClientWatchEvent::Modified(raw) => {
            let Ok(crd) = serde_json::from_slice::<Value>(raw.body.as_slice()) else {
                ctx.metrics.errors_total.inc();
                return Some(StreamOutcome::BackoffAndRelist);
            };
            let Ok(id) = extract_identity(&crd, false) else {
                ctx.metrics.errors_total.inc();
                return Some(StreamOutcome::BackoffAndRelist);
            };
            if !id.resource_version.is_empty() {
                *last_rv = id.resource_version;
            }
            if ctx
                .target
                .apply_object(crd_res, &crd, false, &ctx.metrics)
                .await
                .is_err()
            {
                ctx.metrics.errors_total.inc();
                return Some(StreamOutcome::BackoffAndRelist);
            }
            let derived = resource_from_crd_json(&crd);
            if ctx
                .target
                .wait_crd_established(
                    &id.name,
                    derived.as_ref(),
                    ctx.config.crd_established_timeout,
                )
                .await
                .is_err()
            {
                ctx.metrics.errors_total.inc();
                return Some(StreamOutcome::BackoffAndRelist);
            }
            if let Some(cr_res) = derived {
                if !ctx.config.filter.is_excluded(&cr_res.gvr)
                    && !ctx.watchers.contains(&cr_res.gvr)
                {
                    if let Ok(cr_rv) = Box::pin(reconcile_gvr_full(ctx, &cr_res)).await {
                        start_gvr_watcher(ctx, cr_res, cr_rv);
                        ctx.metrics.crds_mirrored.inc();
                        ctx.metrics.synced_gvrs.inc();
                    }
                }
            }
            None
        }
        ClientWatchEvent::Deleted(raw) => {
            let Ok(crd) = serde_json::from_slice::<Value>(raw.body.as_slice()) else {
                ctx.metrics.errors_total.inc();
                return Some(StreamOutcome::BackoffAndRelist);
            };
            let Ok(id) = extract_identity(&crd, false) else {
                ctx.metrics.errors_total.inc();
                return Some(StreamOutcome::BackoffAndRelist);
            };
            if !id.resource_version.is_empty() {
                *last_rv = id.resource_version;
            }
            if let Some(cr_res) = resource_from_crd_json(&crd) {
                if let Some(handle) = ctx.watchers.cancel_and_remove(&cr_res.gvr) {
                    drop(handle.await);
                }
                drop(delete_all_target_instances(ctx, &cr_res).await);
            }
            if ctx
                .target
                .delete_object(crd_res, None, &id.name, &ctx.metrics)
                .await
                .is_err()
            {
                ctx.metrics.errors_total.inc();
                return Some(StreamOutcome::BackoffAndRelist);
            }
            ctx.metrics.crds_mirrored.dec();
            None
        }
    }
}

async fn reconcile_crds_and_spawn_watchers(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
) -> Result<String, MirrorError> {
    let (rv, count) = Box::pin(reconcile_crds_full(ctx, crd_res)).await?;
    ctx.metrics
        .crds_mirrored
        .set(i64::try_from(count).unwrap_or(i64::MAX));

    let src_listed = ctx
        .source
        .list_all_json(
            &crd_res.gvr,
            ctx.config.list_page_limit,
            ctx.config.max_objects_per_gvr,
        )
        .await?;
    for crd in &src_listed.items {
        if let Some(cr_res) = resource_from_crd_json(crd) {
            if !ctx.config.filter.is_excluded(&cr_res.gvr) && !ctx.watchers.contains(&cr_res.gvr) {
                let cr_rv = Box::pin(reconcile_gvr_full(ctx, &cr_res)).await?;
                start_gvr_watcher(ctx, cr_res, cr_rv);
            }
        }
    }
    Ok(rv)
}

async fn wait_backoff(
    backoff: &mut rk_informer::BackoffState,
    root: &mut ShutdownSignal,
    local: &mut ShutdownSignal,
) -> bool {
    let delay = backoff.next_delay(None);
    tokio::select! {
        () = root.cancelled() => true,
        () = local.cancelled() => true,
        () = tokio::time::sleep(delay) => false,
    }
}

async fn wait_backoff_root(
    backoff: &mut rk_informer::BackoffState,
    root: &mut ShutdownSignal,
) -> bool {
    let delay = backoff.next_delay(None);
    tokio::select! {
        () = root.cancelled() => true,
        () = tokio::time::sleep(delay) => false,
    }
}
