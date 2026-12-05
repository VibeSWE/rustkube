//! Phased bootstrap, single-writer `(group, resource)` watcher lifecycle,
//! per-GVR list+watch mirror loops, `410 Gone` relist reconciliation,
//! race-free orphan pruning, and the same-cluster write guard.
//!
//! ## Safety invariants
//! * **Same-cluster guard (P1-1):** [`ensure_distinct_clusters`] runs before
//!   ANY target write in both [`MirrorEngine::start`] and
//!   [`MirrorEngine::sync_once`]: identical normalized endpoints are refused,
//!   and aliased endpoints (proxy, `localhost` vs `127.0.0.1`, ...) are
//!   detected via read-only `kube-system` / `default` Namespace UID equality.
//! * **Nothing is silently dropped (P1-2):** failed discovery group/versions,
//!   source GVRs missing on target, and CR watchers whose initial list failed
//!   are tracked as *pending*; continuous mode retries them on a timer and
//!   keeps `/readyz` at `503` until none remain, while `--once` returns
//!   [`MirrorErrorKind::Incomplete`](crate::MirrorErrorKind::Incomplete).
//! * **One writer per `(group, resource)` (P1-3/P1-4):** watchers are keyed
//!   by `(group, resource)` and only the control loop (CRD watch + retry +
//!   periodic reconcile) adds, replaces, or removes custom-resource watchers.
//!   A version or `/status` capability change stops AND joins the old watcher
//!   before relisting and spawning its replacement; CRD deletions — including
//!   ones only observed by a `410 Gone` relist — stop and join the watcher.
//! * **Race-free pruning (P1-9):** every orphan candidate is re-checked with a
//!   source `GET` (`404` required), namespace pruning is serialized with the
//!   namespaced-object namespace guard, and every prune write is pinned to
//!   the exact target `uid` the pruner observed.
//! * **Bounded work (P2-1):** relists and live replays hold a
//!   `max_concurrency` permit; idle open watches do not.

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use rk_client_api::{
    ClientError, ClientWatchEvent, GroupVersionResource, ObjectRef, RawObject, WatchStream as _,
};
use rk_informer::{BackoffConfig, ObjectKey, ShutdownController, ShutdownSignal};
use serde_json::Value;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, Interval, MissedTickBehavior};

use crate::discovery::{
    DiscoveredResource, DiscoveryFailure, DiscoveryFilter, GroupResource, discover_source,
    group_resource, namespace_gvr, resource_from_crd_json,
};
use crate::error::MirrorError;
use crate::metrics::{MetricsSnapshot, MirrorMetrics, StatusServerHandle, spawn_status_server};
use crate::normalize::{extract_identity, object_uid, source_uid_annotation, stamp_source_uid};
use crate::owners::{OwnerTracker, translate_owner_refs};
use crate::pager::{ListEndpoint, Pager};
use crate::source::{DEFAULT_MAX_OBJECTS_PER_GVR, ReadOnlySource};
use crate::target::{Applied, DeletePin, TargetClient};

/// Default maximum concurrent replay/sync workers.
pub const DEFAULT_MAX_CONCURRENCY: usize = 16;
/// Default page size for paginated `LIST` calls (`--list-page-size`).
pub const DEFAULT_LIST_PAGE_LIMIT: i64 = 500;
/// Default watch server-side timeout in seconds.
pub const DEFAULT_WATCH_TIMEOUT_SECS: i64 = 300;
/// Default periodic full-reconcile interval (5 minutes).
pub const DEFAULT_RECONCILE_INTERVAL: Duration = Duration::from_secs(300);
/// Default timeout waiting for a mirrored CRD to reach `Established=True`.
pub const DEFAULT_CRD_ESTABLISHED_TIMEOUT: Duration = Duration::from_secs(30);
/// Default retry period for pending discovery failures / missing GVRs /
/// failed CR watcher starts.
pub const DEFAULT_RETRY_INTERVAL: Duration = Duration::from_secs(5);

/// Runtime configuration for [`MirrorEngine`].
#[derive(Clone, Debug)]
pub struct MirrorConfig {
    /// GVR exclusion/inclusion filter.
    pub filter: DiscoveryFilter,
    /// Maximum concurrent per-GVR sync or replay operations (`>= 1`).
    pub max_concurrency: usize,
    /// Initial page size for paginated `LIST` requests (`0` disables
    /// chunking); automatically halved on response-too-large errors.
    pub list_page_limit: i64,
    /// Bounded object cap per GVR list snapshot.
    pub max_objects_per_gvr: usize,
    /// Optional server-side `timeoutSeconds` for source watches.
    pub watch_timeout_seconds: Option<i64>,
    /// Optional periodic full-relist + orphan-pruning interval, driven by an
    /// explicit timer inside every watch loop (P2-4).
    pub reconcile_interval: Option<Duration>,
    /// Retry period for pending (incomplete) GVRs in continuous mode.
    pub retry_interval: Duration,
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
            retry_interval: DEFAULT_RETRY_INTERVAL,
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
    owners: Arc<OwnerTracker>,
    /// Serializes namespace creation by the namespaced-object guard with
    /// namespace orphan pruning (P1-9).
    ns_lock: Arc<tokio::sync::Mutex<()>>,
    root_shutdown: ShutdownSignal,
}

// ---------------------------------------------------------------------------
// Same-cluster guard (P1-1)
// ---------------------------------------------------------------------------

/// Normalizes an API server URL for identity comparison: lowercase scheme and
/// host, explicit default port, loopback aliases (`localhost`, `127.x.y.z`,
/// `::1`) collapsed, and trailing `/` removed from the path.
#[must_use]
pub fn normalize_endpoint(raw: &str) -> String {
    let trimmed = raw.trim();
    let Ok(uri) = trimmed.parse::<http::Uri>() else {
        return trimmed.trim_end_matches('/').to_ascii_lowercase();
    };
    let scheme = uri.scheme_str().unwrap_or("https").to_ascii_lowercase();
    let host = uri
        .host()
        .unwrap_or("")
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let host = if host == "localhost" || host == "::1" || host.starts_with("127.") {
        "loopback".to_owned()
    } else {
        host
    };
    let default_port = if scheme == "http" { 80 } else { 443 };
    let port = uri.port_u16().unwrap_or(default_port);
    let path = uri.path().trim_end_matches('/');
    format!("{scheme}://{host}:{port}{path}")
}

/// Refuses to mirror a cluster onto itself BEFORE any target write.
///
/// 1. Identical normalized endpoint URLs are rejected.
/// 2. Aliased endpoints are detected read-only: the `kube-system` (falling
///    back to `default`) Namespace is read from both clusters and identical
///    UIDs abort (mirrored target objects always get fresh UIDs, so equal
///    UIDs prove both endpoints reach the same cluster).
pub async fn ensure_distinct_clusters(
    source: &ReadOnlySource,
    target: &TargetClient,
) -> Result<(), MirrorError> {
    let src_url = normalize_endpoint(source.server_url());
    let tgt_url = normalize_endpoint(target.server_url());
    if src_url == tgt_url {
        return Err(MirrorError::same_cluster(format!(
            "source and target endpoints are identical ({src_url}); refusing to mirror a cluster onto itself"
        )));
    }
    for ns in ["kube-system", "default"] {
        let ns_ref = ObjectRef::cluster(namespace_gvr(), ns);
        let src = source.get_json_optional(&ns_ref).await?;
        let tgt = target.get_json_optional(&ns_ref).await?;
        if let (Some(src), Some(tgt)) = (src, tgt) {
            let (src_uid, tgt_uid) = (object_uid(&src), object_uid(&tgt));
            if !src_uid.is_empty() && src_uid == tgt_uid {
                return Err(MirrorError::same_cluster(format!(
                    "source ({src_url}) and target ({tgt_url}) are the same cluster: Namespace {ns:?} has identical uid {src_uid}"
                )));
            }
            return Ok(());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Pending (incomplete) GVR tracking (P1-2 / P1-3)
// ---------------------------------------------------------------------------

/// Everything that is not (yet) fully mirrored.
#[derive(Clone, Debug, Default)]
struct Pending {
    failures: Vec<DiscoveryFailure>,
    missing: BTreeSet<GroupVersionResource>,
    watchers: BTreeMap<GroupResource, DiscoveredResource>,
}

impl Pending {
    fn count(&self) -> usize {
        self.failures.len() + self.missing.len() + self.watchers.len()
    }

    fn is_empty(&self) -> bool {
        self.count() == 0
    }

    fn describe(&self) -> String {
        let mut parts = Vec::new();
        for f in &self.failures {
            parts.push(format!(
                "discovery failed for {}: {}",
                f.group_version, f.reason
            ));
        }
        for gvr in &self.missing {
            parts.push(format!("source GVR {gvr} is not served by target"));
        }
        for res in self.watchers.values() {
            parts.push(format!("initial sync of {} failed", res.gvr));
        }
        parts.join("; ")
    }

    fn publish(&self, metrics: &MirrorMetrics) {
        metrics
            .pending_gvrs
            .set(i64::try_from(self.count()).unwrap_or(i64::MAX));
    }
}

// ---------------------------------------------------------------------------
// Watcher registry keyed by (group, resource) (P1-4)
// ---------------------------------------------------------------------------

struct WatcherRegistry {
    inner: Mutex<BTreeMap<GroupResource, ActiveWatcher>>,
}

struct ActiveWatcher {
    res: DiscoveredResource,
    custom: bool,
    shutdown: ShutdownController,
    handle: JoinHandle<()>,
}

impl WatcherRegistry {
    fn new() -> Self {
        Self {
            inner: Mutex::new(BTreeMap::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<GroupResource, ActiveWatcher>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn current(&self, gr: &GroupResource) -> Option<DiscoveredResource> {
        self.lock().get(gr).map(|w| w.res.clone())
    }

    /// Inserts a watcher for a key that the (single) caller verified absent.
    /// Should a duplicate ever race in, the NEW watcher is stopped so the
    /// existing writer stays the only one.
    fn insert(&self, gr: GroupResource, watcher: ActiveWatcher) {
        let mut guard = self.lock();
        if guard.contains_key(&gr) {
            watcher.shutdown.shutdown();
            watcher.handle.abort();
            return;
        }
        guard.insert(gr, watcher);
    }

    fn take(&self, gr: &GroupResource) -> Option<ActiveWatcher> {
        self.lock().remove(gr)
    }

    fn custom_keys(&self) -> Vec<GroupResource> {
        self.lock()
            .iter()
            .filter(|(_, w)| w.custom)
            .map(|(k, _)| k.clone())
            .collect()
    }

    fn resources(&self) -> Vec<DiscoveredResource> {
        self.lock().values().map(|w| w.res.clone()).collect()
    }

    fn drain_all(&self) -> Vec<ActiveWatcher> {
        let taken = core::mem::take(&mut *self.lock());
        let mut drained = Vec::with_capacity(taken.len());
        for (_k, w) in taken {
            w.shutdown.shutdown();
            drained.push(w);
        }
        drained
    }
}

/// Stops the watcher for `gr` and JOINS it before returning, so no second
/// writer for the same collection can ever overlap with it.
async fn stop_watcher(ctx: &MirrorContext, gr: &GroupResource) {
    if let Some(w) = ctx.watchers.take(gr) {
        w.shutdown.shutdown();
        drop(w.handle.await);
    }
}

/// State handed off from phased bootstrap into live watch mode.
struct BootstrapState {
    crd_phase: Option<(DiscoveredResource, String)>,
    ns_phase: Option<(DiscoveredResource, String)>,
    gvr_phases: Vec<(DiscoveredResource, String)>,
    crd_names: BTreeSet<String>,
    custom_grs: BTreeSet<GroupResource>,
    synced_gvrs: usize,
    pending: Pending,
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

    /// `true` once every non-excluded GVR is discovered, served on target,
    /// synced, and watched (same condition as `/readyz` = `200`).
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.metrics.is_ready()
    }

    /// Resources with an active per-`(group, resource)` watcher (excluding the
    /// core Namespace watcher and the CRD control loop).
    #[must_use]
    pub fn watched_resources(&self) -> Vec<DiscoveredResource> {
        self.watchers.resources()
    }

    /// Gracefully stops all watch tasks and the optional status HTTP server.
    pub async fn shutdown(mut self) {
        self.shutdown.shutdown();
        for h in self.core_tasks.drain(..) {
            drop(h.await);
        }
        let active = self.watchers.drain_all();
        for w in active {
            drop(w.handle.await);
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

    /// Performs a single phased mirror pass (same-cluster guard -> CRDs ->
    /// wait Established -> Namespaces -> all remaining GVRs + orphan pruning).
    ///
    /// Returns [`MirrorErrorKind::Incomplete`](crate::MirrorErrorKind::Incomplete)
    /// when any non-excluded group/version failed discovery or any source GVR
    /// is not served by target.
    pub async fn sync_once(&self) -> Result<SyncSummary, MirrorError> {
        ensure_distinct_clusters(&self.source, &self.target).await?;
        let shutdown = ShutdownController::new();
        let ctx = self.build_context(shutdown.signal());
        let state = Box::pin(run_phased_bootstrap(&ctx)).await?;
        if !state.pending.is_empty() {
            return Err(MirrorError::incomplete(format!(
                "mirror pass incomplete: {}",
                state.pending.describe()
            )));
        }
        Ok(SyncSummary {
            crds_mirrored: state.crd_names.len(),
            synced_gvrs: state.synced_gvrs,
            metrics: self.metrics.snapshot(),
        })
    }

    /// Runs the same-cluster guard and phased bootstrap, then spawns
    /// continuous live watch loops for Namespaces and all discovered GVRs plus
    /// the CRD / retry / periodic-reconcile control loop (and the optional
    /// `/healthz` + `/readyz` + `/metrics` server).
    pub async fn start(self) -> Result<MirrorHandle, MirrorError> {
        // Boxed so the public future stays small for callers.
        Box::pin(self.start_inner()).await
    }

    async fn start_inner(self) -> Result<MirrorHandle, MirrorError> {
        ensure_distinct_clusters(&self.source, &self.target).await?;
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
            let task_ctx = ctx.clone();
            let signal = ctx.root_shutdown.clone();
            core_tasks.push(tokio::spawn(async move {
                Box::pin(run_gvr_watch_loop(task_ctx, ns_res, ns_rv, signal)).await;
            }));
        }
        for (res, rv) in state.gvr_phases {
            let custom = state.custom_grs.contains(&group_resource(&res));
            spawn_gvr_watcher(&ctx, res, rv, custom);
        }
        let control = ControlLoop {
            crd: state.crd_phase,
            crd_names: state.crd_names,
            pending: state.pending,
        };
        let task_ctx = ctx.clone();
        core_tasks.push(tokio::spawn(async move {
            Box::pin(run_control_loop(task_ctx, control)).await;
        }));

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
            owners: Arc::new(OwnerTracker::new()),
            ns_lock: Arc::new(tokio::sync::Mutex::new(())),
            root_shutdown,
        }
    }
}

async fn acquire_permit(ctx: &MirrorContext) -> Result<OwnedSemaphorePermit, MirrorError> {
    Arc::clone(&ctx.permits)
        .acquire_owned()
        .await
        .map_err(|e| MirrorError::cancelled(format!("semaphore closed: {e}")))
}

// ---------------------------------------------------------------------------
// Phased bootstrap
// ---------------------------------------------------------------------------

/// Runs the strict 3-phase bootstrap sequence:
/// 1. Mirror CRDs and wait for each CRD to reach `Established=True` + discovery.
/// 2. Mirror Namespaces so namespaced resources never race missing namespaces.
/// 3. Re-discover all served GVRs (built-ins + CRDs pinned to their storage
///    version) and synchronize every GVR served on target with bounded
///    concurrency and orphan pruning; record everything else as pending.
async fn run_phased_bootstrap(ctx: &MirrorContext) -> Result<BootstrapState, MirrorError> {
    let initial = discover_source(&ctx.source, &ctx.config.filter).await?;
    ctx.owners.set_kinds(initial.kind_index());

    // Phase 1: CustomResourceDefinitions.
    let mut crds = Vec::new();
    let crd_phase = if let Some(crd_res) = initial.crds.clone() {
        let (rv, live) = Box::pin(reconcile_crds_full(ctx, &crd_res)).await?;
        crds = live;
        Some((crd_res, rv))
    } else {
        None
    };
    let crd_names = crd_name_set(&crds);
    ctx.metrics
        .crds_mirrored
        .set(i64::try_from(crd_names.len()).unwrap_or(i64::MAX));

    // Phase 2: Namespaces.
    let ns_phase = if let Some(ns_res) = initial.namespaces.clone() {
        let rv = Box::pin(reconcile_gvr_full(ctx, &ns_res)).await?;
        Some((ns_res, rv))
    } else {
        None
    };

    // Phase 3: re-discover now that all CRDs are established.
    let mut refreshed = discover_source(&ctx.source, &ctx.config.filter).await?;
    refreshed.apply_crd_version_policy(&crds, &ctx.config.filter);
    ctx.owners.set_kinds(refreshed.kind_index());
    let target_gvrs = ctx.target.discover_served_gvrs(&ctx.config.filter).await?;

    let mut pending = Pending {
        failures: core::mem::take(&mut refreshed.failures),
        ..Pending::default()
    };
    let mut to_sync = Vec::new();
    for res in refreshed.resources {
        if target_gvrs.contains(&res.gvr) {
            to_sync.push(res);
        } else {
            pending.missing.insert(res.gvr);
        }
    }

    let gvr_phases = sync_gvrs_bounded(ctx, to_sync).await?;
    let synced_gvrs =
        gvr_phases.len() + usize::from(crd_phase.is_some()) + usize::from(ns_phase.is_some());
    ctx.metrics
        .synced_gvrs
        .set(i64::try_from(synced_gvrs).unwrap_or(i64::MAX));
    pending.publish(&ctx.metrics);
    ctx.metrics.set_bootstrap_complete(true);

    Ok(BootstrapState {
        crd_phase,
        ns_phase,
        gvr_phases,
        custom_grs: custom_group_resources(&crds),
        crd_names,
        synced_gvrs,
        pending,
    })
}

fn crd_name_set(crds: &[Value]) -> BTreeSet<String> {
    crds.iter()
        .filter_map(|c| extract_identity(c, false).ok().map(|id| id.name))
        .collect()
}

fn custom_group_resources(crds: &[Value]) -> BTreeSet<GroupResource> {
    crds.iter()
        .filter_map(resource_from_crd_json)
        .map(|r| group_resource(&r))
        .collect()
}

/// Initial sync of `resources` with bounded concurrency. On the first worker
/// error every sibling worker is cancelled AND joined before the error is
/// returned, so no detached writer outlives the failed bootstrap (P2-2).
async fn sync_gvrs_bounded(
    ctx: &MirrorContext,
    resources: Vec<DiscoveredResource>,
) -> Result<Vec<(DiscoveredResource, String)>, MirrorError> {
    let mut set: JoinSet<Result<(DiscoveredResource, String), MirrorError>> = JoinSet::new();
    for res in resources {
        let task_ctx = ctx.clone();
        set.spawn(async move {
            let _permit = acquire_permit(&task_ctx).await?;
            let rv = Box::pin(reconcile_gvr_full(&task_ctx, &res)).await?;
            Ok((res, rv))
        });
    }

    let mut synced = Vec::new();
    while let Some(joined) = set.join_next().await {
        let outcome = joined
            .map_err(|e| MirrorError::codec(format!("initial sync worker join error: {e}")))
            .and_then(|r| r);
        match outcome {
            Ok(done) => synced.push(done),
            Err(err) => {
                set.abort_all();
                while set.join_next().await.is_some() {}
                return Err(err);
            }
        }
    }
    synced.sort_by(|a, b| a.0.gvr.cmp(&b.0.gvr));
    Ok(synced)
}

// ---------------------------------------------------------------------------
// CRD reconciliation
// ---------------------------------------------------------------------------

/// CRD relist: applies all live source CRDs, waits for each to become
/// `Established=True` and discoverable on target, stops + joins watchers of
/// CRDs no longer on source (including deletions only seen by a `410` relist),
/// and prunes orphan target CRDs (after a source `404` recheck, uid-pinned).
///
/// Returns the list `resourceVersion` and the live source CRDs.
async fn reconcile_crds_full(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
) -> Result<(String, Vec<Value>), MirrorError> {
    ctx.metrics.relists_total.inc();
    let src_listed = ctx
        .source
        .list_all_json(
            &crd_res.gvr,
            ctx.config.list_page_limit,
            ctx.config.max_objects_per_gvr,
        )
        .await?;

    let mut live = Vec::with_capacity(src_listed.items.len());
    for crd in src_listed.items {
        let id = extract_identity(&crd, false)?;
        if id.is_deleting {
            continue;
        }
        Box::pin(mirror_object(ctx, crd_res, &crd, false)).await?;
        live.push(crd);
    }

    for crd in &live {
        let name = extract_identity(crd, false)?.name;
        let expected = resource_from_crd_json(crd);
        ctx.target
            .wait_crd_established(&name, expected.as_ref(), ctx.config.crd_established_timeout)
            .await?;
    }

    // Stop + join watchers of CRDs that disappeared from source.
    let live_grs = custom_group_resources(&live);
    for gr in ctx.watchers.custom_keys() {
        if !live_grs.contains(&gr) {
            stop_watcher(ctx, &gr).await;
        }
    }

    // Prune orphan CRDs on target.
    let live_names = crd_name_set(&live);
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
        if live_names.contains(&id.name) {
            continue;
        }
        let src_ref = id.object_ref(crd_res.gvr.clone());
        let still_on_source = ctx
            .source
            .get_json_optional(&src_ref)
            .await?
            .is_some_and(|c| !extract_identity(&c, false).is_ok_and(|i| i.is_deleting));
        if still_on_source {
            continue;
        }
        if let Some(cr_res) = resource_from_crd_json(tgt_crd) {
            stop_watcher(ctx, &group_resource(&cr_res)).await;
            ctx.owners.remove_kind(&cr_res);
            drop(Box::pin(delete_all_target_instances(ctx, &cr_res)).await);
        }
        let deleted = ctx
            .target
            .delete_confirmed(
                crd_res,
                None,
                &id.name,
                DeletePin::TargetUid(object_uid(tgt_crd)),
                &ctx.metrics,
            )
            .await?;
        if deleted {
            ctx.metrics.orphan_prunes_total.inc();
        }
    }

    Ok((src_listed.resource_version, live))
}

/// Deletes every target instance of a removed custom resource collection
/// (each pinned to its listed target uid).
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
                    .delete_confirmed(
                        res,
                        id.namespace.as_deref(),
                        &id.name,
                        DeletePin::TargetUid(object_uid(item)),
                        &ctx.metrics,
                    )
                    .await,
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Per-GVR full reconciliation + race-free pruning
// ---------------------------------------------------------------------------

/// Full source-to-target reconciliation for one GVR:
/// 1. Streams source `LIST` pages (adaptive page size), replaying each page's
///    items as it arrives and retaining only object keys.
/// 2. After the COMPLETE consistent snapshot, prunes target orphans.
///
/// Callers hold a concurrency permit (P2-1).
async fn reconcile_gvr_full(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
) -> Result<String, MirrorError> {
    ctx.metrics.relists_total.inc();
    let mut pager = Pager::new(
        ListEndpoint::Source(&ctx.source),
        &res.gvr,
        ctx.config.list_page_limit,
        ctx.config.max_objects_per_gvr,
    );
    let mut source_keys = BTreeSet::new();
    while let Some(chunk) = Box::pin(pager.next_page()).await? {
        if chunk.restarted {
            source_keys.clear();
        }
        for item in &chunk.items {
            let id = extract_identity(item, res.namespaced)?;
            source_keys.insert(id.key());
            Box::pin(mirror_object(ctx, res, item, false)).await?;
        }
    }
    let rv = pager.into_resource_version();
    Box::pin(prune_target_orphans(ctx, res, &source_keys)).await?;
    Ok(rv)
}

async fn prune_target_orphans(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    source_keys: &BTreeSet<ObjectKey>,
) -> Result<(), MirrorError> {
    let mut pager = Pager::new(
        ListEndpoint::Target(&ctx.target),
        &res.gvr,
        ctx.config.list_page_limit,
        ctx.config.max_objects_per_gvr,
    );
    while let Some(chunk) = Box::pin(pager.next_page()).await? {
        for item in &chunk.items {
            let id = extract_identity(item, res.namespaced)?;
            if source_keys.contains(&id.key()) {
                continue;
            }
            Box::pin(prune_candidate(ctx, res, item)).await?;
        }
    }
    Ok(())
}

/// Prunes one target orphan candidate (P1-9):
/// * Namespace candidates are pruned under the namespace lock shared with
///   [`ensure_namespace_mirrored`].
/// * The key must be `404` on source at prune time (never delete an object
///   that appeared between the source and target lists).
/// * The delete (and any finalizer strip) is pinned to the observed target uid.
async fn prune_candidate(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    observed: &Value,
) -> Result<(), MirrorError> {
    let id = extract_identity(observed, res.namespaced)?;
    let _ns_guard = if res.is_namespace() {
        Some(ctx.ns_lock.lock().await)
    } else {
        None
    };
    let src_ref = id.object_ref(res.gvr.clone());
    if ctx.source.get_json_optional(&src_ref).await?.is_some() {
        return Ok(());
    }
    let deleted = ctx
        .target
        .delete_confirmed(
            res,
            id.namespace.as_deref(),
            &id.name,
            DeletePin::TargetUid(object_uid(observed)),
            &ctx.metrics,
        )
        .await?;
    if deleted {
        ctx.metrics.orphan_prunes_total.inc();
        if let Some(src_uid) = source_uid_annotation(observed) {
            ctx.owners.forget_mapping(src_uid);
        }
        ctx.owners.forget_dependent(&res.gvr, &id.key());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Object replay
// ---------------------------------------------------------------------------

/// Mirrors one source object into target:
/// * stamps the source-UID annotation (incarnation identity, P1-6),
/// * translates `ownerReferences[].uid` to target owner UIDs (P1-5),
/// * create/update/replace + `/status` replay (incl. status clearing, P1-7),
/// * for a terminating source object, issues a normal (finalizer-preserving)
///   target `DELETE` so target enters the same terminating state (P1-8),
/// * re-mirrors dependents waiting for this owner's target UID.
async fn mirror_object(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    source_obj: &Value,
    prefer_update: bool,
) -> Result<Applied, MirrorError> {
    let id = extract_identity(source_obj, res.namespaced)?;
    let mut desired = source_obj.clone();
    stamp_source_uid(&mut desired);
    let owner_uids = translate_owner_refs(
        &ctx.owners,
        &ctx.target,
        &mut desired,
        id.namespace.as_deref(),
    )
    .await?;

    let applied = Box::pin(apply_with_namespace_guard(
        ctx,
        res,
        &desired,
        prefer_update,
    ))
    .await?;
    ctx.owners.record_dependent(res, &id.key(), owner_uids);

    if id.is_deleting && !applied.target_deleting() && !applied.target_uid().is_empty() {
        let obj_ref = id.object_ref(res.gvr.clone());
        ctx.target
            .mark_terminating(&obj_ref, applied.target_uid())
            .await?;
    }

    let src_uid = object_uid(source_obj);
    if ctx.owners.record_mapping(src_uid, applied.target_uid()) {
        for (dep_res, dep_key) in ctx.owners.dependents_of(src_uid) {
            if Box::pin(remirror_dependent(ctx, &dep_res, &dep_key))
                .await
                .is_err()
            {
                ctx.metrics.errors_total.inc();
            }
        }
    }
    Ok(applied)
}

/// Re-mirrors one dependent from its current source state (read-only `GET`)
/// after its owner's target UID became known or changed.
async fn remirror_dependent(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    key: &ObjectKey,
) -> Result<(), MirrorError> {
    let obj_ref = if key.namespace().is_empty() {
        ObjectRef::cluster(res.gvr.clone(), key.name())
    } else {
        ObjectRef::namespaced(res.gvr.clone(), key.namespace(), key.name())
    };
    match ctx.source.get_json_optional(&obj_ref).await? {
        Some(obj) => {
            Box::pin(mirror_object(ctx, res, &obj, true)).await?;
        }
        None => ctx.owners.forget_dependent(&res.gvr, key),
    }
    Ok(())
}

/// Applies an object to target, transparently mirroring its namespace first if
/// a newly created namespace raced ahead on the namespaced object's watch stream.
async fn apply_with_namespace_guard(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    desired: &Value,
    prefer_update: bool,
) -> Result<Applied, MirrorError> {
    match ctx
        .target
        .apply_object(res, desired, prefer_update, &ctx.metrics)
        .await
    {
        Ok(applied) => Ok(applied),
        Err(err) if res.namespaced && err.client_error().is_some_and(ClientError::is_not_found) => {
            let id = extract_identity(desired, true)?;
            if let Some(ns) = id.namespace.as_deref() {
                ensure_namespace_mirrored(ctx, ns).await?;
                return ctx
                    .target
                    .apply_object(res, desired, prefer_update, &ctx.metrics)
                    .await;
            }
            Err(err)
        }
        Err(err) => Err(err),
    }
}

/// Mirrors namespace `namespace` from source under the namespace lock shared
/// with namespace orphan pruning (P1-9).
async fn ensure_namespace_mirrored(
    ctx: &MirrorContext,
    namespace: &str,
) -> Result<(), MirrorError> {
    let _guard = ctx.ns_lock.lock().await;
    let ns_ref = ObjectRef::cluster(namespace_gvr(), namespace);
    let ns_obj = ctx.source.get_json(&ns_ref).await?;
    let ns_res = DiscoveredResource {
        gvr: namespace_gvr(),
        kind: "Namespace".to_owned(),
        namespaced: false,
        has_status: true,
        has_finalize: true,
    };
    let mut desired = ns_obj.clone();
    stamp_source_uid(&mut desired);
    let applied = ctx
        .target
        .apply_object(&ns_res, &desired, false, &ctx.metrics)
        .await?;
    let _changed = ctx
        .owners
        .record_mapping(object_uid(&ns_obj), applied.target_uid());
    Ok(())
}

/// Replays a confirmed source deletion: deletes only the target incarnation
/// mirrored from the deleted source UID.
async fn replay_confirmed_delete(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    deleted: &Value,
) -> Result<(), MirrorError> {
    let id = extract_identity(deleted, res.namespaced)?;
    let src_uid = object_uid(deleted);
    let pin = if src_uid.is_empty() {
        DeletePin::Observed
    } else {
        DeletePin::SourceUid(src_uid)
    };
    let _deleted = ctx
        .target
        .delete_confirmed(res, id.namespace.as_deref(), &id.name, pin, &ctx.metrics)
        .await?;
    ctx.owners.forget_mapping(src_uid);
    ctx.owners.forget_dependent(&res.gvr, &id.key());
    Ok(())
}

// ---------------------------------------------------------------------------
// Per-GVR watch loop
// ---------------------------------------------------------------------------

fn spawn_gvr_watcher(
    ctx: &MirrorContext,
    res: DiscoveredResource,
    initial_rv: String,
    custom: bool,
) {
    let gr = group_resource(&res);
    let controller = ShutdownController::new();
    let per_gvr_sig = controller.signal();
    let task_ctx = ctx.clone();
    let task_res = res.clone();
    let handle = tokio::spawn(async move {
        Box::pin(run_gvr_watch_loop(
            task_ctx,
            task_res,
            initial_rv,
            per_gvr_sig,
        ))
        .await;
    });
    ctx.watchers.insert(
        gr,
        ActiveWatcher {
            res,
            custom,
            shutdown: controller,
            handle,
        },
    );
}

fn make_interval(period: Option<Duration>) -> Option<Interval> {
    period.filter(|p| !p.is_zero()).map(|p| {
        let mut iv = tokio::time::interval_at(Instant::now() + p, p);
        iv.set_missed_tick_behavior(MissedTickBehavior::Delay);
        iv
    })
}

async fn tick_opt(iv: &mut Option<Interval>) {
    match iv.as_mut() {
        Some(i) => {
            let _ = i.tick().await;
        }
        None => core::future::pending::<()>().await,
    }
}

/// Live watch + `410 Gone` relist + periodic reconcile loop for one GVR.
async fn run_gvr_watch_loop(
    ctx: MirrorContext,
    res: DiscoveredResource,
    mut last_rv: String,
    mut local_shutdown: ShutdownSignal,
) {
    ctx.metrics.active_watchers.inc();
    let mut root_shutdown = ctx.root_shutdown.clone();
    let mut backoff = ctx.config.backoff.state();
    let mut reconcile_tick = make_interval(ctx.config.reconcile_interval);
    let mut needs_relist = false;

    loop {
        if root_shutdown.is_triggered() || local_shutdown.is_triggered() {
            break;
        }

        if needs_relist {
            let relisted = match acquire_permit(&ctx).await {
                Ok(_permit) => Box::pin(reconcile_gvr_full(&ctx, &res)).await,
                Err(err) => Err(err),
            };
            match relisted {
                Ok(new_rv) => {
                    last_rv = new_rv;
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
                needs_relist = true;
                if err.client_error().is_some_and(ClientError::is_gone) {
                    continue;
                }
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
            &mut reconcile_tick,
        ))
        .await;

        match outcome {
            StreamOutcome::Shutdown => break,
            StreamOutcome::CleanEof => {}
            StreamOutcome::RelistNow => needs_relist = true,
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

#[allow(clippy::too_many_arguments)]
async fn drive_gvr_stream(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    stream: &mut rk_client_remote::RemoteWatch,
    last_rv: &mut String,
    root_shutdown: &mut ShutdownSignal,
    local_shutdown: &mut ShutdownSignal,
    reconcile_tick: &mut Option<Interval>,
) -> StreamOutcome {
    loop {
        let next = tokio::select! {
            () = root_shutdown.cancelled() => return StreamOutcome::Shutdown,
            () = local_shutdown.cancelled() => return StreamOutcome::Shutdown,
            () = tick_opt(reconcile_tick) => return StreamOutcome::RelistNow,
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
                if let Some(outcome) =
                    Box::pin(handle_gvr_watch_event(ctx, res, event, last_rv)).await
                {
                    return outcome;
                }
            }
        }
    }
}

fn watch_error_outcome(status: &rk_api_meta::Status) -> StreamOutcome {
    let gone = status.code == 410 || status.reason == "Expired" || status.reason == "Gone";
    if gone {
        StreamOutcome::RelistNow
    } else {
        StreamOutcome::BackoffAndRelist
    }
}

async fn handle_gvr_watch_event(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    event: ClientWatchEvent<RawObject>,
    last_rv: &mut String,
) -> Option<StreamOutcome> {
    let (raw, kind) = match event {
        ClientWatchEvent::Bookmark {
            resource_version, ..
        } => {
            ctx.metrics.bookmarks_total.inc();
            if !resource_version.is_empty() {
                *last_rv = resource_version;
            }
            return None;
        }
        ClientWatchEvent::Error(status) => {
            ctx.metrics.errors_total.inc();
            return Some(watch_error_outcome(&status));
        }
        ClientWatchEvent::Added(raw) => (raw, EventKind::Added),
        ClientWatchEvent::Modified(raw) => (raw, EventKind::Modified),
        ClientWatchEvent::Deleted(raw) => (raw, EventKind::Deleted),
    };
    let Ok(val) = serde_json::from_slice::<Value>(raw.body.as_slice()) else {
        ctx.metrics.errors_total.inc();
        return Some(StreamOutcome::BackoffAndRelist);
    };
    let Ok(id) = extract_identity(&val, res.namespaced) else {
        ctx.metrics.errors_total.inc();
        return Some(StreamOutcome::BackoffAndRelist);
    };

    // Live replay holds a concurrency permit; idle watches do not (P2-1).
    let Ok(_permit) = acquire_permit(ctx).await else {
        return Some(StreamOutcome::Shutdown);
    };
    let replayed = match kind {
        EventKind::Added => Box::pin(mirror_object(ctx, res, &val, false))
            .await
            .map(drop),
        EventKind::Modified => Box::pin(mirror_object(ctx, res, &val, true))
            .await
            .map(drop),
        EventKind::Deleted => Box::pin(replay_confirmed_delete(ctx, res, &val)).await,
    };
    if replayed.is_err() {
        ctx.metrics.errors_total.inc();
        return Some(StreamOutcome::BackoffAndRelist);
    }
    if !id.resource_version.is_empty() {
        *last_rv = id.resource_version;
    }
    None
}

#[derive(Copy, Clone)]
enum EventKind {
    Added,
    Modified,
    Deleted,
}

// ---------------------------------------------------------------------------
// Control loop: CRD watch + pending retry + periodic reconcile (P1-2/3/4, P2-4)
// ---------------------------------------------------------------------------

struct ControlLoop {
    crd: Option<(DiscoveredResource, String)>,
    crd_names: BTreeSet<String>,
    pending: Pending,
}

enum Wake {
    Shutdown,
    Retry,
    Reconcile,
    Event(Option<Result<ClientWatchEvent<RawObject>, ClientError>>),
}

async fn next_crd_event(
    stream: &mut Option<rk_client_remote::RemoteWatch>,
) -> Option<Result<ClientWatchEvent<RawObject>, ClientError>> {
    match stream.as_mut() {
        Some(s) => s.next_event().await,
        None => core::future::pending().await,
    }
}

/// The single owner of custom-resource watcher lifecycle. Watches CRDs
/// (when served), retries pending discovery failures / missing GVRs / failed
/// CR watcher starts on `retry_interval`, and runs the periodic full CRD +
/// topology reconcile on `reconcile_interval` — all from one task, so
/// watcher add/replace/remove for a `(group, resource)` never races.
async fn run_control_loop(ctx: MirrorContext, mut state: ControlLoop) {
    ctx.metrics.active_watchers.inc();
    let mut root_shutdown = ctx.root_shutdown.clone();
    let mut backoff = ctx.config.backoff.state();
    let mut retry_tick = make_interval(Some(ctx.config.retry_interval));
    let mut reconcile_tick = make_interval(ctx.config.reconcile_interval);
    let mut stream: Option<rk_client_remote::RemoteWatch> = None;
    let mut needs_relist = false;

    loop {
        state.pending.publish(&ctx.metrics);
        if root_shutdown.is_triggered() {
            break;
        }
        if needs_relist {
            stream = None;
            if Box::pin(control_relist(&ctx, &mut state)).await.is_ok() {
                needs_relist = false;
                backoff.reset();
            } else {
                ctx.metrics.errors_total.inc();
                if wait_backoff_root(&mut backoff, &mut root_shutdown).await {
                    break;
                }
                continue;
            }
        }
        let opened = open_crd_stream(
            &ctx,
            &state,
            &mut root_shutdown,
            &mut stream,
            &mut needs_relist,
        )
        .await;
        let flow = match opened {
            Flow::Next => {
                let has_pending = !state.pending.is_empty();
                let wake = tokio::select! {
                    () = root_shutdown.cancelled() => Wake::Shutdown,
                    () = tick_opt(&mut retry_tick), if has_pending => Wake::Retry,
                    () = tick_opt(&mut reconcile_tick) => Wake::Reconcile,
                    ev = next_crd_event(&mut stream) => Wake::Event(ev),
                };
                Box::pin(handle_wake(
                    &ctx,
                    &mut state,
                    wake,
                    &mut stream,
                    &mut needs_relist,
                ))
                .await
            }
            other => other,
        };
        match flow {
            Flow::Next | Flow::Restart => {}
            Flow::Stop => break,
            Flow::Backoff => {
                if wait_backoff_root(&mut backoff, &mut root_shutdown).await {
                    break;
                }
            }
        }
    }

    ctx.metrics.active_watchers.dec();
}

/// What the control loop does after one step.
enum Flow {
    /// Proceed normally.
    Next,
    /// Start the next iteration immediately.
    Restart,
    /// Root shutdown: leave the loop.
    Stop,
    /// Wait out the backoff, then start the next iteration.
    Backoff,
}

/// Opens the CRD watch when CRDs are served and no stream is live.
async fn open_crd_stream(
    ctx: &MirrorContext,
    state: &ControlLoop,
    root_shutdown: &mut ShutdownSignal,
    stream: &mut Option<rk_client_remote::RemoteWatch>,
    needs_relist: &mut bool,
) -> Flow {
    if stream.is_some() {
        return Flow::Next;
    }
    let Some((crd_res, rv)) = state.crd.as_ref() else {
        return Flow::Next;
    };
    let opened = tokio::select! {
        () = root_shutdown.cancelled() => return Flow::Stop,
        w = ctx.source.watch(&crd_res.gvr, rv, ctx.config.watch_timeout_seconds) => w,
    };
    match opened {
        Ok(s) => {
            *stream = Some(s);
            Flow::Next
        }
        Err(err) => {
            ctx.metrics.errors_total.inc();
            *needs_relist = true;
            if err.client_error().is_some_and(ClientError::is_gone) {
                Flow::Restart
            } else {
                Flow::Backoff
            }
        }
    }
}

/// Applies one control-loop wake-up.
async fn handle_wake(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
    wake: Wake,
    stream: &mut Option<rk_client_remote::RemoteWatch>,
    needs_relist: &mut bool,
) -> Flow {
    match wake {
        Wake::Shutdown => Flow::Stop,
        Wake::Retry => {
            if Box::pin(retry_pending(ctx, state)).await.is_err() {
                ctx.metrics.errors_total.inc();
            }
            Flow::Next
        }
        Wake::Reconcile => {
            *needs_relist = true;
            Flow::Next
        }
        Wake::Event(None) => {
            *stream = None;
            Flow::Next
        }
        Wake::Event(Some(Err(err))) => {
            ctx.metrics.errors_total.inc();
            *stream = None;
            *needs_relist = true;
            if err.is_gone() {
                Flow::Next
            } else {
                Flow::Backoff
            }
        }
        Wake::Event(Some(Ok(event))) => {
            match Box::pin(handle_crd_watch_event(ctx, state, event)).await {
                None => Flow::Next,
                Some(StreamOutcome::Shutdown) => Flow::Stop,
                Some(StreamOutcome::CleanEof) => {
                    *stream = None;
                    Flow::Next
                }
                Some(StreamOutcome::RelistNow) => {
                    *stream = None;
                    *needs_relist = true;
                    Flow::Next
                }
                Some(StreamOutcome::BackoffAndRelist) => {
                    *stream = None;
                    *needs_relist = true;
                    Flow::Backoff
                }
            }
        }
    }
}

/// Full CRD relist (when CRDs are served) followed by topology reconcile.
async fn control_relist(ctx: &MirrorContext, state: &mut ControlLoop) -> Result<(), MirrorError> {
    let crds = match state.crd.as_ref() {
        Some((crd_res, _)) => {
            let crd_res = crd_res.clone();
            let (rv, live) = {
                let _permit = acquire_permit(ctx).await?;
                Box::pin(reconcile_crds_full(ctx, &crd_res)).await?
            };
            state.crd = Some((crd_res, rv));
            live
        }
        None => Vec::new(),
    };
    state.crd_names = crd_name_set(&crds);
    ctx.metrics
        .crds_mirrored
        .set(i64::try_from(state.crd_names.len()).unwrap_or(i64::MAX));
    Box::pin(reconcile_topology(ctx, &crds, &mut state.pending)).await
}

/// Retries pending work: re-runs discovery (source + target) and ensures a
/// watcher for every non-excluded GVR, re-pinning CRs to the CRD version
/// policy from a fresh read-only CRD list.
async fn retry_pending(ctx: &MirrorContext, state: &mut ControlLoop) -> Result<(), MirrorError> {
    let crds = match state.crd.as_ref() {
        Some((crd_res, _)) => {
            let listed = ctx
                .source
                .list_all_json(
                    &crd_res.gvr,
                    ctx.config.list_page_limit,
                    ctx.config.max_objects_per_gvr,
                )
                .await?;
            listed
                .items
                .into_iter()
                .filter(|c| !extract_identity(c, false).is_ok_and(|i| i.is_deleting))
                .collect()
        }
        None => Vec::new(),
    };
    Box::pin(reconcile_topology(ctx, &crds, &mut state.pending)).await
}

/// Reconciles the desired watcher set against discovery:
/// * records failed discovery group/versions and source GVRs missing on
///   target as pending,
/// * ensures exactly one watcher per served `(group, resource)` at the
///   policy-selected version (replacing + joining on change),
/// * stops + joins custom watchers whose CRD is gone.
async fn reconcile_topology(
    ctx: &MirrorContext,
    crds: &[Value],
    pending: &mut Pending,
) -> Result<(), MirrorError> {
    let mut snap = discover_source(&ctx.source, &ctx.config.filter).await?;
    snap.apply_crd_version_policy(crds, &ctx.config.filter);
    ctx.owners.set_kinds(snap.kind_index());
    let target_gvrs = ctx.target.discover_served_gvrs(&ctx.config.filter).await?;
    let custom_grs = custom_group_resources(crds);

    pending.failures = core::mem::take(&mut snap.failures);
    pending.missing.clear();
    let mut desired_grs = BTreeSet::new();
    for res in snap.resources {
        let gr = group_resource(&res);
        desired_grs.insert(gr.clone());
        if !target_gvrs.contains(&res.gvr) {
            pending.watchers.remove(&gr);
            pending.missing.insert(res.gvr);
            continue;
        }
        let custom = custom_grs.contains(&gr);
        Box::pin(ensure_watcher(ctx, res, custom, pending)).await;
    }

    for gr in ctx.watchers.custom_keys() {
        if !custom_grs.contains(&gr) {
            stop_watcher(ctx, &gr).await;
        }
    }
    pending
        .watchers
        .retain(|gr, _| desired_grs.contains(gr) || custom_grs.contains(gr));
    pending.publish(&ctx.metrics);
    Ok(())
}

/// Ensures exactly one watcher for `res`'s `(group, resource)` at `res`'s
/// version / capabilities. An existing watcher with a different version or
/// `/status` capability is stopped and JOINED before the relist and the
/// replacement spawn. A failed initial relist leaves the key pending so it
/// is retried automatically (no further CRD edit required, P1-3).
async fn ensure_watcher(
    ctx: &MirrorContext,
    res: DiscoveredResource,
    custom: bool,
    pending: &mut Pending,
) -> bool {
    let gr = group_resource(&res);
    match ctx.watchers.current(&gr) {
        Some(existing) if existing == res => {
            pending.watchers.remove(&gr);
            return true;
        }
        Some(_) => stop_watcher(ctx, &gr).await,
        None => {}
    }
    let synced = match acquire_permit(ctx).await {
        Ok(_permit) => Box::pin(reconcile_gvr_full(ctx, &res)).await,
        Err(err) => Err(err),
    };
    match synced {
        Ok(rv) => {
            if custom {
                ctx.owners.add_kind(&res);
            }
            spawn_gvr_watcher(ctx, res, rv, custom);
            pending.watchers.remove(&gr);
            ctx.metrics.synced_gvrs.inc();
            true
        }
        Err(_) => {
            ctx.metrics.errors_total.inc();
            pending.watchers.insert(gr, res);
            false
        }
    }
}

async fn handle_crd_watch_event(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
    event: ClientWatchEvent<RawObject>,
) -> Option<StreamOutcome> {
    let crd_res = state.crd.as_ref().map(|(r, _)| r.clone())?;
    let (raw, deleted) = match event {
        ClientWatchEvent::Bookmark {
            resource_version, ..
        } => {
            ctx.metrics.bookmarks_total.inc();
            if let Some((_, rv)) = state.crd.as_mut() {
                if !resource_version.is_empty() {
                    *rv = resource_version;
                }
            }
            return None;
        }
        ClientWatchEvent::Error(status) => {
            ctx.metrics.errors_total.inc();
            return Some(watch_error_outcome(&status));
        }
        ClientWatchEvent::Added(raw) | ClientWatchEvent::Modified(raw) => (raw, false),
        ClientWatchEvent::Deleted(raw) => (raw, true),
    };
    let Ok(crd) = serde_json::from_slice::<Value>(raw.body.as_slice()) else {
        ctx.metrics.errors_total.inc();
        return Some(StreamOutcome::BackoffAndRelist);
    };
    let Ok(id) = extract_identity(&crd, false) else {
        ctx.metrics.errors_total.inc();
        return Some(StreamOutcome::BackoffAndRelist);
    };

    let handled = if deleted || id.is_deleting {
        Box::pin(remove_crd(ctx, state, &crd_res, &crd)).await
    } else {
        Box::pin(upsert_crd(ctx, state, &crd_res, &crd)).await
    };
    if handled.is_err() {
        ctx.metrics.errors_total.inc();
        return Some(StreamOutcome::BackoffAndRelist);
    }
    if let Some((_, rv)) = state.crd.as_mut() {
        if !id.resource_version.is_empty() {
            *rv = id.resource_version;
        }
    }
    ctx.metrics
        .crds_mirrored
        .set(i64::try_from(state.crd_names.len()).unwrap_or(i64::MAX));
    None
}

/// Live CRD add/modify: mirror + establish the CRD, then (re)concile its
/// single `(group, resource)` watcher at the policy version.
async fn upsert_crd(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
    crd_res: &DiscoveredResource,
    crd: &Value,
) -> Result<(), MirrorError> {
    let name = extract_identity(crd, false)?.name;
    {
        let _permit = acquire_permit(ctx).await?;
        Box::pin(mirror_object(ctx, crd_res, crd, true)).await?;
    }
    let derived = resource_from_crd_json(crd);
    ctx.target
        .wait_crd_established(&name, derived.as_ref(), ctx.config.crd_established_timeout)
        .await?;
    state.crd_names.insert(name);
    if let Some(cr_res) = derived {
        if ctx.config.filter.is_excluded(&cr_res.gvr) {
            stop_watcher(ctx, &group_resource(&cr_res)).await;
        } else {
            ctx.owners.add_kind(&cr_res);
            Box::pin(ensure_watcher(ctx, cr_res, true, &mut state.pending)).await;
        }
    }
    Ok(())
}

/// Live CRD delete (or source CRD entering termination): stop + join the CR
/// watcher, delete target CRs, then delete the target CRD incarnation.
async fn remove_crd(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
    crd_res: &DiscoveredResource,
    crd: &Value,
) -> Result<(), MirrorError> {
    let name = extract_identity(crd, false)?.name;
    if let Some(cr_res) = resource_from_crd_json(crd) {
        let gr = group_resource(&cr_res);
        stop_watcher(ctx, &gr).await;
        state.pending.watchers.remove(&gr);
        ctx.owners.remove_kind(&cr_res);
        drop(Box::pin(delete_all_target_instances(ctx, &cr_res)).await);
    }
    let src_uid = object_uid(crd);
    let pin = if src_uid.is_empty() {
        DeletePin::Observed
    } else {
        DeletePin::SourceUid(src_uid)
    };
    let _deleted = ctx
        .target
        .delete_confirmed(crd_res, None, &name, pin, &ctx.metrics)
        .await?;
    state.crd_names.remove(&name);
    Ok(())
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

#[cfg(test)]
mod tests {
    use crate::engine::normalize_endpoint;

    #[test]
    fn endpoint_normalization_collapses_aliases() {
        assert_eq!(
            normalize_endpoint("https://K3S.example:443/"),
            normalize_endpoint("https://k3s.example")
        );
        assert_eq!(
            normalize_endpoint("http://127.0.0.1:6443"),
            normalize_endpoint("http://localhost:6443/")
        );
        assert_ne!(
            normalize_endpoint("http://127.0.0.1:6443"),
            normalize_endpoint("http://127.0.0.1:6444")
        );
        assert_ne!(
            normalize_endpoint("https://a.example"),
            normalize_endpoint("https://b.example")
        );
    }
}
