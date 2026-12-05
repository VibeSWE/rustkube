//! Phased bootstrap, single-writer `(group, resource)` watcher lifecycle,
//! per-GVR list+watch mirror loops, `410 Gone` relist reconciliation,
//! race-free orphan pruning, and the same-cluster write guard.
//!
//! ## Safety invariants
//! * **Same-cluster guard (P1-1, fail closed — R2 P1-1):**
//!   [`ensure_distinct_clusters`] runs before ANY target write in both
//!   [`MirrorEngine::start`] and [`MirrorEngine::sync_once`]: identical
//!   normalized endpoints are refused, aliased endpoints (proxy, `localhost`
//!   vs `127.0.0.1`, ...) are detected via read-only anchor Namespace
//!   (`kube-system`, `default`, `kube-public`) UID equality, and startup is
//!   REFUSED unless at least one anchor exists on both sides with non-empty,
//!   different UIDs.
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
//! * **Bounded work (P2-1) without permit deadlocks (R2 P1-3):** relists and
//!   live replays hold a `max_concurrency` permit; idle open watches do not.
//!   Every permit wait is cancellation-aware, and no task ever stops + joins
//!   a child watcher while holding a permit.
//! * **CRD bootstrap is tracked explicitly (R2 P1-4):** until
//!   `apiextensions.k8s.io/v1` discovery, the initial CRD sync AND the CRD
//!   watch handoff have all succeeded, the CRD phase stays pending
//!   (`/readyz` `503`, `--once` `Incomplete`).
//! * **Terminating CRDs are replayed, not force-deleted (R2 P1-2):** a source
//!   CRD with `deletionTimestamp` is mirrored as a normal target `DELETE`
//!   (finalizers retained) and its CR watcher keeps running; forced teardown
//!   happens only on CONFIRMED source removal (`DELETED` / relist `404`) and
//!   only after every target CR instance is confirmed gone (R2 P1-8).
//! * **Single-writer owner repairs (R2 P1-5/P1-6, R3 P1-6):** owner-triggered
//!   dependent repairs are queued per `(group, resource)` and executed by
//!   that collection's own writer as a FULL relist whose `LIST`
//!   `resourceVersion` the watch then resumes from (CRD repairs: a full CRD
//!   relist in the control loop) — never an out-of-band single-object `GET`
//!   that older, still-buffered watch events could overwrite. `--once` (no
//!   live watch) drains them sequentially until quiescent.
//! * **Pinned CRD teardown (R3 P1-1/P1-2/P1-3):** a teardown first resolves
//!   the exact target CRD incarnation (by source uid annotation or target
//!   uid) and aborts if it is missing or belongs to another source
//!   incarnation BEFORE touching any watcher or instance; the CR collection
//!   is derived from that pinned target CRD; the pin is rechecked after
//!   every instance `LIST` page; only a successful, complete, EMPTY `LIST`
//!   (never a `404` or an underivable collection) authorizes the CRD
//!   `DELETE`, which preserves the server-owned cleanup finalizer. A source
//!   CRD recreated with a new uid goes through this teardown before its
//!   replacement is created.
//! * **Terminating CRD bootstrap (R3 P1-4):** a source CRD that is already
//!   terminating is first created ACTIVE on target and established, its
//!   extant instances are mirrored, and only then is the finalizer-retaining
//!   target `DELETE` issued; instance writes under a terminating target CRD
//!   are `GET`-first (no `POST`, which RustKube rejects with `405`).
//! * **CRD phase failures stay pending (R3 P1-5):** a failed initial CRD
//!   `LIST` / establishment is recorded as pending (with its diagnostic)
//!   instead of aborting startup; continuous mode retries it.
//! * **Provenance-checked CRD pins (R4 P1-1):** an UNANNOTATED target CRD
//!   is treated as the incarnation of a source uid only through a recorded
//!   `source uid -> target uid` mapping or, failing that, a fresh source
//!   `GET` returning `404` (orphan); a source CRD still live under the name
//!   aborts the teardown. Stale CRD watch events (the event's source uid is
//!   no longer the current source incarnation) never adopt, replace, or
//!   tear down a target CRD.
//! * **Legacy CRD replacement goes through teardown (R4 P1-2):** an
//!   immutable-field `422` on an unannotated target CRD surfaces as
//!   [`MirrorErrorKind::ReplacementRequired`] carrying the observed target
//!   uid; [`mirror_crd`] drains that exact incarnation through the pinned
//!   teardown before retrying the create.
//! * **Unknown CR state defers CR collections (R4 P1-3):** while the
//!   initial CRD phase is pending, every target-CRD-backed collection is
//!   recorded pending (not synced) until CRD reconciliation succeeds, so no
//!   `POST` hits a target CRD that may be terminating.
//! * **Failed live CRD reconciliation is pending (R4 P1-4):** a failed CRD
//!   event / relist / teardown keeps `/readyz` at `503` until a CRD
//!   reconciliation AND the CRD watch handoff have both succeeded.
//! * **Owner-cache invalidation always wakes writers (R4 P1-5/P1-6):** every
//!   `forget_mapping` (watch `DELETED`, orphan prune) and every
//!   confirmed-removed instance / CRD of a CRD teardown evicts the owner
//!   mapping, unlinks the dependent registration, and routes the queued
//!   dependent repairs immediately.
//! * **`--once` CRD repairs use [`mirror_crd`] (R4 P1-8)** and, when the
//!   repair created or replaced a live target CRD, reconcile that CRD's CR
//!   collection before `--once` completes (R5 P1-8).
//! * **Provenance-pinned CRD writes (R5 P1-1):** the target CRD uid that
//!   [`mirror_crd`]'s provenance check verified is the ONLY incarnation the
//!   following write may touch ([`ApplyPin`]); any other uid, a vanished
//!   CRD, or a `409 AlreadyExists` restarts provenance validation from the
//!   top (fresh source `GET` + target `GET`) in a bounded loop, and only a
//!   verified uid is ever drained by a replacement teardown.
//! * **Unclassifiable CR collections are deferred (R5 P1-3):** a failed
//!   Phase 3 target CRD `LIST` is recorded pending and every Phase 3
//!   collection is deferred until classification + CRD reconciliation
//!   succeed (continuous: `/readyz` `503` + retries; `--once`:
//!   `Incomplete`).
//! * **No topology without a resolved CRD phase (R5 P1-4):** while
//!   `apiextensions.k8s.io/v1` discovery still fails, BOTH retry paths stop
//!   before topology reconciliation, so no CR collection ever starts as a
//!   built-in.
//! * **Stale CRD list snapshots are relisted (R5 P1-5):** a listed source
//!   CRD proven stale by [`mirror_crd`] invalidates the whole CRD list pass
//!   (bounded relists, then pending), so a deleted CRD never shields its
//!   target orphan from pruning.
//! * **Owner-cache eviction of removed CRD incarnations (R5 P1-6/P1-7):**
//!   every confirmed-removed target object bumps the lookup epoch of its
//!   source uid even when nothing is cached, and a removed CRD incarnation
//!   evicts ALL cached instance mappings of its collection.
//! * **Observed source uid on target-uid pins (R6 P1-2):** a teardown
//!   pinned to an observed target CRD uid also carries that CRD's source
//!   uid annotation, so a `Missing` eviction bumps its lookup epoch even
//!   on an empty owner cache.
//! * **Watcher joined before `Missing` eviction (R6 P1-3):** a teardown
//!   whose pinned CRD is already gone stops AND joins the collection
//!   watcher BEFORE any owner-cache eviction or repair routing.
//! * **Replacement during drain (R6 P1-4):** an instance drain that
//!   observes a DIFFERENT target CRD uid (watcher already stopped) evicts
//!   the old incarnation's CRD + collection mappings, never touches the
//!   replacement, and restarts provenance validation.
//! * **`--once` CRD repairs (R6 P1-5/P1-6):** every successful live repair
//!   (`Created` or `Kept`) reconciles the CR collection; a `Stale` repair
//!   re-reads the source (bounded) and tears down on `404`, never
//!   reporting success on a divergent target.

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
    DiscoveredResource, DiscoveryFailure, DiscoveryFilter, DiscoverySnapshot, GroupResource,
    crd_gvr, discover_source, group_resource, namespace_gvr, resource_from_crd_json,
};
use crate::error::{MirrorError, MirrorErrorKind};
use crate::metrics::{MetricsSnapshot, MirrorMetrics, StatusServerHandle, spawn_status_server};
use crate::normalize::{extract_identity, object_uid, source_uid_annotation, stamp_source_uid};
use crate::owners::{OwnerTracker, translate_owner_refs};
use crate::pager::{ListEndpoint, Pager};
use crate::source::{DEFAULT_MAX_OBJECTS_PER_GVR, ReadOnlySource};
use crate::target::{Applied, ApplyOutcome, ApplyPin, DeletePin, TargetClient};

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
    /// Routes owner-triggered dependent repairs to each collection's single
    /// writer (R2 P1-6).
    repairs: Arc<RepairRouter>,
    /// Serializes namespace creation by the namespaced-object guard with
    /// namespace orphan pruning (P1-9).
    ns_lock: Arc<tokio::sync::Mutex<()>>,
    /// `(group, resource)`s whose target CRD is terminating: instance
    /// writes are `GET`-first so no `POST` (`405` on RustKube) is issued
    /// (R3 P1-4).
    terminating_crs: Arc<Mutex<BTreeSet<GroupResource>>>,
    /// Last mirrored target CRD incarnation per CRD name (R9 P1-3).
    crd_idents: Arc<CrdIdentities>,
    root_shutdown: ShutdownSignal,
}

/// Identity of the last target CRD incarnation mirrored under one CRD name:
/// retained so a `--once` repair that finds BOTH the source and the target
/// CRD already finalized can still evict the dead incarnation's CRD and
/// collection mappings (R9 P1-3).
#[derive(Clone, Debug)]
struct CrdIdentity {
    /// Target CRD `metadata.uid`.
    target_uid: String,
    /// Source CRD `metadata.uid` it was mirrored from.
    source_uid: String,
    /// The custom resource collection the CRD served.
    cr: Option<DiscoveredResource>,
}

/// CRD name -> [`CrdIdentity`] of the last mirrored target incarnation.
#[derive(Default)]
struct CrdIdentities(Mutex<BTreeMap<String, CrdIdentity>>);

impl CrdIdentities {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, CrdIdentity>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn record(&self, name: &str, ident: CrdIdentity) {
        if !ident.target_uid.is_empty() {
            let _prev = self.lock().insert(name.to_owned(), ident);
        }
    }

    /// Forgets `name` only while it still names incarnation `target_uid`.
    fn forget(&self, name: &str, target_uid: &str) {
        let mut map = self.lock();
        if map.get(name).is_some_and(|i| i.target_uid == target_uid) {
            let _gone = map.remove(name);
        }
    }

    /// Forgets `name` only while it still mirrors source incarnation `source_uid`.
    fn forget_by_source(&self, name: &str, source_uid: &str) {
        let mut map = self.lock();
        if map.get(name).is_some_and(|i| i.source_uid == source_uid) {
            let _gone = map.remove(name);
        }
    }

    fn get(&self, name: &str) -> Option<CrdIdentity> {
        self.lock().get(name).cloned()
    }

    fn names(&self) -> Vec<String> {
        self.lock().keys().cloned().collect()
    }

    fn take(&self, name: &str) -> Option<CrdIdentity> {
        self.lock().remove(name)
    }
}

impl MirrorContext {
    fn set_cr_terminating(&self, gr: &GroupResource, terminating: bool) {
        let mut set = self
            .terminating_crs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if terminating {
            let _new = set.insert(gr.clone());
        } else {
            let _was = set.remove(gr);
        }
    }

    /// `true` when writes to `res` must look the object up first because
    /// its target CRD is terminating (R3 P1-4).
    fn get_first(&self, res: &DiscoveredResource) -> bool {
        self.terminating_crs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&group_resource(res))
    }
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

/// Well-known Namespaces every real cluster has, probed (read-only, in
/// order) to prove that source and target are DIFFERENT clusters.
pub const IDENTITY_ANCHOR_NAMESPACES: [&str; 3] = ["kube-system", "default", "kube-public"];

/// Refuses to mirror a cluster onto itself BEFORE any target write, failing
/// CLOSED when identity cannot be established (R2 P1-1).
///
/// 1. Identical normalized endpoint URLs are rejected.
/// 2. Every anchor Namespace in [`IDENTITY_ANCHOR_NAMESPACES`] is read from
///    both clusters (`GET` only). An anchor present on BOTH sides with the
///    SAME non-empty UID proves both endpoints reach the same cluster
///    ([`MirrorErrorKind::SameCluster`](crate::MirrorErrorKind::SameCluster);
///    mirrored target objects always get fresh UIDs). Anchors that are
///    missing (`404`) on either side or carry an empty UID prove nothing and
///    are skipped.
/// 3. Startup proceeds ONLY when at least one anchor exists on both sides
///    with non-empty, DIFFERENT UIDs; otherwise it is refused with
///    [`MirrorErrorKind::ClusterIdentityUnknown`](crate::MirrorErrorKind::ClusterIdentityUnknown),
///    so two aliases of one cluster can never write or prune the source.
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
    let mut proven_distinct = false;
    for ns in IDENTITY_ANCHOR_NAMESPACES {
        let ns_ref = ObjectRef::cluster(namespace_gvr(), ns);
        let src = source.get_json_optional(&ns_ref).await?;
        let tgt = target.get_json_optional(&ns_ref).await?;
        let (Some(src), Some(tgt)) = (src, tgt) else {
            continue;
        };
        let (src_uid, tgt_uid) = (object_uid(&src), object_uid(&tgt));
        if src_uid.is_empty() || tgt_uid.is_empty() {
            continue;
        }
        if src_uid == tgt_uid {
            return Err(MirrorError::same_cluster(format!(
                "source ({src_url}) and target ({tgt_url}) are the same cluster: Namespace {ns:?} has identical uid {src_uid}"
            )));
        }
        proven_distinct = true;
    }
    if proven_distinct {
        Ok(())
    } else {
        Err(MirrorError::cluster_identity_unknown(format!(
            "cannot prove source ({src_url}) and target ({tgt_url}) are different clusters: none of the anchor Namespaces {IDENTITY_ANCHOR_NAMESPACES:?} exists on both sides with non-empty, distinct uids; refusing to start"
        )))
    }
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
    /// CRD phase not yet established: `apiextensions.k8s.io/v1` discovery,
    /// initial CRD sync, or (continuous mode) the CRD watch handoff has not
    /// succeeded yet (R2 P1-4).
    crd_bootstrap: bool,
    /// Diagnostic of the last failed CRD phase attempt (initial CRD `LIST`,
    /// establishment timeout, ...) — R3 P1-5.
    crd_error: Option<String>,
    /// A live CRD reconciliation / teardown failed (R4 P1-4); cleared only
    /// after a CRD reconciliation AND the CRD watch handoff succeed.
    crd_reconcile: Option<String>,
}

impl Pending {
    fn count(&self) -> usize {
        self.failures.len()
            + self.missing.len()
            + self.watchers.len()
            + usize::from(self.crd_bootstrap)
            + usize::from(self.crd_reconcile.is_some())
    }

    fn is_empty(&self) -> bool {
        self.count() == 0
    }

    fn describe(&self) -> String {
        let mut parts = Vec::new();
        if self.crd_bootstrap {
            let mut msg = format!(
                "CRD phase not established ({CRD_GROUP_VERSION} discovery, initial CRD sync, or CRD watch handoff pending)"
            );
            if let Some(err) = self.crd_error.as_deref() {
                msg.push_str(": last error: ");
                msg.push_str(err);
            }
            parts.push(msg);
        }
        if let Some(err) = self.crd_reconcile.as_deref() {
            parts.push(format!("live CRD reconciliation failed: {err}"));
        }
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
///
/// Callers must NOT hold a concurrency permit (R2 P1-3): the watcher may be
/// waiting for one (its wait is cancellation-aware, so it exits promptly).
async fn stop_watcher(ctx: &MirrorContext, gr: &GroupResource) {
    if let Some(w) = ctx.watchers.take(gr) {
        w.shutdown.shutdown();
        drop(w.handle.await);
    }
}

// ---------------------------------------------------------------------------
// Single-writer owner repair routing (R2 P1-5 / P1-6)
// ---------------------------------------------------------------------------

/// Deduplicated queue of dependents awaiting an owner-triggered repair,
/// consumed ONLY by the collection's single writer.
#[derive(Default)]
struct RepairQueue {
    keys: Mutex<BTreeSet<ObjectKey>>,
    notify: tokio::sync::Notify,
}

impl RepairQueue {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeSet<ObjectKey>> {
        self.keys.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn push(&self, key: ObjectKey) {
        let _new = self.lock().insert(key);
        self.notify.notify_one();
    }

    fn extend(&self, keys: BTreeSet<ObjectKey>) {
        if keys.is_empty() {
            return;
        }
        self.lock().extend(keys);
        self.notify.notify_one();
    }

    fn take_all(&self) -> Vec<ObjectKey> {
        core::mem::take(&mut *self.lock()).into_iter().collect()
    }
}

struct RegisteredQueue {
    generation: u64,
    res: DiscoveredResource,
    queue: Arc<RepairQueue>,
}

/// A writer's registration with the [`RepairRouter`].
struct WriterRepairs {
    gr: GroupResource,
    generation: u64,
    queue: Arc<RepairQueue>,
}

#[derive(Default)]
struct RouterState {
    next_generation: u64,
    queues: BTreeMap<GroupResource, RegisteredQueue>,
    /// Repairs for collections with no registered writer (bootstrap,
    /// `--once`, a watcher being replaced): handed to the next writer that
    /// registers, or drained sequentially by `--once`.
    deferred: BTreeMap<GroupResource, (DiscoveredResource, BTreeSet<ObjectKey>)>,
}

/// Routes owner-triggered repairs to the single writer of each dependent
/// `(group, resource)` (R2 P1-6).
#[derive(Default)]
struct RepairRouter {
    inner: Mutex<RouterState>,
}

impl RepairRouter {
    fn lock(&self) -> std::sync::MutexGuard<'_, RouterState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Registers the single writer of `res`'s `(group, resource)`, handing
    /// it every repair deferred for that collection.
    fn register(&self, res: &DiscoveredResource) -> WriterRepairs {
        let gr = group_resource(res);
        let mut st = self.lock();
        st.next_generation = st.next_generation.wrapping_add(1);
        let generation = st.next_generation;
        let queue = Arc::new(RepairQueue::default());
        if let Some((_res, keys)) = st.deferred.remove(&gr) {
            queue.extend(keys);
        }
        if let Some(prev) = st.queues.remove(&gr) {
            queue.extend(prev.queue.take_all().into_iter().collect());
        }
        st.queues.insert(
            gr.clone(),
            RegisteredQueue {
                generation,
                res: res.clone(),
                queue: Arc::clone(&queue),
            },
        );
        WriterRepairs {
            gr,
            generation,
            queue,
        }
    }

    /// Deregisters a writer on exit; unprocessed repairs are deferred to its
    /// successor.
    fn deregister(&self, writer: &WriterRepairs) {
        let mut st = self.lock();
        let owned = st
            .queues
            .get(&writer.gr)
            .is_some_and(|q| q.generation == writer.generation);
        if !owned {
            return;
        }
        if let Some(reg) = st.queues.remove(&writer.gr) {
            let leftover: BTreeSet<ObjectKey> = reg.queue.take_all().into_iter().collect();
            if !leftover.is_empty() {
                st.deferred
                    .entry(writer.gr.clone())
                    .or_insert_with(|| (reg.res.clone(), BTreeSet::new()))
                    .1
                    .extend(leftover);
            }
        }
    }

    /// Routes one repair to the dependent collection's writer (or defers it).
    fn route(&self, res: DiscoveredResource, key: ObjectKey) {
        let gr = group_resource(&res);
        let mut st = self.lock();
        if let Some(reg) = st.queues.get(&gr) {
            reg.queue.push(key);
            return;
        }
        let _new = st
            .deferred
            .entry(gr)
            .or_insert_with(|| (res, BTreeSet::new()))
            .1
            .insert(key);
    }

    /// Drains every deferred repair.
    fn take_deferred(&self) -> Vec<(DiscoveredResource, ObjectKey)> {
        let deferred = core::mem::take(&mut self.lock().deferred);
        let mut out = Vec::new();
        for (_gr, (res, keys)) in deferred {
            for key in keys {
                out.push((res.clone(), key));
            }
        }
        out
    }

    /// Drops deferred repairs of a removed collection.
    fn forget(&self, gr: &GroupResource) {
        let _dropped = self.lock().deferred.remove(gr);
    }
}

/// Moves every repair queued by the owner tracker to its single writer.
fn route_owner_repairs(ctx: &MirrorContext) {
    for (res, key) in ctx.owners.take_repairs() {
        ctx.repairs.route(res, key);
    }
}

/// Upper bound on `--once` repair drain rounds before reporting
/// [`MirrorErrorKind::Incomplete`](crate::MirrorErrorKind::Incomplete).
const MAX_ONCE_REPAIR_ROUNDS: usize = 16;

/// `--once`: runs every pending owner-triggered repair sequentially (the
/// only writer left after the initial sync) until quiescent (R2 P1-5).
async fn drain_repairs_sequentially(ctx: &MirrorContext) -> Result<(), MirrorError> {
    for _round in 0..MAX_ONCE_REPAIR_ROUNDS {
        route_owner_repairs(ctx);
        let batch = ctx.repairs.take_deferred();
        if batch.is_empty() {
            return Ok(());
        }
        for (res, key) in batch {
            Box::pin(remirror_dependent(ctx, &res, &key)).await?;
        }
    }
    route_owner_repairs(ctx);
    let left = ctx.repairs.take_deferred().len();
    if left == 0 {
        return Ok(());
    }
    Err(MirrorError::incomplete(format!(
        "{left} owner-reference repairs did not quiesce after {MAX_ONCE_REPAIR_ROUNDS} rounds"
    )))
}

/// `group/version` serving CustomResourceDefinitions.
const CRD_GROUP_VERSION: &str = "apiextensions.k8s.io/v1";

/// `true` when CRDs are NOT excluded and `apiextensions.k8s.io/v1`
/// discovery failed (so the CRD phase cannot have run).
fn crd_discovery_failed(snap: &DiscoverySnapshot, filter: &DiscoveryFilter) -> bool {
    snap.crds.is_none()
        && !filter.is_excluded(&crd_gvr())
        && snap
            .failures
            .iter()
            .any(|f| f.group_version == CRD_GROUP_VERSION)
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
    /// when any non-excluded group/version failed discovery (including a
    /// CRD phase that could not run), any source GVR is not served by
    /// target, or owner-reference repairs did not quiesce. Every pending
    /// owner-triggered repair is drained sequentially before success.
    pub async fn sync_once(&self) -> Result<SyncSummary, MirrorError> {
        ensure_distinct_clusters(&self.source, &self.target).await?;
        let shutdown = ShutdownController::new();
        let ctx = self.build_context(shutdown.signal());
        let state = Box::pin(run_phased_bootstrap(&ctx, false)).await?;
        Box::pin(drain_repairs_sequentially(&ctx)).await?;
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
        let mut state = match Box::pin(run_phased_bootstrap(&ctx, true)).await {
            Ok(s) => s,
            Err(err) => {
                shutdown.shutdown();
                if let Some(srv) = status_server {
                    srv.join().await;
                }
                return Err(err);
            }
        };

        // CRD watch handoff (R2 P1-4): the CRD phase is established only once
        // the live CRD watch is open; until then `/readyz` stays `503`.
        let mut crd_stream = None;
        let mut crd_phase_established = !state.pending.crd_bootstrap;
        if let Some((crd_res, rv)) = state.crd_phase.as_ref() {
            match ctx
                .source
                .watch(&crd_res.gvr, rv, ctx.config.watch_timeout_seconds)
                .await
            {
                Ok(stream) => {
                    crd_stream = Some(stream);
                    crd_phase_established = true;
                }
                Err(_) => ctx.metrics.errors_total.inc(),
            }
        }
        state.pending.crd_bootstrap = !crd_phase_established;
        state.pending.publish(&ctx.metrics);

        let mut core_tasks = Vec::new();
        if let Some((ns_res, ns_rv)) = state.ns_phase {
            let task_ctx = ctx.clone();
            let signal = ctx.root_shutdown.clone();
            let repairs = ctx.repairs.register(&ns_res);
            core_tasks.push(tokio::spawn(async move {
                Box::pin(run_gvr_watch_loop(task_ctx, ns_res, ns_rv, signal, repairs)).await;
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
            crd_phase_established,
            initial_stream: crd_stream,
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
            repairs: Arc::new(RepairRouter::default()),
            ns_lock: Arc::new(tokio::sync::Mutex::new(())),
            terminating_crs: Arc::new(Mutex::new(BTreeSet::new())),
            crd_idents: Arc::new(CrdIdentities::default()),
            root_shutdown,
        }
    }
}

/// Waits for a concurrency permit, aborting on root shutdown (R2 P1-3).
async fn acquire_permit(ctx: &MirrorContext) -> Result<OwnedSemaphorePermit, MirrorError> {
    let mut root = ctx.root_shutdown.clone();
    tokio::select! {
        biased;
        () = root.cancelled() => Err(MirrorError::cancelled("shutdown while waiting for a concurrency permit")),
        res = Arc::clone(&ctx.permits).acquire_owned() => {
            res.map_err(|e| MirrorError::cancelled(format!("semaphore closed: {e}")))
        }
    }
}

/// Watcher permit wait: aborts on root OR the watcher's own shutdown, so a
/// controller stopping + joining this watcher can never deadlock on a
/// permit the watcher is queued for (R2 P1-3).
async fn acquire_watcher_permit(
    ctx: &MirrorContext,
    local: &mut ShutdownSignal,
) -> Result<OwnedSemaphorePermit, MirrorError> {
    let mut root = ctx.root_shutdown.clone();
    tokio::select! {
        biased;
        () = root.cancelled() => Err(MirrorError::cancelled("shutdown while waiting for a concurrency permit")),
        () = local.cancelled() => Err(MirrorError::cancelled("watcher stopped while waiting for a concurrency permit")),
        res = Arc::clone(&ctx.permits).acquire_owned() => {
            res.map_err(|e| MirrorError::cancelled(format!("semaphore closed: {e}")))
        }
    }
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
///
/// The CRD phase stays pending (R2 P1-4) when `apiextensions.k8s.io/v1`
/// discovery failed on the first pass (a later successful pass must NOT
/// silently skip CRDs) and, in `continuous` mode, until the caller hands the
/// CRD watch off.
async fn run_phased_bootstrap(
    ctx: &MirrorContext,
    continuous: bool,
) -> Result<BootstrapState, MirrorError> {
    let initial = discover_source(&ctx.source, &ctx.config.filter).await?;
    ctx.owners.set_kinds(initial.kind_index());

    // Phase 1: CustomResourceDefinitions. A failed initial CRD sync (LIST
    // error, establishment timeout, ...) is recorded as PENDING with its
    // diagnostic — never propagated before pending state exists (R3 P1-5):
    // continuous mode retries it, `--once` reports `Incomplete`.
    let mut crds = Vec::new();
    let mut crd_error = None;
    let crd_phase = if let Some(crd_res) = initial.crds.clone() {
        match Box::pin(reconcile_crds_full(ctx, &crd_res)).await {
            Ok((rv, live)) => {
                crds = live;
                Some((crd_res, rv))
            }
            Err(err) => {
                ctx.metrics.errors_total.inc();
                crd_error = Some(err.to_string());
                None
            }
        }
    } else {
        None
    };
    let crd_unsynced = crd_error.is_some() || crd_discovery_failed(&initial, &ctx.config.filter);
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
        crd_bootstrap: crd_unsynced || (continuous && crd_phase.is_some()),
        crd_error,
        ..Pending::default()
    };
    // R4 P1-3: while the CRD phase has not synced (initial CRD LIST or
    // `apiextensions.k8s.io/v1` discovery failed), which target CRDs are
    // terminating is UNKNOWN; every target-CRD-backed collection is deferred
    // (pending, retried once CRD reconciliation succeeds) so no `POST` is
    // ever issued into a terminating target CRD (`405`).
    //
    // R5 P1-3: a failed target CRD `LIST` leaves EVERY collection
    // unclassified; the failure is recorded pending (never propagated, so
    // continuous startup survives and `--once` reports `Incomplete`) and all
    // Phase 3 collections are deferred until classification + CRD
    // reconciliation succeed.
    let mut unclassified = false;
    let crd_backed = if crd_unsynced {
        match target_crd_group_resources(ctx).await {
            Ok(set) => Some(set),
            Err(err) => {
                ctx.metrics.errors_total.inc();
                unclassified = true;
                let note = format!(
                    "target CRD LIST failed (CR-backed collections unclassified, all deferred): {err}"
                );
                pending.crd_error = Some(match pending.crd_error.take() {
                    Some(prev) => format!("{prev}; {note}"),
                    None => note,
                });
                None
            }
        }
    } else {
        None
    };
    let mut to_sync = Vec::new();
    for res in refreshed.resources {
        if !target_gvrs.contains(&res.gvr) {
            pending.missing.insert(res.gvr);
            continue;
        }
        let gr = group_resource(&res);
        if unclassified || crd_backed.as_ref().is_some_and(|set| set.contains(&gr)) {
            pending.watchers.insert(gr, res);
        } else {
            to_sync.push(res);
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

/// `(group, resource)`s served by a target CRD (read-only target `LIST`).
async fn target_crd_group_resources(
    ctx: &MirrorContext,
) -> Result<BTreeSet<GroupResource>, MirrorError> {
    let listed = ctx
        .target
        .list_all_json(
            &crd_gvr(),
            ctx.config.list_page_limit,
            ctx.config.max_objects_per_gvr,
        )
        .await?;
    Ok(listed
        .items
        .iter()
        .filter_map(|crd| {
            resource_from_crd_json(crd)
                .map(|r| group_resource(&r))
                .or_else(|| {
                    extract_identity(crd, false)
                        .ok()
                        .and_then(|id| gr_from_crd_name(&id.name))
                })
        })
        .collect())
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

/// CRD relist: applies every source CRD (live AND terminating), waits for
/// each live CRD to become `Established=True` and discoverable on target,
/// stops + joins watchers of CRDs no longer present on source (including
/// deletions only seen by a `410` relist), and tears down target CRDs whose
/// source CRD is CONFIRMED gone (`404` recheck, uid-pinned).
///
/// * Every source CRD goes through [`mirror_crd`]: a stale target
///   incarnation is torn down (instances drained) BEFORE its replacement is
///   created (R3 P1-3), and a terminating source CRD is established and its
///   instances synced before the target termination `DELETE` (R3 P1-4).
/// * Concurrency permits are held only around list / replay steps and are
///   released BEFORE any watcher is stopped + joined (R2 P1-3).
///
/// * A listed source CRD that [`mirror_crd`] proves STALE (deleted or
///   recreated between the `LIST` and the provenance `GET`) invalidates the
///   whole pass: the CRD list is retried (bounded by
///   [`MAX_CRD_LIST_RETRIES`]) so a deleted CRD is never treated as present
///   (which would shield its target orphan from pruning); a list that keeps
///   churning fails as [`MirrorErrorKind::Incomplete`] (pending) — R5 P1-5.
///
/// Returns the list `resourceVersion` and the source CRDs present.
async fn reconcile_crds_full(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
) -> Result<(String, Vec<Value>), MirrorError> {
    for _attempt in 0..=MAX_CRD_LIST_RETRIES {
        if let Some(done) = Box::pin(reconcile_crds_pass(ctx, crd_res)).await? {
            return Ok(done);
        }
    }
    Err(MirrorError::incomplete(format!(
        "source CRD list kept changing (stale entries) across {} passes; CRD reconciliation pending",
        MAX_CRD_LIST_RETRIES + 1
    )))
}

/// Relists of a CRD pass invalidated by a stale entry (R5 P1-5).
const MAX_CRD_LIST_RETRIES: usize = 2;

/// One CRD list pass of [`reconcile_crds_full`]; `Ok(None)` when a listed
/// source CRD proved stale (the caller relists).
async fn reconcile_crds_pass(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
) -> Result<Option<(String, Vec<Value>)>, MirrorError> {
    ctx.metrics.relists_total.inc();
    let src_listed = {
        let _permit = acquire_permit(ctx).await?;
        ctx.source
            .list_all_json(
                &crd_res.gvr,
                ctx.config.list_page_limit,
                ctx.config.max_objects_per_gvr,
            )
            .await?
    };
    let present = src_listed.items;
    for crd in &present {
        if Box::pin(mirror_crd(ctx, crd_res, crd)).await? == CrdMirrored::Stale {
            // R5 P1-5: the snapshot no longer reflects the source.
            return Ok(None);
        }
    }
    for crd in &present {
        let id = extract_identity(crd, false)?;
        if id.is_deleting {
            continue;
        }
        let expected = resource_from_crd_json(crd);
        ctx.target
            .wait_crd_established(
                &id.name,
                expected.as_ref(),
                ctx.config.crd_established_timeout,
            )
            .await?;
    }
    let rv = src_listed.resource_version;

    // No permit held: stop + join watchers of CRDs gone from source.
    let present_grs = custom_group_resources(&present);
    for gr in ctx.watchers.custom_keys() {
        if !present_grs.contains(&gr) {
            stop_watcher(ctx, &gr).await;
        }
    }

    // Tear down target CRDs whose source CRD is confirmed removed.
    let present_names = crd_name_set(&present);
    let tgt_listed = ctx
        .target
        .list_all_json(
            &crd_res.gvr,
            ctx.config.list_page_limit,
            ctx.config.max_objects_per_gvr,
        )
        .await?;
    let mut tgt_names = BTreeSet::new();
    for tgt_crd in &tgt_listed.items {
        let id = extract_identity(tgt_crd, false)?;
        tgt_names.insert(id.name.clone());
        if present_names.contains(&id.name) {
            continue;
        }
        // R11 P1-2: if a retained incarnation A under this name is already
        // gone (target now holds a different incarnation B), evict A FIRST
        // (stop+join watcher, evict CRD & CR mappings, route dependent
        // repairs, clear retained identity) before pruning B — never let
        // `tgt_names` containing B skip A's eviction.
        if let Some(retained) = ctx.crd_idents.get(&id.name) {
            if object_uid(tgt_crd) != retained.target_uid {
                evict_vanished_retained_crd(ctx, crd_res, &id.name, &retained).await;
            }
        }
        let src_ref = id.object_ref(crd_res.gvr.clone());
        if ctx.source.get_json_optional(&src_ref).await?.is_some() {
            // R10 P1-1: source LIST missed a live/terminating CRD under this
            // name while target holds an un-reconciled incarnation (e.g.
            // predecessor A): restart the bounded relist pass so the current
            // source CRD is mirrored first rather than writing its instances
            // under A.
            return Ok(None);
        }
        match Box::pin(teardown_target_crd(
            ctx,
            crd_res,
            &id.name,
            CrdPin::observed(tgt_crd),
        ))
        .await?
        {
            TornDown::Deleted => ctx.metrics.orphan_prunes_total.inc(),
            TornDown::NotDeleted => {}
            // R6 P1-4: a different incarnation now holds the name; restart
            // validation from a fresh CRD list pass. R9 P1-2: so does a
            // replacement SOURCE CRD observed after the target vanished.
            TornDown::Replaced | TornDown::SourcePresent(_) => return Ok(None),
        }
    }

    // R10 P1-3: any retained CRD incarnation absent from BOTH source and
    // target lists was finalized on both clusters (e.g. across a `410 Gone`
    // relist): evict its watcher, CRD + collection mappings, and route
    // dependent repairs. Restart the relist pass if its source recheck
    // observes a replacement.
    for name in ctx.crd_idents.names() {
        if present_names.contains(&name) || tgt_names.contains(&name) {
            continue;
        }
        if Box::pin(forget_vanished_crd(ctx, crd_res, &name))
            .await?
            .is_some()
        {
            return Ok(None);
        }
    }

    Ok(Some((rv, present)))
}

/// Mirrors one source CRD (the control loop / bootstrap is the CRDs' single
/// writer):
/// 1. a target CRD that is a stale incarnation (annotated with a DIFFERENT
///    source uid, or terminating while the source CRD is live) is routed
///    through the pinned [`teardown_target_crd`] — instances drained, the
///    server cleanup finalizer preserved — BEFORE the replacement is created
///    (R3 P1-3); so is a legacy (unannotated) target CRD whose update is
///    rejected with an immutable-field `422` (R4 P1-2, via
///    [`MirrorErrorKind::ReplacementRequired`] and its exact target uid);
/// 2. before adopting, replacing, or tearing down a target CRD whose
///    provenance is not proven (foreign, terminating, or unannotated and
///    unmapped), a fresh source `GET` must show that `crd`'s uid is STILL
///    the current source incarnation; a stale event is skipped untouched
///    (R4 P1-1) and `Ok(false)` is returned;
/// 3. the CRD is applied WITHOUT replaying its termination;
/// 4. a terminating source CRD whose target CRD is still active is
///    established, its extant instances are mirrored (this task being the
///    collection's only writer meanwhile), and only THEN is the
///    finalizer-retaining target `DELETE` issued (R3 P1-4).
///
/// Every target write is pinned to the target CRD uid the provenance check
/// verified ([`ApplyPin`]); a different uid, a vanished CRD, a `409
/// AlreadyExists`, or a [`MirrorErrorKind::ReplacementRequired`] naming an
/// UNVERIFIED uid restarts the provenance validation from the top (fresh
/// source `GET` + target `GET`), bounded by [`MAX_CRD_PROVENANCE_ATTEMPTS`]
/// — an unverified incarnation is never drained (R5 P1-1).
///
/// Live CRDs are NOT waited on here; callers wait for establishment.
async fn mirror_crd(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    crd: &Value,
) -> Result<CrdMirrored, MirrorError> {
    let id = extract_identity(crd, false)?;
    let src_uid = object_uid(crd);
    let crd_ref = id.object_ref(crd_res.gvr.clone());
    let Some(applied) = Box::pin(apply_crd_with_provenance(
        ctx, crd_res, crd, &id, src_uid, &crd_ref,
    ))
    .await?
    else {
        return Ok(CrdMirrored::Stale);
    };
    let mirrored = if matches!(
        applied.outcome,
        ApplyOutcome::Created | ApplyOutcome::Replaced
    ) {
        CrdMirrored::Created
    } else {
        CrdMirrored::Kept
    };
    let derived = resource_from_crd_json(crd);
    let gr = derived.as_ref().map(group_resource);
    // R9 P1-3: retain the mirrored incarnation's identity by name.
    ctx.crd_idents.record(
        &id.name,
        CrdIdentity {
            target_uid: applied.target_uid().to_owned(),
            source_uid: src_uid.to_owned(),
            cr: derived.clone(),
        },
    );
    if applied.target_deleting() {
        if let Some(gr) = gr.as_ref() {
            ctx.set_cr_terminating(gr, true);
        }
        return Ok(mirrored);
    }
    if let Some(gr) = gr.as_ref() {
        ctx.set_cr_terminating(gr, false);
    }
    if !id.is_deleting || applied.target_uid().is_empty() {
        return Ok(mirrored);
    }

    // R3 P1-4: source terminating, target still active.
    Box::pin(finish_terminating_source_crd(
        ctx,
        &id.name,
        &crd_ref,
        applied.target_uid(),
        derived,
        gr.as_ref(),
    ))
    .await?;
    Ok(mirrored)
}

/// Runs the bounded provenance-validation loop for [`mirror_crd`]; returns
/// `Ok(None)` when `crd` is proven stale.
async fn apply_crd_with_provenance(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    crd: &Value,
    id: &crate::normalize::ObjectIdentity,
    src_uid: &str,
    crd_ref: &ObjectRef,
) -> Result<Option<Applied>, MirrorError> {
    for attempt in 0..MAX_CRD_PROVENANCE_ATTEMPTS {
        // R5 P1-1: a restart re-verifies the source incarnation first.
        if attempt > 0 && !source_crd_is_current(ctx, crd_ref, src_uid).await? {
            return Ok(None);
        }
        // The provenance-verified target uid and its source uid annotation.
        let mut expected: Option<(String, Option<String>)> = None;
        let existing = ctx.target.get_json_optional(crd_ref).await?;
        let retained = ctx.crd_idents.get(&id.name);
        if let Some(retained) = retained.as_ref() {
            let still_present = existing
                .as_ref()
                .is_some_and(|cur| object_uid(cur) == retained.target_uid);
            if !still_present {
                // R10 P1-2: the retained target CRD incarnation is proven gone
                // (404 or different target UID): stop + join its watcher,
                // evict its CRD & CR collection mappings, and route dependent
                // repairs BEFORE creating/recording the replacement.
                evict_vanished_retained_crd(ctx, crd_res, &id.name, retained).await;
                // R11 P1-3: restart the bounded provenance loop so the next
                // iteration re-verifies the source CRD UID via GET and
                // re-reads target after awaiting the watcher join.
                continue;
            }
        }
        if let Some(existing) = existing {
            let annotated = source_uid_annotation(&existing);
            // R11 P1-4: even if target CRD A lost its `source-uid` annotation,
            // matching our retained `target_uid` with a DIFFERENT retained
            // `source_uid` proves `existing` is foreign -> recheck source and
            // run pinned teardown instead of adopting/updating A in place.
            let retained_src = retained.as_ref().and_then(|r| {
                (!r.source_uid.is_empty() && object_uid(&existing) == r.target_uid)
                    .then_some(r.source_uid.as_str())
            });
            let foreign = !src_uid.is_empty()
                && (annotated.is_some_and(|have| have != src_uid)
                    || retained_src.is_some_and(|have| have != src_uid));
            let dead = object_is_deleting(&existing) && !id.is_deleting;
            let unproven = annotated.is_none() && !mapped_to_target(ctx, src_uid, &existing);
            if (foreign || dead || unproven)
                && !source_crd_is_current(ctx, crd_ref, src_uid).await?
            {
                return Ok(None);
            }
            if foreign || dead {
                let stale = CrdPin::TargetUid {
                    target_uid: object_uid(&existing),
                    source_uid: annotated.or(retained_src),
                };
                let torn = Box::pin(replace_stale_target_crd(
                    ctx, crd_res, &id.name, crd_ref, stale,
                ))
                .await?;
                match torn {
                    TornDown::SourcePresent(ref src)
                        if !src_uid.is_empty() && object_uid(src) != src_uid =>
                    {
                        // R9 P1-2: the fresh source read observed a newer
                        // source incarnation than `crd`.
                        return Ok(None);
                    }
                    // The stale incarnation was already missing and the
                    // source `GET` issued AFTER its watcher join still
                    // returned `crd`. Only `replace_stale_target_crd`'s
                    // target `GET` (the stale uid no longer holds the name)
                    // was awaited since, and the create below is pinned
                    // `ApplyPin::Absent`, so it cannot overwrite a target
                    // CRD that appeared meanwhile.
                    TornDown::SourcePresent(_) => {}
                    // R6 P1-4 (`Replaced`) and R12 P1-1 (`Deleted` /
                    // `NotDeleted`): the teardown awaited the watcher join
                    // and the instance drain, so `crd` may have been deleted
                    // or replaced on source meanwhile. Restart the bounded
                    // loop: the next iteration re-verifies the source uid
                    // via `GET` and re-reads target BEFORE creating — the
                    // pre-teardown `crd` is never applied unchecked.
                    TornDown::Replaced | TornDown::Deleted | TornDown::NotDeleted => continue,
                }
            } else {
                expected = Some((
                    object_uid(&existing).to_owned(),
                    annotated.map(str::to_owned),
                ));
            }
        }
        let pin = match expected.as_ref().map(|(uid, _)| uid.as_str()) {
            None => ApplyPin::Absent,
            Some(uid) if !uid.is_empty() => ApplyPin::TargetUid(uid),
            // No uid to pin to (never served by a real API server).
            Some(_) => ApplyPin::Unpinned {
                prefer_update: true,
            },
        };
        match Box::pin(apply_crd(ctx, crd_res, crd, pin)).await {
            Ok(done) => return Ok(Some(done)),
            Err(err) if err.kind() == MirrorErrorKind::TargetChanged => {}
            Err(err) if err.kind() == MirrorErrorKind::ReplacementRequired => {
                let Some(stale_uid) = err.replacement_target_uid().map(str::to_owned) else {
                    return Err(err);
                };
                // Only the provenance-VERIFIED incarnation may be drained; any
                // other uid restarts validation untouched.
                if let Some((uid, src)) = expected.as_ref().filter(|(uid, _)| *uid == stale_uid) {
                    let stale = CrdPin::TargetUid {
                        target_uid: uid,
                        source_uid: src.as_deref(),
                    };
                    // `Replaced` (R6 P1-4) also restarts validation below.
                    let _torn = Box::pin(replace_stale_target_crd(
                        ctx, crd_res, &id.name, crd_ref, stale,
                    ))
                    .await?;
                }
            }
            Err(err) => return Err(err),
        }
    }
    Err(MirrorError::codec(format!(
        "target CRD {:?} kept changing during {MAX_CRD_PROVENANCE_ATTEMPTS} provenance validations; apply pending",
        id.name
    )))
}

/// R10 P1-2: a retained target CRD incarnation is proven gone from target
/// (target 404 or different target UID): stop + join its collection watcher,
/// evict its CRD & CR collection mappings from `OwnerTracker`, and route
/// dependent repairs BEFORE creating/recording a replacement CRD.
async fn evict_vanished_retained_crd(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    name: &str,
    retained: &CrdIdentity,
) {
    let gr = retained
        .cr
        .as_ref()
        .map(group_resource)
        .or_else(|| gr_from_crd_name(name));
    if let Some(gr) = gr.as_ref() {
        stop_watcher(ctx, gr).await;
        ctx.set_cr_terminating(gr, false);
    }
    if let Some(cr) = retained.cr.as_ref() {
        ctx.owners.remove_kind(cr);
    }
    ctx.owners.forget_mapping(&retained.source_uid);
    forget_removed_crd(
        ctx,
        crd_res,
        name,
        &retained.target_uid,
        Some(retained.source_uid.as_str()),
        gr.as_ref(),
    );
}

/// Completes mirroring a terminating source CRD whose target incarnation is
/// still active: establishes the target CRD, syncs extant CR instances while
/// this task is the collection's sole writer, then marks the target CRD
/// terminating (R3 P1-4).
async fn finish_terminating_source_crd(
    ctx: &MirrorContext,
    name: &str,
    crd_ref: &ObjectRef,
    target_uid: &str,
    derived: Option<DiscoveredResource>,
    gr: Option<&GroupResource>,
) -> Result<(), MirrorError> {
    ctx.target
        .wait_crd_established(name, derived.as_ref(), ctx.config.crd_established_timeout)
        .await?;
    if let Some(cr_res) = derived.filter(|r| !ctx.config.filter.is_excluded(&r.gvr)) {
        // This task becomes the collection's only writer while syncing; the
        // control loop re-ensures the watcher afterwards.
        stop_watcher(ctx, &group_resource(&cr_res)).await;
        ctx.owners.add_kind(&cr_res);
        let _permit = acquire_permit(ctx).await?;
        let _rv = Box::pin(reconcile_gvr_full(ctx, &cr_res)).await?;
    }
    ctx.target.mark_terminating(crd_ref, target_uid).await?;
    if let Some(gr) = gr {
        ctx.set_cr_terminating(gr, true);
    }
    Ok(())
}

/// Outcome of [`mirror_crd`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum CrdMirrored {
    /// The source CRD is no longer the current source incarnation; nothing
    /// was written (R4 P1-1).
    Stale,
    /// Applied onto the existing, provenance-verified target incarnation.
    Kept,
    /// A NEW target incarnation was created (possibly after tearing down a
    /// stale one).
    Created,
}

/// Bounded provenance restarts of [`mirror_crd`] (R5 P1-1): four validations
/// plus the two restarts that are pure progress — evicting a vanished
/// retained incarnation (R11 P1-3) and re-verifying the source after a
/// completed teardown (R12 P1-1) — so a normal `evict -> teardown -> apply`
/// replacement never exhausts the budget.
const MAX_CRD_PROVENANCE_ATTEMPTS: usize = 6;

/// Applies a CRD (no termination replay) under a concurrency permit,
/// pinned to the provenance-verified target incarnation (R5 P1-1).
async fn apply_crd(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    crd: &Value,
    pin: ApplyPin<'_>,
) -> Result<Applied, MirrorError> {
    let _permit = acquire_permit(ctx).await?;
    Box::pin(mirror_object_with(ctx, crd_res, crd, pin, false)).await
}

/// Tears down the stale target CRD incarnation `stale` (pinned; R3 P1-3,
/// R4 P1-2); errors when it is still present afterwards. Returns
/// [`TornDown::Replaced`] when a different incarnation replaced it during
/// the drain (the caller restarts provenance validation, R6 P1-4).
async fn replace_stale_target_crd(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    name: &str,
    crd_ref: &ObjectRef,
    stale: CrdPin<'_>,
) -> Result<TornDown, MirrorError> {
    let torn = Box::pin(teardown_target_crd(ctx, crd_res, name, stale)).await?;
    if matches!(torn, TornDown::Replaced) {
        return Ok(torn);
    }
    let stale_uid = match stale {
        CrdPin::TargetUid { target_uid, .. } => target_uid,
        CrdPin::SourceUid(_) => return Ok(torn),
    };
    let lingering = ctx
        .target
        .get_json_optional(crd_ref)
        .await?
        .is_some_and(|c| object_uid(&c) == stale_uid);
    if lingering {
        return Err(MirrorError::codec(format!(
            "stale target CRD incarnation {name:?} (uid {stale_uid:?}) still present; replacement pending"
        )));
    }
    Ok(torn)
}

/// `true` when the owner tracker recorded `src_uid -> uid(target)` (R4 P1-1).
fn mapped_to_target(ctx: &MirrorContext, src_uid: &str, target: &Value) -> bool {
    let tgt_uid = object_uid(target);
    !src_uid.is_empty()
        && !tgt_uid.is_empty()
        && ctx.owners.target_uid_of(src_uid).as_deref() == Some(tgt_uid)
}

/// Fresh read-only source `GET`: is `src_uid` still the CURRENT source
/// incarnation named by `crd_ref`? (`""` cannot be checked: `true`.)
async fn source_crd_is_current(
    ctx: &MirrorContext,
    crd_ref: &ObjectRef,
    src_uid: &str,
) -> Result<bool, MirrorError> {
    if src_uid.is_empty() {
        return Ok(true);
    }
    Ok(ctx
        .source
        .get_json_optional(crd_ref)
        .await?
        .is_some_and(|cur| object_uid(&cur) == src_uid))
}

fn object_is_deleting(obj: &Value) -> bool {
    obj.get("metadata")
        .and_then(|m| m.get("deletionTimestamp"))
        .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
}

/// Which target CRD incarnation a teardown may touch (R3 P1-1).
#[derive(Copy, Clone, Debug)]
enum CrdPin<'a> {
    /// The target CRD mirrored from this source uid: annotated with exactly
    /// this uid, or — for a legacy target CRD WITHOUT the annotation — only
    /// with a recorded `source uid -> target uid` mapping or a fresh source
    /// `GET` returning `404` (R4 P1-1).
    SourceUid(&'a str),
    /// Exactly the target CRD with this `metadata.uid`; `source_uid` is
    /// that observed target CRD's
    /// [`SOURCE_UID_ANNOTATION`](crate::normalize::SOURCE_UID_ANNOTATION),
    /// carried so a `Missing` eviction bumps its lookup epoch even when
    /// nothing is cached (R6 P1-2).
    TargetUid {
        target_uid: &'a str,
        source_uid: Option<&'a str>,
    },
}

impl<'a> CrdPin<'a> {
    /// Pin to exactly the observed target CRD `crd` (R6 P1-2).
    fn observed(crd: &'a Value) -> Self {
        CrdPin::TargetUid {
            target_uid: object_uid(crd),
            source_uid: source_uid_annotation(crd),
        }
    }
}

/// Current state of a pinned target CRD.
enum PinState {
    /// The pinned incarnation (exact target uid known).
    Pinned(Value),
    /// No target CRD of that name exists.
    Missing,
    /// A different incarnation holds the name.
    Foreign,
}

async fn resolve_crd_pin(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    name: &str,
    pin: CrdPin<'_>,
) -> Result<PinState, MirrorError> {
    let crd_ref = ObjectRef::cluster(crd_res.gvr.clone(), name);
    let Some(crd) = ctx.target.get_json_optional(&crd_ref).await? else {
        return Ok(PinState::Missing);
    };
    let matches = match pin {
        CrdPin::TargetUid { target_uid, .. } => {
            !target_uid.is_empty() && object_uid(&crd) == target_uid
        }
        CrdPin::SourceUid(src) => match source_uid_annotation(&crd) {
            Some(have) => src.is_empty() || have == src,
            // R4 P1-1: an unannotated target CRD is never assumed to be the
            // deleted source incarnation: it needs a recorded mapping, or a
            // fresh source GET proving no source CRD of that name exists
            // (a live replacement aborts the teardown untouched).
            None => {
                mapped_to_target(ctx, src, &crd)
                    || ctx.source.get_json_optional(&crd_ref).await?.is_none()
            }
        },
    };
    Ok(if matches {
        PinState::Pinned(crd)
    } else {
        PinState::Foreign
    })
}

/// `(group, resource)` named by a CRD `metadata.name` (`<plural>.<group>`).
fn gr_from_crd_name(name: &str) -> Option<GroupResource> {
    let (plural, group) = name.split_once('.')?;
    (!plural.is_empty() && !group.is_empty()).then(|| (group.to_owned(), plural.to_owned()))
}

/// Outcome of [`teardown_target_crd`].
#[derive(Clone, Debug, Eq, PartialEq)]
enum TornDown {
    /// The pinned target CRD was deleted by this teardown.
    Deleted,
    /// This teardown deleted no CRD (missing, foreign, or gone meanwhile).
    NotDeleted,
    /// The pinned incarnation was REPLACED by a different target CRD —
    /// before the first pin check of a target-uid pin (R8 P1-3), during the
    /// instance drain (R6 P1-4), or after the final empty instance page
    /// (R8 P1-3): its collection watcher was stopped + joined, the old
    /// incarnation's CRD and collection mappings were evicted (owner
    /// repairs routed) and the replacement was left untouched; callers
    /// restart provenance validation / relist CRDs.
    Replaced,
    /// The pinned target CRD was already MISSING and a same-name SOURCE CRD
    /// (a replacement incarnation) was observed: nothing was deleted, and
    /// the observed source `Value` is propagated back so callers reconcile
    /// it instead of treating the name as removed (R9 P1-2).
    SourcePresent(Box<Value>),
}

/// Forced teardown of a target CRD after CONFIRMED source removal
/// (`DELETED` watch event, relist `404`, or a same-name source CRD
/// recreated with a new uid):
/// 1. resolve `pin` to ONE exact target CRD incarnation; if the target CRD
///    is missing or belongs to another source incarnation, abort BEFORE
///    touching any instance (R3 P1-1); a target-uid pin whose incarnation
///    was already replaced stops + joins the collection watcher, evicts the
///    old incarnation and returns [`TornDown::Replaced`] (R8 P1-3), while a
///    foreign source-uid pin (stale `DELETED` event) is a no-op;
/// 2. stop + join the CR watcher of the collection derived from the PINNED
///    target CRD (no permit held, R2 P1-3; R3 P1-2);
/// 3. under a permit, delete every target CR instance, rechecking the pin
///    after every `LIST` page, until a successful, complete, EMPTY `LIST`
///    (R3 P1-1/P1-2);
/// 4. only then `DELETE` the pinned CRD, preserving the server-owned cleanup
///    finalizer (R3 P1-3).
///
/// A pinned incarnation that is already MISSING has its collection watcher
/// stopped AND joined before any owner-cache eviction (R6 P1-3); one
/// REPLACED by a different incarnation during the drain is evicted without
/// touching the replacement ([`TornDown::Replaced`], R6 P1-4).
///
/// R12 P1-2: when the pinned incarnation is NOT the retained
/// [`CrdIdentity`] of `name`, that retained incarnation is evicted
/// ([`evict_vanished_retained_crd`]) before step 2, on every caller's path;
/// R13 P1-1 evicts its identity and uid mappings when the pinned incarnation
/// is already MISSING ([`forget_missing_crd`]).
///
/// Any error leaves the CRD in place so teardown is retried.
async fn teardown_target_crd(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    name: &str,
    pin: CrdPin<'_>,
) -> Result<TornDown, MirrorError> {
    let crd = match resolve_crd_pin(ctx, crd_res, name, pin).await? {
        PinState::Pinned(crd) => crd,
        PinState::Foreign => {
            return Ok(match pin {
                // A stale `DELETED` event never touches another incarnation.
                CrdPin::SourceUid(_) => TornDown::NotDeleted,
                // R8 P1-3: the pinned target incarnation was REPLACED before
                // the first pin check: it is proven gone.
                CrdPin::TargetUid {
                    target_uid,
                    source_uid,
                } => {
                    let gr = gr_from_crd_name(name);
                    evict_replaced_crd(ctx, crd_res, name, target_uid, source_uid, gr.as_ref())
                        .await;
                    TornDown::Replaced
                }
            });
        }
        PinState::Missing => {
            // R9 P1-2: propagate a replacement source CRD observed by the
            // eviction instead of discarding it and reporting "removed".
            return Ok(
                match Box::pin(forget_missing_crd(ctx, crd_res, name, pin)).await? {
                    Some(src) => TornDown::SourcePresent(Box::new(src)),
                    None => TornDown::NotDeleted,
                },
            );
        }
    };
    // R12 P1-2: EVERY deletion path (relist, `--once` repair, live
    // `DELETED`) lands here before pruning. A retained incarnation A whose
    // target uid is not the pinned one is proven gone (e.g. A vanished from
    // both clusters and an unannotated B took its name): evict A FIRST —
    // stop + join its watcher, evict its CRD & collection mappings, route
    // dependent repairs, clear its retained identity — because pruning B
    // only forgets B's uid.
    if let Some(retained) = ctx.crd_idents.get(name) {
        if retained.target_uid != object_uid(&crd) {
            evict_vanished_retained_crd(ctx, crd_res, name, &retained).await;
        }
    }
    let pinned_uid = object_uid(&crd).to_owned();
    let pinned_src = source_uid_annotation(&crd).or(match pin {
        CrdPin::TargetUid { source_uid, .. } => source_uid,
        CrdPin::SourceUid(s) => (!s.is_empty()).then_some(s),
    });
    let cr_res = resource_from_crd_json(&crd);
    let gr = cr_res
        .as_ref()
        .map(group_resource)
        .or_else(|| gr_from_crd_name(name));
    if let Some(gr) = gr.as_ref() {
        stop_watcher(ctx, gr).await;
        ctx.repairs.forget(gr);
    }
    if let Some(cr_res) = cr_res.as_ref() {
        ctx.owners.remove_kind(cr_res);
    }
    let _permit = acquire_permit(ctx).await?;
    let Some(cr_res) = cr_res else {
        return Err(MirrorError::codec(format!(
            "pinned target CRD {name:?} serves no derivable version; instance cleanup cannot be confirmed (teardown pending)"
        )));
    };
    let pin = TeardownPin {
        crd_res,
        name,
        pinned_uid: &pinned_uid,
    };
    match Box::pin(delete_all_target_instances(ctx, &cr_res, &pin)).await? {
        Drained::Empty => {}
        Drained::CrdGone => {
            if let Some(gr) = gr.as_ref() {
                ctx.set_cr_terminating(gr, false);
            }
            forget_removed_crd(ctx, crd_res, name, &pinned_uid, pinned_src, gr.as_ref());
            return Ok(TornDown::NotDeleted);
        }
        Drained::Replaced => {
            // R6 P1-4: the watcher is stopped and the pinned incarnation is
            // proven gone (a different uid holds the name): evict its CRD
            // and collection mappings; the replacement is never touched.
            evict_replaced_crd(ctx, crd_res, name, &pinned_uid, pinned_src, gr.as_ref()).await;
            return Ok(TornDown::Replaced);
        }
    }
    let deleted = ctx
        .target
        .delete_confirmed(
            crd_res,
            None,
            name,
            DeletePin::TargetUid(&pinned_uid),
            &ctx.metrics,
        )
        .await?;
    if deleted {
        if let Some(gr) = gr.as_ref() {
            ctx.set_cr_terminating(gr, false);
        }
        forget_removed_crd(ctx, crd_res, name, &pinned_uid, pinned_src, gr.as_ref());
        return Ok(TornDown::Deleted);
    }
    let crd_ref = ObjectRef::cluster(crd_res.gvr.clone(), name);
    Ok(match ctx.target.get_json_optional(&crd_ref).await? {
        // R9 P1-1: the uid-pinned `DELETE` was not confirmed (e.g. a `409`)
        // while the PINNED incarnation still holds the name: a retryable
        // error — never `NotDeleted` — so no caller advances past it.
        Some(cur) if object_uid(&cur) == pinned_uid => {
            return Err(MirrorError::codec(format!(
                "pinned target CRD {name:?} (uid {pinned_uid:?}) still present after an unconfirmed uid-pinned DELETE; teardown pending (retried)"
            )));
        }
        // R8 P1-3: after the final empty instance page, a DIFFERENT
        // incarnation replaced the pinned one (the uid-pinned `DELETE`
        // observed it): never collapsed into `NotDeleted`.
        Some(_) => {
            evict_replaced_crd(ctx, crd_res, name, &pinned_uid, pinned_src, gr.as_ref()).await;
            TornDown::Replaced
        }
        None => {
            if let Some(gr) = gr.as_ref() {
                ctx.set_cr_terminating(gr, false);
            }
            forget_removed_crd(ctx, crd_res, name, &pinned_uid, pinned_src, gr.as_ref());
            TornDown::NotDeleted
        }
    })
}

/// R8 P1-3: the pinned target CRD incarnation `target_uid` was REPLACED by
/// a different incarnation: its collection watcher is stopped AND joined
/// (if still running) before its CRD + collection mappings are evicted;
/// the replacement itself is never touched (callers relist / restart
/// provenance validation on [`TornDown::Replaced`]).
async fn evict_replaced_crd(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    name: &str,
    target_uid: &str,
    source_uid: Option<&str>,
    gr: Option<&GroupResource>,
) {
    if let Some(gr) = gr {
        stop_watcher(ctx, gr).await;
        ctx.set_cr_terminating(gr, false);
    }
    forget_removed_crd(ctx, crd_res, name, target_uid, source_uid, gr);
}

/// Teardown of a pinned incarnation already MISSING from target: it is
/// confirmed gone, so its owner mapping is dead (R4 P1-6) and no instance
/// of its collection exists either (R5 P1-7).
///
/// R6 P1-3: the collection's watcher is stopped AND joined FIRST, before
/// any eviction or repair routing, so no in-flight instance write can
/// `record_mapping_in` after the eviction. A same-name source CRD
/// (replacement) gets its watcher restarted cleanly by the reconciliation
/// that follows; only without one are its deferred repairs dropped.
///
/// R13 P1-1: a retained [`CrdIdentity`] of `name` that is NOT the pinned
/// incarnation is equally proven gone by the target `404`: its identity and
/// uid mappings are evicted too, before the source `GET` below (R14 P1: its
/// kind is only removed by the plural-scoped source-absent cleanup).
///
/// Returns `Some(crd)` when that fresh source `GET` observed a live
/// same-name source CRD (a replacement), which callers reconcile instead of
/// treating the name as removed (R9 P1-2).
async fn forget_missing_crd(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    name: &str,
    pin: CrdPin<'_>,
) -> Result<Option<Value>, MirrorError> {
    let gr = gr_from_crd_name(name);
    if let Some(gr) = gr.as_ref() {
        stop_watcher(ctx, gr).await;
    }
    match pin {
        CrdPin::SourceUid(src) => {
            ctx.crd_idents.forget_by_source(name, src);
            ctx.owners.forget_mapping(src);
        }
        // R6 P1-2: the observed source uid is bumped even when nothing is
        // cached, so a concurrent first-time lookup cannot publish the dead
        // target uid into an empty cache.
        CrdPin::TargetUid {
            target_uid,
            source_uid,
        } => {
            ctx.crd_idents.forget(name, target_uid);
            ctx.owners.forget_target_uid(target_uid, source_uid);
        }
    }
    // R13 P1-1: the target `404` proves EVERY incarnation of `name` gone,
    // not only the pinned one. A retained identity that survived the
    // pin-scoped forget above is a DIFFERENT incarnation (e.g. `--once`
    // pinned an unannotated B that finalized before the pin resolved, while
    // A is still retained): evict it as well, so no dependent keeps — and no
    // later repair rewrites — its dead target uid. Its watcher was already
    // stopped + joined above.
    //
    // R14 P1: only its identity and uid mappings are evicted here. Its KIND
    // is not removed by `(group, kind)` (`OwnerTracker::remove_kind`): another
    // live CRD may serve the same kind under a different plural by now. Kind,
    // deferred-repair and terminating-flag cleanup stay with the source-absent
    // branch below, which is scoped to this collection's plural.
    if let Some(retained) = ctx.crd_idents.get(name) {
        ctx.crd_idents.forget(name, &retained.target_uid);
        ctx.owners.forget_mapping(&retained.source_uid);
        ctx.owners
            .forget_target_uid(&retained.target_uid, Some(retained.source_uid.as_str()));
    }
    // R15/R16 P2: on EVERY missing-target path (a pin that matched the
    // retained identity cleared it above, so this cannot live inside the
    // retained block) the gone CRD stops being a dependent of its own
    // owners; a same-name source replacement records its owners afresh
    // when it is applied.
    ctx.owners
        .forget_dependent(&crd_res.gvr, &ObjectKey::cluster(name));
    if let Some(gr) = gr.as_ref() {
        ctx.owners.forget_collection(gr);
    }
    route_owner_repairs(ctx);
    let src_ref = ObjectRef::cluster(crd_res.gvr.clone(), name);
    if let Some(src) = ctx.source.get_json_optional(&src_ref).await? {
        return Ok(Some(src));
    }
    if let Some(gr) = gr.as_ref() {
        ctx.owners.remove_collection_kind(gr);
        ctx.repairs.forget(gr);
        ctx.set_cr_terminating(gr, false);
    }
    Ok(None)
}

/// R9 P1-3: BOTH the source CRD and its target CRD were already finalized
/// before a `--once` repair observed them, so no teardown can resolve a
/// pin. The last mirrored incarnation of `name` ([`CrdIdentity`]) is still
/// evicted: its collection watcher is stopped AND joined first, then its
/// CRD mapping, every cached instance mapping of its collection and its
/// dependent registrations are evicted, and every resulting dependent
/// repair is routed — so no later dependent repair writes a dead target
/// uid into `ownerReferences`.
///
/// The source is re-read AFTER the eviction: `Some(crd)` when a replacement
/// source CRD appeared meanwhile, which the caller reconciles instead of
/// accepting the name as absent (R9 P1-2).
async fn forget_vanished_crd(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    name: &str,
) -> Result<Option<Value>, MirrorError> {
    let ident = ctx.crd_idents.take(name);
    let cr = ident.as_ref().and_then(|i| i.cr.clone());
    let gr = cr
        .as_ref()
        .map(group_resource)
        .or_else(|| gr_from_crd_name(name));
    if let Some(gr) = gr.as_ref() {
        stop_watcher(ctx, gr).await;
    }
    if let Some(cr) = cr.as_ref() {
        ctx.owners.remove_kind(cr);
    }
    if let Some(gr) = gr.as_ref() {
        ctx.owners.remove_collection_kind(gr);
    }
    if let Some(src) = ident.as_ref().map(|i| i.source_uid.as_str()) {
        ctx.owners.forget_mapping(src);
    }
    let (target_uid, source_uid) = ident.as_ref().map_or(("", None), |i| {
        (i.target_uid.as_str(), Some(i.source_uid.as_str()))
    });
    forget_removed_crd(ctx, crd_res, name, target_uid, source_uid, gr.as_ref());
    let src_ref = ObjectRef::cluster(crd_res.gvr.clone(), name);
    if let Some(src) = ctx.source.get_json_optional(&src_ref).await? {
        return Ok(Some(src));
    }
    if let Some(gr) = gr.as_ref() {
        ctx.repairs.forget(gr);
        ctx.set_cr_terminating(gr, false);
    }
    Ok(None)
}

/// R4 P1-6: a confirmed-removed target CRD (the pinned incarnation
/// `target_uid`, annotated with `source_uid`) is evicted from the owner
/// cache — its source uid's lookup epoch bumped even when nothing is
/// cached (R5 P1-6) — its dependent registration is
/// unlinked, EVERY cached instance mapping of its collection `gr` is
/// evicted (R5 P1-7: including instances target finalization removed
/// before any drain `LIST` observed them), and every queued dependent
/// repair is routed to its writer.
fn forget_removed_crd(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    name: &str,
    target_uid: &str,
    source_uid: Option<&str>,
    gr: Option<&GroupResource>,
) {
    ctx.crd_idents.forget(name, target_uid);
    ctx.owners.forget_target_uid(target_uid, source_uid);
    ctx.owners
        .forget_dependent(&crd_res.gvr, &ObjectKey::cluster(name));
    if let Some(gr) = gr {
        ctx.owners.forget_collection(gr);
    }
    route_owner_repairs(ctx);
}

/// The exact target CRD incarnation an instance drain is pinned to.
struct TeardownPin<'a> {
    crd_res: &'a DiscoveredResource,
    name: &'a str,
    pinned_uid: &'a str,
}

impl TeardownPin<'_> {
    /// Current state of the pinned CRD: still the pinned incarnation, gone,
    /// or replaced by a DIFFERENT incarnation (R6 P1-4).
    async fn check(&self, ctx: &MirrorContext) -> Result<PinCheck, MirrorError> {
        let pin = CrdPin::TargetUid {
            target_uid: self.pinned_uid,
            source_uid: None,
        };
        Ok(
            match resolve_crd_pin(ctx, self.crd_res, self.name, pin).await? {
                PinState::Pinned(_) => PinCheck::Pinned,
                PinState::Missing => PinCheck::Gone,
                PinState::Foreign => PinCheck::Replaced,
            },
        )
    }
}

/// Result of rechecking a [`TeardownPin`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum PinCheck {
    /// The pinned incarnation still exists.
    Pinned,
    /// No target CRD of that name exists.
    Gone,
    /// A DIFFERENT incarnation holds the name: the pinned one is gone.
    Replaced,
}

/// Outcome of a confirmed instance drain.
enum Drained {
    /// A successful, complete `LIST` observed zero instances.
    Empty,
    /// The pinned CRD itself disappeared (its instances with it).
    CrdGone,
    /// A DIFFERENT target CRD incarnation replaced the pinned one (after the
    /// collection watcher was stopped); nothing of it was touched (R6 P1-4).
    Replaced,
}

/// Maximum full streaming passes deleting target CR instances before a
/// CRD teardown is reported as failed (and retried later).
const MAX_INSTANCE_TEARDOWN_PASSES: usize = 4;

/// Deletes every target instance of a removed custom resource collection
/// (each pinned to its listed target uid), streaming target `LIST` pages
/// incrementally (P2-2). After EVERY page — before deleting anything on it —
/// the target CRD must still be the pinned incarnation (R3 P1-1). Every
/// `LIST` / `DELETE` error is propagated; success requires a complete pass
/// that observes ZERO remaining instances. A collection `404` while the
/// pinned CRD still exists is an ERROR, never "empty" (R3 P1-2).
async fn delete_all_target_instances(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    pin: &TeardownPin<'_>,
) -> Result<Drained, MirrorError> {
    for _pass in 0..MAX_INSTANCE_TEARDOWN_PASSES {
        let mut pager = Pager::new(
            ListEndpoint::Target(&ctx.target),
            &res.gvr,
            ctx.config.list_page_limit,
            ctx.config.max_objects_per_gvr,
        );
        let mut observed = 0_usize;
        loop {
            let chunk = match Box::pin(pager.next_page()).await {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(err) if err.client_error().is_some_and(ClientError::is_not_found) => {
                    return match pin.check(ctx).await? {
                        PinCheck::Pinned => Err(err),
                        PinCheck::Gone => Ok(Drained::CrdGone),
                        PinCheck::Replaced => Ok(Drained::Replaced),
                    };
                }
                Err(err) => return Err(err),
            };
            match pin.check(ctx).await? {
                PinCheck::Pinned => {}
                PinCheck::Gone => return Ok(Drained::CrdGone),
                // R6 P1-4: never delete anything listed under the
                // replacement incarnation.
                PinCheck::Replaced => return Ok(Drained::Replaced),
            }
            for item in &chunk.items {
                observed = observed.saturating_add(1);
                let id = extract_identity(item, res.namespaced)?;
                let deleted = ctx
                    .target
                    .delete_confirmed(
                        res,
                        id.namespace.as_deref(),
                        &id.name,
                        DeletePin::TargetUid(object_uid(item)),
                        &ctx.metrics,
                    )
                    .await?;
                // R4 P1-6: the listed target incarnation is gone (deleted
                // here, or already absent / replaced): evict its owner
                // mapping; a deleted instance's dependent registration is
                // unlinked too.
                ctx.owners
                    .forget_target_uid(object_uid(item), source_uid_annotation(item));
                if deleted {
                    ctx.owners.forget_dependent(&res.gvr, &id.key());
                }
            }
            route_owner_repairs(ctx);
        }
        if observed == 0 {
            return Ok(Drained::Empty);
        }
    }
    Err(MirrorError::codec(format!(
        "target instances of {} still present after {MAX_INSTANCE_TEARDOWN_PASSES} teardown passes",
        res.gvr
    )))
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
            Box::pin(mirror_object(ctx, res, item, ctx.get_first(res))).await?;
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
        // R4 P1-5: wake every dependent writer now (periodic reconcile may
        // be disabled).
        route_owner_repairs(ctx);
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
/// * registers the dependent and publishes this object's own source->target
///   uid mapping atomically with respect to each other (R2 P1-5), then
///   routes every resulting dependent repair to the dependent collection's
///   single writer (R2 P1-6) — never writing a dependent from this task.
async fn mirror_object(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    source_obj: &Value,
    prefer_update: bool,
) -> Result<Applied, MirrorError> {
    Box::pin(mirror_object_with(
        ctx,
        res,
        source_obj,
        ApplyPin::Unpinned { prefer_update },
        true,
    ))
    .await
}

/// [`mirror_object`] with control over replaying a source termination
/// (`replay_termination = false` is used by [`mirror_crd`], which
/// sequences the CRD termination itself, R3 P1-4).
async fn mirror_object_with(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    source_obj: &Value,
    pin: ApplyPin<'_>,
    replay_termination: bool,
) -> Result<Applied, MirrorError> {
    let id = extract_identity(source_obj, res.namespaced)?;
    let mut desired = source_obj.clone();
    stamp_source_uid(&mut desired);
    let owner_uses = translate_owner_refs(
        &ctx.owners,
        &ctx.target,
        &mut desired,
        id.namespace.as_deref(),
    )
    .await?;

    let applied = Box::pin(apply_with_namespace_guard(ctx, res, &desired, pin)).await;
    let applied = match applied {
        Ok(applied) => applied,
        Err(err) => {
            route_owner_repairs(ctx);
            return Err(err);
        }
    };
    // Atomic register + recheck: queues a self-repair when an owner mapping
    // appeared or changed after translation.
    let _stale = ctx.owners.record_dependent(res, &id.key(), owner_uses);

    if replay_termination
        && id.is_deleting
        && !applied.target_deleting()
        && !applied.target_uid().is_empty()
    {
        let obj_ref = id.object_ref(res.gvr.clone());
        if let Err(err) = ctx
            .target
            .mark_terminating(&obj_ref, applied.target_uid())
            .await
        {
            route_owner_repairs(ctx);
            return Err(err);
        }
    }

    let _changed = ctx
        .owners
        .record_mapping_in(res, object_uid(source_obj), applied.target_uid());
    route_owner_repairs(ctx);
    Ok(applied)
}

/// Re-mirrors one dependent from its CURRENT source state (fresh read-only
/// `GET`) after its owner's target UID became known or changed. Only used
/// by `--once`, sequentially after the initial sync (no live watch stream
/// exists, so no older buffered event can follow it); live writers relist
/// instead (R3 P1-6).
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
    let current = ctx.source.get_json_optional(&obj_ref).await?;
    if res.is_crd() {
        // R4 P1-8: a CRD dependent is repaired through `mirror_crd` — the
        // same instance-sync and uid-pinned termination sequencing as
        // bootstrap — never the generic object path. R8 P1-2: an initial
        // `404` takes the SAME confirmed-removal path (observe target ->
        // recheck source -> pinned teardown).
        return Box::pin(repair_crd_once(ctx, res, key, &obj_ref, current)).await;
    }
    match current {
        Some(obj) => {
            Box::pin(mirror_object(ctx, res, &obj, true)).await?;
        }
        None => ctx.owners.forget_dependent(&res.gvr, key),
    }
    Ok(())
}

/// Bounded fresh-source attempts of one `--once` CRD repair (R6 P1-6).
const MAX_ONCE_CRD_REPAIR_ATTEMPTS: usize = 4;

/// `--once` CRD repair (sequential: `--once` has no other writer):
/// * [`mirror_crd`] proving the read source CRD [`CrdMirrored::Stale`] is
///   NEVER success (R6 P1-6): the CRD is re-read fresh from source — a
///   present CRD reconciles its CURRENT incarnation, a `404` runs the
///   confirmed CRD teardown of the target CRD of that name — bounded by
///   [`MAX_ONCE_CRD_REPAIR_ATTEMPTS`], after which the repair is
///   [`MirrorErrorKind::Incomplete`] so `--once` never reports success on a
///   divergent target;
/// * a source `404` (including the INITIAL read, R8 P1-2) first observes
///   the target CRD incarnation (its uid + source-uid annotation), THEN
///   re-reads the source (R8 P1-1): a source CRD present on that recheck
///   is reconciled (never torn down); only a still-`404` source tears down
///   the observed target uid, and a [`TornDown::Replaced`] teardown loops
///   back into the bounded retry;
/// * every successful repair of a LIVE CRD — [`CrdMirrored::Created`] OR
///   [`CrdMirrored::Kept`] (e.g. a `409` adoption after a drain) — waits
///   for establishment and reconciles the CRD's included CR collection
///   before `--once` completes (R5 P1-8, R6 P1-5): a drained or
///   never-synced collection is never left empty.
async fn repair_crd_once(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    key: &ObjectKey,
    crd_ref: &ObjectRef,
    first: Option<Value>,
) -> Result<(), MirrorError> {
    let mut current = first;
    for _attempt in 0..MAX_ONCE_CRD_REPAIR_ATTEMPTS {
        match current.take() {
            Some(obj) => {
                if Box::pin(mirror_crd(ctx, crd_res, &obj)).await? != CrdMirrored::Stale {
                    return Box::pin(finish_once_crd_repair(ctx, key, &obj)).await;
                }
            }
            None => {
                // R8 P1-1: observe the target incarnation FIRST, then
                // recheck the source: a source CRD (re)appearing since the
                // `404` is reconciled, never torn down.
                let observed = ctx.target.get_json_optional(crd_ref).await?;
                if let Some(src) = ctx.source.get_json_optional(crd_ref).await? {
                    current = Some(src);
                    continue;
                }
                // Confirmed source removal: tear down the OBSERVED target
                // incarnation only (pinned to its uid).
                let torn = match observed {
                    Some(tgt) => {
                        Box::pin(teardown_target_crd(
                            ctx,
                            crd_res,
                            key.name(),
                            CrdPin::observed(&tgt),
                        ))
                        .await?
                    }
                    None => {
                        // R9 P1-3: both CRDs were already finalized; the
                        // last mirrored incarnation is still evicted, then
                        // the source is rechecked (R9 P1-2).
                        match Box::pin(forget_vanished_crd(ctx, crd_res, key.name())).await? {
                            Some(src) => TornDown::SourcePresent(Box::new(src)),
                            None => TornDown::NotDeleted,
                        }
                    }
                };
                match torn {
                    // R9 P1-2: propagate the live replacement source CRD
                    // observed during eviction directly into the next
                    // iteration so `--once` mirrors it and its instances.
                    TornDown::SourcePresent(src) => {
                        current = Some(*src);
                        continue;
                    }
                    // R8 P1-1: re-read the CURRENT source incarnation below.
                    TornDown::Replaced => {}
                    TornDown::Deleted | TornDown::NotDeleted => {
                        ctx.owners.forget_dependent(&crd_res.gvr, key);
                        return Ok(());
                    }
                }
            }
        }
        // R6 P1-6: re-read the CURRENT source incarnation.
        current = ctx.source.get_json_optional(crd_ref).await?;
    }
    Err(MirrorError::incomplete(format!(
        "--once repair of CRD {:?} kept observing a stale source incarnation across {MAX_ONCE_CRD_REPAIR_ATTEMPTS} attempts; target may diverge",
        key.name()
    )))
}

/// Completes a successful (`Created` / `Kept`) `--once` CRD repair: a live
/// CRD is established and its included CR collection reconciled (R5 P1-8,
/// R6 P1-5).
async fn finish_once_crd_repair(
    ctx: &MirrorContext,
    key: &ObjectKey,
    crd: &Value,
) -> Result<(), MirrorError> {
    if object_is_deleting(crd) {
        return Ok(());
    }
    let expected = resource_from_crd_json(crd);
    ctx.target
        .wait_crd_established(
            key.name(),
            expected.as_ref(),
            ctx.config.crd_established_timeout,
        )
        .await?;
    if let Some(cr_res) = expected.filter(|r| !ctx.config.filter.is_excluded(&r.gvr)) {
        ctx.owners.add_kind(&cr_res);
        let _permit = acquire_permit(ctx).await?;
        let _rv = Box::pin(reconcile_gvr_full(ctx, &cr_res)).await?;
    }
    Ok(())
}

/// Applies an object to target, transparently mirroring its namespace first if
/// a newly created namespace raced ahead on the namespaced object's watch stream.
async fn apply_with_namespace_guard(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    desired: &Value,
    pin: ApplyPin<'_>,
) -> Result<Applied, MirrorError> {
    match ctx
        .target
        .apply_object_pinned(res, desired, pin, &ctx.metrics)
        .await
    {
        Ok(applied) => Ok(applied),
        Err(err) if res.namespaced && err.client_error().is_some_and(ClientError::is_not_found) => {
            let id = extract_identity(desired, true)?;
            if let Some(ns) = id.namespace.as_deref() {
                ensure_namespace_mirrored(ctx, ns).await?;
                return ctx
                    .target
                    .apply_object_pinned(res, desired, pin, &ctx.metrics)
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
        .record_mapping_in(&ns_res, object_uid(&ns_obj), applied.target_uid());
    route_owner_repairs(ctx);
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
    // R4 P1-5: wake every dependent writer now (periodic reconcile may be
    // disabled).
    route_owner_repairs(ctx);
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
    // Registered synchronously so no repair can be routed between the
    // previous writer's exit and this writer's start without being handed
    // over.
    let repairs = ctx.repairs.register(&res);
    let handle = tokio::spawn(async move {
        Box::pin(run_gvr_watch_loop(
            task_ctx,
            task_res,
            initial_rv,
            per_gvr_sig,
            repairs,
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

/// Live watch + `410 Gone` relist + periodic reconcile loop for one GVR —
/// the SINGLE writer of its `(group, resource)`, including owner-triggered
/// dependent repairs routed to `repairs` (R2 P1-6).
async fn run_gvr_watch_loop(
    ctx: MirrorContext,
    res: DiscoveredResource,
    mut last_rv: String,
    mut local_shutdown: ShutdownSignal,
    repairs: WriterRepairs,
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
            // Cancellation-aware: a controller stopping this watcher never
            // waits on a permit this task is queued for (R2 P1-3).
            let Ok(permit) = acquire_watcher_permit(&ctx, &mut local_shutdown).await else {
                break;
            };
            let relisted = Box::pin(reconcile_gvr_full(&ctx, &res)).await;
            drop(permit);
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
            &repairs.queue,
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

    ctx.repairs.deregister(&repairs);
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
    repairs: &RepairQueue,
) -> StreamOutcome {
    loop {
        let next = tokio::select! {
            () = root_shutdown.cancelled() => return StreamOutcome::Shutdown,
            () = local_shutdown.cancelled() => return StreamOutcome::Shutdown,
            () = tick_opt(reconcile_tick) => return StreamOutcome::RelistNow,
            () = repairs.notify.notified() => {
                // R3 P1-6: a repair is a FULL relist; the watch then resumes
                // from that LIST's resourceVersion, so older events still
                // buffered in this stream can never be replayed over the
                // freshly listed state.
                if take_repairs_for_relist(ctx, repairs) {
                    return StreamOutcome::RelistNow;
                }
                continue;
            }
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
                if let Some(outcome) = Box::pin(handle_gvr_watch_event(
                    ctx,
                    res,
                    event,
                    last_rv,
                    local_shutdown,
                ))
                .await
                {
                    return outcome;
                }
            }
        }
    }
}

/// Drains a writer's repair queue; `true` when repairs were queued (the
/// caller must relist the whole collection, R3 P1-6).
fn take_repairs_for_relist(ctx: &MirrorContext, repairs: &RepairQueue) -> bool {
    let keys = repairs.take_all();
    if keys.is_empty() {
        return false;
    }
    ctx.metrics
        .owner_repairs_total
        .inc_by(u64::try_from(keys.len()).unwrap_or(u64::MAX));
    true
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
    local_shutdown: &mut ShutdownSignal,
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
    // The wait is cancellation-aware (R2 P1-3).
    let Ok(_permit) = acquire_watcher_permit(ctx, local_shutdown).await else {
        return Some(StreamOutcome::Shutdown);
    };
    let replayed = match kind {
        EventKind::Added => Box::pin(mirror_object(ctx, res, &val, ctx.get_first(res)))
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
    /// `true` once `apiextensions.k8s.io/v1` discovery, the initial CRD
    /// sync AND the CRD watch handoff have all succeeded (or CRDs are
    /// excluded / not served) — R2 P1-4.
    crd_phase_established: bool,
    /// CRD watch opened by the bootstrap handoff.
    initial_stream: Option<rk_client_remote::RemoteWatch>,
}

impl ControlLoop {
    fn set_crd_phase_established(&mut self, established: bool, metrics: &MirrorMetrics) {
        self.crd_phase_established = established;
        self.pending.crd_bootstrap = !established;
        if established {
            self.pending.crd_error = None;
        }
        self.pending.publish(metrics);
    }
}

/// Static descriptor of the CRD collection (control-loop repair queue).
fn crd_resource() -> DiscoveredResource {
    DiscoveredResource {
        gvr: crd_gvr(),
        kind: "CustomResourceDefinition".to_owned(),
        namespaced: false,
        has_status: true,
        has_finalize: false,
    }
}

enum Wake {
    Shutdown,
    Retry,
    Reconcile,
    Repairs,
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
    let mut stream: Option<rk_client_remote::RemoteWatch> = state.initial_stream.take();
    let mut needs_relist = false;
    // The control loop is the single writer of CRDs: owner repairs of CRD
    // dependents run here.
    let crd_repairs = ctx.repairs.register(&crd_resource());

    loop {
        state.pending.publish(&ctx.metrics);
        if root_shutdown.is_triggered() {
            break;
        }
        if needs_relist {
            stream = None;
            match Box::pin(control_relist(&ctx, &mut state)).await {
                Ok(()) => {
                    needs_relist = false;
                    backoff.reset();
                }
                Err(err) => {
                    // R4 P1-4: a failed CRD reconciliation / teardown keeps
                    // `/readyz` at 503 until a relist AND the CRD watch
                    // handoff succeed (cleared in `open_crd_stream`).
                    ctx.metrics.errors_total.inc();
                    state.pending.crd_reconcile = Some(err.to_string());
                    state.pending.publish(&ctx.metrics);
                    if wait_backoff_root(&mut backoff, &mut root_shutdown).await {
                        break;
                    }
                    continue;
                }
            }
        }
        let opened = open_crd_stream(
            &ctx,
            &mut state,
            &mut root_shutdown,
            &mut stream,
            &mut needs_relist,
        )
        .await;
        let flow = match opened {
            Flow::Next => {
                let has_pending = !state.pending.is_empty();
                let crd_writer = state.crd.is_some();
                let wake = tokio::select! {
                    () = root_shutdown.cancelled() => Wake::Shutdown,
                    () = tick_opt(&mut retry_tick), if has_pending => Wake::Retry,
                    () = tick_opt(&mut reconcile_tick) => Wake::Reconcile,
                    () = crd_repairs.queue.notify.notified(), if crd_writer => Wake::Repairs,
                    ev = next_crd_event(&mut stream) => Wake::Event(ev),
                };
                if matches!(wake, Wake::Repairs) {
                    // R3 P1-6: CRD repairs run as a full CRD relist (the
                    // stream is dropped and reopened from the LIST rv).
                    if take_repairs_for_relist(&ctx, &crd_repairs.queue) {
                        needs_relist = true;
                    }
                    Flow::Next
                } else {
                    Box::pin(handle_wake(
                        &ctx,
                        &mut state,
                        wake,
                        &mut stream,
                        &mut needs_relist,
                    ))
                    .await
                }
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

    ctx.repairs.deregister(&crd_repairs);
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

/// Opens the CRD watch when CRDs are served and no stream is live; the first
/// successful open completes the CRD watch handoff (R2 P1-4).
async fn open_crd_stream(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
    root_shutdown: &mut ShutdownSignal,
    stream: &mut Option<rk_client_remote::RemoteWatch>,
    needs_relist: &mut bool,
) -> Flow {
    if stream.is_some() {
        return Flow::Next;
    }
    let Some((crd_res, rv)) = state.crd.as_ref() else {
        // No CRD watch to hand off: only reached after a successful relist.
        clear_crd_reconcile(state, &ctx.metrics);
        return Flow::Next;
    };
    let opened = tokio::select! {
        () = root_shutdown.cancelled() => return Flow::Stop,
        w = ctx.source.watch(&crd_res.gvr, rv, ctx.config.watch_timeout_seconds) => w,
    };
    match opened {
        Ok(s) => {
            *stream = Some(s);
            if !state.crd_phase_established {
                state.set_crd_phase_established(true, &ctx.metrics);
            }
            // R4 P1-4: the stream is only (re)opened after a successful CRD
            // relist, so reconciliation AND watch handoff have succeeded.
            clear_crd_reconcile(state, &ctx.metrics);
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

/// Clears a recorded live CRD reconciliation failure (R4 P1-4).
fn clear_crd_reconcile(state: &mut ControlLoop, metrics: &MirrorMetrics) {
    if state.pending.crd_reconcile.take().is_some() {
        state.pending.publish(metrics);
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
        // Handled by the caller (needs the loop-owned repair queue).
        Wake::Repairs => Flow::Next,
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

/// Runs the CRD phase from the control loop when bootstrap could not
/// (R2 P1-4): `apiextensions.k8s.io/v1` discovery failed earlier, so the
/// initial CRD sync is (re)attempted here; the CRD watch handoff then
/// happens in [`open_crd_stream`]. A successful discovery that shows CRDs
/// excluded / not served establishes the phase trivially.
///
/// Returns `Ok(false)` while the CRD phase is still UNRESOLVED
/// (`apiextensions.k8s.io/v1` discovery keeps failing, R5 P1-4): callers
/// must stop BEFORE topology reconciliation — an empty CRD list would let a
/// CR collection start as a built-in and `POST` into a terminating CRD.
async fn ensure_crd_phase(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
) -> Result<bool, MirrorError> {
    if state.crd.is_some() || state.crd_phase_established {
        return Ok(true);
    }
    let snap = discover_source(&ctx.source, &ctx.config.filter).await?;
    match snap.crds.clone() {
        Some(crd_res) => {
            let (rv, present) = match Box::pin(reconcile_crds_full(ctx, &crd_res)).await {
                Ok(done) => done,
                Err(err) => {
                    state.pending.crd_error = Some(err.to_string());
                    return Err(err);
                }
            };
            state.crd_names = crd_name_set(&present);
            ctx.metrics
                .crds_mirrored
                .set(i64::try_from(state.crd_names.len()).unwrap_or(i64::MAX));
            state.crd = Some((crd_res, rv));
        }
        None => {
            if crd_discovery_failed(&snap, &ctx.config.filter) {
                state.pending.crd_error =
                    Some(format!("{CRD_GROUP_VERSION} discovery still failing"));
                return Ok(false);
            }
            state.set_crd_phase_established(true, &ctx.metrics);
        }
    }
    Ok(true)
}

/// Full CRD relist (when CRDs are served) followed by topology reconcile.
/// No concurrency permit is held while watchers are stopped (R2 P1-3):
/// [`reconcile_crds_full`] releases its own permit before any join.
///
/// While the CRD phase is unresolved (R5 P1-4) nothing else runs: the CRD
/// phase stays pending (`/readyz` `503`) and the retry timer re-attempts it.
async fn control_relist(ctx: &MirrorContext, state: &mut ControlLoop) -> Result<(), MirrorError> {
    if !Box::pin(ensure_crd_phase(ctx, state)).await? {
        return Ok(());
    }
    let crds = match state.crd.as_ref() {
        Some((crd_res, _)) => {
            let crd_res = crd_res.clone();
            let (rv, present) = Box::pin(reconcile_crds_full(ctx, &crd_res)).await?;
            state.crd = Some((crd_res, rv));
            present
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
///
/// Stops before topology reconciliation while the CRD phase is unresolved
/// (R5 P1-4).
async fn retry_pending(ctx: &MirrorContext, state: &mut ControlLoop) -> Result<(), MirrorError> {
    if !Box::pin(ensure_crd_phase(ctx, state)).await? {
        return Ok(());
    }
    // Terminating CRDs stay in the set: their CR watchers keep running
    // while instances exist (R2 P1-2).
    let crds = match state.crd.as_ref() {
        Some((crd_res, _)) => {
            ctx.source
                .list_all_json(
                    &crd_res.gvr,
                    ctx.config.list_page_limit,
                    ctx.config.max_objects_per_gvr,
                )
                .await?
                .items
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

    // Only a `DELETED` event confirms source removal; a `MODIFIED` CRD with
    // `deletionTimestamp` is still present and is replayed as termination
    // (finalizers retained, CR watcher kept) by `upsert_crd` (R2 P1-2).
    let handled = if deleted {
        Box::pin(remove_crd(ctx, state, &crd_res, &crd)).await
    } else {
        Box::pin(upsert_crd(ctx, state, &crd_res, &crd))
            .await
            .map(|()| TornDown::NotDeleted)
    };
    match handled {
        Err(err) => {
            // R4 P1-4: pending (`/readyz` 503) until a CRD relist AND the
            // watch handoff succeed.
            ctx.metrics.errors_total.inc();
            state.pending.crd_reconcile = Some(err.to_string());
            state.pending.publish(&ctx.metrics);
            return Some(StreamOutcome::BackoffAndRelist);
        }
        // R8 P1-4: the pinned target incarnation was REPLACED during the
        // teardown: never advance the cursor past it — relist CRDs and
        // reconcile the topology IMMEDIATELY (even with periodic
        // reconciliation disabled).
        Ok(TornDown::Replaced) => return Some(StreamOutcome::RelistNow),
        // R9 P1-2: a replacement source CRD gets its own `ADDED` event.
        Ok(TornDown::Deleted | TornDown::NotDeleted | TornDown::SourcePresent(_)) => {}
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
///
/// Goes through [`mirror_crd`]: a same-name source CRD recreated with a new
/// uid tears the old target incarnation down first (R3 P1-3), and a
/// terminating source CRD is established + instance-synced before the
/// finalizer-retaining target `DELETE` (R3 P1-4); its CR watcher is KEPT so
/// instance terminations / finalizer releases keep replaying (R2 P1-2).
async fn upsert_crd(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
    crd_res: &DiscoveredResource,
    crd: &Value,
) -> Result<(), MirrorError> {
    let id = extract_identity(crd, false)?;
    let name = id.name;
    if Box::pin(mirror_crd(ctx, crd_res, crd)).await? == CrdMirrored::Stale {
        // Stale event (R4 P1-1): a newer event / relist handles the CRD.
        return Ok(());
    }
    let derived = resource_from_crd_json(crd);
    if !id.is_deleting {
        ctx.target
            .wait_crd_established(&name, derived.as_ref(), ctx.config.crd_established_timeout)
            .await?;
    }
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

/// Live CRD `DELETED` (CONFIRMED source removal): the deleted source uid is
/// first resolved to the matching target CRD incarnation; if none matches
/// (missing, or a replacement mirrored from another source uid) nothing is
/// touched (R3 P1-1). Otherwise stop + join the CR watcher, delete every
/// target CR instance (pin rechecked per page, a complete empty `LIST`
/// required), and only then delete the pinned target CRD (R2 P1-8, R3
/// P1-2/P1-3). On error the CRD stays and teardown is retried.
///
/// R8 P1-4: a [`TornDown::Replaced`] outcome (a different incarnation
/// replaced the pinned one during the drain / final `DELETE`) is returned
/// so the control loop relists CRDs immediately.
async fn remove_crd(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
    crd_res: &DiscoveredResource,
    crd: &Value,
) -> Result<TornDown, MirrorError> {
    let name = extract_identity(crd, false)?.name;
    let src_uid = object_uid(crd);
    let torn = Box::pin(teardown_target_crd(
        ctx,
        crd_res,
        &name,
        CrdPin::SourceUid(src_uid),
    ))
    .await?;
    if matches!(torn, TornDown::Replaced | TornDown::SourcePresent(_)) {
        return Ok(torn);
    }
    let src_ref = ObjectRef::cluster(crd_res.gvr.clone(), &name);
    if ctx.source.get_json_optional(&src_ref).await?.is_none() {
        if let Some(gr) = gr_from_crd_name(&name) {
            let _was_pending = state.pending.watchers.remove(&gr);
        }
        state.crd_names.remove(&name);
    }
    Ok(torn)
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
#[path = "engine_r6_tests.rs"]
mod r6_tests;

#[cfg(test)]
#[path = "engine_r8_tests.rs"]
mod r8_tests;

#[cfg(test)]
#[path = "engine_r9_tests.rs"]
mod r9_tests;

#[cfg(test)]
#[path = "engine_r10_tests.rs"]
mod r10_tests;

#[cfg(test)]
#[path = "engine_r11_tests.rs"]
mod r11_tests;

#[cfg(test)]
#[path = "engine_r12_tests.rs"]
mod r12_tests;

#[cfg(test)]
mod tests {
    use rk_client_api::GroupVersionResource;
    use rk_informer::ObjectKey;

    use crate::discovery::DiscoveredResource;
    use crate::engine::{RepairRouter, normalize_endpoint};

    fn cm(version: &str) -> DiscoveredResource {
        DiscoveredResource {
            gvr: GroupVersionResource::new("", version, "configmaps"),
            kind: "ConfigMap".to_owned(),
            namespaced: true,
            has_status: false,
            has_finalize: false,
        }
    }

    /// R2 P1-6: owner-triggered repairs are only ever QUEUED for the
    /// dependent collection's single writer (keyed by `(group, resource)`,
    /// version-independent), deferred while no writer is registered, handed
    /// to the next writer, and never lost on writer replacement.
    #[test]
    fn owner_repairs_route_only_to_the_dependent_collections_single_writer() {
        let router = RepairRouter::default();
        let key = ObjectKey::namespaced("ns", "dep");

        router.route(cm("v1"), key.clone());
        assert_eq!(router.take_deferred().len(), 1, "no writer: deferred");

        router.route(cm("v1"), key.clone());
        let writer = router.register(&cm("v1"));
        assert_eq!(
            writer.queue.take_all(),
            vec![key.clone()],
            "handed to writer"
        );
        assert!(router.take_deferred().is_empty());

        router.route(cm("v2"), key.clone());
        assert_eq!(
            writer.queue.take_all(),
            vec![key.clone()],
            "same (group, resource) at another version reaches the same writer"
        );

        router.route(cm("v1"), key.clone());
        let successor = router.register(&cm("v1"));
        router.deregister(&writer);
        assert_eq!(
            successor.queue.take_all(),
            vec![key.clone()],
            "pending repairs follow the successor; stale deregistration is a no-op"
        );

        router.route(cm("v1"), key.clone());
        router.deregister(&successor);
        assert_eq!(router.take_deferred().len(), 1, "leftovers are deferred");
        router.route(cm("v1"), key);
        router.forget(&(String::new(), "configmaps".to_owned()));
        assert!(router.take_deferred().is_empty());
    }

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
