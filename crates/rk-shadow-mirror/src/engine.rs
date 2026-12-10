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
//! * **One provenance rule, every write and delete (R16 P0-1):** ordinary
//!   objects follow the rule stated on `proven_mirror_of` (the same one
//!   [`mirror_crd`] applies to CRDs): an event or list item of source
//!   incarnation `E` acts on an observed target incarnation only when that
//!   incarnation provably mirrors `E`, or after a fresh source `GET`
//!   confirmed the decision, and the request is bound to the observed
//!   target uid. A buffered `ADDED` / `MODIFIED` / `DELETED` of a deleted
//!   incarnation is dropped instead of overwriting, replacing or deleting
//!   the live same-name replacement.
//! * **Exclusions hold on every path (R16 P0-2):** the engine never holds
//!   the target client; every target mutation goes through
//!   [`TargetClient`](crate::TargetClient), whose write gate refuses an
//!   excluded GVR before anything is sent. Every deletion and replayed
//!   termination asks [`TargetClient::guard_delete`](crate::TargetClient::guard_delete)
//!   first (a CRD teardown BEFORE stopping a watcher or draining an
//!   instance), and the namespace helper checks an excluded Namespace
//!   BEFORE writing into it, reporting a missing one as an unmet
//!   prerequisite instead of creating it.
//! * **Held objects (R16 P0-2 / P1-6):** an object that cannot converge yet
//!   is recorded in `HeldObjects` — never dropped, never success: `--once`
//!   returns `Incomplete` naming it, continuous mode keeps `/readyz` at
//!   `503` and re-drives it through its collection's own writer.
//! * **Supported target preflight (R16 P1-4 / P1-5):**
//!   [`ensure_supported_target`] runs after the same-cluster guard and
//!   before ANY target write in both modes: Service range mismatch and an
//!   active target node agent are refused with the way out.
//! * **`--once` never succeeds over a known orphan (R16 P1-7):** a queued
//!   repair of an ordinary object re-converges its key (`converge_key`:
//!   observe the target, re-read the source, apply or prune the observed
//!   incarnation), and a list item that turned stale during the pass is
//!   re-converged the same way before the pass may report success.

use core::future::Future;
use core::pin::Pin;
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
    crd_gvr, discover_source, group_resource, namespace_gvr, resolve_filter_against_clusters,
    resource_from_crd_json,
};
use crate::error::{MirrorError, MirrorErrorKind};
use crate::gate::SourceRecheck;
use crate::metrics::{MetricsSnapshot, MirrorMetrics, StatusServerHandle, spawn_status_server};
use crate::normalize::{extract_identity, object_uid, source_uid_annotation, stamp_source_uid};
use crate::owners::{OwnerTracker, translate_owner_refs};
use crate::pager::{ListEndpoint, Pager};
use crate::preflight::{TargetCapabilities, run_preflight, validate_bootstrap_service_replay};
use crate::source::{DEFAULT_MAX_OBJECTS_PER_GVR, ReadOnlySource};
use crate::target::{Applied, ApplyOutcome, ApplyPin, CrdPinRef, DeletePin, TargetClient};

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

/// Default upper bound of the startup observation window in which a target
/// node agent would renew its Lease ([`MirrorConfig::agent_probe_window`]).
pub const DEFAULT_AGENT_PROBE_WINDOW: Duration = Duration::from_secs(15);

/// Whether the operator explicitly attested exclusive passive target isolation
/// (no active target garbage collector / controllers, no concurrent external
/// writers mutating CRDs or attaching `ownerReferences` to excluded objects;
/// R19 F2 / F7).
///
/// Standard Kubernetes REST cannot atomically fence cross-object mutations
/// (a CRD replacement between `parent.ensure` and child `POST`, or an excluded
/// object acquiring an `ownerReference` between `LIST` and owner `DELETE`).
/// [`Self::Unverified`] (the default) fails closed by holding those un-fencible
/// operations; [`Self::ExclusivePassive`] enables them with defense-in-depth
/// re-verification when the operator guarantees target-side isolation.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum TargetIsolation {
    /// Fail-closed default: concurrent target mutators and active target GC
    /// are NOT excluded.
    #[default]
    Unverified,
    /// Operator-attested dedicated passive shadow target (API server + storage
    /// only; this mirror is the sole writer of mirrored resources and CRDs,
    /// and no target GC or controllers run).
    ExclusivePassive,
}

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
    /// Upper bound of the startup window in which the passive-target
    /// preflight watches the target's node Leases for a renewal
    /// ([`ensure_supported_target`]); it only waits when the target holds
    /// Nodes or node Leases at all.
    pub agent_probe_window: Duration,
    /// Target-side isolation guarantee (R19 F2 / F7; defaults to
    /// [`TargetIsolation::Unverified`]).
    pub target_isolation: TargetIsolation,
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
            agent_probe_window: DEFAULT_AGENT_PROBE_WINDOW,
            target_isolation: TargetIsolation::Unverified,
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
    /// `(group, resource)`s known to be backed by a CRD (observed on source or
    /// target, including failed/held/terminating CRDs) so no retry/repair path
    /// can ever replay a CR collection without a converged parent CRD pin
    /// (R19 F2 / F3). Reconciled against live CRDs so restoring an aggregated
    /// API clears stale entries (R22 P1-8).
    custom_grs: Arc<Mutex<BTreeSet<GroupResource>>>,
    /// Active per-GVR watchers currently experiencing a classification probe,
    /// watch, or relist error (`/readyz` stays `503` until recovered, R22 P1-9).
    unhealthy_watchers: Arc<Mutex<BTreeSet<GroupResource>>>,
    /// Last mirrored target CRD incarnation per CRD name (R9 P1-3).
    crd_idents: Arc<CrdIdentities>,
    /// Child work deferred out of a control-loop CRD relist until the live
    /// CRD watch is open (R27 P0-2).
    crd_deferral: Arc<CrdRelistDeferral>,
    /// Objects held back instead of written (R16 P0-2 / P1-6).
    held: Arc<HeldObjects>,
    /// Target capabilities & bootstrap Service invariants probed at preflight
    /// (R19 F10 / F13).
    target_caps: Arc<TargetCapabilities>,
    /// `true` for [`MirrorEngine::start`] (live watches follow every list);
    /// `false` for `--once`, where nothing follows a list pass, so a listed
    /// item proven stale is converged on the spot (R16 P1-7).
    continuous: bool,
    root_shutdown: ShutdownSignal,
}

// ---------------------------------------------------------------------------
// Held objects (R16 P0-2 / P1-6)
// ---------------------------------------------------------------------------

/// Objects the mirror HOLDS instead of writing, each with its reason:
///
/// * an exclusion conflict (deleting the object could reach objects of an
///   excluded GVR by cascade) or a refused excluded write,
/// * an unmet excluded prerequisite (the object's Namespace is missing on
///   the target and `v1/namespaces` is excluded),
/// * a Pod whose ephemeral containers the target cannot take,
/// * a Service whose address the target's allocator refuses, or an object
///   target admission refuses until something else is mirrored (R18).
///
/// A held object never aborts its collection's pass (the other objects are
/// mirrored) and is never silently dropped: while any object is held
/// `/readyz` answers `503` (`held_objects` gauge) and `--once` reports
/// [`MirrorErrorKind::Incomplete`] naming every one. An entry is released
/// when its object replays cleanly or a full pass of its collection no
/// longer holds it.
///
/// # Retrying holds (R18 P1-10 / P1-13)
///
/// A hold is only ever resolved by a later replay, so SOMETHING must replay
/// it even when nothing changes on the source:
///
/// * continuous mode: the FIRST hold wakes the control loop
///   ([`Self::notify`]), which keeps its retry timer running while anything
///   is held — whatever `reconcile_interval` is. Each collection with held
///   objects is relisted by its single writer on that timer, first on the
///   next tick, then with exponential backoff up to
///   [`MAX_HELD_BACKOFF_TICKS`] (one persistently held Pod costs one relist
///   of its collection per backoff period, not per tick); a NEW hold in the
///   collection restarts the backoff;
/// * `--once`: after every collection has been replayed, the held objects
///   are converged again ([`retry_held_once`]) — an object admission
///   refused only because its ServiceAccount / PriorityClass was mirrored
///   later by another collection is then written.
#[derive(Debug, Default)]
pub(crate) struct HeldObjects {
    state: Mutex<HeldState>,
    /// Signalled when a key becomes held.
    notify: tokio::sync::Notify,
}

#[derive(Debug, Default)]
struct HeldState {
    map: HeldMap,
    /// Number of currently held objects per `(group, resource)` so `prune_retry`
    /// stays O(1) per collection without scanning `map` (P2-3).
    per_gr: BTreeMap<GroupResource, usize>,
    /// Direct index of `(group, plural)` collections whose parent CRD is
    /// currently held, with refcount (R20 P2-1), so live child watch events
    /// and reconciles check held parent CRDs in O(log K) without scanning `map`.
    held_crd_grs: BTreeMap<GroupResource, usize>,
    /// Per collection with held objects: the retry tick of its next relist
    /// and the fruitless relists so far.
    retry: BTreeMap<GroupResource, (u64, u32)>,
    tick: u64,
}

/// Upper bound, in retry-timer ticks, between two relists of a collection
/// for its held objects.
const MAX_HELD_BACKOFF_TICKS: u64 = 32;

type HeldMap = BTreeMap<(GroupResource, ObjectKey), (DiscoveredResource, String)>;

impl HeldState {
    /// O(1) gauge update under lock (P2-3): report lines are rendered on demand
    /// in [`HeldObjects::render_report`] instead of rebuilding the full string
    /// on every hold.
    fn publish(&self, metrics: &MirrorMetrics) {
        metrics
            .held_objects
            .set(i64::try_from(self.map.len()).unwrap_or(i64::MAX));
    }

    /// One line per held object (called on demand).
    fn lines(&self) -> Vec<String> {
        self.map
            .iter()
            .map(|((_gr, key), (res, reason))| {
                let name = if key.namespace().is_empty() {
                    key.name().to_owned()
                } else {
                    format!("{}/{}", key.namespace(), key.name())
                };
                format!("{} {name} is held: {reason}", res.gvr)
            })
            .collect()
    }

    /// Forgets the retry schedule of collections that hold nothing now.
    fn prune_retry(&mut self) {
        let per_gr = &self.per_gr;
        self.retry.retain(|gr, _| per_gr.contains_key(gr));
    }

    fn rebuild_counts(&mut self) {
        self.per_gr.clear();
        self.held_crd_grs.clear();
        let crd_gr = (
            rk_crd::GROUP.to_owned(),
            "customresourcedefinitions".to_owned(),
        );
        for (gr, key) in self.map.keys() {
            *self.per_gr.entry(gr.clone()).or_insert(0) += 1;
            if *gr == crd_gr {
                if let Some(child_gr) = gr_from_crd_name(key.name()) {
                    *self.held_crd_grs.entry(child_gr).or_insert(0) += 1;
                }
            }
        }
    }
}

impl HeldObjects {
    fn lock(&self) -> std::sync::MutexGuard<'_, HeldState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Renders the `/readyz` multi-line held-object snapshot on demand (P2-3).
    pub(crate) fn render_report(&self) -> String {
        let st = self.lock();
        if st.map.is_empty() {
            return String::new();
        }
        let mut report = String::new();
        for line in st.lines() {
            report.push_str("held: ");
            report.push_str(&line);
            report.push('\n');
        }
        report
    }

    /// O(log K) point lookup checking whether child collection `gr`'s parent
    /// CRD is currently held (R20 P2-1).
    fn is_parent_crd_held(&self, gr: &GroupResource) -> bool {
        self.lock().held_crd_grs.contains_key(gr)
    }

    /// `(group, plural)` collections whose parent CRD is currently held
    /// (R19 F3, R20 P2-1): reads directly from `held_crd_grs` without scanning
    /// all held objects.
    fn held_crd_group_resources(&self) -> BTreeSet<GroupResource> {
        self.lock().held_crd_grs.keys().cloned().collect()
    }

    fn hold(
        &self,
        metrics: &MirrorMetrics,
        res: &DiscoveredResource,
        key: &ObjectKey,
        reason: String,
    ) {
        let gr = group_resource(res);
        let mut st = self.lock();
        let prev = st
            .map
            .insert((gr.clone(), key.clone()), (res.clone(), reason));
        if prev.is_none() {
            *st.per_gr.entry(gr.clone()).or_insert(0) += 1;
            if res.is_crd() {
                if let Some(child_gr) = gr_from_crd_name(key.name()) {
                    *st.held_crd_grs.entry(child_gr).or_insert(0) += 1;
                }
            }
            // A new hold: retry its collection on the next tick.
            let due = st.tick.saturating_add(1);
            let _old = st.retry.insert(gr, (due, 0));
            self.notify.notify_one();
        }
        st.publish(metrics);
    }

    fn release(&self, metrics: &MirrorMetrics, res: &DiscoveredResource, key: &ObjectKey) {
        let gr = group_resource(res);
        let mut st = self.lock();
        if st.map.remove(&(gr.clone(), key.clone())).is_some() {
            if let Some(cnt) = st.per_gr.get_mut(&gr) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    st.per_gr.remove(&gr);
                }
            }
            if res.is_crd() {
                if let Some(child_gr) = gr_from_crd_name(key.name()) {
                    if let Some(cnt) = st.held_crd_grs.get_mut(&child_gr) {
                        *cnt = cnt.saturating_sub(1);
                        if *cnt == 0 {
                            st.held_crd_grs.remove(&child_gr);
                        }
                    }
                }
            }
            st.prune_retry();
            st.publish(metrics);
        }
    }

    fn contains(&self, res: &DiscoveredResource, key: &ObjectKey) -> bool {
        self.lock()
            .map
            .contains_key(&(group_resource(res), key.clone()))
    }

    /// End of a FULL pass over `res`: only the keys that pass held stay.
    fn retain_collection(
        &self,
        metrics: &MirrorMetrics,
        res: &DiscoveredResource,
        still_held: &BTreeSet<ObjectKey>,
    ) {
        let gr = group_resource(res);
        let mut st = self.lock();
        st.map
            .retain(|(held_gr, key), _| *held_gr != gr || still_held.contains(key));
        st.rebuild_counts();
        st.prune_retry();
        st.publish(metrics);
    }

    /// The collection is gone (its watcher was removed).
    fn drop_collection(&self, metrics: &MirrorMetrics, gr: &GroupResource) {
        let mut st = self.lock();
        st.map.retain(|(held_gr, _), _| held_gr != gr);
        st.per_gr.remove(gr);
        if gr.0 == rk_crd::GROUP && gr.1 == "customresourcedefinitions" {
            st.held_crd_grs.clear();
        }
        st.prune_retry();
        st.publish(metrics);
    }

    fn is_empty(&self) -> bool {
        self.lock().map.is_empty()
    }

    /// Every held object (`--once` retry).
    fn keys(&self) -> Vec<(DiscoveredResource, ObjectKey)> {
        self.lock()
            .map
            .iter()
            .map(|((_gr, key), (res, _reason))| (res.clone(), key.clone()))
            .collect()
    }

    /// One retry-timer tick: the collections whose held objects are due for
    /// a relist now (each is then backed off, see the type docs).
    fn due_for_retry(&self) -> Vec<DiscoveredResource> {
        let mut st = self.lock();
        st.tick = st.tick.saturating_add(1);
        let tick = st.tick;
        let mut due = Vec::new();
        let HeldState { map, retry, .. } = &mut *st;
        for (gr, (next, attempts)) in retry.iter_mut() {
            if *next > tick {
                continue;
            }
            let Some(res) = map
                .iter()
                .find_map(|((held_gr, _), (res, _))| (held_gr == gr).then(|| res.clone()))
            else {
                continue;
            };
            *attempts = attempts.saturating_add(1);
            let wait = 1_u64
                .checked_shl(*attempts)
                .unwrap_or(MAX_HELD_BACKOFF_TICKS)
                .min(MAX_HELD_BACKOFF_TICKS);
            *next = tick.saturating_add(wait);
            due.push(res);
        }
        due
    }

    /// One line per held object, or `None` when nothing is held.
    fn describe(&self) -> Option<String> {
        let st = self.lock();
        if st.map.is_empty() {
            return None;
        }
        Some(st.lines().join("; "))
    }
}

/// What the replay of one object left behind (see [`MirrorContext::settle`]).
#[derive(Debug)]
enum Replayed {
    /// Fully mirrored (or confirmed removed).
    Clean,
    /// Written as far as the target allows; held for the given reason.
    Pending(String),
    /// Nothing was decided about the object (a stale event).
    Untouched,
}

impl From<Mirrored> for Replayed {
    fn from(mirrored: Mirrored) -> Self {
        match mirrored {
            Mirrored::Applied(applied) => applied.pending.map_or(Self::Clean, Self::Pending),
            Mirrored::Stale => Self::Untouched,
        }
    }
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
    /// Exact `SOURCE_UID_ANNOTATION` observed on the target CRD (`None` =
    /// absent), carried through establishment and one-shot repair (R19 F1/F2).
    observed_annotation: Option<String>,
    /// The custom resource collection the CRD served.
    cr: Option<DiscoveredResource>,
}

impl CrdIdentity {
    fn pin_ref(&self) -> CrdPinRef<'_> {
        CrdPinRef {
            target_uid: &self.target_uid,
            expected_source_uid: self.observed_annotation.as_deref(),
        }
    }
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

    /// Finds the retained parent CRD `(crd_name, CrdIdentity)` serving `gr`.
    fn find_by_gr(&self, gr: &GroupResource) -> Option<(String, CrdIdentity)> {
        self.lock().iter().find_map(|(name, ident)| {
            let matches = ident
                .cr
                .as_ref()
                .map(group_resource)
                .or_else(|| gr_from_crd_name(name))
                .as_ref()
                == Some(gr);
            matches.then(|| (name.clone(), ident.clone()))
        })
    }

    fn names(&self) -> Vec<String> {
        self.lock().keys().cloned().collect()
    }

    fn group_resources(&self) -> BTreeSet<GroupResource> {
        self.lock()
            .iter()
            .filter_map(|(name, ident)| {
                ident
                    .cr
                    .as_ref()
                    .map(group_resource)
                    .or_else(|| gr_from_crd_name(name))
            })
            .collect()
    }

    fn take(&self, name: &str) -> Option<CrdIdentity> {
        self.lock().remove(name)
    }
}

/// Child work a control-loop CRD relist deferred (R27 P0-2).
#[derive(Debug, Default)]
struct DeferredCrdWork {
    /// `true` only while a control-loop CRD relist runs (the live CRD watch
    /// is down by construction).
    active: bool,
    /// Terminating source CRDs whose target CRD is still active: their
    /// instance sync, catalog refresh, termination and watcher spawn
    /// ([`finish_terminating_source_crd`]) wait for the live CRD watch.
    terminating: Vec<Value>,
    /// Observed orphan target CRDs (source `404` confirmed) in a group with a
    /// two-part rule: their instance drain waits for the live CRD watch.
    orphans: Vec<Value>,
    /// R28 P1-4: source CRDs (two-part group) whose target holds a STALE
    /// incarnation: the replacement (old incarnation's teardown + re-create)
    /// waits for the live CRD watch AND a refreshed filter — attempting it
    /// under the relist's unresolved sibling rule would only hold it.
    replacements: Vec<Value>,
}

/// Work taken out of a [`CrdRelistDeferral`] by [`run_deferred_crd_work`].
#[derive(Debug, Default)]
struct DeferredItems {
    terminating: Vec<Value>,
    orphans: Vec<Value>,
    replacements: Vec<Value>,
}

/// R27 P0-2: a control-loop CRD relist runs while the live CRD watch is DOWN,
/// so it must never republish a resolved two-part filter rule nor write /
/// prune / spawn a watcher for a child collection — a late CRD making a rule
/// ambiguous in that window would leave the write authorized by obsolete
/// topology. Such work is recorded here and run by
/// [`finish_pending_topology`] only AFTER [`open_crd_stream`] established the
/// live CRD watch.
#[derive(Debug, Default)]
struct CrdRelistDeferral(Mutex<DeferredCrdWork>);

/// Ends the deferral window of [`CrdRelistDeferral::begin`] on drop (error
/// and cancellation paths included); the recorded work is kept.
struct DeferralScope<'a>(&'a CrdRelistDeferral);

impl Drop for DeferralScope<'_> {
    fn drop(&mut self) {
        self.0.lock().active = false;
    }
}

impl CrdRelistDeferral {
    fn lock(&self) -> std::sync::MutexGuard<'_, DeferredCrdWork> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts a relist deferral window, discarding work recorded by an
    /// earlier (superseded) relist.
    fn begin(&self) -> DeferralScope<'_> {
        let mut work = self.lock();
        work.active = true;
        work.terminating.clear();
        work.orphans.clear();
        work.replacements.clear();
        drop(work);
        DeferralScope(self)
    }

    fn is_active(&self) -> bool {
        self.lock().active
    }

    /// Records `crd` (a terminating source CRD) when a relist window is
    /// active; returns whether it was deferred.
    fn defer_terminating(&self, crd: &Value) -> bool {
        let mut work = self.lock();
        if work.active {
            work.terminating.push(crd.clone());
        }
        work.active
    }

    /// Records the orphan target CRD `tgt_crd` when a relist window is active
    /// and its group has a two-part rule; returns whether it was deferred.
    fn defer_orphan(&self, filter: &DiscoveryFilter, tgt_crd: &Value) -> bool {
        let two_part =
            crd_group_name(tgt_crd).is_some_and(|g| filter.has_two_part_rule_for_group(&g));
        let mut work = self.lock();
        let deferred = work.active && two_part;
        if deferred {
            work.orphans.push(tgt_crd.clone());
        }
        deferred
    }

    /// R28 P1-4: records the source CRD `crd` whose target incarnation must be
    /// REPLACED when a relist window is active and its group has a two-part
    /// rule; returns whether it was deferred (nothing was written).
    fn defer_replacement(&self, filter: &DiscoveryFilter, crd: &Value) -> bool {
        let two_part = crd_group_name(crd).is_some_and(|g| filter.has_two_part_rule_for_group(&g));
        let mut work = self.lock();
        let deferred = work.active && two_part;
        if deferred {
            work.replacements.push(crd.clone());
        }
        deferred
    }

    /// R29 P1-1: the child collections of every recorded terminating source
    /// CRD and replacement: owned by the post-watch phase, so the continuous
    /// bootstrap's Phase 3 never syncs them (no child `LIST` before the
    /// first live CRD watch is open).
    fn deferred_group_resources(&self) -> BTreeSet<GroupResource> {
        let work = self.lock();
        work.terminating
            .iter()
            .chain(&work.replacements)
            .filter_map(resource_from_crd_json)
            .map(|r| group_resource(&r))
            .collect()
    }

    /// `true` when deferred child work is recorded (R28 P0-1).
    fn has_work(&self) -> bool {
        let work = self.lock();
        !(work.terminating.is_empty() && work.orphans.is_empty() && work.replacements.is_empty())
    }

    /// Takes every recorded item.
    fn take(&self) -> DeferredItems {
        let mut work = self.lock();
        DeferredItems {
            terminating: core::mem::take(&mut work.terminating),
            orphans: core::mem::take(&mut work.orphans),
            replacements: core::mem::take(&mut work.replacements),
        }
    }

    /// Discards recorded work (its relist was superseded).
    fn discard(&self) {
        let _dropped = self.take();
    }
}

impl MirrorContext {
    /// Snapshot of the currently active filter (reflecting live two-part rule
    /// re-resolution after CRD changes, R20 P0-5).
    fn active_filter(&self) -> DiscoveryFilter {
        self.target
            .active_write_filter()
            .unwrap_or_else(|| self.config.filter.clone())
    }

    /// Books the replay result of ONE object into the held registry:
    /// a clean replay releases it, a pending one — or an error that holds
    /// just this object ([`MirrorError::holds_object`]) — records it with
    /// its reason and lets the caller carry on with the other objects.
    /// Returns whether the object is held now; any other error is returned.
    fn settle(
        &self,
        res: &DiscoveredResource,
        key: &ObjectKey,
        result: Result<Replayed, MirrorError>,
    ) -> Result<bool, MirrorError> {
        match result {
            Ok(Replayed::Clean) => {
                self.held.release(&self.metrics, res, key);
                Ok(false)
            }
            Ok(Replayed::Untouched) => Ok(self.held.contains(res, key)),
            Ok(Replayed::Pending(reason)) => {
                self.held.hold(&self.metrics, res, key, reason);
                Ok(true)
            }
            Err(err) if err.holds_object() => {
                if err.kind() == MirrorErrorKind::Contended {
                    self.metrics.contended_deferrals_total.inc();
                }
                self.held.hold(&self.metrics, res, key, err.to_string());
                Ok(true)
            }
            Err(err) => Err(err),
        }
    }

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

    /// Marks `(group, resource)` as CRD-backed (R19 F2 / F3).
    fn record_custom_gr(&self, gr: GroupResource) {
        let _ = self
            .custom_grs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(gr);
    }

    /// Replaces `custom_grs` with the authoritative live CRD-backed set so
    /// removing a transient target CRD and restoring an aggregated API clears
    /// stale entries (R22 P1-8).
    fn reconcile_custom_grs(&self, authoritative: BTreeSet<GroupResource>) {
        *self
            .custom_grs
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = authoritative;
    }

    /// Clears a single `(group, resource)` from `custom_grs` once live target
    /// and source probes confirm no CRD serves it (R22 P1-8).
    fn clear_custom_gr(&self, gr: &GroupResource) {
        let _ = self
            .custom_grs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(gr);
    }

    /// `true` when `gr` is known to be backed by a CRD (whether or not its
    /// parent CRD has currently converged).
    fn is_custom_gr(&self, gr: &GroupResource) -> bool {
        self.custom_grs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(gr)
    }

    /// Marks an active per-GVR watcher unhealthy so `/readyz` flips to `503`
    /// until a subsequent relist and watch open succeed (R22 P1-9).
    fn mark_watcher_unhealthy(&self, gr: &GroupResource) {
        let mut set = self
            .unhealthy_watchers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if set.insert(gr.clone()) {
            self.metrics
                .unhealthy_watchers
                .set(i64::try_from(set.len()).unwrap_or(i64::MAX));
        }
    }

    /// Clears an active per-GVR watcher's unhealthy flag once relist + watch
    /// open succeed or the watcher exits (R22 P1-9).
    fn clear_watcher_unhealthy(&self, gr: &GroupResource) {
        let mut set = self
            .unhealthy_watchers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if set.remove(gr) {
            self.metrics
                .unhealthy_watchers
                .set(i64::try_from(set.len()).unwrap_or(i64::MAX));
        }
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
    /// A live CRD reconciliation / teardown failed (R4 P1-4) — or the
    /// bootstrap two-part filter refresh did (R28 P1-9); cleared only after a
    /// clean topology pass (CRD reconciliation AND watch handoff succeeded).
    crd_reconcile: Option<String>,
    /// R28 P1-8: a clean CRD watch EOF invalidated the two-part groups (their
    /// writes are refused) and the replacement watch is not open / the groups
    /// are not re-resolved yet: counted, so `/readyz` is `503` meanwhile.
    crd_reresolve: bool,
    /// A live CRD `DELETED` teardown is currently in flight (prevents a
    /// readiness blip back to `200` when `stop_watcher` clears an unhealthy
    /// watcher before `delete_all_target_instances` finishes or errors).
    crd_teardown_in_flight: bool,
}

impl Pending {
    fn count(&self) -> usize {
        self.failures.len()
            + self.missing.len()
            + self.watchers.len()
            + usize::from(self.crd_bootstrap)
            + usize::from(self.crd_reconcile.is_some())
            + usize::from(self.crd_reresolve)
            + usize::from(self.crd_teardown_in_flight)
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
        if self.crd_reresolve {
            parts.push(
                "CRD watch reconnect pending: two-part GVR filter groups fail closed until the replacement watch is open and they are re-resolved".to_owned(),
            );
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
    // Whoever writes the collection next re-evaluates its objects.
    ctx.held.drop_collection(&ctx.metrics, gr);
}

// ---------------------------------------------------------------------------
// Single-writer owner repair routing (R2 P1-5 / P1-6)
// ---------------------------------------------------------------------------

/// Deduplicated queue of dependents awaiting an owner-triggered repair,
/// consumed ONLY by the collection's single writer.
#[derive(Default)]
struct RepairQueue {
    keys: Mutex<BTreeSet<ObjectKey>>,
    /// A relist was requested for the collection's HELD objects (R18): not
    /// an owner repair, and counted separately.
    held_retry: core::sync::atomic::AtomicBool,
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

    /// Asks the writer of `res` (if one is registered) to relist its
    /// collection for the objects it holds.
    fn request_held_retry(&self, res: &DiscoveredResource) {
        let st = self.lock();
        if let Some(reg) = st.queues.get(&group_resource(res)) {
            reg.queue
                .held_retry
                .store(true, core::sync::atomic::Ordering::SeqCst);
            reg.queue.notify.notify_one();
        }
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
/// When a CRD repair reconciles (or confirms absent) a CRD whose child
/// collection was deferred in `pending.watchers`, clears that deferred entry
/// (R20 P2-2).
#[cfg(test)]
async fn drain_repairs_sequentially(ctx: &MirrorContext) -> Result<(), MirrorError> {
    drain_repairs_with_pending(ctx, None).await
}

async fn drain_repairs_with_pending(
    ctx: &MirrorContext,
    mut pending: Option<(&mut Pending, &mut usize)>,
) -> Result<(), MirrorError> {
    for _round in 0..MAX_ONCE_REPAIR_ROUNDS {
        route_owner_repairs(ctx);
        let batch = ctx.repairs.take_deferred();
        if batch.is_empty() {
            return Ok(());
        }
        for (res, key) in batch {
            let repaired = Box::pin(remirror_dependent(ctx, &res, &key)).await;
            let still_held = ctx.settle(&res, &key, repaired)?;
            if !still_held && res.is_crd() {
                if let Some((pend, synced)) = pending.as_mut() {
                    if let Some(child_gr) = gr_from_crd_name(key.name()) {
                        if pend.watchers.remove(&child_gr).is_some() {
                            **synced = synced.saturating_add(1);
                            ctx.metrics
                                .synced_gvrs
                                .set(i64::try_from(**synced).unwrap_or(i64::MAX));
                        }
                    }
                }
            }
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

/// Rounds of [`retry_held_once`] (each must release at least one object).
const MAX_ONCE_HELD_ROUNDS: usize = 4;

/// `--once`, after every collection was replayed (R18 P1-13, R20 P2-2):
/// converges each held object again from the current state of both clusters.
/// What was held only because a prerequisite was mirrored LATER in the same
/// pass — a Pod refused by admission until its ServiceAccount or PriorityClass
/// existed, or a parent CRD whose transient hold cleared — is written now;
/// when a held parent CRD repairs and reconciles its child collection cleanly,
/// its deferred entry is cleared from `pending.watchers` so `--once` can report
/// convergence.
async fn retry_held_once(
    ctx: &MirrorContext,
    pending: &mut Pending,
    synced_gvrs: &mut usize,
) -> Result<(), MirrorError> {
    for _round in 0..MAX_ONCE_HELD_ROUNDS {
        let held = ctx.held.keys();
        if held.is_empty() {
            return Ok(());
        }
        let before = held.len();
        ctx.metrics.held_retries_total.inc();
        for (res, key) in held {
            let retried = Box::pin(remirror_dependent(ctx, &res, &key)).await;
            let still_held = ctx.settle(&res, &key, retried)?;
            if !still_held && res.is_crd() {
                if let Some(child_gr) = gr_from_crd_name(key.name()) {
                    // R20 P2-2: parent CRD repaired (and `finish_once_crd_repair`
                    // reconciled its child collection, or confirmed the CRD gone):
                    // clear its deferred entry from `pending.watchers`.
                    if pending.watchers.remove(&child_gr).is_some() {
                        *synced_gvrs = synced_gvrs.saturating_add(1);
                        ctx.metrics
                            .synced_gvrs
                            .set(i64::try_from(*synced_gvrs).unwrap_or(i64::MAX));
                    }
                }
            }
        }
        Box::pin(drain_repairs_with_pending(
            ctx,
            Some((pending, synced_gvrs)),
        ))
        .await?;
        if ctx.held.keys().len() >= before {
            return Ok(());
        }
    }
    Ok(())
}

/// Re-resolves raw two-part `<group>/<second>` filter rules fresh against
/// complete LIVE discovery + live CRD lists on both clusters, updating the
/// target write gate in place (R20 P0-5, R21 P0-4).
///
/// R25 P0-2: resolution reads ONLY live cluster state. `touched_crds` (a
/// watch event's CRD, a CRD a repair just mirrored) is NEVER ingested into
/// the catalog — an older LIST / event snapshot could otherwise resurrect a
/// vanished CRD's versions into fresh resolution. Its only use is to
/// invalidate the touched two-part groups (one atomic fenced publication with
/// the epoch bump, R25 P0-3) BEFORE any catalog read is awaited, so sibling
/// writers fail closed during the refresh window (R22 P0-3).
///
/// If a previously resolved two-part rule becomes ambiguous (e.g. a late CRD
/// introduces the same token as a served version or plural) or catalog refresh
/// fails, immediately reverts active rules to unresolved raw rules and updates
/// the target write gate so sibling writes in affected groups fail closed.
async fn refresh_filter_for_topology(
    ctx: &MirrorContext,
    touched_crds: &[Value],
) -> Result<DiscoveryFilter, MirrorError> {
    let active = ctx.active_filter();
    if !active.has_two_part_rules() {
        return Ok(active);
    }
    let touched: BTreeSet<String> = touched_crds
        .iter()
        .filter_map(crd_group_name)
        .filter(|group| active.has_two_part_rule_for_group(group))
        .collect();
    if !touched.is_empty() {
        ctx.target
            .modify_write_filter(|f| {
                for group in &touched {
                    f.unresolve_two_part_rules_for_group(group);
                }
            })
            .await;
    }
    let mut filter = ctx.active_filter();
    match resolve_filter_against_clusters(&mut filter, &ctx.source, &ctx.target).await {
        Ok(()) => {
            ctx.target.update_write_filter(filter.clone()).await;
            Ok(filter)
        }
        Err(err) => {
            ctx.target
                .modify_write_filter(DiscoveryFilter::unresolve_two_part_rules)
                .await;
            Err(err)
        }
    }
}

/// R25 P0-1: conservatively invalidates EVERY two-part filter group on
/// `TargetGate` (one fenced publication carrying the epoch bump) the moment
/// CRD knowledge becomes unreliable — the CRD watch broke / expired, or a
/// recovery CRD LIST is about to be awaited. The groups stay unresolved
/// (sibling writes fail closed) until a later SUCCESSFUL live re-resolution;
/// a failing CRD LIST therefore never leaves an obsolete resolved filter in
/// force. Returns the invalidated groups (nothing is published when there
/// are none).
async fn invalidate_all_two_part_groups(ctx: &MirrorContext) -> BTreeSet<String> {
    let groups = ctx.active_filter().two_part_groups();
    if !groups.is_empty() {
        ctx.target
            .modify_write_filter(|f| {
                for group in &groups {
                    f.unresolve_two_part_rules_for_group(group);
                }
            })
            .await;
    }
    groups
}

fn crd_group_name(crd: &Value) -> Option<String> {
    crd.pointer("/spec/group")
        .and_then(Value::as_str)
        .filter(|g| !g.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            extract_identity(crd, false)
                .ok()
                .and_then(|id| gr_from_crd_name(&id.name))
                .map(|(g, _)| g)
        })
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
    /// Converged source CRDs of the CRD phase (R28 P0-1: the post-watch
    /// topology input when the bootstrap deferred child work).
    crds: Vec<Value>,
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
        // R16 P0-2 / R19 F7 / F14 / R20 P1-16: install write filter,
        // configured page limit, max-objects cap, and target-isolation setting
        // directly on the target client.
        let target = target
            .with_write_filter(config.filter.clone())
            .with_list_page_limit(config.list_page_limit)
            .with_max_objects_per_gvr(config.max_objects_per_gvr)
            .with_exclusive_passive_target(
                config.target_isolation == TargetIsolation::ExclusivePassive,
            );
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

    /// Performs a single phased mirror pass (same-cluster guard ->
    /// supported-target preflight -> CRDs -> wait Established -> Namespaces
    /// -> all remaining GVRs + orphan pruning).
    ///
    /// Returns [`MirrorErrorKind::Incomplete`](crate::MirrorErrorKind::Incomplete)
    /// when any non-excluded group/version failed discovery (including a
    /// CRD phase that could not run), any source GVR is not served by
    /// target, owner-reference repairs did not quiesce, or any object is
    /// held back (exclusion conflict, unmet excluded prerequisite, pending
    /// ephemeral containers). Every pending owner-triggered repair is
    /// drained sequentially — each converged from the CURRENT state of both
    /// clusters — before success.
    pub async fn sync_once(&self) -> Result<SyncSummary, MirrorError> {
        // Boxed so the public future stays small for callers.
        Box::pin(self.sync_once_inner()).await
    }

    async fn sync_once_inner(&self) -> Result<SyncSummary, MirrorError> {
        self.config.filter.validate()?;
        ensure_distinct_clusters(&self.source, &self.target).await?;
        let mut config = self.config.clone();
        let mut target = self.target.clone();
        resolve_filter_against_clusters(&mut config.filter, &self.source, &target).await?;
        target.replace_write_filter(config.filter.clone()).await;
        let caps = run_preflight(&self.source, &target, &config).await?;
        let shutdown = ShutdownController::new();
        let ctx = self.build_context(shutdown.signal(), config, target, caps);
        let mut state = Box::pin(run_phased_bootstrap(&ctx, false)).await?;
        Box::pin(drain_repairs_with_pending(
            &ctx,
            Some((&mut state.pending, &mut state.synced_gvrs)),
        ))
        .await?;
        Box::pin(retry_held_once(
            &ctx,
            &mut state.pending,
            &mut state.synced_gvrs,
        ))
        .await?;
        state.pending.publish(&ctx.metrics);
        ctx.metrics
            .synced_gvrs
            .set(i64::try_from(state.synced_gvrs).unwrap_or(i64::MAX));
        let held = ctx.held.describe();
        if !state.pending.is_empty() || held.is_some() {
            let mut parts = Vec::new();
            if !state.pending.is_empty() {
                parts.push(state.pending.describe());
            }
            parts.extend(held);
            return Err(MirrorError::incomplete(format!(
                "mirror pass incomplete: {}",
                parts.join("; ")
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
        self.config.filter.validate()?;
        ensure_distinct_clusters(&self.source, &self.target).await?;
        let mut config = self.config.clone();
        let mut target = self.target.clone();
        resolve_filter_against_clusters(&mut config.filter, &self.source, &target).await?;
        target.replace_write_filter(config.filter.clone()).await;
        let caps = run_preflight(&self.source, &target, &config).await?;
        let shutdown = ShutdownController::new();
        let status_server = match config.status_addr {
            Some(addr) => {
                Some(spawn_status_server(addr, Arc::clone(&self.metrics), shutdown.signal()).await?)
            }
            None => None,
        };

        let mut ctx = self.build_context(shutdown.signal(), config, target, caps);
        ctx.continuous = true;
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
        let mut initial_needs_relist = false;
        let mut invalidated_two_part_groups = BTreeSet::new();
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
                Err(_) => {
                    // R24 P1-6 / R26 P0-1: a failed INITIAL CRD watch open
                    // (e.g. `503`) marks the CRD watcher unhealthy immediately,
                    // invalidates EVERY two-part filter group BEFORE sibling
                    // watchers are spawned, and starts the control loop in
                    // `needs_relist = true` recovery so a fresh CRD relist +
                    // live watch establishment run before two-part writers
                    // re-activate.
                    ctx.mark_watcher_unhealthy(&group_resource(crd_res));
                    ctx.metrics.errors_total.inc();
                    invalidated_two_part_groups = invalidate_all_two_part_groups(&ctx).await;
                    initial_needs_relist = true;
                }
            }
        }
        let deferred_topology = take_bootstrap_deferral(
            &ctx,
            crd_stream.is_some(),
            &mut crd_phase_established,
            &mut state.crds,
        );
        state.pending.crd_bootstrap = !crd_phase_established;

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
            if invalidated_two_part_groups.contains(&res.gvr.group) {
                state.pending.watchers.insert(group_resource(&res), res);
                continue;
            }
            let custom = state.custom_grs.contains(&group_resource(&res));
            spawn_gvr_watcher(&ctx, res, rv, custom);
        }
        state.pending.publish(&ctx.metrics);
        let control = ControlLoop {
            crd: state.crd_phase,
            crd_names: state.crd_names,
            pending: state.pending,
            crd_phase_established,
            initial_stream: crd_stream,
            initial_needs_relist,
            deferred_topology,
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

    fn build_context(
        &self,
        root_shutdown: ShutdownSignal,
        config: MirrorConfig,
        target: TargetClient,
        target_caps: TargetCapabilities,
    ) -> MirrorContext {
        let concurrency = config.max_concurrency.max(1);
        let held = Arc::new(HeldObjects::default());
        self.metrics.attach_held_source(Arc::clone(&held));
        MirrorContext {
            source: self.source.clone(),
            target,
            config: Arc::new(config),
            metrics: Arc::clone(&self.metrics),
            permits: Arc::new(Semaphore::new(concurrency)),
            watchers: Arc::new(WatcherRegistry::new()),
            owners: Arc::new(OwnerTracker::new()),
            repairs: Arc::new(RepairRouter::default()),
            ns_lock: Arc::new(tokio::sync::Mutex::new(())),
            terminating_crs: Arc::new(Mutex::new(BTreeSet::new())),
            custom_grs: Arc::new(Mutex::new(BTreeSet::new())),
            unhealthy_watchers: Arc::new(Mutex::new(BTreeSet::new())),
            crd_idents: Arc::new(CrdIdentities::default()),
            crd_deferral: Arc::new(CrdRelistDeferral::default()),
            held,
            target_caps: Arc::new(target_caps),
            continuous: false,
            root_shutdown,
        }
    }
}

/// R28 P0-1: hands the child work the continuous bootstrap CRD sync deferred
/// to the post-watch phase: with the initial CRD watch open, the bootstrap's
/// converged CRDs become the control loop's deferred topology and the CRD
/// phase is established only by that phase (`/readyz` stays `503` until the
/// work ran); a failed initial watch open discards the work — the recovery
/// relist recomputes it.
fn take_bootstrap_deferral(
    ctx: &MirrorContext,
    watch_open: bool,
    crd_phase_established: &mut bool,
    crds: &mut Vec<Value>,
) -> Option<Vec<Value>> {
    if watch_open && ctx.crd_deferral.has_work() {
        *crd_phase_established = false;
        Some(core::mem::take(crds))
    } else {
        ctx.crd_deferral.discard();
        None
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
        // R28 P0-1: in continuous mode the first live CRD watch opens only
        // AFTER bootstrap, so the bootstrap CRD sync runs inside the same
        // deferral window as a control-loop relist: no terminating-source-CRD
        // child sync / watcher spawn, two-part orphan drain or two-part
        // replacement runs before that watch is open (`start_inner` hands the
        // recorded work to the post-watch phase, or discards it when the open
        // fails). `--once` opens no watch and runs it synchronously.
        let scope = continuous.then(|| ctx.crd_deferral.begin());
        let synced = Box::pin(reconcile_crds_full(ctx, &crd_res, None)).await;
        drop(scope);
        match synced {
            Ok((rv, live)) => {
                crds = live;
                Some((crd_res, rv))
            }
            Err(err) => {
                ctx.metrics.errors_total.inc();
                ctx.crd_deferral.discard();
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
    let (to_sync, custom_grs, mut pending) = Box::pin(prepare_phase3_sync(
        ctx,
        &crds,
        crd_unsynced,
        continuous,
        crd_phase.is_some(),
        crd_error,
    ))
    .await?;

    let (gvr_phases, deferred) = sync_gvrs_bounded(ctx, to_sync).await?;
    for res in deferred {
        pending.watchers.insert(group_resource(&res), res);
    }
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
        crds,
        custom_grs,
        crd_names,
        synced_gvrs,
        pending,
    })
}

/// Phase 3 discovery, two-part filter refresh, and target-CRD classification
/// (R20 P0-3 / P0-5), factored out of [`run_phased_bootstrap`].
async fn prepare_phase3_sync(
    ctx: &MirrorContext,
    crds: &[Value],
    crd_unsynced: bool,
    continuous: bool,
    has_crd_phase: bool,
    crd_error: Option<String>,
) -> Result<(Vec<DiscoveredResource>, BTreeSet<GroupResource>, Pending), MirrorError> {
    let mut filter_unclassified_groups: BTreeSet<String> = BTreeSet::new();
    // R28 P1-9: a failed bootstrap filter refresh is COUNTED pending state
    // (`crd_reconcile`), never only the uncounted `crd_error` diagnostic: a
    // group with nothing to defer into `pending.watchers` would otherwise let
    // `--once` succeed / `/readyz` turn `200` with the filter unclassified.
    // Only a later clean topology pass (`retry_pending`, post-watch phase)
    // clears it.
    let mut topology_failure = None;
    // R25 P0-2: live topology only — the bootstrap CRD list is a snapshot.
    let filter = match refresh_filter_for_topology(ctx, &[]).await {
        Ok(f) => f,
        Err(err) => {
            ctx.metrics.errors_total.inc();
            let cur = ctx.active_filter();
            filter_unclassified_groups = cur.two_part_groups();
            topology_failure = Some(format!(
                "two-part GVR filter refresh failed during bootstrap: {err}"
            ));
            cur
        }
    };
    let mut refreshed = discover_source(&ctx.source, &filter).await?;
    refreshed.apply_crd_version_policy(crds, &filter);
    ctx.owners.set_kinds(refreshed.kind_index());
    let target_gvrs = ctx.target.discover_served_gvrs(&filter).await?;

    let mut pending = Pending {
        failures: core::mem::take(&mut refreshed.failures),
        crd_bootstrap: crd_unsynced || (continuous && has_crd_phase),
        crd_error,
        crd_reconcile: topology_failure,
        ..Pending::default()
    };
    // R4 P1-3 / R5 P1-3 / R20 P0-3: ALWAYS classify target CRD-backed
    // collections independently of whether `customresourcedefinitions` is
    // excluded or the CRD phase synced.
    let mut unclassified = false;
    let crd_backed = match target_crd_group_resources(ctx).await {
        Ok(set) => Some(set),
        Err(err) => {
            ctx.metrics.errors_total.inc();
            unclassified = true;
            let note = format!(
                "target CRD LIST failed (CR-backed collections unclassified, all deferred): {err}"
            );
            // R28 P1-9: counted, like the filter refresh failure above.
            pending.crd_reconcile = Some(match pending.crd_reconcile.take() {
                Some(prev) => format!("{prev}; {note}"),
                None => note,
            });
            None
        }
    };
    let custom_grs = custom_group_resources(crds);
    let held_crd_grs = ctx.held.held_crd_group_resources();
    // R29 P1-1: child collections of CRDs the bootstrap deferred (terminating
    // source CRD / two-part replacement) stay suspended until the post-watch
    // phase runs their work.
    let deferred_grs = ctx.crd_deferral.deferred_group_resources();
    if let Some(set) = crd_backed.as_ref() {
        let mut authoritative = custom_grs.clone();
        authoritative.extend(set.iter().cloned());
        authoritative.extend(held_crd_grs.iter().cloned());
        authoritative.extend(ctx.crd_idents.group_resources());
        ctx.reconcile_custom_grs(authoritative);
    } else {
        for gr in &custom_grs {
            ctx.record_custom_gr(gr.clone());
        }
        for gr in &held_crd_grs {
            ctx.record_custom_gr(gr.clone());
        }
    }
    let mut to_sync = Vec::new();
    for res in refreshed.resources {
        if filter.is_excluded(&res.gvr) {
            continue;
        }
        if !target_gvrs.contains(&res.gvr) {
            pending.missing.insert(res.gvr);
            continue;
        }
        let gr = group_resource(&res);
        let is_crd_backed = custom_grs.contains(&gr)
            || crd_backed.as_ref().is_some_and(|set| set.contains(&gr))
            || ctx.is_custom_gr(&gr);
        let parent_unestablished = is_crd_backed && ctx.crd_idents.find_by_gr(&gr).is_none();
        let group_unclassified = filter.has_unresolved_rule_for_gvr(&res.gvr)
            || filter_unclassified_groups.contains(&res.gvr.group);
        if unclassified
            || group_unclassified
            || held_crd_grs.contains(&gr)
            || deferred_grs.contains(&gr)
            || (crd_unsynced && is_crd_backed)
            || parent_unestablished
        {
            pending.watchers.insert(gr, res);
        } else {
            to_sync.push(res);
        }
    }
    Ok((to_sync, custom_grs, pending))
}

/// `(group, resource)`s served by a target CRD (read-only target `LIST`).
/// Returns empty only when the target genuinely does not serve
/// `apiextensions.k8s.io/v1` (both LIST and discovery return `404`).
async fn target_crd_group_resources(
    ctx: &MirrorContext,
) -> Result<BTreeSet<GroupResource>, MirrorError> {
    let listed = match ctx
        .target
        .list_all_json(
            &crd_gvr(),
            ctx.config.list_page_limit,
            ctx.config.max_objects_per_gvr,
        )
        .await
    {
        Ok(listed) => listed,
        Err(err) if err.client_error().is_some_and(ClientError::is_not_found) => {
            match ctx
                .target
                .get_discovery_json("/apis/apiextensions.k8s.io/v1")
                .await
            {
                Err(disc_err)
                    if disc_err
                        .client_error()
                        .is_some_and(ClientError::is_not_found) =>
                {
                    return Ok(BTreeSet::new());
                }
                _ => return Err(err),
            }
        }
        Err(err) => return Err(err),
    };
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

/// Initial sync of `resources` with bounded concurrency. A collection whose
/// parent CRD changed concurrently mid-Phase-3 (`TargetChanged`) is deferred
/// to `pending.watchers` (never aborting unrelated sibling workers, R20 P0-4);
/// on any other worker error every sibling worker is cancelled AND joined
/// before the error is returned, so no detached writer outlives the failed
/// bootstrap (P2-2).
async fn sync_gvrs_bounded(
    ctx: &MirrorContext,
    resources: Vec<DiscoveredResource>,
) -> Result<(Vec<(DiscoveredResource, String)>, Vec<DiscoveredResource>), MirrorError> {
    let mut set: JoinSet<(DiscoveredResource, Result<String, MirrorError>)> = JoinSet::new();
    for res in resources {
        let task_ctx = ctx.clone();
        set.spawn(async move {
            let outcome = match acquire_permit(&task_ctx).await {
                Ok(_permit) => Box::pin(reconcile_gvr_full(&task_ctx, &res)).await,
                Err(err) => Err(err),
            };
            (res, outcome)
        });
    }

    let mut synced = Vec::new();
    let mut deferred = Vec::new();
    while let Some(joined) = set.join_next().await {
        let (res, outcome) = joined
            .map_err(|e| MirrorError::codec(format!("initial sync worker join error: {e}")))?;
        match outcome {
            Ok(rv) => synced.push((res, rv)),
            Err(err)
                if matches!(
                    err.kind(),
                    MirrorErrorKind::TargetChanged | MirrorErrorKind::Blocked
                ) && ctx.is_custom_gr(&group_resource(&res)) =>
            {
                ctx.metrics.errors_total.inc();
                deferred.push(res);
            }
            Err(err) => {
                set.abort_all();
                while set.join_next().await.is_some() {}
                return Err(err);
            }
        }
    }
    synced.sort_by(|a, b| a.0.gvr.cmp(&b.0.gvr));
    Ok((synced, deferred))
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
    mut pending: Option<&mut Pending>,
) -> Result<(String, Vec<Value>), MirrorError> {
    for _attempt in 0..=MAX_CRD_LIST_RETRIES {
        if let Some(done) = Box::pin(reconcile_crds_pass_with_pending(
            ctx,
            crd_res,
            pending.as_deref_mut(),
        ))
        .await?
        {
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

#[cfg(test)]
async fn reconcile_crds_pass(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
) -> Result<Option<(String, Vec<Value>)>, MirrorError> {
    Box::pin(reconcile_crds_pass_with_pending(ctx, crd_res, None)).await
}

/// One CRD list pass of [`reconcile_crds_full`]; `Ok(None)` when a listed
/// source CRD proved stale (the caller relists).
async fn reconcile_crds_pass_with_pending(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    mut pending: Option<&mut Pending>,
) -> Result<Option<(String, Vec<Value>)>, MirrorError> {
    ctx.metrics.relists_total.inc();
    // R23 P0-2 / R24 P0-2 / R25 P0-1: BEFORE awaiting ANYTHING — the source
    // CRD LIST included — conservatively invalidate every two-part filter
    // group on `TargetGate` (one fenced publication carrying the R23 P0-4
    // global epoch bump) and stop + join the active sibling watchers in
    // those groups. A failing LIST (`503` during CRD-watch recovery) thus
    // returns with the groups still fail-closed: the previous resolved
    // filter never stays in force while CRD knowledge is unavailable.
    let two_part_groups = invalidate_all_two_part_groups(ctx).await;
    if two_part_groups.is_empty() {
        ctx.target.bump_protection_epoch().await;
    } else {
        for active in ctx.watchers.resources() {
            if two_part_groups.contains(&active.gvr.group) {
                let active_gr = group_resource(&active);
                stop_watcher(ctx, &active_gr).await;
                if let Some(p) = pending.as_deref_mut() {
                    p.watchers.insert(active_gr, active);
                }
            }
        }
        if let Some(p) = pending.as_deref() {
            p.publish(&ctx.metrics);
        }
    }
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
    // Re-resolve the rules from CURRENT LIVE topology alone (fresh discovery
    // + CRD reads on both clusters). This relist's `present` snapshot is not
    // yet proven fresh (a listed CRD may already have vanished), so it is
    // NEVER fed into catalog / filter resolution (R24 P0-2, R25 P0-2).
    // R27 P0-2: a control-loop relist runs while the live CRD watch is DOWN:
    // it never republishes a resolved rule — the groups stay fail-closed
    // until `finish_pending_topology` re-resolves them after the watch opens.
    if !two_part_groups.is_empty()
        && !ctx.crd_deferral.is_active()
        && refresh_filter_for_topology(ctx, &[]).await.is_err()
    {
        ctx.metrics.errors_total.inc();
    }

    let result = Box::pin(reconcile_crds_pass_body(
        ctx,
        crd_res,
        present.as_slice(),
        src_listed.resource_version,
    ))
    .await;
    // R24 P0-2: a stale (`Ok(None)`) or failed pass NEVER merges its `present`
    // snapshot into the catalog: the affected groups are re-published
    // conservatively invalidated (overriding anything inside the pass that
    // re-resolved a rule, e.g. a terminating CRD's catalog refresh) and stay
    // so until the next pass re-resolves them from a fresh CRD list.
    if !two_part_groups.is_empty() && !matches!(result, Ok(Some(_))) {
        let _ = invalidate_all_two_part_groups(ctx).await;
    }
    result
}

async fn reconcile_crds_pass_body(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    present: &[Value],
    rv: String,
) -> Result<Option<(String, Vec<Value>)>, MirrorError> {
    // R16 P0-2: a CRD whose replacement / teardown would destroy instances
    // of an excluded GVR is HELD (reported, left untouched); the pass
    // carries on with the other CRDs.
    let mut held = BTreeSet::new();
    // R28 P1-4: replacements queued on the relist deferral: neither waited
    // for nor converged (their child writer stays suspended) — and NOT held.
    let mut deferred = BTreeSet::new();
    for crd in present {
        let key = extract_identity(crd, false)?.key();
        let mirrored = match Box::pin(mirror_crd(ctx, crd_res, crd)).await {
            // R5 P1-5: the snapshot no longer reflects the source.
            Ok(CrdMirrored::Stale) => return Ok(None),
            Ok(CrdMirrored::Deferred) => {
                deferred.insert(key);
                continue;
            }
            Ok(CrdMirrored::Kept | CrdMirrored::Created) => Ok(Replayed::Clean),
            // R18 P0-2: the target CRD changed under a pinned step; decide
            // again from a fresh CRD list.
            Err(err) if err.kind() == MirrorErrorKind::TargetChanged => return Ok(None),
            Err(err) => Err(err),
        };
        if ctx.settle(crd_res, &key, mirrored)? {
            held.insert(key);
        }
    }
    for crd in present {
        let id = extract_identity(crd, false)?;
        if id.is_deleting || held.contains(&id.key()) || deferred.contains(&id.key()) {
            continue;
        }
        let expected = resource_from_crd_json(crd);
        let pinned = ctx.crd_idents.get(&id.name);
        match ctx
            .target
            .wait_crd_established(
                &id.name,
                expected.as_ref(),
                pinned.as_ref().map(CrdIdentity::pin_ref),
                ctx.config.crd_established_timeout,
            )
            .await
        {
            Ok(()) => {}
            // R18 P0-2 / R19 F2: not the incarnation this pass mirrored.
            Err(err) if err.kind() == MirrorErrorKind::TargetChanged => return Ok(None),
            Err(err) => return Err(err),
        }
    }

    // R19 F3: exclude held parent CRDs from the converged set and stop + join
    // any child watcher whose parent CRD is gone OR held.
    let converged: Vec<Value> = present
        .iter()
        .filter(|crd| {
            extract_identity(crd, false)
                .ok()
                .is_none_or(|id| !held.contains(&id.key()) && !deferred.contains(&id.key()))
        })
        .cloned()
        .collect();
    let converged_grs = custom_group_resources(&converged);
    for gr in ctx.watchers.custom_keys() {
        if !converged_grs.contains(&gr) {
            stop_watcher(ctx, &gr).await;
        }
    }

    // Tear down target CRDs whose source CRD is confirmed removed.
    let present_names = crd_name_set(present);
    let Some(tgt_names) = Box::pin(prune_orphan_target_crds(
        ctx,
        crd_res,
        &present_names,
        &mut held,
    ))
    .await?
    else {
        return Ok(None);
    };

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

    ctx.held.retain_collection(&ctx.metrics, crd_res, &held);
    // R19 F3: stop watchers for any held orphan target CRDs too and return ONLY
    // converged CRDs in `present` so Phase 3 / topology suspends child writers
    // of held parent CRDs until they converge.
    let held_grs = ctx.held.held_crd_group_resources();
    for gr in &held_grs {
        stop_watcher(ctx, gr).await;
    }
    Ok(Some((rv, converged)))
}

/// Tears down target CRDs absent from `present_names` (after fresh source `404`
/// confirmation). Returns `Ok(None)` when a replacement or freshly appeared
/// source CRD invalidates the pass and requires a relist.
async fn prune_orphan_target_crds(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    present_names: &BTreeSet<String>,
    held: &mut BTreeSet<ObjectKey>,
) -> Result<Option<BTreeSet<String>>, MirrorError> {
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
        // R27 P0-2: never drain a two-part group's instances while the live
        // CRD watch is down (control-loop relist): deferred until it is open.
        if ctx.crd_deferral.defer_orphan(&ctx.active_filter(), tgt_crd) {
            continue;
        }
        let torn = Box::pin(teardown_target_crd(
            ctx,
            crd_res,
            &id.name,
            CrdPin::observed(tgt_crd),
        ))
        .await;
        let torn = match torn {
            Ok(TornDown::Deleted) => {
                ctx.metrics.orphan_prunes_total.inc();
                Ok(Replayed::Clean)
            }
            Ok(TornDown::NotDeleted) => Ok(Replayed::Clean),
            // R6 P1-4: a different incarnation now holds the name; restart
            // validation from a fresh CRD list pass. R9 P1-2: so does a
            // replacement SOURCE CRD observed after the target vanished.
            Ok(TornDown::Replaced | TornDown::SourcePresent(_)) => return Ok(None),
            Err(err) => Err(err),
        };
        // R16 P0-2: an exclusion conflict holds this CRD only.
        let key = id.key();
        if ctx.settle(crd_res, &key, torn)? {
            held.insert(key);
        }
    }
    Ok(Some(tgt_names))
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
    let applied = match Box::pin(apply_crd_with_provenance(
        ctx, crd_res, crd, &id, src_uid, &crd_ref,
    ))
    .await?
    {
        ProvenanceApply::Applied(applied) => applied,
        ProvenanceApply::Stale => return Ok(CrdMirrored::Stale),
        ProvenanceApply::Deferred => return Ok(CrdMirrored::Deferred),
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
    // R9 P1-3 / R19 F2: retain the mirrored incarnation's identity AND exact
    // observed source-uid annotation by name.
    ctx.crd_idents.record(
        &id.name,
        CrdIdentity {
            target_uid: applied.target_uid().to_owned(),
            source_uid: src_uid.to_owned(),
            observed_annotation: source_uid_annotation(&applied.target).map(str::to_owned),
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
    // R27 P0-2: inside a control-loop CRD relist (live CRD watch down) the
    // instance sync, catalog refresh, termination and watcher spawn below
    // run only after the live CRD watch is open (`finish_pending_topology`).
    // R29 P1-1: reported `Deferred`, so the relist / continuous bootstrap
    // keeps it OUT of its converged set (no Phase 3 child sync before the
    // first live CRD watch); the post-watch phase re-adds it.
    if ctx.crd_deferral.defer_terminating(crd) {
        return Ok(CrdMirrored::Deferred);
    }

    // R3 P1-4: source terminating, target still active.
    Box::pin(finish_terminating_source_crd(
        ctx,
        crd_res,
        &id.name,
        src_uid,
        &crd_ref,
        crd,
        &applied.target,
        derived,
        gr.as_ref(),
    ))
    .await?;
    Ok(mirrored)
}

/// Outcome of [`apply_crd_with_provenance`].
enum ProvenanceApply {
    Applied(Applied),
    /// `crd` is proven stale (nothing written).
    Stale,
    /// R28 P1-4: the stale target incarnation's replacement was queued on the
    /// active relist deferral (nothing written).
    Deferred,
}

/// Runs the bounded provenance-validation loop for [`mirror_crd`].
async fn apply_crd_with_provenance(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    crd: &Value,
    id: &crate::normalize::ObjectIdentity,
    src_uid: &str,
    crd_ref: &ObjectRef,
) -> Result<ProvenanceApply, MirrorError> {
    for attempt in 0..MAX_CRD_PROVENANCE_ATTEMPTS {
        // R5 P1-1: a restart re-verifies the source incarnation first.
        if attempt > 0 && !source_is_current(ctx, crd_ref, src_uid).await? {
            return Ok(ProvenanceApply::Stale);
        }
        // The provenance-verified target CRD object (carries uid, provenance
        // annotation, and resourceVersion for `ApplyPin::Observed`, R18 P0-1).
        let mut expected: Option<Value> = None;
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
            if (foreign || dead || unproven) && !source_is_current(ctx, crd_ref, src_uid).await? {
                return Ok(ProvenanceApply::Stale);
            }
            // R28 P1-4: inside a relist deferral (live CRD watch down) the
            // replacement of a two-part group's stale incarnation is QUEUED —
            // before any teardown, which the relist's unresolved sibling rule
            // would only hold (and every later relist hold again). It runs,
            // re-validating both incarnations, after the watch is open and
            // the filter refreshed (`replace_deferred_crd`).
            if (foreign || dead)
                && ctx
                    .crd_deferral
                    .defer_replacement(&ctx.active_filter(), crd)
            {
                return Ok(ProvenanceApply::Deferred);
            }
            if foreign || dead {
                let stale = CrdPin::TargetUid {
                    target_uid: object_uid(&existing),
                    observed_annotation: annotated,
                    evict_source_uid: annotated.or(retained_src),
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
                        return Ok(ProvenanceApply::Stale);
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
                expected = Some(existing);
            }
        }
        // R25 P1-5 / R26 P1-3: `apply_crd` verifies `source_is_current` on
        // EVERY `ApplyPin::Absent` attempt AFTER target GET, permit
        // acquisition, and owner-ref lookup — immediately before `POST`
        // dispatch — so a source CRD deleted during a stalled target GET or
        // wait is never resurrected onto target.
        let pin = match expected.as_ref() {
            None => ApplyPin::Absent,
            Some(existing) if !object_uid(existing).is_empty() => ApplyPin::Observed(existing),
            // No uid to pin to (never served by a real API server).
            Some(_) => ApplyPin::Unpinned {
                prefer_update: true,
            },
        };
        match Box::pin(apply_crd(ctx, crd_res, crd, pin)).await {
            Ok(Some(done)) => return Ok(ProvenanceApply::Applied(done)),
            Ok(None) => return Ok(ProvenanceApply::Stale),
            Err(err) if err.kind() == MirrorErrorKind::TargetChanged => {}
            Err(err) if err.kind() == MirrorErrorKind::ReplacementRequired => {
                let Some(stale_uid) = err.replacement_target_uid().map(str::to_owned) else {
                    return Err(err);
                };
                // Only the provenance-VERIFIED incarnation may be drained; any
                // other uid restarts validation untouched.
                if let Some(existing) = expected.as_ref().filter(|e| object_uid(e) == stale_uid) {
                    // R28 P1-4: queued like a foreign incarnation above.
                    if ctx
                        .crd_deferral
                        .defer_replacement(&ctx.active_filter(), crd)
                    {
                        return Ok(ProvenanceApply::Deferred);
                    }
                    let ann = source_uid_annotation(existing);
                    let stale = CrdPin::TargetUid {
                        target_uid: object_uid(existing),
                        observed_annotation: ann,
                        evict_source_uid: ann,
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
///
/// R18 P0-2: EVERY step is pinned to the target CRD incarnation `target`
/// that [`mirror_crd`] just wrote ([`TeardownPin`]): the establishment wait
/// only accepts that uid, the instance reconciliation re-checks it after
/// every listed page BEFORE writing or pruning anything of that page, and
/// the termination `DELETE` is bound to it. A CRD that was replaced in
/// between is [`MirrorErrorKind::TargetChanged`]: nothing listed under the
/// replacement is touched and the caller decides again from the current
/// source and target CRDs.
#[allow(clippy::too_many_arguments)]
async fn finish_terminating_source_crd(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    name: &str,
    src_uid: &str,
    crd_ref: &ObjectRef,
    source_crd: &Value,
    target: &Value,
    derived: Option<DiscoveredResource>,
    gr: Option<&GroupResource>,
) -> Result<(), MirrorError> {
    let observed_ann = source_uid_annotation(target);
    let pin = TeardownPin {
        crd_res,
        name,
        pinned_uid: object_uid(target),
        expected_source_uid: observed_ann,
        retained_source_uid: (!src_uid.is_empty()).then_some(src_uid),
    };
    ctx.target
        .wait_crd_established(
            name,
            derived.as_ref(),
            Some(CrdPinRef {
                target_uid: pin.pinned_uid,
                expected_source_uid: observed_ann,
            }),
            ctx.config.crd_established_timeout,
        )
        .await?;
    let filter = refresh_filter_for_topology(ctx, std::slice::from_ref(source_crd)).await?;
    let mut synced_cr: Option<(DiscoveredResource, String)> = None;
    if let Some(cr_res) = derived
        .filter(|r| !filter.is_excluded(&r.gvr) && filter.crd_excluded_gvr(source_crd).is_none())
    {
        if filter.has_unresolved_rule_for_gvr(&cr_res.gvr) {
            return Err(MirrorError::blocked(format!(
                "target CRD {name:?} cannot be marked terminating while its collection {} has an unresolved two-part filter rule",
                cr_res.gvr
            )));
        }
        ctx.record_custom_gr(group_resource(&cr_res));
        // This task becomes the collection's only writer while syncing; the
        // watcher is immediately restored below once target termination lands.
        stop_watcher(ctx, &group_resource(&cr_res)).await;
        ctx.owners.add_kind(&cr_res);
        let _permit = acquire_permit(ctx).await?;
        let (rv, held_count) = Box::pin(reconcile_gvr_pinned(ctx, &cr_res, Some(&pin))).await?;
        // R19 F9: NEVER mark the parent CRD terminating while any contained
        // instance is held (e.g. owning an excluded object or unisolated child
        // write): server-side CRD finalization would delete that instance
        // independently of the mirror's guard.
        if held_count > 0 {
            return Err(MirrorError::blocked(format!(
                "target CRD {name:?} cannot be marked terminating while {held_count} contained instance(s) of {} are held; server-side CRD finalization would delete them",
                cr_res.gvr
            )));
        }
        synced_cr = Some((cr_res, rv));
    }
    // R21 P0-1: enforce exclusion cascade guard and `ExclusivePassive`
    // isolation BEFORE issuing parent CRD `DELETE`, even when the child
    // collection is currently empty — server-side CRD finalization would
    // otherwise delete a child created concurrently after the final empty list.
    ctx.target.guard_delete(crd_ref, target).await?;
    if ctx.config.target_isolation == TargetIsolation::Unverified {
        return Err(MirrorError::blocked(format!(
            "marking target CRD {name:?} (uid {:?}) terminating is held: standard Kubernetes REST cannot atomically fence server-side CRD finalization against concurrent child creation after the final instance list. Pass --exclusive-passive-target ONLY when the target is an isolated passive shadow cluster with no concurrent writers",
            pin.pinned_uid
        )));
    }
    ctx.target
        .mark_terminating_res(crd_res, crd_ref, target, source_crd)
        .await?;
    if let Some(gr) = gr {
        ctx.set_cr_terminating(gr, true);
    }
    if ctx.continuous {
        if let Some((cr_res, rv)) = synced_cr {
            spawn_gvr_watcher(ctx, cr_res, rv, true);
        }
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
    /// R28 P1-4: the target holds a stale incarnation whose replacement was
    /// queued on the active relist deferral; nothing was written. R29 P1-1:
    /// also a terminating source CRD (target still active) whose child sync
    /// + termination were queued on that deferral.
    Deferred,
}

/// Bounded provenance restarts of [`mirror_crd`] (R5 P1-1): four validations
/// plus the two restarts that are pure progress — evicting a vanished
/// retained incarnation (R11 P1-3) and re-verifying the source after a
/// completed teardown (R12 P1-1) — so a normal `evict -> teardown -> apply`
/// replacement never exhausts the budget.
const MAX_CRD_PROVENANCE_ATTEMPTS: usize = 6;

/// Applies a CRD (no termination replay) under a concurrency permit,
/// pinned to the provenance-verified target incarnation (R5 P1-1).
///
/// R26 P1-3: returns `Ok(None)` when `pin` is [`ApplyPin::Absent`] and the
/// live source re-check (run AFTER permit acquisition and owner-ref lookup,
/// immediately before `POST` dispatch) shows the source CRD vanished or was
/// replaced.
async fn apply_crd(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    crd: &Value,
    pin: ApplyPin<'_>,
) -> Result<Option<Applied>, MirrorError> {
    let _permit = acquire_permit(ctx).await?;
    Box::pin(mirror_object_with(ctx, crd_res, crd, pin, false, true)).await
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
    let (stale_uid, observed_annotation) = match stale {
        CrdPin::TargetUid {
            target_uid,
            observed_annotation,
            ..
        } => (target_uid, observed_annotation),
        CrdPin::SourceUid(_) => return Ok(torn),
    };
    let lingering = ctx
        .target
        .get_json_optional(crd_ref)
        .await?
        .is_some_and(|c| {
            object_uid(&c) == stale_uid && source_uid_annotation(&c) == observed_annotation
        });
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

/// Which target `POST`s of one replay re-verify the live source incarnation
/// `src_uid` under the dispatch fence (R27 P1-1): a replacement re-`CREATE`
/// always; with `every_post`, the first create too. `""` cannot be checked.
#[derive(Clone, Copy, Debug)]
struct SourceCheck<'a> {
    src_uid: &'a str,
    every_post: bool,
}

/// R27 P1-1 / P1-2: the live source check a target `POST` runs UNDER the
/// target dispatch fence ([`SourceRecheck`]): the source object under
/// `obj_ref` must still be incarnation `src_uid`.
#[derive(Debug)]
struct LiveSourceUid {
    source: ReadOnlySource,
    obj_ref: ObjectRef,
    src_uid: String,
}

impl SourceRecheck for LiveSourceUid {
    fn still_current(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<bool, MirrorError>> + Send + '_>> {
        Box::pin(async move {
            Ok(self
                .source
                .get_json_optional(&self.obj_ref)
                .await?
                .is_some_and(|cur| object_uid(&cur) == self.src_uid))
        })
    }
}

/// Fresh read-only source `GET`: is `src_uid` still the CURRENT source
/// incarnation named by `crd_ref` (a CRD or any other object)? (`""`
/// cannot be checked: `true`.)
async fn source_is_current(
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

/// Which target CRD incarnation a teardown may touch (R3 P1-1, R19 F1).
#[derive(Copy, Clone, Debug)]
enum CrdPin<'a> {
    /// The target CRD mirrored from this source uid: annotated with exactly
    /// this uid, or — for a legacy target CRD WITHOUT the annotation — only
    /// with a recorded `source uid -> target uid` mapping or a fresh source
    /// `GET` returning `404` (R4 P1-1).
    SourceUid(&'a str),
    /// Exactly the target CRD with `metadata.uid == target_uid` AND
    /// `SOURCE_UID_ANNOTATION == observed_annotation` (distinguishing absent
    /// `None` vs present `Some(s)`, R19 F1). Kept strictly separate from
    /// `evict_source_uid` (which may come from a retained owner mapping when
    /// the target CRD lost its annotation) so an in-place adoption before
    /// `resolve_crd_pin` ALWAYS rejects the pin before the first drain.
    TargetUid {
        target_uid: &'a str,
        observed_annotation: Option<&'a str>,
        evict_source_uid: Option<&'a str>,
    },
}

impl<'a> CrdPin<'a> {
    /// Pin to exactly the observed target CRD `crd` (R6 P1-2, R19 F1).
    fn observed(crd: &'a Value) -> Self {
        let ann = source_uid_annotation(crd);
        CrdPin::TargetUid {
            target_uid: object_uid(crd),
            observed_annotation: ann,
            evict_source_uid: ann,
        }
    }
}

/// Current state of a pinned target CRD.
enum PinState {
    /// The pinned incarnation (exact target uid AND provenance annotation known).
    Pinned(Value),
    /// No target CRD of that name exists.
    Missing,
    /// A different incarnation (different uid OR changed annotation) holds the name.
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
        CrdPin::TargetUid {
            target_uid,
            observed_annotation,
            ..
        } => {
            !target_uid.is_empty()
                && object_uid(&crd) == target_uid
                && source_uid_annotation(&crd) == observed_annotation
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
        PinState::Foreign => return Ok(handle_foreign_crd_pin(ctx, crd_res, name, pin).await),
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
    // R16 P0-2 / R18 P0-4 (the exclusion cascade rule,
    // `TargetClient::guard_delete`): BEFORE the collection watcher is
    // stopped or one instance is listed for deletion, refuse a teardown
    // that could destroy instances of an excluded GVR. The conflict is
    // reported and the CRD and its instances stay untouched.
    let guard_ref = ObjectRef::cluster(crd_res.gvr.clone(), name);
    ctx.target.guard_delete(&guard_ref, &crd).await?;
    // R20 P0-2: under `TargetIsolation::Unverified`, standard Kubernetes REST
    // cannot atomically bind CRD instance draining/teardown to the observed
    // parent CRD provenance: an in-place annotation adoption after a page pin
    // check leaves existing child UIDs intact, so UID-only child deletes could
    // destroy children of the adopted CRD. Hold destructive teardown fail-closed.
    if ctx.config.target_isolation == TargetIsolation::Unverified {
        return Err(MirrorError::blocked(format!(
            "destructive teardown of target CRD {name:?} (uid {:?}) is held: standard Kubernetes REST cannot atomically bind CRD instance draining/teardown to observed parent provenance against concurrent target CRD adoption/replacement. Pass --exclusive-passive-target ONLY when the target is an isolated passive shadow cluster with no concurrent CRD writers",
            object_uid(&crd)
        )));
    }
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
        CrdPin::TargetUid {
            evict_source_uid, ..
        } => evict_source_uid,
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
        expected_source_uid: source_uid_annotation(&crd),
        retained_source_uid: None,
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
    let deleted = match ctx
        .target
        .delete_confirmed(crd_res, None, name, DeletePin::Observed(&crd), &ctx.metrics)
        .await
    {
        Ok(deleted) => deleted,
        // R18 P0-1: target CRD was adopted in place for another source CRD
        // since `resolve_crd_pin`; leave it untouched and restart validation.
        Err(err) if err.kind() == MirrorErrorKind::TargetChanged => {
            evict_replaced_crd(ctx, crd_res, name, &pinned_uid, pinned_src, gr.as_ref()).await;
            return Ok(TornDown::Replaced);
        }
        Err(err) => return Err(err),
    };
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
        Some(cur)
            if object_uid(&cur) == pinned_uid
                && source_uid_annotation(&cur) == source_uid_annotation(&crd) =>
        {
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

/// Handles [`PinState::Foreign`] during [`teardown_target_crd`] (R8 P1-3 /
/// R19 F1): a stale `SourceUid` event is a no-op; a `TargetUid` pin whose
/// target CRD was replaced or adopted in place evicts the old incarnation and
/// returns [`TornDown::Replaced`] before draining any instance.
async fn handle_foreign_crd_pin(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    name: &str,
    pin: CrdPin<'_>,
) -> TornDown {
    match pin {
        CrdPin::SourceUid(_) => TornDown::NotDeleted,
        CrdPin::TargetUid {
            target_uid,
            evict_source_uid,
            ..
        } => {
            let gr = gr_from_crd_name(name);
            evict_replaced_crd(
                ctx,
                crd_res,
                name,
                target_uid,
                evict_source_uid,
                gr.as_ref(),
            )
            .await;
            TornDown::Replaced
        }
    }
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
            evict_source_uid,
            ..
        } => {
            ctx.crd_idents.forget(name, target_uid);
            ctx.owners.forget_target_uid(target_uid, evict_source_uid);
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

/// The exact target CRD incarnation (and optional retained source CRD UID) an
/// instance drain or pinned child pass is bound to (R18 P0-1 / P0-2,
/// R19 F1 / F2, R20 P0-4).
struct TeardownPin<'a> {
    crd_res: &'a DiscoveredResource,
    name: &'a str,
    pinned_uid: &'a str,
    /// Exact `SOURCE_UID_ANNOTATION` expected on the pinned target CRD (`None`
    /// = absent). Checked on EVERY pin verification so an in-place adoption
    /// aborts immediately.
    expected_source_uid: Option<&'a str>,
    /// Retained SOURCE CRD `metadata.uid` (`Some` for child snapshot/watch
    /// writes & prunes, `None` for orphan/stale teardown). Checked against
    /// live source CRD GET on every `ensure` so child writers suspend
    /// immediately when source CRD B replaces A before the CRD control loop
    /// catches up (R20 P0-4).
    retained_source_uid: Option<&'a str>,
}

impl TeardownPin<'_> {
    /// Current state of the pinned CRD: still the pinned incarnation, gone,
    /// or replaced / adopted in place by a DIFFERENT incarnation (R6 P1-4,
    /// R18 P0-1, R19 F1 / F2).
    async fn check(&self, ctx: &MirrorContext) -> Result<PinCheck, MirrorError> {
        let pin = CrdPin::TargetUid {
            target_uid: self.pinned_uid,
            observed_annotation: self.expected_source_uid,
            evict_source_uid: self.expected_source_uid,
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

impl TeardownPin<'_> {
    /// R18 P0-2 / R20 P0-4: `Ok` only while BOTH the pinned target incarnation
    /// still holds the name AND (when `retained_source_uid` is set) the source
    /// CRD still carries that retained source UID; otherwise
    /// [`MirrorErrorKind::TargetChanged`], BEFORE `doing` acts on anything.
    async fn ensure(&self, ctx: &MirrorContext, doing: &str) -> Result<(), MirrorError> {
        match self.check(ctx).await? {
            PinCheck::Pinned => {}
            PinCheck::Gone | PinCheck::Replaced => {
                return Err(MirrorError::target_changed(format!(
                    "target CRD {:?} (uid {:?}) was removed or replaced during {doing}: nothing listed under the CRD that holds the name now was touched",
                    self.name, self.pinned_uid
                )));
            }
        }
        if let Some(expected_src_uid) = self.retained_source_uid.filter(|s| !s.is_empty()) {
            let src_ref = ObjectRef::cluster(self.crd_res.gvr.clone(), self.name);
            if !source_is_current(ctx, &src_ref, expected_src_uid).await? {
                return Err(MirrorError::target_changed(format!(
                    "source parent CRD {:?} is no longer retained source incarnation uid {expected_src_uid:?} during {doing}: suspending child collection until CRD control loop reconciles parent CRD",
                    self.name
                )));
            }
        }
        Ok(())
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
    // R20 P0-2 defense-in-depth: never issue UID-only child deletes during
    // CRD teardown when exclusive passive target isolation is unverified.
    if ctx.config.target_isolation == TargetIsolation::Unverified {
        return Err(MirrorError::blocked(format!(
            "destructive instance drain of {} for target CRD {:?} (uid {:?}) is held: standard Kubernetes REST cannot atomically bind UID-only child deletes to observed parent CRD provenance under Unverified isolation. Pass --exclusive-passive-target ONLY on an isolated passive target",
            res.gvr, pin.name, pin.pinned_uid
        )));
    }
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
/// 3. Replays again what the target's allocator refused only because an
///    orphan pruned in step 2 still held the address (R18 P1-7).
///
/// For custom resources (whose parent CRD is tracked in `ctx.crd_idents`),
/// binds the pass to the parent CRD's `(target_uid, observed_annotation)`
/// incarnation (R19 F2).
///
/// Callers hold a concurrency permit (P2-1).
/// `true` when `gr` is a core (`""`) or upstream built-in reserved resource
/// (`rk_crd::reserved::UPSTREAM`) that Kubernetes/RustKube never allows a CRD
/// to replace or shadow (R22 P0-2).
fn is_unreplaceable_builtin_gr(gr: &GroupResource) -> bool {
    gr.0.is_empty() || rk_crd::reserved::is_builtin_resource(&gr.0, &gr.1, &[])
}

/// Live target CRD classification check (R21 P0-2): for a replaceable
/// non-built-in collection, probes whether a target CRD `<plural>.<group>` now
/// serves this `(group, resource)` (e.g. an aggregated API replaced on target
/// by a CRD while periodic reconciliation is disabled).
/// When present, records `gr` in `ctx.custom_grs` and returns `Ok(true)`.
async fn target_has_crd_for_gr(
    ctx: &MirrorContext,
    gr: &GroupResource,
) -> Result<bool, MirrorError> {
    if is_unreplaceable_builtin_gr(gr) {
        return Ok(false);
    }
    let crd_name = format!("{}.{}", gr.1, gr.0);
    let crd_ref = ObjectRef::cluster(crd_gvr(), &crd_name);
    if ctx.target.get_json_optional(&crd_ref).await?.is_some() {
        ctx.record_custom_gr(gr.clone());
        return Ok(true);
    }
    Ok(false)
}

/// Live CRD-backing check that ALSO reconciles stale `custom_grs` entries when
/// a transient target CRD is removed and an aggregated API is restored
/// (R22 P1-8): returns `Ok(false)` and clears `gr` from `ctx.custom_grs` only
/// when BOTH target and source confirm no CRD serves `gr` (and no parent CRD
/// is held or tracked in `crd_idents`).
async fn is_crd_backed_live(ctx: &MirrorContext, gr: &GroupResource) -> Result<bool, MirrorError> {
    if is_unreplaceable_builtin_gr(gr) {
        return Ok(false);
    }
    if target_has_crd_for_gr(ctx, gr).await? {
        return Ok(true);
    }
    if ctx.is_custom_gr(gr) {
        if ctx.held.is_parent_crd_held(gr) || ctx.crd_idents.find_by_gr(gr).is_some() {
            return Ok(true);
        }
        let crd_name = format!("{}.{}", gr.1, gr.0);
        let crd_ref = ObjectRef::cluster(crd_gvr(), &crd_name);
        if ctx.source.get_json_optional(&crd_ref).await?.is_some() {
            return Ok(true);
        }
        ctx.clear_custom_gr(gr);
    }
    Ok(false)
}

async fn reconcile_gvr_full(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
) -> Result<String, MirrorError> {
    let gr = group_resource(res);
    if ctx.held.is_parent_crd_held(&gr) {
        return Err(MirrorError::blocked(format!(
            "collection {} is suspended while its parent CRD is held",
            res.gvr
        )));
    }
    let parent_ident = ctx.crd_idents.find_by_gr(&gr);
    if parent_ident.is_none() && is_crd_backed_live(ctx, &gr).await? {
        return Err(MirrorError::blocked(format!(
            "custom resource collection {} cannot reconcile until its parent CRD converges",
            res.gvr
        )));
    }
    let crd_res = crd_resource();
    let pin = parent_ident.as_ref().map(|(name, ident)| TeardownPin {
        crd_res: &crd_res,
        name: name.as_str(),
        pinned_uid: ident.target_uid.as_str(),
        expected_source_uid: ident.observed_annotation.as_deref(),
        retained_source_uid: (!ident.source_uid.is_empty()).then_some(ident.source_uid.as_str()),
    });
    let (rv, _held) = Box::pin(reconcile_gvr_pinned(ctx, res, pin.as_ref())).await?;
    Ok(rv)
}

/// Rounds of [`replay_contended`] (each must make progress).
const MAX_ALLOCATION_ROUNDS: usize = 3;

#[cold]
#[inline(never)]
fn unisolated_crd_child_blocked(
    res: &DiscoveredResource,
    key: &ObjectKey,
    parent: &TeardownPin<'_>,
) -> MirrorError {
    MirrorError::blocked(format!(
        "child mutation of {} {key} is held: standard Kubernetes REST cannot atomically bind child writes/prunes to parent CRD {:?} (uid {:?}) against concurrent target CRD replacement. Pass --exclusive-passive-target ONLY when the target is an isolated passive shadow cluster with no concurrent CRD writers",
        res.gvr, parent.name, parent.pinned_uid
    ))
}

#[cold]
#[inline(never)]
fn unisolated_replaceable_route_blocked(res: &DiscoveredResource, key: &ObjectKey) -> MirrorError {
    MirrorError::blocked(format!(
        "mutation of replaceable non-built-in route {} {key} is held: under Unverified target isolation, a client-side CRD GET probe cannot atomically fence a concurrent target switch to a replacement CRD before the write lands. Pass --exclusive-passive-target ONLY when the target is an isolated passive shadow cluster with no concurrent CRD writers",
        res.gvr
    ))
}

/// [`reconcile_gvr_full`] for the instances of a custom resource whose
/// target CRD must stay the incarnation `parent` (R18 P0-2, R19 F2 / F9):
/// * re-checks `parent.ensure` (matching BOTH `uid` AND `source-uid`
///   annotation) after EVERY listed page;
/// * under [`TargetIsolation::Unverified`] (default), holds child mutations
///   that cannot establish atomic parent-incarnation binding at the target
///   BEFORE sending any child `POST`/`PUT`/`DELETE`;
/// * under [`TargetIsolation::ExclusivePassive`], re-verifies `parent.ensure`
///   around every item write/prune;
/// * returns `(rv, held_count)` so [`finish_terminating_source_crd`] can
///   propagate child holds to the parent CRD (R19 F9).
async fn ensure_parent_pin(
    ctx: &MirrorContext,
    parent: Option<&TeardownPin<'_>>,
    doing: &str,
) -> Result<(), MirrorError> {
    if let Some(parent) = parent {
        parent.ensure(ctx, doing).await?;
    }
    Ok(())
}

/// Enforces parent CRD pin / `Unverified` isolation / live target CRD
/// reclassification before one child write or prune (R19 F2, R21 P0-2,
/// R22 P0-2).
///
/// Returns `Ok(Some(err))` when the item must be HELD fail-closed (caller
/// records it in `held` and skips mutation), `Ok(None)` when mutation may
/// proceed, and `Err(...)` when the parent pin changed or target check failed.
async fn check_item_crd_isolation(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    key: &ObjectKey,
    parent: Option<&TeardownPin<'_>>,
    doing: &str,
) -> Result<Option<MirrorError>, MirrorError> {
    if let Some(parent) = parent {
        if ctx.config.target_isolation == TargetIsolation::Unverified {
            return Ok(Some(unisolated_crd_child_blocked(res, key, parent)));
        }
        parent.ensure(ctx, doing).await?;
    } else {
        let gr = group_resource(res);
        if !is_unreplaceable_builtin_gr(&gr) {
            if ctx.config.target_isolation == TargetIsolation::Unverified {
                return Ok(Some(unisolated_replaceable_route_blocked(res, key)));
            }
            if is_crd_backed_live(ctx, &gr).await? {
                return Ok(Some(MirrorError::blocked(format!(
                    "custom resource {} {key} is held: target collection is now backed by a CRD without a converged parent CRD",
                    res.gvr
                ))));
            }
        }
    }
    Ok(None)
}

async fn reconcile_gvr_pinned(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    parent: Option<&TeardownPin<'_>>,
) -> Result<(String, usize), MirrorError> {
    ctx.metrics.relists_total.inc();
    let mut pager = Pager::new(
        ListEndpoint::Source(&ctx.source),
        &res.gvr,
        ctx.config.list_page_limit,
        ctx.config.max_objects_per_gvr,
    );
    let mut source_keys = BTreeSet::new();
    // Objects this pass holds back (R16 P0-2 / P1-6): they never abort the
    // pass, and only they stay in the held registry afterwards.
    let mut held = BTreeSet::new();
    // R18 P1-7: source objects whose address a target object still holds.
    let mut contended: Vec<(Value, MirrorError)> = Vec::new();
    ensure_parent_pin(ctx, parent, "pre-relist parent CRD verification").await?;
    while let Some(chunk) = Box::pin(pager.next_page()).await? {
        if chunk.restarted {
            source_keys.clear();
            held.clear();
            contended.clear();
        }
        ensure_parent_pin(ctx, parent, "instance reconciliation").await?;
        for item in &chunk.items {
            let key = extract_identity(item, res.namespaced)?.key();
            source_keys.insert(key.clone());
            if let Some(err) =
                check_item_crd_isolation(ctx, res, &key, parent, "child instance write").await?
            {
                if ctx.settle(res, &key, Err(err))? {
                    held.insert(key);
                }
                continue;
            }
            let mut replayed = Box::pin(mirror_object(ctx, res, item, ctx.get_first(res)))
                .await
                .map(Replayed::from);
            if !ctx.continuous && matches!(replayed, Ok(Replayed::Untouched)) {
                // R16 P1-7 / R21 P0-3: `--once` has no watch that would deliver
                // what made the listed item stale; converge the key now while
                // keeping the parent CRD pin active.
                // R27 P1-3: carry the stale incarnation's uid so a both-absent
                // outcome evicts its cached owner mapping.
                replayed =
                    Box::pin(converge_key(ctx, res, &key, parent, Some(object_uid(item)))).await;
            }
            ensure_parent_pin(ctx, parent, "post-write parent CRD verification").await?;
            match replayed {
                // Decided after the prune below.
                Err(err) if err.kind() == MirrorErrorKind::AllocationConflict => {
                    contended.push((item.clone(), err));
                }
                replayed => {
                    if ctx.settle(res, &key, replayed)? {
                        held.insert(key);
                    }
                }
            }
        }
    }
    let rv = pager.into_resource_version();
    ensure_parent_pin(ctx, parent, "pre-prune parent CRD verification").await?;
    Box::pin(prune_target_orphans(
        ctx,
        res,
        &source_keys,
        &mut held,
        parent,
    ))
    .await?;
    Box::pin(replay_contended(ctx, res, contended, &mut held, parent)).await?;
    ctx.held.retain_collection(&ctx.metrics, res, &held);
    Ok((rv, held.len()))
}

/// Step 3 of [`reconcile_gvr_pinned`] (R18 P1-7): replays the source
/// objects whose `CREATE` / `UPDATE` the target's allocator refused because
/// ANOTHER target object held their address, now that the collection's
/// confirmed prune has removed every target-only object. Each round must
/// make progress (a freed address can unblock the next object); what is
/// still refused afterwards is held — the address belongs to an object the
/// mirror keeps.
async fn replay_contended(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    mut contended: Vec<(Value, MirrorError)>,
    held: &mut BTreeSet<ObjectKey>,
    parent: Option<&TeardownPin<'_>>,
) -> Result<(), MirrorError> {
    for _round in 0..MAX_ALLOCATION_ROUNDS {
        if contended.is_empty() {
            break;
        }
        let before = contended.len();
        let mut still = Vec::new();
        for (item, _err) in contended.drain(..) {
            if let Some(parent) = parent {
                parent.ensure(ctx, "contended child replay").await?;
            }
            let key = extract_identity(&item, res.namespaced)?.key();
            let replayed = if ctx.continuous {
                Box::pin(mirror_object(ctx, res, &item, true))
                    .await
                    .map(Replayed::from)
            } else {
                Box::pin(converge_key(
                    ctx,
                    res,
                    &key,
                    parent,
                    Some(object_uid(&item)),
                ))
                .await
            };
            match replayed {
                Err(err) if err.kind() == MirrorErrorKind::AllocationConflict => {
                    still.push((item, err));
                }
                replayed => {
                    if ctx.settle(res, &key, replayed)? {
                        held.insert(key);
                    }
                }
            }
        }
        contended = still;
        if contended.len() == before {
            break;
        }
    }
    for (item, err) in contended {
        let key = extract_identity(&item, res.namespaced)?.key();
        if ctx.settle(res, &key, Err(err))? {
            held.insert(key);
        }
    }
    Ok(())
}

async fn prune_target_orphans(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    source_keys: &BTreeSet<ObjectKey>,
    held: &mut BTreeSet<ObjectKey>,
    parent: Option<&TeardownPin<'_>>,
) -> Result<(), MirrorError> {
    let mut pager = Pager::new(
        ListEndpoint::Target(&ctx.target),
        &res.gvr,
        ctx.config.list_page_limit,
        ctx.config.max_objects_per_gvr,
    );
    while let Some(chunk) = Box::pin(pager.next_page()).await? {
        if let Some(parent) = parent {
            parent.ensure(ctx, "instance pruning").await?;
        }
        for item in &chunk.items {
            let key = extract_identity(item, res.namespaced)?.key();
            if source_keys.contains(&key) {
                continue;
            }
            if let Some(err) =
                check_item_crd_isolation(ctx, res, &key, parent, "child instance prune").await?
            {
                if ctx.settle(res, &key, Err(err))? {
                    held.insert(key);
                }
                continue;
            }
            let mut pruned = Box::pin(prune_candidate(ctx, res, item))
                .await
                .map(Replayed::from_pruned);
            if !ctx.continuous && matches!(pruned, Ok(Replayed::Untouched)) {
                // R18 P1-11 / R21 P0-3: `--once` has nothing after this pass.
                // A key that turned out to be live on the source, or whose
                // target object changed under the prune, is converged from the
                // current state of both clusters while keeping the parent CRD
                // pin active so a replacement source CRD's child can never be
                // written under the old target CRD.
                pruned = Box::pin(converge_key(
                    ctx,
                    res,
                    &key,
                    parent,
                    source_uid_annotation(item),
                ))
                .await;
            }
            // R16 P0-2: e.g. a Namespace still holding objects of an
            // excluded GVR is held (reported), not deleted.
            if ctx.settle(res, &key, pruned)? {
                held.insert(key);
            }
        }
    }
    Ok(())
}

/// Outcome of [`prune_candidate`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Pruned {
    /// The observed target incarnation was deleted.
    Deleted,
    /// It was already gone (absent, or another incarnation holds the key).
    Gone,
    /// A source object holds the key: nothing was deleted.
    SourcePresent,
}

impl Replayed {
    /// What an orphan prune settled: only a confirmed delete settles the
    /// key. [`Pruned::SourcePresent`] (a source object holds the key after
    /// all) and [`Pruned::Gone`] (the target object the decision observed
    /// vanished, was replaced or was adopted) decided NOTHING about what is
    /// under the key now — the key's own events converge it in continuous
    /// mode, [`converge_key`] in `--once` (R18 P1-11).
    fn from_pruned(pruned: Pruned) -> Self {
        match pruned {
            Pruned::Deleted => Self::Clean,
            Pruned::Gone | Pruned::SourcePresent => Self::Untouched,
        }
    }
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
) -> Result<Pruned, MirrorError> {
    let id = extract_identity(observed, res.namespaced)?;
    let _ns_guard = if res.is_namespace() {
        Some(ctx.ns_lock.lock().await)
    } else {
        None
    };
    let src_ref = id.object_ref(res.gvr.clone());
    if ctx.source.get_json_optional(&src_ref).await?.is_some() {
        return Ok(Pruned::SourcePresent);
    }
    let deleted = match ctx
        .target
        .delete_confirmed(
            res,
            id.namespace.as_deref(),
            &id.name,
            DeletePin::Observed(observed),
            &ctx.metrics,
        )
        .await
    {
        Ok(deleted) => deleted,
        // R18 P0-1: adopted in place since `observed`; not this decision's
        // object any more.
        Err(err) if err.kind() == MirrorErrorKind::TargetChanged => false,
        Err(err) => return Err(err),
    };
    if !deleted {
        return Ok(Pruned::Gone);
    }
    ctx.metrics.orphan_prunes_total.inc();
    if let Some(src_uid) = source_uid_annotation(observed) {
        ctx.owners.forget_mapping(src_uid);
    }
    ctx.owners.forget_dependent(&res.gvr, &id.key());
    // R4 P1-5: wake every dependent writer now (periodic reconcile may
    // be disabled).
    route_owner_repairs(ctx);
    Ok(Pruned::Deleted)
}

// ---------------------------------------------------------------------------
// Object replay
// ---------------------------------------------------------------------------

/// Outcome of [`mirror_object`].
#[derive(Debug)]
enum Mirrored {
    /// Written to (or already equal on) the provenance-checked target
    /// object.
    Applied(Applied),
    /// The source object is no longer the current source incarnation of its
    /// key and the target object is not proven to be its mirror: nothing
    /// was touched.
    Stale,
}

#[cfg(test)]
impl Mirrored {
    /// The write outcome (`None` for a stale event).
    fn applied(self) -> Option<Applied> {
        match self {
            Self::Applied(applied) => Some(applied),
            Self::Stale => None,
        }
    }
}

/// Bounded restarts of the provenance rule for one object when the target
/// keeps changing between the observation and the pinned write.
const MAX_OBJECT_PROVENANCE_ATTEMPTS: usize = 4;

/// Base pause before [`mirror_object`] restarts the provenance rule after
/// the target object changed under a pinned write: doubled per attempt, plus
/// up to as much again of random jitter (at most ~280 ms over all restarts),
/// so a live target-side writer — a Node heartbeat, a node-lifecycle taint,
/// a status controller — gets a window to settle instead of being raced by
/// back-to-back re-reads.
const OBJECT_PROVENANCE_BACKOFF: Duration = Duration::from_millis(20);

/// The pause before provenance restart `attempt + 1` (see
/// [`OBJECT_PROVENANCE_BACKOFF`]).
fn provenance_backoff(attempt: usize) -> Duration {
    use std::hash::BuildHasher as _;
    let shift = u32::try_from(attempt).unwrap_or(u32::MAX).min(4);
    let base = OBJECT_PROVENANCE_BACKOFF.saturating_mul(1_u32 << shift);
    let span = u64::try_from(base.as_millis()).unwrap_or(u64::MAX);
    // Per-call random keys: no extra dependency, different on every pause.
    let noise = std::collections::hash_map::RandomState::new().hash_one(attempt);
    base.saturating_add(Duration::from_millis(noise % span.saturating_add(1)))
}

/// # The provenance rule for ordinary (non-CRD) objects (R16 P0-1)
///
/// EVERY write and EVERY delete of a non-CRD target object — a watch
/// `ADDED` / `MODIFIED` / `DELETED`, an item of a list pass, an
/// owner-triggered repair, the missing-Namespace helper, an orphan prune —
/// goes through [`mirror_object`], [`replay_confirmed_delete`] or
/// [`prune_candidate`], and so through this one rule (CRDs follow the same
/// rule in [`mirror_crd`], plus instance teardown).
///
/// A source event carries the uid `E` of the source incarnation it is
/// about. Watch events are buffered, so `E` may be long gone and its key
/// reused by a live source object when the event is replayed. With `T` the
/// target object observed under the event's key:
///
/// 1. **`T` absent.** A write may only `POST` ([`ApplyPin::Absent`]): it can
///    create, never overwrite; an `AlreadyExists` restarts the rule. A
///    delete has nothing to do.
/// 2. **`T` proven to mirror `E`** — annotated with source uid `E`, or
///    unannotated with a recorded `E -> T.uid` mapping (this function) — and
///    not terminating under a live `E`: the event is about `T`. A write
///    updates `T`; a delete removes it.
/// 3. **Otherwise the provenance is ambiguous or conflicting** — `T` is
///    unannotated and unmapped, annotated with ANOTHER source uid, or
///    terminating while `E` is live — and the event alone decides nothing.
///    The CURRENT source object does, through a fresh `GET` issued AFTER
///    `T` was observed:
///    * a **write** proceeds only when the source object under the key is
///      still incarnation `E`: `T` is then adopted (unannotated) or
///      replaced (another incarnation). Otherwise the event is stale and
///      `T` is left untouched ([`Mirrored::Stale`]);
///    * a **delete** proceeds only when the key is `404` on the source: `T`
///      is the leftover of a deleted object (the dedicated-target contract
///      prunes it). While ANY source object holds the key, `T` is left
///      untouched — that object's own events, or the next list pass,
///      reconcile it.
/// 4. **The decision is bound to the `T` it observed.** A write carries
///    `T`'s `resourceVersion` and is pinned to its uid
///    ([`ApplyPin::Observed`]); a delete carries its uid AND
///    `resourceVersion` ([`DeletePin::Observed`]). "Changed" means another
///    uid OR the same uid with another source-uid annotation (an in-place
///    adoption, R18 P0-1 — the retry rule of `target.rs`): then nothing
///    lands on the object and the rule restarts from the observation
///    (bounded by [`MAX_OBJECT_PROVENANCE_ATTEMPTS`], with a jittered
///    [`provenance_backoff`] between restarts).
/// 5. **A target that never holds still is DEFERRED, not fatal.** When every
///    bounded restart found the target changed again (a live target-side
///    writer racing the replay), the object is
///    [`MirrorErrorKind::Contended`]: held like a blocked object (`/readyz`
///    `503`, re-tried by the held-object relist with backoff and by its own
///    next watch event, `--once` `Incomplete`) while the pass carries on.
///    Deferral never relaxes rules 1–4: every write that did land went to the
///    incarnation its own validation proved, and the retry decides afresh.
///
/// An event without a uid (never produced by a real API server) cannot be
/// reasoned about: its write keeps the pre-R17 create-or-update behaviour
/// and its delete is treated as rule 3.
///
/// Returns `true` when `target` is proven to mirror source incarnation
/// `src_uid` (rule 2, first half).
fn proven_mirror_of(ctx: &MirrorContext, src_uid: &str, target: &Value) -> bool {
    !src_uid.is_empty()
        && match source_uid_annotation(target) {
            Some(have) => have == src_uid,
            None => mapped_to_target(ctx, src_uid, target),
        }
}

/// Mirrors one source object into target under the provenance rule
/// ([`proven_mirror_of`]):
/// * stamps the source-UID annotation (incarnation identity, P1-6),
/// * translates `ownerReferences[].uid` to target owner UIDs (P1-5),
/// * create/update/replace + `/status` replay (incl. status clearing, P1-7),
/// * for a terminating source object, issues a normal (finalizer-preserving)
///   target `DELETE` so target enters the same terminating state (P1-8),
/// * registers the dependent and publishes this object's own source->target
///   uid mapping atomically with respect to each other (R2 P1-5), then
///   routes every resulting dependent repair to the dependent collection's
///   single writer (R2 P1-6) — never writing a dependent from this task.
///
/// `prefer_update` only chooses whether the target is looked up before the
/// first write; without it the write is a `POST` that cannot overwrite.
async fn mirror_object(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    source_obj: &Value,
    prefer_update: bool,
) -> Result<Mirrored, MirrorError> {
    let id = extract_identity(source_obj, res.namespaced)?;
    let src_uid = object_uid(source_obj);
    if src_uid.is_empty() {
        let pin = ApplyPin::Unpinned { prefer_update };
        return match Box::pin(mirror_object_with(ctx, res, source_obj, pin, true, false)).await? {
            Some(applied) => Ok(Mirrored::Applied(applied)),
            None => Ok(Mirrored::Stale),
        };
    }
    let obj_ref = id.object_ref(res.gvr.clone());
    let mut look = prefer_update || TargetClient::looks_up_first(res);
    let mut last_change = None;
    for attempt in 0..MAX_OBJECT_PROVENANCE_ATTEMPTS {
        if attempt > 0 {
            tokio::time::sleep(provenance_backoff(attempt - 1)).await;
        }
        let observed = if look {
            ctx.target.get_json_optional(&obj_ref).await?
        } else {
            None
        };
        if let Some(target) = observed.as_ref() {
            // Rule 3: ambiguous or conflicting provenance.
            let dead = object_is_deleting(target) && !id.is_deleting;
            if (dead || !proven_mirror_of(ctx, src_uid, target))
                && !source_is_current(ctx, &obj_ref, src_uid).await?
            {
                return Ok(Mirrored::Stale);
            }
        }
        // Rule 4 (rule 1 for an absent target).
        let pin = match observed.as_ref() {
            None => ApplyPin::Absent,
            // No uid to pin to (never served by a real API server).
            Some(target) if object_uid(target).is_empty() => ApplyPin::Unpinned {
                prefer_update: true,
            },
            Some(target) => ApplyPin::Observed(target),
        };
        // R26 P1-4: on any `TargetChanged` retry (`attempt > 0`) or for a
        // terminating source object (`id.is_deleting`), re-verify on the live
        // source immediately before an `ApplyPin::Absent` POST so finalized or
        // vanished objects (e.g. a Pod finalizing during `replace_incarnation`)
        // are never recreated from a stale event.
        let verify_source_before_create = attempt > 0 || id.is_deleting;
        match Box::pin(mirror_object_with(
            ctx,
            res,
            source_obj,
            pin,
            true,
            verify_source_before_create,
        ))
        .await
        {
            Ok(Some(applied)) => return Ok(Mirrored::Applied(applied)),
            Ok(None) => return Ok(Mirrored::Stale),
            // A target incarnation appeared, vanished or was replaced after
            // the observation: decide again on what is there now.
            Err(err) if err.kind() == MirrorErrorKind::TargetChanged => {
                look = true;
                last_change = Some(err);
            }
            Err(err) => return Err(err),
        }
    }
    // Rule 5: defer this one object; never abort the pass over it.
    Err(object_kept_changing(&obj_ref, last_change.as_ref()))
}

/// Rule 5 of [`proven_mirror_of`]: the [`MirrorErrorKind::Contended`] hold
/// of an object whose target kept changing under every bounded attempt.
#[cold]
#[inline(never)]
fn object_kept_changing(obj_ref: &ObjectRef, last: Option<&MirrorError>) -> MirrorError {
    let last = last.map_or_else(String::new, |err| format!(" (last: {})", err.message()));
    MirrorError::contended(format!(
        "target object {obj_ref:?} kept changing during {MAX_OBJECT_PROVENANCE_ATTEMPTS} provenance validations{last}; deferred to the held-object retry and the live watch"
    ))
}

/// The write half of [`mirror_object`], on the target incarnation `pin`
/// selects, with control over replaying a source termination
/// (`replay_termination = false` is used by [`mirror_crd`], which
/// sequences the CRD termination itself, R3 P1-4). Callers have already
/// applied the provenance rule ([`mirror_object`] / [`mirror_crd`]).
async fn mirror_object_with(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    source_obj: &Value,
    pin: ApplyPin<'_>,
    replay_termination: bool,
    verify_source_before_create: bool,
) -> Result<Option<Applied>, MirrorError> {
    let id = extract_identity(source_obj, res.namespaced)?;
    // R19 F10: enforce the shipped server's bootstrap Service restart
    // invariants (`default/kubernetes` singleton `clusterIPs` + `type ==
    // ClusterIP`, `kube-system/kube-dns`) before EVERY replay, not only at
    // startup preflight.
    if res.gvr.group.is_empty() && res.gvr.resource == "services" {
        if let Some(ns) = id.namespace.as_deref() {
            if let Some(inv) = ctx
                .target_caps
                .bootstrap_services
                .get(&(ns.to_owned(), id.name.clone()))
            {
                if let Err(reason) =
                    validate_bootstrap_service_replay(ns, &id.name, source_obj, inv)
                {
                    return Err(MirrorError::blocked(reason));
                }
            }
        }
    }
    let mut desired = source_obj.clone();
    stamp_source_uid(&mut desired);
    let owner_uses = translate_owner_refs(
        &ctx.owners,
        &ctx.target,
        &mut desired,
        id.namespace.as_deref(),
    )
    .await?;

    // R27 P1-1: any replay that turns into a replacement (target `DELETE` /
    // finalizer strip, then re-`CREATE`) ALWAYS re-checks the source under
    // the dispatch fence before that `POST`; a first create does so only when
    // the caller asks (provenance retry, terminating source, CRDs).
    let source_check = SourceCheck {
        src_uid: object_uid(source_obj),
        every_post: verify_source_before_create,
    };
    let applied = Box::pin(apply_with_namespace_guard(
        ctx,
        res,
        &desired,
        pin,
        source_check,
    ))
    .await;
    let applied = match applied {
        Ok(Some(applied)) => applied,
        Ok(None) => return Ok(None),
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
            .mark_terminating_res(res, &obj_ref, &applied.target, &desired)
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
    Ok(Some(applied))
}

/// Re-mirrors one dependent from the CURRENT state of both clusters after
/// its owner's target UID became known or changed. Only used by `--once`,
/// sequentially after the initial sync (no live watch stream exists, so no
/// older buffered event can follow it); live writers relist instead
/// (R3 P1-6).
async fn remirror_dependent(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    key: &ObjectKey,
) -> Result<Replayed, MirrorError> {
    if res.is_crd() {
        let obj_ref = ObjectRef::cluster(res.gvr.clone(), key.name());
        let current = ctx.source.get_json_optional(&obj_ref).await?;
        // R4 P1-8: a CRD dependent is repaired through `mirror_crd` — the
        // same instance-sync and uid-pinned termination sequencing as
        // bootstrap — never the generic object path. R8 P1-2: an initial
        // `404` takes the SAME confirmed-removal path (observe target ->
        // recheck source -> pinned teardown).
        Box::pin(repair_crd_once(ctx, res, key, &obj_ref, current)).await?;
        return Ok(Replayed::Clean);
    }
    // R19 F2 / F3: never allow a held-object retry or dependent repair to
    // bypass parent CRD convergence, held-CRD suspension, or target-isolation
    // checks for a custom resource collection.
    let gr = group_resource(res);
    if ctx.held.is_parent_crd_held(&gr) {
        return Err(MirrorError::blocked(format!(
            "custom resource {} {key} is held while its parent CRD is held",
            res.gvr
        )));
    }
    let parent_ident = ctx.crd_idents.find_by_gr(&gr);
    if parent_ident.is_some() || is_crd_backed_live(ctx, &gr).await? {
        let Some((crd_name, ident)) = parent_ident else {
            return Err(MirrorError::blocked(format!(
                "custom resource {} {key} is held until its parent CRD converges",
                res.gvr
            )));
        };
        let crd_res = crd_resource();
        let pin = TeardownPin {
            crd_res: &crd_res,
            name: crd_name.as_str(),
            pinned_uid: ident.target_uid.as_str(),
            expected_source_uid: ident.observed_annotation.as_deref(),
            retained_source_uid: (!ident.source_uid.is_empty())
                .then_some(ident.source_uid.as_str()),
        };
        if ctx.config.target_isolation == TargetIsolation::Unverified {
            return Err(unisolated_crd_child_blocked(res, key, &pin));
        }
        pin.ensure(ctx, "held/dependent CR repair").await?;
        let replayed = Box::pin(converge_key(ctx, res, key, Some(&pin), None)).await?;
        pin.ensure(ctx, "post-repair parent CRD verification")
            .await?;
        return Ok(replayed);
    }
    Box::pin(converge_key(ctx, res, key, None, None)).await
}

/// Converges ONE key of a non-CRD collection from the CURRENT state of both
/// clusters (R16 P1-7, R21 P0-3). `--once` only: nothing runs after it, so it
/// may never leave a known divergence behind. Each round observes the target
/// object first and only then reads the source:
/// * source present: validates `parent` AFTER reading the fresh source child
///   and before writing, then mirrors through the provenance rule
///   ([`mirror_object`]; a replacement is reconciled) and re-checks `parent`;
/// * source `404`: validates `parent` and prunes the target object observed
///   BEFORE that read pinned to its uid ([`prune_candidate`]) — a vanished
///   source object never merely unlinks the owner index.
///
/// A source or target that changed in between restarts the round (bounded);
/// a key that keeps changing is [`MirrorErrorKind::Incomplete`], never
/// success.
///
/// R27 P1-3: `stale_src_uid` is the source incarnation whose replay just
/// proved stale (the caller's listed item); every source uid of the key that
/// is proven gone — it, and any incarnation this function reads and then
/// finds stale — has its cached OWNER mapping evicted once both sides are
/// absent, and the resulting dependent repairs are routed, so `--once`
/// repairs the dependents of a finalized owner before finishing.
async fn converge_key(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    key: &ObjectKey,
    parent: Option<&TeardownPin<'_>>,
    stale_src_uid: Option<&str>,
) -> Result<Replayed, MirrorError> {
    let obj_ref = if key.namespace().is_empty() {
        ObjectRef::cluster(res.gvr.clone(), key.name())
    } else {
        ObjectRef::namespaced(res.gvr.clone(), key.namespace(), key.name())
    };
    let mut gone_src_uids: Vec<String> = stale_src_uid
        .filter(|uid| !uid.is_empty())
        .map(str::to_owned)
        .into_iter()
        .collect();
    for _attempt in 0..MAX_OBJECT_PROVENANCE_ATTEMPTS {
        if let Some(err) = check_item_crd_isolation(
            ctx,
            res,
            key,
            parent,
            "pre-converge parent CRD verification",
        )
        .await?
        {
            return Err(err);
        }
        let observed = ctx.target.get_json_optional(&obj_ref).await?;
        match ctx.source.get_json_optional(&obj_ref).await? {
            Some(obj) => {
                // R21 P0-3: validate the parent CRD pin AFTER reading the fresh
                // source child and BEFORE mirroring it so a child of a
                // replacement source CRD B can never be written under target
                // CRD A.
                ensure_parent_pin(ctx, parent, "pre-write fresh child convergence").await?;
                match Box::pin(mirror_object(ctx, res, &obj, true)).await? {
                    Mirrored::Applied(applied) => {
                        ensure_parent_pin(ctx, parent, "post-write fresh child convergence")
                            .await?;
                        // R28 P1-6: the key was REUSED by `obj`'s incarnation —
                        // every OTHER gone incarnation is confirmed obsolete
                        // (target replaced, source key reused): evict its
                        // owner mapping and route the dependent repairs, so a
                        // dependent translated to its dead target uid is
                        // repaired before `--once` reports success.
                        let live_uid = object_uid(&obj);
                        gone_src_uids.retain(|uid| uid != live_uid);
                        forget_gone_owner_mappings(ctx, &gone_src_uids);
                        return Ok(Mirrored::Applied(applied).into());
                    }
                    // Replaced or finalized on source since that read.
                    Mirrored::Stale => gone_src_uids.push(object_uid(&obj).to_owned()),
                }
            }
            None => {
                let Some(observed) = observed else {
                    // R22 P1-10: verify the parent CRD pin AFTER reading both
                    // sides absent so `--once` never returns `Clean` when a
                    // replacement source parent CRD raced with the read.
                    ensure_parent_pin(ctx, parent, "post-read absent child convergence").await?;
                    ctx.owners.forget_dependent(&res.gvr, key);
                    forget_gone_owner_mappings(ctx, &gone_src_uids);
                    return Ok(Replayed::Clean);
                };
                ensure_parent_pin(ctx, parent, "pre-prune fresh child convergence").await?;
                if Box::pin(prune_candidate(ctx, res, &observed)).await? == Pruned::Deleted {
                    ensure_parent_pin(ctx, parent, "post-prune fresh child convergence").await?;
                    // R28 P1-6: source absent and its target pruned: every
                    // gone incarnation is obsolete on both clusters too.
                    forget_gone_owner_mappings(ctx, &gone_src_uids);
                    return Ok(Replayed::Clean);
                }
                // Recreated on source, or the target changed: look again.
            }
        }
    }
    Err(MirrorError::incomplete(format!(
        "{obj_ref:?} kept changing on source or target during {MAX_OBJECT_PROVENANCE_ATTEMPTS} convergence rounds"
    )))
}

/// R27 P1-3: evicts the cached owner mapping of every source incarnation
/// `gone_src_uids` (proven gone on BOTH clusters) and routes the dependent
/// repairs that queues, so `--once` re-mirrors each dependent that still
/// references the finalized owner's target uid before it finishes.
fn forget_gone_owner_mappings(ctx: &MirrorContext, gone_src_uids: &[String]) {
    for uid in gone_src_uids.iter().filter(|uid| !uid.is_empty()) {
        ctx.owners.forget_mapping(uid);
    }
    route_owner_repairs(ctx);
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
                let done = async {
                    if Box::pin(mirror_crd(ctx, crd_res, &obj)).await? == CrdMirrored::Stale {
                        return Ok::<bool, MirrorError>(false);
                    }
                    Box::pin(finish_once_crd_repair(ctx, key, &obj)).await?;
                    Ok(true)
                };
                match Box::pin(done).await {
                    Ok(true) => return Ok(()),
                    Ok(false) => {}
                    // R18 P0-2: the target CRD changed under a pinned step;
                    // decide again from the current source CRD.
                    Err(err) if err.kind() == MirrorErrorKind::TargetChanged => {}
                    Err(err) => return Err(err),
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
    // R18 P0-2 / R19 F2: pinned to the EXACT incarnation (uid + source-uid
    // annotation) this repair mirrored.
    let pinned = ctx.crd_idents.get(key.name());
    ctx.target
        .wait_crd_established(
            key.name(),
            expected.as_ref(),
            pinned.as_ref().map(CrdIdentity::pin_ref),
            ctx.config.crd_established_timeout,
        )
        .await?;
    let filter = refresh_filter_for_topology(ctx, std::slice::from_ref(crd)).await?;
    if let Some(cr_res) =
        expected.filter(|r| !filter.is_excluded(&r.gvr) && filter.crd_excluded_gvr(crd).is_none())
    {
        if filter.has_unresolved_rule_for_gvr(&cr_res.gvr) {
            return Err(MirrorError::blocked(format!(
                "repaired CRD {:?} child collection {} has an unresolved two-part filter rule",
                key.name(),
                cr_res.gvr
            )));
        }
        ctx.owners.add_kind(&cr_res);
        let _permit = acquire_permit(ctx).await?;
        let crd_res = crd_resource();
        let pin = pinned.as_ref().map(|ident| TeardownPin {
            crd_res: &crd_res,
            name: key.name(),
            pinned_uid: ident.target_uid.as_str(),
            expected_source_uid: ident.observed_annotation.as_deref(),
            retained_source_uid: (!ident.source_uid.is_empty())
                .then_some(ident.source_uid.as_str()),
        });
        let (_rv, _held) = Box::pin(reconcile_gvr_pinned(ctx, &cr_res, pin.as_ref())).await?;
    }
    Ok(())
}

/// Applies an object to target, transparently mirroring its namespace first if
/// a newly created namespace raced ahead on the namespaced object's watch stream.
///
/// R16 P0-2: when `v1/namespaces` is excluded the mirror never creates a
/// Namespace; a missing one is an unmet prerequisite and the object is held
/// ([`MirrorErrorKind::Blocked`]) until an operator creates it on the target.
async fn apply_with_namespace_guard(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    desired: &Value,
    pin: ApplyPin<'_>,
    source_check: SourceCheck<'_>,
) -> Result<Option<Applied>, MirrorError> {
    // R18 P1-14 / R19 F13: with `v1/namespaces` excluded the Namespace is a
    // prerequisite only an operator can provide.
    // 1. Check GET first for a clear missing-Namespace diagnostic.
    // 2. If the target does NOT enforce `NamespaceLifecycle` admission (proved
    //    at preflight), HOLD the write even after a positive GET: otherwise a
    //    Namespace deleted between GET and POST would leave an orphaned child
    //    in an absent Namespace on a permissive target.
    if res.namespaced && ctx.target.write_excluded(&namespace_gvr()) {
        let id = extract_identity(desired, true)?;
        if let Some(ns) = id.namespace.as_deref().filter(|ns| !ns.is_empty()) {
            let ns_ref = ObjectRef::cluster(namespace_gvr(), ns);
            if ctx.target.get_json_optional(&ns_ref).await?.is_none() {
                return Err(missing_excluded_namespace(res, ns, &id.name));
            }
            if !ctx.target_caps.namespace_lifecycle {
                return Err(MirrorError::blocked(format!(
                    "{} {ns}/{} cannot be mirrored while v1/namespaces is excluded (--exclude-gvr): the target does not enforce NamespaceLifecycle admission, so Namespace {ns:?} existence cannot be verified before the write. Enable NamespaceLifecycle on the target or stop excluding v1/namespaces",
                    res.kind, id.name
                )));
            }
            // R20 P1-12: even genuine `NamespaceLifecycle` admission checks
            // Namespace state BEFORE the child storage write and is not atomic
            // against concurrent Namespace finalization on a shared target.
            // Require `TargetIsolation::ExclusivePassive` in addition to
            // verified `NamespaceLifecycle` before writing into an excluded
            // Namespace.
            if ctx.config.target_isolation != TargetIsolation::ExclusivePassive {
                return Err(MirrorError::blocked(format!(
                    "{} {ns}/{} is held while v1/namespaces is excluded (--exclude-gvr): NamespaceLifecycle admission is non-atomic with storage writes under concurrent Namespace removal on a shared target. Pass --exclusive-passive-target ONLY when the target is an isolated passive shadow cluster with no concurrent Namespace deletion, or stop excluding v1/namespaces",
                    res.kind, id.name
                )));
            }
        }
    }
    // R26 P1-3 / P1-4, R27 P1-1 / P1-2: the live source incarnation is
    // re-verified UNDER the target dispatch fence immediately before the
    // re-`CREATE` of a replacement after its successful target `DELETE` and,
    // with `every_post`, before the first create too — never before a fence
    // wait a filter publication could stretch.
    let target = source_checked_target(ctx, res, desired, source_check)?;
    match target
        .apply_object_pinned(res, desired, pin, &ctx.metrics)
        .await
    {
        Ok(applied) => Ok(Some(applied)),
        Err(err) if err.kind() == MirrorErrorKind::SourceChanged => Ok(None),
        Err(err) if res.namespaced && err.client_error().is_some_and(ClientError::is_not_found) => {
            let id = extract_identity(desired, true)?;
            let Some(ns) = id.namespace.as_deref() else {
                return Err(err);
            };
            if ctx.target.write_excluded(&namespace_gvr()) {
                let ns_ref = ObjectRef::cluster(namespace_gvr(), ns);
                if ctx.target.get_json_optional(&ns_ref).await?.is_some() {
                    return Err(err);
                }
                return Err(missing_excluded_namespace(res, ns, &id.name));
            }
            ensure_namespace_mirrored(ctx, ns).await?;
            // R28 P1-5: the source may have finalized while the Namespace
            // repair was awaited: the retry ALWAYS re-verifies the live source
            // incarnation under the dispatch fence before its `POST` (also on
            // attempt zero of an active source object, where the first `POST`
            // did not) — a finalized object is never recreated.
            let retry = source_checked_target(
                ctx,
                res,
                desired,
                SourceCheck {
                    every_post: true,
                    ..source_check
                },
            )?;
            match retry
                .apply_object_pinned(res, desired, pin, &ctx.metrics)
                .await
            {
                Ok(applied) => Ok(Some(applied)),
                Err(err) if err.kind() == MirrorErrorKind::SourceChanged => Ok(None),
                Err(err) => Err(err),
            }
        }
        Err(err) => Err(err),
    }
}

/// The target handle a replay's `POST`s go through: with a non-empty
/// `source_check.src_uid` it re-verifies the live source incarnation under
/// the dispatch fence ([`TargetClient::with_source_recheck`], R27 P1-1).
fn source_checked_target(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    desired: &Value,
    source_check: SourceCheck<'_>,
) -> Result<TargetClient, MirrorError> {
    if source_check.src_uid.is_empty() {
        return Ok(ctx.target.clone());
    }
    let id = extract_identity(desired, res.namespaced)?;
    Ok(ctx.target.with_source_recheck(
        Arc::new(LiveSourceUid {
            source: ctx.source.clone(),
            obj_ref: id.object_ref(res.gvr.clone()),
            src_uid: source_check.src_uid.to_owned(),
        }),
        source_check.every_post,
    ))
}

#[cold]
#[inline(never)]
fn missing_excluded_namespace(res: &DiscoveredResource, ns: &str, name: &str) -> MirrorError {
    MirrorError::blocked(format!(
        "{} {ns}/{name} cannot be mirrored: Namespace {ns:?} does not exist on the target and v1/namespaces is excluded (--exclude-gvr), so the mirror will not create it. Create the Namespace on the target, or stop excluding v1/namespaces",
        res.kind
    ))
}

/// Core `v1` `namespaces` as the namespace helper mirrors it.
fn namespace_resource() -> DiscoveredResource {
    DiscoveredResource {
        gvr: namespace_gvr(),
        kind: "Namespace".to_owned(),
        namespaced: false,
        has_status: true,
        has_finalize: true,
    }
}

/// Mirrors namespace `namespace` from source under the namespace lock shared
/// with namespace orphan pruning (P1-9) — through [`mirror_object`], i.e.
/// the provenance rule and the write gate, like every other write (R16).
///
/// Returns a boxed `dyn` future: this is the one place where the object
/// replay re-enters itself (for a cluster-scoped object, so it never
/// recurses further).
fn ensure_namespace_mirrored<'a>(
    ctx: &'a MirrorContext,
    namespace: &'a str,
) -> Pin<Box<dyn Future<Output = Result<(), MirrorError>> + Send + 'a>> {
    Box::pin(async move {
        let _guard = ctx.ns_lock.lock().await;
        let ns_ref = ObjectRef::cluster(namespace_gvr(), namespace);
        let ns_obj = ctx.source.get_json(&ns_ref).await?;
        let _mirrored = mirror_object(ctx, &namespace_resource(), &ns_obj, false).await?;
        Ok(())
    })
}

/// Replays a confirmed source deletion under the provenance rule
/// ([`proven_mirror_of`]): the target object is observed first; it is
/// deleted (pinned to the observed uid) when it is proven to mirror the
/// deleted source uid, or when its provenance is ambiguous / conflicting
/// and a fresh source `GET` finds the key `404`. While a live source object
/// holds the key, an unproven target object — e.g. the unannotated or
/// re-annotated mirror of a same-name replacement — is left untouched.
async fn replay_confirmed_delete(
    ctx: &MirrorContext,
    res: &DiscoveredResource,
    deleted: &Value,
) -> Result<(), MirrorError> {
    let id = extract_identity(deleted, res.namespaced)?;
    let src_uid = object_uid(deleted);
    let obj_ref = id.object_ref(res.gvr.clone());
    // Serialized with the namespace helper, like namespace pruning.
    let _ns_guard = if res.is_namespace() {
        Some(ctx.ns_lock.lock().await)
    } else {
        None
    };
    // `true` once nothing mirrors the deleted object under its key.
    let mut key_settled = false;
    for _attempt in 0..MAX_OBJECT_PROVENANCE_ATTEMPTS {
        let Some(observed) = ctx.target.get_json_optional(&obj_ref).await? else {
            key_settled = true;
            break;
        };
        if !proven_mirror_of(ctx, src_uid, &observed)
            && ctx.source.get_json_optional(&obj_ref).await?.is_some()
        {
            // Rule 3: a live source object holds the key; the observed
            // target object is not this event's to delete.
            break;
        }
        let removed = match ctx
            .target
            .delete_confirmed(
                res,
                id.namespace.as_deref(),
                &id.name,
                DeletePin::Observed(&observed),
                &ctx.metrics,
            )
            .await
        {
            Ok(removed) => removed,
            // R18 P0-1: adopted in place since the observation; apply the
            // provenance rule to what is there now.
            Err(err) if err.kind() == MirrorErrorKind::TargetChanged => false,
            Err(err) => return Err(err),
        };
        if removed {
            if let Some(tagged) = source_uid_annotation(&observed) {
                ctx.owners.forget_mapping(tagged);
            }
            key_settled = true;
            break;
        }
        // Already gone or replaced since the observation: look again.
    }
    ctx.owners.forget_mapping(src_uid);
    if key_settled {
        ctx.owners.forget_dependent(&res.gvr, &id.key());
        ctx.held.release(&ctx.metrics, res, &id.key());
    }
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
    let gr = group_resource(&res);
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
                    // R22 P1-9: flip `/readyz` unready while this watcher
                    // cannot classify or relist its collection.
                    ctx.mark_watcher_unhealthy(&gr);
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
                ctx.clear_watcher_unhealthy(&gr);
                backoff.reset();
                s
            }
            Err(err) => {
                ctx.mark_watcher_unhealthy(&gr);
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
            StreamOutcome::RelistNow => {
                // R23 P1-6a: mark the watcher unhealthy immediately on `410` /
                // `RelistNow` and only clear it once BOTH the replacement LIST
                // succeeds AND the new watch stream is actively established.
                ctx.mark_watcher_unhealthy(&gr);
                needs_relist = true;
            }
            StreamOutcome::BackoffAndRelist => {
                ctx.mark_watcher_unhealthy(&gr);
                needs_relist = true;
                if wait_backoff(&mut backoff, &mut root_shutdown, &mut local_shutdown).await {
                    break;
                }
            }
        }
    }

    ctx.clear_watcher_unhealthy(&gr);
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
    let held_retry = repairs
        .held_retry
        .swap(false, core::sync::atomic::Ordering::SeqCst);
    if held_retry {
        ctx.metrics.held_retries_total.inc();
    }
    let keys = repairs.take_all();
    ctx.metrics
        .owner_repairs_total
        .inc_by(u64::try_from(keys.len()).unwrap_or(u64::MAX));
    held_retry || !keys.is_empty()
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
    // R19 F2 / F3: bind live custom-resource mutations to the parent CRD's
    // incarnation; suspend while held or unconverged, and hold under
    // `TargetIsolation::Unverified`.
    let gr = group_resource(res);
    if ctx.held.is_parent_crd_held(&gr) {
        ctx.held.hold(
            &ctx.metrics,
            res,
            &id.key(),
            format!(
                "custom resource {} {} is held while its parent CRD is held",
                res.gvr,
                id.key()
            ),
        );
        return Some(StreamOutcome::BackoffAndRelist);
    }
    let parent_ident = ctx.crd_idents.find_by_gr(&gr);
    if parent_ident.is_none() && !is_unreplaceable_builtin_gr(&gr) {
        // R22 P0-2: under `TargetIsolation::Unverified`, replaceable
        // non-built-in routes (e.g. aggregated APIs) cannot be safely
        // distinguished from a racing replacement CRD by a client-side `GET`
        // probe alone; hold fail-closed without writing.
        if ctx.config.target_isolation == TargetIsolation::Unverified {
            let err = unisolated_replaceable_route_blocked(res, &id.key());
            ctx.held.hold(&ctx.metrics, res, &id.key(), err.to_string());
            if !id.resource_version.is_empty() {
                *last_rv = id.resource_version;
            }
            return None;
        }
        // R21 P0-2 / R22 P1-8: under `ExclusivePassive`, re-check live target
        // CRD classification so an active watcher immediately holds fail-closed
        // if target replaces that GVR with a CRD (and recovers if removed).
        let Ok(newly_crd_backed) = is_crd_backed_live(ctx, &gr).await else {
            ctx.metrics.errors_total.inc();
            return Some(StreamOutcome::BackoffAndRelist);
        };
        if newly_crd_backed {
            ctx.held.hold(
                &ctx.metrics,
                res,
                &id.key(),
                format!(
                    "custom resource {} {} is held until its parent CRD converges",
                    res.gvr,
                    id.key()
                ),
            );
            return Some(StreamOutcome::BackoffAndRelist);
        }
    }
    if let Some((ref crd_name, ref ident)) = parent_ident {
        let crd_res = crd_resource();
        let pin = TeardownPin {
            crd_res: &crd_res,
            name: crd_name.as_str(),
            pinned_uid: ident.target_uid.as_str(),
            expected_source_uid: ident.observed_annotation.as_deref(),
            retained_source_uid: (!ident.source_uid.is_empty())
                .then_some(ident.source_uid.as_str()),
        };
        if ctx.config.target_isolation == TargetIsolation::Unverified {
            let err = unisolated_crd_child_blocked(res, &id.key(), &pin);
            ctx.held.hold(&ctx.metrics, res, &id.key(), err.to_string());
            if !id.resource_version.is_empty() {
                *last_rv = id.resource_version;
            }
            return None;
        }
        if pin.ensure(ctx, "live child watch replay").await.is_err() {
            ctx.metrics.errors_total.inc();
            return Some(StreamOutcome::BackoffAndRelist);
        }
    }
    let replayed = match kind {
        EventKind::Added => Box::pin(mirror_object(ctx, res, &val, ctx.get_first(res)))
            .await
            .map(Replayed::from),
        EventKind::Modified => Box::pin(mirror_object(ctx, res, &val, true))
            .await
            .map(Replayed::from),
        // The delete releases a held entry itself once the key is settled.
        EventKind::Deleted => Box::pin(replay_confirmed_delete(ctx, res, &val))
            .await
            .map(|()| Replayed::Untouched),
    };
    // R16 P0-2 / P1-6: an object that is held back is recorded (`/readyz`
    // `503`) and the stream carries on; any other failure relists.
    if ctx.settle(res, &id.key(), replayed).is_err() {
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
    /// `true` when the initial CRD watch handoff in `start_inner` failed so the
    /// control loop immediately enters `needs_relist` recovery (R26 P0-1).
    initial_needs_relist: bool,
    /// Converged CRD list of a CRD relist — or of a CRD-phase recovery inside
    /// `retry_pending` (R27 P0-1) — whose topology reconcile (child syncs,
    /// watcher spawns, two-part filter publication) runs ONLY after
    /// [`open_crd_stream`] established the live CRD watch (R26 P0-1).
    deferred_topology: Option<Vec<Value>>,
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
    /// An object became held while the retry timer was off (R18 P1-10).
    Held,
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

enum RelistStep {
    Done(Option<Vec<Value>>),
    Retry,
    Shutdown,
}

async fn run_control_relist(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
    backoff: &mut rk_informer::BackoffState,
    root_shutdown: &mut ShutdownSignal,
) -> RelistStep {
    match Box::pin(control_relist_crds(ctx, state)).await {
        Ok(crds) => {
            backoff.reset();
            RelistStep::Done(crds)
        }
        Err(err) => {
            let crd_gr = group_resource(&crd_resource());
            // R4 P1-4 / R23 P1-6b: a failed CRD reconciliation /
            // teardown keeps `/readyz` at 503 until a relist AND the
            // CRD watch handoff succeed (cleared in `open_crd_stream`).
            ctx.mark_watcher_unhealthy(&crd_gr);
            ctx.metrics.errors_total.inc();
            state.pending.crd_reconcile = Some(err.to_string());
            state.pending.publish(&ctx.metrics);
            if wait_backoff_root(backoff, root_shutdown).await {
                RelistStep::Shutdown
            } else {
                RelistStep::Retry
            }
        }
    }
}

/// Result of a single topology-reconciliation step after the live CRD stream opens.
enum TopologyStep {
    Done,
    Retry,
    Shutdown,
}

async fn finish_pending_topology(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
    crds: &[Value],
    stream_open: bool,
    backoff: &mut rk_informer::BackoffState,
    root_shutdown: &mut ShutdownSignal,
) -> TopologyStep {
    let crd_gr = group_resource(&crd_resource());
    let reconciled = Box::pin(run_post_watch_topology(ctx, state, crds)).await;
    // R28 P1-8: this pass re-resolves every two-part group (a failure is
    // recorded in `crd_reconcile` below / by `reconcile_topology`).
    state.pending.crd_reresolve = false;
    match reconciled {
        Ok(clean) => {
            ctx.clear_watcher_unhealthy(&crd_gr);
            if !state.crd_phase_established && (state.crd.is_none() || stream_open) {
                state.set_crd_phase_established(true, &ctx.metrics);
            }
            // R27 P1-4: a filter refresh / target CRD LIST failure the SAME
            // pass recorded keeps `/readyz` at 503 and the retry timer armed.
            if clean {
                clear_crd_reconcile(state, &ctx.metrics);
            }
            TopologyStep::Done
        }
        Err(err) => {
            ctx.mark_watcher_unhealthy(&crd_gr);
            ctx.metrics.errors_total.inc();
            let _ = invalidate_all_two_part_groups(ctx).await;
            state.pending.crd_reconcile = Some(err.to_string());
            state.pending.publish(&ctx.metrics);
            if wait_backoff_root(backoff, root_shutdown).await {
                TopologyStep::Shutdown
            } else {
                TopologyStep::Retry
            }
        }
    }
}

/// The post-watch phase of a CRD relist / CRD-phase recovery / continuous
/// bootstrap (the live CRD watch is open now): runs the deferred child work,
/// then the topology reconcile of `crds` (plus every replaced CRD). Returns
/// [`reconcile_topology`]'s "clean" verdict.
///
/// R28 P1-3: deferred work is drained only AFTER a fresh catalog / filter
/// refresh: the relist left every two-part group conservatively unresolved,
/// and draining under that obsolete state would hold (cascade guard) an
/// orphan or replacement the resolved rule allows — again on every relist.
/// A failed refresh fails the phase (backoff + relist recomputes the work).
async fn run_post_watch_topology(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
    crds: &[Value],
) -> Result<bool, MirrorError> {
    let deferred = ctx.crd_deferral.take();
    let mut topology = crds.to_vec();
    if !deferred.is_empty() {
        let _filter = refresh_filter_for_topology(ctx, &[]).await?;
        let converged = Box::pin(run_deferred_crd_work(ctx, state, deferred)).await?;
        let known = crd_name_set(&topology);
        for crd in converged {
            let Some(name) = extract_identity(&crd, false).ok().map(|id| id.name) else {
                continue;
            };
            if !known.contains(&name) {
                topology.push(crd);
            }
            // R28 P2: a converged deferred CRD counts as mirrored at once
            // (CRD count + vanished-group comparisons).
            state.crd_names.insert(name);
        }
        ctx.metrics
            .crds_mirrored
            .set(i64::try_from(state.crd_names.len()).unwrap_or(i64::MAX));
    }
    Box::pin(reconcile_topology(ctx, &topology, &mut state.pending)).await
}

impl DeferredItems {
    fn is_empty(&self) -> bool {
        self.terminating.is_empty() && self.orphans.is_empty() && self.replacements.is_empty()
    }
}

/// R27 P0-1 / P0-2: runs the child work a control-loop CRD relist (or a
/// CRD-phase recovery, or the continuous bootstrap) deferred, now that the
/// live CRD watch is open and the filter was refreshed:
/// * a terminating source CRD whose target CRD is still active goes through
///   [`mirror_crd`] again — its catalog refresh, pinned instance sync, target
///   termination and watcher spawn ([`finish_terminating_source_crd`]);
/// * R28 P1-4: a source CRD whose target holds a stale incarnation is
///   replaced ([`replace_deferred_crd`]), re-validating BOTH incarnations;
/// * an orphan target CRD of a two-part group is torn down after a fresh
///   source `404` ([`teardown_deferred_orphan`]).
///
/// Returns the source CRDs that converged (topology input): every replaced
/// CRD and — R29 P1-1, as the relist / bootstrap left them out of its
/// converged set — every terminating CRD mirrored neither stale nor held. A
/// hold is booked like in the relist pass; any other failure fails the
/// post-watch phase (backoff + relist).
async fn run_deferred_crd_work(
    ctx: &MirrorContext,
    state: &ControlLoop,
    items: DeferredItems,
) -> Result<Vec<Value>, MirrorError> {
    let Some((crd_res, _)) = state.crd.as_ref() else {
        return Ok(Vec::new());
    };
    let mut converged = Vec::new();
    for crd in &items.terminating {
        let key = extract_identity(crd, false)?.key();
        // `Stale`: a newer source incarnation exists; its own live CRD event
        // (the watch is open) mirrors it.
        let mirrored = Box::pin(mirror_crd(ctx, crd_res, crd)).await;
        let stale = matches!(mirrored, Ok(CrdMirrored::Stale));
        let held = ctx.settle(crd_res, &key, mirrored.map(|_mirrored| Replayed::Clean))?;
        if !stale && !held {
            converged.push(crd.clone());
        }
    }
    for crd in &items.replacements {
        if Box::pin(replace_deferred_crd(ctx, crd_res, crd)).await? {
            converged.push(crd.clone());
        }
    }
    for tgt_crd in &items.orphans {
        Box::pin(teardown_deferred_orphan(ctx, crd_res, tgt_crd)).await?;
    }
    Ok(converged)
}

/// R28 P1-4: replaces the stale target incarnation of the source CRD `crd`
/// a relist deferred. [`mirror_crd`] re-validates BOTH incarnations first —
/// a fresh source `GET` must still show `crd`'s uid, a fresh target `GET`
/// re-reads (and pins) the incarnation torn down — so neither a source CRD
/// replaced / deleted since the relist nor a target CRD changed meanwhile is
/// acted on from the relist snapshot. Returns `true` once the replacement is
/// mirrored (and, when live, established); `false` when `crd` is stale (its
/// live CRD event mirrors the current incarnation) or held.
async fn replace_deferred_crd(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    crd: &Value,
) -> Result<bool, MirrorError> {
    let id = extract_identity(crd, false)?;
    let mirrored = match Box::pin(mirror_crd(ctx, crd_res, crd)).await {
        Ok(CrdMirrored::Stale | CrdMirrored::Deferred) => return Ok(false),
        Ok(CrdMirrored::Kept | CrdMirrored::Created) => Ok(Replayed::Clean),
        Err(err) => Err(err),
    };
    if ctx.settle(crd_res, &id.key(), mirrored)? {
        return Ok(false);
    }
    if !id.is_deleting {
        let expected = resource_from_crd_json(crd);
        let pinned = ctx.crd_idents.get(&id.name);
        ctx.target
            .wait_crd_established(
                &id.name,
                expected.as_ref(),
                pinned.as_ref().map(CrdIdentity::pin_ref),
                ctx.config.crd_established_timeout,
            )
            .await?;
    }
    Ok(true)
}

/// R27 P0-2: tears down the orphan target CRD `tgt_crd` a relist deferred
/// (pinned to the observed incarnation), after a fresh source `404`.
async fn teardown_deferred_orphan(
    ctx: &MirrorContext,
    crd_res: &DiscoveredResource,
    tgt_crd: &Value,
) -> Result<(), MirrorError> {
    let id = extract_identity(tgt_crd, false)?;
    let src_ref = id.object_ref(crd_res.gvr.clone());
    if ctx.source.get_json_optional(&src_ref).await?.is_some() {
        // A source CRD of that name appeared since the relist: its live CRD
        // event (the watch is open) mirrors it instead.
        return Ok(());
    }
    let torn = match Box::pin(teardown_target_crd(
        ctx,
        crd_res,
        &id.name,
        CrdPin::observed(tgt_crd),
    ))
    .await
    {
        Ok(TornDown::Deleted) => {
            ctx.metrics.orphan_prunes_total.inc();
            Ok(Replayed::Clean)
        }
        Ok(TornDown::NotDeleted) => Ok(Replayed::Clean),
        // Another incarnation holds the name now: decide again from a relist.
        Ok(TornDown::Replaced | TornDown::SourcePresent(_)) => {
            return Err(MirrorError::target_changed(format!(
                "deferred orphan target CRD {:?} teardown observed a replacement; relisting",
                id.name
            )));
        }
        Err(err) => Err(err),
    };
    let _held = ctx.settle(crd_res, &id.key(), torn)?;
    Ok(())
}

async fn select_and_handle_control_wake(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
    root_shutdown: &mut ShutdownSignal,
    timers: (
        &mut Option<tokio::time::Interval>,
        &mut Option<tokio::time::Interval>,
    ),
    crd_repairs: &WriterRepairs,
    stream: &mut Option<rk_client_remote::RemoteWatch>,
    needs_relist: &mut bool,
) -> Flow {
    let (retry_tick, reconcile_tick) = timers;
    let has_pending = !state.pending.is_empty() || !ctx.held.is_empty();
    let crd_writer = state.crd.is_some();
    let wake = tokio::select! {
        () = root_shutdown.cancelled() => Wake::Shutdown,
        () = tick_opt(retry_tick), if has_pending => Wake::Retry,
        // R18 P1-10: the first hold re-evaluates `has_pending`,
        // which arms the retry timer above.
        () = ctx.held.notify.notified(), if !has_pending => Wake::Held,
        () = tick_opt(reconcile_tick) => Wake::Reconcile,
        () = crd_repairs.queue.notify.notified(), if crd_writer => Wake::Repairs,
        ev = next_crd_event(stream) => Wake::Event(ev),
    };
    if matches!(wake, Wake::Repairs) {
        // R3 P1-6: CRD repairs run as a full CRD relist (the
        // stream is dropped and reopened from the LIST rv).
        if take_repairs_for_relist(ctx, &crd_repairs.queue) {
            *needs_relist = true;
        }
        Flow::Next
    } else {
        Box::pin(handle_wake(ctx, state, wake, stream, needs_relist)).await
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
    let mut needs_relist = state.initial_needs_relist;
    let crd_gr = group_resource(&crd_resource());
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
            state.deferred_topology = None;
            match run_control_relist(&ctx, &mut state, &mut backoff, &mut root_shutdown).await {
                RelistStep::Done(crds) => {
                    state.deferred_topology = crds;
                    needs_relist = false;
                }
                RelistStep::Retry => continue,
                RelistStep::Shutdown => break,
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
        if !matches!(opened, Flow::Next) {
            // R27 P0-1 / P0-2: nothing deferred by the relist (or a CRD-phase
            // recovery) may run without the live CRD watch: the next relist
            // recomputes it.
            state.deferred_topology = None;
            ctx.crd_deferral.discard();
        } else if let Some(crds) = state.deferred_topology.take() {
            // R26 P0-1: run topology reconciliation ONLY AFTER the live CRD
            // watch stream is established so two-part groups stay fail-closed
            // across any stalled CRD watch open.
            match finish_pending_topology(
                &ctx,
                &mut state,
                &crds,
                stream.is_some(),
                &mut backoff,
                &mut root_shutdown,
            )
            .await
            {
                TopologyStep::Done => {}
                TopologyStep::Retry => {
                    stream = None;
                    needs_relist = true;
                    continue;
                }
                TopologyStep::Shutdown => break,
            }
        }
        let flow = match opened {
            Flow::Next => {
                select_and_handle_control_wake(
                    &ctx,
                    &mut state,
                    &mut root_shutdown,
                    (&mut retry_tick, &mut reconcile_tick),
                    &crd_repairs,
                    &mut stream,
                    &mut needs_relist,
                )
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

    ctx.clear_watcher_unhealthy(&crd_gr);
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
    // A pending relist / recovery topology clears readiness only after it ran
    // (`finish_pending_topology`).
    let defer_ready_clear = state.deferred_topology.is_some();
    let crd_gr = group_resource(&crd_resource());
    let Some((crd_res, rv)) = state.crd.as_ref() else {
        // R28 P1-7: no CRD watch to hand off (CRDs excluded / not served).
        // This is reached on EVERY loop iteration of such a configuration,
        // not only after a successful relist: it never clears a recorded
        // topology failure (or the unhealthy mark) — only a clean topology
        // pass does (`finish_pending_topology`, `retry_pending`), so a fresh
        // filter-refresh failure keeps `/readyz` at `503` and the retry timer
        // armed.
        return Flow::Next;
    };
    let opened = tokio::select! {
        () = root_shutdown.cancelled() => return Flow::Stop,
        w = ctx.source.watch(&crd_res.gvr, rv, ctx.config.watch_timeout_seconds) => w,
    };
    match opened {
        Ok(s) => {
            *stream = Some(s);
            if !defer_ready_clear {
                // R23 P1-6b: clear CRD watcher unhealthy mark ONLY once the CRD
                // watch stream itself is actively established (never on an
                // intervening LIST).
                ctx.clear_watcher_unhealthy(&crd_gr);
                if !state.crd_phase_established {
                    state.set_crd_phase_established(true, &ctx.metrics);
                }
                // R27 P0-3 / P1-4: a reconnect WITHOUT a relist (clean EOF)
                // re-resolves the groups it invalidated only now that the
                // replacement watch is open; a recorded reconciliation failure
                // is left for `retry_pending` (or the next relist) to clear.
                Box::pin(reresolve_after_reconnect(ctx, state)).await;
            }
            Flow::Next
        }
        Err(err) => {
            // R23 P1-6b: mark the CRD watcher unhealthy whenever watch-open
            // fails (e.g. `503`), keeping `/readyz` unready across any
            // intervening LISTs until a CRD watch stream is established.
            ctx.mark_watcher_unhealthy(&crd_gr);
            ctx.metrics.errors_total.inc();
            // R25 P0-1: CRD changes may now go unseen: fail closed at once.
            let _ = invalidate_all_two_part_groups(ctx).await;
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
        Wake::Repairs | Wake::Held => Flow::Next,
        Wake::Retry => {
            // Held objects are re-evaluated by their collection's single
            // writer, as a full relist like any other repair (R3 P1-6).
            for res in ctx.held.due_for_retry() {
                ctx.repairs.request_held_retry(&res);
            }
            if !state.pending.is_empty() && Box::pin(retry_pending(ctx, state)).await.is_err() {
                ctx.metrics.errors_total.inc();
            }
            Flow::Next
        }
        Wake::Reconcile => {
            *needs_relist = true;
            Flow::Next
        }
        Wake::Event(None) => {
            drop_crd_stream_for_reconnect(ctx, state, stream).await;
            Flow::Next
        }
        Wake::Event(Some(Err(err))) => {
            let crd_gr = group_resource(&crd_resource());
            ctx.mark_watcher_unhealthy(&crd_gr);
            ctx.metrics.errors_total.inc();
            // R25 P0-1: the CRD watch broke (`410` / transport error): CRD
            // changes may be missed until a relist succeeds, so every
            // two-part group fails closed NOW — not only once the recovery
            // CRD LIST (which may keep failing) returns.
            let _ = invalidate_all_two_part_groups(ctx).await;
            *stream = None;
            *needs_relist = true;
            if err.is_gone() {
                Flow::Next
            } else {
                Flow::Backoff
            }
        }
        Wake::Event(Some(Ok(event))) => {
            let crd_gr = group_resource(&crd_resource());
            match Box::pin(handle_crd_watch_event(ctx, state, event)).await {
                None => Flow::Next,
                Some(StreamOutcome::Shutdown) => Flow::Stop,
                Some(StreamOutcome::CleanEof) => {
                    drop_crd_stream_for_reconnect(ctx, state, stream).await;
                    Flow::Next
                }
                Some(StreamOutcome::RelistNow) => {
                    ctx.mark_watcher_unhealthy(&crd_gr);
                    // R25 P0-1: see `Wake::Event(Some(Err(_)))`.
                    let _ = invalidate_all_two_part_groups(ctx).await;
                    *stream = None;
                    *needs_relist = true;
                    Flow::Next
                }
                Some(StreamOutcome::BackoffAndRelist) => {
                    ctx.mark_watcher_unhealthy(&crd_gr);
                    // R25 P0-1: see `Wake::Event(Some(Err(_)))`.
                    let _ = invalidate_all_two_part_groups(ctx).await;
                    *stream = None;
                    *needs_relist = true;
                    Flow::Backoff
                }
            }
        }
    }
}

/// R27 P0-3: the CRD watch ended cleanly (`Wake::Event(None)` / clean EOF)
/// and is reopened from the last cursor WITHOUT a relist. CRD changes are
/// unseen until the replacement watch is open, so every two-part group fails
/// closed NOW — before the reconnect is awaited — and is re-resolved only by
/// [`reresolve_after_reconnect`] once the replacement stream is open.
async fn drop_crd_stream_for_reconnect(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
    stream: &mut Option<rk_client_remote::RemoteWatch>,
) {
    *stream = None;
    if !invalidate_all_two_part_groups(ctx).await.is_empty() {
        // R28 P1-8: writes to those groups are suspended until the reopen
        // AND the re-resolution complete: counted pending state (`/readyz`
        // `503`) for the whole — possibly stalled — handoff.
        state.pending.crd_reresolve = true;
        state.pending.publish(&ctx.metrics);
    }
}

/// R27 P0-3: re-resolves (and republishes) the two-part groups a clean CRD
/// watch EOF invalidated (`Pending::crd_reresolve`), now that the
/// replacement CRD watch is open. A failed refresh keeps them fail-closed and
/// records a pending CRD reconciliation (`/readyz` `503`, retry timer armed),
/// which a clean `retry_pending` topology pass clears.
async fn reresolve_after_reconnect(ctx: &MirrorContext, state: &mut ControlLoop) {
    if !state.pending.crd_reresolve {
        return;
    }
    if let Err(err) = refresh_filter_for_topology(ctx, &[]).await {
        ctx.metrics.errors_total.inc();
        state.pending.crd_reconcile = Some(format!(
            "two-part GVR filter refresh failed after CRD watch reconnect: {err}"
        ));
    }
    // R28 P1-8: the handoff is complete (a failure stays counted above).
    state.pending.crd_reresolve = false;
    state.pending.publish(&ctx.metrics);
}

/// Outcome of [`ensure_crd_phase`].
enum CrdPhase {
    /// `apiextensions.k8s.io/v1` discovery keeps failing (R5 P1-4): callers
    /// must stop BEFORE topology reconciliation — an empty CRD list would let
    /// a CR collection start as a built-in and `POST` into a terminating CRD.
    Unresolved,
    /// Already established / installed earlier, or CRDs excluded / not served.
    Ready,
    /// THIS call recovered the CRD phase (installed `state.crd` from a fresh
    /// CRD sync, R27 P0-1): the converged CRD list. Its topology reconcile is
    /// deferred until [`open_crd_stream`] established the live CRD watch.
    Recovered(Vec<Value>),
}

/// Runs the CRD phase from the control loop when bootstrap could not
/// (R2 P1-4): `apiextensions.k8s.io/v1` discovery failed earlier, so the
/// initial CRD sync is (re)attempted here; the CRD watch handoff then
/// happens in [`open_crd_stream`]. A successful discovery that shows CRDs
/// excluded / not served establishes the phase trivially.
///
/// R27 P0-1 / P0-2: the recovery CRD sync runs inside a relist deferral
/// window (the CRD watch is not open yet), so it neither republishes a
/// resolved two-part rule nor runs any child work.
async fn ensure_crd_phase(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
) -> Result<CrdPhase, MirrorError> {
    if state.crd.is_some() || state.crd_phase_established {
        return Ok(CrdPhase::Ready);
    }
    let snap = discover_source(&ctx.source, &ctx.config.filter).await?;
    let Some(crd_res) = snap.crds.clone() else {
        if crd_discovery_failed(&snap, &ctx.config.filter) {
            state.pending.crd_error = Some(format!("{CRD_GROUP_VERSION} discovery still failing"));
            return Ok(CrdPhase::Unresolved);
        }
        state.set_crd_phase_established(true, &ctx.metrics);
        return Ok(CrdPhase::Ready);
    };
    let _scope = ctx.crd_deferral.begin();
    let (rv, present) =
        match Box::pin(reconcile_crds_full(ctx, &crd_res, Some(&mut state.pending))).await {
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
    Ok(CrdPhase::Recovered(present))
}

/// Full CRD relist (when CRDs are served) returning the converged CRD list
/// for the topology reconcile that runs AFTER [`open_crd_stream`] establishes
/// the live CRD watch (R26 P0-1). No concurrency permit is held while watchers
/// are stopped (R2 P1-3): [`reconcile_crds_full`] releases its own permit
/// before any join.
///
/// R27 P0-2: the relist runs inside a [`CrdRelistDeferral`] window: no
/// resolved two-part rule is republished and no child collection is written,
/// pruned or watched until the live CRD watch is open.
///
/// While the CRD phase is unresolved (R5 P1-4) returns `Ok(None)` so nothing
/// else runs: the CRD phase stays pending (`/readyz` `503`) and the retry
/// timer re-attempts it.
async fn control_relist_crds(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
) -> Result<Option<Vec<Value>>, MirrorError> {
    let crds = match Box::pin(ensure_crd_phase(ctx, state)).await? {
        CrdPhase::Unresolved => return Ok(None),
        CrdPhase::Recovered(present) => present,
        CrdPhase::Ready => match state.crd.as_ref() {
            Some((crd_res, _)) => {
                let crd_res = crd_res.clone();
                let _scope = ctx.crd_deferral.begin();
                let (rv, present) =
                    Box::pin(reconcile_crds_full(ctx, &crd_res, Some(&mut state.pending))).await?;
                state.crd = Some((crd_res, rv));
                present
            }
            None => Vec::new(),
        },
    };
    state.crd_names = crd_name_set(&crds);
    ctx.metrics
        .crds_mirrored
        .set(i64::try_from(state.crd_names.len()).unwrap_or(i64::MAX));
    // R26 P0-1: keep every two-part filter group fail-closed until
    // `open_crd_stream` establishes the live CRD watch at `rv` (overriding any
    // transient resolution inside `reconcile_crds_pass`).
    if state.crd.is_some() {
        let _ = invalidate_all_two_part_groups(ctx).await;
    }
    Ok(Some(crds))
}

/// R26 P0-2 / R27 P0-4: the two-part groups a retry CRD LIST may have changed
/// — every group whose CRD VANISHED since the last CRD sync plus every group
/// of a LISTED CRD (any of which may have made a rule ambiguous) — are
/// invalidated as ONE union under ONE fenced publication, so no write queued
/// behind the publication can pass with an obsolete rule of a group that a
/// second, later publication would only then have invalidated.
async fn invalidate_retry_list_groups(
    ctx: &MirrorContext,
    known_names: &BTreeSet<String>,
    crds: &[Value],
) -> BTreeSet<String> {
    let active = ctx.active_filter();
    if !active.has_two_part_rules() {
        return BTreeSet::new();
    }
    let present_names = crd_name_set(crds);
    let vanished = known_names
        .difference(&present_names)
        .filter_map(|name| gr_from_crd_name(name).map(|(g, _)| g));
    let union: BTreeSet<String> = crds
        .iter()
        .filter_map(crd_group_name)
        .chain(vanished)
        .filter(|g| active.has_two_part_rule_for_group(g))
        .collect();
    if !union.is_empty() {
        ctx.target
            .modify_write_filter(|f| {
                for group in &union {
                    f.unresolve_two_part_rules_for_group(group);
                }
            })
            .await;
    }
    union
}

/// Retries pending work: re-runs discovery (source + target) and ensures a
/// watcher for every non-excluded GVR, re-pinning CRs to the CRD version
/// policy from a fresh read-only CRD list.
///
/// Stops before topology reconciliation while the CRD phase is unresolved
/// (R5 P1-4). R27 P0-1: a CRD phase RECOVERED by this call hands its topology
/// to the deferred post-watch phase (`ControlLoop::deferred_topology`) — no
/// child writer starts before the live CRD watch is open.
async fn retry_pending(ctx: &MirrorContext, state: &mut ControlLoop) -> Result<(), MirrorError> {
    match Box::pin(ensure_crd_phase(ctx, state)).await? {
        CrdPhase::Unresolved => return Ok(()),
        CrdPhase::Recovered(crds) => {
            let _ = invalidate_all_two_part_groups(ctx).await;
            state.deferred_topology = Some(crds);
            return Ok(());
        }
        CrdPhase::Ready => {}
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
    let _invalidated = invalidate_retry_list_groups(ctx, &state.crd_names, &crds).await;
    // R27 P1-4: only a pass that recorded no fresh failure clears an earlier
    // topology failure (the CRD watch is open, or not served, here).
    if Box::pin(reconcile_topology(ctx, &crds, &mut state.pending)).await? {
        clear_crd_reconcile(state, &ctx.metrics);
    }
    Ok(())
}

/// Reconciles the desired watcher set against discovery:
/// * records failed discovery group/versions and source GVRs missing on
///   target as pending,
/// * ensures exactly one watcher per served `(group, resource)` at the
///   policy-selected version (replacing + joining on change),
/// * stops + joins custom watchers whose CRD is gone.
///
/// Returns `Ok(true)` when the pass recorded NO fresh failure, `Ok(false)`
/// when it recorded one in `pending.crd_reconcile` (a failed two-part filter
/// refresh or target CRD LIST): the caller must then leave that failure in
/// place — `/readyz` stays `503` and the retry timer stays armed (R27 P1-4).
async fn reconcile_topology(
    ctx: &MirrorContext,
    crds: &[Value],
    pending: &mut Pending,
) -> Result<bool, MirrorError> {
    // R20 P0-5 / R25 P0-2 / R26 P0-2: pass `crds` ONLY for conservative
    // pre-invalidation of touched two-part groups BEFORE awaiting discovery
    // (`refresh_filter_for_topology` never ingests `touched_crds` into filter
    // resolution — live discovery + live CRD lists remain the sole input).
    let mut filter_unclassified_groups: BTreeSet<String> = BTreeSet::new();
    // R27 P1-4: `false` once this pass records a fresh failure.
    let mut clean = true;
    let filter = match refresh_filter_for_topology(ctx, crds).await {
        Ok(f) => f,
        Err(err) => {
            ctx.metrics.errors_total.inc();
            clean = false;
            let cur = ctx.active_filter();
            filter_unclassified_groups = cur.two_part_groups();
            pending.crd_reconcile = Some(format!("two-part GVR filter refresh failed: {err}"));
            cur
        }
    };
    let mut snap = discover_source(&ctx.source, &filter).await?;
    snap.apply_crd_version_policy(crds, &filter);
    ctx.owners.set_kinds(snap.kind_index());
    let target_gvrs = ctx.target.discover_served_gvrs(&filter).await?;
    // R20 P0-3: classify target CRD-backed collections independently of
    // whether CRDs are mirrored or excluded.
    let mut target_crd_unclassified = false;
    let target_crd_grs = match target_crd_group_resources(ctx).await {
        Ok(set) => Some(set),
        Err(err) => {
            ctx.metrics.errors_total.inc();
            target_crd_unclassified = true;
            clean = false;
            pending.crd_reconcile = Some(format!(
                "target CRD LIST failed during topology reconcile: {err}"
            ));
            None
        }
    };
    let custom_grs = custom_group_resources(crds);
    let held_crd_grs = ctx.held.held_crd_group_resources();
    if let Some(set) = target_crd_grs.as_ref() {
        // R22 P1-8: reconcile `custom_grs` against live CRDs so removing a
        // transient target CRD and restoring an aggregated API clears stale
        // entries and recovers mirroring without restarting.
        let mut authoritative = custom_grs.clone();
        authoritative.extend(set.iter().cloned());
        authoritative.extend(held_crd_grs.iter().cloned());
        authoritative.extend(ctx.crd_idents.group_resources());
        ctx.reconcile_custom_grs(authoritative);
    } else {
        for gr in &custom_grs {
            ctx.record_custom_gr(gr.clone());
        }
        for gr in &held_crd_grs {
            ctx.record_custom_gr(gr.clone());
        }
    }

    pending.failures = core::mem::take(&mut snap.failures);
    pending.missing.clear();
    let mut desired_grs = BTreeSet::new();
    for res in snap.resources {
        let gr = group_resource(&res);
        if filter.is_excluded(&res.gvr) {
            stop_watcher(ctx, &gr).await;
            pending.watchers.remove(&gr);
            continue;
        }
        desired_grs.insert(gr.clone());
        let is_crd_backed = custom_grs.contains(&gr)
            || target_crd_grs.as_ref().is_some_and(|set| set.contains(&gr))
            || ctx.is_custom_gr(&gr);
        let parent_unestablished = is_crd_backed && ctx.crd_idents.find_by_gr(&gr).is_none();
        let group_unclassified = filter.has_unresolved_rule_for_gvr(&res.gvr)
            || filter_unclassified_groups.contains(&res.gvr.group);
        // R19 F3 / R20 P0-3 / R20 P0-5: suspend child writers while their
        // parent CRD is held or unestablished, or while the group's two-part
        // rule is unresolved / unclassified.
        if target_crd_unclassified
            || group_unclassified
            || held_crd_grs.contains(&gr)
            || parent_unestablished
        {
            stop_watcher(ctx, &gr).await;
            pending.watchers.insert(gr, res);
            continue;
        }
        if !target_gvrs.contains(&res.gvr) {
            pending.watchers.remove(&gr);
            pending.missing.insert(res.gvr);
            continue;
        }
        let custom = custom_grs.contains(&gr);
        Box::pin(ensure_watcher(ctx, res, custom, pending)).await;
    }

    for active in ctx.watchers.resources() {
        let gr = group_resource(&active);
        if filter.is_excluded(&active.gvr) {
            stop_watcher(ctx, &gr).await;
            pending.watchers.remove(&gr);
        }
    }
    for gr in ctx.watchers.custom_keys() {
        if !custom_grs.contains(&gr) || held_crd_grs.contains(&gr) {
            stop_watcher(ctx, &gr).await;
        }
    }
    pending.watchers.retain(|gr, res| {
        !filter.is_excluded(&res.gvr) && (desired_grs.contains(gr) || custom_grs.contains(gr))
    });
    pending.publish(&ctx.metrics);
    Ok(clean)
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
    let in_flight_teardown = deleted || id.is_deleting;
    if in_flight_teardown {
        state.pending.crd_teardown_in_flight = true;
        state.pending.publish(&ctx.metrics);
    }
    let handled = if deleted {
        Box::pin(remove_crd(ctx, state, &crd_res, &crd)).await
    } else {
        Box::pin(upsert_crd(ctx, state, &crd_res, &crd))
            .await
            .map(|()| TornDown::NotDeleted)
    };
    if in_flight_teardown {
        if let Err(ref err) = handled {
            state.pending.crd_reconcile = Some(err.to_string());
        }
        state.pending.crd_teardown_in_flight = false;
        state.pending.publish(&ctx.metrics);
    }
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
/// R22 P0-3: immediately invalidates `group` on `TargetGate` (marking its
/// two-part rules unresolved fail-closed) and stops + joins every active
/// sibling watcher in `group` BEFORE `mirror_crd` or catalog reads run.
///
/// R25 P0-3: the invalidation is ONE fenced publication that also carries
/// the global epoch bump (applied to the CURRENT gate filter).
async fn invalidate_two_part_group(ctx: &MirrorContext, state: &mut ControlLoop, group: &str) {
    ctx.target
        .modify_write_filter(|f| f.unresolve_two_part_rules_for_group(group))
        .await;
    for active in ctx.watchers.resources() {
        if active.gvr.group == group {
            let active_gr = group_resource(&active);
            stop_watcher(ctx, &active_gr).await;
            state.pending.watchers.insert(active_gr, active);
        }
    }
    state.pending.publish(&ctx.metrics);
}

/// R22 P0-3 / P1-11: reconciles the full desired watcher set after a late CRD
/// event touched a two-part filter group, ensuring:
/// * newly excluded or ambiguous siblings stay stopped (and fail-closed on
///   `TargetGate`);
/// * surviving non-held siblings stopped during pre-invalidation are restored;
/// * newly eligible siblings (e.g. `--exclude-gvr g --include-gvr g/stable`
///   resolving to whole-group inclusion) start initial sync and live watching
///   even when `reconcile_interval` is disabled!
async fn reconcile_topology_after_upsert(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
    crd_res: &DiscoveredResource,
    extra_crd: Option<&Value>,
) -> Result<(), MirrorError> {
    let mut crds = ctx
        .source
        .list_all_json(
            &crd_res.gvr,
            ctx.config.list_page_limit,
            ctx.config.max_objects_per_gvr,
        )
        .await?
        .items;
    // R28 P0-2: this full CRD LIST may reveal that ANOTHER two-part group lost
    // its last CRD (or gained an ambiguating one): invalidate the union of
    // its vanished and listed groups in ONE fenced publication — exactly like
    // `retry_pending` — from the ACTUAL LIST, BEFORE `extra_crd` is added and
    // before catalog discovery is awaited, so no surviving resource of such a
    // group is written under its obsolete resolution while discovery stalls.
    let _invalidated = invalidate_retry_list_groups(ctx, &state.crd_names, &crds).await;
    if let Some(extra) = extra_crd {
        let extra_name = extract_identity(extra, false).ok().map(|id| id.name);
        if let Some(name) = extra_name {
            let already = crds.iter().any(|c| {
                extract_identity(c, false)
                    .ok()
                    .is_some_and(|id| id.name == name)
            });
            if !already {
                crds.push(extra.clone());
            }
        }
    }
    Box::pin(reconcile_topology(ctx, &crds, &mut state.pending))
        .await
        .map(drop)
}

async fn upsert_crd(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
    crd_res: &DiscoveredResource,
    crd: &Value,
) -> Result<(), MirrorError> {
    let id = extract_identity(crd, false)?;
    let key = id.key();
    let name = id.name;
    let derived = resource_from_crd_json(crd);
    let crd_group = derived
        .as_ref()
        .map(|r| r.gvr.group.clone())
        .or_else(|| crd_group_name(crd));
    let two_part_group = crd_group
        .as_deref()
        .filter(|g| ctx.active_filter().has_two_part_rule_for_group(g));
    let touches_two_part = two_part_group.is_some();
    // R23 P0-4 / R22 P0-3 / R25 P0-3: the upsert's VERY FIRST write-lock
    // acquisition is ONE atomic publication: the affected two-part group's
    // conservative (unresolved) filter TOGETHER WITH the global epoch bump
    // (a plain epoch bump when no two-part group is touched). No sibling
    // write queued behind the fence can ever run between an epoch bump and
    // the group invalidation; sibling watchers are stopped only afterwards,
    // BEFORE `mirror_crd` or any catalog read is awaited.
    match two_part_group {
        Some(grp) => invalidate_two_part_group(ctx, state, grp).await,
        None => ctx.target.bump_protection_epoch().await,
    }
    let mirrored = match Box::pin(mirror_crd(ctx, crd_res, crd)).await {
        Ok(CrdMirrored::Stale) => {
            // Stale event (R4 P1-1): a newer event / relist handles the CRD;
            // still refresh & restore any surviving siblings invalidated above.
            if touches_two_part
                && Box::pin(reconcile_topology_after_upsert(ctx, state, crd_res, None))
                    .await
                    .is_err()
            {
                ctx.metrics.errors_total.inc();
                state.pending.publish(&ctx.metrics);
            }
            return Ok(());
        }
        Ok(_) => Ok(Replayed::Clean),
        Err(err) => Err(err),
    };
    // R19 F3 / R22 P0-3: if the CRD replacement/termination/create is held,
    // suspend its child writer until the parent CRD converges, AND STILL
    // refresh the two-part filter & group watchers so sibling writers see the
    // updated exclusion/ambiguity immediately!
    if ctx.settle(crd_res, &key, mirrored)? {
        if let Some(gr) = derived
            .as_ref()
            .map(group_resource)
            .or_else(|| gr_from_crd_name(&name))
        {
            stop_watcher(ctx, &gr).await;
        }
        if touches_two_part {
            let refreshed = refresh_filter_for_topology(ctx, std::slice::from_ref(crd))
                .await
                .is_ok();
            if !refreshed
                || Box::pin(reconcile_topology_after_upsert(
                    ctx,
                    state,
                    crd_res,
                    Some(crd),
                ))
                .await
                .is_err()
            {
                state.pending.publish(&ctx.metrics);
            }
        }
        return Ok(());
    }
    if let Some(cr_res) = derived {
        return Box::pin(finish_upsert_derived_crd(
            ctx,
            state,
            crd_res,
            crd,
            &key,
            name,
            id.is_deleting,
            cr_res,
            touches_two_part,
        ))
        .await;
    }
    if !id.is_deleting {
        let pinned = ctx.crd_idents.get(&name);
        ctx.target
            .wait_crd_established(
                &name,
                None,
                pinned.as_ref().map(CrdIdentity::pin_ref),
                ctx.config.crd_established_timeout,
            )
            .await?;
    }
    state.crd_names.insert(name);
    if touches_two_part {
        Box::pin(reconcile_topology_after_upsert(
            ctx,
            state,
            crd_res,
            Some(crd),
        ))
        .await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn finish_upsert_derived_crd(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
    crd_res: &DiscoveredResource,
    crd: &Value,
    key: &ObjectKey,
    name: String,
    is_deleting: bool,
    cr_res: DiscoveredResource,
    touches_two_part: bool,
) -> Result<(), MirrorError> {
    let gr = group_resource(&cr_res);
    // R20 P0-5 / R21 P0-4: re-resolve raw two-part filter rules fresh
    // against complete topology + this late CRD (checking ALL
    // `spec.versions[*]`, not only the selected storage version) BEFORE
    // waiting for establishment or activating any writer.
    let filter = match refresh_filter_for_topology(ctx, std::slice::from_ref(crd)).await {
        Ok(f) => f,
        Err(err) => {
            // R21 P0-4: stop NOT ONLY this CRD's watcher, but ALSO every
            // active sibling watcher in any group whose raw two-part rule
            // just became ambiguous/unclassified (TargetGate was already
            // updated to unresolved fail-closed by `refresh_filter_for_topology`).
            let affected_groups = ctx.active_filter().two_part_groups();
            stop_watcher(ctx, &gr).await;
            for active in ctx.watchers.resources() {
                if affected_groups.contains(&active.gvr.group) {
                    let active_gr = group_resource(&active);
                    stop_watcher(ctx, &active_gr).await;
                    state.pending.watchers.insert(active_gr, active);
                }
            }
            let _ = ctx.settle(
                crd_res,
                key,
                Err(MirrorError::blocked(format!(
                    "late CRD {name:?} filter resolution failed (ambiguous or incomplete catalog): {err}"
                ))),
            )?;
            state.pending.watchers.insert(gr, cr_res);
            state.pending.publish(&ctx.metrics);
            return Ok(());
        }
    };
    // Stop any previously active sibling watcher whose GVR is now excluded
    // or unclassified under the refreshed filter.
    for active in ctx.watchers.resources() {
        if filter.is_excluded(&active.gvr) {
            let active_gr = group_resource(&active);
            stop_watcher(ctx, &active_gr).await;
            state.pending.watchers.remove(&active_gr);
        } else if filter.has_unresolved_rule_for_gvr(&active.gvr) {
            let active_gr = group_resource(&active);
            stop_watcher(ctx, &active_gr).await;
            state.pending.watchers.insert(active_gr, active);
        }
    }
    if !is_deleting {
        // R18 P0-2 / R19 F2: only the EXACT incarnation (uid + source-uid
        // annotation) `mirror_crd` just recorded.
        let pinned = ctx.crd_idents.get(&name);
        ctx.target
            .wait_crd_established(
                &name,
                Some(&cr_res),
                pinned.as_ref().map(CrdIdentity::pin_ref),
                ctx.config.crd_established_timeout,
            )
            .await?;
    }
    state.crd_names.insert(name);
    if filter.is_excluded(&cr_res.gvr) || filter.crd_excluded_gvr(crd).is_some() {
        stop_watcher(ctx, &gr).await;
        state.pending.watchers.remove(&gr);
        state.pending.publish(&ctx.metrics);
    } else if filter.has_unresolved_rule_for_gvr(&cr_res.gvr) {
        stop_watcher(ctx, &gr).await;
        state.pending.watchers.insert(gr, cr_res);
        state.pending.publish(&ctx.metrics);
    } else {
        ctx.owners.add_kind(&cr_res);
        Box::pin(ensure_watcher(ctx, cr_res, true, &mut state.pending)).await;
    }
    // R22 P0-3 / P1-11: when a late CRD touched a two-part filter group,
    // reconcile the full desired watcher set so surviving siblings stopped
    // during pre-invalidation AND any newly eligible siblings (e.g. a
    // two-part include resolving to whole-group inclusion) start synced &
    // watched immediately even when `reconcile_interval` is disabled.
    if touches_two_part {
        Box::pin(reconcile_topology_after_upsert(
            ctx,
            state,
            crd_res,
            Some(crd),
        ))
        .await?;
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
async fn stop_two_part_group_watchers(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
    group: Option<&str>,
) {
    let Some(grp) = group else {
        return;
    };
    for active in ctx.watchers.resources() {
        if active.gvr.group == grp {
            let active_gr = group_resource(&active);
            stop_watcher(ctx, &active_gr).await;
            state.pending.watchers.insert(active_gr, active);
        }
    }
    state.pending.publish(&ctx.metrics);
}

async fn invalidate_optional_two_part_group(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
    group: Option<&str>,
) {
    if let Some(grp) = group {
        invalidate_two_part_group(ctx, state, grp).await;
    }
}

async fn remove_crd(
    ctx: &MirrorContext,
    state: &mut ControlLoop,
    crd_res: &DiscoveredResource,
    crd: &Value,
) -> Result<TornDown, MirrorError> {
    let id = extract_identity(crd, false)?;
    let key = id.key();
    let name = id.name;
    let src_uid = object_uid(crd);
    let crd_group = crd_group_name(crd);
    let active_filter = ctx.active_filter();
    let two_part_group = crd_group
        .as_deref()
        .filter(|g| active_filter.has_two_part_rule_for_group(g));
    // R24 P0-3: publish the conservative (unresolved, fail-closed) filter for
    // the affected group on `TargetGate` — atomically with the R23 P0-4
    // global epoch bump — BEFORE the first other `.await` (sibling joins,
    // target teardown, source `GET`), so a core owner deletion starting in
    // that window already sees the group protected. Nothing in this function
    // re-resolves the group afterwards: only a later topology reconciliation
    // does, so a failing source `GET` below leaves the invalidation active.
    match two_part_group {
        Some(grp) => {
            ctx.target
                .modify_write_filter(|f| f.unresolve_two_part_rules_for_group(grp))
                .await;
        }
        None => ctx.target.bump_protection_epoch().await,
    }
    // R23 P0-3: before tearing down a deleted CRD in a group touched by a
    // two-part filter rule, immediately stop active sibling watchers in that
    // group so they cannot keep writing under an obsolete whole-group
    // inclusion while teardown runs.
    stop_two_part_group_watchers(ctx, state, two_part_group).await;
    let torn = match Box::pin(teardown_target_crd(
        ctx,
        crd_res,
        &name,
        CrdPin::SourceUid(src_uid),
    ))
    .await
    {
        Ok(torn) => torn,
        Err(err) if err.holds_object() => {
            let _ = ctx.settle(crd_res, &key, Err(err))?;
            if let Some(gr) = gr_from_crd_name(&name) {
                stop_watcher(ctx, &gr).await;
            }
            if two_part_group.is_some() {
                invalidate_optional_two_part_group(ctx, state, two_part_group).await;
                if Box::pin(reconcile_topology_after_upsert(ctx, state, crd_res, None))
                    .await
                    .is_err()
                {
                    ctx.metrics.errors_total.inc();
                    state.pending.publish(&ctx.metrics);
                }
            }
            return Ok(TornDown::NotDeleted);
        }
        Err(err) => {
            invalidate_optional_two_part_group(ctx, state, two_part_group).await;
            return Err(err);
        }
    };
    ctx.held.release(&ctx.metrics, crd_res, &key);
    if matches!(torn, TornDown::Replaced | TornDown::SourcePresent(_)) {
        invalidate_optional_two_part_group(ctx, state, two_part_group).await;
        return Ok(torn);
    }
    let src_ref = ObjectRef::cluster(crd_res.gvr.clone(), &name);
    if ctx.source.get_json_optional(&src_ref).await?.is_none() {
        if let Some(gr) = gr_from_crd_name(&name) {
            let _was_pending = state.pending.watchers.remove(&gr);
        }
        state.crd_names.remove(&name);
    }
    // R23 P0-3: immediately invalidate the affected group on `TargetGate`,
    // refresh `DiscoveryFilter`, and reconcile topology even when
    // `reconcile_interval: None` so obsolete whole-group inclusions expire
    // immediately and newly excluded sibling writers stay stopped.
    if two_part_group.is_some() {
        invalidate_optional_two_part_group(ctx, state, two_part_group).await;
        Box::pin(reconcile_topology_after_upsert(ctx, state, crd_res, None)).await?;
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
#[path = "engine_r27_tests.rs"]
mod r27_tests;

#[cfg(test)]
#[path = "engine_r28_tests.rs"]
mod r28_tests;

#[cfg(test)]
#[path = "engine_r29_tests.rs"]
mod r29_tests;

#[cfg(test)]
#[path = "engine_soak_tests.rs"]
mod soak_tests;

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
    fn held_objects_tracks_per_gr_count_and_renders_report_on_demand() {
        use crate::engine::HeldObjects;
        use crate::metrics::MirrorMetrics;
        use std::sync::Arc;

        let metrics = Arc::new(MirrorMetrics::new());
        let held = Arc::new(HeldObjects::default());
        metrics.attach_held_source(Arc::clone(&held));

        let res = cm("v1");
        assert_eq!(metrics.held_objects.get(), 0);
        assert!(metrics.held_report().is_empty());

        let key_a = ObjectKey::namespaced("default", "cm-a");
        let key_b = ObjectKey::namespaced("default", "cm-b");
        held.hold(&metrics, &res, &key_a, "blocked a".to_owned());
        held.hold(&metrics, &res, &key_b, "blocked b".to_owned());
        assert_eq!(metrics.held_objects.get(), 2);
        assert!(held.contains(&res, &key_a));
        let report = metrics.held_report();
        assert!(report.contains("default/cm-a"), "{report}");
        assert!(report.contains("default/cm-b"), "{report}");

        held.release(&metrics, &res, &key_a);
        assert_eq!(metrics.held_objects.get(), 1);
        assert!(!held.contains(&res, &key_a));
        assert!(held.contains(&res, &key_b));
        let report2 = metrics.held_report();
        assert!(!report2.contains("default/cm-a"), "{report2}");
        assert!(report2.contains("default/cm-b"), "{report2}");

        held.retain_collection(&metrics, &res, &std::collections::BTreeSet::new());
        assert_eq!(metrics.held_objects.get(), 0);
        assert!(!held.contains(&res, &key_b));
        assert!(metrics.held_report().is_empty());
    }

    /// R20 P2-1: `HeldObjects` maintains a direct `held_crd_grs` index so
    /// `is_parent_crd_held` and `held_crd_group_resources` stay O(log K) /
    /// O(K) across hold, release, retain_collection, and drop_collection.
    #[test]
    fn r20_p2_01_held_objects_direct_crd_gr_index_stays_consistent() {
        use crate::engine::{HeldObjects, crd_resource};
        use crate::metrics::MirrorMetrics;
        use std::collections::BTreeSet;
        use std::sync::Arc;

        let metrics = Arc::new(MirrorMetrics::new());
        let held = HeldObjects::default();
        let crd_res = crd_resource();
        let cm_res = cm("v1");
        let w_gr = ("example.io".to_owned(), "widgets".to_owned());
        let g_gr = ("example.io".to_owned(), "gadgets".to_owned());

        assert!(!held.is_parent_crd_held(&w_gr));
        assert!(held.held_crd_group_resources().is_empty());

        // Non-CRD holds do NOT populate `held_crd_grs`.
        held.hold(
            &metrics,
            &cm_res,
            &ObjectKey::namespaced("default", "cm-1"),
            "non-crd".to_owned(),
        );
        assert!(!held.is_parent_crd_held(&w_gr));
        assert!(held.held_crd_group_resources().is_empty());

        // Holding two CRDs populates the direct index; duplicate hold on same
        // key does not double-count.
        let k_w = ObjectKey::cluster("widgets.example.io");
        let k_g = ObjectKey::cluster("gadgets.example.io");
        held.hold(&metrics, &crd_res, &k_w, "held 1".to_owned());
        held.hold(&metrics, &crd_res, &k_w, "held 1 updated".to_owned());
        held.hold(&metrics, &crd_res, &k_g, "held 2".to_owned());
        assert!(held.is_parent_crd_held(&w_gr));
        assert!(held.is_parent_crd_held(&g_gr));
        assert_eq!(
            held.held_crd_group_resources(),
            BTreeSet::from([w_gr.clone(), g_gr.clone()])
        );

        // Release removes only the released CRD.
        held.release(&metrics, &crd_res, &k_w);
        assert!(!held.is_parent_crd_held(&w_gr));
        assert!(held.is_parent_crd_held(&g_gr));

        // retain_collection rebuilds `held_crd_grs` accurately.
        held.retain_collection(&metrics, &crd_res, &BTreeSet::new());
        assert!(!held.is_parent_crd_held(&g_gr));
        assert!(held.held_crd_group_resources().is_empty());

        // drop_collection clears `held_crd_grs` when CRD collection drops.
        held.hold(&metrics, &crd_res, &k_w, "held again".to_owned());
        assert!(held.is_parent_crd_held(&w_gr));
        held.drop_collection(
            &metrics,
            &(
                rk_crd::GROUP.to_owned(),
                "customresourcedefinitions".to_owned(),
            ),
        );
        assert!(!held.is_parent_crd_held(&w_gr));
        assert!(held.held_crd_group_resources().is_empty());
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
