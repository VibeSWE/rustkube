//! [`SharedIndexInformer`] and its reflector state machine (`List` + `Watch`,
//! KEP-3157 `WatchList`, `410 Gone` relist recovery, bookmarks, and periodic resync).

use core::fmt;
use core::future::Future;
use core::time::Duration;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use rk_api_meta::ObjectMeta;
use rk_client_api::{
    ClientError, ClientErrorKind, ClientWatchEvent, Identity, ListOptions, NamespaceScope,
    RequestContext, ResourceObject, RkClient, WatchOptions, WatchStream,
};
use tokio::sync::{Notify, watch};

use crate::clock::{BackoffConfig, BackoffState, ClockInstant, InformerClock, ShutdownSignal};
use crate::error::InformerError;
use crate::events::{
    EventHub, EventSubscription, InformerEvent, SubscriptionConfig, SyncHandlerGuard,
};
use crate::index::IndexDef;
use crate::key::validate_meta_key;
use crate::store::{IndexerStore, Lister, StagedSnapshot};

/// Default page size passed in `ListOptions.limit` during initial list and relist.
pub const DEFAULT_LIST_PAGE_LIMIT: i64 = 500;

/// Ingest transform hook run on every decoded object before wrapping it in
/// `Arc<T>`, storing it in the cache, or delivering it to subscribers.
///
/// Ideal for stripping large unused fields (e.g. `metadata.managed_fields`,
/// `Node.status.images`, or noisy annotations) to reduce steady-state RSS.
pub type InformerTransform<T> = Arc<dyn Fn(&mut T) + Send + Sync>;

/// Tombstone object builder used in storeless reflector mode (`retain_store == false`)
/// to synthesize `InformerEvent::Deleted(Arc<T>)` when an object disappears or
/// changes UID across a full relist.
///
/// The supplied [`ObjectMeta`] carries the vanished object's `namespace`,
/// `name`, `uid`, and last observed `resource_version`.
pub type TombstoneFn<T> = Arc<dyn Fn(ObjectMeta) -> T + Send + Sync>;

/// Default tombstone constructor for any `T: ResourceObject + Default`,
/// populating `T::default()` with the vanished object's `ObjectMeta`.
#[must_use]
pub fn default_tombstone<T: ResourceObject + Default>() -> TombstoneFn<T> {
    Arc::new(|meta| {
        let mut obj = T::default();
        *obj.metadata_mut() = meta;
        obj
    })
}

/// Minimum watch lifetime before a clean EOF with zero events is treated as
/// healthy progress (matching Kubernetes reflector watch-duration heuristics).
const MIN_HEALTHY_WATCH_DURATION: Duration = Duration::from_secs(1);

/// Initial-sync strategy used by [`SharedIndexInformer`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum SyncMode {
    /// Classic Kubernetes `List` followed by `Watch(resourceVersion)`.
    ListWatch,
    /// KEP-3157 `WatchList` (`sendInitialEvents=true`, `allowWatchBookmarks=true`,
    /// `resourceVersionMatch=NotOlderThan`): receives `ADDED*` followed by
    /// `Bookmark { initial_events_end: true }` and stays on the same stream.
    ///
    /// Gracefully falls back to `ListWatch` for the remainder of the run if the
    /// server rejects `sendInitialEvents=true` with `400`, `403`, `405`, `422`,
    /// or `501`.
    WatchList,
    /// Default KEP-3157 `WatchList` with automatic transport and server
    /// compatibility fallback to `ListWatch`.
    ///
    /// Uses `WatchList` whenever `client.supports_watch_list()` is `true`
    /// (`RemoteClient`, `LoopbackClient`), falling back immediately and
    /// permanently for the run if the server rejects `sendInitialEvents=true`
    /// with `400`, `403`, `405`, `422`, or `501` (compatibility with Kubernetes
    /// < 1.30 apiservers). Falls back to `ListWatch` on clients that do not
    /// advertise `WatchList` support.
    #[default]
    WatchListWithFallback,
}

const _: () = assert!(core::mem::size_of::<SyncMode>() == 1);

/// Configuration for a [`SharedIndexInformer`].
#[derive(Clone, Debug)]
pub struct InformerConfig {
    /// Namespace scope (`Cluster` for all namespaces or cluster-scoped kinds;
    /// `Namespaced(ns)` for a single namespace).
    pub scope: NamespaceScope,
    /// Optional server-side label selector expression.
    pub label_selector: String,
    /// Optional server-side field selector expression.
    pub field_selector: String,
    /// Initial sync protocol (`ListWatch` vs KEP-3157 `WatchList`).
    pub sync_mode: SyncMode,
    /// Maximum cached objects allowed (eviction-free OOM guard; must be `>= 1`).
    pub max_objects: usize,
    /// Page size passed in `ListOptions.limit` during initial list and relist
    /// (`>= 1`, default [`DEFAULT_LIST_PAGE_LIMIT`]; clamped to `max_objects`).
    pub list_page_limit: i64,
    /// Optional local periodic resync interval (`None` = zero idle resync polling).
    pub resync_period: Option<Duration>,
    /// Optional server-side watch timeout in seconds.
    pub watch_timeout_seconds: Option<i64>,
    /// Request Kubernetes `BOOKMARK` progress events (`allowWatchBookmarks=true`).
    pub allow_watch_bookmarks: bool,
    /// Strip `metadata.managed_fields` on ingest before wrapping objects in
    /// `Arc<T>` and storing or dispatching them (default `false`).
    pub strip_managed_fields: bool,
    /// Track `(namespace, name)` keys present in the most recent full relist so
    /// [`Lister::last_relist_contains`] / [`crate::StoreSnapshot::last_relist_contains`]
    /// report membership (default `false`).
    pub track_relist_keys: bool,
    /// Retain `Arc<T>` objects inside the local `IndexerStore` cache
    /// (default `true`). When `false`, the informer operates in storeless
    /// reflector mode: it tracks minimal `(rv, uid)` metadata for exact relist
    /// diff/delete synthesis and delivers events without pinning `Arc<T>`
    /// objects in the store (requires a [`TombstoneFn<T>`], e.g. via
    /// [`SharedIndexInformer::new_storeless`] or
    /// [`crate::SharedInformerFactory::storeless_informer`]).
    pub retain_store: bool,
    /// Exponential backoff + jitter settings for relists and transient errors.
    pub backoff: BackoffConfig,
    /// Pluggable timer backend ([`InformerClock::Tokio`] or [`InformerClock::Manual`]).
    pub clock: InformerClock,
    /// Identity and tracing metadata attached to every `RkClient` list/watch call.
    pub request_context: RequestContext,
}

impl Default for InformerConfig {
    fn default() -> Self {
        Self {
            scope: NamespaceScope::Cluster,
            label_selector: String::new(),
            field_selector: String::new(),
            sync_mode: SyncMode::WatchListWithFallback,
            max_objects: 100_000,
            list_page_limit: DEFAULT_LIST_PAGE_LIMIT,
            resync_period: None,
            watch_timeout_seconds: None,
            allow_watch_bookmarks: true,
            strip_managed_fields: false,
            track_relist_keys: false,
            retain_store: true,
            backoff: BackoffConfig::default(),
            clock: InformerClock::Tokio,
            request_context: RequestContext::new(Identity::kube_controller_manager()),
        }
    }
}

impl InformerConfig {
    /// Creates a default [`InformerConfig`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the namespace scope.
    #[must_use]
    pub fn with_scope(mut self, scope: NamespaceScope) -> Self {
        self.scope = scope;
        self
    }

    /// Sets the server-side label selector.
    #[must_use]
    pub fn with_label_selector(mut self, selector: impl Into<String>) -> Self {
        self.label_selector = selector.into();
        self
    }

    /// Sets the server-side field selector.
    #[must_use]
    pub fn with_field_selector(mut self, selector: impl Into<String>) -> Self {
        self.field_selector = selector.into();
        self
    }

    /// Sets [`SyncMode`] (`ListWatch`, `WatchList`, or `WatchListWithFallback`).
    #[must_use]
    pub const fn with_sync_mode(mut self, mode: SyncMode) -> Self {
        self.sync_mode = mode;
        self
    }

    /// Sets the maximum object capacity (`>= 1`).
    #[must_use]
    pub const fn with_max_objects(mut self, max_objects: usize) -> Self {
        self.max_objects = max_objects;
        self
    }

    /// Sets the `ListOptions.limit` page size (`>= 1`; clamped to `max_objects` when issuing lists).
    #[must_use]
    pub const fn with_list_page_limit(mut self, limit: i64) -> Self {
        self.list_page_limit = limit;
        self
    }

    /// Sets an optional local cache resync interval (`None` disables periodic resync).
    #[must_use]
    pub const fn with_resync_period(mut self, period: Option<Duration>) -> Self {
        self.resync_period = period;
        self
    }

    /// Sets the server-side watch timeout in seconds.
    #[must_use]
    pub const fn with_watch_timeout_seconds(mut self, seconds: i64) -> Self {
        self.watch_timeout_seconds = Some(seconds);
        self
    }

    /// Enables or disables `allowWatchBookmarks`.
    #[must_use]
    pub const fn with_bookmarks(mut self, allow: bool) -> Self {
        self.allow_watch_bookmarks = allow;
        self
    }

    /// Enables or disables stripping `metadata.managed_fields` on ingest.
    #[must_use]
    pub const fn with_strip_managed_fields(mut self, strip: bool) -> Self {
        self.strip_managed_fields = strip;
        self
    }

    /// Enables or disables tracking the key set of the most recent full relist
    /// for [`Lister::last_relist_contains`].
    #[must_use]
    pub const fn with_track_relist_keys(mut self, track: bool) -> Self {
        self.track_relist_keys = track;
        self
    }

    /// Controls whether `Arc<T>` objects are retained in the local cache store
    /// (`true` by default; set `false` for storeless reflector mode).
    #[must_use]
    pub const fn with_retain_store(mut self, retain: bool) -> Self {
        self.retain_store = retain;
        self
    }

    /// Sets the retry/relist [`BackoffConfig`].
    #[must_use]
    pub const fn with_backoff(mut self, backoff: BackoffConfig) -> Self {
        self.backoff = backoff;
        self
    }

    /// Sets the [`InformerClock`] backend.
    #[must_use]
    pub fn with_clock(mut self, clock: InformerClock) -> Self {
        self.clock = clock;
        self
    }

    /// Sets the [`RequestContext`] used for `RkClient` list and watch requests.
    #[must_use]
    pub fn with_request_context(mut self, ctx: RequestContext) -> Self {
        self.request_context = ctx;
        self
    }

    /// Validates configuration invariants against `is_namespaced`.
    pub fn validate(&self, is_namespaced: bool) -> Result<(), InformerError> {
        if self.max_objects == 0 {
            return Err(InformerError::invalid_config("max_objects must be >= 1"));
        }
        if self.list_page_limit <= 0 {
            return Err(InformerError::invalid_config(
                "list_page_limit must be >= 1",
            ));
        }
        if let Some(secs) = self.watch_timeout_seconds {
            if secs < 0 {
                return Err(InformerError::invalid_config(
                    "watch_timeout_seconds must be non-negative",
                ));
            }
        }
        if let Some(period) = self.resync_period {
            if period.is_zero() {
                return Err(InformerError::invalid_config(
                    "resync_period must be non-zero when set",
                ));
            }
            if !self.retain_store {
                return Err(InformerError::invalid_config(
                    "resync_period cannot be enabled when retain_store is false",
                ));
            }
        }
        if !is_namespaced {
            if let NamespaceScope::Namespaced(ns) = &self.scope {
                return Err(InformerError::invalid_config(format!(
                    "cluster-scoped resource cannot be watched in namespace {ns:?}"
                )));
            }
        }
        self.scope.validate()?;
        self.backoff.validate()?;
        Ok(())
    }

    fn effective_list_page_limit(&self) -> i64 {
        let max_i64 = i64::try_from(self.max_objects).unwrap_or(i64::MAX);
        self.list_page_limit.min(max_i64).max(1)
    }

    fn list_options(&self, continue_token: &str) -> ListOptions {
        ListOptions {
            label_selector: self.label_selector.clone(),
            field_selector: self.field_selector.clone(),
            limit: self.effective_list_page_limit(),
            continue_: continue_token.to_owned(),
            ..ListOptions::default()
        }
    }

    fn watch_options_from_rv(&self, rv: &str) -> WatchOptions {
        let mut opts = WatchOptions::from_resource_version(rv)
            .with_label_selector(self.label_selector.clone())
            .with_field_selector(self.field_selector.clone())
            .with_bookmarks(self.allow_watch_bookmarks);
        if let Some(secs) = self.watch_timeout_seconds {
            opts = opts.with_timeout_seconds(secs);
        }
        opts
    }

    fn watch_list_options(&self) -> WatchOptions {
        let mut opts = WatchOptions::watch_list()
            .with_label_selector(self.label_selector.clone())
            .with_field_selector(self.field_selector.clone());
        if let Some(secs) = self.watch_timeout_seconds {
            opts = opts.with_timeout_seconds(secs);
        }
        opts
    }
}

/// Point-in-time diagnostic counters for a [`SharedIndexInformer`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct InformerStats {
    /// Total `list` calls issued.
    pub lists: u64,
    /// Total `watch` streams opened.
    pub watches: u64,
    /// Total full relists triggered after initial sync (e.g. `410 Gone` / `Expired`).
    pub relists: u64,
    /// Total watch object events (`ADDED`/`MODIFIED`/`DELETED`) processed.
    pub events_processed: u64,
    /// Total `BOOKMARK` events processed.
    pub bookmarks_received: u64,
    /// Total local periodic resync passes delivered.
    pub resyncs: u64,
    /// Total transient list/watch errors encountered.
    pub errors: u64,
    /// Total objects or lists rejected due to `max_objects` cap.
    pub capacity_rejections: u64,
    /// Total times KEP-3157 `WatchList` fell back to `ListWatch` after an
    /// unsupported-WatchList rejection (`400`/`403`/`405`/`422`/`501`).
    pub watch_list_fallbacks: u64,
    /// Current number of cached objects.
    pub objects_cached: usize,
    /// Approximate heap bytes owned by the `rk-meta-soa` metadata table.
    pub soa_memory_bytes: usize,
    /// Live interned symbols in the `rk-meta-soa` symbol table.
    pub soa_live_symbols: usize,
}

#[derive(Default)]
struct AtomicStats {
    lists: AtomicU64,
    watches: AtomicU64,
    relists: AtomicU64,
    events_processed: AtomicU64,
    bookmarks_received: AtomicU64,
    resyncs: AtomicU64,
    errors: AtomicU64,
    capacity_rejections: AtomicU64,
    watch_list_fallbacks: AtomicU64,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
enum SyncPhase {
    Pending,
    Synced,
    Stopped,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct SyncSnapshot {
    phase: SyncPhase,
    /// Monotonic generation of the current or most recent run (`0` before any run).
    run_gen: u64,
    /// Generation of the most recent run that stopped while still `Pending` (`0` if none).
    last_stopped_gen: u64,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct FactoryOwner {
    factory_id: u64,
    epoch: u64,
    aborted: bool,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum RunOwner {
    Direct,
    Factory(FactoryOwner),
}

struct RunState {
    active: Option<(u64, RunOwner)>,
    next_run_gen: u64,
    snapshot: SyncSnapshot,
}

impl RunState {
    fn new() -> Self {
        Self {
            active: None,
            next_run_gen: 1,
            snapshot: SyncSnapshot {
                phase: SyncPhase::Pending,
                run_gen: 0,
                last_stopped_gen: 0,
            },
        }
    }

    fn acquire_locked(&mut self, owner: RunOwner, sync_tx: &watch::Sender<SyncSnapshot>) -> u64 {
        let run_gen = self.next_run_gen;
        self.next_run_gen = self.next_run_gen.saturating_add(1);
        self.active = Some((run_gen, owner));
        self.snapshot.run_gen = run_gen;
        if self.snapshot.phase == SyncPhase::Stopped {
            self.snapshot.phase = SyncPhase::Pending;
        }
        sync_tx.send_replace(self.snapshot);
        run_gen
    }
}

struct InformerInner<T> {
    config: InformerConfig,
    transform: Option<InformerTransform<T>>,
    store: IndexerStore<T>,
    hub: Arc<EventHub<T>>,
    run_state: Mutex<RunState>,
    sync_tx: watch::Sender<SyncSnapshot>,
    run_exited: Notify,
    initial_dispatch_rv: OnceLock<String>,
    stats: AtomicStats,
}

impl<T: ResourceObject> InformerInner<T> {
    #[inline]
    fn apply_ingest_transform(&self, obj: &mut T) {
        if self.config.strip_managed_fields {
            let mf = &mut obj.metadata_mut().managed_fields;
            if !mf.is_empty() || mf.capacity() > 0 {
                *mf = Vec::new();
            }
        }
        if let Some(transform) = self.transform.as_ref() {
            transform(obj);
        }
    }
}

impl<T> InformerInner<T> {
    fn mark_synced(&self, run_gen: u64) {
        let mut state = self
            .run_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.active.is_some_and(|(g, _)| g == run_gen)
            && state.snapshot.phase != SyncPhase::Synced
        {
            state.snapshot.phase = SyncPhase::Synced;
            self.sync_tx.send_replace(state.snapshot);
        }
    }
}

/// RAII ownership guard ensuring single-runner exclusivity and atomic
/// `Pending -> Stopped` + ownership release + exit notification under `run_state`.
pub(crate) struct RunGuard<T> {
    inner: Arc<InformerInner<T>>,
    run_gen: u64,
}

impl<T> Drop for RunGuard<T> {
    fn drop(&mut self) {
        let mut state = self
            .inner
            .run_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.active.is_some_and(|(g, _)| g == self.run_gen) {
            state.active = None;
            if state.snapshot.phase == SyncPhase::Pending {
                state.snapshot.phase = SyncPhase::Stopped;
                state.snapshot.last_stopped_gen = self.run_gen;
                self.inner.sync_tx.send_replace(state.snapshot);
            }
            self.inner.run_exited.notify_waiters();
        }
    }
}

/// Result of attempting to prepare a factory-owned reflector run.
pub(crate) enum PreparedFactoryRun<T> {
    /// Ownership acquired immediately before task spawn.
    Acquired {
        guard: RunGuard<T>,
        min_run_gen: u64,
    },
    /// Previous run owned by the same factory is aborting; task awaits its exit.
    WaitForAborted { min_run_gen: u64 },
    /// A non-aborted runner (such as a direct `informer.run()` caller) is active.
    AlreadyRunning,
}

/// Zero-copy, single-reflector shared informer hub for resource type `T`.
///
/// Cloning [`SharedIndexInformer<T>`] returns a handle to the same underlying
/// cache, indexes, event hub, and sync state.
pub struct SharedIndexInformer<T> {
    inner: Arc<InformerInner<T>>,
}

impl<T> Clone for SharedIndexInformer<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T: ResourceObject> fmt::Debug for SharedIndexInformer<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedIndexInformer")
            .field("gvr", &T::gvr())
            .field("scope", &self.inner.config.scope)
            .field("has_synced", &self.has_synced())
            .field("objects_cached", &self.inner.store.len())
            .finish()
    }
}

impl<T: ResourceObject> SharedIndexInformer<T> {
    /// Creates a new [`SharedIndexInformer`] validated against `T::is_namespaced()`.
    pub fn new(config: InformerConfig) -> Result<Self, InformerError> {
        Self::with_options(config, None, None)
    }

    /// Creates a new [`SharedIndexInformer`] with an ingest [`InformerTransform<T>`]
    /// executed on every decoded object before wrapping it in `Arc<T>`.
    pub fn with_transform(
        config: InformerConfig,
        transform: InformerTransform<T>,
    ) -> Result<Self, InformerError> {
        Self::with_options(config, Some(transform), None)
    }

    /// Creates a new [`SharedIndexInformer`] with optional ingest `transform`
    /// and storeless `tombstone` constructor.
    ///
    /// When `config.retain_store` is `false`, `tombstone` must be `Some` so
    /// relist disappearances and same-key UID replacements still synthesize
    /// semantically complete [`InformerEvent::Deleted`] events.
    pub fn with_options(
        config: InformerConfig,
        transform: Option<InformerTransform<T>>,
        tombstone: Option<TombstoneFn<T>>,
    ) -> Result<Self, InformerError> {
        config.validate(T::is_namespaced())?;
        if !config.retain_store && tombstone.is_none() {
            return Err(InformerError::invalid_config(
                "retain_store=false requires a tombstone constructor; use SharedIndexInformer::new_storeless, SharedIndexInformer::with_options, or SharedInformerFactory::storeless_informer",
            ));
        }
        let store = IndexerStore::new(
            config.max_objects,
            config.retain_store,
            config.track_relist_keys,
            tombstone,
        );
        let run_state = RunState::new();
        let (sync_tx, _rx) = watch::channel(run_state.snapshot);
        Ok(Self {
            inner: Arc::new(InformerInner {
                config,
                transform,
                store,
                hub: Arc::new(EventHub::new()),
                run_state: Mutex::new(run_state),
                sync_tx,
                run_exited: Notify::new(),
                initial_dispatch_rv: OnceLock::new(),
                stats: AtomicStats::default(),
            }),
        })
    }

    /// Registers a named secondary index on this informer's cache.
    ///
    /// Safe to call both before [`Self::run`] and while running (existing cached
    /// objects are backfilled atomically).
    pub fn add_index(&self, def: IndexDef<T>) -> Result<(), InformerError> {
        self.inner.store.add_index(def)
    }

    /// Returns a concurrent [`Lister<T>`] reading from this informer's cache.
    ///
    /// Snapshot reads acquire a brief shared [`tokio::sync::watch`] read lock to
    /// clone an immutable snapshot `Arc` and never touch the writer mutex;
    /// label-selector queries acquire a brief shared [`std::sync::RwLock`] read
    /// lock over the `rk-meta-soa` table and its paired snapshot.
    #[must_use]
    pub fn lister(&self) -> Lister<T> {
        self.inner.store.lister()
    }

    /// `true` once the initial `List` or `WatchList` (`initial-events-end`
    /// bookmark) has populated the cache. Remains `true` across reconnects and
    /// `410 Gone` relists.
    #[inline]
    #[must_use]
    pub fn has_synced(&self) -> bool {
        self.inner.sync_tx.borrow().phase == SyncPhase::Synced
    }

    /// Immutable `resourceVersion` of the initial `List` or `WatchList`
    /// snapshot, recorded only after every initial `Added` delta has finished
    /// dispatching to all subscribers.
    ///
    /// Returns `None` until initial batch dispatch completes (and remains
    /// pinned to that first snapshot's `resourceVersion` across subsequent
    /// reconnects and `410 Gone` relists).
    #[inline]
    #[must_use]
    pub fn initial_dispatch_rv(&self) -> Option<&str> {
        self.inner.initial_dispatch_rv.get().map(String::as_str)
    }

    /// Resolves `Ok(())` once [`Self::has_synced`] becomes `true`, or
    /// `Err(InformerErrorKind::Cancelled)` if the reflector stops before syncing.
    pub async fn wait_for_sync(&self) -> Result<(), InformerError> {
        let mut rx = self.inner.sync_tx.subscribe();
        let initial = *rx.borrow_and_update();
        match initial.phase {
            SyncPhase::Synced => return Ok(()),
            SyncPhase::Stopped => {
                return Err(InformerError::cancelled(
                    "informer stopped before initial cache sync",
                ));
            }
            SyncPhase::Pending => {}
        }
        let initial_stopped_gen = initial.last_stopped_gen;
        loop {
            if rx.changed().await.is_err() {
                return Err(InformerError::cancelled(
                    "informer dropped before initial cache sync",
                ));
            }
            let snap = *rx.borrow_and_update();
            match snap.phase {
                SyncPhase::Synced => return Ok(()),
                SyncPhase::Stopped => {
                    return Err(InformerError::cancelled(
                        "informer stopped before initial cache sync",
                    ));
                }
                SyncPhase::Pending => {
                    if snap.last_stopped_gen > initial_stopped_gen {
                        return Err(InformerError::cancelled(
                            "informer stopped before initial cache sync",
                        ));
                    }
                }
            }
        }
    }

    /// Subscribes a bounded event handler with `capacity` and default
    /// [`OverflowPolicy::DropAndFlagResync`](crate::OverflowPolicy::DropAndFlagResync).
    pub fn add_event_handler(
        &self,
        capacity: usize,
    ) -> Result<EventSubscription<T>, InformerError> {
        self.subscribe(SubscriptionConfig::new(capacity))
    }

    /// Subscribes a bounded event handler with explicit [`SubscriptionConfig`].
    ///
    /// When `config.seed_initial_snapshot` is `true`, snapshot capture, initial
    /// seeding, and hub registration execute atomically under the store writer
    /// boundary so no event can be missed, duplicated, or delivered ahead of
    /// the seeded snapshot.
    pub fn subscribe(
        &self,
        config: SubscriptionConfig,
    ) -> Result<EventSubscription<T>, InformerError> {
        if config.seed_initial_snapshot {
            self.inner.store.subscribe_seeded(&self.inner.hub, config)
        } else {
            self.inner.hub.subscribe_unseeded(config)
        }
    }

    /// Registers an inline synchronous event handler (zero intermediate channel,
    /// ideal for fast key-enqueuing into a controller workqueue).
    pub fn add_sync_handler(
        &self,
        handler: impl Fn(&InformerEvent<T>) + Send + Sync + 'static,
    ) -> SyncHandlerGuard<T> {
        self.inner.hub.add_sync_handler(Arc::new(handler))
    }

    /// Active subscriber count (bounded channels + inline sync handlers).
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.inner.hub.subscriber_count()
    }

    /// Active configuration.
    #[inline]
    #[must_use]
    pub fn config(&self) -> &InformerConfig {
        &self.inner.config
    }

    /// Snapshot of current operational statistics.
    #[must_use]
    pub fn stats(&self) -> InformerStats {
        let (soa_memory_bytes, soa_live_symbols) = self.inner.store.soa_diagnostics();
        InformerStats {
            lists: self.inner.stats.lists.load(Ordering::Relaxed),
            watches: self.inner.stats.watches.load(Ordering::Relaxed),
            relists: self.inner.stats.relists.load(Ordering::Relaxed),
            events_processed: self.inner.stats.events_processed.load(Ordering::Relaxed),
            bookmarks_received: self.inner.stats.bookmarks_received.load(Ordering::Relaxed),
            resyncs: self.inner.stats.resyncs.load(Ordering::Relaxed),
            errors: self.inner.stats.errors.load(Ordering::Relaxed),
            capacity_rejections: self.inner.stats.capacity_rejections.load(Ordering::Relaxed),
            watch_list_fallbacks: self
                .inner
                .stats
                .watch_list_fallbacks
                .load(Ordering::Relaxed),
            objects_cached: self.inner.store.len(),
            soa_memory_bytes,
            soa_live_symbols,
        }
    }

    /// Prepares a factory-owned run synchronously inside
    /// [`crate::SharedInformerFactory::start`].
    pub(crate) fn prepare_factory_run(&self, factory_id: u64, epoch: u64) -> PreparedFactoryRun<T> {
        let mut state = self
            .inner
            .run_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match state.active {
            None => {
                let run_gen = state.acquire_locked(
                    RunOwner::Factory(FactoryOwner {
                        factory_id,
                        epoch,
                        aborted: false,
                    }),
                    &self.inner.sync_tx,
                );
                PreparedFactoryRun::Acquired {
                    guard: RunGuard {
                        inner: Arc::clone(&self.inner),
                        run_gen,
                    },
                    min_run_gen: run_gen,
                }
            }
            Some((prev_gen, RunOwner::Factory(owner)))
                if owner.factory_id == factory_id && owner.aborted =>
            {
                PreparedFactoryRun::WaitForAborted {
                    min_run_gen: prev_gen.saturating_add(1),
                }
            }
            Some(_) => PreparedFactoryRun::AlreadyRunning,
        }
    }

    /// Marks the currently active factory run as aborted when its
    /// [`crate::FactoryHandle`] is dropped so an immediate restart awaits its
    /// `RunGuard` cleanup instead of failing with `AlreadyRunning`. Never
    /// mutates a direct runner or a different factory epoch.
    pub(crate) fn mark_factory_epoch_aborted(&self, factory_id: u64, epoch: u64) {
        let mut state = self
            .inner
            .run_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((_, RunOwner::Factory(ref mut owner))) = state.active {
            if owner.factory_id == factory_id && owner.epoch == epoch {
                owner.aborted = true;
            }
        }
    }

    /// Drives a factory-owned reflector run prepared by [`Self::prepare_factory_run`].
    pub(crate) async fn run_prepared_factory<C: RkClient>(
        &self,
        client: &C,
        mut shutdown: ShutdownSignal,
        prepared: PreparedFactoryRun<T>,
        factory_id: u64,
        epoch: u64,
    ) -> Result<(), InformerError> {
        let guard = match prepared {
            PreparedFactoryRun::Acquired { guard, .. } => guard,
            PreparedFactoryRun::AlreadyRunning => {
                return Err(InformerError::already_running(
                    "informer reflector is already running",
                ));
            }
            PreparedFactoryRun::WaitForAborted { .. } => {
                let Some(acquired) = self
                    .wait_and_acquire_factory_run(factory_id, epoch, &mut shutdown)
                    .await?
                else {
                    return Ok(());
                };
                acquired
            }
        };
        let run_gen = guard.run_gen;
        let result = self.run_loop(client, run_gen, &mut shutdown).await;
        drop(guard);
        result
    }

    async fn wait_and_acquire_factory_run(
        &self,
        factory_id: u64,
        epoch: u64,
        shutdown: &mut ShutdownSignal,
    ) -> Result<Option<RunGuard<T>>, InformerError> {
        loop {
            if shutdown.is_triggered() {
                return Ok(None);
            }
            let notified = self.inner.run_exited.notified();
            tokio::pin!(notified);
            {
                let mut state = self
                    .inner
                    .run_state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                notified.as_mut().enable();
                match state.active {
                    None => {
                        if shutdown.is_triggered() {
                            return Ok(None);
                        }
                        let run_gen = state.acquire_locked(
                            RunOwner::Factory(FactoryOwner {
                                factory_id,
                                epoch,
                                aborted: false,
                            }),
                            &self.inner.sync_tx,
                        );
                        return Ok(Some(RunGuard {
                            inner: Arc::clone(&self.inner),
                            run_gen,
                        }));
                    }
                    Some((_, RunOwner::Factory(owner)))
                        if owner.factory_id == factory_id && owner.aborted => {}
                    Some(_) => {
                        return Err(InformerError::already_running(
                            "informer reflector is already running",
                        ));
                    }
                }
            }
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return Ok(None),
                () = &mut notified => {}
            }
        }
    }

    async fn await_sync_change(
        rx: &mut watch::Receiver<SyncSnapshot>,
        cancel: &mut ShutdownSignal,
        epoch_retired: &mut Option<ShutdownSignal>,
    ) -> Result<SyncSnapshot, InformerError> {
        let retired_fut = async {
            match epoch_retired.as_mut() {
                Some(sig) => sig.cancelled().await,
                None => core::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                let snap = *rx.borrow_and_update();
                if snap.phase == SyncPhase::Synced {
                    return Ok(snap);
                }
                Err(InformerError::cancelled(
                    "informer factory handle stopped before initial cache sync",
                ))
            }
            () = retired_fut => {
                let snap = *rx.borrow_and_update();
                if snap.phase == SyncPhase::Synced {
                    return Ok(snap);
                }
                Err(InformerError::cancelled(
                    "informer factory epoch retired before initial cache sync",
                ))
            }
            res = rx.changed() => {
                if res.is_err() {
                    return Err(InformerError::cancelled(
                        "informer dropped before initial cache sync",
                    ));
                }
                Ok(*rx.borrow_and_update())
            }
        }
    }

    /// Waits for initial cache sync starting from `min_run_gen`, ignoring the
    /// `Stopped` transition from an aborted earlier factory run (`< min_run_gen`),
    /// and racing against both `cancel` and (when `min_run_gen > 0`) the joined
    /// factory epoch's `epoch_retired` signal so waiters never hang if that epoch
    /// retires before acquiring `min_run_gen`.
    pub(crate) async fn wait_for_sync_from_run(
        &self,
        min_run_gen: u64,
        mut cancel: ShutdownSignal,
        mut epoch_retired: Option<ShutdownSignal>,
    ) -> Result<(), InformerError> {
        let mut rx = self.inner.sync_tx.subscribe();
        let mut snap = *rx.borrow_and_update();
        if snap.phase == SyncPhase::Synced {
            return Ok(());
        }
        if min_run_gen == 0 {
            // `min_run_gen == 0` means the factory did not claim ownership (e.g. a
            // direct `informer.run()` is active), so do not cancel on factory epoch
            // retirement — only on the active runner stopping or `cancel`.
            let mut no_epoch_retired = None;
            if snap.phase == SyncPhase::Stopped {
                return Err(InformerError::cancelled(
                    "informer stopped before initial cache sync",
                ));
            }
            let initial_stopped_gen = snap.last_stopped_gen;
            loop {
                snap = Self::await_sync_change(&mut rx, &mut cancel, &mut no_epoch_retired).await?;
                match snap.phase {
                    SyncPhase::Synced => return Ok(()),
                    SyncPhase::Stopped => {
                        return Err(InformerError::cancelled(
                            "informer stopped before initial cache sync",
                        ));
                    }
                    SyncPhase::Pending if snap.last_stopped_gen > initial_stopped_gen => {
                        return Err(InformerError::cancelled(
                            "informer stopped before initial cache sync",
                        ));
                    }
                    SyncPhase::Pending => {}
                }
            }
        }
        while snap.run_gen < min_run_gen {
            snap = Self::await_sync_change(&mut rx, &mut cancel, &mut epoch_retired).await?;
            if snap.phase == SyncPhase::Synced {
                return Ok(());
            }
        }
        loop {
            if snap.phase == SyncPhase::Synced {
                return Ok(());
            }
            if snap.phase == SyncPhase::Stopped || snap.last_stopped_gen >= min_run_gen {
                return Err(InformerError::cancelled(
                    "informer stopped before initial cache sync",
                ));
            }
            snap = Self::await_sync_change(&mut rx, &mut cancel, &mut epoch_retired).await?;
        }
    }

    /// Runs the reflector state machine (`List`/`Watch` or `WatchList` + `410`
    /// relist recovery + optional local periodic resync) until `shutdown` triggers.
    ///
    /// Enforces single-runner exclusivity: calling `run()` concurrently on a
    /// cloned handle returns `Err(InformerErrorKind::AlreadyRunning)`. Dropping
    /// or aborting the returned future — even before its first poll — releases
    /// ownership and unblocks any pending [`Self::wait_for_sync`] callers.
    pub fn run<'a, C: RkClient>(
        &'a self,
        client: &'a C,
        mut shutdown: ShutdownSignal,
    ) -> impl Future<Output = Result<(), InformerError>> + Send + 'a {
        let guard = {
            let mut state = self
                .inner
                .run_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if state.active.is_none() {
                let run_gen = state.acquire_locked(RunOwner::Direct, &self.inner.sync_tx);
                Some(RunGuard {
                    inner: Arc::clone(&self.inner),
                    run_gen,
                })
            } else {
                None
            }
        };

        async move {
            let Some(guard) = guard else {
                return Err(InformerError::already_running(
                    "informer reflector is already running",
                ));
            };
            let run_gen = guard.run_gen;
            let result = self.run_loop(client, run_gen, &mut shutdown).await;
            drop(guard);
            result
        }
    }

    async fn run_loop<C: RkClient>(
        &self,
        client: &C,
        run_gen: u64,
        shutdown: &mut ShutdownSignal,
    ) -> Result<(), InformerError> {
        let mut backoff = self.inner.config.backoff.state();
        let mut next_resync_at: Option<ClockInstant> = None;
        let mut watch_list_fallback = false;
        let mut phase: ReflectorPhase<C::TypedWatch<T>> = ReflectorPhase::NeedSync;

        while !shutdown.is_triggered() {
            phase = match phase {
                ReflectorPhase::NeedSync => {
                    self.sync_once(
                        client,
                        run_gen,
                        &mut watch_list_fallback,
                        &mut backoff,
                        shutdown,
                    )
                    .await
                }
                ReflectorPhase::OpenWatch { rv } => {
                    self.open_watch_step(client, rv, &mut backoff, shutdown)
                        .await
                }
                ReflectorPhase::LiveWatch { stream, rv } => {
                    self.drive_live_watch(stream, rv, &mut next_resync_at, &mut backoff, shutdown)
                        .await
                }
            };
        }
        Ok(())
    }

    async fn sync_once<C: RkClient>(
        &self,
        client: &C,
        run_gen: u64,
        watch_list_fallback: &mut bool,
        backoff: &mut BackoffState,
        shutdown: &mut ShutdownSignal,
    ) -> ReflectorPhase<C::TypedWatch<T>> {
        let use_watch_list = match self.inner.config.sync_mode {
            SyncMode::ListWatch => false,
            SyncMode::WatchList => !*watch_list_fallback,
            SyncMode::WatchListWithFallback => {
                !*watch_list_fallback && client.supports_watch_list()
            }
        };
        if use_watch_list {
            self.watch_list_sync_step(client, run_gen, watch_list_fallback, backoff, shutdown)
                .await
        } else {
            self.list_sync_step(client, run_gen, backoff, shutdown)
                .await
        }
    }

    async fn list_sync_step<C: RkClient>(
        &self,
        client: &C,
        run_gen: u64,
        backoff: &mut BackoffState,
        shutdown: &mut ShutdownSignal,
    ) -> ReflectorPhase<C::TypedWatch<T>> {
        match self.fetch_full_list(client, shutdown).await {
            Ok(Some((items, list_rv))) => {
                self.commit_snapshot(items, &list_rv, run_gen, backoff, shutdown)
                    .await
            }
            Ok(None) => ReflectorPhase::NeedSync,
            Err(err) => {
                self.handle_sync_error(&err, backoff, shutdown).await;
                ReflectorPhase::NeedSync
            }
        }
    }

    async fn fetch_full_list<C: RkClient>(
        &self,
        client: &C,
        shutdown: &mut ShutdownSignal,
    ) -> Result<Option<(StagedSnapshot<T>, String)>, InformerError> {
        let max_objects = self.inner.config.max_objects;
        let mut collected = StagedSnapshot::new();
        let mut continue_token = String::new();
        let mut list_rv = String::new();

        loop {
            if shutdown.is_triggered() {
                return Ok(None);
            }
            let opts = self.inner.config.list_options(&continue_token);
            self.inner.stats.lists.fetch_add(1, Ordering::Relaxed);
            let page = tokio::select! {
                biased;
                () = shutdown.cancelled() => return Ok(None),
                res = client.list_typed::<T>(&self.inner.config.request_context, self.inner.config.scope.clone(), &opts) => res?,
            };
            if !is_valid_sync_rv(&page.metadata.resource_version) {
                return Err(InformerError::watch_list_protocol(format!(
                    "list response returned invalid resourceVersion {:?}",
                    page.metadata.resource_version
                )));
            }
            if continue_token.is_empty() {
                list_rv = page.metadata.resource_version;
            } else if page.metadata.resource_version != list_rv {
                return Err(InformerError::watch_list_protocol(format!(
                    "list continuation page resourceVersion {:?} does not match initial page resourceVersion {list_rv:?}",
                    page.metadata.resource_version
                )));
            }
            for mut obj in page.items {
                self.inner.apply_ingest_transform(&mut obj);
                collected.upsert(obj, max_objects)?;
            }
            if page.metadata.continue_.is_empty() {
                break;
            }
            continue_token = page.metadata.continue_;
        }
        if !is_valid_sync_rv(&list_rv) {
            return Err(InformerError::watch_list_protocol(
                "list completed without a valid non-zero resourceVersion",
            ));
        }
        Ok(Some((collected, list_rv)))
    }

    async fn watch_list_sync_step<C: RkClient>(
        &self,
        client: &C,
        run_gen: u64,
        watch_list_fallback: &mut bool,
        backoff: &mut BackoffState,
        shutdown: &mut ShutdownSignal,
    ) -> ReflectorPhase<C::TypedWatch<T>> {
        let opts = self.inner.config.watch_list_options();
        self.inner.stats.watches.fetch_add(1, Ordering::Relaxed);
        let stream_res = tokio::select! {
            biased;
            () = shutdown.cancelled() => return ReflectorPhase::NeedSync,
            res = client.watch_typed::<T>(&self.inner.config.request_context, self.inner.config.scope.clone(), &opts) => res,
        };
        let stream = match stream_res {
            Ok(s) => s,
            Err(err) => {
                if is_watch_list_unsupported_error(&err) {
                    *watch_list_fallback = true;
                    self.inner
                        .stats
                        .watch_list_fallbacks
                        .fetch_add(1, Ordering::Relaxed);
                    return ReflectorPhase::NeedSync;
                }
                self.handle_sync_error(&InformerError::from(err), backoff, shutdown)
                    .await;
                return ReflectorPhase::NeedSync;
            }
        };
        self.finish_watch_list_initial(stream, run_gen, watch_list_fallback, backoff, shutdown)
            .await
    }

    async fn finish_watch_list_initial<S>(
        &self,
        mut stream: S,
        run_gen: u64,
        watch_list_fallback: &mut bool,
        backoff: &mut BackoffState,
        shutdown: &mut ShutdownSignal,
    ) -> ReflectorPhase<S>
    where
        S: WatchStream<Item = T> + Unpin,
    {
        let mut pending = StagedSnapshot::new();
        match self
            .collect_watch_list_initial(&mut stream, &mut pending, shutdown)
            .await
        {
            Ok(Some(end_rv)) => {
                match self
                    .commit_snapshot(pending, &end_rv, run_gen, backoff, shutdown)
                    .await
                {
                    ReflectorPhase::OpenWatch { rv } => ReflectorPhase::LiveWatch { stream, rv },
                    other => other,
                }
            }
            Ok(None) => ReflectorPhase::NeedSync,
            Err(err) => {
                if err
                    .client_error()
                    .is_some_and(is_watch_list_unsupported_error)
                {
                    *watch_list_fallback = true;
                    self.inner
                        .stats
                        .watch_list_fallbacks
                        .fetch_add(1, Ordering::Relaxed);
                    return ReflectorPhase::NeedSync;
                }
                self.handle_sync_error(&err, backoff, shutdown).await;
                ReflectorPhase::NeedSync
            }
        }
    }

    async fn collect_watch_list_initial<S>(
        &self,
        stream: &mut S,
        pending: &mut StagedSnapshot<T>,
        shutdown: &mut ShutdownSignal,
    ) -> Result<Option<String>, InformerError>
    where
        S: WatchStream<Item = T> + Unpin,
    {
        loop {
            let next = tokio::select! {
                biased;
                () = shutdown.cancelled() => return Ok(None),
                ev = stream.next_event() => ev,
            };
            let Some(item) = next else {
                return Err(InformerError::watch_list_protocol(
                    "watch-list stream ended before initial-events-end bookmark",
                ));
            };
            if let Some(end_rv) = self.apply_watch_list_event(item?, pending)? {
                return Ok(Some(end_rv));
            }
        }
    }

    fn apply_watch_list_event(
        &self,
        ev: ClientWatchEvent<T>,
        pending: &mut StagedSnapshot<T>,
    ) -> Result<Option<String>, InformerError> {
        let max_objects = self.inner.config.max_objects;
        match ev {
            ClientWatchEvent::Added(mut obj) | ClientWatchEvent::Modified(mut obj) => {
                self.inner.apply_ingest_transform(&mut obj);
                pending.upsert(obj, max_objects)?;
                Ok(None)
            }
            ClientWatchEvent::Deleted(obj) => {
                let (ns, name) = validate_meta_key(obj.metadata(), T::is_namespaced())?;
                pending.remove(ns, name);
                Ok(None)
            }
            ClientWatchEvent::Bookmark {
                resource_version,
                initial_events_end,
            } => {
                self.inner
                    .stats
                    .bookmarks_received
                    .fetch_add(1, Ordering::Relaxed);
                if initial_events_end {
                    if !is_valid_sync_rv(&resource_version) {
                        return Err(InformerError::watch_list_protocol(format!(
                            "watch-list initial-events-end bookmark returned invalid resourceVersion {resource_version:?}"
                        )));
                    }
                    return Ok(Some(resource_version));
                }
                Ok(None)
            }
            ClientWatchEvent::Error(status) => {
                Err(InformerError::from(ClientError::from_status(*status)))
            }
        }
    }

    async fn open_watch_step<C: RkClient>(
        &self,
        client: &C,
        rv: String,
        backoff: &mut BackoffState,
        shutdown: &mut ShutdownSignal,
    ) -> ReflectorPhase<C::TypedWatch<T>> {
        let opts = self.inner.config.watch_options_from_rv(&rv);
        self.inner.stats.watches.fetch_add(1, Ordering::Relaxed);
        let res = tokio::select! {
            biased;
            () = shutdown.cancelled() => return ReflectorPhase::OpenWatch { rv },
            r = client.watch_typed::<T>(&self.inner.config.request_context, self.inner.config.scope.clone(), &opts) => r,
        };
        match res {
            Ok(stream) => ReflectorPhase::LiveWatch { stream, rv },
            Err(err) => self.classify_watch_error(&err, rv, backoff, shutdown).await,
        }
    }

    async fn drive_live_watch<S>(
        &self,
        stream: S,
        rv: String,
        next_resync_at: &mut Option<ClockInstant>,
        backoff: &mut BackoffState,
        shutdown: &mut ShutdownSignal,
    ) -> ReflectorPhase<S>
    where
        S: WatchStream<Item = T> + Unpin,
    {
        match self.inner.config.resync_period {
            Some(period) => {
                self.drive_live_watch_with_resync(
                    stream,
                    rv,
                    period,
                    next_resync_at,
                    backoff,
                    shutdown,
                )
                .await
            }
            None => {
                self.drive_live_watch_plain(stream, rv, backoff, shutdown)
                    .await
            }
        }
    }

    async fn drive_live_watch_plain<S>(
        &self,
        mut stream: S,
        mut rv: String,
        backoff: &mut BackoffState,
        shutdown: &mut ShutdownSignal,
    ) -> ReflectorPhase<S>
    where
        S: WatchStream<Item = T> + Unpin,
    {
        let watch_opened_at = self.inner.config.clock.now();
        let mut made_progress = false;
        loop {
            let next = tokio::select! {
                biased;
                () = shutdown.cancelled() => return ReflectorPhase::OpenWatch { rv },
                ev = stream.next_event() => ev,
            };
            let Some(item) = next else {
                return self
                    .handle_watch_eof(rv, watch_opened_at, made_progress, backoff, shutdown)
                    .await;
            };
            match self.handle_live_item(item, &mut rv, shutdown).await {
                LiveEventOutcome::Continue { progress } => {
                    if progress {
                        made_progress = true;
                        backoff.reset();
                    }
                }
                LiveEventOutcome::WatchError(err) => {
                    return self.classify_watch_error(&err, rv, backoff, shutdown).await;
                }
                LiveEventOutcome::ApplyError(err) => {
                    self.handle_sync_error(&err, backoff, shutdown).await;
                    self.inner.stats.relists.fetch_add(1, Ordering::Relaxed);
                    return ReflectorPhase::NeedSync;
                }
            }
        }
    }

    async fn drive_live_watch_with_resync<S>(
        &self,
        mut stream: S,
        mut rv: String,
        period: Duration,
        next_resync_at: &mut Option<ClockInstant>,
        backoff: &mut BackoffState,
        shutdown: &mut ShutdownSignal,
    ) -> ReflectorPhase<S>
    where
        S: WatchStream<Item = T> + Unpin,
    {
        let watch_opened_at = self.inner.config.clock.now();
        let mut made_progress = false;

        let mut deadline =
            *next_resync_at.get_or_insert_with(|| self.inner.config.clock.add_now(period));
        if self.inner.config.clock.remaining_until(deadline).is_zero() {
            self.deliver_resync(shutdown).await;
            if shutdown.is_triggered() {
                return ReflectorPhase::OpenWatch { rv };
            }
            deadline = self.inner.config.clock.add_now(period);
            *next_resync_at = Some(deadline);
        }

        let resync_fut = self.inner.config.clock.sleep_until(deadline);
        tokio::pin!(resync_fut);
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return ReflectorPhase::OpenWatch { rv },
                () = &mut resync_fut => {
                    self.deliver_resync(shutdown).await;
                    let next_dl = self.inner.config.clock.add_now(period);
                    *next_resync_at = Some(next_dl);
                    resync_fut.set(self.inner.config.clock.sleep_until(next_dl));
                }
                ev = stream.next_event() => {
                    let Some(item) = ev else {
                        return self
                            .handle_watch_eof(rv, watch_opened_at, made_progress, backoff, shutdown)
                            .await;
                    };
                    match self.handle_live_item(item, &mut rv, shutdown).await {
                        LiveEventOutcome::Continue { progress } => {
                            if progress {
                                made_progress = true;
                                backoff.reset();
                            }
                        }
                        LiveEventOutcome::WatchError(err) => {
                            return self.classify_watch_error(&err, rv, backoff, shutdown).await;
                        }
                        LiveEventOutcome::ApplyError(err) => {
                            self.handle_sync_error(&err, backoff, shutdown).await;
                            self.inner.stats.relists.fetch_add(1, Ordering::Relaxed);
                            return ReflectorPhase::NeedSync;
                        }
                    }
                }
            }
        }
    }

    async fn handle_watch_eof<S>(
        &self,
        rv: String,
        watch_opened_at: ClockInstant,
        made_progress: bool,
        backoff: &mut BackoffState,
        shutdown: &mut ShutdownSignal,
    ) -> ReflectorPhase<S> {
        let elapsed = self.inner.config.clock.elapsed_since(watch_opened_at);
        if made_progress || elapsed >= MIN_HEALTHY_WATCH_DURATION {
            backoff.reset();
        } else {
            let delay = backoff.next_delay(None);
            self.sleep_cancellable(delay, shutdown).await;
        }
        ReflectorPhase::OpenWatch { rv }
    }

    async fn handle_live_item(
        &self,
        item: Result<ClientWatchEvent<T>, ClientError>,
        rv: &mut String,
        shutdown: &mut ShutdownSignal,
    ) -> LiveEventOutcome {
        match item {
            Ok(ev) => self.apply_live_event(ev, rv, shutdown).await,
            Err(err) => LiveEventOutcome::WatchError(err),
        }
    }

    async fn apply_live_event(
        &self,
        ev: ClientWatchEvent<T>,
        rv: &mut String,
        shutdown: &mut ShutdownSignal,
    ) -> LiveEventOutcome {
        match ev {
            ClientWatchEvent::Added(mut obj) | ClientWatchEvent::Modified(mut obj) => {
                self.inner.apply_ingest_transform(&mut obj);
                let arc = Arc::new(obj);
                match self
                    .inner
                    .store
                    .apply_upsert_and_capture(&arc, None, &self.inner.hub)
                {
                    Ok((out, targets)) => {
                        self.inner
                            .stats
                            .events_processed
                            .fetch_add(1, Ordering::Relaxed);
                        advance_rv_from_meta(rv, arc.metadata().resource_version());
                        self.inner.hub.dispatch_to(targets, out, shutdown).await;
                        LiveEventOutcome::Continue { progress: true }
                    }
                    Err(err) => LiveEventOutcome::ApplyError(err),
                }
            }
            ClientWatchEvent::Deleted(mut obj) => {
                self.inner.apply_ingest_transform(&mut obj);
                let arc = Arc::new(obj);
                match self.inner.store.apply_delete_and_capture(
                    Arc::clone(&arc),
                    None,
                    &self.inner.hub,
                ) {
                    Ok((maybe_out, targets)) => {
                        self.inner
                            .stats
                            .events_processed
                            .fetch_add(1, Ordering::Relaxed);
                        advance_rv_from_meta(rv, arc.metadata().resource_version());
                        if let Some(out) = maybe_out {
                            self.inner.hub.dispatch_to(targets, out, shutdown).await;
                        }
                        LiveEventOutcome::Continue { progress: true }
                    }
                    Err(err) => LiveEventOutcome::ApplyError(err),
                }
            }
            ClientWatchEvent::Bookmark {
                resource_version, ..
            } => {
                self.inner
                    .stats
                    .bookmarks_received
                    .fetch_add(1, Ordering::Relaxed);
                if is_valid_sync_rv(&resource_version) {
                    advance_rv_from_meta(rv, &resource_version);
                    self.inner.store.update_resource_version(&resource_version);
                    LiveEventOutcome::Continue { progress: true }
                } else {
                    LiveEventOutcome::Continue { progress: false }
                }
            }
            ClientWatchEvent::Error(status) => {
                LiveEventOutcome::WatchError(ClientError::from_status(*status))
            }
        }
    }

    async fn commit_snapshot<S>(
        &self,
        items: StagedSnapshot<T>,
        rv: &str,
        run_gen: u64,
        backoff: &mut BackoffState,
        shutdown: &mut ShutdownSignal,
    ) -> ReflectorPhase<S> {
        if !is_valid_sync_rv(rv) {
            let err = InformerError::watch_list_protocol(format!(
                "refusing to commit snapshot with invalid resourceVersion {rv:?}"
            ));
            self.handle_sync_error(&err, backoff, shutdown).await;
            return ReflectorPhase::NeedSync;
        }
        match self
            .inner
            .store
            .replace_staged_and_capture(items, rv, &self.inner.hub)
        {
            Ok((deltas, targets)) => {
                self.inner.mark_synced(run_gen);
                self.inner
                    .hub
                    .dispatch_batch_to(targets, deltas, shutdown)
                    .await;
                if !shutdown.is_triggered() {
                    let _ = self.inner.initial_dispatch_rv.get_or_init(|| rv.to_owned());
                }
                backoff.reset();
                ReflectorPhase::OpenWatch { rv: rv.to_owned() }
            }
            Err(err) => {
                self.handle_sync_error(&err, backoff, shutdown).await;
                ReflectorPhase::NeedSync
            }
        }
    }

    async fn classify_watch_error<S>(
        &self,
        err: &ClientError,
        rv: String,
        backoff: &mut BackoffState,
        shutdown: &mut ShutdownSignal,
    ) -> ReflectorPhase<S> {
        self.inner.stats.errors.fetch_add(1, Ordering::Relaxed);
        let delay = backoff.next_delay(err.retry_after_seconds());
        self.sleep_cancellable(delay, shutdown).await;

        if is_relist_trigger(err) {
            self.inner.stats.relists.fetch_add(1, Ordering::Relaxed);
            ReflectorPhase::NeedSync
        } else {
            ReflectorPhase::OpenWatch { rv }
        }
    }

    async fn handle_sync_error(
        &self,
        err: &InformerError,
        backoff: &mut BackoffState,
        shutdown: &mut ShutdownSignal,
    ) {
        self.inner.stats.errors.fetch_add(1, Ordering::Relaxed);
        if err.kind() == crate::error::InformerErrorKind::CapacityExceeded {
            self.inner
                .stats
                .capacity_rejections
                .fetch_add(1, Ordering::Relaxed);
        }
        let retry_after = err
            .client_error()
            .and_then(ClientError::retry_after_seconds);
        let delay = backoff.next_delay(retry_after);
        self.sleep_cancellable(delay, shutdown).await;
    }

    async fn deliver_resync(&self, shutdown: &mut ShutdownSignal) {
        if !self.has_synced() || shutdown.is_triggered() {
            return;
        }
        self.inner.stats.resyncs.fetch_add(1, Ordering::Relaxed);
        let (events, targets) = self
            .inner
            .store
            .snapshot_resync_and_capture(&self.inner.hub);
        self.inner
            .hub
            .dispatch_batch_to(targets, events, shutdown)
            .await;
    }

    async fn sleep_cancellable(&self, delay: Duration, shutdown: &mut ShutdownSignal) {
        if shutdown.is_triggered() {
            return;
        }
        tokio::select! {
            biased;
            () = shutdown.cancelled() => {}
            () = self.inner.config.clock.sleep(delay) => {}
        }
    }
}

impl<T: ResourceObject + Default> SharedIndexInformer<T> {
    /// Creates a storeless reflector (`retain_store = false`) using
    /// [`default_tombstone::<T>()`] for relist-synthesized deletes.
    pub fn new_storeless(config: InformerConfig) -> Result<Self, InformerError> {
        Self::with_options(
            config.with_retain_store(false),
            None,
            Some(default_tombstone::<T>()),
        )
    }

    /// Creates a storeless reflector (`retain_store = false`) with an ingest
    /// [`InformerTransform<T>`] and [`default_tombstone::<T>()`].
    pub fn new_storeless_with_transform(
        config: InformerConfig,
        transform: InformerTransform<T>,
    ) -> Result<Self, InformerError> {
        Self::with_options(
            config.with_retain_store(false),
            Some(transform),
            Some(default_tombstone::<T>()),
        )
    }
}

enum LiveEventOutcome {
    Continue { progress: bool },
    WatchError(ClientError),
    ApplyError(InformerError),
}

enum ReflectorPhase<S> {
    NeedSync,
    OpenWatch { rv: String },
    LiveWatch { stream: S, rv: String },
}

#[inline]
fn is_valid_sync_rv(rv: &str) -> bool {
    !rv.is_empty() && rv != "0"
}

fn is_relist_trigger(err: &ClientError) -> bool {
    err.is_resource_expired()
        || err.is_gone()
        || (err.kind() == ClientErrorKind::ApiStatus && err.status_code() == Some(410))
}

/// Returns `true` when an API status error indicates the server does not
/// support KEP-3157 `WatchList` (`sendInitialEvents=true`): HTTP `400`, `403`,
/// `405`, `422`, or `501` (matching older Kubernetes < 1.30 apiservers and
/// proxies that reject `sendInitialEvents=true`).
fn is_watch_list_unsupported_error(err: &ClientError) -> bool {
    if err.kind() != ClientErrorKind::ApiStatus {
        return false;
    }
    matches!(err.status_code(), Some(400 | 403 | 405 | 422 | 501))
        || matches!(
            err.reason(),
            Some("BadRequest" | "Forbidden" | "MethodNotAllowed" | "Invalid" | "NotImplemented")
        )
}

fn advance_rv_from_meta(rv: &mut String, candidate: &str) {
    if is_valid_sync_rv(candidate) {
        rv.clear();
        rv.push_str(candidate);
    }
}
