//! Reconciler runner [`Controller<K, R>`] wiring [`rk_informer::SharedIndexInformer`]
//! event handlers -> [`rk_workqueue::RateLimitingQueue`] -> bounded worker pool ->
//! [`Reconciler`].

use core::any::Any;
use core::fmt;
use core::future::Future;
use core::hash::Hash;
use core::pin::Pin;
use core::time::Duration;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use rk_client_api::ResourceObject;
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer, ShutdownSignal};
use rk_workqueue::{
    DEFAULT_MAX_DELAYED, DelayingQueueConfig, QueueClock, QueueMetricsSink, RateLimiter,
    RateLimitingQueue, WorkqueueErrorKind,
};
use tokio::task::JoinSet;

use crate::error::{ControllerError, ControllerErrorKind};
use crate::leader::{FencingToken, LeaseTerm};

/// Hard ceiling on worker tasks per controller (Track 06 §2.3 task budget).
pub const MAX_CONCURRENT_RECONCILES: usize = 64;

/// Default upper bound on worker drain time after lease loss or abort shutdown
/// before remaining worker tasks are forcefully aborted.
pub const DEFAULT_LEASE_LOSS_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

/// Action returned by [`Reconciler::reconcile`] controlling queue backoff.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum ReconcileAction {
    /// Reconciliation completed; clear rate-limiter failure history for this key.
    Done,
    /// Re-enqueue the key through the queue's rate limiter (exponential + bucket).
    Requeue,
    /// Re-enqueue the key after an explicit `Duration` without advancing failure backoff.
    RequeueAfter(Duration),
}

const _: () = assert!(core::mem::size_of::<ReconcileAction>() <= 24);

/// Execution context passed into [`Reconciler::reconcile`].
#[derive(Clone, Debug)]
pub struct ReconcileContext {
    shutdown: ShutdownSignal,
    lease_term: Option<LeaseTerm>,
    requeue_count: usize,
    worker_id: usize,
}

impl ReconcileContext {
    /// Returns `true` if controller shutdown or leadership revocation has fired.
    #[inline]
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.shutdown.is_triggered()
            || self
                .lease_term
                .as_ref()
                .is_some_and(|term| !term.is_valid())
    }

    /// Returns a cloneable [`ShutdownSignal`] bound to this controller run or
    /// active [`LeaseTerm`].
    #[inline]
    #[must_use]
    pub fn shutdown_signal(&self) -> ShutdownSignal {
        self.shutdown.clone()
    }

    /// Optional [`LeaseTerm`] gating this controller's writes.
    #[inline]
    #[must_use]
    pub fn lease_term(&self) -> Option<&LeaseTerm> {
        self.lease_term.as_ref()
    }

    /// Checks the monotonic write gate if this controller is running under a
    /// [`LeaseTerm`].
    pub fn check_lease(&self) -> Result<Option<FencingToken>, ControllerError> {
        match &self.lease_term {
            Some(term) => term.check_write_gate().map(Some),
            None => Ok(None),
        }
    }

    /// Consecutive rate-limited requeue count for the current key.
    #[inline]
    #[must_use]
    pub const fn requeue_count(&self) -> usize {
        self.requeue_count
    }

    /// Zero-based worker slot index within the controller's bounded worker pool.
    #[inline]
    #[must_use]
    pub const fn worker_id(&self) -> usize {
        self.worker_id
    }
}

/// Core reconciliation contract implemented by every Kubernetes controller.
///
/// Uses native RPITIT `impl Future + Send` (zero `#[async_trait]`, zero boxed futures).
pub trait Reconciler<K>: Send + Sync + 'static {
    /// Reconciles the state of `key`, returning a [`ReconcileAction`] or error.
    fn reconcile(
        &self,
        key: K,
        ctx: &ReconcileContext,
    ) -> impl Future<Output = Result<ReconcileAction, ControllerError>> + Send;
}

/// Configuration for a [`Controller`].
#[derive(Clone, Debug)]
pub struct ControllerConfig {
    /// Controller and workqueue name (used for diagnostics and `workqueue_*` metrics).
    pub name: String,
    /// Number of concurrent worker tasks (`1..=MAX_CONCURRENT_RECONCILES`, default `1`).
    pub max_concurrent_reconciles: usize,
    /// If `true` (default), drain in-flight items cleanly on shutdown; if `false`,
    /// initiate immediate shutdown.
    pub drain_on_shutdown: bool,
    /// Maximum distinct delayed keys in the workqueue's min-heap.
    pub max_delayed: usize,
    /// Maximum wall-clock grace period to wait for workers to exit after lease
    /// loss or immediate abort shutdown before calling `abort_all()`
    /// (default [`DEFAULT_LEASE_LOSS_DRAIN_TIMEOUT`]).
    pub lease_loss_drain_timeout: Duration,
    /// Injectable [`QueueClock`] for the controller's internal [`RateLimitingQueue`].
    pub clock: QueueClock,
    /// Optional Prometheus [`QueueMetricsSink`].
    pub metrics: QueueMetricsSink,
}

impl Default for ControllerConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            max_concurrent_reconciles: 1,
            drain_on_shutdown: true,
            max_delayed: DEFAULT_MAX_DELAYED,
            lease_loss_drain_timeout: DEFAULT_LEASE_LOSS_DRAIN_TIMEOUT,
            clock: QueueClock::Tokio,
            metrics: QueueMetricsSink::Disabled,
        }
    }
}

impl ControllerConfig {
    /// Creates a [`ControllerConfig`] with controller name `name` and 1 worker.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }

    /// Sets the bounded worker count (`1..=MAX_CONCURRENT_RECONCILES`).
    #[must_use]
    pub const fn with_max_concurrent_reconciles(mut self, workers: usize) -> Self {
        self.max_concurrent_reconciles = workers;
        self
    }

    /// Sets whether shutdown drains in-flight work.
    #[must_use]
    pub const fn with_drain_on_shutdown(mut self, drain: bool) -> Self {
        self.drain_on_shutdown = drain;
        self
    }

    /// Sets the bounded delayed-item capacity.
    #[must_use]
    pub const fn with_max_delayed(mut self, max_delayed: usize) -> Self {
        self.max_delayed = max_delayed;
        self
    }

    /// Sets the bounded worker drain timeout used on lease loss or abort shutdown.
    #[must_use]
    pub const fn with_lease_loss_drain_timeout(mut self, timeout: Duration) -> Self {
        self.lease_loss_drain_timeout = timeout;
        self
    }

    /// Sets the [`QueueClock`].
    #[must_use]
    pub fn with_clock(mut self, clock: QueueClock) -> Self {
        self.clock = clock;
        self
    }

    /// Sets the [`QueueMetricsSink`].
    #[must_use]
    pub fn with_metrics(mut self, metrics: QueueMetricsSink) -> Self {
        self.metrics = metrics;
        self
    }

    /// Validates configuration bounds.
    pub fn validate(&self) -> Result<(), ControllerError> {
        if self.max_concurrent_reconciles == 0
            || self.max_concurrent_reconciles > MAX_CONCURRENT_RECONCILES
        {
            return Err(ControllerError::invalid_config(format!(
                "max_concurrent_reconciles must be in 1..={MAX_CONCURRENT_RECONCILES}, got {}",
                self.max_concurrent_reconciles
            )));
        }
        if self.max_delayed == 0 {
            return Err(ControllerError::invalid_config("max_delayed must be >= 1"));
        }
        Ok(())
    }
}

/// Summary counters returned when a [`Controller`] finishes running.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ControllerStats {
    /// Total reconcile invocations executed.
    pub reconciles: u64,
    /// Reconciles returning `Ok(ReconcileAction::Done)`.
    pub succeeded: u64,
    /// Reconciles returning `Ok(ReconcileAction::Requeue)`.
    pub requeued: u64,
    /// Reconciles returning `Ok(ReconcileAction::RequeueAfter(_))`.
    pub requeued_after: u64,
    /// Reconciles returning `Err(_)` (excluding lease-loss aborts).
    pub errors: u64,
    /// Reconciles aborted due to `ControllerErrorKind::LeaseLost` or cancellation.
    pub lease_aborts: u64,
}

#[derive(Default)]
struct AtomicControllerStats {
    reconciles: AtomicU64,
    succeeded: AtomicU64,
    requeued: AtomicU64,
    requeued_after: AtomicU64,
    errors: AtomicU64,
    lease_aborts: AtomicU64,
}

impl AtomicControllerStats {
    fn snapshot(&self) -> ControllerStats {
        ControllerStats {
            reconciles: self.reconciles.load(Ordering::Relaxed),
            succeeded: self.succeeded.load(Ordering::Relaxed),
            requeued: self.requeued.load(Ordering::Relaxed),
            requeued_after: self.requeued_after.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            lease_aborts: self.lease_aborts.load(Ordering::Relaxed),
        }
    }
}

/// Number of cached objects seeded per cooperative batch before yielding and
/// checking shutdown / lease validity.
const SEED_YIELD_BATCH_SIZE: usize = 64;

/// Coordinates key `(namespace, name)` used to serialize startup lister
/// seeding against concurrent live informer deliveries for the same object.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct SeedCoords {
    namespace: String,
    name: String,
}

fn seed_coords<T: ResourceObject>(obj: &T) -> SeedCoords {
    let meta = obj.metadata();
    SeedCoords {
        namespace: if T::is_namespaced() {
            meta.namespace.clone()
        } else {
            String::new()
        },
        name: meta.name.clone(),
    }
}

/// Per-watched-informer delivery coordinator guaranteeing strict monotonic
/// ordering between startup cache seeding and inline live informer events:
///
/// * Before `lister.list_all()` snapshots the cache, `active_run` is armed and
///   `live_keys` is cleared.
/// * Every inline informer callback acquires this mutex, records the object's
///   [`SeedCoords`] in `live_keys` while a seed run is active, and runs the
///   mapper while holding the lock.
/// * Each seeded snapshot entry acquires the same mutex and is skipped only
///   when a live event delivered for its [`SeedCoords`] during this seed run
///   SUPERSEDES the entry ([`LiveSeen::supersedes`]) — otherwise its mapper
///   runs strictly before any subsequent live event for that key.
///
/// Because `SharedIndexInformer` commits every mutation to its snapshot BEFORE
/// invoking inline handlers, a live event normally postdates the snapshot. A
/// numeric snapshot entry is nevertheless still delivered after a live event
/// carrying an OLDER numeric revision — e.g. a stale watch `Deleted@10`
/// racing ahead of a seeded `@20` — so the mapper can fence against it. A
/// live event at an opaque / empty revision cannot be fenced against (the
/// mapper sees incomparable revisions), and opaque / missing snapshot
/// revisions are unordered too: both keep the conservative "any live event
/// supersedes" rule.
#[derive(Default)]
struct SeedTracker {
    active_run: u64,
    next_run: u64,
    live_keys: HashMap<SeedCoords, LiveSeen>,
}

/// Revisions of the live inline events delivered for one [`SeedCoords`]
/// during an active seed run (`Added` / `Modified` / `Deleted` alike).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct LiveSeen {
    /// Highest numeric `resourceVersion` seen, if any.
    max_numeric_rv: Option<u64>,
    /// A live event carried an opaque / empty (non-numeric) `resourceVersion`.
    /// It is unordered against any snapshot revision, so downstream mappers
    /// cannot fence a stale replay against it: such an event always wins.
    seen_non_numeric: bool,
}

impl LiveSeen {
    fn record(&mut self, resource_version: &str) {
        match resource_version.parse::<u64>() {
            Ok(rv) => self.max_numeric_rv = Some(self.max_numeric_rv.map_or(rv, |m| m.max(rv))),
            Err(_) => self.seen_non_numeric = true,
        }
    }

    /// `true` when the seeded snapshot entry at `snap_rv` must be skipped:
    /// any live event with a non-numeric revision supersedes every entry
    /// (e.g. a live `Modified@opaque-21` installing a blocking edge must never
    /// be overwritten by a stale seeded `@20`, which a mapper cannot order
    /// against it); otherwise a numeric `snap_rv` only by a live numeric
    /// revision `>= snap_rv`, and an opaque or empty `snap_rv` (unordered) by
    /// any live event.
    fn supersedes(&self, snap_rv: &str) -> bool {
        if self.seen_non_numeric {
            return true;
        }
        match snap_rv.parse::<u64>() {
            Ok(snap) => self.max_numeric_rv.is_some_and(|live| live >= snap),
            Err(_) => true,
        }
    }
}

/// Keys produced by one mapper call, materialized while the [`SeedTracker`]
/// lock is held, without a heap buffer for the common 0- and 1-key cases
/// (`watch_informer` / `watch_informer_keys` `Option<K>` mappers).
enum KeyBatch<K> {
    Empty,
    One(K),
    Many(Vec<K>),
}

impl<K> KeyBatch<K> {
    /// Drains `keys` completely, exactly like `collect::<Vec<K>>()`: the same
    /// `next()` calls in the same order (so lazy iterators run their side
    /// effects identically, under the caller's lock), but a 0/1-key output
    /// never allocates, and a `Vec<K>` mapper output with `>= 2` keys still
    /// goes through `collect` so its buffer is reused in place.
    fn from_keys<I: IntoIterator<Item = K>>(keys: I) -> Self {
        let mut iter = keys.into_iter();
        if iter.size_hint().0 >= 2 {
            return Self::Many(iter.collect());
        }
        let Some(first) = iter.next() else {
            return Self::Empty;
        };
        let Some(second) = iter.next() else {
            return Self::One(first);
        };
        let mut many = Vec::with_capacity(iter.size_hint().0.saturating_add(2));
        many.extend([first, second]);
        many.extend(iter);
        Self::Many(many)
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::One(_) => false,
            Self::Many(keys) => keys.is_empty(),
        }
    }

    /// Hands every key to `f`, in mapper order.
    fn for_each(self, mut f: impl FnMut(K)) {
        match self {
            Self::Empty => {}
            Self::One(key) => f(key),
            Self::Many(keys) => {
                for key in keys {
                    f(key);
                }
            }
        }
    }
}

struct SeedRunGuard {
    tracker: Arc<Mutex<SeedTracker>>,
    run_id: u64,
}

impl Drop for SeedRunGuard {
    fn drop(&mut self) {
        let mut state = self.tracker.lock().unwrap_or_else(PoisonError::into_inner);
        if state.active_run == self.run_id {
            state.active_run = 0;
            state.live_keys.clear();
            state.live_keys.shrink_to_fit();
        }
    }
}

type GuardHandle = Box<dyn Any + Send + Sync>;
type SyncWaitFuture = Pin<Box<dyn Future<Output = Result<(), ControllerError>> + Send>>;
type SyncWaitFn = Arc<dyn Fn() -> SyncWaitFuture + Send + Sync>;
type SeedFuture = Pin<Box<dyn Future<Output = bool> + Send>>;
type SeedQueueFn<K> = Arc<
    dyn Fn(RateLimitingQueue<K>, ShutdownSignal, Option<LeaseTerm>) -> SeedFuture + Send + Sync,
>;

struct RegisteredInformer<K> {
    wait_for_sync: SyncWaitFn,
    seed_queue: Option<SeedQueueFn<K>>,
}

struct ActiveRunGuard<'a, K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    running: &'a AtomicBool,
    queue: &'a RwLock<RateLimitingQueue<K>>,
}

impl<K> Drop for ActiveRunGuard<'_, K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    fn drop(&mut self) {
        {
            let mut slot = self.queue.write().unwrap_or_else(PoisonError::into_inner);
            if slot.shutting_down() {
                *slot = slot.fresh_clone();
            }
        }
        self.running.store(false, Ordering::Release);
    }
}

/// Informer-driven controller runner managing a [`RateLimitingQueue<K>`],
/// inline zero-channel informer handlers, cache-sync startup barriers, and a
/// bounded worker pool.
///
/// Reusable across sequential leadership terms: calling [`Self::run_with_lease`]
/// (or [`Self::run`]) after a prior run completed swaps in a fresh active
/// [`RateLimitingQueue<K>`], routes all registered informer handlers to it,
/// verifies all informer caches are synced, and re-seeds existing objects before
/// spawning workers.
pub struct Controller<K, R> {
    config: ControllerConfig,
    queue: Arc<RwLock<RateLimitingQueue<K>>>,
    reconciler: Arc<R>,
    stats: Arc<AtomicControllerStats>,
    sync_guards: Mutex<Vec<GuardHandle>>,
    informers: Mutex<Vec<RegisteredInformer<K>>>,
    running: AtomicBool,
}

impl<K, R> fmt::Debug for Controller<K, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Controller")
            .field("name", &self.config.name)
            .field(
                "max_concurrent_reconciles",
                &self.config.max_concurrent_reconciles,
            )
            .field("stats", &self.stats.snapshot())
            .finish_non_exhaustive()
    }
}

impl<K, R> Controller<K, R>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    R: Reconciler<K>,
{
    /// Constructs a [`Controller`] using upstream's default controller rate
    /// limiter (`MaxOf(Exponential(5ms..1000s), Bucket(10 qps, burst 100))`).
    pub fn new(reconciler: R, config: ControllerConfig) -> Result<Self, ControllerError> {
        let limiter = RateLimiter::default_controller_with_clock(config.clock.clone());
        Self::with_rate_limiter(reconciler, config, limiter)
    }

    /// Constructs a [`Controller`] with an explicit [`RateLimiter<K>`].
    pub fn with_rate_limiter(
        reconciler: R,
        config: ControllerConfig,
        limiter: RateLimiter<K>,
    ) -> Result<Self, ControllerError> {
        config.validate()?;
        let q_cfg = DelayingQueueConfig::new()
            .with_name(config.name.clone())
            .with_clock(config.clock.clone())
            .with_metrics(config.metrics.clone())
            .with_max_delayed(config.max_delayed);
        let queue = RateLimitingQueue::with_config(limiter, q_cfg)?;
        Ok(Self {
            config,
            queue: Arc::new(RwLock::new(queue)),
            reconciler: Arc::new(reconciler),
            stats: Arc::new(AtomicControllerStats::default()),
            sync_guards: Mutex::new(Vec::new()),
            informers: Mutex::new(Vec::new()),
            running: AtomicBool::new(false),
        })
    }

    /// Returns a handle to the controller's currently active [`RateLimitingQueue<K>`].
    #[must_use]
    pub fn queue(&self) -> RateLimitingQueue<K> {
        self.queue
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Borrows the underlying [`Reconciler`].
    #[inline]
    #[must_use]
    pub fn reconciler(&self) -> &R {
        &self.reconciler
    }

    /// Manually enqueues a key into the controller's active workqueue.
    pub fn enqueue(&self, key: K) {
        self.queue
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .add(key);
    }

    /// Snapshot of current reconciliation counters.
    #[must_use]
    pub fn stats(&self) -> ControllerStats {
        self.stats.snapshot()
    }

    /// Registers an informer as a read-only cache-sync barrier without
    /// enqueuing keys from its events.
    ///
    /// [`Self::run`] and [`Self::run_with_lease`] wait for all registered
    /// informers (both watched and read-only) to reach `Synced` before seeding
    /// the queue and spawning workers.
    pub fn wait_for_informer_sync<T: ResourceObject>(&self, informer: &SharedIndexInformer<T>) {
        let inf_sync = informer.clone();
        let wait_for_sync: SyncWaitFn = Arc::new(move || {
            let inf = inf_sync.clone();
            Box::pin(async move { inf.wait_for_sync().await.map_err(ControllerError::from) })
        });
        self.informers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(RegisteredInformer {
                wait_for_sync,
                seed_queue: None,
            });
    }

    /// Wires an inline zero-channel synchronous handler on `informer` that maps
    /// each [`InformerEvent<T>`] to `Option<K>` and immediately enqueues it,
    /// while also recording `informer`'s cache-sync barrier and initial-object
    /// enumeration callback.
    ///
    /// On [`Self::run`] / [`Self::run_with_lease`], the controller waits for
    /// all registered informers to sync and then enumerates `informer.lister()`
    /// so already-warm informers and re-acquired leadership terms never miss
    /// pre-existing objects.
    ///
    /// The handler remains registered for the lifetime of this [`Controller`]
    /// and unregisters automatically when the controller is dropped.
    pub fn watch_informer<T, F>(&self, informer: &SharedIndexInformer<T>, mapper: F)
    where
        T: ResourceObject,
        F: Fn(&InformerEvent<T>) -> Option<K> + Send + Sync + 'static,
    {
        self.watch_informer_many(informer, mapper);
    }

    /// Wires an inline synchronous handler on `informer` that maps each
    /// [`InformerEvent<T>`] to zero or more keys (e.g. secondary/owner watches),
    /// recording both its cache-sync barrier and initial-object enumeration.
    ///
    /// Startup cache seeding is strictly serialized with live inline deliveries
    /// per watched informer: a key that receives a live event at or after
    /// seeding begins is never replayed from the startup snapshot unless the
    /// snapshot entry carries a numeric `resourceVersion` newer than every
    /// numeric revision those live events carried (a stale live event).
    pub fn watch_informer_many<T, F, I>(&self, informer: &SharedIndexInformer<T>, mapper: F)
    where
        T: ResourceObject,
        F: Fn(&InformerEvent<T>) -> I + Send + Sync + 'static,
        I: IntoIterator<Item = K>,
    {
        let mapper = Arc::new(mapper);
        let mapper_handler = Arc::clone(&mapper);
        let q_slot = Arc::clone(&self.queue);
        let tracker = Arc::new(Mutex::new(SeedTracker::default()));
        let tracker_handler = Arc::clone(&tracker);
        let guard = informer.add_sync_handler(move |event| {
            let keys = {
                let mut state = tracker_handler
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if state.active_run != 0 && !event.is_resync() {
                    let obj = event.object().as_ref();
                    state
                        .live_keys
                        .entry(seed_coords(obj))
                        .or_default()
                        .record(&obj.metadata().resource_version);
                }
                KeyBatch::from_keys(mapper_handler(event))
            };
            if !keys.is_empty() {
                let q = q_slot.read().unwrap_or_else(PoisonError::into_inner);
                keys.for_each(|key| q.add(key));
            }
        });
        self.sync_guards
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Box::new(guard));

        let inf_sync = informer.clone();
        let wait_for_sync: SyncWaitFn = Arc::new(move || {
            let inf = inf_sync.clone();
            Box::pin(async move { inf.wait_for_sync().await.map_err(ControllerError::from) })
        });
        let lister = informer.lister();
        let seed_queue: SeedQueueFn<K> = Arc::new(move |queue, mut shutdown, lease_term| {
            let lister = lister.clone();
            let mapper = Arc::clone(&mapper);
            let tracker = Arc::clone(&tracker);
            Box::pin(async move {
                let run_id = {
                    let mut state = tracker.lock().unwrap_or_else(PoisonError::into_inner);
                    state.next_run = state.next_run.wrapping_add(1).max(1);
                    state.active_run = state.next_run;
                    state.live_keys.clear();
                    state.active_run
                };
                let _seed_guard = SeedRunGuard {
                    tracker: Arc::clone(&tracker),
                    run_id,
                };
                let Some(objs) =
                    snapshot_lister_cancellable(lister, &mut shutdown, lease_term.as_ref()).await
                else {
                    return false;
                };
                let mut processed_in_batch = 0usize;
                for obj in objs {
                    if processed_in_batch == 0
                        && (shutdown.is_triggered()
                            || lease_term.as_ref().is_some_and(|t| !t.is_valid()))
                    {
                        return false;
                    }
                    {
                        let keys = {
                            let state = tracker.lock().unwrap_or_else(PoisonError::into_inner);
                            let snap_rv = &obj.metadata().resource_version;
                            // Owned `SeedCoords` (two `String` clones) are only
                            // built when a live event actually raced this seed
                            // run; a lookup in an empty map is always a miss.
                            if !state.live_keys.is_empty()
                                && state
                                    .live_keys
                                    .get(&seed_coords(obj.as_ref()))
                                    .is_some_and(|l| l.supersedes(snap_rv))
                            {
                                KeyBatch::Empty
                            } else {
                                let event = InformerEvent::Added(obj);
                                KeyBatch::from_keys(mapper(&event))
                            }
                        };
                        keys.for_each(|key| queue.add(key));
                    }
                    processed_in_batch += 1;
                    if processed_in_batch >= SEED_YIELD_BATCH_SIZE {
                        processed_in_batch = 0;
                        tokio::task::yield_now().await;
                    }
                }
                !(shutdown.is_triggered() || lease_term.as_ref().is_some_and(|t| !t.is_valid()))
            })
        });
        self.informers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(RegisteredInformer {
                wait_for_sync,
                seed_queue: Some(seed_queue),
            });
    }

    /// Subscribes to `informer` events and enqueues all mapped keys without
    /// adding `informer` to the controller's startup `wait_for_sync` barrier.
    ///
    /// Use this for optional or best-effort secondary informers (such as DRA
    /// `ResourceClaim`s in `resourcequota-controller`): a missing API group or
    /// narrowed RBAC grant on the secondary informer must never block core
    /// reconciliation, while live events still enqueue affected keys once the
    /// informer syncs.
    pub fn watch_informer_many_best_effort<T, F, I>(
        &self,
        informer: &SharedIndexInformer<T>,
        mapper: F,
    ) where
        T: ResourceObject,
        F: Fn(&InformerEvent<T>) -> I + Send + Sync + 'static,
        I: IntoIterator<Item = K>,
    {
        let q_slot = Arc::clone(&self.queue);
        let guard = informer.add_sync_handler(move |event| {
            let keys = KeyBatch::from_keys(mapper(event));
            if !keys.is_empty() {
                let q = q_slot.read().unwrap_or_else(PoisonError::into_inner);
                keys.for_each(|key| q.add(key));
            }
        });
        self.sync_guards
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Box::new(guard));
    }

    /// Runs the bounded worker pool until `shutdown` triggers, then shuts down
    /// the workqueue (draining if configured) and joins all workers.
    ///
    /// First waits for all registered informers to reach `Synced`, then seeds
    /// the active queue from each watched informer's cache before spawning workers.
    pub async fn run(&self, shutdown: ShutdownSignal) -> Result<ControllerStats, ControllerError> {
        self.run_internal(shutdown, None).await
    }

    /// Runs the bounded worker pool scoped to a leader [`LeaseTerm`].
    ///
    /// Enforces both [`LeaseTerm::shutdown_signal`] and the term's local
    /// monotonic [`LeaseTerm::deadline`] (even for standalone terms obtained
    /// from [`crate::LeaseElector::try_acquire_or_renew`]), cancelling in-flight
    /// reconciliations immediately on leadership loss and bounding worker drain.
    pub async fn run_with_lease(
        &self,
        term: LeaseTerm,
    ) -> Result<ControllerStats, ControllerError> {
        let shutdown = term.shutdown_signal();
        self.run_internal(shutdown, Some(term)).await
    }

    fn prepare_active_queue(&self) -> RateLimitingQueue<K> {
        let mut slot = self.queue.write().unwrap_or_else(PoisonError::into_inner);
        if slot.shutting_down() {
            *slot = slot.fresh_clone();
        }
        slot.clone()
    }

    async fn sync_and_seed_informers(
        &self,
        queue: &RateLimitingQueue<K>,
        shutdown: &mut ShutdownSignal,
        lease_term: Option<&LeaseTerm>,
    ) -> Result<bool, ControllerError> {
        let (waiters, seeders): (Vec<SyncWaitFn>, Vec<SeedQueueFn<K>>) = {
            let reg = self
                .informers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let w = reg.iter().map(|r| Arc::clone(&r.wait_for_sync)).collect();
            let s = reg
                .iter()
                .filter_map(|r| r.seed_queue.as_ref().map(Arc::clone))
                .collect();
            (w, s)
        };

        if !waiters.is_empty() {
            let sync_all = async {
                for wait_fn in &waiters {
                    wait_fn().await?;
                }
                Ok::<(), ControllerError>(())
            };
            let sync_outcome = tokio::select! {
                biased;
                () = wait_controller_stop(shutdown, lease_term) => None,
                res = sync_all => Some(res),
            };
            match sync_outcome {
                None => {
                    if let Some(term) = lease_term {
                        term.revoke();
                    }
                    queue.shut_down_and_discard();
                    return Ok(false);
                }
                Some(Err(err)) => {
                    queue.shut_down_and_discard();
                    return Err(err);
                }
                Some(Ok(())) => {}
            }
        }

        if shutdown.is_triggered() || lease_term.is_some_and(|term| !term.is_valid()) {
            if let Some(term) = lease_term {
                term.revoke();
            }
            queue.shut_down_and_discard();
            return Ok(false);
        }

        for seed in &seeders {
            let completed = seed(queue.clone(), shutdown.clone(), lease_term.cloned()).await;
            if !completed {
                if let Some(term) = lease_term {
                    term.revoke();
                }
                queue.shut_down_and_discard();
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn supervise_workers(
        &self,
        workers: &mut JoinSet<()>,
        shutdown: &mut ShutdownSignal,
        lease_term: Option<&LeaseTerm>,
    ) -> Option<ControllerError> {
        loop {
            tokio::select! {
                biased;
                () = wait_controller_stop(shutdown, lease_term) => return None,
                joined = workers.join_next() => match joined {
                    Some(Err(err)) => {
                        return Some(ControllerError::reconcile(format!(
                            "controller {:?} worker task failed: {err}",
                            self.config.name
                        )));
                    }
                    Some(Ok(())) if workers.is_empty() => return None,
                    Some(Ok(())) => {}
                    None => return None,
                },
            }
        }
    }

    async fn drain_workers_gracefully(
        &self,
        queue: &RateLimitingQueue<K>,
        workers: &mut JoinSet<()>,
    ) -> Result<(), ControllerError> {
        let drain = queue.shut_down_with_drain();
        tokio::pin!(drain);
        loop {
            tokio::select! {
                biased;
                () = &mut drain => break,
                joined = workers.join_next() => match joined {
                    Some(Err(err)) => {
                        queue.shut_down_and_discard();
                        workers.abort_all();
                        if tokio::time::timeout(self.config.lease_loss_drain_timeout, async {
                            while workers.join_next().await.is_some() {}
                        })
                        .await
                        .is_err()
                        {
                            workers.detach_all();
                        }
                        return Err(ControllerError::reconcile(format!(
                            "controller {:?} worker task failed during drain: {err}",
                            self.config.name
                        )));
                    }
                    Some(Ok(())) if workers.is_empty() => {
                        queue.shut_down_and_discard();
                        break;
                    }
                    Some(Ok(())) => {}
                    None => break,
                },
            }
        }
        join_remaining_workers(workers, &self.config.name, false).await
    }

    async fn abort_and_join_workers(
        &self,
        queue: &RateLimitingQueue<K>,
        workers: &mut JoinSet<()>,
        lease_term: Option<&LeaseTerm>,
    ) -> Result<(), ControllerError> {
        if let Some(term) = lease_term {
            term.revoke();
        }
        queue.shut_down_and_discard();
        let total = self.config.lease_loss_drain_timeout;
        let hard_deadline = tokio::time::Instant::now().checked_add(total);
        let graceful_budget = total / 2;
        if let Ok(res) = tokio::time::timeout(
            graceful_budget,
            join_remaining_workers(workers, &self.config.name, true),
        )
        .await
        {
            return res;
        }
        workers.abort_all();
        let remaining = hard_deadline.map_or(Duration::ZERO, |dl| {
            dl.saturating_duration_since(tokio::time::Instant::now())
        });
        match tokio::time::timeout(
            remaining,
            join_remaining_workers(workers, &self.config.name, true),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => {
                // Hard deadline reached (e.g., a worker blocked synchronously
                // inside `poll` on a multithread runtime); detach already-aborted
                // tasks so `run_with_lease` cannot outlive `lease_loss_drain_timeout`.
                workers.detach_all();
                Ok(())
            }
        }
    }

    async fn run_internal(
        &self,
        mut shutdown: ShutdownSignal,
        lease_term: Option<LeaseTerm>,
    ) -> Result<ControllerStats, ControllerError> {
        if self
            .running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(ControllerError::invalid_config(format!(
                "controller {:?} is already running",
                self.config.name
            )));
        }
        let _run_guard = ActiveRunGuard {
            running: &self.running,
            queue: &self.queue,
        };

        let drain_mode = self.config.drain_on_shutdown && lease_term.is_none();
        let queue = self.prepare_active_queue();

        if !self
            .sync_and_seed_informers(&queue, &mut shutdown, lease_term.as_ref())
            .await?
        {
            return Ok(self.stats.snapshot());
        }

        let mut workers = JoinSet::new();
        for worker_id in 0..self.config.max_concurrent_reconciles {
            workers.spawn(run_worker(
                worker_id,
                queue.clone(),
                Arc::clone(&self.reconciler),
                Arc::clone(&self.stats),
                shutdown.clone(),
                lease_term.clone(),
                drain_mode,
            ));
        }

        if let Some(err) = self
            .supervise_workers(&mut workers, &mut shutdown, lease_term.as_ref())
            .await
        {
            if let Some(ref term) = lease_term {
                term.revoke();
            }
            queue.shut_down_and_discard();
            workers.abort_all();
            if tokio::time::timeout(self.config.lease_loss_drain_timeout, async {
                while workers.join_next().await.is_some() {}
            })
            .await
            .is_err()
            {
                workers.detach_all();
            }
            return Err(err);
        }

        if drain_mode {
            self.drain_workers_gracefully(&queue, &mut workers).await?;
        } else {
            self.abort_and_join_workers(&queue, &mut workers, lease_term.as_ref())
                .await?;
        }

        Ok(self.stats.snapshot())
    }
}

async fn join_remaining_workers(
    workers: &mut JoinSet<()>,
    name: &str,
    ignore_cancelled: bool,
) -> Result<(), ControllerError> {
    while let Some(joined) = workers.join_next().await {
        if let Err(err) = joined {
            if !ignore_cancelled || err.is_panic() {
                return Err(ControllerError::reconcile(format!(
                    "controller {name:?} worker task failed: {err}"
                )));
            }
        }
    }
    Ok(())
}

async fn snapshot_lister_cancellable<T: ResourceObject>(
    lister: Lister<T>,
    shutdown: &mut ShutdownSignal,
    lease_term: Option<&LeaseTerm>,
) -> Option<Vec<Arc<T>>> {
    if shutdown.is_triggered() || lease_term.is_some_and(|t| !t.is_valid()) {
        return None;
    }
    let mut snapshot_task = tokio::task::spawn_blocking(move || lister.list_all());
    let outcome = tokio::select! {
        biased;
        () = wait_controller_stop(shutdown, lease_term) => {
            snapshot_task.abort();
            None
        }
        res = &mut snapshot_task => res.ok(),
    };
    let objs = outcome?;
    if shutdown.is_triggered() || lease_term.is_some_and(|t| !t.is_valid()) {
        return None;
    }
    Some(objs)
}

async fn wait_controller_stop(shutdown: &mut ShutdownSignal, lease_term: Option<&LeaseTerm>) {
    match lease_term {
        Some(term) => {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {}
                () = term.wait_until_lost() => {}
            }
        }
        None => shutdown.cancelled().await,
    }
}

impl<R> Controller<ObjectKey, R>
where
    R: Reconciler<ObjectKey>,
{
    /// Convenience watch for primary `ObjectKey`-keyed controllers: enqueues
    /// `ObjectKey::from_meta(event.object().metadata(), T::is_namespaced())`
    /// on every informer event, waits for cache sync, and seeds pre-existing
    /// cached objects on startup.
    pub fn watch_informer_keys<T: ResourceObject>(&self, informer: &SharedIndexInformer<T>) {
        self.watch_informer(informer, |event| {
            ObjectKey::from_meta(event.object().metadata(), T::is_namespaced()).ok()
        });
    }
}

#[derive(Copy, Clone)]
enum QueueDisposition {
    Forget,
    RequeueRateLimited,
    RequeueAfter(Duration),
    Drop,
}

fn classify_outcome(
    result: Result<ReconcileAction, ControllerError>,
    stats: &AtomicControllerStats,
    shutting_down: bool,
) -> QueueDisposition {
    match result {
        Ok(ReconcileAction::Done) => {
            stats.succeeded.fetch_add(1, Ordering::Relaxed);
            QueueDisposition::Forget
        }
        Ok(ReconcileAction::Requeue) => {
            stats.requeued.fetch_add(1, Ordering::Relaxed);
            QueueDisposition::RequeueRateLimited
        }
        Ok(ReconcileAction::RequeueAfter(delay)) => {
            stats.requeued_after.fetch_add(1, Ordering::Relaxed);
            QueueDisposition::RequeueAfter(delay)
        }
        Err(err)
            if matches!(
                err.kind(),
                ControllerErrorKind::LeaseLost | ControllerErrorKind::Cancelled
            ) =>
        {
            stats.lease_aborts.fetch_add(1, Ordering::Relaxed);
            QueueDisposition::Drop
        }
        Err(_) => {
            stats.errors.fetch_add(1, Ordering::Relaxed);
            if shutting_down {
                QueueDisposition::Drop
            } else {
                QueueDisposition::RequeueRateLimited
            }
        }
    }
}

fn worker_should_stop(
    shutdown: &ShutdownSignal,
    lease_term: Option<&LeaseTerm>,
    drain_mode: bool,
) -> bool {
    match lease_term {
        Some(term) => shutdown.is_triggered() || !term.is_valid(),
        None => !drain_mode && shutdown.is_triggered(),
    }
}

async fn dequeue_next_item<K>(
    queue: &RateLimitingQueue<K>,
    shutdown: &mut ShutdownSignal,
    lease_term: Option<&LeaseTerm>,
    drain_mode: bool,
) -> Option<rk_workqueue::QueueGuard<K>>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    if let Some(term) = lease_term {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => None,
            () = term.wait_until_lost() => None,
            item = queue.get() => item,
        }
    } else if !drain_mode {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => None,
            item = queue.get() => item,
        }
    } else {
        queue.get().await
    }
}

async fn execute_reconcile<K, R>(
    reconciler: &R,
    key: K,
    ctx: &ReconcileContext,
    shutdown: &mut ShutdownSignal,
    lease_term: Option<&LeaseTerm>,
    drain_mode: bool,
) -> Result<ReconcileAction, ControllerError>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    R: Reconciler<K>,
{
    let mut fut = Box::pin(reconciler.reconcile(key, ctx));
    if let Some(term) = lease_term {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                Err(ControllerError::cancelled("controller shutdown while reconciling"))
            }
            () = term.wait_until_lost() => {
                Err(ControllerError::lease_lost("lease term lost while reconciling"))
            }
            out = &mut fut => out,
        }
    } else if !drain_mode {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                Err(ControllerError::cancelled("controller abort shutdown while reconciling"))
            }
            out = &mut fut => out,
        }
    } else {
        fut.await
    }
}

async fn apply_disposition<K>(
    queue: &RateLimitingQueue<K>,
    key: &K,
    disposition: QueueDisposition,
    shutdown: &mut ShutdownSignal,
    lease_term: Option<&LeaseTerm>,
) where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    match disposition {
        QueueDisposition::Forget => queue.forget(key),
        QueueDisposition::RequeueRateLimited => {
            requeue_with_backpressure(
                queue,
                key,
                RateLimitingQueue::try_add_rate_limited,
                shutdown,
                lease_term,
            )
            .await;
        }
        QueueDisposition::RequeueAfter(d) => {
            queue.forget(key);
            requeue_with_backpressure(
                queue,
                key,
                |q, k| q.try_add_after(k, d),
                shutdown,
                lease_term,
            )
            .await;
        }
        QueueDisposition::Drop => {}
    }
}

/// Short cooperative backoff before falling back to ready-queue re-enqueue
/// when the bounded delay heap is full (prevents hot-spin starvation of the
/// delay driver and shutdown supervisor on single-threaded runtimes while still
/// allowing retries to converge if a delay slot remains occupied).
const DELAY_HEAP_FULL_BACKOFF: Duration = Duration::from_millis(5);

async fn requeue_with_backpressure<K, F>(
    queue: &RateLimitingQueue<K>,
    key: &K,
    mut try_enqueue: F,
    shutdown: &mut ShutdownSignal,
    lease_term: Option<&LeaseTerm>,
) where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    F: FnMut(&RateLimitingQueue<K>, K) -> Result<(), rk_workqueue::WorkqueueError>,
{
    match try_enqueue(queue, key.clone()) {
        Err(err) if err.kind() == WorkqueueErrorKind::CapacityExceeded => {}
        Ok(()) | Err(_) => return,
    }

    if shutdown.is_triggered() || lease_term.is_some_and(|t| !t.is_valid()) || queue.shutting_down()
    {
        return;
    }

    // Wait for either delay-heap capacity (or queue shutdown/discard) or a short
    // cooperative backoff, raced against controller shutdown / lease loss.
    let stopped = tokio::select! {
        biased;
        () = wait_controller_stop(shutdown, lease_term) => true,
        () = queue.wait_for_delay_capacity() => false,
        () = tokio::time::sleep(DELAY_HEAP_FULL_BACKOFF) => false,
    };
    if stopped
        || shutdown.is_triggered()
        || lease_term.is_some_and(|t| !t.is_valid())
        || queue.shutting_down()
    {
        return;
    }

    if let Err(err) = try_enqueue(queue, key.clone()) {
        if err.kind() == WorkqueueErrorKind::CapacityExceeded
            && !shutdown.is_triggered()
            && lease_term.is_none_or(LeaseTerm::is_valid)
            && !queue.shutting_down()
        {
            queue.add(key.clone());
        }
    }
}

async fn run_worker<K, R>(
    worker_id: usize,
    queue: RateLimitingQueue<K>,
    reconciler: Arc<R>,
    stats: Arc<AtomicControllerStats>,
    mut shutdown: ShutdownSignal,
    lease_term: Option<LeaseTerm>,
    drain_mode: bool,
) where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    R: Reconciler<K>,
{
    while let Some(guard) =
        dequeue_next_item(&queue, &mut shutdown, lease_term.as_ref(), drain_mode).await
    {
        if worker_should_stop(&shutdown, lease_term.as_ref(), drain_mode) {
            if lease_term.is_some() {
                stats.lease_aborts.fetch_add(1, Ordering::Relaxed);
            }
            break;
        }

        // Borrowed from the guard (alive until the end of this iteration):
        // the only owned clone per reconcile is the one the reconciler takes.
        let key = guard.key();
        let ctx = ReconcileContext {
            shutdown: shutdown.clone(),
            lease_term: lease_term.clone(),
            requeue_count: queue.num_requeues(key),
            worker_id,
        };
        stats.reconciles.fetch_add(1, Ordering::Relaxed);

        let res = execute_reconcile(
            &*reconciler,
            key.clone(),
            &ctx,
            &mut shutdown,
            lease_term.as_ref(),
            drain_mode,
        )
        .await;

        let controller_stopping =
            shutdown.is_triggered() || lease_term.as_ref().is_some_and(|t| !t.is_valid());
        let disposition = classify_outcome(res, &stats, controller_stopping);
        apply_disposition(&queue, key, disposition, &mut shutdown, lease_term.as_ref()).await;

        if worker_should_stop(&shutdown, lease_term.as_ref(), drain_mode) {
            break;
        }
    }
}

#[cfg(test)]
mod seed_tests {
    use super::LiveSeen;

    fn seen(rvs: &[&str]) -> LiveSeen {
        let mut l = LiveSeen::default();
        for rv in rvs {
            l.record(rv);
        }
        l
    }

    #[test]
    fn numeric_snapshot_skipped_only_by_newer_or_equal_live_rv() {
        assert!(
            !seen(&["10"]).supersedes("20"),
            "stale Deleted@10 vs seed @20"
        );
        assert!(seen(&["20"]).supersedes("20"));
        assert!(seen(&["10", "25", "12"]).supersedes("20"));
        assert!(!seen(&["10", "19"]).supersedes("20"));
        assert!(!LiveSeen::default().supersedes("20"));
    }

    /// Astra 6.2 R17 P1: a live event at an opaque / empty revision is
    /// unordered against a numeric snapshot entry, so a mapper cannot fence a
    /// stale replay against it — it must supersede the entry (in any order
    /// relative to numeric live events).
    #[test]
    fn opaque_live_rv_supersedes_numeric_snapshot() {
        assert!(
            seen(&["opaque-21"]).supersedes("20"),
            "live Modified@opaque-21 vs stale seed @20"
        );
        assert!(seen(&[""]).supersedes("20"), "empty live RV is unordered");
        assert!(
            seen(&["10", "opaque-21"]).supersedes("20"),
            "numeric-then-opaque"
        );
        assert!(
            seen(&["opaque-21", "10"]).supersedes("20"),
            "opaque-then-numeric"
        );
        assert!(seen(&["opaque-21", "25"]).supersedes("20"));
    }

    #[test]
    fn opaque_or_empty_snapshot_skipped_by_any_live_event() {
        assert!(seen(&["opaque-a-2"]).supersedes("opaque-a-1"));
        assert!(seen(&["10"]).supersedes("opaque-a-1"));
        assert!(seen(&[""]).supersedes(""));
        assert!(seen(&["opaque-x", "10"]).supersedes("opaque-a-1"));
    }
}

#[cfg(test)]
mod key_batch_tests {
    use core::cell::Cell;

    use super::KeyBatch;

    fn drain<K>(batch: KeyBatch<K>) -> Vec<K> {
        let mut out = Vec::new();
        batch.for_each(|k| out.push(k));
        out
    }

    /// Yields `0..len` with an arbitrary (possibly lying) lower size bound,
    /// counting `next()` calls so lazy-iterator side effects can be compared.
    struct Probe<'a> {
        next: u32,
        len: u32,
        hint_lo: usize,
        calls: &'a Cell<usize>,
    }

    impl Iterator for Probe<'_> {
        type Item = u32;

        fn next(&mut self) -> Option<u32> {
            self.calls.set(self.calls.get() + 1);
            if self.next < self.len {
                self.next += 1;
                Some(self.next - 1)
            } else {
                None
            }
        }

        fn size_hint(&self) -> (usize, Option<usize>) {
            (self.hint_lo, None)
        }
    }

    #[test]
    fn key_batch_matches_vec_collect_including_next_calls() {
        for len in 0..6u32 {
            for hint_lo in 0..4usize {
                let (ref_calls, new_calls) = (Cell::new(0), Cell::new(0));
                let reference: Vec<u32> = Probe {
                    next: 0,
                    len,
                    hint_lo,
                    calls: &ref_calls,
                }
                .collect();
                let batch = KeyBatch::from_keys(Probe {
                    next: 0,
                    len,
                    hint_lo,
                    calls: &new_calls,
                });
                let ctx = format!("len={len} hint_lo={hint_lo}");
                assert_eq!(batch.is_empty(), reference.is_empty(), "{ctx}");
                assert_eq!(drain(batch), reference, "{ctx}");
                assert_eq!(new_calls.get(), ref_calls.get(), "{ctx}");
            }
        }
    }

    #[test]
    fn key_batch_zero_and_one_key_outputs_hold_no_heap_buffer() {
        assert!(matches!(KeyBatch::from_keys(None::<u32>), KeyBatch::Empty));
        assert!(matches!(KeyBatch::from_keys(Some(7u32)), KeyBatch::One(7)));
        assert!(matches!(
            KeyBatch::from_keys(Vec::<u32>::new()),
            KeyBatch::Empty
        ));
        assert!(matches!(KeyBatch::from_keys(vec![9u32]), KeyBatch::One(9)));
        assert!(matches!(
            KeyBatch::from_keys(core::iter::once_with(|| 3u32)),
            KeyBatch::One(3)
        ));
    }

    #[test]
    fn key_batch_reuses_multi_key_vec_buffer_in_place() {
        let keys: Vec<u32> = vec![1, 2, 3];
        let ptr = keys.as_ptr();
        match KeyBatch::from_keys(keys) {
            KeyBatch::Many(many) => {
                assert_eq!(many, [1, 2, 3]);
                assert_eq!(many.as_ptr(), ptr, "Vec mapper output re-collected");
            }
            KeyBatch::Empty | KeyBatch::One(_) => panic!("expected KeyBatch::Many"),
        }
    }
}
