//! Top-level [`ApfController`], immutable [`ApfSnapshot`], atomic
//! [`SnapshotStore`] hot-reloading, and ergonomic [`ApfController::handle`] /
//! [`ApfController::admit_http_request`] middleware surfaces.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use rk_api_flowcontrol::{
    FlowSchema, FlowSchemaStatus, PriorityLevelConfiguration, PriorityLevelConfigurationStatus,
};
use rk_client_api::Identity;

use crate::bootstrap::{bootstrap_flow_schemas, bootstrap_priority_level_configurations};
use crate::classifier::CompiledClassifier;
use crate::error::{ApfError, RejectReason};
use crate::fqsr::{ApfConfig, LevelAtomics, Permit, PriorityLevelStats, QueueSetPool};
use crate::metrics::{ApfMetrics, ApfMetricsSnapshot};
use crate::request::{Classification, RequestInfo, RequestInfoRef, WorkEstimate};

/// Immutable compiled APF snapshot combining the [`CompiledClassifier`],
/// persistent priority-level [`LevelAtomics`] handles, and snapshot generation
/// number.
#[derive(Debug)]
pub struct ApfSnapshot {
    generation: u64,
    classifier: CompiledClassifier,
    level_handles: Vec<Arc<LevelAtomics>>,
    pool: Arc<QueueSetPool>,
}

impl ApfSnapshot {
    /// Monotonically increasing snapshot generation (`1` for initial build).
    #[inline]
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the compiled `FlowSchema` classifier.
    #[inline]
    #[must_use]
    pub const fn classifier(&self) -> &CompiledClassifier {
        &self.classifier
    }

    /// Computes `FlowSchemaStatus` (`Dangling` condition) for every configured
    /// `FlowSchema` in this snapshot.
    #[inline]
    #[must_use]
    pub fn flow_schema_statuses(&self) -> &BTreeMap<String, FlowSchemaStatus> {
        self.classifier.flow_schema_statuses()
    }

    /// Computes `PriorityLevelConfigurationStatus` (`ConcurrencyShared`
    /// condition) for every configured `PriorityLevelConfiguration` in this snapshot.
    #[inline]
    #[must_use]
    pub fn priority_level_statuses(&self) -> &BTreeMap<String, PriorityLevelConfigurationStatus> {
        self.classifier.priority_level_statuses()
    }

    /// Point-in-time concurrency and queue statistics for priority level `name`.
    #[must_use]
    pub fn level_stats(&self, name: &str) -> Option<PriorityLevelStats> {
        self.pool.level_stats(name)
    }
}

/// Atomic publication store for [`ApfSnapshot`] (zero-new-dependency `ArcSwap`
/// idiom matching `rk-authz::SnapshotStore`).
///
/// [`Self::load`] clones a single `Arc` under a read lock held only for the
/// pointer copy. The per-request path ([`ApfController::acquire`]) instead
/// classifies under the read lock via `with_current` (no `Arc` refcount
/// traffic, no snapshot pinned while queued) and releases it before any
/// `.await`. Replaced snapshots are dropped outside the write lock while
/// in-flight requests safely finish on the persistent [`QueueSetPool`].
#[derive(Debug)]
pub struct SnapshotStore {
    current: RwLock<Arc<ApfSnapshot>>,
}

impl SnapshotStore {
    /// Creates a store initialized with `initial`.
    #[must_use]
    pub fn new(initial: Arc<ApfSnapshot>) -> Self {
        Self {
            current: RwLock::new(initial),
        }
    }

    /// Loads the current [`ApfSnapshot`] handle.
    #[inline]
    #[must_use]
    pub fn load(&self) -> Arc<ApfSnapshot> {
        let guard = self.current.read().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&guard)
    }

    /// Runs `f` on the current [`ApfSnapshot`] under the read lock without
    /// cloning its `Arc`. `f` must be short and synchronous (it can never
    /// `.await`: the guard is confined to this call).
    #[inline]
    fn with_current<R>(&self, f: impl FnOnce(&ApfSnapshot) -> R) -> R {
        let guard = self.current.read().unwrap_or_else(PoisonError::into_inner);
        f(&guard)
    }

    /// Atomically swaps the published snapshot and drops the previous `Arc`
    /// outside the write lock.
    pub fn swap(&self, next: Arc<ApfSnapshot>) -> Arc<ApfSnapshot> {
        let mut guard = self.current.write().unwrap_or_else(PoisonError::into_inner);
        core::mem::replace(&mut *guard, next)
    }
}

/// Result wrapper returned by [`ApfController::handle`] pairing the handler's
/// output with the matched APF [`Classification`] for response header emission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handled<T> {
    /// Value returned by the user handler.
    pub value: T,
    /// Matched `FlowSchema` and `PriorityLevelConfiguration` classification.
    pub classification: Classification,
}

impl<T> Handled<T> {
    /// Writes `X-Kubernetes-PF-FlowSchema-UID` and `X-Kubernetes-PF-PriorityLevel-UID`
    /// onto `headers`.
    #[inline]
    pub fn write_http_headers(&self, headers: &mut http::HeaderMap) {
        self.classification.write_http_headers(headers);
    }

    /// Returns the two canonical Kubernetes APF response header `(name, value)` pairs.
    #[inline]
    #[must_use]
    pub fn header_pairs(&self) -> [(&'static str, &str); 2] {
        self.classification.header_pairs()
    }

    /// Unwraps the inner handler value.
    #[inline]
    pub fn into_inner(self) -> T {
        self.value
    }
}

/// API Priority and Fairness (APF) controller managing live-reloadable
/// `FlowSchema` classification, persistent shuffle-sharded FQSR, dynamic seat
/// borrowing, and watch-init seat permits.
#[derive(Debug)]
pub struct ApfController {
    config: ApfConfig,
    metrics: Arc<ApfMetrics>,
    pool: Arc<QueueSetPool>,
    store: SnapshotStore,
    reload_lock: Mutex<()>,
}

impl ApfController {
    /// Constructs a controller preloaded with all Kubernetes v1.37.3 mandatory &
    /// suggested bootstrap `FlowSchema` and `PriorityLevelConfiguration` objects.
    #[must_use]
    pub fn with_bootstrap(config: ApfConfig) -> Self {
        let flow_schemas = bootstrap_flow_schemas();
        let priority_levels = bootstrap_priority_level_configurations();
        Self::new(config, &flow_schemas, &priority_levels)
    }

    /// Constructs a controller compiled from explicit `FlowSchema` and
    /// `PriorityLevelConfiguration` slices.
    #[must_use]
    pub fn new(
        config: ApfConfig,
        flow_schemas: &[FlowSchema],
        priority_levels: &[PriorityLevelConfiguration],
    ) -> Self {
        let metrics = Arc::new(ApfMetrics::new(config.apiserver_metrics.clone()));
        let classifier = CompiledClassifier::compile(flow_schemas, priority_levels);
        let (pool, level_handles) =
            QueueSetPool::new(classifier.priority_levels(), &config, Arc::clone(&metrics));
        let snapshot = Arc::new(ApfSnapshot {
            generation: 1,
            classifier,
            level_handles,
            pool: Arc::clone(&pool),
        });
        Self {
            config,
            metrics,
            pool,
            store: SnapshotStore::new(snapshot),
            reload_lock: Mutex::new(()),
        }
    }

    /// Atomically compiles and publishes a new APF snapshot from updated
    /// `FlowSchema` and `PriorityLevelConfiguration` sets.
    ///
    /// Serialized via an internal reload mutex so concurrent reloads ALWAYS
    /// publish strictly increasing generations. Reconfigures the persistent
    /// [`QueueSetPool`] in place — preserving active seat occupancy and queued
    /// waiters on retained priority levels while keeping in-flight permits of
    /// removed priority levels counted against the shared global pool until
    /// released.
    pub fn reload(
        &self,
        flow_schemas: &[FlowSchema],
        priority_levels: &[PriorityLevelConfiguration],
    ) -> u64 {
        let _reload_guard = self
            .reload_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let prev = self.store.load();
        let classifier =
            CompiledClassifier::compile_with_prev(flow_schemas, priority_levels, &prev.classifier);
        let level_handles = self.pool.reconfigure(classifier.priority_levels());
        let next_gen = prev.generation.saturating_add(1);
        let next = Arc::new(ApfSnapshot {
            generation: next_gen,
            classifier,
            level_handles,
            pool: Arc::clone(&self.pool),
        });
        let old = self.store.swap(next);
        drop(old);
        self.metrics.record_reload();
        next_gen
    }

    /// Returns the currently published [`ApfSnapshot`].
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> Arc<ApfSnapshot> {
        self.store.load()
    }

    /// Current snapshot generation number.
    #[inline]
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.store.load().generation()
    }

    /// Classifies `req` against the current snapshot without acquiring seats.
    #[must_use]
    pub fn classify(&self, req: &RequestInfo) -> Classification {
        self.classify_ref(req.as_ref())
    }

    /// Zero-allocation borrowed counterpart of [`Self::classify`].
    #[must_use]
    pub fn classify_ref(&self, req: RequestInfoRef<'_>) -> Classification {
        self.store
            .with_current(|snap| snap.classifier.classify_ref(req))
    }

    /// Returns computed `FlowSchemaStatus` (`Dangling` condition) for every
    /// `FlowSchema` in the current snapshot.
    #[must_use]
    pub fn flow_schema_statuses(&self) -> BTreeMap<String, FlowSchemaStatus> {
        self.store.load().flow_schema_statuses().clone()
    }

    /// Returns computed `PriorityLevelConfigurationStatus` (`ConcurrencyShared`
    /// condition) for every `PriorityLevelConfiguration` in the current snapshot.
    #[must_use]
    pub fn priority_level_statuses(&self) -> BTreeMap<String, PriorityLevelConfigurationStatus> {
        self.store.load().priority_level_statuses().clone()
    }

    /// Returns point-in-time concurrency and queue stats for priority level `name`.
    #[must_use]
    pub fn level_stats(&self, name: &str) -> Option<PriorityLevelStats> {
        self.pool.level_stats(name)
    }

    /// Returns the number of quiescing (removed) priority levels still draining
    /// in-flight permits or already-queued waiters.
    #[must_use]
    pub fn quiescing_level_count(&self) -> usize {
        self.pool.quiescing_level_count()
    }

    /// Captures a snapshot of all APF observability counters.
    #[must_use]
    pub fn metrics(&self) -> ApfMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Classifies `req` and acquires an RAII [`Permit`] (seat guard) according
    /// to `work`.
    ///
    /// On rejection, returns an [`ApfError`] carrying `429 Too Many Requests`,
    /// `Retry-After`, and the matched [`Classification`] UIDs.
    ///
    /// # Errors
    /// Returns [`ApfError`] when rejected by concurrency limit, full queue, or
    /// wait timeout.
    pub async fn acquire(&self, req: &RequestInfo, work: WorkEstimate) -> Result<Permit, ApfError> {
        self.acquire_ref(req.as_ref(), work).await
    }

    /// Borrowed counterpart of [`Self::acquire`]: classifies `req` synchronously
    /// before awaiting seat acquisition so callers never clone identity strings
    /// or hold borrowed request slices across `.await`.
    ///
    /// # Errors
    /// Returns [`ApfError`] when rejected by concurrency limit, full queue, or
    /// wait timeout.
    pub fn acquire_ref<'a>(
        &'a self,
        req: RequestInfoRef<'_>,
        work: WorkEstimate,
    ) -> impl Future<Output = Result<Permit, ApfError>> + Send + use<'a> {
        // Classify and resolve the level handle under the snapshot read lock
        // (released before the async block below) instead of cloning the
        // `Arc<ApfSnapshot>`; every snapshot shares `self.pool`.
        let (classification, level) = self.store.with_current(|snap| {
            let classification = snap.classifier.classify_ref(req);
            let level = snap
                .level_handles
                .get(classification.uid_headers.priority_level_index)
                .cloned();
            (classification, level)
        });
        async move {
            let Some(level) = level else {
                self.metrics.record_rejected(RejectReason::ConcurrencyLimit);
                return Err(ApfError::rejected(
                    RejectReason::ConcurrencyLimit,
                    self.config.default_retry_after_secs,
                    classification,
                    "priority level handle missing in snapshot",
                ));
            };
            self.pool.acquire(level, classification, work).await
        }
    }

    /// Clean HTTP integration helper mapping an incoming [`http::Request`] +
    /// authenticated [`Identity`] + [`WorkEstimate`] to either an admitted
    /// `(Permit, http::HeaderMap)` (carrying `X-Kubernetes-PF-FlowSchema-UID`
    /// and `X-Kubernetes-PF-PriorityLevel-UID`) or a ready-to-send `429 Too
    /// Many Requests` Kubernetes `Status` JSON [`http::Response<String>`]
    /// carrying `Retry-After` and both PF UID headers.
    ///
    /// # Errors
    /// Returns a `429 Too Many Requests` [`http::Response<String>`] on rejection.
    pub async fn admit_http_request<B>(
        &self,
        req: &http::Request<B>,
        identity: &Identity,
        work: WorkEstimate,
    ) -> Result<(Permit, http::HeaderMap), http::Response<String>> {
        let info = RequestInfo::from_http_request(req, identity);
        self.admit_request(&info, work).await
    }

    /// Clean HTTP integration helper for callers that already parsed a
    /// [`RequestInfo`]: returns either `(Permit, http::HeaderMap)` with APF
    /// response headers or a `429 Too Many Requests` Kubernetes `Status` JSON
    /// [`http::Response<String>`].
    ///
    /// # Errors
    /// Returns a `429 Too Many Requests` [`http::Response<String>`] on rejection.
    pub async fn admit_request(
        &self,
        req: &RequestInfo,
        work: WorkEstimate,
    ) -> Result<(Permit, http::HeaderMap), http::Response<String>> {
        match self.acquire(req, work).await {
            Ok(permit) => {
                let mut headers = http::HeaderMap::new();
                permit.write_http_headers(&mut headers);
                Ok((permit, headers))
            }
            Err(err) => Err(err.to_status_json_response()),
        }
    }

    /// Executes async handler `f` under APF concurrency control.
    ///
    /// * Acquires a [`Permit`] (exempt fast path or shuffle-sharded FQSR).
    /// * Runs `f(&permit).await` so the handler may inspect headers or release
    ///   watch-init seats early via [`Permit::finish_watch_init`].
    /// * If `work` specifies a non-zero tail phase (`final_seats > 0` and
    ///   `additional_latency > 0`), charges main-phase service duration, caps
    ///   `final_seats` to currently held seats (extending `additional_latency`
    ///   proportionally to preserve total seat-time work), transitions the
    ///   permit to `final_seats`, and holds those seats asynchronously after `f`
    ///   completes; otherwise releases all seats immediately upon return.
    ///
    /// # Errors
    /// Returns [`ApfError`] (`429 Too Many Requests`) if the request cannot be
    /// dispatched.
    pub async fn handle<F, T>(
        &self,
        req: &RequestInfo,
        work: WorkEstimate,
        f: F,
    ) -> Result<Handled<T>, ApfError>
    where
        F: AsyncFnOnce(&Permit) -> T,
    {
        let permit = self.acquire(req, work).await?;
        let classification = permit.classification().clone();
        let value = f(&permit).await;
        finalize_permit(permit, work);
        Ok(Handled {
            value,
            classification,
        })
    }

    /// Executes a pre-built future `fut` under APF concurrency control,
    /// returning its output paired with the matched [`Classification`].
    ///
    /// # Errors
    /// Returns [`ApfError`] (`429 Too Many Requests`) if the request cannot be
    /// dispatched.
    pub async fn execute<Fut, T>(
        &self,
        req: &RequestInfo,
        work: WorkEstimate,
        fut: Fut,
    ) -> Result<Handled<T>, ApfError>
    where
        Fut: Future<Output = T>,
    {
        let permit = self.acquire(req, work).await?;
        let classification = permit.classification().clone();
        let value = fut.await;
        finalize_permit(permit, work);
        Ok(Handled {
            value,
            classification,
        })
    }
}

fn finalize_permit(permit: Permit, work: WorkEstimate) {
    let held = permit.seats_held();
    if !work.has_tail_phase() || permit.classification().is_exempt || held == 0 {
        drop(permit);
        return;
    }
    permit.mark_main_phase_finished();
    let (tail_seats, tail_delay) = work.capped_tail(held);
    permit.transition_to_final_seats(tail_seats);
    if permit.seats_held() == 0 || tail_delay.is_zero() {
        drop(permit);
        return;
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            tokio::time::sleep(tail_delay).await;
            drop(permit);
        });
    } else {
        drop(permit);
    }
}
