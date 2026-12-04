//! Top-level [`ApfController`], immutable [`ApfSnapshot`], atomic
//! [`SnapshotStore`] hot-reloading, and ergonomic [`ApfController::handle`]
//! middleware surface.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, PoisonError, RwLock};

use rk_api_flowcontrol::{
    FlowSchema, FlowSchemaStatus, PriorityLevelConfiguration, PriorityLevelConfigurationStatus,
};

use crate::bootstrap::{bootstrap_flow_schemas, bootstrap_priority_level_configurations};
use crate::classifier::CompiledClassifier;
use crate::error::ApfError;
use crate::fqsr::{ApfConfig, Permit, PriorityLevelStats, QueueSetPool};
use crate::metrics::{ApfMetrics, ApfMetricsSnapshot};
use crate::request::{Classification, RequestInfo, WorkEstimate};

/// Immutable compiled APF snapshot combining the [`CompiledClassifier`],
/// priority-level [`QueueSetPool`], and snapshot generation number.
#[derive(Debug)]
pub struct ApfSnapshot {
    generation: u64,
    classifier: CompiledClassifier,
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

    /// Computes `PriorityLevelConfigurationStatus` (`FlowSchemaReference`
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
/// Readers clone a single `Arc` under a read lock held only for the pointer copy
/// (never across classification or `.await`), and replaced snapshots are dropped
/// outside the write lock while in-flight requests safely finish on their
/// captured [`QueueSetPool`] `Arc`.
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
/// `FlowSchema` classification, shuffle-sharded FQSR, seat borrowing, and
/// watch-init seat permits.
#[derive(Debug)]
pub struct ApfController {
    config: ApfConfig,
    metrics: Arc<ApfMetrics>,
    store: SnapshotStore,
}

impl ApfController {
    /// Constructs a controller preloaded with all Kubernetes v1.37 mandatory &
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
        let pool = QueueSetPool::new(classifier.priority_levels(), &config, Arc::clone(&metrics));
        let snapshot = Arc::new(ApfSnapshot {
            generation: 1,
            classifier,
            pool,
        });
        Self {
            config,
            metrics,
            store: SnapshotStore::new(snapshot),
        }
    }

    /// Atomically compiles and publishes a new APF snapshot from updated
    /// `FlowSchema` and `PriorityLevelConfiguration` sets.
    ///
    /// In-flight requests retain their existing [`Permit`] / [`QueueSetPool`]
    /// safely without leaking seats; new requests immediately classify and
    /// queue against the new snapshot. Returns the new snapshot generation.
    pub fn reload(
        &self,
        flow_schemas: &[FlowSchema],
        priority_levels: &[PriorityLevelConfiguration],
    ) -> u64 {
        let classifier = CompiledClassifier::compile(flow_schemas, priority_levels);
        let pool = QueueSetPool::new(
            classifier.priority_levels(),
            &self.config,
            Arc::clone(&self.metrics),
        );
        let prev = self.store.load();
        let next_gen = prev.generation.saturating_add(1);
        let next = Arc::new(ApfSnapshot {
            generation: next_gen,
            classifier,
            pool,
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
        self.store.load().classifier.classify(req)
    }

    /// Returns computed `FlowSchemaStatus` (`Dangling` condition) for every
    /// `FlowSchema` in the current snapshot.
    #[must_use]
    pub fn flow_schema_statuses(&self) -> BTreeMap<String, FlowSchemaStatus> {
        self.store.load().flow_schema_statuses().clone()
    }

    /// Returns computed `PriorityLevelConfigurationStatus` (`FlowSchemaReference`
    /// condition) for every `PriorityLevelConfiguration` in the current snapshot.
    #[must_use]
    pub fn priority_level_statuses(&self) -> BTreeMap<String, PriorityLevelConfigurationStatus> {
        self.store.load().priority_level_statuses().clone()
    }

    /// Returns point-in-time concurrency and queue stats for priority level `name`.
    #[must_use]
    pub fn level_stats(&self, name: &str) -> Option<PriorityLevelStats> {
        self.store.load().level_stats(name)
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
        let snap = self.store.load();
        let classification = snap.classifier.classify(req);
        snap.pool.acquire(classification, work).await
    }

    /// Executes async handler `f` under APF concurrency control.
    ///
    /// * Acquires a [`Permit`] (exempt fast path or shuffle-sharded FQSR).
    /// * Runs `f(&permit).await` so the handler may inspect headers or release
    ///   watch-init seats early via [`Permit::finish_watch_init`].
    /// * If `work` specifies a non-zero tail phase (`final_seats > 0` and
    ///   `additional_latency > 0`), transitions the permit to `final_seats` and
    ///   holds those seats for `additional_latency` asynchronously after `f`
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
    if !work.has_tail_phase() || permit.classification().is_exempt || permit.seats_held() == 0 {
        drop(permit);
        return;
    }
    permit.transition_to_final_seats(work.final_seats);
    if permit.seats_held() == 0 {
        drop(permit);
        return;
    }
    let delay = work.additional_latency;
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            tokio::time::sleep(delay).await;
            drop(permit);
        });
    } else {
        drop(permit);
    }
}
