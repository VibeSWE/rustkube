//! Tokio adapter for periodic time-based MVCC history compaction over any
//! [`KvStore`].
//!
//! The planner ([`CompactionTracker`]) and the runtime-agnostic loop live in
//! [`rk_store_api::compaction`] so `rk-etcd-shim` (Tier 1) shares them; this
//! module drives that loop on the tokio timer ([`run_compaction_loop`],
//! [`PeriodicCompactor`]) for `ApiServer` and `rustkube-server-single`.
//!
//! Mirrors upstream `kube-apiserver` / `etcd` auto-compaction
//! (`--compaction-interval` / `--compaction-retention`, default `5m` / `5m`).
//! Planning follows [`KvStore::durable_compacted_revision`], so a Raft store
//! restored from a newer checkpoint still logs the `Compact` entry that keeps
//! aged revisions expired after a fallback to an older checkpoint + WAL replay.

use core::future::Future;
use std::sync::Arc;

use rk_store_api::KvStore;
pub use rk_store_api::compaction::{
    CompactionConfig, CompactionEvent, CompactionGate, CompactionHooks, CompactionMetrics,
    CompactionObserver, CompactionStats, CompactionTracker, DEFAULT_COMPACTION_INTERVAL,
    DEFAULT_COMPACTION_RETENTION, MAX_COMPACTION_DURATION,
};
use tokio::sync::watch;

/// The tokio timer driving [`rk_store_api::compaction::run_compaction_loop`].
fn sleep_until(deadline: std::time::Instant) -> tokio::time::Sleep {
    tokio::time::sleep_until(tokio::time::Instant::from_std(deadline))
}

/// Runs periodic time-based MVCC compaction over any borrowed `store: &S`
/// until `stop` resolves, on the current tokio runtime's timer.
///
/// Returns immediately with zeroed stats if `!config.is_enabled()`.
pub async fn run_compaction_loop<S: KvStore, F: Future<Output = ()>>(
    store: &S,
    config: CompactionConfig,
    hooks: CompactionHooks,
    stop: F,
) -> CompactionStats {
    rk_store_api::compaction::run_compaction_loop(store, config, hooks, stop, sleep_until).await
}

/// Reusable background MVCC compactor task over any [`KvStore`] (single-node
/// `RaftStore`, in-memory `MvccCacher`, or wrapped stores).
pub struct PeriodicCompactor<S> {
    store: S,
    config: CompactionConfig,
    metrics: Arc<CompactionMetrics>,
    observer: Option<CompactionObserver>,
    gate: Option<CompactionGate>,
}

impl<S> core::fmt::Debug for PeriodicCompactor<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PeriodicCompactor")
            .field("config", &self.config)
            .field("stats", &self.metrics.snapshot())
            .field("observer", &self.observer.is_some())
            .field("gate", &self.gate.is_some())
            .finish_non_exhaustive()
    }
}

impl<S: KvStore> PeriodicCompactor<S> {
    /// Creates a new periodic compactor for `store`.
    #[must_use]
    pub fn new(store: S, config: CompactionConfig) -> Self {
        Self {
            store,
            config,
            metrics: Arc::new(CompactionMetrics::new()),
            observer: None,
            gate: None,
        }
    }

    /// Attaches a shared [`CompactionMetrics`] handle for live stats inspection.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<CompactionMetrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// Installs an observer callback notified on every completed or failed
    /// compaction attempt.
    #[must_use]
    pub fn with_observer(
        mut self,
        observer: impl Fn(&CompactionEvent) + Send + Sync + 'static,
    ) -> Self {
        self.observer = Some(Arc::new(observer));
        self
    }

    /// Installs a proposal gate (see [`CompactionGate`]): ticks keep sampling
    /// but only propose while `gate()` returns `true`.
    #[must_use]
    pub fn with_gate(mut self, gate: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        self.gate = Some(Arc::new(gate));
        self
    }

    /// Shared live counters handle.
    #[must_use]
    pub fn metrics(&self) -> Arc<CompactionMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Runs periodic compaction until `stop` transitions to `true` (or its
    /// sender is dropped).
    pub async fn run(self, mut stop: watch::Receiver<bool>) -> CompactionStats {
        let stop_fut = async move {
            let _stopped = stop.wait_for(|&flag| flag).await;
        };
        Box::pin(self.run_until(stop_fut)).await
    }

    /// Runs periodic compaction until `stop` resolves.
    pub async fn run_until<F>(self, stop: F) -> CompactionStats
    where
        F: Future<Output = ()>,
    {
        let hooks = CompactionHooks {
            metrics: Some(self.metrics),
            observer: self.observer,
            gate: self.gate,
        };
        run_compaction_loop(&self.store, self.config, hooks, stop).await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use core::future::Future;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::time::Duration;

    use rk_mvcc_cacher::{MvccCacher, MvccConfig};
    use rk_store_api::{
        BatchTxnRequest, BatchTxnResponse, KvEntry, ListPage, Revision, StoreError, TxnOutcome,
        TxnRequest,
    };
    use tokio::time::Instant;

    use super::*;

    /// Sets its flag when dropped (observes an in-flight `compact()` future being
    /// cancelled).
    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// Fault-injecting and watch-progress-gating wrapper around [`MvccCacher`].
    #[derive(Clone)]
    struct TestStore {
        inner: MvccCacher,
        /// When non-zero, clamps `watch_progress_revision()` to this ceiling.
        progress_cap: Arc<AtomicU64>,
        /// Remaining `compact()` calls that fail with `StoreError::Transient`.
        fail_compacts: Arc<AtomicUsize>,
        /// Total `compact()` calls received (including failing ones).
        compact_calls: Arc<AtomicUsize>,
        /// Every target passed to `compact()`.
        compact_targets: Arc<Mutex<Vec<Revision>>>,
        /// Models a Raft store's replicated floor split from the live one: when set,
        /// `durable_compacted_revision()` reports `durable` (raised by every
        /// successful `compact()` to its target, like a logged `Compact` entry).
        split_durable: Arc<AtomicBool>,
        durable: Arc<AtomicU64>,
        /// When set, `compact()` never completes (until the loop drops it).
        hang_compacts: Arc<AtomicBool>,
        /// Set once a hung `compact()` future was dropped.
        hung_dropped: Arc<AtomicBool>,
    }

    impl TestStore {
        fn new(inner: MvccCacher) -> Self {
            Self {
                inner,
                progress_cap: Arc::new(AtomicU64::new(0)),
                fail_compacts: Arc::new(AtomicUsize::new(0)),
                compact_calls: Arc::new(AtomicUsize::new(0)),
                compact_targets: Arc::new(Mutex::new(Vec::new())),
                split_durable: Arc::new(AtomicBool::new(false)),
                durable: Arc::new(AtomicU64::new(0)),
                hang_compacts: Arc::new(AtomicBool::new(false)),
                hung_dropped: Arc::new(AtomicBool::new(false)),
            }
        }
    }

    impl KvStore for TestStore {
        type Watch = <MvccCacher as KvStore>::Watch;

        fn current_revision(&self) -> Revision {
            self.inner.current_revision()
        }

        fn watch_progress_revision(&self) -> Revision {
            let raw = self.inner.watch_progress_revision();
            let cap = self.progress_cap.load(Ordering::Acquire);
            if cap == 0 {
                raw
            } else {
                Revision(raw.get().min(cap))
            }
        }

        fn compacted_revision(&self) -> Revision {
            self.inner.compacted_revision()
        }

        fn durable_compacted_revision(&self) -> Revision {
            if self.split_durable.load(Ordering::SeqCst) {
                Revision(self.durable.load(Ordering::SeqCst))
            } else {
                self.inner.compacted_revision()
            }
        }

        fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
            self.inner.read_index()
        }

        fn get(
            &self,
            key: &[u8],
            at: Option<Revision>,
        ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
            self.inner.get(key, at)
        }

        fn list_page(
            &self,
            prefix: &[u8],
            start_after: Option<&[u8]>,
            limit: usize,
            at: Option<Revision>,
        ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
            self.inner.list_page(prefix, start_after, limit, at)
        }

        fn txn(
            &self,
            req: TxnRequest,
        ) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
            self.inner.txn(req)
        }

        fn batch_txn(
            &self,
            req: BatchTxnRequest,
        ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
            self.inner.batch_txn(req)
        }

        fn compact(
            &self,
            rev: Revision,
        ) -> impl Future<Output = Result<Revision, StoreError>> + Send {
            self.compact_calls.fetch_add(1, Ordering::SeqCst);
            self.compact_targets.lock().unwrap().push(rev);
            let fail = loop {
                let cur = self.fail_compacts.load(Ordering::SeqCst);
                let Some(next) = cur.checked_sub(1) else {
                    break false;
                };
                if self
                    .fail_compacts
                    .compare_exchange(cur, next, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    break true;
                }
            };
            let hang = self
                .hang_compacts
                .load(Ordering::SeqCst)
                .then(|| DropFlag(Arc::clone(&self.hung_dropped)));
            let durable = self
                .split_durable
                .load(Ordering::SeqCst)
                .then(|| Arc::clone(&self.durable));
            let inner = self.inner.clone();
            async move {
                if let Some(guard) = hang {
                    let _guard = guard;
                    return core::future::pending().await;
                }
                if fail {
                    return Err(StoreError::Transient("injected compaction failure"));
                }
                let res = inner.compact(rev).await;
                if let (Ok(_), Some(d)) = (&res, &durable) {
                    d.fetch_max(rev.get(), Ordering::SeqCst);
                }
                res
            }
        }

        fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
            self.inner.subscribe(prefix, from_rev)
        }

        fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
            self.inner.watch_list(prefix)
        }

        fn subscribe_prefixes_from_or_future(
            &self,
            prefixes: &[&[u8]],
            from_rev: Revision,
        ) -> Result<Self::Watch, StoreError> {
            self.inner
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
        }
    }

    #[tokio::test]
    async fn time_based_retention_compacts_old_and_preserves_recent_writes() {
        let mvcc = MvccCacher::new();
        let old_rev = mvcc
            .txn(TxnRequest::put("/k/a", "v1"))
            .await
            .unwrap()
            .committed_rev()
            .unwrap();
        let old_rev_2 = mvcc
            .txn(TxnRequest::put("/k/a", "v2"))
            .await
            .unwrap()
            .committed_rev()
            .unwrap();

        let (stop_tx, stop_rx) = watch::channel(false);
        let cfg = CompactionConfig::new(Duration::from_millis(20), Duration::from_millis(90));
        let compactor = PeriodicCompactor::new(mvcc.clone(), cfg);
        let metrics = compactor.metrics();
        let handle = tokio::spawn(compactor.run(stop_rx));

        // Wait ~55ms (< 90ms retention): old writes must NOT yet be compacted.
        tokio::time::sleep(Duration::from_millis(55)).await;
        assert!(
            mvcc.compacted_revision() <= old_rev,
            "must not compact before retention window elapses (floor={}, old_rev={})",
            mvcc.compacted_revision(),
            old_rev
        );

        // Write a fresh revision right before old writes age out.
        let recent_rev = mvcc
            .txn(TxnRequest::put("/k/a", "v3"))
            .await
            .unwrap()
            .committed_rev()
            .unwrap();

        // Wait until old_rev_2 has aged past 90ms, while recent_rev (< 90ms old) survives.
        let deadline = Instant::now() + Duration::from_millis(250);
        while mvcc.compacted_revision() < old_rev_2 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            mvcc.compacted_revision() >= old_rev_2,
            "old writes must be compacted once aged past retention (floor={}, old_rev_2={})",
            mvcc.compacted_revision(),
            old_rev_2
        );
        // Old revision before floor returns 410 Compacted.
        assert!(matches!(
            mvcc.get(b"/k/a", Some(old_rev)).await,
            Err(StoreError::Compacted { .. })
        ));
        // Recent revision is still readable and watchable!
        let (entry, got_rev) = mvcc.get(b"/k/a", Some(recent_rev)).await.unwrap();
        assert_eq!(got_rev, recent_rev);
        assert_eq!(entry.unwrap().value.as_ref(), b"v3");
        let _watch = mvcc.subscribe(b"/k/", recent_rev).unwrap();

        assert!(metrics.snapshot().compactions >= 1);
        let _sent = stop_tx.send(true);
        let stats = handle.await.unwrap();
        assert!(stats.compactions >= 1);
        assert_eq!(stats.errors, 0);
    }

    /// F-028: at `retention == interval` (the default shape, scaled to 50 ms) a
    /// write is compacted within `2 * interval` plus scheduling slack, as upstream's
    /// compactor guarantees (`storage/etcd3/compact.go`).
    #[tokio::test]
    async fn equal_retention_and_interval_compacts_within_two_intervals() {
        let mvcc = MvccCacher::new();
        let interval = Duration::from_millis(50);
        let (stop_tx, stop_rx) = watch::channel(false);
        let cfg = CompactionConfig::new(interval, interval);
        let handle = tokio::spawn(PeriodicCompactor::new(mvcc.clone(), cfg).run(stop_rx));
        tokio::time::sleep(Duration::from_millis(20)).await;
        let written = Instant::now();
        let r = mvcc
            .txn(TxnRequest::put("/f028/a", "v"))
            .await
            .unwrap()
            .committed_rev()
            .unwrap();
        let deadline = written + 2 * interval + Duration::from_millis(150);
        while mvcc.compacted_revision() < r && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            mvcc.compacted_revision() >= r,
            "rev {r} not compacted {:?} after its write",
            written.elapsed()
        );
        assert!(matches!(
            mvcc.get(b"/f028/a", Some(Revision(r.get() - 1))).await,
            Err(StoreError::Compacted { .. })
        ));
        let _sent = stop_tx.send(true);
        let _stats = handle.await.unwrap();
    }

    #[tokio::test]
    async fn repeated_writes_keep_mvcc_history_bounded() {
        let mvcc = MvccCacher::with_config(MvccConfig {
            ring_max_events: 100_000,
            ring_max_bytes: 64 << 20,
            ..MvccConfig::default()
        });
        let (stop_tx, stop_rx) = watch::channel(false);
        let cfg = CompactionConfig::new(Duration::from_millis(15), Duration::from_millis(30));
        let handle = tokio::spawn(PeriodicCompactor::new(mvcc.clone(), cfg).run(stop_rx));

        let payload = vec![b'x'; 2048];
        let mut total_writes = 0usize;
        for round in 0..8 {
            for i in 0..25 {
                let key = format!("/soak/k-{}", (round * 25 + i) % 10);
                mvcc.txn(TxnRequest::put(key, payload.clone()))
                    .await
                    .unwrap();
                total_writes += 1;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        // Let the final batch age past 30ms retention and compact.
        tokio::time::sleep(Duration::from_millis(90)).await;

        let mvcc_stats = mvcc.stats();
        assert!(
            mvcc_stats.ring_events < total_writes / 2,
            "expected periodic compaction to bound ring_events (got {} out of {} writes)",
            mvcc_stats.ring_events,
            total_writes
        );
        assert_eq!(
            mvcc_stats.ring_events, 0,
            "after quiescing past retention all old deltas should be reclaimed"
        );
        assert_eq!(mvcc_stats.ring_bytes, 0);

        let _sent = stop_tx.send(true);
        let stats = handle.await.unwrap();
        assert!(
            stats.compactions >= 2,
            "expected multiple compaction rounds"
        );
    }

    #[tokio::test]
    async fn respects_watch_progress_and_recovers_from_transient_errors() {
        let mvcc = MvccCacher::new();
        let store = TestStore::new(mvcc.clone());

        let r1 = store
            .txn(TxnRequest::put("/x/1", "a"))
            .await
            .unwrap()
            .committed_rev()
            .unwrap();
        let r2 = store
            .txn(TxnRequest::put("/x/2", "b"))
            .await
            .unwrap()
            .committed_rev()
            .unwrap();
        let r3 = store
            .txn(TxnRequest::put("/x/3", "c"))
            .await
            .unwrap()
            .committed_rev()
            .unwrap();

        // Cap watch_progress_revision() at r1 (< r3) and inject 2 transient errors.
        store.progress_cap.store(r1.get(), Ordering::Release);
        store.fail_compacts.store(2, Ordering::SeqCst);

        let observed = Arc::new(Mutex::new(Vec::new()));
        let obs_clone = Arc::clone(&observed);
        let (stop_tx, stop_rx) = watch::channel(false);
        let cfg = CompactionConfig::new(Duration::from_millis(15), Duration::from_millis(20));
        let compactor = PeriodicCompactor::new(store.clone(), cfg).with_observer(move |ev| {
            obs_clone.lock().unwrap().push(ev.clone());
        });
        let metrics = compactor.metrics();
        let handle = tokio::spawn(compactor.run(stop_rx));

        // Wait for the 2 injected errors plus the subsequent retry at r1.
        let deadline = Instant::now() + Duration::from_millis(400);
        while metrics.snapshot().compactions == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(metrics.snapshot().errors >= 2);
        assert!(metrics.snapshot().compactions >= 1);
        assert_eq!(
            store.compacted_revision(),
            r1,
            "compaction must NEVER advance past watch_progress_revision()={r1} (head={r3})"
        );
        // Every compact() target requested while capped must be <= r1.
        for &t in store.compact_targets.lock().unwrap().iter() {
            assert!(t <= r1, "target {t} exceeded watch_progress_revision {r1}");
        }

        // Lift the watch_progress cap; compactor now advances to r3 (> r2).
        store.progress_cap.store(0, Ordering::Release);
        let deadline = Instant::now() + Duration::from_millis(400);
        while store.compacted_revision() < r3 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(store.compacted_revision(), r3);
        assert!(r2 < r3);

        let _sent = stop_tx.send(true);
        let stats = handle.await.unwrap();
        assert_eq!(stats.errors, 2);
        assert!(stats.compactions >= 2);
        assert_eq!(stats.last_compacted_rev, r3.get());
        let evs = observed.lock().unwrap();
        assert!(
            evs.iter()
                .any(|e| matches!(e, CompactionEvent::Failed { .. }))
        );
        assert!(
            evs.iter()
                .any(|e| matches!(e, CompactionEvent::Compacted { floor, .. } if *floor == r3))
        );
    }

    #[tokio::test]
    async fn empty_idle_store_and_disabled_mode_issue_zero_compactions() {
        let store = TestStore::new(MvccCacher::new());

        // Disabled mode returns immediately.
        let disabled_stats = PeriodicCompactor::new(store.clone(), CompactionConfig::disabled())
            .run_until(core::future::pending())
            .await;
        assert_eq!(disabled_stats, CompactionStats::default());
        assert_eq!(store.compact_calls.load(Ordering::SeqCst), 0);

        // Enabled on empty idle store: multiple ticks, zero compact() calls.
        let (stop_tx, stop_rx) = watch::channel(false);
        let cfg = CompactionConfig::new(Duration::from_millis(15), Duration::from_millis(15));
        let compactor = PeriodicCompactor::new(store.clone(), cfg);
        let metrics = compactor.metrics();
        let handle = tokio::spawn(compactor.run(stop_rx));

        let deadline = Instant::now() + Duration::from_millis(300);
        while metrics.snapshot().ticks < 3 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _sent = stop_tx.send(true);
        let stats = handle.await.unwrap();
        assert!(stats.ticks >= 3);
        assert_eq!(stats.noop_ticks, stats.ticks);
        assert_eq!(stats.compactions, 0);
        assert_eq!(stats.errors, 0);
        assert_eq!(store.compact_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn shutdown_stops_immediately_without_waiting_full_interval() {
        let mvcc = MvccCacher::new();
        let (stop_tx, stop_rx) = watch::channel(false);
        // 1-hour interval; shutdown must wake and exit in milliseconds.
        let cfg = CompactionConfig::new(Duration::from_secs(3600), Duration::from_secs(300));
        let handle = tokio::spawn(PeriodicCompactor::new(mvcc, cfg).run(stop_rx));

        let started = Instant::now();
        tokio::task::yield_now().await;
        let _sent = stop_tx.send(true);
        let stats = tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("compactor must exit promptly on shutdown")
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(stats.compactions, 0);
    }

    #[tokio::test]
    async fn api_server_with_compaction_runs_and_stops_on_shutdown() {
        let mvcc = MvccCacher::new();
        let old_rev = mvcc
            .txn(TxnRequest::put("/registry/configmaps/default/cm1", "v1"))
            .await
            .unwrap()
            .committed_rev()
            .unwrap();
        let pipeline = Arc::new(crate::ApiPipeline::new(mvcc.clone()));
        let server = crate::ApiServer::new(pipeline)
            .with_compaction(CompactionConfig::new(
                Duration::from_millis(15),
                Duration::from_millis(30),
            ))
            .bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_millis(400);
        while mvcc.compacted_revision() < old_rev && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(mvcc.compacted_revision() >= old_rev);
        server.shutdown().await;
    }

    /// Astra R1 P1-1: the planner follows the durable floor. A store whose live
    /// floor already covers its head (restored checkpoint) while the replicated
    /// floor lags still gets `compact(head)` once the head ages past retention.
    #[tokio::test]
    async fn compacts_aged_head_when_only_the_live_floor_covers_it() {
        let mvcc = MvccCacher::new();
        let store = TestStore::new(mvcc.clone());
        let mut revs = Vec::new();
        for i in 0..3 {
            let r = store
                .txn(TxnRequest::put(format!("/r/{i}"), "v"))
                .await
                .unwrap()
                .committed_rev()
                .unwrap();
            revs.push(r);
        }
        let (first, head) = (*revs.first().unwrap(), *revs.last().unwrap());
        // Restored-checkpoint shape: live floor == head, replicated floor lower.
        assert_eq!(mvcc.compact(head).await.unwrap(), head);
        store.durable.store(first.get(), Ordering::SeqCst);
        store.split_durable.store(true, Ordering::SeqCst);
        assert_eq!(store.compacted_revision(), head);
        assert_eq!(store.durable_compacted_revision(), first);

        let (stop_tx, stop_rx) = watch::channel(false);
        let cfg = CompactionConfig::new(Duration::from_millis(10), Duration::from_millis(40));
        let handle = tokio::spawn(PeriodicCompactor::new(store.clone(), cfg).run(stop_rx));
        let deadline = Instant::now() + Duration::from_secs(2);
        while store.durable_compacted_revision() < head && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            store.durable_compacted_revision(),
            head,
            "the aged head must be proposed although the live floor already covers it"
        );
        assert!(store.compact_targets.lock().unwrap().contains(&head));

        // The durable floor now covers the idle head: no further proposals.
        let calls = store.compact_calls.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(store.compact_calls.load(Ordering::SeqCst), calls);

        let _sent = stop_tx.send(true);
        let stats = handle.await.unwrap();
        assert!(stats.compactions >= 1);
        assert_eq!(stats.errors, 0);
    }

    /// A closed gate (an HA follower) keeps sampling without proposing; once it
    /// opens (leadership acquired) the already-aged history compacts at once.
    #[tokio::test]
    async fn closed_gate_samples_without_proposing_until_opened() {
        let mvcc = MvccCacher::new();
        let store = TestStore::new(mvcc.clone());
        let r1 = store
            .txn(TxnRequest::put("/g/1", "a"))
            .await
            .unwrap()
            .committed_rev()
            .unwrap();
        let open = Arc::new(AtomicBool::new(false));
        let gate = Arc::clone(&open);
        let (stop_tx, stop_rx) = watch::channel(false);
        let cfg = CompactionConfig::new(Duration::from_millis(10), Duration::from_millis(20));
        let compactor = PeriodicCompactor::new(store.clone(), cfg)
            .with_gate(move || gate.load(Ordering::SeqCst));
        let metrics = compactor.metrics();
        let handle = tokio::spawn(compactor.run(stop_rx));

        let deadline = Instant::now() + Duration::from_secs(1);
        while metrics.snapshot().ticks < 5 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let gated = metrics.snapshot();
        assert!(gated.ticks >= 5, "{gated:?}");
        assert_eq!(gated.noop_ticks, gated.ticks);
        assert_eq!(store.compact_calls.load(Ordering::SeqCst), 0);
        assert!(mvcc.compacted_revision() < r1);

        open.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(1);
        while mvcc.compacted_revision() < r1 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(mvcc.compacted_revision(), r1);

        let _sent = stop_tx.send(true);
        let stats = handle.await.unwrap();
        assert_eq!(stats.errors, 0);
        assert!(stats.compactions >= 1);
    }

    /// Astra R1 P2-4: `ServerHandle::shutdown` joins the compactor task, so it
    /// returns only after the loop exited (here: after it dropped a `compact()`
    /// that never completes).
    #[tokio::test]
    async fn api_server_shutdown_joins_inflight_compactor() {
        let mvcc = MvccCacher::new();
        let store = TestStore::new(mvcc.clone());
        store
            .txn(TxnRequest::put("/registry/configmaps/default/cm1", "v1"))
            .await
            .unwrap();
        store.hang_compacts.store(true, Ordering::SeqCst);
        let pipeline = Arc::new(crate::ApiPipeline::new(store.clone()));
        let server = crate::ApiServer::new(pipeline)
            .with_compaction(CompactionConfig::new(
                Duration::from_millis(10),
                Duration::ZERO,
            ))
            .bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(1);
        while store.compact_calls.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(store.compact_calls.load(Ordering::SeqCst) >= 1);
        assert!(!store.hung_dropped.load(Ordering::SeqCst));

        server.shutdown().await;
        assert!(
            store.hung_dropped.load(Ordering::SeqCst),
            "shutdown returned before the compactor task exited"
        );
    }
}
