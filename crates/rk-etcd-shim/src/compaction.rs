//! etcd `--auto-compaction-mode=periodic` / `--auto-compaction-retention` for
//! `rk-etcd-shim`: a background periodic MVCC compactor over the shim's store.
//!
//! Drives the shared planner + loop of [`rk_store_api::compaction`] (the same
//! code `rk-apiserver` / `rustkube-server-single` run) on the tokio timer, over
//! the **raw** store (internal revisions, not the etcd-native
//! [`crate::revision::EtcdRevisions`] view), planning against
//! [`KvStore::durable_compacted_revision`] (the replicated floor of a Raft store).
//!
//! On an HA replica ([`spawn_ha_compactor`]) every member samples on every tick,
//! but only the current Raft leader proposes `Compact(rev)`: a follower's gate
//! is closed, and a stale-leader proposal fails with a retryable `NotLeader`
//! that the loop retries on later ticks. After a failover the newly elected
//! leader already holds aged samples and resumes compaction immediately.
//!
//! **etcd boundary.** Periodic compaction to aged revision `R` keeps `R` itself
//! replayable, exactly like a client `Compact(R)` ([`crate::EtcdBackend`]
//! compacts the store through `R - 1`): the loop runs over
//! `EtcdCompactionView`, which compacts the store to `R - 1` and reports a store
//! floor `F` as the etcd-boundary floor `F + 1` (the shim's
//! `effective_compact_rev`), so `Watch(start_revision = R)` still replays the event
//! at `R` while `Watch(start_revision = R - 1)` is canceled with
//! `compact_revision = R`, and the planner never re-proposes an already covered
//! boundary. A never-compacted Raft store (durable floor `NEVER_COMPACTED`, below
//! the revision space) is reported unchanged, so the first write (etcd revision
//! `2`) still ages out and is compacted exactly like a client `Compact(2)`.

use core::future::Future;
use std::sync::Arc;
use std::time::Duration;

use rk_raft_store::ha::HaRaftStore;
pub use rk_store_api::compaction::{
    CompactionConfig, CompactionEvent, CompactionHooks, CompactionMetrics, CompactionObserver,
    CompactionStats, MAX_COMPACTION_DURATION,
};
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, INITIAL_REVISION, KvEntry, KvStore, ListPage, Revision,
    StoreError, TxnOutcome, TxnRequest,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// etcd's periodic compactor never waits longer than one hour between runs:
/// a retention of `>= 1h` compacts hourly, a shorter one every `retention`.
pub const MAX_AUTO_COMPACTION_INTERVAL: Duration = Duration::from_secs(3600);

/// etcd `--auto-compaction-retention` semantics for `periodic` mode: the
/// sampling / compaction interval for `retention` (`min(retention, 1h)`), or a
/// disabled config for a zero retention (etcd's default `0`).
#[must_use]
pub fn periodic_auto_compaction(retention: Duration) -> CompactionConfig {
    if retention.is_zero() {
        return CompactionConfig::disabled();
    }
    CompactionConfig::new(retention.min(MAX_AUTO_COMPACTION_INTERVAL), retention)
}

/// Store floor `floor` as the etcd-boundary floor the planner compares targets
/// against, mirroring the shim's `explicit_compact_rev`:
///
/// * A store compacted through `F >= INITIAL` keeps the event at `F + 1`
///   replayable (the shim's etcd floor is `F + 1`), so it covers boundary
///   `F + 1` — including `F = INITIAL` after `Compact(2)` at the first write.
/// * A floor below the revision space (a Raft store's `NEVER_COMPACTED` = `0`:
///   no `Compact` ever committed) is returned unchanged: nothing is covered yet,
///   so the first write's boundary `INITIAL + 1` (etcd revision `2`) still ages
///   out and is compacted. The planner clamps it to [`Revision::INITIAL`], so an
///   idle empty store never compacts.
#[inline]
fn etcd_boundary_floor(floor: Revision) -> Revision {
    if floor.0 < INITIAL_REVISION {
        return floor;
    }
    Revision(floor.0.saturating_add(1))
}

/// Store revision a periodic compaction to aged (raw) revision `target` compacts
/// through: `target - 1`, never below the empty-store revision — the same
/// boundary as a client `Compact(target)`.
#[inline]
fn etcd_boundary_store_target(target: Revision) -> Revision {
    Revision(target.0.saturating_sub(1).max(INITIAL_REVISION))
}

/// Compaction-only view of the shim's raw store applying the etcd compaction
/// boundary (see the module docs): `compact(R)` compacts the store through
/// `R - 1`, and `compacted_revision` / `durable_compacted_revision` / the
/// returned floor report store floor `F` as `F + 1`. Every other method forwards
/// unchanged. Only the periodic compactor sees this view.
#[derive(Debug)]
struct EtcdCompactionView<S>(Arc<S>);

impl<S: KvStore> KvStore for EtcdCompactionView<S> {
    type Watch = S::Watch;

    fn current_revision(&self) -> Revision {
        self.0.current_revision()
    }

    fn watch_progress_revision(&self) -> Revision {
        self.0.watch_progress_revision()
    }

    fn compacted_revision(&self) -> Revision {
        etcd_boundary_floor(self.0.compacted_revision())
    }

    fn durable_compacted_revision(&self) -> Revision {
        etcd_boundary_floor(self.0.durable_compacted_revision())
    }

    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.0.read_index()
    }

    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
        self.0.get(key, at)
    }

    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        self.0.list_page(prefix, start_after, limit, at)
    }

    fn txn(&self, req: TxnRequest) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
        self.0.txn(req)
    }

    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
        self.0.batch_txn(req)
    }

    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        let fut = self.0.compact(etcd_boundary_store_target(rev));
        async move { fut.await.map(etcd_boundary_floor) }
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.0.subscribe(prefix, from_rev)
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.0.watch_list(prefix)
    }

    fn subscribe_prefixes(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.0.subscribe_prefixes(prefixes, from_rev)
    }

    fn watch_list_prefixes(&self, prefixes: &[&[u8]]) -> Result<Self::Watch, StoreError> {
        self.0.watch_list_prefixes(prefixes)
    }

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.0.subscribe_prefixes_from_or_future(prefixes, from_rev)
    }
}

/// A running background compactor; [`Self::shutdown`] stops and joins it.
#[derive(Debug)]
pub struct CompactorHandle {
    stop: watch::Sender<bool>,
    task: JoinHandle<CompactionStats>,
    metrics: Arc<CompactionMetrics>,
}

impl CompactorHandle {
    /// Live cumulative counters.
    #[must_use]
    pub fn stats(&self) -> CompactionStats {
        self.metrics.snapshot()
    }

    /// Signals the loop to stop and waits until the task exited (it never
    /// waits for a tick or an in-flight compaction), returning its final stats.
    /// Call before closing the store.
    pub async fn shutdown(self) -> CompactionStats {
        let _sent = self.stop.send(true);
        match self.task.await {
            Ok(stats) => stats,
            Err(_join) => self.metrics.snapshot(),
        }
    }
}

/// Spawns the periodic compactor over any [`KvStore`] (`MvccCacher`,
/// single-voter `RaftStore`, ...) on the current tokio runtime. A disabled
/// `config` spawns a task that exits immediately.
///
/// Planner targets, observer events and [`CompactionStats::last_compacted_rev`]
/// are raw store revisions of the etcd boundary: a target `R` compacts the store
/// through `R - 1` and leaves `R` replayable (see the module docs).
pub fn spawn_compactor<S: KvStore>(
    store: Arc<S>,
    config: CompactionConfig,
    mut hooks: CompactionHooks,
) -> CompactorHandle {
    let metrics = Arc::clone(
        hooks
            .metrics
            .get_or_insert_with(|| Arc::new(CompactionMetrics::new())),
    );
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let store = EtcdCompactionView(store);
    let task = tokio::spawn(async move {
        // Resolves on `shutdown()`, or once the handle (sender) is dropped.
        let stop = async move {
            let _stopped = stop_rx.wait_for(|&flag| flag).await;
        };
        let sleep_until = |deadline: std::time::Instant| {
            tokio::time::sleep_until(tokio::time::Instant::from_std(deadline))
        };
        Box::pin(rk_store_api::compaction::run_compaction_loop(
            &store,
            config,
            hooks,
            stop,
            sleep_until,
        ))
        .await
    });
    CompactorHandle {
        stop: stop_tx,
        task,
        metrics,
    }
}

/// Spawns the periodic compactor on one HA replica: it samples on every member
/// and proposes only while this replica believes it is the Raft leader (see the
/// module docs). Any `hooks.gate` is replaced by the leader gate.
pub fn spawn_ha_compactor(
    store: Arc<HaRaftStore>,
    config: CompactionConfig,
    mut hooks: CompactionHooks,
) -> CompactorHandle {
    let leader_view = Arc::clone(&store);
    hooks.gate = Some(Arc::new(move || {
        leader_view.leader_hint() == leader_view.id()
    }));
    spawn_compactor(store, config, hooks)
}

#[cfg(test)]
mod tests {
    use super::*;

    use rk_mvcc_cacher::MvccCacher;

    #[test]
    fn etcd_boundary_matches_client_compact() {
        let raw = |k: u64| Revision(INITIAL_REVISION + k);
        // Aged target `R` compacts the store through `R - 1`, never below the
        // empty-store revision.
        assert_eq!(etcd_boundary_store_target(raw(9)), raw(8));
        assert_eq!(etcd_boundary_store_target(raw(1)), raw(0));
        assert_eq!(etcd_boundary_store_target(raw(0)), raw(0));
        assert_eq!(etcd_boundary_store_target(Revision(0)), raw(0));
        // Store floor `F` covers the etcd boundary `F + 1`, including a real
        // compaction at the empty-store revision (`Compact(2)`: store floor
        // `INITIAL` covers etcd revision `2`).
        assert_eq!(etcd_boundary_floor(raw(8)), raw(9));
        assert_eq!(etcd_boundary_floor(raw(0)), raw(1));
        // A never-compacted Raft store (`NEVER_COMPACTED` = 0) covers nothing:
        // the first write's boundary `raw(1)` (etcd `2`) must still age out.
        assert_eq!(
            etcd_boundary_floor(rk_raft_store::NEVER_COMPACTED),
            rk_raft_store::NEVER_COMPACTED
        );
        assert!(etcd_boundary_floor(rk_raft_store::NEVER_COMPACTED) < raw(1));
        // Round trip: compacting to `R` reports exactly `R` as covered, so the
        // planner never re-proposes it nor compacts one revision too far —
        // starting with the first write `R = raw(1)` (etcd revision `2`).
        for k in 1..20u64 {
            assert_eq!(
                etcd_boundary_floor(etcd_boundary_store_target(raw(k))),
                raw(k)
            );
        }
    }

    /// Astra R3 P1 (Rule 3): on a never-compacted Raft store the planner still
    /// compacts the first write (etcd revision `2`, raw `INITIAL + 1`) once it
    /// aged out — through store floor `INITIAL`, like a client `Compact(2)` —
    /// and never re-proposes it once that floor is durable.
    #[test]
    fn planner_compacts_the_first_write_on_a_never_compacted_store() {
        use rk_store_api::compaction::CompactionTracker;
        use std::time::Instant;

        let retention = Duration::from_secs(60);
        let first = Revision(INITIAL_REVISION + 1);
        let fresh = etcd_boundary_floor(rk_raft_store::NEVER_COMPACTED);
        let t0 = Instant::now();
        let mut tracker = CompactionTracker::new(retention);
        tracker.seed(t0, first, fresh);
        let aged = t0 + retention;
        assert_eq!(tracker.plan(aged, first, fresh), Some(first));
        assert_eq!(etcd_boundary_store_target(first), Revision::INITIAL);
        let covered = etcd_boundary_floor(Revision::INITIAL);
        assert_eq!(covered, first);
        tracker.record_compacted(covered);
        for i in 1..=5u64 {
            let later = aged + Duration::from_secs(60 * i);
            assert_eq!(tracker.plan(later, first, covered), None);
        }
        assert_eq!(tracker.last_compacted(), first);
    }

    #[tokio::test]
    async fn compaction_view_keeps_the_aged_revision_replayable() {
        let store = Arc::new(MvccCacher::new());
        let mut last = Revision::INITIAL;
        for i in 0..4u8 {
            let out = store.txn(TxnRequest::put("/k", vec![i])).await.unwrap();
            if let TxnOutcome::Committed { rev, .. } = out {
                last = rev;
            }
        }
        assert!(last > Revision(INITIAL_REVISION + 1));
        let view = EtcdCompactionView(Arc::clone(&store));
        let floor = view.compact(last).await.unwrap();
        assert_eq!(floor, last);
        assert_eq!(view.durable_compacted_revision(), last);
        assert_eq!(store.compacted_revision(), Revision(last.0 - 1));
        // The aged revision itself stays readable and watchable.
        assert!(store.get(b"/k", Some(last)).await.is_ok());
        assert!(store.subscribe(b"/k", Revision(last.0 - 1)).is_ok());
    }

    #[test]
    fn periodic_auto_compaction_follows_etcd_interval_rules() {
        assert!(!periodic_auto_compaction(Duration::ZERO).is_enabled());
        let short = periodic_auto_compaction(Duration::from_secs(300));
        assert_eq!(short.interval, Duration::from_secs(300));
        assert_eq!(short.retention, Duration::from_secs(300));
        let long = periodic_auto_compaction(Duration::from_secs(72 * 3600));
        assert_eq!(long.interval, MAX_AUTO_COMPACTION_INTERVAL);
        assert_eq!(long.retention, Duration::from_secs(72 * 3600));
    }
}
