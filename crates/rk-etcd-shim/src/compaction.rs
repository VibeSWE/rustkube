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

use std::sync::Arc;
use std::time::Duration;

use rk_raft_store::ha::HaRaftStore;
use rk_store_api::KvStore;
pub use rk_store_api::compaction::{
    CompactionConfig, CompactionEvent, CompactionHooks, CompactionMetrics, CompactionObserver,
    CompactionStats, MAX_COMPACTION_DURATION,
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
    let task = tokio::spawn(async move {
        // Resolves on `shutdown()`, or once the handle (sender) is dropped.
        let stop = async move {
            let _stopped = stop_rx.wait_for(|&flag| flag).await;
        };
        let sleep_until = |deadline: std::time::Instant| {
            tokio::time::sleep_until(tokio::time::Instant::from_std(deadline))
        };
        Box::pin(rk_store_api::compaction::run_compaction_loop(
            &*store,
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
