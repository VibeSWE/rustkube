//! Lock-free health and sync statistics exposed by [`crate::ProxyController`].

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use rk_metrics::ProxyMetrics;
use rk_proxy_nft::{ApplyKind, ApplyReport};

/// Point-in-time snapshot of [`crate::ProxyController`] health and sync metrics.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ProxyStatsSnapshot {
    /// `true` once both informers have synced and the initial full dataplane sync succeeded.
    pub synced: bool,
    /// Total full atomic syncs performed (initial sync + desync fallback recoveries).
    pub full_syncs: u64,
    /// Total incremental delta syncs performed.
    pub incremental_syncs: u64,
    /// Cumulative nftables set/map elements added across all committed batches.
    pub elements_added: u64,
    /// Cumulative nftables set/map elements removed across all committed batches.
    pub elements_removed: u64,
    /// Duration of the most recent successful sync in nanoseconds.
    pub last_sync_latency_ns: u64,
    /// Total automatic full-resync recoveries triggered by kernel `ENOENT`/`EEXIST`.
    pub desync_recoveries: u64,
    /// Total failed sync attempts (transient backend errors).
    pub sync_errors: u64,
    /// Current number of active `(Service, Port, IpFamily)` rules programmed.
    pub tracked_services: u64,
}

/// Shared lock-free counter block updated by the proxy controller loop.
#[derive(Debug)]
pub(crate) struct ProxyStatsInner {
    synced: AtomicBool,
    full_syncs: AtomicU64,
    incremental_syncs: AtomicU64,
    elements_added: AtomicU64,
    elements_removed: AtomicU64,
    last_sync_latency_ns: AtomicU64,
    desync_recoveries: AtomicU64,
    sync_errors: AtomicU64,
    tracked_services: AtomicU64,
    metrics: Option<Arc<ProxyMetrics>>,
}

impl ProxyStatsInner {
    pub(crate) fn new(metrics: Option<Arc<ProxyMetrics>>) -> Self {
        Self {
            synced: AtomicBool::new(false),
            full_syncs: AtomicU64::new(0),
            incremental_syncs: AtomicU64::new(0),
            elements_added: AtomicU64::new(0),
            elements_removed: AtomicU64::new(0),
            last_sync_latency_ns: AtomicU64::new(0),
            desync_recoveries: AtomicU64::new(0),
            sync_errors: AtomicU64::new(0),
            tracked_services: AtomicU64::new(0),
            metrics,
        }
    }

    #[inline]
    pub(crate) fn is_synced(&self) -> bool {
        self.synced.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn mark_synced(&self) {
        self.synced.store(true, Ordering::Release);
    }

    pub(crate) fn record_apply(
        &self,
        report: ApplyReport,
        elapsed: Duration,
        tracked_services: usize,
    ) {
        let added = u64::try_from(report.commit.elements_added).unwrap_or(u64::MAX);
        let removed = u64::try_from(report.commit.elements_removed).unwrap_or(u64::MAX);
        let latency_ns = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        let svc_count = u64::try_from(tracked_services).unwrap_or(u64::MAX);

        match report.kind {
            ApplyKind::NoOp => {}
            ApplyKind::FullSync => {
                self.full_syncs.fetch_add(1, Ordering::Relaxed);
            }
            ApplyKind::Incremental => {
                self.incremental_syncs.fetch_add(1, Ordering::Relaxed);
            }
            ApplyKind::FullResyncFallback => {
                self.full_syncs.fetch_add(1, Ordering::Relaxed);
                self.desync_recoveries.fetch_add(1, Ordering::Relaxed);
            }
        }
        if report.kind != ApplyKind::NoOp {
            self.elements_added.fetch_add(added, Ordering::Relaxed);
            self.elements_removed.fetch_add(removed, Ordering::Relaxed);
            self.last_sync_latency_ns
                .store(latency_ns, Ordering::Relaxed);
            self.tracked_services.store(svc_count, Ordering::Relaxed);
            if let Some(ref metrics) = self.metrics {
                metrics.observe_sync_rules(elapsed);
                metrics.observe_network_programming(elapsed);
            }
        }
    }

    #[inline]
    pub(crate) fn record_error(&self) {
        self.sync_errors.fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub(crate) fn snapshot(&self) -> ProxyStatsSnapshot {
        ProxyStatsSnapshot {
            synced: self.synced.load(Ordering::Acquire),
            full_syncs: self.full_syncs.load(Ordering::Relaxed),
            incremental_syncs: self.incremental_syncs.load(Ordering::Relaxed),
            elements_added: self.elements_added.load(Ordering::Relaxed),
            elements_removed: self.elements_removed.load(Ordering::Relaxed),
            last_sync_latency_ns: self.last_sync_latency_ns.load(Ordering::Relaxed),
            desync_recoveries: self.desync_recoveries.load(Ordering::Relaxed),
            sync_errors: self.sync_errors.load(Ordering::Relaxed),
            tracked_services: self.tracked_services.load(Ordering::Relaxed),
        }
    }
}
