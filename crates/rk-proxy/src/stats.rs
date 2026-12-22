//! Lock-free health and sync statistics exposed by [`crate::ProxyController`].

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use rk_metrics::ProxyMetrics;
use rk_proxy_ebpf::{FastPathOutcome, FastPathStatus};
use rk_proxy_nft::{ApplyKind, ApplyReport};

use crate::localhost_nodeport::LocalhostNodePortProxy;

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
    /// `true` while the `hybrid` socket-LB fast path is attached with forward
    /// rewrites enabled (`false` while suspended or fallen back).
    pub fast_path_active: bool,
    /// Successful socket-LB map syncs.
    pub fast_path_syncs: u64,
    /// Fallbacks to nftables-only (load failure or retired fast path).
    pub fast_path_fallbacks: u64,
    /// Socket-LB frontends programmed by the last fast-path sync.
    pub fast_path_frontends: u64,
    /// Loopback TCP NodePort listeners accepting connections as of the last sync.
    pub localhost_node_port_listeners: u64,
    /// Loopback TCP NodePorts that another process held when first wanted.
    pub localhost_node_port_bind_failures: u64,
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
    fast_path_active: AtomicBool,
    fast_path_syncs: AtomicU64,
    fast_path_fallbacks: AtomicU64,
    fast_path_frontends: AtomicU64,
    localhost_node_port_listeners: AtomicU64,
    localhost_node_port_bind_failures: AtomicU64,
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
            fast_path_active: AtomicBool::new(false),
            fast_path_syncs: AtomicU64::new(0),
            fast_path_fallbacks: AtomicU64::new(0),
            fast_path_frontends: AtomicU64::new(0),
            localhost_node_port_listeners: AtomicU64::new(0),
            localhost_node_port_bind_failures: AtomicU64::new(0),
            metrics,
        }
    }

    /// Records the status of a freshly attached fast path (a load failure
    /// already counts as a fallback).
    pub(crate) fn record_fast_path_status(&self, status: &FastPathStatus) {
        self.fast_path_active
            .store(status.is_active(), Ordering::Release);
        if !status.is_active() {
            self.fast_path_fallbacks.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records one fast-path sync outcome.
    pub(crate) fn record_fast_path(&self, outcome: &FastPathOutcome) {
        match outcome {
            FastPathOutcome::Synced(report) => {
                self.fast_path_active.store(true, Ordering::Release);
                self.fast_path_syncs.fetch_add(1, Ordering::Relaxed);
                self.fast_path_frontends.store(
                    u64::try_from(report.frontends).unwrap_or(u64::MAX),
                    Ordering::Relaxed,
                );
            }
            FastPathOutcome::FellBack(_) => {
                self.fast_path_active.store(false, Ordering::Release);
                self.fast_path_fallbacks.fetch_add(1, Ordering::Relaxed);
                self.fast_path_frontends.store(0, Ordering::Relaxed);
            }
            // R2 P1-1: forward rewrites disabled until nftables cleanly commits.
            FastPathOutcome::Suspended => {
                self.fast_path_active.store(false, Ordering::Release);
                self.fast_path_frontends.store(0, Ordering::Relaxed);
            }
            // R3 P1-1: only the frontends the pending apply retires were
            // withdrawn; the rest keep serving.
            FastPathOutcome::Quiesced(_) | FastPathOutcome::Inactive => {}
        }
    }

    pub(crate) fn record_localhost(&self, proxy: &LocalhostNodePortProxy) {
        self.localhost_node_port_listeners.store(
            u64::try_from(proxy.listening().len()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        self.localhost_node_port_bind_failures
            .store(proxy.bind_failures(), Ordering::Relaxed);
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
            fast_path_active: self.fast_path_active.load(Ordering::Acquire),
            fast_path_syncs: self.fast_path_syncs.load(Ordering::Relaxed),
            fast_path_fallbacks: self.fast_path_fallbacks.load(Ordering::Relaxed),
            fast_path_frontends: self.fast_path_frontends.load(Ordering::Relaxed),
            localhost_node_port_listeners: self
                .localhost_node_port_listeners
                .load(Ordering::Relaxed),
            localhost_node_port_bind_failures: self
                .localhost_node_port_bind_failures
                .load(Ordering::Relaxed),
        }
    }
}
