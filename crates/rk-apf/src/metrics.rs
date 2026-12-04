//! Lock-free APF observability counters and optional `rk-metrics` bridge.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use rk_metrics::ApiserverMetrics;

use crate::error::RejectReason;

/// Atomic counters maintained by [`crate::ApfController`].
#[derive(Debug, Default)]
pub struct ApfMetrics {
    dispatched_total: AtomicU64,
    exempt_dispatched_total: AtomicU64,
    rejected_total: AtomicU64,
    rejected_concurrency_limit: AtomicU64,
    rejected_queue_full: AtomicU64,
    rejected_timeout: AtomicU64,
    queued_total: AtomicU64,
    current_queued: AtomicI64,
    current_seats_in_use: AtomicI64,
    current_exempt_inflight: AtomicI64,
    current_borrowed_seats: AtomicI64,
    borrowed_events_total: AtomicU64,
    wait_duration_nanos_total: AtomicU64,
    wait_observations_total: AtomicU64,
    config_reloads_total: AtomicU64,
    apiserver_metrics: Option<Arc<ApiserverMetrics>>,
}

/// Point-in-time snapshot of [`ApfMetrics`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApfMetricsSnapshot {
    /// Total requests dispatched across all priority levels (exempt + limited).
    pub dispatched_total: u64,
    /// Total requests dispatched through `Exempt` priority levels.
    pub exempt_dispatched_total: u64,
    /// Total requests rejected (`429 Too Many Requests`).
    pub rejected_total: u64,
    /// Requests rejected because a non-queuing level reached its concurrency limit.
    pub rejected_concurrency_limit: u64,
    /// Requests rejected because all queues in the shuffle-sharded hand were full.
    pub rejected_queue_full: u64,
    /// Requests rejected because they exceeded `request_wait_limit`.
    pub rejected_timeout: u64,
    /// Total requests that entered a fair-queuing shard before dispatch/rejection.
    pub queued_total: u64,
    /// Currently waiting queued requests across all limited priority levels.
    pub current_queued: i64,
    /// Currently occupied concurrency seats across all limited priority levels.
    pub current_seats_in_use: i64,
    /// Currently executing requests in `Exempt` priority levels.
    pub current_exempt_inflight: i64,
    /// Currently borrowed seats (above nominal concurrency limit) across all levels.
    pub current_borrowed_seats: i64,
    /// Number of dispatches that borrowed at least one seat from another level.
    pub borrowed_events_total: u64,
    /// Cumulative queue wait duration in nanoseconds.
    pub wait_duration_nanos_total: u64,
    /// Number of queue wait observations recorded.
    pub wait_observations_total: u64,
    /// Number of live configuration reloads performed.
    pub config_reloads_total: u64,
}

impl ApfMetrics {
    /// Creates a new metrics collector, optionally forwarding rejections into
    /// an [`ApiserverMetrics`] registry (`apiserver_flowcontrol_rejected_requests_total`).
    #[must_use]
    pub fn new(apiserver_metrics: Option<Arc<ApiserverMetrics>>) -> Self {
        Self {
            apiserver_metrics,
            ..Self::default()
        }
    }

    #[inline]
    pub(crate) fn record_exempt_enter(&self) {
        self.dispatched_total.fetch_add(1, Ordering::Relaxed);
        self.exempt_dispatched_total.fetch_add(1, Ordering::Relaxed);
        self.current_exempt_inflight.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn record_exempt_exit(&self) {
        self.current_exempt_inflight.fetch_sub(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn record_limited_dispatch(&self, seats: u32, borrowed_delta: u32) {
        self.dispatched_total.fetch_add(1, Ordering::Relaxed);
        self.current_seats_in_use
            .fetch_add(i64::from(seats), Ordering::Relaxed);
        if borrowed_delta > 0 {
            self.borrowed_events_total.fetch_add(1, Ordering::Relaxed);
            self.current_borrowed_seats
                .fetch_add(i64::from(borrowed_delta), Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn record_seats_released(&self, released_seats: u32, released_borrowed: u32) {
        if released_seats > 0 {
            self.current_seats_in_use
                .fetch_sub(i64::from(released_seats), Ordering::Relaxed);
        }
        if released_borrowed > 0 {
            self.current_borrowed_seats
                .fetch_sub(i64::from(released_borrowed), Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn record_enqueue(&self) {
        self.queued_total.fetch_add(1, Ordering::Relaxed);
        self.current_queued.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn record_dequeue(&self, wait: Duration) {
        self.current_queued.fetch_sub(1, Ordering::Relaxed);
        let nanos = u64::try_from(wait.as_nanos()).unwrap_or(u64::MAX);
        self.wait_duration_nanos_total
            .fetch_add(nanos, Ordering::Relaxed);
        self.wait_observations_total.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn record_rejected(&self, reason: RejectReason) {
        self.rejected_total.fetch_add(1, Ordering::Relaxed);
        match reason {
            RejectReason::ConcurrencyLimit | RejectReason::Closed => {
                self.rejected_concurrency_limit
                    .fetch_add(1, Ordering::Relaxed);
            }
            RejectReason::QueueFull => {
                self.rejected_queue_full.fetch_add(1, Ordering::Relaxed);
            }
            RejectReason::Timeout => {
                self.rejected_timeout.fetch_add(1, Ordering::Relaxed);
            }
        }
        if let Some(ref api) = self.apiserver_metrics {
            api.inc_flowcontrol_rejected(reason.as_metric_reason());
        }
    }

    #[inline]
    pub(crate) fn record_reload(&self) {
        self.config_reloads_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Captures a snapshot of all APF counters.
    #[must_use]
    pub fn snapshot(&self) -> ApfMetricsSnapshot {
        ApfMetricsSnapshot {
            dispatched_total: self.dispatched_total.load(Ordering::Relaxed),
            exempt_dispatched_total: self.exempt_dispatched_total.load(Ordering::Relaxed),
            rejected_total: self.rejected_total.load(Ordering::Relaxed),
            rejected_concurrency_limit: self.rejected_concurrency_limit.load(Ordering::Relaxed),
            rejected_queue_full: self.rejected_queue_full.load(Ordering::Relaxed),
            rejected_timeout: self.rejected_timeout.load(Ordering::Relaxed),
            queued_total: self.queued_total.load(Ordering::Relaxed),
            current_queued: self.current_queued.load(Ordering::Relaxed),
            current_seats_in_use: self.current_seats_in_use.load(Ordering::Relaxed),
            current_exempt_inflight: self.current_exempt_inflight.load(Ordering::Relaxed),
            current_borrowed_seats: self.current_borrowed_seats.load(Ordering::Relaxed),
            borrowed_events_total: self.borrowed_events_total.load(Ordering::Relaxed),
            wait_duration_nanos_total: self.wait_duration_nanos_total.load(Ordering::Relaxed),
            wait_observations_total: self.wait_observations_total.load(Ordering::Relaxed),
            config_reloads_total: self.config_reloads_total.load(Ordering::Relaxed),
        }
    }
}
