//! Metrics hooks bridging `rk-workqueue` with [`rk_metrics::WorkqueueMetrics`]
//! and local atomic [`QueueStats`] snapshots.

use core::fmt;
use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rk_metrics::{WorkqueueHandle, WorkqueueMetrics};

/// Point-in-time diagnostic counters for a workqueue.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct QueueStats {
    /// Total distinct add transitions accepted (items entering the `dirty` set).
    pub adds: u64,
    /// Total items dequeued by workers (`get`).
    pub gets: u64,
    /// Total items completed (`done`).
    pub dones: u64,
    /// Total delayed/retry enqueues (`add_after` / `add_rate_limited`).
    pub retries: u64,
    /// Total delayed enqueues rejected due to bounded delay heap capacity.
    pub dropped_delayed: u64,
    /// Current ready queue length.
    pub depth: usize,
    /// Current number of in-flight (`processing`) items.
    pub in_flight: usize,
    /// Current number of items waiting in the delaying min-heap.
    pub delayed: usize,
}

#[derive(Default)]
pub(crate) struct AtomicQueueStats {
    pub(crate) adds: AtomicU64,
    pub(crate) gets: AtomicU64,
    pub(crate) dones: AtomicU64,
    pub(crate) retries: AtomicU64,
    pub(crate) dropped_delayed: AtomicU64,
}

/// Optional Prometheus metrics sink attached to a workqueue.
///
/// Uses static enum dispatch (`Disabled` vs `Global` vs `Registry`) so unnamed
/// queues pay zero registry overhead while named queues update canonical
/// Kubernetes `workqueue_*` series in O(1) via [`WorkqueueHandle`].
#[derive(Clone, Default)]
pub enum QueueMetricsSink {
    /// No external Prometheus metrics registered (local [`QueueStats`] still tracked).
    #[default]
    Disabled,
    /// Registered against the process-wide [`rk_metrics::global`] registry.
    Global(WorkqueueHandle),
    /// Registered against a caller-supplied [`WorkqueueMetrics`] registry.
    Registry {
        /// Registry owning the metric series.
        registry: Arc<WorkqueueMetrics>,
        /// Pre-registered O(1) handle for this queue's series.
        handle: WorkqueueHandle,
    },
}

impl fmt::Debug for QueueMetricsSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("QueueMetricsSink::Disabled"),
            Self::Global(h) => f.debug_tuple("QueueMetricsSink::Global").field(h).finish(),
            Self::Registry { handle, .. } => f
                .debug_struct("QueueMetricsSink::Registry")
                .field("handle", handle)
                .finish_non_exhaustive(),
        }
    }
}

impl QueueMetricsSink {
    /// Registers `name` in the global [`rk_metrics::MetricsRegistry`] workqueue group.
    ///
    /// Returns [`Self::Disabled`] if `name` is empty or the registry series cap
    /// has been reached.
    #[must_use]
    pub fn global(name: &str) -> Self {
        if name.is_empty() {
            return Self::Disabled;
        }
        match rk_metrics::global().workqueue().register_queue(name) {
            Some(handle) => Self::Global(handle),
            None => Self::Disabled,
        }
    }

    /// Registers `name` in an explicit [`WorkqueueMetrics`] registry.
    ///
    /// Returns [`Self::Disabled`] if `name` is empty or the registry series cap
    /// has been reached.
    #[must_use]
    pub fn with_registry(registry: Arc<WorkqueueMetrics>, name: &str) -> Self {
        if name.is_empty() {
            return Self::Disabled;
        }
        match registry.register_queue(name) {
            Some(handle) => Self::Registry { registry, handle },
            None => Self::Disabled,
        }
    }

    #[inline]
    pub(crate) fn is_enabled(&self) -> bool {
        !matches!(self, Self::Disabled)
    }

    #[inline]
    pub(crate) fn inc_adds(&self) {
        match self {
            Self::Disabled => {}
            Self::Global(h) => rk_metrics::global().workqueue().inc_adds(*h),
            Self::Registry { registry, handle } => registry.inc_adds(*handle),
        }
    }

    #[inline]
    pub(crate) fn set_depth(&self, depth: usize) {
        let depth_i64 = i64::try_from(depth).unwrap_or(i64::MAX);
        match self {
            Self::Disabled => {}
            Self::Global(h) => rk_metrics::global().workqueue().set_depth(*h, depth_i64),
            Self::Registry { registry, handle } => registry.set_depth(*handle, depth_i64),
        }
    }

    #[inline]
    pub(crate) fn inc_retries(&self) {
        match self {
            Self::Disabled => {}
            Self::Global(h) => rk_metrics::global().workqueue().inc_retries(*h),
            Self::Registry { registry, handle } => registry.inc_retries(*handle),
        }
    }

    #[inline]
    pub(crate) fn observe_queue_duration(&self, duration: Duration) {
        match self {
            Self::Disabled => {}
            Self::Global(h) => rk_metrics::global()
                .workqueue()
                .observe_queue_duration(*h, duration),
            Self::Registry { registry, handle } => {
                registry.observe_queue_duration(*handle, duration);
            }
        }
    }

    #[inline]
    pub(crate) fn observe_work_duration(&self, duration: Duration) {
        match self {
            Self::Disabled => {}
            Self::Global(h) => rk_metrics::global()
                .workqueue()
                .observe_work_duration(*h, duration),
            Self::Registry { registry, handle } => {
                registry.observe_work_duration(*handle, duration);
            }
        }
    }
}

impl AtomicQueueStats {
    #[inline]
    pub(crate) fn snapshot(&self, depth: usize, in_flight: usize, delayed: usize) -> QueueStats {
        QueueStats {
            adds: self.adds.load(Ordering::Relaxed),
            gets: self.gets.load(Ordering::Relaxed),
            dones: self.dones.load(Ordering::Relaxed),
            retries: self.retries.load(Ordering::Relaxed),
            dropped_delayed: self.dropped_delayed.load(Ordering::Relaxed),
            depth,
            in_flight,
            delayed,
        }
    }
}
