//! # `rk-workqueue` — Tier 1 deduplicating, rate-limited async controller workqueue
//!
//! Implements upstream `k8s.io/client-go/util/workqueue` semantics with zero
//! `unsafe`, bounded memory, injectable virtual clocks, RAII [`QueueGuard`],
//! and canonical [`rk_metrics::WorkqueueMetrics`] hooks:
//!
//! * **[`WorkQueue<K>`]:** coalescing `dirty` + `processing` sets over a FIFO
//!   deque. Adding a key already in `dirty` is a no-op; adding a key currently
//!   in `processing` marks it `dirty` and defers re-enqueue until `done()` so
//!   concurrent workers **never** process the same key simultaneously.
//! * **[`QueueGuard<K>`]:** RAII handle returned by [`WorkQueue::get`] whose
//!   `Drop` calls `done()` automatically even on early `?` returns or panics.
//! * **[`DelayingQueue<K>`]:** single `BinaryHeap` deadline wheel + single
//!   wakeup task (zero per-item timer spawns), bounded delayed-item capacity,
//!   and earliest-deadline deduplication per key.
//! * **[`RateLimitingQueue<K>`]:** static-enum composable [`RateLimiter<K>`]
//!   (`Exponential`, `Bucket`, `FastSlow`, `MaxOf`, `WithMaxWait`), matching
//!   upstream `DefaultTypedControllerRateLimiter` (`MaxOf(Exponential(5ms..1000s),
//!   Bucket(10 qps, burst 100))`).

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

pub mod clock;
pub mod delaying;
pub mod error;
pub mod metrics;
pub mod queue;
pub mod rate_limiter;
pub mod rate_limiting;

pub use rk_metrics;

pub use clock::{ManualClock, QueueClock, QueueInstant};
pub use delaying::{DEFAULT_MAX_DELAYED, DelayingQueue, DelayingQueueConfig};
pub use error::{WorkqueueError, WorkqueueErrorKind};
pub use metrics::{QueueMetricsSink, QueueStats};
pub use queue::{QueueConfig, QueueGuard, WorkQueue};
pub use rate_limiter::{
    BucketRateLimiter, DEFAULT_BUCKET_BURST, DEFAULT_BUCKET_QPS, DEFAULT_EXP_BASE_DELAY,
    DEFAULT_EXP_MAX_DELAY, ItemExponentialFailureRateLimiter, ItemFastSlowRateLimiter,
    MAX_BUCKET_WAIT, MaxOfRateLimiter, RateLimiter,
};
pub use rate_limiting::RateLimitingQueue;
