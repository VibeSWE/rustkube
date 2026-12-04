//! # `rk-controller-runtime` — Tier 1 controller runtime, expectations, fenced leader election & write sink
//!
//! Provides the core runtime primitives shared by all RustKube controllers
//! (Track 06 §2.2–2.3):
//!
//! * **[`ControllerExpectations`]:** upstream-parity `adds`/`dels` tracking per
//!   controller key with monotonic TTL expiry (`DEFAULT_EXPECTATIONS_TIMEOUT = 5m`).
//! * **[`LeaseElector`] & [`LeaseTerm`]:** `coordination.k8s.io/v1/Lease` leader
//!   election interoperating with upstream `client-go` while enforcing strict
//!   monotonic write-gate fencing (`deadline = sent_at + renew_deadline <
//!   sent_at + lease_duration`), cancelling the term's [`ShutdownSignal`]
//!   BEFORE lease expiry to prevent split-brain writes.
//! * **[`Controller`]:** reconciler runner wiring [`rk_informer::SharedIndexInformer`]
//!   inline zero-channel handlers -> [`rk_workqueue::RateLimitingQueue`] ->
//!   bounded worker pool (`max_concurrent_reconciles`) -> [`Reconciler`].
//! * **[`WriteSink`], [`LiveWriteSink`], [`DryRunWriteSink`], [`ControllerWriteSink`]:**
//!   fenced write abstraction supporting both live `RkClient` mutations and
//!   in-memory dry-run shadow recording without touching the API server.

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
pub mod controller;
pub mod error;
pub mod expectations;
pub mod leader;
pub mod sink;

pub use rk_api_coordination;
pub use rk_api_meta;
pub use rk_client_api;
pub use rk_informer;
pub use rk_metrics;
pub use rk_workqueue;

pub use clock::{ManualRuntimeClock, RuntimeClock, RuntimeInstant};
pub use controller::{
    Controller, ControllerConfig, ControllerStats, DEFAULT_LEASE_LOSS_DRAIN_TIMEOUT,
    MAX_CONCURRENT_RECONCILES, ReconcileAction, ReconcileContext, Reconciler,
};
pub use error::{ControllerError, ControllerErrorKind};
pub use expectations::{ControllerExpectations, DEFAULT_EXPECTATIONS_TIMEOUT, ExpectationSnapshot};
pub use leader::{
    DEFAULT_LEASE_DURATION, DEFAULT_RENEW_DEADLINE, DEFAULT_RETRY_PERIOD, ElectionStep,
    FencingToken, LeaderElectionConfig, LeaseElector, LeaseResource, LeaseTerm,
};
pub use sink::{
    ControllerWriteSink, DryRunOp, DryRunWriteSink, FencedWriteClient, FencedWriteSink,
    LiveWriteSink, RecordedWrite, WriteSink,
};
