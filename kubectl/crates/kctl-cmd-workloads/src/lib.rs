//! Tier-2 workload and admin `kctl` commands.
//!
//! Provides upstream-compatible handlers for `describe`, `explain`, `rollout`, `scale`,
//! `autoscale`, `set`, `expose`, `run`, `top`, `events`, `auth`, `certificate`,
//! `cluster-info`, `cordon`, `uncordon`, `drain`, `taint`, and `edit`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

pub mod admin;
pub mod describe;
mod describe_pod;
pub mod edit;
pub mod explain;
pub mod generators;
mod localtime;
pub mod node_ops;
pub mod observability;
pub mod rollout;
pub mod scale;
mod tabwriter;
mod util;

pub use admin::{
    AuthCanIArgs, AuthReconcileArgs, AuthWhoamiArgs, CertificateArgs, CertificateDecision,
    run_auth_can_i, run_auth_reconcile, run_auth_whoami, run_certificate, run_cluster_info,
};
pub use describe::{DescribeArgs, run_describe};
pub use edit::{EditArgs, run_edit};
pub use explain::{ExplainArgs, run_explain_async};
pub use generators::{ExposeArgs, RunArgs, SetAction, SetArgs, run_expose, run_run, run_set};
pub use node_ops::{
    CordonArgs, DrainArgs, TaintArgs, UncordonArgs, run_cordon, run_drain, run_taint, run_uncordon,
};
pub use observability::{EventsArgs, TopArgs, TopTarget, run_events, run_top};
pub use rollout::{RolloutAction, RolloutArgs, run_rollout};
pub use scale::{AutoscaleArgs, ScaleArgs, run_autoscale, run_scale};
