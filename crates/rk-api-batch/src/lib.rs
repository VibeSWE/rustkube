//! # `rk-api-batch` — Tier 0 `batch/v1` types
//!
//! * [`generated`]: the checked-in `cargo xtask apigen` output for `batch/v1`
//!   (18 messages, API group `batch`) with its relocation-free
//!   descriptor tables (`rk_api_meta::schema`).
//! * Every primary-version generated type is re-exported at the crate root; each
//!   served kind carries `API_VERSION` / `KIND` / `PLURAL` / `NAMESPACED` and
//!   `type_meta()`.
//! * [`defaults`]: the upstream `SetDefaults_Job` / `SetDefaults_CronJob`
//!   ports (idempotent).
//! * [`validation`]: upstream `ValidateJobCreate` / `ValidateJobUpdate` /
//!   `ValidateJobUpdateStatus` / `ValidateCronJobCreate` /
//!   `ValidateCronJobUpdate` ports plus the Job strategy's selector
//!   generation, returning `rk_api_meta::validation::ErrorList`.
//! * [`cron`]: the `robfig/cron` standard schedule parser and `Next`
//!   upstream vendors, shared by `spec.schedule` validation and the CronJob
//!   controller; [`tz`]: Go `time.LoadLocation` over the host's zoneinfo.
//!
//! Zero async, zero `unsafe`. The only I/O is [`tz::Location::load`] reading
//! the host's time-zone database.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )
)]

pub mod defaults;
pub mod validation;
pub mod warnings;
#[rustfmt::skip]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]
pub mod generated;

pub mod cron;
pub mod tz;

pub use generated::batch_v1;
pub use generated::batch_v1::{
    CronJob, CronJobList, CronJobSpec, CronJobStatus, Job, JobCondition, JobList,
    JobSchedulingConfiguration, JobSpec, JobStatus, JobTemplateSpec, PodFailurePolicy,
    PodFailurePolicyOnExitCodesRequirement, PodFailurePolicyOnPodConditionsPattern,
    PodFailurePolicyRule, SuccessPolicy, SuccessPolicyRule, UncountedTerminatedPods,
};
pub use generated::batch_v1::{GROUP, VERSION};

/// `apiVersion` of every primary kind in this crate (`batch/v1`).
pub const API_VERSION: &str = "batch/v1";

rk_api_meta::impl_kinds! {
    api_version: API_VERSION;
    table: batch_v1;
    CronJob => "cronjobs", namespaced, list CronJobList;
    Job => "jobs", namespaced, list JobList;
}
