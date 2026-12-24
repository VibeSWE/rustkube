//! `batch/v1` defaulting: ports of `k8s.io/kubernetes/pkg/apis/batch/v1`
//! `SetDefaults_Job`, `SetDefaults_CronJob` and
//! `SetDefaults_PodFailurePolicyOnPodConditionsPattern` (Kubernetes
//! v1.37.3) plus the generated `SetObjectDefaults_*` walk into the pod
//! template (`rk_api_core::defaults`).
//!
//! Every function is idempotent and only fills unset fields. As upstream,
//! `SetDefaults_Job` is **not** applied to a CronJob's `jobTemplate` (the
//! Job created from it is defaulted when it is created).

use std::collections::BTreeMap;

use rk_api_core::defaults::apply_defaults_pod_template_spec;

use crate::batch_v1::{CronJob, Job, JobSpec};

/// Default `spec.backoffLimit`.
pub const DEFAULT_BACKOFF_LIMIT: i32 = 6;
/// `batch.NonIndexedCompletion`.
pub const COMPLETION_MODE_NON_INDEXED: &str = "NonIndexed";
/// `batch.IndexedCompletion`.
pub const COMPLETION_MODE_INDEXED: &str = "Indexed";
/// `batch.Failed` pod replacement policy.
pub const POD_REPLACEMENT_FAILED: &str = "Failed";
/// `batch.TerminatingOrFailed` pod replacement policy.
pub const POD_REPLACEMENT_TERMINATING_OR_FAILED: &str = "TerminatingOrFailed";
/// `batch.AllowConcurrent`.
pub const CONCURRENCY_ALLOW: &str = "Allow";
/// `batch.ForbidConcurrent`.
pub const CONCURRENCY_FORBID: &str = "Forbid";
/// `batch.ReplaceConcurrent`.
pub const CONCURRENCY_REPLACE: &str = "Replace";
/// Default `CronJob.spec.successfulJobsHistoryLimit`.
pub const DEFAULT_SUCCESSFUL_JOBS_HISTORY_LIMIT: i32 = 3;
/// Default `CronJob.spec.failedJobsHistoryLimit`.
pub const DEFAULT_FAILED_JOBS_HISTORY_LIMIT: i32 = 1;

fn set_if_none<T>(slot: &mut Option<T>, value: T) {
    if slot.is_none() {
        *slot = Some(value);
    }
}

/// `SetDefaults_Job`: `completions` / `parallelism` `1` when both are unset
/// (`parallelism: 1` alone otherwise), `backoffLimit: 6` (`MaxInt32` with
/// `backoffLimitPerIndex`), object labels copied from the template when
/// unset, `completionMode: NonIndexed`, `suspend: false`,
/// `podReplacementPolicy` (`Failed` with a pod failure policy,
/// `TerminatingOrFailed` otherwise), `manualSelector: false`,
/// `onPodConditions[*].status: True`; then the pod-template defaults.
pub fn apply_defaults_job(job: &mut Job) {
    let spec = &mut job.spec;
    if spec.completions.is_none() && spec.parallelism.is_none() {
        spec.completions = Some(1);
    }
    set_if_none(&mut spec.parallelism, 1);
    if spec.backoff_limit.is_none() {
        spec.backoff_limit = Some(if spec.backoff_limit_per_index.is_some() {
            i32::MAX
        } else {
            DEFAULT_BACKOFF_LIMIT
        });
    }
    if job.metadata.labels.as_ref().is_none_or(BTreeMap::is_empty) {
        if let Some(labels) = &spec.template.metadata.labels {
            job.metadata.labels = Some(labels.clone());
        }
    }
    set_if_none(
        &mut spec.completion_mode,
        COMPLETION_MODE_NON_INDEXED.to_owned(),
    );
    set_if_none(&mut spec.suspend, false);
    if spec.pod_replacement_policy.is_none() {
        let policy = if spec.pod_failure_policy.is_some() {
            POD_REPLACEMENT_FAILED
        } else {
            POD_REPLACEMENT_TERMINATING_OR_FAILED
        };
        spec.pod_replacement_policy = Some(policy.to_owned());
    }
    set_if_none(&mut spec.manual_selector, false);
    apply_object_defaults_job_spec(spec);
}

/// The generated walk shared by Job and CronJob: every
/// `podFailurePolicy.rules[*].onPodConditions[*].status` defaults to
/// `True`, then the pod template defaults.
fn apply_object_defaults_job_spec(spec: &mut JobSpec) {
    if let Some(policy) = spec.pod_failure_policy.as_deref_mut() {
        for rule in policy.rules.iter_mut().flatten() {
            for pattern in &mut rule.on_pod_conditions {
                if pattern.status.is_empty() {
                    "True".clone_into(&mut pattern.status);
                }
            }
        }
    }
    apply_defaults_pod_template_spec(&mut spec.template);
}

/// `SetObjectDefaults_CronJob`: `concurrencyPolicy: Allow`, `suspend:
/// false`, `successfulJobsHistoryLimit: 3`, `failedJobsHistoryLimit: 1`,
/// then the job template's nested defaults.
pub fn apply_defaults_cron_job(cj: &mut CronJob) {
    let spec = &mut cj.spec;
    if spec.concurrency_policy.is_empty() {
        CONCURRENCY_ALLOW.clone_into(&mut spec.concurrency_policy);
    }
    set_if_none(&mut spec.suspend, false);
    set_if_none(
        &mut spec.successful_jobs_history_limit,
        DEFAULT_SUCCESSFUL_JOBS_HISTORY_LIMIT,
    );
    set_if_none(
        &mut spec.failed_jobs_history_limit,
        DEFAULT_FAILED_JOBS_HISTORY_LIMIT,
    );
    apply_object_defaults_job_spec(&mut spec.job_template.spec);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::batch_v1::{
        PodFailurePolicy, PodFailurePolicyOnPodConditionsPattern, PodFailurePolicyRule,
    };

    #[test]
    fn defaults_fill_unset_fields_and_are_idempotent() {
        let mut job = Job::default();
        job.spec.template.metadata.labels =
            Some([("app".to_owned(), "pi".to_owned())].into_iter().collect());
        apply_defaults_job(&mut job);
        assert_eq!(job.spec.completions, Some(1));
        assert_eq!(job.spec.parallelism, Some(1));
        assert_eq!(job.spec.backoff_limit, Some(6));
        assert_eq!(job.spec.completion_mode.as_deref(), Some("NonIndexed"));
        assert_eq!(job.spec.suspend, Some(false));
        assert_eq!(job.spec.manual_selector, Some(false));
        assert_eq!(
            job.spec.pod_replacement_policy.as_deref(),
            Some("TerminatingOrFailed")
        );
        assert_eq!(job.metadata.labels, job.spec.template.metadata.labels);
        let once = job.clone();
        apply_defaults_job(&mut job);
        assert_eq!(job, once);
    }

    #[test]
    fn parallelism_alone_keeps_completions_unset() {
        let mut job = Job::default();
        job.spec.parallelism = Some(3);
        apply_defaults_job(&mut job);
        assert_eq!(job.spec.completions, None);
        assert_eq!(job.spec.parallelism, Some(3));

        let mut job = Job::default();
        job.spec.completions = Some(5);
        apply_defaults_job(&mut job);
        assert_eq!(job.spec.parallelism, Some(1));
    }

    #[test]
    fn per_index_backoff_and_failure_policy_defaults() {
        let mut job = Job::default();
        job.spec.backoff_limit_per_index = Some(1);
        job.spec.pod_failure_policy = Some(Box::new(PodFailurePolicy {
            rules: Some(vec![PodFailurePolicyRule {
                action: "Ignore".to_owned(),
                on_exit_codes: None,
                on_pod_conditions: vec![PodFailurePolicyOnPodConditionsPattern {
                    type_: "DisruptionTarget".to_owned(),
                    status: String::new(),
                }],
                ..PodFailurePolicyRule::default()
            }]),
        }));
        apply_defaults_job(&mut job);
        assert_eq!(job.spec.backoff_limit, Some(i32::MAX));
        assert_eq!(job.spec.pod_replacement_policy.as_deref(), Some("Failed"));
        let rules = job.spec.pod_failure_policy.unwrap().rules.unwrap();
        assert_eq!(
            rules
                .first()
                .unwrap()
                .on_pod_conditions
                .first()
                .unwrap()
                .status,
            "True"
        );
    }

    /// `TestSetDefaultCronJob`: empty spec and "nothing to default".
    #[test]
    fn set_default_cron_job() {
        let mut cj = CronJob::default();
        apply_defaults_cron_job(&mut cj);
        assert_eq!(cj.spec.concurrency_policy, "Allow");
        assert_eq!(cj.spec.suspend, Some(false));
        assert_eq!(cj.spec.successful_jobs_history_limit, Some(3));
        assert_eq!(cj.spec.failed_jobs_history_limit, Some(1));
        // The embedded job spec is NOT run through SetDefaults_Job.
        assert_eq!(cj.spec.job_template.spec.completions, None);
        assert_eq!(cj.spec.job_template.spec.backoff_limit, None);

        let mut cj = CronJob::default();
        "Forbid".clone_into(&mut cj.spec.concurrency_policy);
        cj.spec.suspend = Some(true);
        cj.spec.successful_jobs_history_limit = Some(5);
        cj.spec.failed_jobs_history_limit = Some(0);
        let want = cj.spec.clone();
        apply_defaults_cron_job(&mut cj);
        assert_eq!(cj.spec.concurrency_policy, want.concurrency_policy);
        assert_eq!(cj.spec.suspend, Some(true));
        assert_eq!(cj.spec.successful_jobs_history_limit, Some(5));
        assert_eq!(cj.spec.failed_jobs_history_limit, Some(0));
    }
}
