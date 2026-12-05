//! `batch/v1` defaulting: ports of `k8s.io/kubernetes/pkg/apis/batch/v1`
//! `SetDefaults_Job` / `SetDefaults_CronJob` /
//! `SetDefaults_PodFailurePolicyOnPodConditionsPattern` (Kubernetes v1.37.3)
//! plus the generated `SetObjectDefaults_*` walk into the pod template
//! (`rk_api_core::defaults`).
//!
//! Every `apply_defaults_*` function is idempotent and only fills unset
//! fields; each rule mirrors a row of [`crate::batch_v1::DEFAULTS`].

use rk_api_core::defaults::apply_defaults_pod_template_spec;

use crate::batch_v1::{CronJob, Job, JobSpec, PodFailurePolicy};

/// Default `JobSpec.backoffLimit` (without `backoffLimitPerIndex`).
pub const DEFAULT_BACKOFF_LIMIT: i32 = 6;
/// Default `CronJobSpec.successfulJobsHistoryLimit`.
pub const DEFAULT_SUCCESSFUL_JOBS_HISTORY_LIMIT: i32 = 3;
/// Default `CronJobSpec.failedJobsHistoryLimit`.
pub const DEFAULT_FAILED_JOBS_HISTORY_LIMIT: i32 = 1;

fn set_if_none<T>(slot: &mut Option<T>, value: T) {
    if slot.is_none() {
        *slot = Some(value);
    }
}

/// `SetDefaults_PodFailurePolicyOnPodConditionsPattern`: `status: "True"`.
fn apply_defaults_pod_failure_policy(p: &mut PodFailurePolicy) {
    for rule in p.rules.iter_mut().flatten() {
        for pattern in &mut rule.on_pod_conditions {
            if pattern.status.is_empty() {
                "True".clone_into(&mut pattern.status);
            }
        }
    }
}

/// Nested `JobSpec` defaults shared by standalone `Job`s and `CronJob`
/// `spec.jobTemplate.spec`: `PodFailurePolicyOnPodConditionsPattern.status`
/// and the pod-template defaults.
///
/// Standalone Job fields (`completions`, `parallelism`, `backoffLimit`,
/// `manualSelector`, `completionMode`, `suspend`, `podReplacementPolicy`)
/// belong strictly to `SetDefaults_Job` (`root: Job`), NOT `CronJob`
/// `jobTemplate`.
pub fn apply_defaults_job_template_spec(spec: &mut JobSpec) {
    if let Some(p) = spec.pod_failure_policy.as_deref_mut() {
        apply_defaults_pod_failure_policy(p);
    }
    apply_defaults_pod_template_spec(&mut spec.template);
}

/// `SetDefaults_Job` on a standalone `Job`'s `JobSpec`, then the nested
/// failure-policy and pod-template defaults.
pub fn apply_defaults_job_spec(spec: &mut JobSpec) {
    // A non-parallel job may leave both unset: both default to 1.
    if spec.completions.is_none() && spec.parallelism.is_none() {
        spec.completions = Some(1);
        spec.parallelism = Some(1);
    }
    set_if_none(&mut spec.parallelism, 1);
    if spec.backoff_limit.is_none() {
        spec.backoff_limit = Some(if spec.backoff_limit_per_index.is_some() {
            i32::MAX
        } else {
            DEFAULT_BACKOFF_LIMIT
        });
    }
    set_if_none(&mut spec.manual_selector, false);
    set_if_none(&mut spec.completion_mode, "NonIndexed".to_owned());
    set_if_none(&mut spec.suspend, false);
    if spec.pod_replacement_policy.is_none() {
        let policy = if spec.pod_failure_policy.is_some() {
            "Failed"
        } else {
            "TerminatingOrFailed"
        };
        spec.pod_replacement_policy = Some(policy.to_owned());
    }
    apply_defaults_job_template_spec(spec);
}

/// `SetDefaults_Job`: completions / parallelism, `backoffLimit`,
/// `manualSelector: false`, `completionMode: NonIndexed`, `suspend: false`,
/// `podReplacementPolicy`, object labels copied from the pod template when
/// the Job has none; then the nested failure-policy and pod-template defaults.
pub fn apply_defaults_job(job: &mut Job) {
    let template_labels = job.spec.template.metadata.labels.as_ref();
    if job
        .metadata
        .labels
        .as_ref()
        .is_none_or(std::collections::BTreeMap::is_empty)
    {
        if let Some(labels) = template_labels {
            job.metadata.labels = Some(labels.clone());
        }
    }
    apply_defaults_job_spec(&mut job.spec);
}

/// `SetDefaults_CronJob`: `concurrencyPolicy: Allow`, `suspend: false`,
/// history limits `3` / `1`; then only nested failure-policy and pod-template
/// defaults on `spec.jobTemplate.spec` (standalone Job defaults are applied
/// when the CronJob controller creates a Job).
pub fn apply_defaults_cron_job(cj: &mut CronJob) {
    let spec = &mut cj.spec;
    if spec.concurrency_policy.is_empty() {
        "Allow".clone_into(&mut spec.concurrency_policy);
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
    apply_defaults_job_template_spec(&mut spec.job_template.spec);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::batch_v1::{PodFailurePolicyOnPodConditionsPattern, PodFailurePolicyRule};

    #[test]
    fn job_defaults_match_upstream() {
        let mut job = Job::default();
        job.spec.template.metadata.labels = Some([("app".to_owned(), "x".to_owned())].into());
        apply_defaults_job(&mut job);
        let s = &job.spec;
        assert_eq!((s.completions, s.parallelism), (Some(1), Some(1)));
        assert_eq!(s.backoff_limit, Some(DEFAULT_BACKOFF_LIMIT));
        assert_eq!(s.manual_selector, Some(false));
        assert_eq!(s.completion_mode.as_deref(), Some("NonIndexed"));
        assert_eq!(s.suspend, Some(false));
        assert_eq!(
            s.pod_replacement_policy.as_deref(),
            Some("TerminatingOrFailed")
        );
        assert_eq!(job.metadata.labels, job.spec.template.metadata.labels);
        let once = job.clone();
        apply_defaults_job(&mut job);
        assert_eq!(job, once, "idempotent");
    }

    #[test]
    fn job_defaults_parallel_and_failure_policy() {
        let mut job = Job::default();
        job.spec.completions = Some(5);
        job.spec.backoff_limit_per_index = Some(2);
        job.spec.pod_failure_policy = Some(Box::new(PodFailurePolicy {
            rules: Some(vec![PodFailurePolicyRule {
                action: "Ignore".to_owned(),
                on_pod_conditions: vec![PodFailurePolicyOnPodConditionsPattern {
                    type_: "DisruptionTarget".to_owned(),
                    ..Default::default()
                }],
                ..Default::default()
            }]),
        }));
        apply_defaults_job(&mut job);
        let s = &job.spec;
        assert_eq!((s.completions, s.parallelism), (Some(5), Some(1)));
        assert_eq!(s.backoff_limit, Some(i32::MAX));
        assert_eq!(s.manual_selector, Some(false));
        assert_eq!(s.pod_replacement_policy.as_deref(), Some("Failed"));
        let status = s
            .pod_failure_policy
            .as_ref()
            .and_then(|p| p.rules.as_ref())
            .and_then(|r| r.first())
            .and_then(|r| r.on_pod_conditions.first())
            .map(|p| p.status.as_str());
        assert_eq!(status, Some("True"));
    }

    #[test]
    fn cron_job_defaults_match_upstream() {
        let mut cj = CronJob::default();
        cj.spec.job_template.spec.pod_failure_policy = Some(Box::new(PodFailurePolicy {
            rules: Some(vec![PodFailurePolicyRule {
                action: "FailJob".to_owned(),
                on_pod_conditions: vec![PodFailurePolicyOnPodConditionsPattern {
                    type_: "DisruptionTarget".to_owned(),
                    ..Default::default()
                }],
                ..Default::default()
            }]),
        }));
        apply_defaults_cron_job(&mut cj);
        let s = &cj.spec;
        assert_eq!(s.concurrency_policy, "Allow");
        assert_eq!(s.suspend, Some(false));
        assert_eq!(s.successful_jobs_history_limit, Some(3));
        assert_eq!(s.failed_jobs_history_limit, Some(1));
        // Standalone Job defaults must NOT be injected into CronJob jobTemplate.
        let jt = &s.job_template.spec;
        assert_eq!(jt.completions, None);
        assert_eq!(jt.parallelism, None);
        assert_eq!(jt.backoff_limit, None);
        assert_eq!(jt.manual_selector, None);
        assert_eq!(jt.completion_mode, None);
        assert_eq!(jt.suspend, None);
        assert_eq!(jt.pod_replacement_policy, None);
        // Nested pod failure policy & pod template defaults ARE applied.
        let status = jt
            .pod_failure_policy
            .as_ref()
            .and_then(|p| p.rules.as_ref())
            .and_then(|r| r.first())
            .and_then(|r| r.on_pod_conditions.first())
            .map(|p| p.status.as_str());
        assert_eq!(status, Some("True"));
        assert_eq!(jt.template.spec.dns_policy, "ClusterFirst");
        let once = cj.clone();
        apply_defaults_cron_job(&mut cj);
        assert_eq!(cj, once, "idempotent");
    }
}
