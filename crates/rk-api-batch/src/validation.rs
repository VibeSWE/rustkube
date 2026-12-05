//! `batch/v1` validation: ports of
//! `k8s.io/kubernetes/pkg/apis/batch/validation` (Kubernetes v1.37.3) for
//! Job (create, update, `/status`) and CronJob (create, update), with the
//! validation options the `pkg/registry/batch/{job,cronjob}` strategies
//! compute under the v1.37 default feature gates.
//!
//! Every function expects a **defaulted** object and returns upstream-exact
//! paths, types and messages. Deviations, all in the *value* text only:
//! an immutable `spec.template` reports no value (upstream prints the whole
//! internal pod template).
//!
//! `spec.scheduling` (`WorkloadWithJob`, alpha and off in v1.37) is dropped
//! by the registry strategy before validation, so its
//! `workloadbuilder` checks are not ported.

use std::collections::BTreeSet;

use rk_api_core::validation::{PodValidationOptions, validate_pod_template_spec_with_options};
use rk_api_meta::generated::meta_v1::LabelSelector;

use crate::batch_v1::{
    CronJob, CronJobSpec, Job, JobCondition, JobSpec, JobTemplateSpec,
    PodFailurePolicyOnExitCodesRequirement, PodFailurePolicyOnPodConditionsPattern,
    PodFailurePolicyRule, SuccessPolicy, SuccessPolicyRule,
};
use crate::cron;
use crate::defaults::{
    COMPLETION_MODE_INDEXED, COMPLETION_MODE_NON_INDEXED, CONCURRENCY_ALLOW, CONCURRENCY_FORBID,
    CONCURRENCY_REPLACE, POD_REPLACEMENT_FAILED, POD_REPLACEMENT_TERMINATING_OR_FAILED,
};
use crate::tz::Location;

pub use rk_api_meta::validation::*;

/// `batch.LegacyControllerUidLabel`.
pub const LEGACY_CONTROLLER_UID_LABEL: &str = "controller-uid";
/// `batch.LegacyJobNameLabel`.
pub const LEGACY_JOB_NAME_LABEL: &str = "job-name";
/// `batch.ControllerUidLabel`.
pub const CONTROLLER_UID_LABEL: &str = "batch.kubernetes.io/controller-uid";
/// `batch.JobNameLabel`.
pub const JOB_NAME_LABEL: &str = "batch.kubernetes.io/job-name";

/// `batch.JobComplete`.
pub const JOB_COMPLETE: &str = "Complete";
/// `batch.JobFailed`.
pub const JOB_FAILED: &str = "Failed";
/// `batch.JobFailureTarget`.
pub const JOB_FAILURE_TARGET: &str = "FailureTarget";
/// `batch.JobSuccessCriteriaMet`.
pub const JOB_SUCCESS_CRITERIA_MET: &str = "SuccessCriteriaMet";
/// `batch.JobSuspended`.
pub const JOB_SUSPENDED: &str = "Suspended";

const MAX_PARALLELISM_FOR_INDEXED_JOB: i32 = 100_000;
const MAX_FAILED_INDEXES_FOR_INDEXED_JOB: i32 = 100_000;
const COMPLETIONS_SOFT_LIMIT: i32 = 100_000;
const PARALLELISM_LIMIT_FOR_HIGH_COMPLETIONS: i32 = 10_000;
const MAX_FAILED_INDEXES_LIMIT_FOR_HIGH_COMPLETIONS: i32 = 10_000;
const MAX_POD_FAILURE_POLICY_RULES: usize = 20;
const MAX_POD_FAILURE_POLICY_ON_EXIT_CODES_VALUES: usize = 255;
const MAX_POD_FAILURE_POLICY_ON_POD_CONDITIONS_PATTERNS: usize = 20;
const MAX_MANAGED_BY_LENGTH: usize = 63;
const MAX_JOB_SUCCESS_POLICY_SUCCEEDED_INDEXES_LIMIT: usize = 64 * 1024;
const MAX_SUCCESS_POLICY_RULE: usize = 20;
/// `DNS1035LabelMaxLength - 11`: the CronJob controller appends
/// `-<minutes since epoch>` to the CronJob name.
const MAX_CRON_JOB_NAME_LENGTH: usize = 52;

const POD_FAILURE_POLICY_ACTIONS: [&str; 4] = ["Count", "FailIndex", "FailJob", "Ignore"];
const ON_EXIT_CODES_OPERATORS: [&str; 2] = ["In", "NotIn"];
const ON_POD_CONDITIONS_STATUS: [&str; 3] = ["False", "True", "Unknown"];

fn metadata_path() -> FieldPath {
    FieldPath::new("metadata")
}

fn len_i64(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// A named Go string type (or a pointer to one): `json.Marshal` quoting.
fn named(s: &str) -> BadValue {
    BadValue::GoSyntax(json_quote(s))
}

/// `fmt.Sprintf("%q", []T{...})` of string-like values: `["A" "B"]`.
fn go_quoted_list(values: &[&str]) -> String {
    let q: Vec<String> = values.iter().map(|v| json_quote(v)).collect();
    format!("[{}]", q.join(" "))
}

/// `json.Marshal` of a `*metav1.LabelSelector`.
fn selector_value(sel: Option<&LabelSelector>) -> BadValue {
    let Some(s) = sel else {
        return BadValue::Null;
    };
    let mut parts = Vec::new();
    if let Some(m) = s.match_labels.as_ref().filter(|m| !m.is_empty()) {
        parts.push(format!("\"matchLabels\":{}", json_string_map(m)));
    }
    if !s.match_expressions.is_empty() {
        let exprs: Vec<String> = s
            .match_expressions
            .iter()
            .map(|r| {
                let mut e = format!(
                    "{{\"key\":{},\"operator\":{}",
                    json_quote(&r.key),
                    json_quote(&r.operator)
                );
                if !r.values.is_empty() {
                    e.push_str(",\"values\":");
                    e.push_str(&json_string_list(&r.values));
                }
                e.push('}');
                e
            })
            .collect();
        parts.push(format!("\"matchExpressions\":[{}]", exprs.join(",")));
    }
    BadValue::GoSyntax(format!("{{{}}}", parts.join(",")))
}

fn opt_i32_json(v: Option<i32>) -> String {
    v.map_or_else(|| "null".to_owned(), |v| v.to_string())
}

/// `json.Marshal` of the internal `batch.SuccessPolicy` (Go field names).
fn success_policy_value(p: &SuccessPolicy) -> BadValue {
    let rules = p.rules.as_ref().map_or_else(
        || "null".to_owned(),
        |rules| {
            let rs: Vec<String> = rules
                .iter()
                .map(|r| {
                    format!(
                        "{{\"SucceededIndexes\":{},\"SucceededCount\":{}}}",
                        r.succeeded_indexes
                            .as_deref()
                            .map_or_else(|| "null".to_owned(), json_quote),
                        opt_i32_json(r.succeeded_count)
                    )
                })
                .collect();
            format!("[{}]", rs.join(","))
        },
    );
    BadValue::GoSyntax(format!("{{\"Rules\":{rules}}}"))
}

/// `json.Marshal` of a `*metav1.Time`.
fn time_value(t: Option<&rk_api_meta::Time>) -> BadValue {
    t.map_or(BadValue::Null, |t| {
        let mut out = Vec::new();
        t.write_json(&mut out);
        BadValue::GoSyntax(String::from_utf8_lossy(&out).into_owned())
    })
}

fn is_indexed(spec: &JobSpec) -> bool {
    spec.completion_mode.as_deref() == Some(COMPLETION_MODE_INDEXED)
}

// ---------------------------------------------------------------------------
// Options.
// ---------------------------------------------------------------------------

/// `JobValidationOptions`.
#[derive(Clone, Copy, Debug)]
pub struct JobValidationOptions {
    /// Pod template options.
    pub pod: PodValidationOptions,
    /// Allow mutable node affinity, selector, tolerations, labels,
    /// annotations and scheduling gates of the template.
    pub allow_mutable_scheduling_directives: bool,
    /// Require the `batch.kubernetes.io/job-name` and
    /// `batch.kubernetes.io/controller-uid` labels.
    pub require_prefixed_labels: bool,
    /// Allow container resource updates of a suspended Job's template.
    pub allow_mutable_pod_resources: bool,
}

/// `shouldAllowMutablePodTemplate`.
fn should_allow_mutable_pod_template(job: &Job) -> bool {
    let suspended = job.spec.suspend == Some(true);
    let not_started = job.status.start_time.is_none();
    let has_suspended_condition = is_condition_true(&job.status.conditions, JOB_SUSPENDED);
    suspended && (not_started || has_suspended_condition) && job.status.active == 0
}

impl JobValidationOptions {
    /// `validationOptionsForJob(newJob, nil)`.
    #[must_use]
    pub fn for_create() -> Self {
        Self {
            pod: PodValidationOptions::TEMPLATE,
            allow_mutable_scheduling_directives: false,
            require_prefixed_labels: true,
            allow_mutable_pod_resources: false,
        }
    }

    /// `validationOptionsForJob(newJob, oldJob)` with
    /// `MutablePodResourcesForSuspendedJobs` and
    /// `MutableSchedulingDirectivesForSuspendedJobs` on (beta, v1.36+).
    #[must_use]
    pub fn for_update(old: &Job) -> Self {
        let allow = should_allow_mutable_pod_template(old);
        let labels = old.spec.template.metadata.labels.as_ref();
        let had = |k: &str| labels.is_some_and(|l| l.contains_key(k));
        Self {
            pod: PodValidationOptions::for_pod_template_update(&old.spec.template),
            allow_mutable_scheduling_directives: allow,
            require_prefixed_labels: had(JOB_NAME_LABEL) && had(CONTROLLER_UID_LABEL),
            allow_mutable_pod_resources: allow,
        }
    }
}

/// `JobStatusValidationOptions`.
#[derive(Clone, Copy, Debug, Default)]
#[allow(clippy::struct_excessive_bools, missing_docs)]
pub struct JobStatusValidationOptions {
    pub reject_decreasing_succeeded_counter: bool,
    pub reject_decreasing_failed_counter: bool,
    pub reject_disabling_terminal_condition: bool,
    pub reject_invalid_completed_indexes: bool,
    pub reject_invalid_failed_indexes: bool,
    pub reject_failed_indexes_overlapping_completed: bool,
    pub reject_completed_indexes_for_non_indexed_job: bool,
    pub reject_failed_indexes_for_no_backoff_limit_per_index: bool,
    pub reject_failed_job_without_failure_target: bool,
    pub reject_complete_job_without_success_criteria_met: bool,
    pub reject_finished_job_with_active_pods: bool,
    pub reject_finished_job_without_start_time: bool,
    pub reject_finished_job_with_uncounted_terminated_pods: bool,
    pub reject_start_time_update_for_unsuspended_job: bool,
    pub reject_completion_time_before_start_time: bool,
    pub reject_mutating_completion_time: bool,
    pub reject_complete_job_without_completion_time: bool,
    pub reject_not_complete_job_with_completion_time: bool,
    pub reject_complete_job_with_failed_condition: bool,
    pub reject_complete_job_with_failure_target_condition: bool,
    pub reject_more_ready_than_active_pods: bool,
    pub reject_finished_job_with_terminating_pods: bool,
}

impl JobStatusValidationOptions {
    /// `getStatusValidationOptions(newJob, oldJob)` with `JobManagedBy` on
    /// (GA and locked in v1.37): each rule is enforced only when the
    /// fields it reads changed.
    #[must_use]
    pub fn for_update(new: &Job, old: &Job) -> Self {
        let (ns, os) = (&new.status, &old.status);
        let cond_changed =
            |t: &str| is_condition_true(&os.conditions, t) != is_condition_true(&ns.conditions, t);
        let finished_changed = is_job_finished(old) != is_job_finished(new);
        let complete_changed = cond_changed(JOB_COMPLETE);
        let failed_changed = cond_changed(JOB_FAILED);
        let failure_target_changed = cond_changed(JOB_FAILURE_TARGET);
        let success_criteria_changed = cond_changed(JOB_SUCCESS_CRITERIA_MET);
        let completed_indexes_changed = os.completed_indexes != ns.completed_indexes;
        let failed_indexes_changed = os.failed_indexes != ns.failed_indexes;
        let active_changed = os.active != ns.active;
        let start_time_changed = os.start_time != ns.start_time;
        let completion_time_changed = os.completion_time != ns.completion_time;
        let uncounted_changed = {
            let norm = |j: &Job| {
                j.status
                    .uncounted_terminated_pods
                    .as_deref()
                    .map(|u| (u.succeeded.clone(), u.failed.clone()))
            };
            // `apiequality.Semantic.DeepEqual` on the pointers.
            norm(old) != norm(new)
        };
        let ready_changed = os.ready != ns.ready;
        let terminating_changed = os.terminating != ns.terminating;
        let suspended_with_zero_completions =
            new.spec.suspend == Some(true) && new.spec.completions == Some(0);
        let resuming = is_condition_true(&os.conditions, JOB_SUSPENDED)
            && is_condition_false(&ns.conditions, JOB_SUSPENDED);
        Self {
            reject_decreasing_succeeded_counter: !is_indexed(&new.spec)
                || new.spec.completions != new.spec.parallelism,
            reject_decreasing_failed_counter: true,
            reject_disabling_terminal_condition: true,
            reject_invalid_completed_indexes: completed_indexes_changed,
            reject_invalid_failed_indexes: failed_indexes_changed,
            reject_completed_indexes_for_non_indexed_job: completed_indexes_changed,
            reject_failed_indexes_for_no_backoff_limit_per_index: failed_indexes_changed,
            reject_failed_indexes_overlapping_completed: failed_indexes_changed
                || completed_indexes_changed,
            reject_failed_job_without_failure_target: failed_changed || failed_indexes_changed,
            reject_complete_job_without_success_criteria_met: complete_changed
                || success_criteria_changed,
            reject_finished_job_with_active_pods: finished_changed || active_changed,
            reject_finished_job_without_start_time: (finished_changed || start_time_changed)
                && !suspended_with_zero_completions,
            reject_finished_job_with_uncounted_terminated_pods: finished_changed
                || uncounted_changed,
            reject_start_time_update_for_unsuspended_job: start_time_changed && !resuming,
            reject_completion_time_before_start_time: start_time_changed || completion_time_changed,
            reject_mutating_completion_time: true,
            reject_not_complete_job_with_completion_time: complete_changed
                || completion_time_changed,
            reject_complete_job_without_completion_time: complete_changed
                || completion_time_changed,
            reject_complete_job_with_failed_condition: complete_changed || failed_changed,
            reject_complete_job_with_failure_target_condition: complete_changed
                || failure_target_changed,
            reject_more_ready_than_active_pods: ready_changed || active_changed,
            reject_finished_job_with_terminating_pods: finished_changed || terminating_changed,
        }
    }
}

// ---------------------------------------------------------------------------
// Conditions.
// ---------------------------------------------------------------------------

/// `IsConditionTrue`.
#[must_use]
pub fn is_condition_true(list: &[JobCondition], type_: &str) -> bool {
    list.iter().any(|c| c.type_ == type_ && c.status == "True")
}

/// `IsConditionFalse`.
#[must_use]
pub fn is_condition_false(list: &[JobCondition], type_: &str) -> bool {
    list.iter().any(|c| c.type_ == type_ && c.status == "False")
}

/// `IsJobFinished`: `Complete=True` or `Failed=True`.
#[must_use]
pub fn is_job_finished(job: &Job) -> bool {
    is_job_complete(job) || is_job_failed(job)
}

/// `IsJobComplete`.
#[must_use]
pub fn is_job_complete(job: &Job) -> bool {
    is_condition_true(&job.status.conditions, JOB_COMPLETE)
}

/// `IsJobFailed`.
#[must_use]
pub fn is_job_failed(job: &Job) -> bool {
    is_condition_true(&job.status.conditions, JOB_FAILED)
}

fn is_job_success_criteria_met(job: &Job) -> bool {
    is_condition_true(&job.status.conditions, JOB_SUCCESS_CRITERIA_MET)
}

fn is_job_failure_target(job: &Job) -> bool {
    is_condition_true(&job.status.conditions, JOB_FAILURE_TARGET)
}

// ---------------------------------------------------------------------------
// Job.
// ---------------------------------------------------------------------------

/// `apivalidation.ValidateHasLabel` on the pod template metadata.
fn validate_has_label(job: &Job, key: &str, expected: &str) -> ErrorList {
    let path = FieldPath::new("spec")
        .child("template")
        .child("metadata")
        .child("labels")
        .key(key);
    let labels = job.spec.template.metadata.labels.as_ref();
    match labels.and_then(|l| l.get(key)) {
        None => FieldError::required(&path, format!("must be '{expected}'")).into(),
        Some(actual) if actual != expected => FieldError::invalid(
            &path,
            BadValue::string_map(labels),
            format!("must be '{expected}'"),
        )
        .into(),
        Some(_) => ErrorList::new(),
    }
}

/// `validateGeneratedSelector`.
fn validate_generated_selector(job: &Job, validate_batch_labels: bool) -> ErrorList {
    let mut errs = ErrorList::new();
    if job.spec.manual_selector == Some(true) {
        return errs;
    }
    let Some(selector) = job.spec.selector.as_deref() else {
        return errs;
    };
    let (uid, name) = (job.metadata.uid.as_str(), job.metadata.name.as_str());
    if uid.is_empty() {
        errs.push(FieldError::required(&metadata_path().child("uid"), ""));
    }
    errs.append(validate_has_label(job, LEGACY_CONTROLLER_UID_LABEL, uid));
    errs.append(validate_has_label(job, LEGACY_JOB_NAME_LABEL, name));
    let mut expected = std::collections::BTreeMap::new();
    if validate_batch_labels {
        errs.append(validate_has_label(job, CONTROLLER_UID_LABEL, uid));
        errs.append(validate_has_label(job, JOB_NAME_LABEL, name));
        expected.insert(CONTROLLER_UID_LABEL.to_owned(), uid.to_owned());
        expected.insert(JOB_NAME_LABEL.to_owned(), name.to_owned());
    }
    expected.insert(LEGACY_CONTROLLER_UID_LABEL.to_owned(), uid.to_owned());
    expected.insert(LEGACY_JOB_NAME_LABEL.to_owned(), name.to_owned());
    if matches!(selector.matches(&expected), Ok(false)) {
        errs.push(FieldError::invalid(
            &FieldPath::new("spec").child("selector"),
            selector_value(Some(selector)),
            "`selector` not auto-generated",
        ));
    }
    errs
}

/// `validateNameAllowsCompletions`.
fn validate_name_allows_completions(job: &Job) -> ErrorList {
    let mut errs = ErrorList::new();
    if let (true, Some(completions)) = (is_indexed(&job.spec), job.spec.completions) {
        if completions > 0 {
            let max_hostname = format!("{}-{}", job.metadata.name, completions - 1);
            if !is_dns1123_label(&max_hostname).is_empty() {
                errs.push(FieldError::invalid(
                    &metadata_path().child("name"),
                    job.metadata.name.as_str(),
                    format!("will not able to create pod with invalid DNS label: {max_hostname}"),
                ));
            }
        }
    }
    errs
}

/// `ValidateJobCreate` (the strategy's `validationOptionsForJob(job, nil)`).
#[must_use]
pub fn validate_job(job: &Job) -> ErrorList {
    let opts = JobValidationOptions::for_create();
    let mut errs =
        validate_object_meta(&job.metadata, true, name_is_dns_subdomain, &metadata_path());
    errs.append(validate_generated_selector(
        job,
        opts.require_prefixed_labels,
    ));
    errs.append(validate_job_spec(
        &job.spec,
        &FieldPath::new("spec"),
        opts.pod,
    ));
    errs.append(validate_name_allows_completions(job));
    errs
}

/// `ValidateJobSpec`: [`validate_job_spec_common`] plus the selector rules.
#[must_use]
pub fn validate_job_spec(
    spec: &JobSpec,
    path: &FieldPath,
    opts: PodValidationOptions,
) -> ErrorList {
    let mut errs = validate_job_spec_common(spec, path, opts);
    match spec.selector.as_deref() {
        None => errs.push(FieldError::required(&path.child("selector"), "")),
        Some(sel) => errs.append(validate_label_selector(Some(sel), &path.child("selector"))),
    }
    // `LabelSelectorAsSelector(nil)` selects nothing, without an error.
    let labels = spec.template.metadata.labels.as_ref();
    let empty = std::collections::BTreeMap::new();
    let matched = spec
        .selector
        .as_deref()
        .map_or(Ok(false), |s| s.matches(labels.unwrap_or(&empty)));
    if matches!(matched, Ok(false)) {
        errs.push(FieldError::invalid(
            &path.child("template").child("metadata").child("labels"),
            BadValue::string_map(labels),
            "`selector` does not match template `labels`",
        ));
    }
    errs
}

/// `validateJobSpec` (shared by Jobs and CronJob job templates).
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn validate_job_spec_common(
    spec: &JobSpec,
    path: &FieldPath,
    opts: PodValidationOptions,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let mut nonneg = |v: Option<i64>, name: &str| {
        if let Some(v) = v {
            errs.append(validate_nonnegative_field(v, &path.child(name)));
        }
    };
    nonneg(spec.parallelism.map(i64::from), "parallelism");
    nonneg(spec.completions.map(i64::from), "completions");
    nonneg(spec.active_deadline_seconds, "activeDeadlineSeconds");
    nonneg(spec.backoff_limit.map(i64::from), "backoffLimit");
    nonneg(
        spec.ttl_seconds_after_finished.map(i64::from),
        "ttlSecondsAfterFinished",
    );
    nonneg(
        spec.backoff_limit_per_index.map(i64::from),
        "backoffLimitPerIndex",
    );
    if let Some(max_failed) = spec.max_failed_indexes {
        errs.append(validate_nonnegative_field(
            i64::from(max_failed),
            &path.child("maxFailedIndexes"),
        ));
        if spec.backoff_limit_per_index.is_none() {
            errs.push(FieldError::required(
                &path.child("backoffLimitPerIndex"),
                "when maxFailedIndexes is specified",
            ));
        }
    }
    if let Some(managed_by) = spec.managed_by.as_deref() {
        let mp = path.child("managedBy");
        errs.append(is_domain_prefixed_path(&mp, managed_by));
        if managed_by.len() > MAX_MANAGED_BY_LENGTH {
            errs.push(FieldError::too_long(&mp, len_i64(MAX_MANAGED_BY_LENGTH)));
        }
    }
    if let Some(mode) = spec.completion_mode.as_deref() {
        if mode != COMPLETION_MODE_NON_INDEXED && mode != COMPLETION_MODE_INDEXED {
            errs.push(FieldError::not_supported(
                &path.child("completionMode"),
                named(mode),
                &[COMPLETION_MODE_NON_INDEXED, COMPLETION_MODE_INDEXED],
            ));
        }
        if mode == COMPLETION_MODE_INDEXED {
            if spec.completions.is_none() {
                errs.push(FieldError::required(
                    &path.child("completions"),
                    format!("when completion mode is {COMPLETION_MODE_INDEXED}"),
                ));
            }
            if let Some(p) = spec
                .parallelism
                .filter(|p| *p > MAX_PARALLELISM_FOR_INDEXED_JOB)
            {
                errs.push(FieldError::invalid(
                    &path.child("parallelism"),
                    p,
                    format!(
                        "must be less than or equal to {MAX_PARALLELISM_FOR_INDEXED_JOB} when completion mode is {COMPLETION_MODE_INDEXED}"
                    ),
                ));
            }
            if let (Some(c), Some(m)) = (spec.completions, spec.max_failed_indexes) {
                if m > c {
                    errs.push(FieldError::invalid(
                        &path.child("maxFailedIndexes"),
                        m,
                        "must be less than or equal to completions",
                    ));
                }
            }
            if let Some(m) = spec
                .max_failed_indexes
                .filter(|m| *m > MAX_FAILED_INDEXES_FOR_INDEXED_JOB)
            {
                errs.push(FieldError::invalid(
                    &path.child("maxFailedIndexes"),
                    m,
                    format!("must be less than or equal to {MAX_FAILED_INDEXES_FOR_INDEXED_JOB}"),
                ));
            }
            if spec.completions.is_some_and(|c| c > COMPLETIONS_SOFT_LIMIT)
                && spec.backoff_limit_per_index.is_some()
            {
                if spec.max_failed_indexes.is_none() {
                    errs.push(FieldError::required(
                        &path.child("maxFailedIndexes"),
                        format!(
                            "must be specified when completions is above {COMPLETIONS_SOFT_LIMIT}"
                        ),
                    ));
                }
                if let Some(p) = spec
                    .parallelism
                    .filter(|p| *p > PARALLELISM_LIMIT_FOR_HIGH_COMPLETIONS)
                {
                    errs.push(FieldError::invalid(
                        &path.child("parallelism"),
                        p,
                        format!(
                            "must be less than or equal to {PARALLELISM_LIMIT_FOR_HIGH_COMPLETIONS} when completions are above {COMPLETIONS_SOFT_LIMIT} and used with backoff limit per index"
                        ),
                    ));
                }
                if let Some(m) = spec
                    .max_failed_indexes
                    .filter(|m| *m > MAX_FAILED_INDEXES_LIMIT_FOR_HIGH_COMPLETIONS)
                {
                    errs.push(FieldError::invalid(
                        &path.child("maxFailedIndexes"),
                        m,
                        format!(
                            "must be less than or equal to {MAX_FAILED_INDEXES_LIMIT_FOR_HIGH_COMPLETIONS} when completions are above {COMPLETIONS_SOFT_LIMIT} and used with backoff limit per index"
                        ),
                    ));
                }
            }
        }
    }
    if !is_indexed(spec) {
        if let Some(v) = spec.backoff_limit_per_index {
            errs.push(FieldError::invalid(
                &path.child("backoffLimitPerIndex"),
                v,
                "requires indexed completion mode",
            ));
        }
        if let Some(v) = spec.max_failed_indexes {
            errs.push(FieldError::invalid(
                &path.child("maxFailedIndexes"),
                v,
                "requires indexed completion mode",
            ));
        }
    }
    if spec.pod_failure_policy.is_some() {
        errs.append(validate_pod_failure_policy(
            spec,
            &path.child("podFailurePolicy"),
        ));
    }
    if let Some(policy) = spec.success_policy.as_deref() {
        let sp = path.child("successPolicy");
        if is_indexed(spec) {
            errs.append(validate_success_policy(spec, policy, &sp));
        } else {
            errs.push(FieldError::invalid(
                &sp,
                success_policy_value(policy),
                "requires indexed completion mode",
            ));
        }
    }
    errs.append(validate_pod_replacement_policy(
        spec,
        &path.child("podReplacementPolicy"),
    ));
    let tp = path.child("template");
    errs.append(validate_pod_template_spec_with_options(
        &spec.template,
        opts,
        &tp,
    ));
    let rp = tp.child("spec").child("restartPolicy");
    let restart = spec.template.spec.restart_policy.as_str();
    if restart == "Always" || restart.is_empty() {
        errs.push(FieldError::required(
            &rp,
            "valid values: \"OnFailure\", \"Never\"",
        ));
    } else if restart != "OnFailure" && restart != "Never" {
        errs.push(FieldError::not_supported(
            &rp,
            named(restart),
            &["OnFailure", "Never"],
        ));
    } else if spec.pod_failure_policy.is_some() && restart != "Never" {
        errs.push(FieldError::invalid(
            &rp,
            named(restart),
            "only \"Never\" is supported when podFailurePolicy is specified",
        ));
    }
    errs
}

/// `validation.IsDomainPrefixedPath`.
fn is_domain_prefixed_path(path: &FieldPath, value: &str) -> ErrorList {
    let mut errs = ErrorList::new();
    if value.is_empty() {
        errs.push(FieldError::required(path, ""));
        return errs;
    }
    let Some((host, rest)) = value
        .split_once('/')
        .filter(|(h, r)| !h.is_empty() && !r.is_empty())
    else {
        errs.push(FieldError::invalid(
            path,
            value,
            "must be a domain-prefixed path (such as \"acme.io/foo\")",
        ));
        return errs;
    };
    for msg in is_dns1123_subdomain(host) {
        errs.push(FieldError::invalid(path, host, msg));
    }
    let http_path_char = |b: u8| b.is_ascii_alphanumeric() || b"/-._~%!$&'()*+,;=:".contains(&b);
    if !rest.bytes().all(http_path_char) {
        errs.push(FieldError::invalid(
            path,
            rest,
            "Invalid path (regex used for validation is '[A-Za-z0-9/\\-._~%!$&'()*+,;=:]+')",
        ));
    }
    errs
}

/// `validatePodFailurePolicy`.
fn validate_pod_failure_policy(spec: &JobSpec, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let rules_path = path.child("rules");
    let rules = spec
        .pod_failure_policy
        .as_deref()
        .and_then(|p| p.rules.as_deref())
        .unwrap_or(&[]);
    if rules.len() > MAX_POD_FAILURE_POLICY_RULES {
        errs.push(FieldError::too_many(
            &rules_path,
            len_i64(rules.len()),
            len_i64(MAX_POD_FAILURE_POLICY_RULES),
        ));
    }
    let pod = &spec.template.spec;
    let container_names: BTreeSet<&str> = pod
        .containers
        .iter()
        .flatten()
        .chain(&pod.init_containers)
        .map(|c| c.name.as_str())
        .collect();
    for (i, rule) in rules.iter().enumerate() {
        errs.append(validate_pod_failure_policy_rule(
            spec,
            rule,
            &rules_path.index(i),
            &container_names,
        ));
    }
    errs
}

/// `validatePodReplacementPolicy`.
fn validate_pod_replacement_policy(spec: &JobSpec, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let Some(policy) = spec.pod_replacement_policy.as_deref() else {
        return errs;
    };
    if spec.pod_failure_policy.is_some() {
        if policy != POD_REPLACEMENT_FAILED {
            errs.push(FieldError::not_supported(
                path,
                named(policy),
                &[POD_REPLACEMENT_FAILED],
            ));
        }
    } else if policy != POD_REPLACEMENT_FAILED && policy != POD_REPLACEMENT_TERMINATING_OR_FAILED {
        errs.push(FieldError::not_supported(
            path,
            named(policy),
            &[
                POD_REPLACEMENT_FAILED,
                POD_REPLACEMENT_TERMINATING_OR_FAILED,
            ],
        ));
    }
    errs
}

/// `validatePodFailurePolicyRule`.
fn validate_pod_failure_policy_rule(
    spec: &JobSpec,
    rule: &PodFailurePolicyRule,
    path: &FieldPath,
    container_names: &BTreeSet<&str>,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let action_path = path.child("action");
    let action = rule.action.as_str();
    if action.is_empty() {
        errs.push(FieldError::required(
            &action_path,
            format!(
                "valid values: {}",
                go_quoted_list(&POD_FAILURE_POLICY_ACTIONS)
            ),
        ));
    } else if action == "FailIndex" {
        if spec.backoff_limit_per_index.is_none() {
            errs.push(FieldError::invalid(
                &action_path,
                named(action),
                "requires the backoffLimitPerIndex to be set",
            ));
        }
    } else if !POD_FAILURE_POLICY_ACTIONS.contains(&action) {
        errs.push(FieldError::not_supported(
            &action_path,
            named(action),
            &POD_FAILURE_POLICY_ACTIONS,
        ));
    }
    if let Some(on_exit_codes) = rule.on_exit_codes.as_deref() {
        errs.append(validate_on_exit_codes(
            on_exit_codes,
            &path.child("onExitCodes"),
            container_names,
        ));
    }
    if !rule.on_pod_conditions.is_empty() {
        errs.append(validate_on_pod_conditions(
            &rule.on_pod_conditions,
            &path.child("onPodConditions"),
        ));
    }
    if rule.on_exit_codes.is_some() && !rule.on_pod_conditions.is_empty() {
        errs.push(FieldError::invalid(
            path,
            BadValue::Omitted,
            "specifying both OnExitCodes and OnPodConditions is not supported",
        ));
    }
    if rule.on_exit_codes.is_none() && rule.on_pod_conditions.is_empty() {
        errs.push(FieldError::invalid(
            path,
            BadValue::Omitted,
            "specifying one of OnExitCodes and OnPodConditions is required",
        ));
    }
    errs
}

/// `validatePodFailurePolicyRuleOnPodConditions`.
fn validate_on_pod_conditions(
    patterns: &[PodFailurePolicyOnPodConditionsPattern],
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if patterns.len() > MAX_POD_FAILURE_POLICY_ON_POD_CONDITIONS_PATTERNS {
        errs.push(FieldError::too_many(
            path,
            len_i64(patterns.len()),
            len_i64(MAX_POD_FAILURE_POLICY_ON_POD_CONDITIONS_PATTERNS),
        ));
    }
    for (j, pattern) in patterns.iter().enumerate() {
        let pp = path.index(j);
        let status_path = pp.child("status");
        errs.append(validate_qualified_name(&pattern.type_, &pp.child("type")));
        if pattern.status.is_empty() {
            errs.push(FieldError::required(
                &status_path,
                format!(
                    "valid values: {}",
                    go_quoted_list(&ON_POD_CONDITIONS_STATUS)
                ),
            ));
        } else if !ON_POD_CONDITIONS_STATUS.contains(&pattern.status.as_str()) {
            errs.push(FieldError::not_supported(
                &status_path,
                named(&pattern.status),
                &ON_POD_CONDITIONS_STATUS,
            ));
        }
    }
    errs
}

/// `validatePodFailurePolicyRuleOnExitCodes`.
fn validate_on_exit_codes(
    req: &PodFailurePolicyOnExitCodesRequirement,
    path: &FieldPath,
    container_names: &BTreeSet<&str>,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let operator_path = path.child("operator");
    let operator = req.operator.as_str();
    if operator.is_empty() {
        errs.push(FieldError::required(
            &operator_path,
            format!("valid values: {}", go_quoted_list(&ON_EXIT_CODES_OPERATORS)),
        ));
    } else if !ON_EXIT_CODES_OPERATORS.contains(&operator) {
        errs.push(FieldError::not_supported(
            &operator_path,
            named(operator),
            &ON_EXIT_CODES_OPERATORS,
        ));
    }
    if let Some(name) = req.container_name.as_deref() {
        if !container_names.contains(name) {
            errs.push(FieldError::invalid(
                &path.child("containerName"),
                name,
                "must be one of the container or initContainer names in the pod template",
            ));
        }
    }
    let values_path = path.child("values");
    let values = req.values.as_deref().unwrap_or(&[]);
    let values_json = || {
        BadValue::GoSyntax(req.values.as_ref().map_or_else(
            || "null".to_owned(),
            |v| {
                let items: Vec<String> = v.iter().map(ToString::to_string).collect();
                format!("[{}]", items.join(","))
            },
        ))
    };
    if values.is_empty() {
        errs.push(FieldError::invalid(
            &values_path,
            values_json(),
            "at least one value is required",
        ));
    } else if values.len() > MAX_POD_FAILURE_POLICY_ON_EXIT_CODES_VALUES {
        errs.push(FieldError::too_many(
            &values_path,
            len_i64(values.len()),
            len_i64(MAX_POD_FAILURE_POLICY_ON_EXIT_CODES_VALUES),
        ));
    }
    let mut ordered = true;
    let mut seen = BTreeSet::new();
    let mut prev: Option<i32> = None;
    for (j, &value) in values.iter().enumerate() {
        let vp = values_path.index(j);
        if operator == "In" && value == 0 {
            errs.push(FieldError::invalid(
                &vp,
                value,
                "must not be 0 for the In operator",
            ));
        }
        if !seen.insert(value) {
            errs.push(FieldError::duplicate(&vp, value));
        }
        if prev.is_some_and(|p| p > value) {
            ordered = false;
        }
        prev = Some(value);
    }
    if !ordered {
        errs.push(FieldError::invalid(
            &values_path,
            values_json(),
            "must be ordered",
        ));
    }
    errs
}

/// `validateSuccessPolicy`.
fn validate_success_policy(spec: &JobSpec, policy: &SuccessPolicy, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let rules_path = path.child("rules");
    let rules = policy.rules.as_deref().unwrap_or(&[]);
    if rules.is_empty() {
        errs.push(FieldError::required(
            &rules_path,
            "at least one rules must be specified when the successPolicy is specified",
        ));
    }
    if rules.len() > MAX_SUCCESS_POLICY_RULE {
        errs.push(FieldError::too_many(
            &rules_path,
            len_i64(rules.len()),
            len_i64(MAX_SUCCESS_POLICY_RULE),
        ));
    }
    // Upstream dereferences `*spec.Completions` here: an Indexed Job
    // without completions already failed `Required` above, and the nil
    // dereference is a 500 there. Report the rules against zero
    // completions instead of panicking.
    let completions = spec.completions.unwrap_or(0);
    for (i, rule) in rules.iter().enumerate() {
        errs.append(validate_success_policy_rule(
            completions,
            rule,
            &rules_path.index(i),
        ));
    }
    errs
}

/// `validateSuccessPolicyRule`.
fn validate_success_policy_rule(
    completions: i32,
    rule: &SuccessPolicyRule,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if rule.succeeded_count.is_none() && rule.succeeded_indexes.is_none() {
        errs.push(FieldError::required(
            path,
            "at least one of succeededCount or succeededIndexes must be specified",
        ));
    }
    let mut total_indexes = 0i32;
    if let Some(indexes) = rule.succeeded_indexes.as_deref() {
        let ip = path.child("succeededIndexes");
        if indexes.len() > MAX_JOB_SUCCESS_POLICY_SUCCEEDED_INDEXES_LIMIT {
            errs.push(FieldError::too_long(
                &ip,
                len_i64(MAX_JOB_SUCCESS_POLICY_SUCCEEDED_INDEXES_LIMIT),
            ));
        }
        match validate_indexes_format(indexes, completions) {
            Ok(total) => total_indexes = total,
            Err(e) => errs.push(FieldError::invalid(
                &ip,
                indexes,
                format!("error parsing succeededIndexes: {e}"),
            )),
        }
    }
    if let Some(count) = rule.succeeded_count {
        let cp = path.child("succeededCount");
        errs.append(validate_nonnegative_field(i64::from(count), &cp));
        if count > completions {
            errs.push(FieldError::invalid(
                &cp,
                count,
                format!(
                    "must be less than or equal to {completions} (the number of specified completions)"
                ),
            ));
        }
        if rule.succeeded_indexes.is_some() && count > total_indexes {
            errs.push(FieldError::invalid(
                &cp,
                count,
                format!(
                    "must be less than or equal to {total_indexes} (the number of indexes in the specified succeededIndexes field)"
                ),
            ));
        }
    }
    errs
}

/// Go `strconv.Atoi` success as `i64` (the error text is not used).
fn atoi(s: &str) -> Option<i64> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.strip_prefix('+').unwrap_or(s).parse().ok()
}

/// `parseIndexInterval`.
fn parse_index_interval(interval: &str, completions: i32) -> Result<(i32, i32), String> {
    let limits: Vec<&str> = interval.split('-').collect();
    let (first, second) = match limits.as_slice() {
        [a] => (*a, None),
        [a, b] => (*a, Some(*b)),
        _ => {
            return Err(format!(
                "the fragment {} violates the requirement that an index interval can have at most two parts separated by '-'",
                json_quote(interval)
            ));
        }
    };
    let parse = |s: &str| -> Result<i32, String> {
        let v = atoi(s).ok_or_else(|| {
            format!(
                "cannot convert string to integer for index: {}",
                json_quote(s)
            )
        })?;
        if v >= i64::from(completions) {
            return Err(format!("too large index: {}", json_quote(s)));
        }
        // Go converts with `int32(x)`; anything below `completions` that
        // does not fit is a (nonsensical) negative index.
        Ok(i32::try_from(v).unwrap_or(i32::MIN))
    };
    let x = parse(first)?;
    let Some(second) = second else {
        return Ok((x, x));
    };
    let y = parse(second)?;
    if x >= y {
        return Err(format!("non-increasing order, previous: {x}, current: {y}"));
    }
    Ok((x, y))
}

/// `validateIndexesFormat`: the number of indexes in `indexes`.
fn validate_indexes_format(indexes: &str, completions: i32) -> Result<i32, String> {
    if indexes.is_empty() {
        return Ok(0);
    }
    let mut last: Option<i32> = None;
    let mut total = 0i32;
    for interval in indexes.split(',') {
        let (x, y) = parse_index_interval(interval, completions)?;
        if let Some(last) = last.filter(|l| *l >= x) {
            return Err(format!(
                "non-increasing order, previous: {last}, current: {x}"
            ));
        }
        total = total.wrapping_add(y.wrapping_sub(x).wrapping_add(1));
        last = Some(y);
    }
    Ok(total)
}

/// `validateFailedIndexesNotOverlapCompleted`.
fn validate_failed_indexes_not_overlap_completed(
    completed: &str,
    failed: &str,
    completions: i32,
) -> Result<(), String> {
    if completed.is_empty() || failed.is_empty() {
        return Ok(());
    }
    let mut c_iter = completed.split(',');
    let mut f_iter = failed.split(',');
    let mut c = c_iter.next().map(|s| parse_index_interval(s, completions));
    let mut f = f_iter.next().map(|s| parse_index_interval(s, completions));
    loop {
        let (Some(cv), Some(fv)) = (c.as_ref(), f.as_ref()) else {
            return Ok(());
        };
        match (cv, fv) {
            // Unparseable intervals are reported by the format checks.
            (Err(_), _) => c = c_iter.next().map(|s| parse_index_interval(s, completions)),
            (_, Err(_)) => f = f_iter.next().map(|s| parse_index_interval(s, completions)),
            (Ok((cx, cy)), Ok((fx, fy))) => {
                if cx <= fy && fx <= cy {
                    return Err(format!(
                        "failedIndexes and completedIndexes overlap at index: {}",
                        cx.max(fx)
                    ));
                }
                if cx <= fx {
                    c = c_iter.next().map(|s| parse_index_interval(s, completions));
                } else {
                    f = f_iter.next().map(|s| parse_index_interval(s, completions));
                }
            }
        }
    }
}

/// `validateJobStatus`.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn validate_job_status(job: &Job, path: &FieldPath, opts: JobStatusValidationOptions) -> ErrorList {
    let mut errs = ErrorList::new();
    let status = &job.status;
    let conds = path.child("conditions");
    let cond_err = |msg: &str| FieldError::invalid(&conds, BadValue::Omitted, msg);
    errs.append(validate_nonnegative_field(
        i64::from(status.active),
        &path.child("active"),
    ));
    errs.append(validate_nonnegative_field(
        i64::from(status.succeeded),
        &path.child("succeeded"),
    ));
    errs.append(validate_nonnegative_field(
        i64::from(status.failed),
        &path.child("failed"),
    ));
    if let Some(ready) = status.ready {
        errs.append(validate_nonnegative_field(
            i64::from(ready),
            &path.child("ready"),
        ));
    }
    if let Some(terminating) = status.terminating {
        errs.append(validate_nonnegative_field(
            i64::from(terminating),
            &path.child("terminating"),
        ));
    }
    let uncounted = status.uncounted_terminated_pods.as_deref();
    let up = path.child("uncountedTerminatedPods");
    if let Some(u) = uncounted {
        let mut seen = BTreeSet::new();
        for (name, uids) in [("succeeded", &u.succeeded), ("failed", &u.failed)] {
            for (i, uid) in uids.iter().enumerate() {
                let p = up.child(name).index(i);
                if uid.is_empty() {
                    errs.push(FieldError::invalid(&p, named(uid), "must not be empty"));
                } else if !seen.insert(uid.as_str()) {
                    errs.push(FieldError::duplicate(&p, named(uid)));
                }
            }
        }
    }
    let complete = is_job_complete(job);
    let failed = is_job_failed(job);
    let failure_target = is_job_failure_target(job);
    let success_criteria_met = is_job_success_criteria_met(job);
    let completion_time = status.completion_time.as_ref();
    let ctp = path.child("completionTime");
    if opts.reject_complete_job_with_failed_condition && complete && failed {
        errs.push(cond_err(
            "cannot set Complete=True and Failed=true conditions",
        ));
    }
    if opts.reject_complete_job_with_failure_target_condition && complete && failure_target {
        errs.push(cond_err(
            "cannot set Complete=True and FailureTarget=true conditions",
        ));
    }
    if opts.reject_not_complete_job_with_completion_time && completion_time.is_some() && !complete {
        errs.push(FieldError::invalid(
            &ctp,
            time_value(completion_time),
            "cannot set completionTime when there is no Complete=True condition",
        ));
    }
    if opts.reject_complete_job_without_completion_time && completion_time.is_none() && complete {
        errs.push(FieldError::required(
            &ctp,
            "completionTime is required for Complete jobs",
        ));
    }
    if opts.reject_completion_time_before_start_time {
        if let (Some(start), Some(done)) = (status.start_time.as_ref(), completion_time) {
            if (done.unix_seconds(), done.nanos()) < (start.unix_seconds(), start.nanos()) {
                errs.push(FieldError::invalid(
                    &ctp,
                    time_value(completion_time),
                    "must be equal to or after `startTime`",
                ));
            }
        }
    }
    if opts.reject_failed_job_without_failure_target && failed && !failure_target {
        errs.push(cond_err(
            "cannot set Failed=True condition without the FailureTarget=true condition",
        ));
    }
    if opts.reject_complete_job_without_success_criteria_met && complete && !success_criteria_met {
        errs.push(cond_err(
            "cannot set Complete=True condition without the SuccessCriteriaMet=true condition",
        ));
    }
    let finished = complete || failed;
    if opts.reject_finished_job_with_active_pods && status.active > 0 && finished {
        errs.push(FieldError::invalid(
            &path.child("active"),
            status.active,
            "active>0 is invalid for finished job",
        ));
    }
    if opts.reject_finished_job_without_start_time && status.start_time.is_none() && finished {
        errs.push(FieldError::required(
            &path.child("startTime"),
            "startTime is required for finished job",
        ));
    }
    if opts.reject_finished_job_with_uncounted_terminated_pods && finished {
        if let Some(u) = uncounted.filter(|u| u.failed.len() + u.succeeded.len() > 0) {
            let list = |v: &[String]| {
                if v.is_empty() {
                    "null".to_owned()
                } else {
                    json_string_list(v)
                }
            };
            errs.push(FieldError::invalid(
                &up,
                BadValue::GoSyntax(format!(
                    "{{\"Succeeded\":{},\"Failed\":{}}}",
                    list(&u.succeeded),
                    list(&u.failed)
                )),
                "must be empty for finished job",
            ));
        }
    }
    let completions = job.spec.completions;
    if opts.reject_invalid_completed_indexes {
        if let Some(c) = completions {
            if let Err(e) = validate_indexes_format(&status.completed_indexes, c) {
                errs.push(FieldError::invalid(
                    &path.child("completedIndexes"),
                    status.completed_indexes.as_str(),
                    format!("error parsing completedIndexes: {e}"),
                ));
            }
        }
    }
    let failed_indexes = status.failed_indexes.as_deref();
    let fip = path.child("failedIndexes");
    if opts.reject_invalid_failed_indexes && job.spec.backoff_limit_per_index.is_some() {
        if let (Some(c), Some(fi)) = (completions, failed_indexes) {
            if let Err(e) = validate_indexes_format(fi, c) {
                errs.push(FieldError::invalid(
                    &fip,
                    named(fi),
                    format!("error parsing failedIndexes: {e}"),
                ));
            }
        }
    }
    if opts.reject_completed_indexes_for_non_indexed_job
        && !status.completed_indexes.is_empty()
        && !is_indexed(&job.spec)
    {
        errs.push(FieldError::invalid(
            &path.child("completedIndexes"),
            status.completed_indexes.as_str(),
            "cannot set non-empty completedIndexes when non-indexed completion mode",
        ));
    }
    if opts.reject_failed_indexes_for_no_backoff_limit_per_index
        && job.spec.backoff_limit_per_index.is_none()
    {
        if let Some(fi) = failed_indexes {
            errs.push(FieldError::invalid(
                &fip,
                fi,
                "cannot set non-null failedIndexes when backoffLimitPerIndex is null",
            ));
        }
    }
    if opts.reject_failed_indexes_overlapping_completed {
        if let (Some(c), Some(fi)) = (completions, failed_indexes) {
            if let Err(e) =
                validate_failed_indexes_not_overlap_completed(&status.completed_indexes, fi, c)
            {
                errs.push(FieldError::invalid(&fip, fi, e));
            }
        }
    }
    if opts.reject_finished_job_with_terminating_pods && finished {
        if let Some(t) = status.terminating.filter(|t| *t > 0) {
            errs.push(FieldError::invalid(
                &path.child("terminating"),
                t,
                "terminating>0 is invalid for finished job",
            ));
        }
    }
    if opts.reject_more_ready_than_active_pods {
        if let Some(r) = status.ready.filter(|r| *r > status.active) {
            errs.push(FieldError::invalid(
                &path.child("ready"),
                r,
                "cannot set more ready pods than active",
            ));
        }
    }
    if success_criteria_met && failed {
        errs.push(cond_err(
            "cannot set SuccessCriteriaMet=True and Failed=true conditions",
        ));
    }
    if success_criteria_met && failure_target {
        errs.push(cond_err(
            "cannot set SuccessCriteriaMet=True and FailureTarget=true conditions",
        ));
    }
    if job.spec.success_policy.is_some() && !success_criteria_met && complete {
        errs.push(cond_err(
            "cannot set Complete=True for Job with SuccessPolicy unless SuccessCriteriaMet=True",
        ));
    }
    errs
}

/// `ValidateJobUpdate` (the strategy's `validationOptionsForJob(job, old)`).
#[must_use]
pub fn validate_job_update(new: &Job, old: &Job) -> ErrorList {
    let opts = JobValidationOptions::for_update(old);
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &metadata_path());
    errs.append(validate_job_spec_update(
        &new.spec,
        &old.spec,
        &FieldPath::new("spec"),
        opts,
    ));
    errs.append(validate_name_allows_completions(new));
    errs
}

/// `ValidateJobUpdateStatus` (the status strategy's
/// `getStatusValidationOptions`).
#[must_use]
pub fn validate_job_status_update(new: &Job, old: &Job) -> ErrorList {
    let opts = JobStatusValidationOptions::for_update(new, old);
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &metadata_path());
    errs.append(validate_job_status_update_with(new, old, opts));
    errs
}

/// `ValidateJobSpecUpdate`.
fn validate_job_spec_update(
    spec: &JobSpec,
    old: &JobSpec,
    path: &FieldPath,
    opts: JobValidationOptions,
) -> ErrorList {
    let mut errs = validate_job_spec(spec, path, opts.pod);
    errs.append(validate_completions(spec, old, &path.child("completions")));
    errs.append(validate_immutable_field(
        &spec.selector,
        &old.selector,
        &path.child("selector"),
        || selector_value(spec.selector.as_deref()),
    ));
    errs.append(validate_pod_template_update(spec, old, path, opts));
    errs.append(validate_immutable_field(
        &spec.completion_mode,
        &old.completion_mode,
        &path.child("completionMode"),
        || {
            spec.completion_mode
                .as_deref()
                .map_or(BadValue::Null, named)
        },
    ));
    errs.append(validate_immutable_field(
        &spec.pod_failure_policy,
        &old.pod_failure_policy,
        &path.child("podFailurePolicy"),
        || {
            if spec.pod_failure_policy.is_some() {
                BadValue::Omitted
            } else {
                BadValue::Null
            }
        },
    ));
    errs.append(validate_immutable_field(
        &spec.backoff_limit_per_index,
        &old.backoff_limit_per_index,
        &path.child("backoffLimitPerIndex"),
        || BadValue::opt_int(spec.backoff_limit_per_index.map(i64::from)),
    ));
    errs.append(validate_immutable_field(
        &spec.managed_by,
        &old.managed_by,
        &path.child("managedBy"),
        || spec.managed_by.as_deref().map_or(BadValue::Null, named),
    ));
    errs.append(validate_immutable_field(
        &spec.success_policy,
        &old.success_policy,
        &path.child("successPolicy"),
        || {
            spec.success_policy
                .as_deref()
                .map_or(BadValue::Null, success_policy_value)
        },
    ));
    errs
}

/// `validatePodTemplateUpdate`.
fn validate_pod_template_update(
    spec: &JobSpec,
    old: &JobSpec,
    path: &FieldPath,
    opts: JobValidationOptions,
) -> ErrorList {
    let template = &spec.template;
    let mut old_template = old.template.clone();
    if opts.allow_mutable_scheduling_directives {
        let new_affinity = template.spec.affinity.as_deref();
        match (new_affinity, old_template.spec.affinity.as_deref_mut()) {
            (None, Some(old_affinity)) => {
                // The affinity may be cleared when the old template had no
                // directives other than node affinity.
                old_affinity.node_affinity = None;
                if *old_affinity == rk_api_core::core_v1::Affinity::default() {
                    old_template.spec.affinity = None;
                }
            }
            (Some(new_affinity), None) => {
                old_template.spec.affinity = Some(Box::new(rk_api_core::core_v1::Affinity {
                    node_affinity: new_affinity.node_affinity.clone(),
                    ..Default::default()
                }));
            }
            (Some(new_affinity), Some(old_affinity)) => {
                old_affinity
                    .node_affinity
                    .clone_from(&new_affinity.node_affinity);
            }
            (None, None) => {}
        }
        old_template
            .spec
            .node_selector
            .clone_from(&template.spec.node_selector);
        old_template
            .spec
            .tolerations
            .clone_from(&template.spec.tolerations);
        old_template
            .metadata
            .annotations
            .clone_from(&template.metadata.annotations);
        old_template
            .metadata
            .labels
            .clone_from(&template.metadata.labels);
        old_template
            .spec
            .scheduling_gates
            .clone_from(&template.spec.scheduling_gates);
    }
    let suspended = old.suspend == Some(true);
    if !suspended || !opts.allow_mutable_pod_resources {
        return validate_immutable_field(template, &old_template, &path.child("template"), || {
            BadValue::Omitted
        });
    }
    // `validatePodResourceUpdatesOnly`: only container resources may differ.
    let mut old_pod = old_template.spec;
    let new_pod = &template.spec;
    if let (Some(new_cs), Some(old_cs)) = (new_pod.containers.as_ref(), old_pod.containers.as_mut())
    {
        if new_cs.len() == old_cs.len() {
            for (o, n) in old_cs.iter_mut().zip(new_cs) {
                if o.name == n.name {
                    o.resources.clone_from(&n.resources);
                }
            }
        }
    }
    if new_pod.init_containers.len() == old_pod.init_containers.len() {
        for (o, n) in old_pod
            .init_containers
            .iter_mut()
            .zip(&new_pod.init_containers)
        {
            if o.name == n.name {
                o.resources.clone_from(&n.resources);
            }
        }
    }
    validate_immutable_field(new_pod, &old_pod, &path.child("template.spec"), || {
        BadValue::Omitted
    })
}

/// `validateCompletions`: immutable for non-indexed Jobs; an Indexed Job
/// may change it only in tandem with `parallelism`.
fn validate_completions(spec: &JobSpec, old: &JobSpec, path: &FieldPath) -> ErrorList {
    if !is_indexed(spec) {
        return validate_immutable_field(&spec.completions, &old.completions, path, || {
            BadValue::opt_int(spec.completions.map(i64::from))
        });
    }
    let mut errs = ErrorList::new();
    if spec.completions == old.completions {
        return errs;
    }
    let Some(completions) = spec.completions else {
        return errs;
    };
    if Some(completions) != spec.parallelism {
        errs.push(FieldError::invalid(
            path,
            completions,
            "can only be modified in tandem with spec.parallelism",
        ));
    }
    errs
}

/// `ValidateJobStatusUpdate`.
fn validate_job_status_update_with(
    new: &Job,
    old: &Job,
    opts: JobStatusValidationOptions,
) -> ErrorList {
    let sp = FieldPath::new("status");
    let conds = sp.child("conditions");
    let mut errs = validate_job_status(new, &sp, opts);
    let (ns, os) = (&new.status, &old.status);
    if opts.reject_disabling_terminal_condition {
        for t in [JOB_FAILED, JOB_COMPLETE, JOB_FAILURE_TARGET] {
            if is_condition_true(&os.conditions, t) && !is_condition_true(&ns.conditions, t) {
                errs.push(FieldError::invalid(
                    &conds,
                    BadValue::Omitted,
                    format!("cannot disable the terminal {t}=True condition"),
                ));
            }
        }
    }
    if opts.reject_decreasing_failed_counter && ns.failed < os.failed {
        errs.push(FieldError::invalid(
            &sp.child("failed"),
            ns.failed,
            "cannot decrease the failed counter",
        ));
    }
    if opts.reject_decreasing_succeeded_counter && ns.succeeded < os.succeeded {
        errs.push(FieldError::invalid(
            &sp.child("succeeded"),
            ns.succeeded,
            "cannot decrease the succeeded counter",
        ));
    }
    if opts.reject_mutating_completion_time
        && ns.completion_time.is_some()
        && os.completion_time.is_some()
        && ns.completion_time != os.completion_time
    {
        errs.push(FieldError::invalid(
            &sp.child("completionTime"),
            time_value(ns.completion_time.as_ref()),
            "field is immutable",
        ));
    }
    if opts.reject_start_time_update_for_unsuspended_job
        && os.start_time.is_some()
        && os.start_time != ns.start_time
        && new.spec.suspend != Some(true)
    {
        errs.push(FieldError::invalid(
            &sp.child("startTime"),
            time_value(ns.start_time.as_ref()),
            "field is immutable for unsuspended job once set",
        ));
    }
    if is_job_success_criteria_met(old) && !is_job_success_criteria_met(new) {
        errs.push(FieldError::invalid(
            &conds,
            BadValue::Omitted,
            "cannot disable the SuccessCriteriaMet=True condition",
        ));
    }
    if is_job_complete(old) && !is_job_success_criteria_met(old) && is_job_success_criteria_met(new)
    {
        errs.push(FieldError::invalid(
            &conds,
            BadValue::Omitted,
            "cannot set SuccessCriteriaMet=True for Job already has Complete=true conditions",
        ));
    }
    errs
}

// ---------------------------------------------------------------------------
// CronJob.
// ---------------------------------------------------------------------------

/// `ValidateCronJobCreate`.
#[must_use]
pub fn validate_cron_job(cj: &CronJob) -> ErrorList {
    let mut errs =
        validate_object_meta(&cj.metadata, true, name_is_dns_subdomain, &metadata_path());
    errs.append(validate_cron_job_spec(
        &cj.spec,
        None,
        &FieldPath::new("spec"),
        PodValidationOptions::TEMPLATE,
    ));
    if cj.metadata.name.len() > MAX_CRON_JOB_NAME_LENGTH {
        // The controller appends an 11-character `-<timestamp>` suffix and
        // Job names are capped at 63 characters.
        errs.push(FieldError::invalid(
            &metadata_path().child("name"),
            cj.metadata.name.as_str(),
            "must be no more than 52 characters",
        ));
    }
    errs
}

/// `ValidateCronJobUpdate` (no 52-character name limit, so CronJobs
/// created before it existed can still be updated).
#[must_use]
pub fn validate_cron_job_update(new: &CronJob, old: &CronJob) -> ErrorList {
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &metadata_path());
    errs.append(validate_cron_job_spec(
        &new.spec,
        Some(&old.spec),
        &FieldPath::new("spec"),
        PodValidationOptions::for_pod_template_update(&old.spec.job_template.spec.template),
    ));
    errs
}

/// `validateCronJobSpec`.
fn validate_cron_job_spec(
    spec: &CronJobSpec,
    old: Option<&CronJobSpec>,
    path: &FieldPath,
    opts: PodValidationOptions,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if spec.schedule.is_empty() {
        errs.push(FieldError::required(&path.child("schedule"), ""));
    } else {
        let allow_tz = old.is_some_and(|o| o.schedule.contains("TZ"));
        errs.append(validate_schedule_format(
            &spec.schedule,
            allow_tz,
            spec.time_zone.as_deref(),
            &path.child("schedule"),
        ));
    }
    if let Some(deadline) = spec.starting_deadline_seconds {
        errs.append(validate_nonnegative_field(
            deadline,
            &path.child("startingDeadlineSeconds"),
        ));
    }
    if old.is_none_or(|o| o.time_zone != spec.time_zone) {
        errs.append(validate_time_zone(
            spec.time_zone.as_deref(),
            &path.child("timeZone"),
        ));
    }
    let cp = path.child("concurrencyPolicy");
    match spec.concurrency_policy.as_str() {
        CONCURRENCY_ALLOW | CONCURRENCY_FORBID | CONCURRENCY_REPLACE => {}
        "" => errs.push(FieldError::required(&cp, "")),
        other => errs.push(FieldError::not_supported(
            &cp,
            named(other),
            &[CONCURRENCY_ALLOW, CONCURRENCY_FORBID, CONCURRENCY_REPLACE],
        )),
    }
    errs.append(validate_job_template_spec(
        &spec.job_template,
        &path.child("jobTemplate"),
        opts,
    ));
    if let Some(limit) = spec.successful_jobs_history_limit {
        errs.append(validate_nonnegative_field(
            i64::from(limit),
            &path.child("successfulJobsHistoryLimit"),
        ));
    }
    if let Some(limit) = spec.failed_jobs_history_limit {
        errs.append(validate_nonnegative_field(
            i64::from(limit),
            &path.child("failedJobsHistoryLimit"),
        ));
    }
    errs
}

/// `validateScheduleFormat`.
fn validate_schedule_format(
    schedule: &str,
    allow_tz_in_schedule: bool,
    time_zone: Option<&str>,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if let Err(e) = cron::parse_standard(schedule) {
        errs.push(FieldError::invalid(path, schedule, e));
    }
    let has_tz = schedule.contains("TZ");
    if allow_tz_in_schedule && has_tz && time_zone.is_some() {
        errs.push(FieldError::invalid(
            path,
            schedule,
            "cannot use both timeZone field and TZ or CRON_TZ in schedule",
        ));
    } else if !allow_tz_in_schedule && has_tz {
        errs.push(FieldError::invalid(
            path,
            schedule,
            "cannot use TZ or CRON_TZ in schedule, use timeZone field instead",
        ));
    }
    errs
}

/// `validateTimeZone`: per `/`-separated component `^[A-Za-z.\-_0-9+]{1,14}$`,
/// not `.` / `..`, no leading `-`; not `Local`; loadable.
fn validate_time_zone(time_zone: Option<&str>, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let Some(tz) = time_zone else {
        return errs;
    };
    // The bad value is the `*string`: `json.Marshal` quoting.
    if tz.is_empty() {
        errs.push(FieldError::invalid(
            path,
            named(tz),
            "timeZone must be nil or non-empty string",
        ));
        return errs;
    }
    let valid_part = |part: &str| {
        part != "."
            && part != ".."
            && !part.starts_with('-')
            && (1..=14).contains(&part.len())
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b))
    };
    if !tz.split('/').all(valid_part) {
        errs.push(FieldError::invalid(
            path,
            named(tz),
            format!("unknown time zone {tz}"),
        ));
        return errs;
    }
    if tz.eq_ignore_ascii_case("Local") {
        errs.push(FieldError::invalid(
            path,
            named(tz),
            "timeZone must be an explicit time zone as defined in https://www.iana.org/time-zones",
        ));
    }
    if let Err(e) = Location::load(tz) {
        errs.push(FieldError::invalid(path, named(tz), e.to_string()));
    }
    errs
}

/// `ValidateJobTemplateSpec`: the job spec rules, and the selector is
/// always auto-generated.
fn validate_job_template_spec(
    template: &JobTemplateSpec,
    path: &FieldPath,
    opts: PodValidationOptions,
) -> ErrorList {
    let sp = path.child("spec");
    let mut errs = validate_job_spec_common(&template.spec, &sp, opts);
    if let Some(sel) = template.spec.selector.as_deref() {
        errs.push(FieldError::invalid(
            &sp.child("selector"),
            selector_value(Some(sel)),
            "`selector` will be auto-generated",
        ));
    }
    if template.spec.manual_selector == Some(true) {
        errs.push(FieldError::not_supported(
            &sp.child("manualSelector"),
            true,
            &["nil", "false"],
        ));
    }
    errs
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::too_many_lines)]
mod tests {
    use super::*;
    use crate::batch_v1::{JobStatus, PodFailurePolicy, UncountedTerminatedPods};
    use crate::defaults::{apply_defaults_cron_job, apply_defaults_job};
    use rk_api_core::core_v1::Container;
    use rk_api_meta::Time;

    fn msgs(errs: &ErrorList) -> Vec<String> {
        errs.iter()
            .map(|e| format!("{}: {}", e.field, e.body()))
            .collect()
    }

    fn template_spec(spec: &mut JobSpec) {
        spec.template.spec.restart_policy = "OnFailure".to_owned();
        spec.template.spec.dns_policy = "ClusterFirst".to_owned();
        spec.template.spec.containers = Some(vec![Container {
            name: "abc".to_owned(),
            image: "image".to_owned(),
            image_pull_policy: "IfNotPresent".to_owned(),
            termination_message_policy: "File".to_owned(),
            ..Default::default()
        }]);
    }

    /// A valid, defaulted Job with a generated selector (what the registry
    /// strategy hands to validation).
    fn valid_job() -> Job {
        let mut job = Job::default();
        job.metadata.name = "myjob".to_owned();
        job.metadata.namespace = "default".to_owned();
        job.metadata.uid = "1a2b3c".to_owned();
        job.metadata.resource_version = "1".to_owned();
        template_spec(&mut job.spec);
        let labels: std::collections::BTreeMap<String, String> = [
            (CONTROLLER_UID_LABEL, "1a2b3c"),
            (LEGACY_CONTROLLER_UID_LABEL, "1a2b3c"),
            (JOB_NAME_LABEL, "myjob"),
            (LEGACY_JOB_NAME_LABEL, "myjob"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        job.spec.template.metadata.labels = Some(labels);
        job.spec.selector = Some(Box::new(LabelSelector {
            match_labels: Some([(CONTROLLER_UID_LABEL.to_owned(), "1a2b3c".to_owned())].into()),
            ..Default::default()
        }));
        apply_defaults_job(&mut job);
        job
    }

    fn valid_cron_job() -> CronJob {
        let mut cj = CronJob::default();
        cj.metadata.name = "mycronjob".to_owned();
        cj.metadata.namespace = "default".to_owned();
        cj.metadata.resource_version = "1".to_owned();
        cj.spec.schedule = "* * * * ?".to_owned();
        template_spec(&mut cj.spec.job_template.spec);
        apply_defaults_cron_job(&mut cj);
        cj
    }

    /// `TestValidateJob` success rows and a selection of its failure rows
    /// (`validation_test.go`), by upstream message.
    #[test]
    fn validate_job_create() {
        assert_eq!(msgs(&validate_job(&valid_job())), Vec::<String>::new());

        let case = |f: &dyn Fn(&mut Job), want: &str| {
            let mut job = valid_job();
            f(&mut job);
            let got = msgs(&validate_job(&job));
            assert!(got.iter().any(|m| m == want), "want {want:?}, got {got:#?}");
        };
        case(
            &|j| j.spec.parallelism = Some(-1),
            "spec.parallelism: Invalid value: -1: must be greater than or equal to 0",
        );
        case(
            &|j| j.spec.completions = Some(-1),
            "spec.completions: Invalid value: -1: must be greater than or equal to 0",
        );
        case(
            &|j| j.spec.active_deadline_seconds = Some(-1),
            "spec.activeDeadlineSeconds: Invalid value: -1: must be greater than or equal to 0",
        );
        case(
            &|j| j.spec.backoff_limit = Some(-1),
            "spec.backoffLimit: Invalid value: -1: must be greater than or equal to 0",
        );
        case(
            &|j| j.spec.ttl_seconds_after_finished = Some(-1),
            "spec.ttlSecondsAfterFinished: Invalid value: -1: must be greater than or equal to 0",
        );
        case(&|j| j.spec.selector = None, "spec.selector: Required value");
        case(
            &|j| j.spec.template.spec.restart_policy = "Always".to_owned(),
            "spec.template.spec.restartPolicy: Required value: valid values: \"OnFailure\", \"Never\"",
        );
        case(
            &|j| j.spec.template.spec.restart_policy = "Invalid".to_owned(),
            "spec.template.spec.restartPolicy: Unsupported value: \"Invalid\": supported values: \"OnFailure\", \"Never\"",
        );
        case(
            &|j| j.spec.completion_mode = Some("Bogus".to_owned()),
            "spec.completionMode: Unsupported value: \"Bogus\": supported values: \"NonIndexed\", \"Indexed\"",
        );
        case(
            &|j| {
                j.spec.completion_mode = Some("Indexed".to_owned());
                j.spec.completions = None;
            },
            "spec.completions: Required value: when completion mode is Indexed",
        );
        case(
            &|j| {
                j.spec.completion_mode = Some("Indexed".to_owned());
                j.spec.completions = Some(2);
                j.spec.parallelism = Some(100_001);
            },
            "spec.parallelism: Invalid value: 100001: must be less than or equal to 100000 when completion mode is Indexed",
        );
        case(
            &|j| j.spec.backoff_limit_per_index = Some(1),
            "spec.backoffLimitPerIndex: Invalid value: 1: requires indexed completion mode",
        );
        case(
            &|j| j.spec.max_failed_indexes = Some(1),
            "spec.backoffLimitPerIndex: Required value: when maxFailedIndexes is specified",
        );
        case(
            &|j| j.spec.managed_by = Some("invalid custom controller name".to_owned()),
            "spec.managedBy: Invalid value: \"invalid custom controller name\": must be a domain-prefixed path (such as \"acme.io/foo\")",
        );
        case(
            &|j| {
                j.spec.managed_by = Some(format!("example.com/{}", "a".repeat(60)));
            },
            "spec.managedBy: Too long: may not be more than 63 bytes",
        );
        case(
            &|j| j.spec.pod_replacement_policy = Some("Bogus".to_owned()),
            "spec.podReplacementPolicy: Unsupported value: \"Bogus\": supported values: \"Failed\", \"TerminatingOrFailed\"",
        );
        case(
            &|j| {
                j.spec
                    .template
                    .metadata
                    .labels
                    .as_mut()
                    .unwrap()
                    .remove(JOB_NAME_LABEL);
            },
            "spec.template.metadata.labels[batch.kubernetes.io/job-name]: Required value: must be 'myjob'",
        );
        case(
            &|j| {
                j.spec
                    .template
                    .metadata
                    .labels
                    .as_mut()
                    .unwrap()
                    .insert(LEGACY_CONTROLLER_UID_LABEL.to_owned(), "other".to_owned());
            },
            "spec.template.metadata.labels[controller-uid]: Invalid value: {\"batch.kubernetes.io/controller-uid\":\"1a2b3c\",\"batch.kubernetes.io/job-name\":\"myjob\",\"controller-uid\":\"other\",\"job-name\":\"myjob\"}: must be '1a2b3c'",
        );
        case(
            &|j| {
                j.spec.selector = Some(Box::new(LabelSelector {
                    match_labels: Some([("a".to_owned(), "b".to_owned())].into()),
                    ..Default::default()
                }));
            },
            "spec.selector: Invalid value: {\"matchLabels\":{\"a\":\"b\"}}: `selector` not auto-generated",
        );
        case(
            &|j| {
                j.metadata.name = "a".repeat(62);
                j.spec.completion_mode = Some("Indexed".to_owned());
                j.spec.completions = Some(11);
                j.spec.parallelism = Some(1);
            },
            &format!(
                "metadata.name: Invalid value: \"{0}\": will not able to create pod with invalid DNS label: {0}-10",
                "a".repeat(62)
            ),
        );
        // A manual selector skips the generated-selector rules.
        let mut job = valid_job();
        job.spec.manual_selector = Some(true);
        job.spec.selector = Some(Box::new(LabelSelector {
            match_labels: Some([("a".to_owned(), "b".to_owned())].into()),
            ..Default::default()
        }));
        job.spec.template.metadata.labels = Some([("a".to_owned(), "b".to_owned())].into());
        assert_eq!(msgs(&validate_job(&job)), Vec::<String>::new());
    }

    /// `TestValidateJob` pod-failure-policy and success-policy rows.
    #[test]
    fn validate_job_policies() {
        let with_policy = |rule: PodFailurePolicyRule| {
            let mut job = valid_job();
            job.spec.template.spec.restart_policy = "Never".to_owned();
            job.spec.pod_replacement_policy = Some("Failed".to_owned());
            job.spec.pod_failure_policy = Some(Box::new(PodFailurePolicy {
                rules: Some(vec![rule]),
            }));
            msgs(&validate_job(&job))
        };
        let exit_codes = |operator: &str, values: Vec<i32>| PodFailurePolicyRule {
            action: "FailJob".to_owned(),
            on_exit_codes: Some(Box::new(PodFailurePolicyOnExitCodesRequirement {
                container_name: None,
                operator: operator.to_owned(),
                values: Some(values),
            })),
            on_pod_conditions: vec![],
        };
        assert_eq!(
            with_policy(exit_codes("In", vec![1, 2, 3])),
            Vec::<String>::new()
        );
        assert_eq!(
            with_policy(exit_codes("In", vec![0])),
            [
                "spec.podFailurePolicy.rules[0].onExitCodes.values[0]: Invalid value: 0: must not be 0 for the In operator"
            ]
        );
        assert_eq!(
            with_policy(exit_codes("In", vec![3, 2])),
            [
                "spec.podFailurePolicy.rules[0].onExitCodes.values: Invalid value: [3,2]: must be ordered"
            ]
        );
        assert_eq!(
            with_policy(exit_codes("In", vec![2, 2])),
            ["spec.podFailurePolicy.rules[0].onExitCodes.values[1]: Duplicate value: 2"]
        );
        assert_eq!(
            with_policy(exit_codes("In", vec![])),
            [
                "spec.podFailurePolicy.rules[0].onExitCodes.values: Invalid value: []: at least one value is required"
            ]
        );
        assert_eq!(
            with_policy(exit_codes("", vec![1])),
            [
                "spec.podFailurePolicy.rules[0].onExitCodes.operator: Required value: valid values: [\"In\" \"NotIn\"]"
            ]
        );
        assert_eq!(
            with_policy(exit_codes("Bogus", vec![1])),
            [
                "spec.podFailurePolicy.rules[0].onExitCodes.operator: Unsupported value: \"Bogus\": supported values: \"In\", \"NotIn\""
            ]
        );
        let mut rule = exit_codes("In", vec![1]);
        rule.action = "FailIndex".to_owned();
        assert_eq!(
            with_policy(rule),
            [
                "spec.podFailurePolicy.rules[0].action: Invalid value: \"FailIndex\": requires the backoffLimitPerIndex to be set"
            ]
        );
        let mut rule = exit_codes("In", vec![1]);
        rule.action = String::new();
        assert_eq!(
            with_policy(rule),
            [
                "spec.podFailurePolicy.rules[0].action: Required value: valid values: [\"Count\" \"FailIndex\" \"FailJob\" \"Ignore\"]"
            ]
        );
        let mut rule = exit_codes("In", vec![1]);
        rule.on_exit_codes.as_mut().unwrap().container_name = Some("nope".to_owned());
        assert_eq!(
            with_policy(rule),
            [
                "spec.podFailurePolicy.rules[0].onExitCodes.containerName: Invalid value: \"nope\": must be one of the container or initContainer names in the pod template"
            ]
        );
        assert_eq!(
            with_policy(PodFailurePolicyRule {
                action: "Ignore".to_owned(),
                on_exit_codes: None,
                on_pod_conditions: vec![],
            }),
            [
                "spec.podFailurePolicy.rules[0]: Invalid value: specifying one of OnExitCodes and OnPodConditions is required"
            ]
        );
        // The policy requires restartPolicy Never.
        let mut job = valid_job();
        job.spec.pod_replacement_policy = Some("Failed".to_owned());
        job.spec.pod_failure_policy = Some(Box::new(PodFailurePolicy {
            rules: Some(vec![exit_codes("In", vec![1])]),
        }));
        assert_eq!(
            msgs(&validate_job(&job)),
            [
                "spec.template.spec.restartPolicy: Invalid value: \"OnFailure\": only \"Never\" is supported when podFailurePolicy is specified"
            ]
        );

        // Success policy.
        let success = |mode: &str, rules: Vec<SuccessPolicyRule>| {
            let mut job = valid_job();
            job.spec.completion_mode = Some(mode.to_owned());
            job.spec.completions = Some(5);
            job.spec.parallelism = Some(5);
            job.spec.success_policy = Some(Box::new(SuccessPolicy { rules: Some(rules) }));
            msgs(&validate_job(&job))
        };
        let rule = |indexes: Option<&str>, count: Option<i32>| SuccessPolicyRule {
            succeeded_indexes: indexes.map(str::to_owned),
            succeeded_count: count,
        };
        assert_eq!(
            success("Indexed", vec![rule(Some("0-2,4"), Some(3))]),
            Vec::<String>::new()
        );
        assert_eq!(
            success("NonIndexed", vec![rule(Some("0-2"), None)]),
            [
                "spec.successPolicy: Invalid value: {\"Rules\":[{\"SucceededIndexes\":\"0-2\",\"SucceededCount\":null}]}: requires indexed completion mode"
            ]
        );
        assert_eq!(
            success("Indexed", vec![]),
            [
                "spec.successPolicy.rules: Required value: at least one rules must be specified when the successPolicy is specified"
            ]
        );
        assert_eq!(
            success("Indexed", vec![rule(None, None)]),
            [
                "spec.successPolicy.rules[0]: Required value: at least one of succeededCount or succeededIndexes must be specified"
            ]
        );
        assert_eq!(
            success("Indexed", vec![rule(Some("0-5"), None)]),
            [
                "spec.successPolicy.rules[0].succeededIndexes: Invalid value: \"0-5\": error parsing succeededIndexes: too large index: \"5\""
            ]
        );
        assert_eq!(
            success("Indexed", vec![rule(Some("3,1"), None)]),
            [
                "spec.successPolicy.rules[0].succeededIndexes: Invalid value: \"3,1\": error parsing succeededIndexes: non-increasing order, previous: 3, current: 1"
            ]
        );
        assert_eq!(
            success("Indexed", vec![rule(Some("1-2-3"), None)]),
            [
                "spec.successPolicy.rules[0].succeededIndexes: Invalid value: \"1-2-3\": error parsing succeededIndexes: the fragment \"1-2-3\" violates the requirement that an index interval can have at most two parts separated by '-'"
            ]
        );
        assert_eq!(
            success("Indexed", vec![rule(Some("0-1"), Some(3))]),
            [
                "spec.successPolicy.rules[0].succeededCount: Invalid value: 3: must be less than or equal to 2 (the number of indexes in the specified succeededIndexes field)"
            ]
        );
        assert_eq!(
            success("Indexed", vec![rule(None, Some(6))]),
            [
                "spec.successPolicy.rules[0].succeededCount: Invalid value: 6: must be less than or equal to 5 (the number of specified completions)"
            ]
        );
    }

    /// `TestValidateJobUpdate`: immutable fields, tandem completions,
    /// suspended-job template mutations.
    #[test]
    fn validate_job_update_rules() {
        let old = valid_job();
        assert_eq!(msgs(&validate_job_update(&old, &old)), Vec::<String>::new());

        // Mutable: parallelism, activeDeadlineSeconds, suspend.
        let mut new = old.clone();
        new.spec.parallelism = Some(5);
        new.spec.active_deadline_seconds = Some(10);
        new.spec.suspend = Some(true);
        assert_eq!(msgs(&validate_job_update(&new, &old)), Vec::<String>::new());

        let mut new = old.clone();
        new.spec.completions = Some(2);
        assert_eq!(
            msgs(&validate_job_update(&new, &old)),
            ["spec.completions: Invalid value: 2: field is immutable"]
        );

        let mut new = old.clone();
        new.spec.template.spec.containers.as_mut().unwrap()[0].image = "other".to_owned();
        assert_eq!(
            msgs(&validate_job_update(&new, &old)),
            ["spec.template: Invalid value: field is immutable"]
        );

        let mut new = old.clone();
        new.spec.completion_mode = Some("Indexed".to_owned());
        new.spec.completions = Some(1);
        assert!(msgs(&validate_job_update(&new, &old)).contains(
            &"spec.completionMode: Invalid value: \"Indexed\": field is immutable".to_owned()
        ));

        // Indexed: completions may change only together with parallelism.
        let mut old_indexed = old.clone();
        old_indexed.spec.completion_mode = Some("Indexed".to_owned());
        old_indexed.spec.completions = Some(2);
        old_indexed.spec.parallelism = Some(2);
        let mut new = old_indexed.clone();
        new.spec.completions = Some(4);
        new.spec.parallelism = Some(4);
        assert_eq!(
            msgs(&validate_job_update(&new, &old_indexed)),
            Vec::<String>::new()
        );
        new.spec.parallelism = Some(3);
        assert_eq!(
            msgs(&validate_job_update(&new, &old_indexed)),
            [
                "spec.completions: Invalid value: 4: can only be modified in tandem with spec.parallelism"
            ]
        );

        // A suspended, never-started Job may change scheduling directives
        // and container resources, but nothing else in the template.
        let mut suspended = old.clone();
        suspended.spec.suspend = Some(true);
        let mut new = suspended.clone();
        new.spec.template.spec.node_selector = Some([("zone".to_owned(), "a".to_owned())].into());
        new.spec
            .template
            .metadata
            .annotations
            .get_or_insert_with(Default::default)
            .insert("a".to_owned(), "b".to_owned());
        assert_eq!(
            msgs(&validate_job_update(&new, &suspended)),
            Vec::<String>::new()
        );
        new.spec.template.spec.containers.as_mut().unwrap()[0].image = "other".to_owned();
        assert_eq!(
            msgs(&validate_job_update(&new, &suspended)),
            ["spec.template.spec: Invalid value: field is immutable"]
        );
        // Once started (and not suspended by condition) nothing may change.
        let mut started = suspended.clone();
        started.status.start_time = Some(Time::from_unix_seconds(100));
        let mut new = started.clone();
        new.spec.template.spec.node_selector = Some([("zone".to_owned(), "a".to_owned())].into());
        assert_eq!(
            msgs(&validate_job_update(&new, &started)),
            ["spec.template: Invalid value: field is immutable"]
        );
    }

    fn cond(type_: &str, status: &str) -> JobCondition {
        JobCondition {
            type_: type_.to_owned(),
            status: status.to_owned(),
            ..Default::default()
        }
    }

    /// `TestValidateJobUpdateStatus` / `TestJobStatusStrategy` rows: the
    /// terminal-state invariants the Job controller must respect.
    #[test]
    fn validate_job_status_update_rules() {
        let old = valid_job();
        let update = |old: &Job, f: &dyn Fn(&mut JobStatus)| {
            let mut new = old.clone();
            f(&mut new.status);
            msgs(&validate_job_status_update(&new, old))
        };
        let none = Vec::<String>::new();
        // Counters.
        assert_eq!(update(&old, &|s| s.active = 1), none);
        assert_eq!(
            update(&old, &|s| s.active = -1),
            ["status.active: Invalid value: -1: must be greater than or equal to 0"]
        );
        assert_eq!(
            update(&old, &|s| {
                s.active = 1;
                s.ready = Some(2);
            }),
            ["status.ready: Invalid value: 2: cannot set more ready pods than active"]
        );
        let mut counted = old.clone();
        counted.status.succeeded = 2;
        counted.status.failed = 2;
        assert_eq!(
            update(&counted, &|s| s.succeeded = 1),
            ["status.succeeded: Invalid value: 1: cannot decrease the succeeded counter"]
        );
        assert_eq!(
            update(&counted, &|s| s.failed = 1),
            ["status.failed: Invalid value: 1: cannot decrease the failed counter"]
        );
        // A valid completion.
        let t = Time::from_unix_seconds;
        let complete = |s: &mut JobStatus| {
            s.start_time = Some(t(100));
            s.completion_time = Some(t(200));
            s.succeeded = 1;
            s.conditions = vec![
                cond(JOB_SUCCESS_CRITERIA_MET, "True"),
                cond(JOB_COMPLETE, "True"),
            ];
        };
        assert_eq!(update(&old, &complete), none);
        assert_eq!(
            update(&old, &|s| {
                complete(s);
                s.conditions.remove(0);
            }),
            [
                "status.conditions: Invalid value: cannot set Complete=True condition without the SuccessCriteriaMet=true condition"
            ]
        );
        assert_eq!(
            update(&old, &|s| {
                complete(s);
                s.completion_time = None;
            }),
            ["status.completionTime: Required value: completionTime is required for Complete jobs"]
        );
        assert_eq!(
            update(&old, &|s| {
                complete(s);
                s.start_time = None;
            }),
            ["status.startTime: Required value: startTime is required for finished job"]
        );
        assert_eq!(
            update(&old, &|s| {
                complete(s);
                s.completion_time = Some(t(50));
            }),
            [
                "status.completionTime: Invalid value: \"1970-01-01T00:00:50Z\": must be equal to or after `startTime`"
            ]
        );
        assert_eq!(
            update(&old, &|s| {
                complete(s);
                s.active = 1;
            }),
            ["status.active: Invalid value: 1: active>0 is invalid for finished job"]
        );
        assert_eq!(
            update(&old, &|s| {
                complete(s);
                s.terminating = Some(1);
            }),
            ["status.terminating: Invalid value: 1: terminating>0 is invalid for finished job"]
        );
        assert_eq!(
            update(&old, &|s| {
                complete(s);
                s.uncounted_terminated_pods = Some(Box::new(UncountedTerminatedPods {
                    succeeded: vec!["a".to_owned()],
                    failed: vec![],
                }));
            }),
            [
                "status.uncountedTerminatedPods: Invalid value: {\"Succeeded\":[\"a\"],\"Failed\":null}: must be empty for finished job"
            ]
        );
        assert_eq!(
            update(&old, &|s| s.completion_time = Some(t(200))),
            [
                "status.completionTime: Invalid value: \"1970-01-01T00:03:20Z\": cannot set completionTime when there is no Complete=True condition"
            ]
        );
        // Failure needs FailureTarget first.
        assert_eq!(
            update(&old, &|s| {
                s.start_time = Some(t(100));
                s.conditions = vec![cond(JOB_FAILED, "True")];
            }),
            [
                "status.conditions: Invalid value: cannot set Failed=True condition without the FailureTarget=true condition"
            ]
        );
        assert_eq!(
            update(&old, &|s| {
                s.start_time = Some(t(100));
                s.conditions = vec![cond(JOB_FAILURE_TARGET, "True"), cond(JOB_FAILED, "True")];
            }),
            none
        );
        // Terminal conditions and completionTime cannot be undone.
        let mut done = old.clone();
        complete(&mut done.status);
        assert_eq!(
            update(&done, &|s| s.conditions =
                vec![cond(JOB_SUCCESS_CRITERIA_MET, "True")]),
            [
                "status.completionTime: Invalid value: \"1970-01-01T00:03:20Z\": cannot set completionTime when there is no Complete=True condition",
                "status.conditions: Invalid value: cannot disable the terminal Complete=True condition",
            ]
        );
        assert_eq!(
            update(&done, &|s| s.completion_time = Some(t(300))),
            ["status.completionTime: Invalid value: \"1970-01-01T00:05:00Z\": field is immutable"]
        );
        // startTime is immutable for an unsuspended Job once set.
        let mut started = old.clone();
        started.status.start_time = Some(t(100));
        assert_eq!(
            update(&started, &|s| s.start_time = Some(t(150))),
            [
                "status.startTime: Invalid value: \"1970-01-01T00:02:30Z\": field is immutable for unsuspended job once set"
            ]
        );
        // Indexes.
        assert_eq!(
            update(&old, &|s| s.completed_indexes = "0".to_owned()),
            [
                "status.completedIndexes: Invalid value: \"0\": cannot set non-empty completedIndexes when non-indexed completion mode"
            ]
        );
        assert_eq!(
            update(&old, &|s| s.failed_indexes = Some(String::new())),
            [
                "status.failedIndexes: Invalid value: \"\": cannot set non-null failedIndexes when backoffLimitPerIndex is null"
            ]
        );
        let mut indexed = old.clone();
        indexed.spec.completion_mode = Some("Indexed".to_owned());
        indexed.spec.completions = Some(5);
        indexed.spec.parallelism = Some(5);
        indexed.spec.backoff_limit_per_index = Some(1);
        assert_eq!(
            update(&indexed, &|s| {
                s.completed_indexes = "0-2".to_owned();
                s.failed_indexes = Some("2-3".to_owned());
            }),
            [
                "status.failedIndexes: Invalid value: \"2-3\": failedIndexes and completedIndexes overlap at index: 2"
            ]
        );
        assert_eq!(
            update(&indexed, &|s| s.completed_indexes = "0-5".to_owned()),
            [
                "status.completedIndexes: Invalid value: \"0-5\": error parsing completedIndexes: too large index: \"5\""
            ]
        );
        // Uncounted pods must be unique and non-empty.
        assert_eq!(
            update(&old, &|s| {
                s.uncounted_terminated_pods = Some(Box::new(UncountedTerminatedPods {
                    succeeded: vec!["a".to_owned(), String::new()],
                    failed: vec!["a".to_owned()],
                }));
            }),
            [
                "status.uncountedTerminatedPods.succeeded[1]: Invalid value: \"\": must not be empty",
                "status.uncountedTerminatedPods.failed[0]: Duplicate value: \"a\"",
            ]
        );
    }

    /// `TestValidateCronJob` / `TestValidateCronJobScheduleTZ` /
    /// `TestValidateCronJobSpec` rows.
    #[test]
    fn validate_cron_job_rules() {
        assert_eq!(
            msgs(&validate_cron_job(&valid_cron_job())),
            Vec::<String>::new()
        );
        let case = |f: &dyn Fn(&mut CronJob), want: &[&str]| {
            let mut cj = valid_cron_job();
            f(&mut cj);
            assert_eq!(msgs(&validate_cron_job(&cj)), want);
        };
        for ok in ["@every 1m", "@hourly", "0 0 31 2 *", "*/5 1-3 * jan mon"] {
            case(&|c| c.spec.schedule = ok.to_owned(), &[]);
        }
        case(
            &|c| c.spec.schedule = String::new(),
            &["spec.schedule: Required value"],
        );
        case(
            &|c| c.spec.schedule = "error".to_owned(),
            &[
                "spec.schedule: Invalid value: \"error\": expected exactly 5 fields, found 1: [error]",
            ],
        );
        case(
            &|c| c.spec.schedule = "TZ=UTC 0 * * * *".to_owned(),
            &[
                "spec.schedule: Invalid value: \"TZ=UTC 0 * * * *\": cannot use TZ or CRON_TZ in schedule, use timeZone field instead",
            ],
        );
        case(
            &|c| c.spec.schedule = "CRON_TZ=UTC 0 * * * *".to_owned(),
            &[
                "spec.schedule: Invalid value: \"CRON_TZ=UTC 0 * * * *\": cannot use TZ or CRON_TZ in schedule, use timeZone field instead",
            ],
        );
        case(
            &|c| c.spec.starting_deadline_seconds = Some(-1),
            &[
                "spec.startingDeadlineSeconds: Invalid value: -1: must be greater than or equal to 0",
            ],
        );
        case(
            &|c| c.spec.concurrency_policy = String::new(),
            &["spec.concurrencyPolicy: Required value"],
        );
        case(
            &|c| c.spec.concurrency_policy = "Bogus".to_owned(),
            &[
                "spec.concurrencyPolicy: Unsupported value: \"Bogus\": supported values: \"Allow\", \"Forbid\", \"Replace\"",
            ],
        );
        case(
            &|c| c.spec.successful_jobs_history_limit = Some(-1),
            &[
                "spec.successfulJobsHistoryLimit: Invalid value: -1: must be greater than or equal to 0",
            ],
        );
        case(
            &|c| c.spec.failed_jobs_history_limit = Some(-1),
            &["spec.failedJobsHistoryLimit: Invalid value: -1: must be greater than or equal to 0"],
        );
        case(
            &|c| c.spec.job_template.spec.manual_selector = Some(true),
            &[
                "spec.jobTemplate.spec.manualSelector: Unsupported value: true: supported values: \"nil\", \"false\"",
            ],
        );
        case(
            &|c| c.spec.job_template.spec.selector = Some(Box::default()),
            &[
                "spec.jobTemplate.spec.selector: Invalid value: {}: `selector` will be auto-generated",
            ],
        );
        case(
            &|c| c.spec.job_template.spec.template.spec.restart_policy = "Always".to_owned(),
            &[
                "spec.jobTemplate.spec.template.spec.restartPolicy: Required value: valid values: \"OnFailure\", \"Never\"",
            ],
        );
        case(
            &|c| c.spec.job_template.spec.ttl_seconds_after_finished = Some(-1),
            &[
                "spec.jobTemplate.spec.ttlSecondsAfterFinished: Invalid value: -1: must be greater than or equal to 0",
            ],
        );
        case(
            &|c| c.metadata.name = "a".repeat(53),
            &[&format!(
                "metadata.name: Invalid value: \"{}\": must be no more than 52 characters",
                "a".repeat(53)
            )],
        );
        // Time zones.
        case(&|c| c.spec.time_zone = Some("UTC".to_owned()), &[]);
        case(
            &|c| c.spec.time_zone = Some(String::new()),
            &["spec.timeZone: Invalid value: \"\": timeZone must be nil or non-empty string"],
        );
        case(
            &|c| c.spec.time_zone = Some("Local".to_owned()),
            &[
                "spec.timeZone: Invalid value: \"Local\": timeZone must be an explicit time zone as defined in https://www.iana.org/time-zones",
            ],
        );
        case(
            &|c| c.spec.time_zone = Some("broken".to_owned()),
            &["spec.timeZone: Invalid value: \"broken\": unknown time zone broken"],
        );
        case(
            &|c| c.spec.time_zone = Some("../etc/passwd".to_owned()),
            &["spec.timeZone: Invalid value: \"../etc/passwd\": unknown time zone ../etc/passwd"],
        );
        case(
            &|c| c.spec.time_zone = Some(" Continent/Zone".to_owned()),
            &[
                "spec.timeZone: Invalid value: \" Continent/Zone\": unknown time zone  Continent/Zone",
            ],
        );
        case(
            &|c| c.spec.time_zone = Some("Continent/InvalidZone ".to_owned()),
            &[
                "spec.timeZone: Invalid value: \"Continent/InvalidZone \": unknown time zone Continent/InvalidZone ",
            ],
        );
    }

    /// `TestValidateCronJob` update rows: the 52-character limit and an
    /// unchanged (now invalid) time zone are grandfathered; `TZ=` in the
    /// schedule is tolerated only when the old schedule had it.
    #[test]
    fn validate_cron_job_update_rules() {
        let mut old = valid_cron_job();
        old.metadata.name = "a".repeat(60);
        old.spec.time_zone = Some("broken".to_owned());
        let mut new = old.clone();
        new.spec.suspend = Some(true);
        assert_eq!(
            msgs(&validate_cron_job_update(&new, &old)),
            Vec::<String>::new()
        );
        new.spec.time_zone = Some("alsobroken".to_owned());
        assert_eq!(
            msgs(&validate_cron_job_update(&new, &old)),
            ["spec.timeZone: Invalid value: \"alsobroken\": unknown time zone alsobroken"]
        );

        let mut old = valid_cron_job();
        old.spec.schedule = "TZ=UTC 0 * * * *".to_owned();
        let mut new = old.clone();
        new.spec.schedule = "TZ=UTC 5 * * * *".to_owned();
        assert_eq!(
            msgs(&validate_cron_job_update(&new, &old)),
            Vec::<String>::new()
        );
        new.spec.time_zone = Some("UTC".to_owned());
        assert_eq!(
            msgs(&validate_cron_job_update(&new, &old)),
            [
                "spec.schedule: Invalid value: \"TZ=UTC 5 * * * *\": cannot use both timeZone field and TZ or CRON_TZ in schedule"
            ]
        );
        let old = valid_cron_job();
        let mut new = old.clone();
        new.spec.schedule = "TZ=UTC 5 * * * *".to_owned();
        assert_eq!(
            msgs(&validate_cron_job_update(&new, &old)),
            [
                "spec.schedule: Invalid value: \"TZ=UTC 5 * * * *\": cannot use TZ or CRON_TZ in schedule, use timeZone field instead"
            ]
        );
    }
}
