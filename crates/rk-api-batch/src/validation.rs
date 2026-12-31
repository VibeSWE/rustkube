//! `batch/v1` Job and CronJob validation: ports of
//! `k8s.io/kubernetes/pkg/apis/batch/validation` and of the option /
//! selector-generation logic of `pkg/registry/batch/job/strategy.go`
//! (Kubernetes v1.38.0). CronJob create / update validation uses the
//! `pkg/registry/batch/cronjob` strategy options.
//!
//! Like `rk_api_core::validation`, every function expects a **defaulted**
//! object and returns upstream-exact paths, types and messages. Feature gates
//! are fixed at their v1.38 defaults: `JobManagedBy` (GA),
//! `MutablePodResourcesForSuspendedJobs` and
//! `MutableSchedulingDirectivesForSuspendedJobs` (beta, on) and
//! `WorkloadWithJob` (alpha, off: [`drop_disabled_fields`] keeps
//! `spec.scheduling` only on update of an object that already has it).
//!
//! Complex immutable values (`spec.template`, `spec.podFailurePolicy`) are
//! reported without the `json.Marshal`ed bad value upstream prints.

#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )
)]

use std::collections::{BTreeMap, BTreeSet};

use rk_api_core::core_v1::{Affinity, PodSpec, PodTemplateSpec};
use rk_api_core::validation::{PodValidationOptions, validate_pod_template_spec_with_options};
use rk_api_meta::Time;
use rk_api_meta::generated::meta_v1::{LabelSelector, ObjectMeta};
use rk_api_meta::semantic::semantic_eq;

use crate::batch_v1::{
    CronJob, CronJobSpec, Job, JobCondition, JobSpec, JobTemplateSpec,
    PodFailurePolicyOnExitCodesRequirement, PodFailurePolicyOnPodConditionsPattern,
    PodFailurePolicyRule, SuccessPolicy, SuccessPolicyRule, UncountedTerminatedPods,
};
use crate::cron;
use crate::defaults::{
    COMPLETION_MODE_INDEXED, COMPLETION_MODE_NON_INDEXED, CONCURRENCY_ALLOW, CONCURRENCY_FORBID,
    CONCURRENCY_REPLACE, POD_REPLACEMENT_FAILED, POD_REPLACEMENT_TERMINATING_OR_FAILED,
};
use crate::tz::Location;

pub use rk_api_meta::validation::*;

mod scheduling;
use scheduling::{
    validate_scheduling_and_delegation_annotations, validate_scheduling_and_scheduling_group,
};

/// `batch.LegacyControllerUidLabel`.
pub const LEGACY_CONTROLLER_UID_LABEL: &str = "controller-uid";
/// `batch.LegacyJobNameLabel`.
pub const LEGACY_JOB_NAME_LABEL: &str = "job-name";
/// `batch.ControllerUidLabel`.
pub const CONTROLLER_UID_LABEL: &str = "batch.kubernetes.io/controller-uid";
/// `batch.JobNameLabel`.
pub const JOB_NAME_LABEL: &str = "batch.kubernetes.io/job-name";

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
/// `validation.go`: a CronJob name leaves room for the 11-character
/// `-<timestamp>` suffix of its Jobs (63-character Job names).
const MAX_CRON_JOB_NAME_LENGTH: usize = 52;

/// `supportedPodFailurePolicyActions`, sorted as `sets.List` returns them.
const POD_FAILURE_POLICY_ACTIONS: [&str; 4] = ["Count", "FailIndex", "FailJob", "Ignore"];
const POD_FAILURE_POLICY_OPERATORS: [&str; 2] = ["In", "NotIn"];
const CONDITION_STATUSES: [&str; 3] = ["False", "True", "Unknown"];

/// `batch.JobComplete` condition type.
pub const JOB_COMPLETE: &str = "Complete";
/// `batch.JobFailed` condition type.
pub const JOB_FAILED: &str = "Failed";
const JOB_SUSPENDED: &str = "Suspended";
const JOB_FAILURE_TARGET: &str = "FailureTarget";
const JOB_SUCCESS_CRITERIA_MET: &str = "SuccessCriteriaMet";

fn metadata_path() -> FieldPath {
    FieldPath::new("metadata")
}

/// A named Go string type (or a pointer to one): `json.Marshal` quoting.
fn named(s: &str) -> BadValue {
    BadValue::GoSyntax(json_quote(s))
}

fn len_i64(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// Go `fmt.Sprintf("%q", []string)`: `["a" "b"]`.
fn go_quoted_list(values: &[&str]) -> String {
    let q: Vec<String> = values.iter().map(|v| json_quote(v)).collect();
    format!("[{}]", q.join(" "))
}

/// `json.Marshal` of a `metav1.LabelSelector` (`omitempty` on both lists).
fn label_selector_json(s: &LabelSelector) -> String {
    let mut out = String::from("{");
    let labels = s.match_labels.as_ref().filter(|m| !m.is_empty());
    if let Some(m) = labels {
        out.push_str("\"matchLabels\":");
        out.push_str(&json_string_map(m));
    }
    if !s.match_expressions.is_empty() {
        if labels.is_some() {
            out.push(',');
        }
        out.push_str("\"matchExpressions\":[");
        for (i, r) in s.match_expressions.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"key\":");
            out.push_str(&json_quote(&r.key));
            out.push_str(",\"operator\":");
            out.push_str(&json_quote(&r.operator));
            if !r.values.is_empty() {
                out.push_str(",\"values\":");
                out.push_str(&json_string_list(&r.values));
            }
            out.push('}');
        }
        out.push(']');
    }
    out.push('}');
    out
}

fn selector_value(sel: Option<&LabelSelector>) -> BadValue {
    sel.map_or(BadValue::Null, |s| {
        BadValue::GoSyntax(label_selector_json(s))
    })
}

/// `metav1.Time.String()` (`2006-01-02 15:04:05 +0000 UTC`).
fn time_value(t: Option<&Time>) -> BadValue {
    let Some(t) = t else {
        return BadValue::Null;
    };
    let mut raw = Vec::new();
    t.write_rfc3339(&mut raw);
    let s = String::from_utf8_lossy(&raw)
        .replacen('T', " ", 1)
        .replacen('Z', " +0000 UTC", 1);
    BadValue::GoSyntax(s)
}

fn opt_i32_json(v: Option<i32>) -> String {
    v.map_or_else(|| "null".to_owned(), |v| v.to_string())
}

/// `json.Marshal` of an internal `batch.SuccessPolicy` (no json tags).
fn success_policy_value(p: &SuccessPolicy) -> BadValue {
    let rules = p.rules.as_deref().map_or_else(
        || "null".to_owned(),
        |rules| {
            let items: Vec<String> = rules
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
            format!("[{}]", items.join(","))
        },
    );
    BadValue::GoSyntax(format!("{{\"Rules\":{rules}}}"))
}

fn uid_list_json(v: &[String]) -> String {
    if v.is_empty() {
        "null".to_owned()
    } else {
        json_string_list(v)
    }
}

/// `json.Marshal` of an internal `batch.UncountedTerminatedPods`.
fn uncounted_value(u: &UncountedTerminatedPods) -> BadValue {
    BadValue::GoSyntax(format!(
        "{{\"Succeeded\":{},\"Failed\":{}}}",
        uid_list_json(&u.succeeded),
        uid_list_json(&u.failed)
    ))
}

// ---------------------------------------------------------------------------
// Strategy helpers (`pkg/registry/batch/job/strategy.go`, `pkg/api/job`).
// ---------------------------------------------------------------------------

/// `job.DropDisabledFields` with `WorkloadWithJob` and `PodFailurePolicyName`
/// off (`spec.scheduling` and `podFailurePolicy.rules[*].name` are cleared
/// unless the stored object already uses them) plus
/// `pod.DropDisabledTemplateFields` on `spec.template`.
pub fn drop_disabled_fields(spec: &mut JobSpec, old: Option<&JobSpec>) {
    if old.is_none_or(|o| o.scheduling.is_none()) {
        spec.scheduling = None;
    }
    let rule_names_in_use = old
        .and_then(|o| o.pod_failure_policy.as_deref())
        .is_some_and(|p| p.rules.iter().flatten().any(|r| r.name.is_some()));
    if !rule_names_in_use {
        for rule in spec
            .pod_failure_policy
            .as_deref_mut()
            .into_iter()
            .flat_map(|p| p.rules.iter_mut().flatten())
        {
            rule.name = None;
        }
    }
    rk_api_core::template::drop_disabled_template_fields(
        &mut spec.template,
        old.map(|o| &o.template),
    );
}

/// `generateSelectorIfNeeded`: unless `spec.manualSelector` is `true`, the
/// pod template gets the `job-name` / `controller-uid` labels (legacy and
/// `batch.kubernetes.io/`-prefixed) and the selector gets
/// `batch.kubernetes.io/controller-uid`. Runs after defaulting and after the
/// object's UID is assigned; existing labels are never overwritten (a
/// conflict is reported by [`validate_job`]).
pub fn generate_selector_if_needed(job: &mut Job) {
    if job.spec.manual_selector == Some(true) {
        return;
    }
    let labels = job
        .spec
        .template
        .metadata
        .labels
        .get_or_insert_with(BTreeMap::new);
    for key in [LEGACY_JOB_NAME_LABEL, JOB_NAME_LABEL] {
        labels
            .entry(key.to_owned())
            .or_insert_with(|| job.metadata.name.clone());
    }
    for key in [LEGACY_CONTROLLER_UID_LABEL, CONTROLLER_UID_LABEL] {
        labels
            .entry(key.to_owned())
            .or_insert_with(|| job.metadata.uid.clone());
    }
    let selector = job.spec.selector.get_or_insert_with(Box::default);
    selector
        .match_labels
        .get_or_insert_with(BTreeMap::new)
        .entry(CONTROLLER_UID_LABEL.to_owned())
        .or_insert_with(|| job.metadata.uid.clone());
}

/// `JobValidationOptions`.
#[derive(Clone, Copy, Debug)]
pub struct JobValidationOptions {
    /// Pod-template validation options.
    pub pod: PodValidationOptions,
    /// `AllowInvalidLabelValueInSelector`: legacy selector values in
    /// `spec.selector.matchExpressions` remain valid on update when the stored
    /// Job already carried them.
    pub allow_invalid_label_value_in_selector: bool,
    /// Scheduling directives of the template may change (suspended, never
    /// started Job).
    pub allow_mutable_scheduling_directives: bool,
    /// The `batch.kubernetes.io/`-prefixed labels are required too.
    pub require_prefixed_labels: bool,
    /// Container resources of the template may change (suspended Job).
    pub allow_mutable_pod_resources: bool,
    /// `WorkloadWithJob` feature gate (v1.37 alpha, off by default): when
    /// disabled, creating or modifying non-empty `spec.scheduling` is
    /// forbidden, while unrelated updates preserve unchanged stored scheduling
    /// data (`zz_generated.validations.go:515`).
    pub workload_with_job: bool,
}

/// `shouldAllowMutablePodTemplate`.
fn should_allow_mutable_pod_template(job: &Job) -> bool {
    let suspended = job.spec.suspend == Some(true);
    let not_started = job.status.start_time.is_none();
    let has_suspended_condition = is_condition_true(&job.status.conditions, JOB_SUSPENDED);
    suspended && (not_started || has_suspended_condition) && job.status.active == 0
}

/// `validationOptionsForJob`.
#[must_use]
pub fn validation_options_for_job(old: Option<&Job>) -> JobValidationOptions {
    let mut opts = JobValidationOptions {
        pod: old.map_or(PodValidationOptions::TEMPLATE, |o| {
            PodValidationOptions::for_pod_template_update(&o.spec.template)
        }),
        allow_invalid_label_value_in_selector: false,
        allow_mutable_scheduling_directives: false,
        require_prefixed_labels: true,
        allow_mutable_pod_resources: false,
        workload_with_job: false,
    };
    if let Some(old) = old {
        opts.allow_invalid_label_value_in_selector =
            label_selector_has_invalid_label_value(old.spec.selector.as_deref());
        let allow = should_allow_mutable_pod_template(old);
        opts.allow_mutable_pod_resources = allow;
        opts.allow_mutable_scheduling_directives = allow;
        let labels = old.spec.template.metadata.labels.as_ref();
        opts.require_prefixed_labels = labels.is_some_and(|l| {
            l.contains_key(JOB_NAME_LABEL) && l.contains_key(CONTROLLER_UID_LABEL)
        });
    }
    opts
}

// ---------------------------------------------------------------------------
// Create / update.
// ---------------------------------------------------------------------------

/// `ValidateHasLabel`.
fn validate_has_label(meta: &ObjectMeta, path: &FieldPath, key: &str, expected: &str) -> ErrorList {
    let p = path.child("labels").key(key);
    match meta.labels.as_ref().and_then(|l| l.get(key)) {
        None => FieldError::required(&p, format!("must be '{expected}'")).into(),
        Some(actual) if actual != expected => FieldError::invalid(
            &p,
            BadValue::string_map(meta.labels.as_ref()),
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
    if job.metadata.uid.is_empty() {
        errs.push(FieldError::required(&metadata_path().child("uid"), ""));
    }
    let tp = FieldPath::new("spec").child("template").child("metadata");
    let tm = &job.spec.template.metadata;
    let (uid, name) = (job.metadata.uid.as_str(), job.metadata.name.as_str());
    errs.append(validate_has_label(
        tm,
        &tp,
        LEGACY_CONTROLLER_UID_LABEL,
        uid,
    ));
    errs.append(validate_has_label(tm, &tp, LEGACY_JOB_NAME_LABEL, name));
    let mut expected = BTreeMap::new();
    if validate_batch_labels {
        errs.append(validate_has_label(tm, &tp, CONTROLLER_UID_LABEL, uid));
        errs.append(validate_has_label(tm, &tp, JOB_NAME_LABEL, name));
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
    let spec = &job.spec;
    if spec.completion_mode.as_deref() == Some(COMPLETION_MODE_INDEXED) {
        if let Some(c) = spec.completions.filter(|c| *c > 0) {
            let host = format!("{}-{}", job.metadata.name, c - 1);
            if !is_dns1123_label(&host).is_empty() {
                return FieldError::invalid(
                    &metadata_path().child("name"),
                    &job.metadata.name,
                    format!("will not able to create pod with invalid DNS label: {host}"),
                )
                .into();
            }
        }
    }
    ErrorList::new()
}

/// `ValidateJobCreate` with the create options of the registry strategy.
#[must_use]
pub fn validate_job(job: &Job) -> ErrorList {
    let opts = validation_options_for_job(None);
    let mut errs =
        validate_object_meta(&job.metadata, true, name_is_dns_subdomain, &metadata_path());
    errs.append(validate_generated_selector(
        job,
        opts.require_prefixed_labels,
    ));
    errs.append(validate_job_spec(
        &job.spec,
        None,
        &FieldPath::new("spec"),
        opts,
    ));
    errs.append(validate_scheduling_and_delegation_annotations(
        (&job.metadata, &job.spec),
        None,
        &FieldPath::new("spec").child("scheduling"),
    ));
    if !opts.workload_with_job && job.spec.scheduling.is_some() {
        errs.push(FieldError::forbidden(
            &FieldPath::new("spec").child("scheduling"),
            "forbidden when WorkloadWithJob feature gate is disabled",
        ));
    }
    errs.append(validate_delegation_annotations(
        &job.metadata,
        None,
        &metadata_path().child("annotations"),
    ));
    errs.append(validate_name_allows_completions(job));
    errs
}

/// `validateDelegationAnnotationsUpdate` of a Job.
fn delegation_immutable(new: &ObjectMeta, old: &ObjectMeta) -> ErrorList {
    validate_delegation_annotations_update(
        new,
        old,
        &IMMUTABLE_JOB_ANNOTATIONS,
        &metadata_path().child("annotations"),
    )
}

/// `ValidateJobUpdate` with the update options of the registry strategy.
#[must_use]
pub fn validate_job_update(new: &Job, old: &Job) -> ErrorList {
    let opts = validation_options_for_job(Some(old));
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &metadata_path());
    errs.append(validate_job_spec_update(
        &new.spec,
        &old.spec,
        &FieldPath::new("spec"),
        opts,
    ));
    errs.append(validate_scheduling_and_delegation_annotations(
        (&new.metadata, &new.spec),
        Some((&old.metadata, &old.spec)),
        &FieldPath::new("spec").child("scheduling"),
    ));
    errs.append(delegation_immutable(&new.metadata, &old.metadata));
    errs.append(validate_name_allows_completions(new));
    errs
}

/// `LabelSelectorAsSelector(sel).Matches(labels)` failing (`nil` selects
/// nothing, an unparsable selector skips the check).
fn selector_mismatch(sel: Option<&LabelSelector>, labels: &BTreeMap<String, String>) -> bool {
    match sel {
        None => true,
        Some(s) if s.is_empty() => false,
        Some(s) => matches!(s.matches(labels), Ok(false)),
    }
}

/// `ValidateJobSpec` (`old` is `None` on create).
fn validate_job_spec(
    spec: &JobSpec,
    old: Option<&JobSpec>,
    path: &FieldPath,
    opts: JobValidationOptions,
) -> ErrorList {
    let mut errs = validate_job_spec_inner(spec, old, path, opts.pod);
    let sel = spec.selector.as_deref();
    if sel.is_none() {
        errs.push(FieldError::required(&path.child("selector"), ""));
    } else {
        errs.append(validate_label_selector_with_options(
            sel,
            LabelSelectorValidationOptions {
                allow_invalid_label_value_in_selector: opts.allow_invalid_label_value_in_selector,
            },
            &path.child("selector"),
        ));
    }
    let empty = BTreeMap::new();
    let labels = spec.template.metadata.labels.as_ref();
    if selector_mismatch(sel, labels.unwrap_or(&empty)) {
        errs.push(FieldError::invalid(
            &path.child("template").child("metadata").child("labels"),
            BadValue::string_map(labels),
            "`selector` does not match template `labels`",
        ));
    }
    errs
}

/// `validateJobSpec` (shared by Jobs and CronJob templates).
// One upstream function, kept in upstream order so the two stay comparable.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn validate_job_spec_inner(
    spec: &JobSpec,
    old: Option<&JobSpec>,
    path: &FieldPath,
    opts: PodValidationOptions,
) -> ErrorList {
    let mut errs = ErrorList::new();
    for (name, value) in [
        ("parallelism", spec.parallelism.map(i64::from)),
        ("completions", spec.completions.map(i64::from)),
        ("activeDeadlineSeconds", spec.active_deadline_seconds),
        ("backoffLimit", spec.backoff_limit.map(i64::from)),
        (
            "ttlSecondsAfterFinished",
            spec.ttl_seconds_after_finished.map(i64::from),
        ),
        (
            "backoffLimitPerIndex",
            spec.backoff_limit_per_index.map(i64::from),
        ),
    ] {
        if let Some(v) = value {
            errs.append(validate_nonnegative_field(v, &path.child(name)));
        }
    }
    let mfi_path = path.child("maxFailedIndexes");
    if let Some(mfi) = spec.max_failed_indexes {
        errs.append(validate_nonnegative_field(i64::from(mfi), &mfi_path));
        if spec.backoff_limit_per_index.is_none() {
            errs.push(FieldError::required(
                &path.child("backoffLimitPerIndex"),
                "must be set when maxFailedIndexes is set",
            ));
        }
    }
    if let Some(m) = spec.managed_by.as_deref() {
        let p = path.child("managedBy");
        errs.append(is_domain_prefixed_path(&p, m));
        if m.len() > MAX_MANAGED_BY_LENGTH {
            errs.push(FieldError::too_long(&p, len_i64(MAX_MANAGED_BY_LENGTH)));
        }
    }
    let mode = spec.completion_mode.as_deref();
    let indexed = mode == Some(COMPLETION_MODE_INDEXED);
    if let Some(m) = mode {
        if m != COMPLETION_MODE_NON_INDEXED && !indexed {
            errs.push(FieldError::not_supported(
                &path.child("completionMode"),
                m,
                &[COMPLETION_MODE_NON_INDEXED, COMPLETION_MODE_INDEXED],
            ));
        }
    }
    if indexed {
        let par_path = path.child("parallelism");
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
                &par_path,
                p,
                format!(
                    "must be less than or equal to {MAX_PARALLELISM_FOR_INDEXED_JOB} when completion mode is {COMPLETION_MODE_INDEXED}"
                ),
            ));
        }
        if let (Some(c), Some(mfi)) = (spec.completions, spec.max_failed_indexes) {
            if mfi > c {
                errs.push(FieldError::invalid(
                    &mfi_path,
                    mfi,
                    "must be less than or equal to completions",
                ));
            }
        }
        if let Some(mfi) = spec
            .max_failed_indexes
            .filter(|m| *m > MAX_FAILED_INDEXES_FOR_INDEXED_JOB)
        {
            errs.push(FieldError::invalid(
                &mfi_path,
                mfi,
                format!("must be less than or equal to {MAX_FAILED_INDEXES_FOR_INDEXED_JOB}"),
            ));
        }
        if spec.completions.is_some_and(|c| c > COMPLETIONS_SOFT_LIMIT)
            && spec.backoff_limit_per_index.is_some()
        {
            if spec.max_failed_indexes.is_none() {
                errs.push(FieldError::required(
                    &mfi_path,
                    format!("must be specified when completions is above {COMPLETIONS_SOFT_LIMIT}"),
                ));
            }
            if let Some(p) = spec
                .parallelism
                .filter(|p| *p > PARALLELISM_LIMIT_FOR_HIGH_COMPLETIONS)
            {
                errs.push(FieldError::invalid(
                    &par_path,
                    p,
                    format!(
                        "must be less than or equal to {PARALLELISM_LIMIT_FOR_HIGH_COMPLETIONS} when completions are above {COMPLETIONS_SOFT_LIMIT} and used with backoff limit per index"
                    ),
                ));
            }
            if let Some(mfi) = spec
                .max_failed_indexes
                .filter(|m| *m > MAX_FAILED_INDEXES_LIMIT_FOR_HIGH_COMPLETIONS)
            {
                errs.push(FieldError::invalid(
                    &mfi_path,
                    mfi,
                    format!(
                        "must be less than or equal to {MAX_FAILED_INDEXES_LIMIT_FOR_HIGH_COMPLETIONS} when completions are above {COMPLETIONS_SOFT_LIMIT} and used with backoff limit per index"
                    ),
                ));
            }
        }
    } else if mode.is_none() || mode == Some(COMPLETION_MODE_NON_INDEXED) {
        if let Some(v) = spec.backoff_limit_per_index {
            errs.push(FieldError::invalid(
                &path.child("backoffLimitPerIndex"),
                v,
                "requires indexed completion mode",
            ));
        }
        if let Some(v) = spec.max_failed_indexes {
            errs.push(FieldError::invalid(
                &mfi_path,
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
    if let Some(sp) = spec.success_policy.as_deref() {
        let p = path.child("successPolicy");
        if indexed {
            errs.append(validate_success_policy(spec, sp, &p));
        } else {
            errs.push(FieldError::invalid(
                &p,
                success_policy_value(sp),
                "requires indexed completion mode",
            ));
        }
    }
    errs.append(validate_pod_replacement_policy(
        spec,
        &path.child("podReplacementPolicy"),
    ));
    let sp = path.child("scheduling");
    errs.append(validate_gang_min_count(spec, &sp));
    errs.append(validate_scheduling_and_scheduling_group(spec, old, &sp));
    errs.append(validate_job_scheduling(spec, old, &sp));
    let tp = path.child("template");
    errs.append(validate_pod_template_spec_with_options(
        &spec.template,
        opts,
        &tp,
    ));
    let rp_path = tp.child("spec").child("restartPolicy");
    let rp = spec.template.spec.restart_policy.as_str();
    if rp == "Always" || rp.is_empty() {
        errs.push(FieldError::required(
            &rp_path,
            "valid values: \"OnFailure\", \"Never\"",
        ));
    } else if rp != "OnFailure" && rp != "Never" {
        errs.push(FieldError::not_supported(
            &rp_path,
            rp,
            &["OnFailure", "Never"],
        ));
    } else if spec.pod_failure_policy.is_some() && rp != "Never" {
        errs.push(FieldError::invalid(
            &rp_path,
            rp,
            "only \"Never\" is supported when podFailurePolicy is specified",
        ));
    }
    errs
}

/// `validatePodFailurePolicy`.
fn validate_pod_failure_policy(spec: &JobSpec, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let Some(policy) = spec.pod_failure_policy.as_deref() else {
        return errs;
    };
    let rules = policy.rules.as_deref().unwrap_or_default();
    let rules_path = path.child("rules");
    if rules.len() > MAX_POD_FAILURE_POLICY_RULES {
        errs.push(FieldError::too_many(
            &rules_path,
            len_i64(rules.len()),
            len_i64(MAX_POD_FAILURE_POLICY_RULES),
        ));
    }
    let pod = &spec.template.spec;
    let names: BTreeSet<&str> = pod
        .containers
        .iter()
        .flatten()
        .chain(&pod.init_containers)
        .map(|c| c.name.as_str())
        .collect();
    let mut rule_names = BTreeSet::new();
    for (i, rule) in rules.iter().enumerate() {
        let rule_path = rules_path.index(i);
        errs.append(validate_pod_failure_policy_rule(
            spec, rule, &rule_path, &names,
        ));
        if let Some(name) = rule.name.as_deref() {
            if !rule_names.insert(name) {
                errs.push(FieldError::duplicate(&rule_path.child("name"), name));
            }
        }
    }
    errs
}

/// `validatePodReplacementPolicy`.
fn validate_pod_replacement_policy(spec: &JobSpec, path: &FieldPath) -> ErrorList {
    let Some(p) = spec.pod_replacement_policy.as_deref() else {
        return ErrorList::new();
    };
    if spec.pod_failure_policy.is_some() {
        if p != POD_REPLACEMENT_FAILED {
            return FieldError::not_supported(path, p, &[POD_REPLACEMENT_FAILED]).into();
        }
    } else if p != POD_REPLACEMENT_FAILED && p != POD_REPLACEMENT_TERMINATING_OR_FAILED {
        return FieldError::not_supported(
            path,
            p,
            &[
                POD_REPLACEMENT_FAILED,
                POD_REPLACEMENT_TERMINATING_OR_FAILED,
            ],
        )
        .into();
    }
    ErrorList::new()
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
                action,
                "requires the backoffLimitPerIndex to be set",
            ));
        }
    } else if !POD_FAILURE_POLICY_ACTIONS.contains(&action) {
        errs.push(FieldError::not_supported(
            &action_path,
            action,
            &POD_FAILURE_POLICY_ACTIONS,
        ));
    }
    if let Some(codes) = rule.on_exit_codes.as_deref() {
        errs.append(validate_on_exit_codes(
            codes,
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
        let status = pattern.status.as_str();
        if status.is_empty() {
            errs.push(FieldError::required(
                &status_path,
                format!("valid values: {}", go_quoted_list(&CONDITION_STATUSES)),
            ));
        } else if !CONDITION_STATUSES.contains(&status) {
            errs.push(FieldError::not_supported(
                &status_path,
                status,
                &CONDITION_STATUSES,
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
    let op_path = path.child("operator");
    let op = req.operator.as_str();
    if op.is_empty() {
        errs.push(FieldError::required(
            &op_path,
            format!(
                "valid values: {}",
                go_quoted_list(&POD_FAILURE_POLICY_OPERATORS)
            ),
        ));
    } else if !POD_FAILURE_POLICY_OPERATORS.contains(&op) {
        errs.push(FieldError::not_supported(
            &op_path,
            op,
            &POD_FAILURE_POLICY_OPERATORS,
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
    let values = req.values.as_deref().unwrap_or_default();
    let values_path = path.child("values");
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
    for (j, &code) in values.iter().enumerate() {
        let vp = values_path.index(j);
        if op == "In" && code == 0 {
            errs.push(FieldError::invalid(
                &vp,
                code,
                "must not be 0 for the In operator",
            ));
        }
        if !seen.insert(code) {
            errs.push(FieldError::duplicate(&vp, code));
        }
        if prev.is_some_and(|p| p > code) {
            ordered = false;
        }
        prev = Some(code);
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
    let rules = policy.rules.as_deref().unwrap_or_default();
    let rules_path = path.child("rules");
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
    // Upstream dereferences `spec.completions` here; an Indexed Job without
    // it was already rejected (`spec.completions: Required`).
    let Some(completions) = spec.completions else {
        return errs;
    };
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
    let mut total_indexes = 0_i64;
    if let Some(indexes) = rule.succeeded_indexes.as_deref() {
        let p = path.child("succeededIndexes");
        if indexes.len() > MAX_JOB_SUCCESS_POLICY_SUCCEEDED_INDEXES_LIMIT {
            errs.push(FieldError::too_long(
                &p,
                len_i64(MAX_JOB_SUCCESS_POLICY_SUCCEEDED_INDEXES_LIMIT),
            ));
        }
        match validate_indexes_format(indexes, completions) {
            Ok(total) => total_indexes = total,
            Err(e) => errs.push(FieldError::invalid(
                &p,
                indexes,
                format!("error parsing succeededIndexes: {e}"),
            )),
        }
    }
    if let Some(count) = rule.succeeded_count {
        let p = path.child("succeededCount");
        errs.append(validate_nonnegative_field(i64::from(count), &p));
        if count > completions {
            errs.push(FieldError::invalid(
                &p,
                count,
                format!(
                    "must be less than or equal to {completions} (the number of specified completions)"
                ),
            ));
        }
        if rule.succeeded_indexes.is_some() && i64::from(count) > total_indexes {
            errs.push(FieldError::invalid(
                &p,
                count,
                format!(
                    "must be less than or equal to {total_indexes} (the number of indexes in the specified succeededIndexes field)"
                ),
            ));
        }
    }
    errs
}

/// `validateGangMinCount`: rejects an explicit `gang.minCount` exceeding
/// `spec.parallelism` (default 1 when unset). No-op when `spec.scheduling` is
/// unset.
fn validate_gang_min_count(spec: &JobSpec, path: &FieldPath) -> ErrorList {
    let Some(min_count) = spec
        .scheduling
        .as_deref()
        .and_then(|s| s.scheduling_policy.as_deref())
        .and_then(|p| p.gang.as_deref())
        .and_then(|g| g.min_count)
    else {
        return ErrorList::new();
    };
    let parallelism = spec.parallelism.unwrap_or(1);
    if min_count > parallelism {
        FieldError::invalid(
            &path
                .child("schedulingPolicy")
                .child("gang")
                .child("minCount"),
            min_count,
            format!("must not be greater than parallelism ({parallelism})"),
        )
        .into()
    } else {
        ErrorList::new()
    }
}

/// `validateJobScheduling` (workloadbuilder cross-field check): a `Basic`
/// scheduling policy cannot be combined with `All` disruption mode. An unset
/// or empty policy resolves to `Basic`; an unchanged spec is not rechecked.
fn validate_job_scheduling(spec: &JobSpec, old: Option<&JobSpec>, path: &FieldPath) -> ErrorList {
    let Some(sched) = spec.scheduling.as_deref() else {
        return ErrorList::new();
    };
    let is_basic = sched
        .scheduling_policy
        .as_deref()
        .is_none_or(|p| p.basic.is_some() || p.gang.is_none());
    let is_all = sched
        .disruption_mode
        .as_deref()
        .is_some_and(|d| d.all.is_some());
    // Only compare the entire spec when a stored violation may be grandfathered.
    if is_basic && is_all && !old.is_some_and(|o| semantic_eq(spec, o)) {
        FieldError::invalid(
            &path.child("disruptionMode"),
            "",
            "the disruptionMode `all` is not supported with the Basic scheduling policy",
        )
        .into()
    } else {
        ErrorList::new()
    }
}

/// `validateJobSchedulingUpdate` + upstream v1.37.3 declarative validation for
/// `batchv1.JobSpec.Scheduling` (`zz_generated.validations.go:515`):
///
/// * Unchanged stored scheduling data (`semantic_eq(&spec.scheduling, &old.scheduling)`)
///   is preserved without revalidating the `WorkloadWithJob` gate (so unrelated
///   updates continue to work when the gate is disabled).
/// * `NoUnset` is enforced unconditionally (independent of `WorkloadWithJob`):
///   clearing stored `spec.scheduling` is always rejected (`zz_generated.validations.go:533`).
/// * When `WorkloadWithJob` is disabled, any update that changes
///   `spec.scheduling` to a non-empty value is forbidden (matching
///   `validate.IfOption(..., "WorkloadWithJob", false, validate.ForbiddenPointer)`).
/// * When `WorkloadWithJob` is enabled, `spec.scheduling` cannot be set after
///   creation (`NoSet`), and the basic/gang policy variant is frozen after
///   creation (only `schedulingPolicy.gang.minCount` may change).
fn validate_job_scheduling_update(
    spec: &JobSpec,
    old: &JobSpec,
    path: &FieldPath,
    opts: JobValidationOptions,
) -> ErrorList {
    if semantic_eq(&spec.scheduling, &old.scheduling) {
        return ErrorList::new();
    }
    let mut errs = ErrorList::new();
    if old.scheduling.is_some() && spec.scheduling.is_none() {
        errs.push(FieldError::invalid(
            path,
            BadValue::Omitted,
            "field is immutable",
        ));
    } else if !opts.workload_with_job {
        if spec.scheduling.is_some() {
            errs.push(FieldError::forbidden(
                path,
                "may not be modified when WorkloadWithJob feature gate is disabled",
            ));
        }
    } else if old.scheduling.is_none() && spec.scheduling.is_some() {
        errs.push(FieldError::invalid(
            path,
            BadValue::Omitted,
            "field is immutable",
        ));
    }
    if let (Some(new_p), Some(old_p)) = (
        spec.scheduling
            .as_deref()
            .and_then(|s| s.scheduling_policy.as_deref()),
        old.scheduling
            .as_deref()
            .and_then(|s| s.scheduling_policy.as_deref()),
    ) {
        if old_p.basic.is_some() != new_p.basic.is_some() {
            errs.push(FieldError::invalid(
                &path.child("schedulingPolicy"),
                BadValue::Null,
                "the basic/gang policy variant is immutable after creation; only schedulingPolicy.gang.minCount may be updated",
            ));
        }
    }
    errs
}

/// `ValidateJobSpecUpdate`.
fn validate_job_spec_update(
    spec: &JobSpec,
    old: &JobSpec,
    path: &FieldPath,
    opts: JobValidationOptions,
) -> ErrorList {
    let mut errs = validate_job_spec(spec, Some(old), path, opts);
    errs.append(validate_completions(spec, old, &path.child("completions")));
    errs.append(validate_immutable_field_semantic(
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
        || BadValue::opt_str(spec.completion_mode.as_deref()),
    ));
    errs.append(validate_immutable_field_semantic(
        &spec.pod_failure_policy,
        &old.pod_failure_policy,
        &path.child("podFailurePolicy"),
        || BadValue::Omitted,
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
        || BadValue::opt_str(spec.managed_by.as_deref()),
    ));
    errs.append(validate_immutable_field_semantic(
        &spec.success_policy,
        &old.success_policy,
        &path.child("successPolicy"),
        || {
            spec.success_policy
                .as_deref()
                .map_or(BadValue::Null, success_policy_value)
        },
    ));
    errs.append(validate_job_scheduling_update(
        spec,
        old,
        &path.child("scheduling"),
        opts,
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
        let new_node_affinity = template
            .spec
            .affinity
            .as_deref()
            .map(|a| a.node_affinity.clone());
        match (new_node_affinity, old_template.spec.affinity.as_deref_mut()) {
            (None, Some(o)) => {
                o.node_affinity = None;
                if *o == Affinity::default() {
                    old_template.spec.affinity = None;
                }
            }
            (Some(na), None) => {
                old_template.spec.affinity = Some(Box::new(Affinity {
                    node_affinity: na,
                    ..Affinity::default()
                }));
            }
            (Some(na), Some(o)) => o.node_affinity = na,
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
    if suspended && opts.allow_mutable_pod_resources {
        validate_pod_resource_updates_only(
            &template.spec,
            old_template.spec,
            &path.child("template").child("spec"),
        )
    } else {
        template_immutable(template, &old_template, &path.child("template"))
    }
}

fn template_immutable(new: &PodTemplateSpec, old: &PodTemplateSpec, path: &FieldPath) -> ErrorList {
    validate_immutable_field_semantic(new, old, path, || BadValue::Omitted)
}

/// `validatePodResourceUpdatesOnly`.
fn validate_pod_resource_updates_only(
    new: &PodSpec,
    mut old: PodSpec,
    path: &FieldPath,
) -> ErrorList {
    let new_containers = new.containers.as_deref().unwrap_or_default();
    if let Some(old_containers) = old.containers.as_mut() {
        if old_containers.len() == new_containers.len() {
            for (o, n) in old_containers.iter_mut().zip(new_containers) {
                if o.name == n.name {
                    o.resources.clone_from(&n.resources);
                }
            }
        }
    }
    if old.init_containers.len() == new.init_containers.len() {
        for (o, n) in old.init_containers.iter_mut().zip(&new.init_containers) {
            if o.name == n.name {
                o.resources.clone_from(&n.resources);
            }
        }
    }
    validate_immutable_field_semantic(new, &old, path, || BadValue::Omitted)
}

/// `validateCompletions`: immutable for non-indexed Jobs; an Indexed Job may
/// change it only together with `parallelism`.
fn validate_completions(spec: &JobSpec, old: &JobSpec, path: &FieldPath) -> ErrorList {
    let value = || BadValue::opt_int(spec.completions.map(i64::from));
    if spec.completion_mode.as_deref() != Some(COMPLETION_MODE_INDEXED) {
        return validate_immutable_field(&spec.completions, &old.completions, path, value);
    }
    if spec.completions == old.completions || spec.completions.is_none() {
        return ErrorList::new();
    }
    if spec.completions != spec.parallelism {
        return FieldError::invalid(
            path,
            value(),
            "can only be modified in tandem with spec.parallelism",
        )
        .into();
    }
    ErrorList::new()
}

// ---------------------------------------------------------------------------
// Status.
// ---------------------------------------------------------------------------

/// `IsConditionTrue`.
#[must_use]
pub fn is_condition_true(list: &[JobCondition], type_: &str) -> bool {
    list.iter().any(|c| c.type_ == type_ && c.status == "True")
}

fn is_condition_false(list: &[JobCondition], type_: &str) -> bool {
    list.iter().any(|c| c.type_ == type_ && c.status == "False")
}

/// `IsJobFinished`: a `Complete` or `Failed` condition is `True`.
#[must_use]
pub fn is_job_finished(job: &Job) -> bool {
    is_job_complete(job) || is_job_failed(job)
}

/// `IsJobComplete`: the `Complete` condition is `True`.
#[must_use]
pub fn is_job_complete(job: &Job) -> bool {
    is_condition_true(&job.status.conditions, JOB_COMPLETE)
}

fn is_job_failed(job: &Job) -> bool {
    is_condition_true(&job.status.conditions, JOB_FAILED)
}

fn is_success_criteria_met(job: &Job) -> bool {
    is_condition_true(&job.status.conditions, JOB_SUCCESS_CRITERIA_MET)
}

fn is_failure_target(job: &Job) -> bool {
    is_condition_true(&job.status.conditions, JOB_FAILURE_TARGET)
}

/// `JobStatusValidationOptions`.
#[derive(Clone, Copy, Debug, Default)]
#[allow(clippy::struct_excessive_bools)]
struct StatusOptions {
    decreasing_succeeded: bool,
    invalid_completed_indexes: bool,
    invalid_failed_indexes: bool,
    failed_indexes_overlapping_completed: bool,
    completed_indexes_for_non_indexed: bool,
    failed_indexes_for_no_backoff_limit_per_index: bool,
    failed_without_failure_target: bool,
    complete_without_success_criteria_met: bool,
    finished_with_active_pods: bool,
    finished_without_start_time: bool,
    finished_with_uncounted: bool,
    start_time_update_for_unsuspended: bool,
    completion_time_before_start_time: bool,
    not_complete_with_completion_time: bool,
    complete_without_completion_time: bool,
    complete_with_failed: bool,
    complete_with_failure_target: bool,
    more_ready_than_active: bool,
    finished_with_terminating: bool,
}

/// `getStatusValidationOptions` (`JobManagedBy` is GA): a rule only applies
/// when the update touches the fields it is about, so objects written by an
/// older control plane keep taking unrelated status updates.
fn status_options(new: &Job, old: &Job) -> StatusOptions {
    let (ns, os) = (&new.status, &old.status);
    let indexed = new.spec.completion_mode.as_deref() == Some(COMPLETION_MODE_INDEXED);
    let finished = is_job_finished(old) != is_job_finished(new);
    let complete = is_job_complete(old) != is_job_complete(new);
    let failed = is_job_failed(old) != is_job_failed(new);
    let failure_target = is_failure_target(old) != is_failure_target(new);
    let success_met = is_success_criteria_met(old) != is_success_criteria_met(new);
    let completed_indexes = os.completed_indexes != ns.completed_indexes;
    let failed_indexes = os.failed_indexes != ns.failed_indexes;
    let active = os.active != ns.active;
    let start_time = os.start_time != ns.start_time;
    let completion_time = os.completion_time != ns.completion_time;
    let uncounted = os.uncounted_terminated_pods != ns.uncounted_terminated_pods;
    let ready = os.ready != ns.ready;
    let terminating = os.terminating != ns.terminating;
    let suspended_with_zero_completions =
        new.spec.suspend == Some(true) && new.spec.completions == Some(0);
    let resuming = is_condition_true(&os.conditions, JOB_SUSPENDED)
        && is_condition_false(&ns.conditions, JOB_SUSPENDED);
    StatusOptions {
        decreasing_succeeded: !indexed || new.spec.completions != new.spec.parallelism,
        invalid_completed_indexes: completed_indexes,
        invalid_failed_indexes: failed_indexes,
        completed_indexes_for_non_indexed: completed_indexes,
        failed_indexes_for_no_backoff_limit_per_index: failed_indexes,
        failed_indexes_overlapping_completed: failed_indexes || completed_indexes,
        failed_without_failure_target: failed || failed_indexes,
        complete_without_success_criteria_met: complete || success_met,
        finished_with_active_pods: finished || active,
        finished_without_start_time: (finished || start_time) && !suspended_with_zero_completions,
        finished_with_uncounted: finished || uncounted,
        start_time_update_for_unsuspended: start_time && !resuming,
        completion_time_before_start_time: start_time || completion_time,
        not_complete_with_completion_time: complete || completion_time,
        complete_without_completion_time: complete || completion_time,
        complete_with_failed: complete || failed,
        complete_with_failure_target: complete || failure_target,
        more_ready_than_active: ready || active,
        finished_with_terminating: finished || terminating,
    }
}

/// `ValidateJobUpdateStatus` with the options of `jobStatusStrategy`.
#[must_use]
pub fn validate_job_status_update(new: &Job, old: &Job) -> ErrorList {
    let opts = status_options(new, old);
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &metadata_path());
    errs.append(delegation_immutable(&new.metadata, &old.metadata));
    let path = FieldPath::new("status");
    errs.append(validate_job_status(new, &path, opts));
    let cond_path = path.child("conditions");
    for type_ in [JOB_FAILED, JOB_COMPLETE, JOB_FAILURE_TARGET] {
        if is_condition_true(&old.status.conditions, type_)
            && !is_condition_true(&new.status.conditions, type_)
        {
            errs.push(FieldError::invalid(
                &cond_path,
                BadValue::Omitted,
                format!("cannot disable the terminal {type_}=True condition"),
            ));
        }
    }
    if new.status.failed < old.status.failed {
        errs.push(FieldError::invalid(
            &path.child("failed"),
            new.status.failed,
            "cannot decrease the failed counter",
        ));
    }
    if opts.decreasing_succeeded && new.status.succeeded < old.status.succeeded {
        errs.push(FieldError::invalid(
            &path.child("succeeded"),
            new.status.succeeded,
            "cannot decrease the succeeded counter",
        ));
    }
    if new.status.completion_time.is_some()
        && old.status.completion_time.is_some()
        && new.status.completion_time != old.status.completion_time
    {
        errs.push(FieldError::invalid(
            &path.child("completionTime"),
            time_value(new.status.completion_time.as_ref()),
            "field is immutable",
        ));
    }
    if opts.start_time_update_for_unsuspended
        && old.status.start_time.is_some()
        && old.status.start_time != new.status.start_time
        && new.spec.suspend != Some(true)
    {
        errs.push(FieldError::invalid(
            &path.child("startTime"),
            time_value(new.status.start_time.as_ref()),
            "field is immutable for unsuspended job once set",
        ));
    }
    if is_success_criteria_met(old) && !is_success_criteria_met(new) {
        errs.push(FieldError::invalid(
            &cond_path,
            BadValue::Omitted,
            "cannot disable the SuccessCriteriaMet=True condition",
        ));
    }
    if is_job_complete(old) && !is_success_criteria_met(old) && is_success_criteria_met(new) {
        errs.push(FieldError::invalid(
            &cond_path,
            BadValue::Omitted,
            "cannot set SuccessCriteriaMet=True for Job already has Complete=true conditions",
        ));
    }
    errs
}

/// `validateJobStatus`.
// One upstream function, kept in upstream order so the two stay comparable.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn validate_job_status(job: &Job, path: &FieldPath, opts: StatusOptions) -> ErrorList {
    let mut errs = ErrorList::new();
    let status = &job.status;
    for (name, v) in [
        ("active", Some(status.active)),
        ("succeeded", Some(status.succeeded)),
        ("failed", Some(status.failed)),
        ("ready", status.ready),
        ("terminating", status.terminating),
    ] {
        if let Some(v) = v {
            errs.append(validate_nonnegative_field(i64::from(v), &path.child(name)));
        }
    }
    let uncounted = status.uncounted_terminated_pods.as_deref();
    if let Some(u) = uncounted {
        let up = path.child("uncountedTerminatedPods");
        let mut seen = BTreeSet::new();
        for (list, name) in [(&u.succeeded, "succeeded"), (&u.failed, "failed")] {
            for (i, uid) in list.iter().enumerate() {
                let p = up.child(name).index(i);
                if uid.is_empty() {
                    errs.push(FieldError::invalid(&p, uid, "must not be empty"));
                } else if !seen.insert(uid.as_str()) {
                    errs.push(FieldError::duplicate(&p, uid));
                }
            }
        }
    }
    let cond_path = path.child("conditions");
    let cond_err = |errs: &mut ErrorList, msg: &str| {
        errs.push(FieldError::invalid(&cond_path, BadValue::Omitted, msg));
    };
    let (complete, failed) = (is_job_complete(job), is_job_failed(job));
    let (success_met, failure_target) = (is_success_criteria_met(job), is_failure_target(job));
    if opts.complete_with_failed && complete && failed {
        cond_err(
            &mut errs,
            "cannot set Complete=True and Failed=true conditions",
        );
    }
    if opts.complete_with_failure_target && complete && failure_target {
        cond_err(
            &mut errs,
            "cannot set Complete=True and FailureTarget=true conditions",
        );
    }
    let ct_path = path.child("completionTime");
    if opts.not_complete_with_completion_time && status.completion_time.is_some() && !complete {
        errs.push(FieldError::invalid(
            &ct_path,
            time_value(status.completion_time.as_ref()),
            "cannot set completionTime when there is no Complete=True condition",
        ));
    }
    if opts.complete_without_completion_time && status.completion_time.is_none() && complete {
        errs.push(FieldError::required(
            &ct_path,
            "completionTime is required for Complete jobs",
        ));
    }
    if opts.completion_time_before_start_time {
        if let (Some(s), Some(c)) = (status.start_time, status.completion_time) {
            if c < s {
                errs.push(FieldError::invalid(
                    &ct_path,
                    time_value(Some(&c)),
                    "must be equal to or after `startTime`",
                ));
            }
        }
    }
    if opts.failed_without_failure_target && failed && !failure_target {
        cond_err(
            &mut errs,
            "cannot set Failed=True condition without the FailureTarget=true condition",
        );
    }
    if opts.complete_without_success_criteria_met && complete && !success_met {
        cond_err(
            &mut errs,
            "cannot set Complete=True condition without the SuccessCriteriaMet=true condition",
        );
    }
    let finished = complete || failed;
    if opts.finished_with_active_pods && status.active > 0 && finished {
        errs.push(FieldError::invalid(
            &path.child("active"),
            status.active,
            "active>0 is invalid for finished job",
        ));
    }
    if opts.finished_without_start_time && status.start_time.is_none() && finished {
        errs.push(FieldError::required(
            &path.child("startTime"),
            "startTime is required for finished job",
        ));
    }
    if opts.finished_with_uncounted && finished {
        if let Some(u) = uncounted.filter(|u| !u.failed.is_empty() || !u.succeeded.is_empty()) {
            errs.push(FieldError::invalid(
                &path.child("uncountedTerminatedPods"),
                uncounted_value(u),
                "must be empty for finished job",
            ));
        }
    }
    let completions = job.spec.completions;
    let ci_path = path.child("completedIndexes");
    let fi_path = path.child("failedIndexes");
    let failed_indexes = status.failed_indexes.as_deref();
    if opts.invalid_completed_indexes {
        if let Some(Err(e)) =
            completions.map(|c| validate_indexes_format(&status.completed_indexes, c))
        {
            errs.push(FieldError::invalid(
                &ci_path,
                &status.completed_indexes,
                format!("error parsing completedIndexes: {e}"),
            ));
        }
    }
    if opts.invalid_failed_indexes && job.spec.backoff_limit_per_index.is_some() {
        if let (Some(c), Some(fi)) = (completions, failed_indexes) {
            if let Err(e) = validate_indexes_format(fi, c) {
                errs.push(FieldError::invalid(
                    &fi_path,
                    fi,
                    format!("error parsing failedIndexes: {e}"),
                ));
            }
        }
    }
    let indexed = job.spec.completion_mode.as_deref() == Some(COMPLETION_MODE_INDEXED);
    if opts.completed_indexes_for_non_indexed && !status.completed_indexes.is_empty() && !indexed {
        errs.push(FieldError::invalid(
            &ci_path,
            &status.completed_indexes,
            "cannot set non-empty completedIndexes when non-indexed completion mode",
        ));
    }
    if opts.failed_indexes_for_no_backoff_limit_per_index
        && job.spec.backoff_limit_per_index.is_none()
    {
        if let Some(fi) = failed_indexes {
            errs.push(FieldError::invalid(
                &fi_path,
                fi,
                "cannot set non-null failedIndexes when backoffLimitPerIndex is null",
            ));
        }
    }
    if opts.failed_indexes_overlapping_completed {
        if let (Some(c), Some(fi)) = (completions, failed_indexes) {
            if let Some(msg) = failed_overlaps_completed(&status.completed_indexes, fi, c) {
                errs.push(FieldError::invalid(&fi_path, fi, msg));
            }
        }
    }
    if opts.finished_with_terminating && finished {
        if let Some(t) = status.terminating.filter(|t| *t > 0) {
            errs.push(FieldError::invalid(
                &path.child("terminating"),
                t,
                "terminating>0 is invalid for finished job",
            ));
        }
    }
    if opts.more_ready_than_active {
        if let Some(r) = status.ready.filter(|r| *r > status.active) {
            errs.push(FieldError::invalid(
                &path.child("ready"),
                r,
                "cannot set more ready pods than active",
            ));
        }
    }
    if success_met && failed {
        cond_err(
            &mut errs,
            "cannot set SuccessCriteriaMet=True and Failed=true conditions",
        );
    }
    if success_met && failure_target {
        cond_err(
            &mut errs,
            "cannot set SuccessCriteriaMet=True and FailureTarget=true conditions",
        );
    }
    if job.spec.success_policy.is_some() && !success_met && complete {
        cond_err(
            &mut errs,
            "cannot set Complete=True for Job with SuccessPolicy unless SuccessCriteriaMet=True",
        );
    }
    errs
}

/// `parseIndexInterval`: `x` or `x-y` with both below `completions`.
fn parse_index_interval(interval: &str, completions: i32) -> Result<(i64, i64), String> {
    let mut parts = interval.split('-');
    let (first, second) = (parts.next().unwrap_or_default(), parts.next());
    if parts.next().is_some() {
        return Err(format!(
            "the fragment {} violates the requirement that an index interval can have at most two parts separated by '-'",
            json_quote(interval)
        ));
    }
    let parse = |s: &str| -> Result<i64, String> {
        let Ok(v) = s.parse::<i64>() else {
            return Err(format!(
                "cannot convert string to integer for index: {}",
                json_quote(s)
            ));
        };
        if v >= i64::from(completions) {
            return Err(format!("too large index: {}", json_quote(s)));
        }
        Ok(v)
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

/// `validateIndexesFormat`: the number of indexes of a compressed list such
/// as `1,3-5,7`.
fn validate_indexes_format(indexes: &str, completions: i32) -> Result<i64, String> {
    if indexes.is_empty() {
        return Ok(0);
    }
    let mut last: Option<i64> = None;
    let mut total = 0_i64;
    for interval in indexes.split(',') {
        let (x, y) = parse_index_interval(interval, completions)?;
        if let Some(l) = last.filter(|l| *l >= x) {
            return Err(format!("non-increasing order, previous: {l}, current: {x}"));
        }
        total += y - x + 1;
        last = Some(y);
    }
    Ok(total)
}

/// `validateFailedIndexesNotOverlapCompleted`: the message of the first
/// overlap (unparsable intervals are skipped; they are reported separately).
fn failed_overlaps_completed(completed: &str, failed: &str, completions: i32) -> Option<String> {
    if completed.is_empty() || failed.is_empty() {
        return None;
    }
    let mut c_iter = completed
        .split(',')
        .map(|s| parse_index_interval(s, completions));
    let mut f_iter = failed
        .split(',')
        .map(|s| parse_index_interval(s, completions));
    let (mut c, mut f) = (c_iter.next(), f_iter.next());
    while let (Some(cur_c), Some(cur_f)) = (&c, &f) {
        match (cur_c, cur_f) {
            (Err(_), _) => c = c_iter.next(),
            (_, Err(_)) => f = f_iter.next(),
            (Ok((cx, cy)), Ok((fx, fy))) => {
                if cx <= fy && fx <= cy {
                    return Some(format!(
                        "failedIndexes and completedIndexes overlap at index: {}",
                        cx.max(fx)
                    ));
                }
                if cx <= fx {
                    c = c_iter.next();
                } else {
                    f = f_iter.next();
                }
            }
        }
    }
    None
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
        old.map(|o| &o.job_template),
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
    old: Option<&JobTemplateSpec>,
    path: &FieldPath,
    opts: PodValidationOptions,
) -> ErrorList {
    let sp = path.child("spec");
    let mut errs = validate_job_spec_inner(&template.spec, old.map(|o| &o.spec), &sp, opts);
    errs.append(validate_scheduling_and_delegation_annotations(
        (&template.metadata, &template.spec),
        old.map(|o| (&o.metadata, &o.spec)),
        &sp.child("scheduling"),
    ));
    errs.append(validate_delegation_annotations(
        &template.metadata,
        old.map(|o| &o.metadata),
        &path.child("metadata").child("annotations"),
    ));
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
mod v138_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::defaults::{apply_defaults_cron_job, apply_defaults_job};
    use rk_api_core::core_v1::Container;

    fn job(name: &str) -> Job {
        let mut j = Job::default();
        j.metadata.name = name.to_owned();
        j.metadata.resource_version = "1".to_owned();
        j.metadata.namespace = "default".to_owned();
        j.metadata.uid = "1a2b3c4d-0000-4000-8000-000000000001".to_owned();
        j.spec.template.spec.restart_policy = "Never".to_owned();
        j.spec.template.spec.containers = Some(vec![Container {
            name: "c".to_owned(),
            image: "busybox".to_owned(),
            ..Container::default()
        }]);
        apply_defaults_job(&mut j);
        generate_selector_if_needed(&mut j);
        j
    }

    fn bodies(errs: &ErrorList) -> Vec<String> {
        errs.iter()
            .map(|e| format!("{}: {}", e.field, e.body()))
            .collect()
    }

    #[test]
    fn valid_job_passes_and_gets_generated_selector() {
        let j = job("pi");
        assert_eq!(bodies(&validate_job(&j)), Vec::<String>::new());
        let labels = j.spec.template.metadata.labels.as_ref().unwrap();
        assert_eq!(labels.get(JOB_NAME_LABEL).map(String::as_str), Some("pi"));
        assert_eq!(
            labels.get(LEGACY_JOB_NAME_LABEL).map(String::as_str),
            Some("pi")
        );
        assert_eq!(labels.get(CONTROLLER_UID_LABEL), Some(&j.metadata.uid));
        assert_eq!(
            labels.get(LEGACY_CONTROLLER_UID_LABEL),
            Some(&j.metadata.uid)
        );
        let sel = j
            .spec
            .selector
            .as_ref()
            .unwrap()
            .match_labels
            .as_ref()
            .unwrap();
        assert_eq!(sel.len(), 1);
        assert_eq!(sel.get(CONTROLLER_UID_LABEL), Some(&j.metadata.uid));
    }

    #[test]
    fn restart_policy_always_is_rejected_with_upstream_text() {
        let mut j = job("pi");
        j.spec.template.spec.restart_policy = "Always".to_owned();
        assert_eq!(
            bodies(&validate_job(&j)),
            [
                "spec.template.spec.restartPolicy: Required value: valid values: \"OnFailure\", \"Never\""
            ]
        );
    }

    #[test]
    fn spec_rules_report_upstream_messages() {
        let mut j = job("pi");
        j.spec.parallelism = Some(-1);
        j.spec.backoff_limit_per_index = Some(1);
        j.spec.max_failed_indexes = Some(2);
        j.spec.managed_by = Some("nodomain".to_owned());
        j.spec.pod_replacement_policy = Some("Bogus".to_owned());
        assert_eq!(
            bodies(&validate_job(&j)),
            [
                "spec.parallelism: Invalid value: -1: must be greater than or equal to 0",
                "spec.managedBy: Invalid value: \"nodomain\": must be a domain-prefixed path (such as \"acme.io/foo\")",
                "spec.backoffLimitPerIndex: Invalid value: 1: requires indexed completion mode",
                "spec.maxFailedIndexes: Invalid value: 2: requires indexed completion mode",
                "spec.podReplacementPolicy: Unsupported value: \"Bogus\": supported values: \"Failed\", \"TerminatingOrFailed\"",
            ]
        );
    }

    #[test]
    fn indexed_job_rules() {
        let mut j = job("pi");
        j.spec.completion_mode = Some("Indexed".to_owned());
        j.spec.completions = None;
        assert_eq!(
            bodies(&validate_job(&j)),
            ["spec.completions: Required value: when completion mode is Indexed"]
        );
        j.spec.completions = Some(3);
        j.spec.success_policy = Some(Box::new(SuccessPolicy {
            rules: Some(vec![SuccessPolicyRule {
                succeeded_indexes: Some("0,2-5".to_owned()),
                succeeded_count: Some(4),
            }]),
        }));
        assert_eq!(
            bodies(&validate_job(&j)),
            [
                "spec.successPolicy.rules[0].succeededIndexes: Invalid value: \"0,2-5\": error parsing succeededIndexes: too large index: \"5\"",
                "spec.successPolicy.rules[0].succeededCount: Invalid value: 4: must be less than or equal to 3 (the number of specified completions)",
                "spec.successPolicy.rules[0].succeededCount: Invalid value: 4: must be less than or equal to 0 (the number of indexes in the specified succeededIndexes field)",
            ]
        );
    }

    #[test]
    fn pod_failure_policy_rules() {
        let mut j = job("pi");
        j.spec.pod_failure_policy = Some(Box::new(crate::batch_v1::PodFailurePolicy {
            rules: Some(vec![PodFailurePolicyRule {
                action: String::new(),
                on_exit_codes: Some(Box::new(PodFailurePolicyOnExitCodesRequirement {
                    container_name: Some("nope".to_owned()),
                    operator: "In".to_owned(),
                    values: Some(vec![3, 0, 3]),
                })),
                on_pod_conditions: Vec::new(),
                ..PodFailurePolicyRule::default()
            }]),
        }));
        j.spec.pod_replacement_policy = Some("Failed".to_owned());
        assert_eq!(
            bodies(&validate_job(&j)),
            [
                "spec.podFailurePolicy.rules[0].action: Required value: valid values: [\"Count\" \"FailIndex\" \"FailJob\" \"Ignore\"]",
                "spec.podFailurePolicy.rules[0].onExitCodes.containerName: Invalid value: \"nope\": must be one of the container or initContainer names in the pod template",
                "spec.podFailurePolicy.rules[0].onExitCodes.values[1]: Invalid value: 0: must not be 0 for the In operator",
                "spec.podFailurePolicy.rules[0].onExitCodes.values[2]: Duplicate value: 3",
                "spec.podFailurePolicy.rules[0].onExitCodes.values: Invalid value: [3,0,3]: must be ordered",
            ]
        );
    }

    #[test]
    fn conflicting_template_label_breaks_generated_selector() {
        let mut j = Job::default();
        j.metadata.name = "pi".to_owned();
        j.metadata.resource_version = "1".to_owned();
        j.metadata.namespace = "default".to_owned();
        j.metadata.uid = "u-1".to_owned();
        j.spec.template.spec.restart_policy = "Never".to_owned();
        j.spec.template.spec.containers = Some(vec![Container {
            name: "c".to_owned(),
            image: "busybox".to_owned(),
            ..Container::default()
        }]);
        j.spec.template.metadata.labels = Some(
            [(JOB_NAME_LABEL.to_owned(), "other".to_owned())]
                .into_iter()
                .collect(),
        );
        apply_defaults_job(&mut j);
        generate_selector_if_needed(&mut j);
        let errs = validate_job(&j);
        assert!(errs.contains(
            FieldErrorType::Invalid,
            "spec.template.metadata.labels[batch.kubernetes.io/job-name]"
        ));
    }

    #[test]
    fn update_keeps_template_and_selector_immutable() {
        let old = job("pi");
        let mut new = old.clone();
        new.spec.parallelism = Some(2);
        assert_eq!(
            bodies(&validate_job_update(&new, &old)),
            Vec::<String>::new()
        );

        let mut new = old.clone();
        new.spec.template.spec.containers.as_mut().unwrap()[0].image = "other".to_owned();
        new.spec.completions = Some(4);
        assert_eq!(
            bodies(&validate_job_update(&new, &old)),
            [
                "spec.completions: Invalid value: 4: field is immutable",
                "spec.template: Invalid value: field is immutable",
            ]
        );
    }

    #[test]
    fn suspended_job_allows_scheduling_directive_and_resource_updates() {
        let mut old = job("pi");
        old.spec.suspend = Some(true);
        let mut new = old.clone();
        new.spec.template.spec.node_selector =
            Some([("zone".to_owned(), "a".to_owned())].into_iter().collect());
        assert_eq!(
            bodies(&validate_job_update(&new, &old)),
            Vec::<String>::new()
        );
        new.spec.template.spec.containers.as_mut().unwrap()[0].image = "other".to_owned();
        assert_eq!(
            bodies(&validate_job_update(&new, &old)),
            ["spec.template.spec: Invalid value: field is immutable"]
        );
    }

    fn cond(type_: &str) -> JobCondition {
        JobCondition {
            type_: type_.to_owned(),
            status: "True".to_owned(),
            ..JobCondition::default()
        }
    }

    #[test]
    fn status_update_rules() {
        let old = job("pi");
        let mut new = old.clone();
        new.status.active = 1;
        new.status.ready = Some(2);
        new.status.conditions = vec![cond("Complete")];
        assert_eq!(
            bodies(&validate_job_status_update(&new, &old)),
            [
                "status.completionTime: Required value: completionTime is required for Complete jobs",
                "status.conditions: Invalid value: cannot set Complete=True condition without the SuccessCriteriaMet=true condition",
                "status.active: Invalid value: 1: active>0 is invalid for finished job",
                "status.startTime: Required value: startTime is required for finished job",
                "status.ready: Invalid value: 2: cannot set more ready pods than active",
            ]
        );

        let mut done = old.clone();
        done.status.start_time = Some(Time::from_unix_seconds(100));
        done.status.completion_time = Some(Time::from_unix_seconds(160));
        done.status.succeeded = 1;
        done.status.conditions = vec![cond("SuccessCriteriaMet"), cond("Complete")];
        assert_eq!(
            bodies(&validate_job_status_update(&done, &old)),
            Vec::<String>::new()
        );
        let mut undone = done.clone();
        undone.status.conditions.clear();
        undone.status.completion_time = None;
        undone.status.succeeded = 0;
        assert_eq!(
            bodies(&validate_job_status_update(&undone, &done)),
            [
                "status.conditions: Invalid value: cannot disable the terminal Complete=True condition",
                "status.succeeded: Invalid value: 0: cannot decrease the succeeded counter",
                "status.conditions: Invalid value: cannot disable the SuccessCriteriaMet=True condition",
            ]
        );
    }

    #[test]
    fn index_lists() {
        assert_eq!(validate_indexes_format("", 3), Ok(0));
        assert_eq!(validate_indexes_format("0,2-4,7", 10), Ok(5));
        assert_eq!(
            validate_indexes_format("3,1", 10).unwrap_err(),
            "non-increasing order, previous: 3, current: 1"
        );
        assert_eq!(
            validate_indexes_format("1-2-3", 10).unwrap_err(),
            "the fragment \"1-2-3\" violates the requirement that an index interval can have at most two parts separated by '-'"
        );
        assert_eq!(
            failed_overlaps_completed("0-3,7", "5,7", 10).as_deref(),
            Some("failedIndexes and completedIndexes overlap at index: 7")
        );
        assert_eq!(failed_overlaps_completed("0-3", "4-5", 10), None);
    }

    /// R4 P1-5: clearing stored `spec.scheduling` is rejected unconditionally
    /// (`NoUnset` independent of the `WorkloadWithJob` feature gate), while
    /// unchanged stored scheduling stays valid and changing `minCount` obeys
    /// the gate.
    #[test]
    fn clearing_stored_job_scheduling_is_rejected_regardless_of_feature_gate() {
        use crate::batch_v1::JobSchedulingConfiguration;
        use rk_api_scheduling::scheduling_v1::{
            WorkloadPodGroupGangSchedulingPolicy, WorkloadPodGroupSchedulingPolicy,
        };

        let gang_sched = |min_count: i32| {
            Some(Box::new(JobSchedulingConfiguration {
                scheduling_policy: Some(Box::new(WorkloadPodGroupSchedulingPolicy {
                    gang: Some(Box::new(WorkloadPodGroupGangSchedulingPolicy {
                        min_count: Some(min_count),
                    })),
                    basic: None,
                })),
                ..JobSchedulingConfiguration::default()
            }))
        };

        let mut old = job("sched-clear");
        old.spec.parallelism = Some(4);
        old.spec.scheduling = gang_sched(2);

        // 1. Clearing stored `spec.scheduling` with feature gate DISABLED -> rejected.
        let mut cleared = old.clone();
        cleared.spec.scheduling = None;
        let disabled_opts = validation_options_for_job(Some(&old));
        assert!(!disabled_opts.workload_with_job);
        assert_eq!(
            bodies(&validate_job_update(&cleared, &old)),
            ["spec.scheduling: Invalid value: field is immutable"]
        );

        // 2. Clearing stored `spec.scheduling` with feature gate ENABLED -> rejected.
        let mut enabled_opts = validation_options_for_job(Some(&old));
        enabled_opts.workload_with_job = true;
        assert_eq!(
            bodies(&validate_job_spec_update(
                &cleared.spec,
                &old.spec,
                &FieldPath::new("spec"),
                enabled_opts,
            )),
            ["spec.scheduling: Invalid value: field is immutable"]
        );

        // 3. Unchanged stored `spec.scheduling` succeeds with gate disabled.
        let mut unchanged = old.clone();
        unchanged.metadata.labels = Some([("k".to_owned(), "v".to_owned())].into_iter().collect());
        assert_eq!(
            bodies(&validate_job_update(&unchanged, &old)),
            Vec::<String>::new()
        );

        // 4. Changing `minCount` is forbidden when disabled, allowed when enabled.
        let mut changed = old.clone();
        changed.spec.scheduling = gang_sched(3);
        assert_eq!(
            bodies(&validate_job_update(&changed, &old)),
            [
                "spec.scheduling: Forbidden: may not be modified when WorkloadWithJob feature gate is disabled"
            ]
        );
        assert_eq!(
            bodies(&validate_job_spec_update(
                &changed.spec,
                &old.spec,
                &FieldPath::new("spec"),
                enabled_opts,
            )),
            Vec::<String>::new()
        );
    }

    // CronJob rows.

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

    /// `TestValidateCronJob` / `TestValidateCronJobScheduleTZ` /
    /// `TestValidateCronJobSpec` rows.
    #[test]
    #[allow(clippy::too_many_lines)]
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
