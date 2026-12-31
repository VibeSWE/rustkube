//! Rules `pkg/apis/batch/validation/validation.go` gained in v1.38.0.

use rk_api_core::core_v1::Container;
use rk_api_scheduling::scheduling_v1::{
    WorkloadPodGroupDisruptionMode, WorkloadPodGroupSchedulingPolicy,
};

use super::*;
use crate::batch_v1::PodFailurePolicy;
use crate::defaults::{apply_defaults_cron_job, apply_defaults_job};

fn job() -> Job {
    let mut j = Job::default();
    j.metadata.name = "pi".to_owned();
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

fn cron_job() -> CronJob {
    let mut cj = CronJob::default();
    cj.metadata.name = "tick".to_owned();
    cj.metadata.resource_version = "1".to_owned();
    cj.metadata.namespace = "default".to_owned();
    cj.spec.schedule = "*/5 * * * *".to_owned();
    cj.spec.job_template.spec.template.spec = job().spec.template.spec;
    apply_defaults_cron_job(&mut cj);
    cj
}

fn annotate(meta: &mut ObjectMeta, pairs: &[(&str, &str)]) {
    meta.annotations = Some(
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    );
}

fn bodies(errs: &ErrorList) -> Vec<String> {
    errs.iter()
        .map(|e| format!("{}: {}", e.field, e.body()))
        .collect()
}

const REQUIRED: &str = "Required value: must be set to a non-empty value when \
    scheduling.k8s.io/workload-name or scheduling.k8s.io/group-template-name is set";

/// Upstream `TestValidatePodFailurePolicyRuleNames` (`validation_test.go:1470`).
#[test]
fn pod_failure_policy_rule_names() {
    let with_names = |names: &[Option<&str>]| {
        let mut j = job();
        let rules = names
            .iter()
            .map(|name| PodFailurePolicyRule {
                name: name.map(str::to_owned),
                action: "FailJob".to_owned(),
                on_exit_codes: Some(Box::new(PodFailurePolicyOnExitCodesRequirement {
                    operator: "In".to_owned(),
                    values: Some(vec![1]),
                    ..PodFailurePolicyOnExitCodesRequirement::default()
                })),
                ..PodFailurePolicyRule::default()
            })
            .collect();
        j.spec.pod_failure_policy = Some(Box::new(PodFailurePolicy { rules: Some(rules) }));
        j.spec.pod_replacement_policy = Some(POD_REPLACEMENT_FAILED.to_owned());
        bodies(&validate_job(&j))
    };
    for ok in [
        &[None, None][..],
        &[Some("oom-killed"), None, Some("out-of-quota")],
        &[None, Some("1")],
        &[Some("a"), Some("5")],
        &[None, Some("00")],
        &[None, Some("0")],
    ] {
        assert_eq!(with_names(ok), Vec::<String>::new(), "{ok:?}");
    }
    assert_eq!(
        with_names(&[Some("a"), None, Some("a")]),
        ["spec.podFailurePolicy.rules[2].name: Duplicate value: \"a\""]
    );
}

/// `JobSpec.maxFailedIndexes` carries `+k8s:beta(since: "1.38")=
/// +k8s:dependentRequired("backoffLimitPerIndex")`, which replaces the
/// handwritten "when maxFailedIndexes is specified" text.
#[test]
fn max_failed_indexes_needs_backoff_limit_per_index() {
    let mut j = job();
    j.spec.completion_mode = Some("Indexed".to_owned());
    j.spec.completions = Some(3);
    j.spec.parallelism = Some(1);
    j.spec.max_failed_indexes = Some(1);
    assert_eq!(
        bodies(&validate_job(&j)),
        ["spec.backoffLimitPerIndex: Required value: must be set when maxFailedIndexes is set"]
    );
}

#[test]
fn job_delegation_annotations() {
    let mut j = job();
    annotate(&mut j.metadata, &[(WORKLOAD_NAME_ANNOTATION, "w")]);
    assert_eq!(
        bodies(&validate_job(&j)),
        [format!(
            "metadata.annotations[scheduling.k8s.io/group-template-name]: {REQUIRED}"
        )]
    );
    annotate(
        &mut j.metadata,
        &[
            (WORKLOAD_NAME_ANNOTATION, "w"),
            (GROUP_TEMPLATE_NAME_ANNOTATION, "t"),
        ],
    );
    assert_eq!(bodies(&validate_job(&j)), Vec::<String>::new());

    // The parent annotation alone needs no partner, but is immutable.
    let old = job();
    let mut new = old.clone();
    annotate(
        &mut new.metadata,
        &[(PARENT_COMPOSITE_POD_GROUP_ANNOTATION, "p")],
    );
    assert_eq!(bodies(&validate_job(&new)), Vec::<String>::new());
    let want = [
        "metadata.annotations[scheduling.k8s.io/parent-compositepodgroup]: \
         Invalid value: \"p\": field is immutable",
    ];
    assert_eq!(bodies(&validate_job_update(&new, &old)), want);
    assert_eq!(bodies(&validate_job_status_update(&new, &old)), want);
    assert_eq!(
        bodies(&validate_job_update(&new, &new)),
        Vec::<String>::new()
    );
}

#[test]
fn cron_job_template_delegation_annotations() {
    let mut old = cron_job();
    assert_eq!(bodies(&validate_cron_job(&old)), Vec::<String>::new());
    // The CronJob's own annotations are not delegation annotations.
    annotate(&mut old.metadata, &[(WORKLOAD_NAME_ANNOTATION, "w")]);
    assert_eq!(bodies(&validate_cron_job(&old)), Vec::<String>::new());

    annotate(
        &mut old.spec.job_template.metadata,
        &[(GROUP_TEMPLATE_NAME_ANNOTATION, "t")],
    );
    let want = [format!(
        "spec.jobTemplate.metadata.annotations[scheduling.k8s.io/workload-name]: {REQUIRED}"
    )];
    assert_eq!(bodies(&validate_cron_job(&old)), want);
    // A stored half pair stays updatable; changing it is checked again.
    let mut new = old.clone();
    new.spec.suspend = Some(true);
    assert_eq!(
        bodies(&validate_cron_job_update(&new, &old)),
        Vec::<String>::new()
    );
    annotate(
        &mut new.spec.job_template.metadata,
        &[(GROUP_TEMPLATE_NAME_ANNOTATION, "t2")],
    );
    assert_eq!(bodies(&validate_cron_job_update(&new, &old)), want);
}

/// A CronJob whose template already has `spec.scheduling`.
fn scheduled_cron_job() -> CronJob {
    let mut cj = cron_job();
    cj.spec.job_template.spec.scheduling = Some(Box::default());
    cj
}

#[test]
fn scheduling_excludes_scheduling_group() {
    let old = scheduled_cron_job();
    let mut new = old.clone();
    new.spec.job_template.spec.template.spec.scheduling_group = Some(Box::default());
    let want = ["spec.jobTemplate.spec.scheduling: Invalid value: \
         must not be set together with template.spec.schedulingGroup"];
    assert_eq!(bodies(&validate_cron_job(&new)), want);
    assert_eq!(bodies(&validate_cron_job_update(&new, &old)), want);
    // A stored combination stays updatable.
    let mut next = new.clone();
    next.spec.job_template.spec.parallelism = Some(3);
    assert!(validate_cron_job_update(&next, &new).is_empty());
}

#[test]
fn scheduling_excludes_delegation_annotations() {
    let pair = [
        (WORKLOAD_NAME_ANNOTATION, "w"),
        (GROUP_TEMPLATE_NAME_ANNOTATION, "t"),
    ];
    let want = |path: &str, key: &str| {
        format!("{path}: Invalid value: must not be set together with the {key} annotation")
    };
    let path = "spec.jobTemplate.spec.scheduling";
    let old = scheduled_cron_job();
    let mut new = old.clone();
    annotate(&mut new.spec.job_template.metadata, &pair);
    // Only the first conflicting annotation is reported.
    let first = [want(path, WORKLOAD_NAME_ANNOTATION)];
    assert_eq!(bodies(&validate_cron_job(&new)), first);
    assert_eq!(bodies(&validate_cron_job_update(&new, &old)), first);
    // The carve-out for stored objects is per annotation.
    let mut half = old;
    annotate(&mut half.spec.job_template.metadata, &pair[..1]);
    assert_eq!(
        bodies(&validate_cron_job_update(&new, &half)),
        [want(path, GROUP_TEMPLATE_NAME_ANNOTATION)]
    );
    assert!(validate_cron_job_update(&new, &new).is_empty());

    let mut j = job();
    j.spec.scheduling = Some(Box::default());
    annotate(&mut j.metadata, &pair);
    let want = want("spec.scheduling", WORKLOAD_NAME_ANNOTATION);
    assert!(bodies(&validate_job(&j)).contains(&want));
    assert!(validate_job_update(&j, &j).is_empty());
}

#[test]
fn all_disruption_needs_a_gang_policy() {
    let with_policy = |policy: Option<WorkloadPodGroupSchedulingPolicy>| {
        let mut cj = scheduled_cron_job();
        let sched = cj.spec.job_template.spec.scheduling.as_mut().unwrap();
        sched.scheduling_policy = policy.map(Box::new);
        sched.disruption_mode = Some(Box::new(WorkloadPodGroupDisruptionMode {
            all: Some(Box::default()),
            ..WorkloadPodGroupDisruptionMode::default()
        }));
        cj
    };
    let empty = WorkloadPodGroupSchedulingPolicy::default;
    let (mut gang, mut basic) = (empty(), empty());
    gang.gang = Some(Box::default());
    basic.basic = Some(Box::default());
    assert!(validate_cron_job(&with_policy(Some(gang))).is_empty());

    let want = [
        "spec.jobTemplate.spec.scheduling.disruptionMode: Invalid value: \"\": \
         the disruptionMode `all` is not supported with the Basic scheduling policy",
    ];
    // An unset or empty policy resolves to Basic.
    for policy in [None, Some(empty()), Some(basic)] {
        let old = with_policy(policy);
        assert_eq!(bodies(&validate_cron_job(&old)), want);
        // An unchanged job spec is not rechecked; a changed one is.
        let mut new = old.clone();
        new.spec.suspend = Some(true);
        assert!(validate_cron_job_update(&new, &old).is_empty());
        new.spec.job_template.spec.parallelism = Some(2);
        assert_eq!(bodies(&validate_cron_job_update(&new, &old)), want);
    }
}
