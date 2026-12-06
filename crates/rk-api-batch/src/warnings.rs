//! `batch/v1` Job strategy warnings: port of `jobStrategy.WarningsOnCreate` /
//! `WarningsOnUpdate` (`pkg/registry/batch/job/strategy.go`) and
//! `WarningsForJobSpec` (`pkg/api/job/warnings.go`, Kubernetes v1.37.3).

use rk_api_core::core_v1::PodTemplateSpec;
use rk_api_core::warnings::deprecated_node_label_message;
use rk_api_meta::validation::{FieldPath, is_dns1123_label};

use crate::batch_v1::{Job, JobSpec};
use crate::defaults::COMPLETION_MODE_INDEXED;

const COMPLETIONS_SOFT_LIMIT: i32 = 100_000;
const PARALLELISM_SOFT_LIMIT_FOR_UNLIMITED_COMPLETIONS: i32 = 10_000;

/// Deprecated pod annotations warned by `pod.GetWarningsForPodTemplate`.
const DEPRECATED_POD_ANNOTATIONS: [(&str, &str); 3] = [
    (
        "scheduler.alpha.kubernetes.io/critical-pod",
        "non-functional in v1.16+; use the \"priorityClassName\" field instead",
    ),
    (
        "security.alpha.kubernetes.io/sysctls",
        "non-functional in v1.11+; use the \"sysctls\" field instead",
    ),
    (
        "security.alpha.kubernetes.io/unsafe-sysctls",
        "non-functional in v1.11+; use the \"sysctls\" field instead",
    ),
];

/// `jobStrategy.WarningsOnCreate`: warns when `metadata.name` is not a valid
/// DNS-1123 label (e.g. contains dots), plus [`warnings_for_job_spec`].
#[must_use]
pub fn warnings_on_create_job(job: &Job) -> Vec<String> {
    let mut warnings = Vec::new();
    let msgs = is_dns1123_label(&job.metadata.name);
    if !msgs.is_empty() {
        warnings.push(format!(
            "metadata.name: this is used in Pod names and hostnames, which can result in surprising behavior; a DNS label is recommended: [{}]",
            msgs.join(" ")
        ));
    }
    warnings.extend(warnings_for_job_spec(&FieldPath::new("spec"), &job.spec));
    warnings
}

/// `jobStrategy.WarningsOnUpdate`: warns on `spec` when `metadata.generation`
/// changed.
#[must_use]
pub fn warnings_on_update_job(new: &Job, old: &Job) -> Vec<String> {
    if new.metadata.generation != old.metadata.generation {
        warnings_for_job_spec(&FieldPath::new("spec"), &new.spec)
    } else {
        Vec::new()
    }
}

/// `job.WarningsForJobSpec`: Indexed Job high completions+parallelism warning
/// plus Pod-template warnings.
#[must_use]
pub fn warnings_for_job_spec(path: &FieldPath, spec: &JobSpec) -> Vec<String> {
    let mut warnings = Vec::new();
    if spec.completion_mode.as_deref() == Some(COMPLETION_MODE_INDEXED) {
        let completions = spec.completions.unwrap_or(0);
        let parallelism = spec.parallelism.unwrap_or(0);
        if completions > COMPLETIONS_SOFT_LIMIT
            && parallelism > PARALLELISM_SOFT_LIMIT_FOR_UNLIMITED_COMPLETIONS
        {
            warnings.push(format!(
                "{}: In Indexed Jobs with a number of completions higher than 10^5 and a parallelism higher than 10^4, Kubernetes might not be able to track completedIndexes when a big number of indexes fail",
                path.as_str()
            ));
        }
    }
    warnings.extend(warnings_for_pod_template(
        &path.child("template"),
        &spec.template,
    ));
    warnings
}

/// Subset of `pod.GetWarningsForPodTemplate` for deprecated node labels and
/// deprecated pod annotations.
fn warnings_for_pod_template(path: &FieldPath, template: &PodTemplateSpec) -> Vec<String> {
    let mut warnings = Vec::new();
    let sp = path.child("spec");
    if let Some(sel) = template.spec.node_selector.as_ref() {
        let nsp = sp.child("nodeSelector");
        for key in sel.keys() {
            if let Some(msg) = deprecated_node_label_message(key) {
                warnings.push(format!("{}: {msg}", nsp.key(key).as_str()));
            }
        }
    }
    for (i, t) in template.spec.topology_spread_constraints.iter().enumerate() {
        let tp = sp.child("topologySpreadConstraints").index(i);
        if let Some(msg) = deprecated_node_label_message(&t.topology_key) {
            warnings.push(format!(
                "{}: {} is {msg}",
                tp.child("topologyKey").as_str(),
                t.topology_key
            ));
        }
        if t.label_selector.is_none() {
            warnings.push(format!(
                "{}: a null labelSelector results in matching no pod",
                tp.child("labelSelector").as_str()
            ));
        }
    }
    if let Some(ann) = template.metadata.annotations.as_ref() {
        let ap = path.child("metadata").child("annotations");
        for (key, msg) in DEPRECATED_POD_ANNOTATIONS {
            if ann.contains_key(key) {
                warnings.push(format!("{}: {msg}", ap.key(key).as_str()));
            }
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotted_job_name_warns_on_create_only() {
        let mut job = Job::default();
        job.metadata.name = "my.dotted.job".to_owned();
        let w = warnings_on_create_job(&job);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].starts_with("metadata.name: this is used in Pod names and hostnames"));
        assert!(warnings_on_update_job(&job, &job).is_empty());

        let mut clean = Job::default();
        clean.metadata.name = "my-clean-job".to_owned();
        assert!(warnings_on_create_job(&clean).is_empty());
    }

    #[test]
    fn deprecated_template_node_selector_warns_on_spec_change() {
        let mut old = Job::default();
        old.metadata.name = "j".to_owned();
        old.metadata.generation = 1;
        let mut new = old.clone();
        new.spec.template.spec.node_selector = Some(
            [("beta.kubernetes.io/os".to_owned(), "linux".to_owned())]
                .into_iter()
                .collect(),
        );
        assert!(warnings_on_update_job(&new, &old).is_empty());
        new.metadata.generation = 2;
        assert_eq!(
            warnings_on_update_job(&new, &old),
            [
                "spec.template.spec.nodeSelector[beta.kubernetes.io/os]: deprecated since v1.14; use \"kubernetes.io/os\" instead"
            ]
        );
    }
}
