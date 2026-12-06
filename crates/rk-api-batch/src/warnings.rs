//! `batch/v1` Job strategy warnings: port of `jobStrategy.WarningsOnCreate` /
//! `WarningsOnUpdate` (`pkg/registry/batch/job/strategy.go`) and
//! `WarningsForJobSpec` (`pkg/api/job/warnings.go`, Kubernetes v1.37.3).

use std::collections::BTreeSet;

use rk_api_core::core_v1::{Container, PodTemplateSpec};
use rk_api_core::warnings::{deprecated_node_label_message, warnings_for_node_selector_term};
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

/// `pod.GetWarningsForPodTemplate` (`pkg/api/pod/warnings.go:89`): deprecated
/// node labels in `nodeSelector`, `affinity.nodeAffinity` (required &
/// preferred terms) and `topologySpreadConstraints`, deprecated annotations
/// (including seccomp/AppArmor), deprecated volume plugins, duplicate
/// `hostAliases` / `imagePullSecrets` / container `env`.
fn warnings_for_pod_template(path: &FieldPath, template: &PodTemplateSpec) -> Vec<String> {
    let mut warnings = Vec::new();
    let sp = path.child("spec");
    warnings_for_node_placement(&sp, template, &mut warnings);
    warnings_for_template_annotations(path, template, &mut warnings);
    warnings_for_volumes(&sp, template, &mut warnings);
    warnings_for_host_and_pull_secrets(&sp, template, &mut warnings);
    warnings_for_containers(path, &sp, template, &mut warnings);
    warnings
}

fn warnings_for_node_placement(
    sp: &FieldPath,
    template: &PodTemplateSpec,
    warnings: &mut Vec<String>,
) {
    if let Some(sel) = template.spec.node_selector.as_ref() {
        let nsp = sp.child("nodeSelector");
        for key in sel.keys() {
            if let Some(msg) = deprecated_node_label_message(key) {
                warnings.push(format!("{}: {msg}", nsp.key(key).as_str()));
            }
        }
    }
    if let Some(na) = template
        .spec
        .affinity
        .as_deref()
        .and_then(|a| a.node_affinity.as_deref())
    {
        let nap = sp.child("affinity").child("nodeAffinity");
        if let Some(req) = na
            .required_during_scheduling_ignored_during_execution
            .as_deref()
        {
            let term_path = nap
                .child("requiredDuringSchedulingIgnoredDuringExecution")
                .child("nodeSelectorTerms");
            for (i, term) in req.node_selector_terms.iter().flatten().enumerate() {
                warnings.extend(warnings_for_node_selector_term(
                    term,
                    false,
                    &term_path.index(i),
                ));
            }
        }
        let pref_path = nap.child("preferredDuringSchedulingIgnoredDuringExecution");
        for (i, term) in na
            .preferred_during_scheduling_ignored_during_execution
            .iter()
            .enumerate()
        {
            warnings.extend(warnings_for_node_selector_term(
                &term.preference,
                true,
                &pref_path.index(i).child("preference"),
            ));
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
}

fn warnings_for_template_annotations(
    path: &FieldPath,
    template: &PodTemplateSpec,
    warnings: &mut Vec<String>,
) {
    let Some(ann) = template.metadata.annotations.as_ref() else {
        return;
    };
    let ann_path = path.child("metadata").child("annotations");
    for (key, msg) in DEPRECATED_POD_ANNOTATIONS {
        if ann.contains_key(key) {
            warnings.push(format!("{}: {msg}", ann_path.key(key).as_str()));
        }
    }
    let has_pod_seccomp = template
        .spec
        .security_context
        .as_deref()
        .is_some_and(|sc| sc.seccomp_profile.is_some());
    let pod_seccomp_key = "seccomp.security.alpha.kubernetes.io/pod";
    if !has_pod_seccomp && ann.contains_key(pod_seccomp_key) {
        warnings.push(format!(
            "{}: non-functional in v1.27+; use the \"seccompProfile\" field instead",
            ann_path.key(pod_seccomp_key).as_str()
        ));
    }
}

fn warnings_for_volumes(sp: &FieldPath, template: &PodTemplateSpec, warnings: &mut Vec<String>) {
    let vp = sp.child("volumes");
    for (i, v) in template.spec.volumes.iter().enumerate() {
        let vidx = vp.index(i);
        let src = &v.volume_source;
        let checks: [(bool, &str, &str); 9] = [
            (
                src.photon_persistent_disk.is_some(),
                "photonPersistentDisk",
                "deprecated in v1.11, non-functional in v1.16+",
            ),
            (
                src.git_repo.is_some(),
                "gitRepo",
                "deprecated in v1.11, and disabled by default in v1.33+",
            ),
            (
                src.scale_io.is_some(),
                "scaleIO",
                "deprecated in v1.16, non-functional in v1.22+",
            ),
            (
                src.flocker.is_some(),
                "flocker",
                "deprecated in v1.22, non-functional in v1.25+",
            ),
            (
                src.storageos.is_some(),
                "storageOS",
                "deprecated in v1.22, non-functional in v1.25+",
            ),
            (
                src.quobyte.is_some(),
                "quobyte",
                "deprecated in v1.22, non-functional in v1.25+",
            ),
            (
                src.glusterfs.is_some(),
                "glusterfs",
                "deprecated in v1.25, non-functional in v1.26+",
            ),
            (
                src.cephfs.is_some(),
                "cephfs",
                "deprecated in v1.28, non-functional in v1.31+",
            ),
            (
                src.rbd.is_some(),
                "rbd",
                "deprecated in v1.28, non-functional in v1.31+",
            ),
        ];
        for (present, field, msg) in checks {
            if present {
                warnings.push(format!("{}: {msg}", vidx.child(field).as_str()));
            }
        }
    }
}

fn warnings_for_host_and_pull_secrets(
    sp: &FieldPath,
    template: &PodTemplateSpec,
    warnings: &mut Vec<String>,
) {
    if template.spec.host_aliases.len() > 1 {
        let mut seen = BTreeSet::new();
        let hp = sp.child("hostAliases");
        for (i, item) in template.spec.host_aliases.iter().enumerate() {
            if !seen.insert(item.ip.as_str()) {
                warnings.push(format!(
                    "{}: duplicate ip {:?}",
                    hp.index(i).child("ip").as_str(),
                    item.ip
                ));
            }
        }
    }
    if template.spec.image_pull_secrets.len() > 1 {
        let mut seen = BTreeSet::new();
        let ip = sp.child("imagePullSecrets");
        for (i, item) in template.spec.image_pull_secrets.iter().enumerate() {
            if !seen.insert(item.name.as_str()) {
                warnings.push(format!(
                    "{}: duplicate name {:?}",
                    ip.index(i).child("name").as_str(),
                    item.name
                ));
            }
        }
    }
    for (i, item) in template.spec.image_pull_secrets.iter().enumerate() {
        if item.name.is_empty() {
            warnings.push(format!(
                "{}: invalid empty name \"\"",
                sp.child("imagePullSecrets").index(i).child("name").as_str()
            ));
        }
    }
}

fn warnings_for_containers(
    path: &FieldPath,
    sp: &FieldPath,
    template: &PodTemplateSpec,
    warnings: &mut Vec<String>,
) {
    let ann_path = path.child("metadata").child("annotations");
    let ann = template.metadata.annotations.as_ref();
    let init_path = sp.child("initContainers");
    for (i, c) in template.spec.init_containers.iter().enumerate() {
        warnings_for_one_container(c, &init_path.index(i), &ann_path, ann, warnings);
    }
    let app_path = sp.child("containers");
    for (i, c) in template
        .spec
        .containers
        .as_deref()
        .unwrap_or_default()
        .iter()
        .enumerate()
    {
        warnings_for_one_container(c, &app_path.index(i), &ann_path, ann, warnings);
    }
}

fn warnings_for_one_container(
    c: &Container,
    cp: &FieldPath,
    ann_path: &FieldPath,
    ann: Option<&std::collections::BTreeMap<String, String>>,
    warnings: &mut Vec<String>,
) {
    if let Some(ann) = ann {
        let has_seccomp = c
            .security_context
            .as_deref()
            .is_some_and(|sc| sc.seccomp_profile.is_some());
        if !has_seccomp {
            let key = format!("container.seccomp.security.alpha.kubernetes.io/{}", c.name);
            if ann.contains_key(&key) {
                warnings.push(format!(
                    "{}: non-functional in v1.27+; use the \"seccompProfile\" field instead",
                    ann_path.key(&key).as_str()
                ));
            }
        }
        let has_apparmor = c
            .security_context
            .as_deref()
            .is_some_and(|sc| sc.app_armor_profile.is_some());
        if !has_apparmor {
            let key = format!("container.apparmor.security.beta.kubernetes.io/{}", c.name);
            if ann.contains_key(&key) {
                warnings.push(format!(
                    "{}: deprecated since v1.30; use the \"appArmorProfile\" field instead",
                    ann_path.key(&key).as_str()
                ));
            }
        }
    }
    if c.env.len() > 1 {
        let mut seen = BTreeSet::new();
        let ep = cp.child("env");
        for (i, item) in c.env.iter().enumerate() {
            if !seen.insert(item.name.as_str()) {
                let ref_str = format!("$({})", item.name);
                let bad = item.value_from.is_some()
                    || item.value == ref_str
                    || !item.value.contains(&ref_str);
                if bad {
                    warnings.push(format!(
                        "{}: hides previous definition of {:?}, which may be dropped when using apply",
                        ep.index(i).as_str(),
                        item.name
                    ));
                }
            }
        }
    }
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

    #[test]
    fn deprecated_node_label_in_required_node_affinity_warns() {
        use rk_api_core::core_v1::{
            Affinity, NodeAffinity, NodeSelector, NodeSelectorRequirement, NodeSelectorTerm,
        };
        let mut job = Job::default();
        job.metadata.name = "aff-job".to_owned();
        job.spec.template.spec.affinity = Some(Box::new(Affinity {
            node_affinity: Some(Box::new(NodeAffinity {
                required_during_scheduling_ignored_during_execution: Some(Box::new(NodeSelector {
                    node_selector_terms: Some(vec![NodeSelectorTerm {
                        match_expressions: vec![NodeSelectorRequirement {
                            key: "failure-domain.beta.kubernetes.io/zone".to_owned(),
                            operator: "In".to_owned(),
                            values: vec!["us-east-1a".to_owned()],
                        }],
                        match_fields: Vec::new(),
                    }]),
                })),
                ..Default::default()
            })),
            ..Default::default()
        }));
        assert_eq!(
            warnings_on_create_job(&job),
            [
                "spec.template.spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].key: failure-domain.beta.kubernetes.io/zone is deprecated since v1.17; use \"topology.kubernetes.io/zone\" instead"
            ]
        );
    }
}
