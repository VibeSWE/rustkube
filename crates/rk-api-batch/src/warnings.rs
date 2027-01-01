//! `batch/v1` Job and CronJob strategy warnings: ports of `WarningsOnCreate` /
//! `WarningsOnUpdate` (`pkg/registry/batch/{job,cronjob}/strategy.go`) and
//! `WarningsForJobSpec` (`pkg/api/job/warnings.go`, Kubernetes v1.38).

use std::collections::BTreeSet;

use rk_api_core::core_v1::{
    AppArmorProfile, Container, EnvVar, EphemeralContainer, PodTemplateSpec, ResourceRequirements,
    SecurityContext,
};
use rk_api_core::warnings::{deprecated_node_label_message, warnings_for_node_selector_term};
use rk_api_meta::Quantity;
use rk_api_meta::validation::{FieldPath, is_dns1123_label};

use crate::batch_v1::{CronJob, Job, JobSpec};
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
    let mut warnings = warnings_for_name(&job.metadata.name);
    warnings.extend(warnings_for_job_spec(&FieldPath::new("spec"), &job.spec));
    warnings
}

/// The DNS-1123 label recommendation shared by Jobs and CronJobs.
fn warnings_for_name(name: &str) -> Vec<String> {
    let msgs = is_dns1123_label(name);
    if msgs.is_empty() {
        return Vec::new();
    }
    vec![format!(
        "metadata.name: this is used in Pod names and hostnames, which can result in surprising behavior; a DNS label is recommended: [{}]",
        msgs.join(" ")
    )]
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

fn cron_job_spec_path() -> FieldPath {
    FieldPath::new("spec").child("jobTemplate").child("spec")
}

/// `cronJobStrategy.WarningsOnCreate`: the name warning of
/// [`warnings_on_create_job`], plus [`warnings_for_job_spec`] on the job
/// template.
#[must_use]
pub fn warnings_on_create_cron_job(cj: &CronJob) -> Vec<String> {
    let mut warnings = warnings_for_name(&cj.metadata.name);
    warnings.extend(warnings_for_job_spec(
        &cron_job_spec_path(),
        &cj.spec.job_template.spec,
    ));
    warnings
}

/// `cronJobStrategy.WarningsOnUpdate`: warns on the job template when
/// `metadata.generation` changed, and on every update while the schedule
/// (still) embeds a time zone.
#[must_use]
pub fn warnings_on_update_cron_job(new: &CronJob, old: &CronJob) -> Vec<String> {
    let mut warnings = if new.metadata.generation != old.metadata.generation {
        warnings_for_job_spec(&cron_job_spec_path(), &new.spec.job_template.spec)
    } else {
        Vec::new()
    };
    if new.spec.schedule.contains("TZ") {
        // `spec.spec.schedule` is upstream's path (`NewPath("spec", "spec", "schedule")`).
        warnings.push(
            "cannot use TZ or CRON_TZ in spec.spec.schedule, use timeZone instead, see https://kubernetes.io/docs/concepts/workloads/controllers/cron-jobs/ for more details"
                .to_owned(),
        );
    }
    warnings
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
    let pod_apparmor = template
        .spec
        .security_context
        .as_deref()
        .and_then(|sc| sc.app_armor_profile.as_deref());
    // Upstream `warnings.go:214`: fractional `spec.overhead` memory /
    // ephemeral-storage (pod-level `spec.resources` is NOT checked).
    warnings_for_fractional_byte_list(
        template.spec.overhead.as_ref(),
        &sp.child("overhead"),
        FRACTIONAL_BYTE_RESOURCES,
        warnings,
    );
    // `pods.VisitContainersWithPath`: init, app, then ephemeral containers.
    let init_path = sp.child("initContainers");
    for (i, c) in template.spec.init_containers.iter().enumerate() {
        warnings_for_one_container(
            c.into(),
            &init_path.index(i),
            &ann_path,
            ann,
            pod_apparmor,
            warnings,
        );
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
        warnings_for_one_container(
            c.into(),
            &app_path.index(i),
            &ann_path,
            ann,
            pod_apparmor,
            warnings,
        );
    }
    let eph_path = sp.child("ephemeralContainers");
    for (i, c) in template.spec.ephemeral_containers.iter().enumerate() {
        warnings_for_one_container(
            c.into(),
            &eph_path.index(i),
            &ann_path,
            ann,
            pod_apparmor,
            warnings,
        );
    }
}

/// The fields of a (init / app / ephemeral) container the warnings read;
/// upstream visits `EphemeralContainerCommon` as a `*api.Container`.
#[derive(Clone, Copy)]
struct ContainerView<'a> {
    name: &'a str,
    security_context: Option<&'a SecurityContext>,
    resources: &'a ResourceRequirements,
    env: &'a [EnvVar],
}

impl<'a> From<&'a Container> for ContainerView<'a> {
    fn from(c: &'a Container) -> Self {
        Self {
            name: &c.name,
            security_context: c.security_context.as_deref(),
            resources: &c.resources,
            env: &c.env,
        }
    }
}

impl<'a> From<&'a EphemeralContainer> for ContainerView<'a> {
    fn from(c: &'a EphemeralContainer) -> Self {
        let c = &c.ephemeral_container_common;
        Self {
            name: &c.name,
            security_context: c.security_context.as_deref(),
            resources: &c.resources,
            env: &c.env,
        }
    }
}

/// Byte-valued resources upstream checks for fractional values (NOT plain
/// `storage`): `memory` and `ephemeral-storage`.
const FRACTIONAL_BYTE_RESOURCES: &[&str] = &["memory", "ephemeral-storage"];

fn apparmor_matches_annotation(annotation: &str, profile: &AppArmorProfile) -> bool {
    match profile.type_.as_str() {
        "Unconfined" => annotation == "unconfined",
        "RuntimeDefault" => annotation == "runtime/default",
        "Localhost" => annotation
            .strip_prefix("localhost/")
            .is_some_and(|name| profile.localhost_profile.as_deref() == Some(name)),
        _ => false,
    }
}

fn warnings_for_fractional_byte_list(
    list: Option<&std::collections::BTreeMap<String, Quantity>>,
    path: &FieldPath,
    keys: &[&str],
    warnings: &mut Vec<String>,
) {
    let Some(list) = list else {
        return;
    };
    for &key in keys {
        if let Some(q) = list.get(key) {
            if !q.is_integer() {
                warnings.push(format!(
                    "{}: fractional byte value {:?} is invalid, must be an integer",
                    path.key(key).as_str(),
                    q.as_str()
                ));
            }
        }
    }
}

/// Upstream order per container: `limits[memory]`, `requests[memory]`,
/// `limits[ephemeral-storage]`, `requests[ephemeral-storage]`.
fn warnings_for_resource_requirements(
    res: &ResourceRequirements,
    rp: &FieldPath,
    warnings: &mut Vec<String>,
) {
    for &key in FRACTIONAL_BYTE_RESOURCES {
        let one = core::slice::from_ref(&key);
        warnings_for_fractional_byte_list(res.limits.as_ref(), &rp.child("limits"), one, warnings);
        warnings_for_fractional_byte_list(
            res.requests.as_ref(),
            &rp.child("requests"),
            one,
            warnings,
        );
    }
}

fn warnings_for_one_container(
    c: ContainerView<'_>,
    cp: &FieldPath,
    ann_path: &FieldPath,
    ann: Option<&std::collections::BTreeMap<String, String>>,
    pod_apparmor: Option<&AppArmorProfile>,
    warnings: &mut Vec<String>,
) {
    if let Some(ann) = ann {
        let has_seccomp = c
            .security_context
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
        let has_container_apparmor = c
            .security_context
            .is_some_and(|sc| sc.app_armor_profile.is_some());
        if !has_container_apparmor {
            let key = format!("container.apparmor.security.beta.kubernetes.io/{}", c.name);
            if let Some(val) = ann.get(&key) {
                let agrees_with_pod =
                    pod_apparmor.is_some_and(|p| apparmor_matches_annotation(val, p));
                if !agrees_with_pod {
                    warnings.push(format!(
                        "{}: deprecated since v1.30; use the \"appArmorProfile\" field instead",
                        ann_path.key(&key).as_str()
                    ));
                }
            }
        }
    }
    warnings_for_resource_requirements(c.resources, &cp.child("resources"), warnings);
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
    fn cron_job_warns_on_name_and_job_template() {
        const NODE_LABEL: &str = "spec.jobTemplate.spec.template.spec.nodeSelector[beta.kubernetes.io/os]: deprecated since v1.14; use \"kubernetes.io/os\" instead";
        let mut old = CronJob::default();
        old.metadata.name = "my.dotted.cron".to_owned();
        old.metadata.generation = 1;
        old.spec.schedule = "0 * * * *".to_owned();
        let mut new = old.clone();
        new.spec.job_template.spec.template.spec.node_selector = Some(
            [("beta.kubernetes.io/os".to_owned(), "linux".to_owned())]
                .into_iter()
                .collect(),
        );

        let w = warnings_on_create_cron_job(&new);
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(w[0].starts_with("metadata.name: this is used in Pod names and hostnames"));
        assert_eq!(w[1], NODE_LABEL);

        assert!(warnings_on_update_cron_job(&new, &old).is_empty());
        new.metadata.generation = 2;
        assert_eq!(warnings_on_update_cron_job(&new, &old), [NODE_LABEL]);
    }

    #[test]
    fn cron_job_schedule_time_zone_warns_on_every_update() {
        const SCHEDULE_TZ: &str = "cannot use TZ or CRON_TZ in spec.spec.schedule, use timeZone instead, see https://kubernetes.io/docs/concepts/workloads/controllers/cron-jobs/ for more details";
        let mut cj = CronJob::default();
        cj.metadata.name = "cron".to_owned();
        for schedule in ["TZ=UTC 0 * * * *", "CRON_TZ=UTC 0 * * * *"] {
            cj.spec.schedule = schedule.to_owned();
            // Creation rejects these schedules instead of warning.
            assert!(warnings_on_create_cron_job(&cj).is_empty());
            // Unchanged generation: a metadata-only update still warns.
            assert_eq!(warnings_on_update_cron_job(&cj, &cj), [SCHEDULE_TZ]);
        }
        let old = cj.clone();
        cj.spec.schedule = "0 * * * *".to_owned();
        assert!(warnings_on_update_cron_job(&cj, &old).is_empty());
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

    /// R4 P2-3: fractional-byte memory/storage container resources warn, while
    /// integer byte values and fractional CPU do not.
    #[test]
    fn fractional_byte_container_resources_warn() {
        let mut job = Job::default();
        job.metadata.name = "frac-job".to_owned();
        let c = Container {
            name: "app".to_owned(),
            resources: ResourceRequirements {
                requests: Some(
                    [
                        ("cpu".to_owned(), Quantity::parse("250m").expect("cpu")),
                        ("memory".to_owned(), Quantity::parse("0.1Gi").expect("mem")),
                    ]
                    .into_iter()
                    .collect(),
                ),
                limits: Some(
                    [
                        ("memory".to_owned(), Quantity::parse("128Mi").expect("mem")),
                        (
                            "ephemeral-storage".to_owned(),
                            Quantity::parse("512m").expect("eph"),
                        ),
                    ]
                    .into_iter()
                    .collect(),
                ),
                ..ResourceRequirements::default()
            },
            ..Container::default()
        };
        job.spec.template.spec.containers = Some(vec![c]);

        let w = warnings_on_create_job(&job);
        assert_eq!(
            w,
            [
                "spec.template.spec.containers[0].resources.requests[memory]: fractional byte value \"107374182400m\" is invalid, must be an integer",
                "spec.template.spec.containers[0].resources.limits[ephemeral-storage]: fractional byte value \"512m\" is invalid, must be an integer",
            ]
        );
    }

    /// The large and very small byte values of upstream's `TestWarnings`.
    #[test]
    fn fractional_byte_warnings_are_exact() {
        let of = |memory: &str| {
            let quantity = Quantity::parse(memory).expect("quantity");
            let mut job = Job::default();
            job.metadata.name = "job".to_owned();
            job.spec.template.spec.containers = Some(vec![Container {
                resources: ResourceRequirements {
                    requests: Some([("memory".to_owned(), quantity)].into_iter().collect()),
                    ..ResourceRequirements::default()
                },
                ..Container::default()
            }]);
            warnings_on_create_job(&job)
        };
        let fractional = |value: &str| {
            [format!(
                "spec.template.spec.containers[0].resources.requests[memory]: fractional byte value \"{value}\" is invalid, must be an integer"
            )]
        };
        assert!(of("9223372036854775808").is_empty());
        assert!(of("9223372036854776").is_empty());
        assert_eq!(
            of("9223372036854775808.001"),
            fractional("9223372036854775808001m")
        );
        assert_eq!(of("1.9999"), fractional("1999900u"));
    }

    /// R5 served P2-2: parity with upstream `pkg/api/pod/warnings.go:214` —
    /// fractional `spec.overhead` memory / ephemeral-storage and init / app /
    /// ephemeral container `memory` / `ephemeral-storage` warn (in upstream
    /// visit and key order); pod-level `spec.resources` and plain `storage`
    /// do NOT.
    #[test]
    fn r5_served_p2_2_fractional_byte_warnings_match_upstream_scope() {
        use rk_api_core::core_v1::EphemeralContainerCommon;

        let q = |v: &str| Quantity::parse(v).expect("quantity");
        let list = |kv: &[(&str, &str)]| {
            Some(
                kv.iter()
                    .map(|(k, v)| ((*k).to_owned(), q(v)))
                    .collect::<std::collections::BTreeMap<_, _>>(),
            )
        };
        let res = |req: &[(&str, &str)], lim: &[(&str, &str)]| ResourceRequirements {
            requests: list(req),
            limits: list(lim),
            ..ResourceRequirements::default()
        };
        let mut job = Job::default();
        job.metadata.name = "frac-scope".to_owned();
        let spec = &mut job.spec.template.spec;
        spec.overhead = list(&[
            ("cpu", "100m"),
            ("memory", "1500m"),
            ("ephemeral-storage", "2500m"),
            ("storage", "500m"),
        ]);
        // Pod-level resources are not checked upstream.
        spec.resources = Some(Box::new(res(&[("memory", "500m")], &[("memory", "700m")])));
        spec.init_containers = vec![Container {
            name: "init".to_owned(),
            resources: res(&[("ephemeral-storage", "100m")], &[("storage", "100m")]),
            ..Container::default()
        }];
        spec.containers = Some(vec![Container {
            name: "app".to_owned(),
            resources: res(
                &[("memory", "300m"), ("ephemeral-storage", "400m")],
                &[("memory", "200m"), ("ephemeral-storage", "1Gi")],
            ),
            ..Container::default()
        }]);
        spec.ephemeral_containers = vec![EphemeralContainer {
            ephemeral_container_common: EphemeralContainerCommon {
                name: "debug".to_owned(),
                resources: res(&[("memory", "900m")], &[("storage", "900m")]),
                ..EphemeralContainerCommon::default()
            },
            ..EphemeralContainer::default()
        }];

        let p = "spec.template.spec";
        let msg = |path: String, v: &str| {
            format!("{path}: fractional byte value \"{v}\" is invalid, must be an integer")
        };
        assert_eq!(
            warnings_on_create_job(&job),
            [
                msg(format!("{p}.overhead[memory]"), "1500m"),
                msg(format!("{p}.overhead[ephemeral-storage]"), "2500m"),
                msg(
                    format!("{p}.initContainers[0].resources.requests[ephemeral-storage]"),
                    "100m"
                ),
                msg(
                    format!("{p}.containers[0].resources.limits[memory]"),
                    "200m"
                ),
                msg(
                    format!("{p}.containers[0].resources.requests[memory]"),
                    "300m"
                ),
                msg(
                    format!("{p}.containers[0].resources.requests[ephemeral-storage]"),
                    "400m"
                ),
                msg(
                    format!("{p}.ephemeralContainers[0].resources.requests[memory]"),
                    "900m"
                ),
            ]
        );
    }

    /// R4 P2-3: AppArmor annotation deprecation warning is suppressed when the
    /// annotation agrees with Pod-level `securityContext.appArmorProfile`, and
    /// emitted when absent or disagreeing.
    #[test]
    fn apparmor_warning_suppressed_when_matching_pod_security_context() {
        use rk_api_core::core_v1::PodSecurityContext;

        let mut job = Job::default();
        job.metadata.name = "aa-job".to_owned();
        let c = Container {
            name: "app".to_owned(),
            ..Container::default()
        };
        job.spec.template.spec.containers = Some(vec![c]);
        job.spec.template.metadata.annotations = Some(
            [(
                "container.apparmor.security.beta.kubernetes.io/app".to_owned(),
                "runtime/default".to_owned(),
            )]
            .into_iter()
            .collect(),
        );

        // Without Pod-level appArmorProfile -> emits deprecation warning.
        assert_eq!(
            warnings_on_create_job(&job),
            [
                "spec.template.metadata.annotations[container.apparmor.security.beta.kubernetes.io/app]: deprecated since v1.30; use the \"appArmorProfile\" field instead"
            ]
        );

        // Pod-level appArmorProfile matches annotation -> warning suppressed!
        job.spec.template.spec.security_context = Some(Box::new(PodSecurityContext {
            app_armor_profile: Some(Box::new(AppArmorProfile {
                type_: "RuntimeDefault".to_owned(),
                localhost_profile: None,
            })),
            ..PodSecurityContext::default()
        }));
        assert!(
            warnings_on_create_job(&job).is_empty(),
            "matching pod-level appArmorProfile must suppress annotation deprecation warning"
        );

        // Pod-level appArmorProfile disagrees with annotation -> still warns.
        job.spec.template.spec.security_context = Some(Box::new(PodSecurityContext {
            app_armor_profile: Some(Box::new(AppArmorProfile {
                type_: "Unconfined".to_owned(),
                localhost_profile: None,
            })),
            ..PodSecurityContext::default()
        }));
        assert_eq!(warnings_on_create_job(&job).len(), 1);
    }
}
