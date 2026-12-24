//! `core/v1` `ReplicationController` validation
//! (`pkg/apis/core/validation/validation.go`: `ValidateReplicationController*`).

use std::collections::BTreeMap;

use rk_api_meta::validation::{
    BadValue, ErrorList, FieldError, FieldPath, name_is_dns_subdomain, validate_labels,
    validate_nonnegative_field, validate_object_meta, validate_object_meta_update,
};

use crate::core_v1::{PodTemplateSpec, ReplicationController, ReplicationControllerSpec};
use crate::validation::options::PodValidationOptions;
use crate::validation::pod::validate_pod_template_spec_with_options;

fn metadata_path() -> FieldPath {
    FieldPath::new("metadata")
}

fn selector_matches_labels(
    selector: &BTreeMap<String, String>,
    labels: Option<&BTreeMap<String, String>>,
) -> bool {
    let Some(labels) = labels else {
        return selector.is_empty();
    };
    selector.iter().all(|(k, v)| labels.get(k) == Some(v))
}

fn validate_pod_template_spec_for_rc(
    template: Option<&PodTemplateSpec>,
    selector: Option<&BTreeMap<String, String>>,
    path: &FieldPath,
    opts: PodValidationOptions,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let Some(tmpl) = template else {
        errs.push(FieldError::required(path, ""));
        return errs;
    };
    if let Some(sel) = selector {
        if !sel.is_empty() && !selector_matches_labels(sel, tmpl.metadata.labels.as_ref()) {
            errs.push(FieldError::invalid(
                &path.child("metadata").child("labels"),
                BadValue::string_map(tmpl.metadata.labels.as_ref()),
                "`selector` does not match template `labels`",
            ));
        }
    }
    errs.append(validate_pod_template_spec_with_options(tmpl, opts, path));
    if tmpl.spec.restart_policy != "Always" {
        errs.push(FieldError::not_supported(
            &path.child("spec").child("restartPolicy"),
            &tmpl.spec.restart_policy,
            &["Always"],
        ));
    }
    if tmpl.spec.active_deadline_seconds.is_some() {
        errs.push(FieldError::forbidden(
            &path.child("spec").child("activeDeadlineSeconds"),
            "activeDeadlineSeconds in ReplicationController is not Supported",
        ));
    }
    errs
}

fn validate_replication_controller_spec(
    spec: &ReplicationControllerSpec,
    path: &FieldPath,
    opts: PodValidationOptions,
) -> ErrorList {
    let mut errs = validate_nonnegative_field(
        i64::from(spec.min_ready_seconds),
        &path.child("minReadySeconds"),
    );
    match spec.selector.as_ref() {
        Some(sel) if !sel.is_empty() => {
            errs.append(validate_labels(Some(sel), &path.child("selector")));
        }
        _ => {
            errs.push(FieldError::required(&path.child("selector"), ""));
        }
    }
    match spec.replicas {
        None => errs.push(FieldError::required(&path.child("replicas"), "")),
        Some(r) => errs.append(validate_nonnegative_field(
            i64::from(r),
            &path.child("replicas"),
        )),
    }
    errs.append(validate_pod_template_spec_for_rc(
        spec.template.as_deref(),
        spec.selector.as_ref(),
        &path.child("template"),
        opts,
    ));
    errs
}

/// `ValidateReplicationController`: DNS-subdomain name; non-negative replicas
/// and `minReadySeconds`; non-empty selector matching template labels; valid
/// pod template with `restartPolicy: Always` and no `activeDeadlineSeconds`.
#[must_use]
pub fn validate_replication_controller(rc: &ReplicationController) -> ErrorList {
    let mut errs =
        validate_object_meta(&rc.metadata, true, name_is_dns_subdomain, &metadata_path());
    errs.append(validate_replication_controller_spec(
        &rc.spec,
        &FieldPath::new("spec"),
        PodValidationOptions::TEMPLATE,
    ));
    errs
}

/// `ValidateReplicationControllerUpdate`: metadata update rules plus spec
/// validation (unlike `apps/v1` `ReplicaSet`, RC `spec.selector` is mutable).
#[must_use]
pub fn validate_replication_controller_update(
    new: &ReplicationController,
    old: &ReplicationController,
) -> ErrorList {
    let mut errs = validate_object_meta_update(&new.metadata, &old.metadata, &metadata_path());
    let opts = old.spec.template.as_deref().map_or(
        PodValidationOptions::TEMPLATE,
        PodValidationOptions::for_pod_template_update,
    );
    errs.append(validate_replication_controller_spec(
        &new.spec,
        &FieldPath::new("spec"),
        opts,
    ));
    errs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core_v1::{Container, PodSpec};
    use crate::defaults::apply_defaults_replication_controller;

    fn valid_rc() -> ReplicationController {
        let mut labels = BTreeMap::new();
        labels.insert("app".to_owned(), "web".to_owned());
        let mut rc = ReplicationController::default();
        rc.metadata.name = "web-rc".to_owned();
        rc.metadata.namespace = "default".to_owned();
        rc.spec.template = Some(Box::new(PodTemplateSpec {
            metadata: rk_api_meta::ObjectMeta {
                labels: Some(labels),
                ..rk_api_meta::ObjectMeta::default()
            },
            spec: PodSpec {
                containers: Some(vec![Container {
                    name: "c".to_owned(),
                    image: "nginx:1.27".to_owned(),
                    ..Container::default()
                }]),
                ..PodSpec::default()
            },
        }));
        apply_defaults_replication_controller(&mut rc);
        rc
    }

    #[test]
    fn defaults_selector_labels_and_replicas_from_template() {
        let rc = valid_rc();
        assert_eq!(rc.spec.replicas, Some(1));
        assert_eq!(
            rc.spec
                .selector
                .as_ref()
                .and_then(|s| s.get("app"))
                .map(String::as_str),
            Some("web")
        );
        assert_eq!(
            rc.metadata
                .labels
                .as_ref()
                .and_then(|s| s.get("app"))
                .map(String::as_str),
            Some("web")
        );
        assert!(validate_replication_controller(&rc).is_empty());
    }

    #[test]
    fn rejects_empty_selector_mismatch_and_bad_restart_policy() {
        let mut rc = valid_rc();
        rc.spec.selector = None;
        let errs = validate_replication_controller(&rc);
        assert!(errs.iter().any(|e| e.field == "spec.selector"));

        let mut rc = valid_rc();
        rc.spec
            .selector
            .as_mut()
            .unwrap()
            .insert("app".to_owned(), "other".to_owned());
        let errs = validate_replication_controller(&rc);
        assert!(
            errs.iter()
                .any(|e| e.field == "spec.template.metadata.labels")
        );

        let mut rc = valid_rc();
        rc.spec.template.as_deref_mut().unwrap().spec.restart_policy = "Never".to_owned();
        let errs = validate_replication_controller(&rc);
        assert!(
            errs.iter()
                .any(|e| e.field == "spec.template.spec.restartPolicy")
        );

        let mut rc = valid_rc();
        rc.spec
            .template
            .as_deref_mut()
            .unwrap()
            .spec
            .active_deadline_seconds = Some(60);
        let errs = validate_replication_controller(&rc);
        assert!(
            errs.iter()
                .any(|e| e.field == "spec.template.spec.activeDeadlineSeconds")
        );

        let mut rc = valid_rc();
        rc.spec.replicas = Some(-1);
        let errs = validate_replication_controller(&rc);
        assert!(errs.iter().any(|e| e.field == "spec.replicas"));
    }
}
