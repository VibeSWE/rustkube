//! Annotation-versus-field consistency of a Pod template's seccomp and
//! AppArmor settings: `validateSeccompAnnotationsAndFields` and
//! `validateAppArmorAnnotationsAndFieldsMatchOnCreate`
//! (`pkg/apis/core/validation/validation.go`, v1.38), both part of
//! `ValidatePodTemplateSpec`.

use std::collections::BTreeMap;

use rk_api_meta::validation::{ErrorList, FieldError, FieldPath};

use crate::core_v1::{AppArmorProfile, PodSpec, SeccompProfile, SecurityContext};

/// `v1.SeccompPodAnnotationKey`.
const SECCOMP_POD_ANNOTATION_KEY: &str = "seccomp.security.alpha.kubernetes.io/pod";
/// `v1.SeccompContainerAnnotationKeyPrefix`.
const SECCOMP_CONTAINER_ANNOTATION_KEY_PREFIX: &str =
    "container.seccomp.security.alpha.kubernetes.io/";
/// `core.DeprecatedAppArmorAnnotationKeyPrefix`.
const APPARMOR_ANNOTATION_KEY_PREFIX: &str = "container.apparmor.security.beta.kubernetes.io/";
const LOCALHOST_PREFIX: &str = "localhost/";

/// `validateSeccompAnnotationsAndFieldsMatch`.
fn seccomp_mismatch(
    annotation: &str,
    field: &SeccompProfile,
    path: &FieldPath,
) -> Option<FieldError> {
    const TYPE_MSG: &str = "seccomp type in annotation and field must match";
    let type_err = || Some(FieldError::forbidden(&path.child("type"), TYPE_MSG));
    match field.type_.as_str() {
        "Unconfined" if annotation != "unconfined" => type_err(),
        "RuntimeDefault" if annotation != "runtime/default" && annotation != "docker/default" => {
            type_err()
        }
        "Localhost" => match annotation.strip_prefix(LOCALHOST_PREFIX) {
            None => type_err(),
            Some(profile) if field.localhost_profile.as_deref() != Some(profile) => {
                Some(FieldError::forbidden(
                    &path.child("localhostProfile"),
                    "seccomp profile in annotation and field must match",
                ))
            }
            Some(_) => None,
        },
        // No annotation value stands for an OCI profile.
        "OCI" => type_err(),
        _ => None,
    }
}

/// `(name, securityContext, path)` of every container in
/// `VisitContainersWithPath` order (init, regular, ephemeral).
fn containers_with_path<'a>(
    spec: &'a PodSpec,
    spec_path: &FieldPath,
) -> Vec<(&'a str, Option<&'a SecurityContext>, FieldPath)> {
    let mut out = Vec::new();
    let p = spec_path.child("initContainers");
    for (i, c) in spec.init_containers.iter().enumerate() {
        out.push((c.name.as_str(), c.security_context.as_deref(), p.index(i)));
    }
    let p = spec_path.child("containers");
    for (i, c) in spec.containers.iter().flatten().enumerate() {
        out.push((c.name.as_str(), c.security_context.as_deref(), p.index(i)));
    }
    let p = spec_path.child("ephemeralContainers");
    for (i, e) in spec.ephemeral_containers.iter().enumerate() {
        let c = &e.ephemeral_container_common;
        out.push((c.name.as_str(), c.security_context.as_deref(), p.index(i)));
    }
    out
}

/// `validateSeccompAnnotationsAndFields`: where both the legacy seccomp
/// annotation and the `seccompProfile` field are set (Pod level, or for one
/// container), they must agree.
#[must_use]
pub fn validate_seccomp_annotations_and_fields(
    annotations: Option<&BTreeMap<String, String>>,
    spec: &PodSpec,
    spec_path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let Some(annotations) = annotations else {
        return errs;
    };
    let pod_profile = spec
        .security_context
        .as_deref()
        .and_then(|sc| sc.seccomp_profile.as_deref());
    if let (Some(profile), Some(annotation)) =
        (pod_profile, annotations.get(SECCOMP_POD_ANNOTATION_KEY))
    {
        let path = spec_path.child("securityContext").child("seccompProfile");
        errs.extend(seccomp_mismatch(annotation, profile, &path));
    }
    for (name, sc, path) in containers_with_path(spec, spec_path) {
        let Some(profile) = sc.and_then(|sc| sc.seccomp_profile.as_deref()) else {
            continue;
        };
        let key = format!("{SECCOMP_CONTAINER_ANNOTATION_KEY_PREFIX}{name}");
        if let Some(annotation) = annotations.get(&key) {
            let path = path.child("securityContext").child("seccompProfile");
            errs.extend(seccomp_mismatch(annotation, profile, &path));
        }
    }
    errs
}

/// One container's AppArmor annotation against its effective profile.
fn apparmor_mismatch(
    annotation: &str,
    profile: &AppArmorProfile,
    path: &FieldPath,
) -> Option<FieldError> {
    const TYPE_MSG: &str = "apparmor type in annotation and field must match";
    let type_err = || Some(FieldError::forbidden(&path.child("type"), TYPE_MSG));
    match profile.type_.as_str() {
        "Unconfined" if annotation != "unconfined" => type_err(),
        "RuntimeDefault" if annotation != "runtime/default" => type_err(),
        "Localhost" => match annotation.strip_prefix(LOCALHOST_PREFIX) {
            None => type_err(),
            Some(name) if profile.localhost_profile.as_deref() != Some(name) => {
                Some(FieldError::forbidden(
                    &path.child("localhostProfile"),
                    "apparmor profile in annotation and field must match",
                ))
            }
            Some(_) => None,
        },
        _ => None,
    }
}

/// `validateAppArmorAnnotationsAndFieldsMatchOnCreate`: a container's legacy
/// AppArmor annotation must agree with its effective `appArmorProfile`
/// (container field, else the Pod's). Skipped for Windows Pods.
#[must_use]
pub fn validate_app_armor_annotations_and_fields_match_on_create(
    annotations: Option<&BTreeMap<String, String>>,
    spec: &PodSpec,
    spec_path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if spec.os.as_deref().is_some_and(|os| os.name == "windows") {
        return errs;
    }
    let Some(annotations) = annotations else {
        return errs;
    };
    let pod_profile = spec
        .security_context
        .as_deref()
        .and_then(|sc| sc.app_armor_profile.as_deref());
    for (name, sc, path) in containers_with_path(spec, spec_path) {
        let profile = sc
            .and_then(|sc| sc.app_armor_profile.as_deref())
            .or(pod_profile);
        let Some(profile) = profile else {
            continue;
        };
        let key = format!("{APPARMOR_ANNOTATION_KEY_PREFIX}{name}");
        if let Some(annotation) = annotations.get(&key) {
            let path = path.child("securityContext").child("appArmorProfile");
            errs.extend(apparmor_mismatch(annotation, profile, &path));
        }
    }
    errs
}
