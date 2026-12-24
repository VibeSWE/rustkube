//! The workload "delegation" annotations of `k8s.io/kubernetes/pkg/apis/
//! {apps,batch}/validation/validation.go` (v1.38.0): a Deployment, ReplicaSet
//! or Job names the external Workload template that schedules its Pods.
//!
//! No feature gate guards these rules, so they apply with the default gates
//! even though the Workload API itself is off.

use std::collections::BTreeMap;

use super::{BadValue, ErrorList, FieldError, FieldPath};
use crate::generated::meta_v1::ObjectMeta;

/// `scheduling.WorkloadNameAnnotation`.
pub const WORKLOAD_NAME_ANNOTATION: &str = "scheduling.k8s.io/workload-name";
/// `scheduling.GroupTemplateNameAnnotation`.
pub const GROUP_TEMPLATE_NAME_ANNOTATION: &str = "scheduling.k8s.io/group-template-name";
/// `scheduling.ParentCompositePodGroupAnnotation`.
pub const PARENT_COMPOSITE_POD_GROUP_ANNOTATION: &str =
    "scheduling.k8s.io/parent-compositepodgroup";

/// `delegationAnnotations`: they select a template in an external Workload.
/// Deployments and ReplicaSets cannot change them after creation.
pub const DELEGATION_ANNOTATIONS: [&str; 2] =
    [WORKLOAD_NAME_ANNOTATION, GROUP_TEMPLATE_NAME_ANNOTATION];

/// `immutableJobAnnotations`: the annotations a Job cannot change after
/// creation.
pub const IMMUTABLE_JOB_ANNOTATIONS: [&str; 3] = [
    WORKLOAD_NAME_ANNOTATION,
    GROUP_TEMPLATE_NAME_ANNOTATION,
    PARENT_COMPOSITE_POD_GROUP_ANNOTATION,
];

fn annotation<'a>(meta: &'a ObjectMeta, key: &str) -> Option<&'a str> {
    meta.annotations
        .as_ref()
        .and_then(|a: &BTreeMap<String, String>| a.get(key))
        .map(String::as_str)
}

/// `annotationChanged`.
fn annotation_changed(new: &ObjectMeta, old: &ObjectMeta, key: &str) -> bool {
    annotation(new, key) != annotation(old, key)
}

/// `validateDelegationAnnotations`: once either delegation annotation is
/// present, both need a non-empty value. `path` is the `annotations` field.
/// A pair that is unchanged from `old` stays valid (CronJob templates keep
/// already stored values updatable).
#[must_use]
pub fn validate_delegation_annotations(
    meta: &ObjectMeta,
    old: Option<&ObjectMeta>,
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    if DELEGATION_ANNOTATIONS
        .iter()
        .all(|key| annotation(meta, key).is_none())
    {
        return errs;
    }
    if old.is_some_and(|o| {
        DELEGATION_ANNOTATIONS
            .iter()
            .all(|key| !annotation_changed(meta, o, key))
    }) {
        return errs;
    }
    for key in DELEGATION_ANNOTATIONS {
        if annotation(meta, key).unwrap_or_default().is_empty() {
            errs.push(FieldError::required(
                &path.key(key),
                format!(
                    "must be set to a non-empty value when {WORKLOAD_NAME_ANNOTATION} or \
                     {GROUP_TEMPLATE_NAME_ANNOTATION} is set"
                ),
            ));
        }
    }
    errs
}

/// `validateDelegationAnnotationsUpdate`: each of `keys` is immutable (main
/// resource and `/status` updates alike). `path` is the `annotations` field.
#[must_use]
pub fn validate_delegation_annotations_update(
    new: &ObjectMeta,
    old: &ObjectMeta,
    keys: &[&str],
    path: &FieldPath,
) -> ErrorList {
    let mut errs = ErrorList::new();
    for key in keys {
        if annotation_changed(new, old, key) {
            errs.push(FieldError::immutable(
                &path.key(key),
                BadValue::from(annotation(new, key).unwrap_or_default()),
            ));
        }
    }
    errs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(pairs: &[(&str, &str)]) -> ObjectMeta {
        ObjectMeta {
            annotations: Some(
                pairs
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
            ),
            ..ObjectMeta::default()
        }
    }

    fn path() -> FieldPath {
        FieldPath::new("metadata").child("annotations")
    }

    fn bodies(errs: &ErrorList) -> Vec<String> {
        errs.iter()
            .map(|e| format!("{}: {}", e.field, e.body()))
            .collect()
    }

    const DETAIL: &str = "must be set to a non-empty value when \
        scheduling.k8s.io/workload-name or scheduling.k8s.io/group-template-name is set";

    #[test]
    fn both_or_neither_on_create() {
        for ok in [
            ObjectMeta::default(),
            meta(&[(PARENT_COMPOSITE_POD_GROUP_ANNOTATION, "")]),
            meta(&[
                (WORKLOAD_NAME_ANNOTATION, "w"),
                (GROUP_TEMPLATE_NAME_ANNOTATION, "t"),
            ]),
        ] {
            assert!(validate_delegation_annotations(&ok, None, &path()).is_empty());
        }
        assert_eq!(
            bodies(&validate_delegation_annotations(
                &meta(&[(WORKLOAD_NAME_ANNOTATION, "w")]),
                None,
                &path()
            )),
            [format!(
                "metadata.annotations[scheduling.k8s.io/group-template-name]: \
                 Required value: {DETAIL}"
            )]
        );
        assert_eq!(
            bodies(&validate_delegation_annotations(
                &meta(&[(GROUP_TEMPLATE_NAME_ANNOTATION, "")]),
                None,
                &path()
            )),
            [
                format!(
                    "metadata.annotations[scheduling.k8s.io/workload-name]: \
                     Required value: {DETAIL}"
                ),
                format!(
                    "metadata.annotations[scheduling.k8s.io/group-template-name]: \
                     Required value: {DETAIL}"
                ),
            ]
        );
    }

    #[test]
    fn unchanged_pair_is_ratcheted() {
        let old = meta(&[(WORKLOAD_NAME_ANNOTATION, "w")]);
        assert!(validate_delegation_annotations(&old, Some(&old), &path()).is_empty());
        let changed = meta(&[(WORKLOAD_NAME_ANNOTATION, "x")]);
        assert_eq!(
            validate_delegation_annotations(&changed, Some(&old), &path()).len(),
            1
        );
    }

    #[test]
    fn immutable_after_creation() {
        let old = meta(&[
            (WORKLOAD_NAME_ANNOTATION, "w"),
            (GROUP_TEMPLATE_NAME_ANNOTATION, "t"),
        ]);
        let same = |keys| validate_delegation_annotations_update(&old, &old, keys, &path());
        assert!(same(&DELEGATION_ANNOTATIONS).is_empty());
        assert!(same(&IMMUTABLE_JOB_ANNOTATIONS).is_empty());

        let new = meta(&[
            (WORKLOAD_NAME_ANNOTATION, "x"),
            (PARENT_COMPOSITE_POD_GROUP_ANNOTATION, ""),
        ]);
        let pair = [
            "metadata.annotations[scheduling.k8s.io/workload-name]: \
             Invalid value: \"x\": field is immutable",
            "metadata.annotations[scheduling.k8s.io/group-template-name]: \
             Invalid value: \"\": field is immutable",
        ];
        assert_eq!(
            bodies(&validate_delegation_annotations_update(
                &new,
                &old,
                &DELEGATION_ANNOTATIONS,
                &path()
            )),
            pair
        );
        // Jobs also pin the parent CompositePodGroup; adding an empty value
        // is a change.
        let job = bodies(&validate_delegation_annotations_update(
            &new,
            &old,
            &IMMUTABLE_JOB_ANNOTATIONS,
            &path(),
        ));
        assert_eq!(job.len(), 3);
        assert_eq!(
            job.last().map(String::as_str),
            Some(
                "metadata.annotations[scheduling.k8s.io/parent-compositepodgroup]: \
                 Invalid value: \"\": field is immutable"
            )
        );
    }
}
