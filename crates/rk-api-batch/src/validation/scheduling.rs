//! Fields and annotations `spec.scheduling` cannot be combined with.

use super::*;

/// `validateSchedulingAndSchedulingGroup`: `spec.scheduling` excludes the pod
/// template's `schedulingGroup`, unless the old spec already had both.
pub(super) fn validate_scheduling_and_scheduling_group(
    spec: &JobSpec,
    old: Option<&JobSpec>,
    path: &FieldPath,
) -> ErrorList {
    let both = |s: &JobSpec| s.scheduling.is_some() && s.template.spec.scheduling_group.is_some();
    if !both(spec) || old.is_some_and(both) {
        return ErrorList::new();
    }
    FieldError::invalid(
        path,
        BadValue::Omitted,
        "must not be set together with template.spec.schedulingGroup",
    )
    .into()
}

/// `validateSchedulingAndDelegationAnnotations`: `spec.scheduling` excludes
/// the delegation annotations. An annotation the old object already combined
/// with `spec.scheduling` stays valid; only the first conflict is reported.
pub(super) fn validate_scheduling_and_delegation_annotations(
    (meta, spec): (&ObjectMeta, &JobSpec),
    old: Option<(&ObjectMeta, &JobSpec)>,
    path: &FieldPath,
) -> ErrorList {
    if spec.scheduling.is_none() {
        return ErrorList::new();
    }
    let has =
        |m: &ObjectMeta, key: &str| m.annotations.as_ref().is_some_and(|a| a.contains_key(key));
    let old_meta = old.filter(|(_, s)| s.scheduling.is_some()).map(|(m, _)| m);
    DELEGATION_ANNOTATIONS
        .into_iter()
        .find(|key| has(meta, key) && old_meta.is_none_or(|m| !has(m, key)))
        .map_or_else(ErrorList::new, |key| {
            FieldError::invalid(
                path,
                BadValue::Omitted,
                format!("must not be set together with the {key} annotation"),
            )
            .into()
        })
}
