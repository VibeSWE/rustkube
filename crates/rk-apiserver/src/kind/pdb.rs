//! policy/v1 PodDisruptionBudget spec validation on main-resource writes.

use super::{BadValue, ErrorList, FieldError, FieldPath, PodDisruptionBudget};
use rk_api_meta::validation::{
    LabelSelectorValidationOptions, validate_label_selector, validate_label_selector_with_options,
};
use rk_api_policy::PodDisruptionBudgetSpec;

/// Upstream `pkg/apis/policy/validation/validation.go`, ValidatePodDisruptionBudgetSpec.
pub(super) fn validate_spec(
    spec: &PodDisruptionBudgetSpec,
    old: Option<&PodDisruptionBudgetSpec>,
) -> ErrorList {
    let path = FieldPath::new("spec");
    let mut errs = ErrorList::new();
    if spec.min_available.is_some() && spec.max_unavailable.is_some() {
        let mut json = Vec::new();
        let value = match rk_wire::encode_json(spec, &mut json) {
            Ok(()) => BadValue::GoSyntax(String::from_utf8_lossy(&json).into_owned()),
            Err(_) => BadValue::Omitted,
        };
        errs.push(FieldError::invalid(
            &path,
            value,
            "minAvailable and maxUnavailable cannot be both set",
        ));
    }
    for (field, value) in [
        ("minAvailable", &spec.min_available),
        ("maxUnavailable", &spec.max_unavailable),
    ] {
        if let Some(value) = value {
            errs.append(rk_api_apps::validation::validate_bounded_int_or_percent(
                value,
                &path.child(field),
            ));
        }
    }
    if let Some(selector) = spec.selector.as_deref() {
        let selector_path = path.child("selector");
        // The registry relaxes expression values when validation of the
        // stored selector fails. Keys and matchLabels are always checked.
        let allow_invalid_label_value_in_selector = old
            .and_then(|s| s.selector.as_deref())
            .is_some_and(|s| !validate_label_selector(Some(s), &selector_path).is_empty());
        errs.append(validate_label_selector_with_options(
            Some(selector),
            LabelSelectorValidationOptions {
                allow_invalid_label_value_in_selector,
            },
            &selector_path,
        ));
    }
    if let Some(policy) = spec.unhealthy_pod_eviction_policy.as_deref() {
        if !matches!(policy, "AlwaysAllow" | "IfHealthyBudget") {
            errs.push(FieldError::not_supported(
                &path.child("unhealthyPodEvictionPolicy"),
                policy,
                &["AlwaysAllow", "IfHealthyBudget"],
            ));
        }
    }
    errs
}

pub(super) fn validate(obj: &PodDisruptionBudget) -> ErrorList {
    let mut errs = super::validate_meta::<PodDisruptionBudget>(&obj.metadata);
    errs.append(validate_spec(&obj.spec, None));
    errs
}

pub(super) fn validate_update(obj: &PodDisruptionBudget, old: &PodDisruptionBudget) -> ErrorList {
    let mut errs = super::validate_object_meta_update(
        &obj.metadata,
        &old.metadata,
        &FieldPath::new("metadata"),
    );
    errs.append(validate_spec(&obj.spec, Some(&old.spec)));
    errs
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::{LabelSelector, LabelSelectorRequirement};

    #[test]
    fn pdb_legacy_selector_relaxes_only_expression_values() {
        let mut spec = PodDisruptionBudgetSpec {
            selector: Some(Box::new(LabelSelector {
                match_labels: None,
                match_expressions: vec![LabelSelectorRequirement {
                    key: "app".into(),
                    operator: "In".into(),
                    values: vec!["legacy value".into()],
                }],
            })),
            ..Default::default()
        };
        let old = spec.clone();
        assert!(!validate_spec(&spec, None).is_empty());
        assert!(!validate_spec(&spec, Some(&PodDisruptionBudgetSpec::default())).is_empty());
        assert!(validate_spec(&spec, Some(&old)).is_empty());
        spec.selector.as_mut().unwrap().match_labels =
            Some([("app".into(), "bad value".into())].into());
        assert!(!validate_spec(&spec, Some(&old)).is_empty());
    }
}
