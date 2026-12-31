//! `scheduling.k8s.io/v1` validation: port of
//! `k8s.io/kubernetes/pkg/apis/scheduling/validation` (Kubernetes v1.38.0)
//! for `PriorityClass`.

use crate::defaults::{PREEMPT_LOWER_PRIORITY, PREEMPT_NEVER};
use crate::scheduling_v1::PriorityClass;

pub use rk_api_meta::validation::*;

/// `scheduling.SystemPriorityClassPrefix`.
pub const SYSTEM_PRIORITY_CLASS_PREFIX: &str = "system-";
/// `scheduling.HighestUserDefinablePriority`.
pub const HIGHEST_USER_DEFINABLE_PRIORITY: i32 = 1_000_000_000;
/// `scheduling.SystemCriticalPriority`.
pub const SYSTEM_CRITICAL_PRIORITY: i32 = 2 * HIGHEST_USER_DEFINABLE_PRIORITY;
/// `scheduling.SystemClusterCritical`.
pub const SYSTEM_CLUSTER_CRITICAL: &str = "system-cluster-critical";
/// `scheduling.SystemNodeCritical`.
pub const SYSTEM_NODE_CRITICAL: &str = "system-node-critical";

/// `scheduling.SystemPriorityClasses()`: `(name, value)`; both have
/// `globalDefault: false`.
pub const SYSTEM_PRIORITY_CLASSES: [(&str, i32); 2] = [
    (SYSTEM_NODE_CRITICAL, SYSTEM_CRITICAL_PRIORITY + 1000),
    (SYSTEM_CLUSTER_CRITICAL, SYSTEM_CRITICAL_PRIORITY),
];

/// `scheduling.IsKnownSystemPriorityClass`: `Err(reason)` when `name` is not
/// one of [`SYSTEM_PRIORITY_CLASSES`] with its exact value and
/// `globalDefault: false`.
pub fn is_known_system_priority_class(
    name: &str,
    value: i32,
    global_default: bool,
) -> Result<(), String> {
    let Some((_, want)) = SYSTEM_PRIORITY_CLASSES.iter().find(|(n, _)| *n == name) else {
        return Err(format!("{name} is not a known system priority class"));
    };
    if *want != value {
        return Err(format!("value of {name} PriorityClass must be {want}"));
    }
    if global_default {
        return Err(format!(
            "globalDefault of {name} PriorityClass must be false"
        ));
    }
    Ok(())
}

/// `ValidatePreemptionPolicy`: an empty policy is `Required`, an unknown one
/// `NotSupported`.
#[must_use]
pub fn validate_preemption_policy(policy: Option<&str>, path: &FieldPath) -> ErrorList {
    match policy {
        None | Some("") => FieldError::required(path, "").into(),
        Some(PREEMPT_LOWER_PRIORITY | PREEMPT_NEVER) => ErrorList::new(),
        Some(p) => {
            FieldError::not_supported(path, p, &[PREEMPT_LOWER_PRIORITY, PREEMPT_NEVER]).into()
        }
    }
}

/// `ValidatePriorityClass`.
#[must_use]
pub fn validate_priority_class(pc: &PriorityClass) -> ErrorList {
    let mut errs = validate_object_meta(
        &pc.metadata,
        false,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    if pc.metadata.name.starts_with(SYSTEM_PRIORITY_CLASS_PREFIX) {
        if let Err(why) =
            is_known_system_priority_class(&pc.metadata.name, pc.value, pc.global_default)
        {
            errs.push(FieldError::forbidden(
                &FieldPath::new("metadata").child("name"),
                format!(
                    "priority class names with '{SYSTEM_PRIORITY_CLASS_PREFIX}' prefix are reserved for system use only. error: {why}"
                ),
            ));
        }
    } else if pc.value > HIGHEST_USER_DEFINABLE_PRIORITY {
        errs.push(FieldError::forbidden(
            &FieldPath::new("value"),
            format!(
                "maximum allowed value of a user defined priority is {HIGHEST_USER_DEFINABLE_PRIORITY}"
            ),
        ));
    }
    if pc.preemption_policy.is_some() {
        errs.append(validate_preemption_policy(
            pc.preemption_policy.as_deref(),
            &FieldPath::new("preemptionPolicy"),
        ));
    }
    errs
}

/// `ValidatePriorityClassUpdate`: `value` and `preemptionPolicy` are
/// immutable.
#[must_use]
pub fn validate_priority_class_update(pc: &PriorityClass, old: &PriorityClass) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&pc.metadata, &old.metadata, &FieldPath::new("metadata"));
    // `Forbidden: may not be changed in an update.` before v1.38.
    errs.append(validate_immutable_field(
        &pc.value,
        &old.value,
        &FieldPath::new("value"),
        || BadValue::from(pc.value),
    ));
    errs.append(validate_immutable_field(
        &pc.preemption_policy,
        &old.preemption_policy,
        &FieldPath::new("preemptionPolicy"),
        || BadValue::opt_str(pc.preemption_policy.as_deref()),
    ));
    errs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pc(name: &str, value: i32) -> PriorityClass {
        let mut p = PriorityClass::default();
        p.metadata.name = name.to_owned();
        p.value = value;
        p
    }

    #[test]
    fn user_and_system_classes() {
        assert!(validate_priority_class(&pc("high", 1000)).is_empty());
        assert_eq!(validate_priority_class(&pc("huge", 1_000_000_001)).len(), 1);
        assert!(
            validate_priority_class(&pc(SYSTEM_CLUSTER_CRITICAL, SYSTEM_CRITICAL_PRIORITY))
                .is_empty()
        );
        assert_eq!(validate_priority_class(&pc("system-x", 5)).len(), 1);
        let mut bad = pc("p", 1);
        bad.preemption_policy = Some("Sometimes".to_owned());
        assert_eq!(validate_priority_class(&bad).len(), 1);
    }

    /// Upstream tells an explicit `""` (`Required`) from an unknown policy
    /// (`NotSupported`), and skips the check when the field is absent.
    #[test]
    fn preemption_policy_errors_match_upstream() {
        let errors = |policy: Option<&str>| -> Vec<String> {
            let mut p = pc("p", 1);
            p.preemption_policy = policy.map(str::to_owned);
            // Defaulting runs first and only fills an absent policy.
            crate::defaults::apply_defaults_priority_class(&mut p);
            validate_priority_class(&p)
                .iter()
                .map(|e| format!("{}: {}", e.field, e.body()))
                .collect()
        };
        for valid in [None, Some(PREEMPT_LOWER_PRIORITY), Some(PREEMPT_NEVER)] {
            assert!(errors(valid).is_empty(), "{valid:?}");
        }
        assert!(validate_priority_class(&pc("p", 1)).is_empty());
        assert_eq!(errors(Some("")), ["preemptionPolicy: Required value"]);
        assert_eq!(
            errors(Some("Sometimes")),
            [
                "preemptionPolicy: Unsupported value: \"Sometimes\": supported values: \"PreemptLowerPriority\", \"Never\""
            ]
        );
    }

    #[test]
    fn value_and_policy_are_immutable() {
        let mut old = pc("p", 1);
        old.metadata.resource_version = "1".to_owned();
        let mut new = old.clone();
        new.value = 2;
        new.preemption_policy = Some(PREEMPT_NEVER.to_owned());
        let errs: Vec<String> = validate_priority_class_update(&new, &old)
            .iter()
            .map(|e| format!("{}: {}", e.field, e.body()))
            .collect();
        assert_eq!(
            errs,
            [
                "value: Invalid value: 2: field is immutable",
                "preemptionPolicy: Invalid value: \"Never\": field is immutable",
            ]
        );
    }
}
