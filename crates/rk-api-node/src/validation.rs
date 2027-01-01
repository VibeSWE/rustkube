//! `node.k8s.io/v1` validation: port of
//! `k8s.io/kubernetes/pkg/apis/node/validation` (Kubernetes v1.38.0) for
//! RuntimeClass, returning upstream-exact paths, types and messages.

use std::collections::BTreeSet;

use rk_api_core::core_v1::{ResourceRequirements, Toleration};
use rk_api_core::validation::{validate_resource_requirements, validate_tolerations};

use crate::node_v1::{RuntimeClass, Scheduling};

pub use rk_api_meta::validation::*;

fn metadata_path() -> FieldPath {
    FieldPath::new("metadata")
}

/// `ValidateRuntimeClass`: DNS-subdomain name, a DNS-label `handler`, valid
/// `overhead.podFixed` quantities and `scheduling` (label-shaped
/// `nodeSelector`, valid and distinct `tolerations`).
#[must_use]
pub fn validate_runtime_class(rc: &RuntimeClass) -> ErrorList {
    validate_runtime_class_with(rc, None)
}

/// Run handwritten validation before declarative rules. Retain the
/// toleration key errors until after the handler checks so each key is
/// validated only once.
fn validate_runtime_class_with(rc: &RuntimeClass, old: Option<&RuntimeClass>) -> ErrorList {
    let mut errs =
        validate_object_meta(&rc.metadata, false, name_is_dns_subdomain, &metadata_path());
    if let Some(overhead) = rc.overhead.as_deref() {
        let limits = ResourceRequirements {
            limits: overhead.pod_fixed.clone(),
            ..ResourceRequirements::default()
        };
        errs.append(validate_resource_requirements(
            &limits,
            &FieldPath::new("overhead"),
        ));
    }
    let mut key_errors = ErrorList::new();
    if let Some(s) = rc.scheduling.as_deref() {
        errs.append(validate_scheduling(
            s,
            &FieldPath::new("scheduling"),
            &mut key_errors,
        ));
    }
    if let Some(old) = old {
        errs.append(validate_object_meta_update(
            &rc.metadata,
            &old.metadata,
            &metadata_path(),
        ));
    }
    errs.append(validate_handler(rc, old));
    if !key_errors.is_empty()
        && old
            .is_none_or(|old| !rk_api_meta::semantic::semantic_eq(&old.scheduling, &rc.scheduling))
    {
        errs.append(key_errors);
    }
    errs
}

/// The `handler` rules of `Validate_RuntimeClass`
/// (`pkg/apis/node/v1/zz_generated.validations.go`, Kubernetes v1.38.0):
/// `+k8s:immutable`, `+k8s:required`, then `+k8s:format=k8s-short-name`.
/// An unchanged value is not revalidated, and an immutability or required
/// error short-circuits the format check.
fn validate_handler(rc: &RuntimeClass, old: Option<&RuntimeClass>) -> ErrorList {
    let hp = FieldPath::new("handler");
    let mut errs = ErrorList::new();
    if let Some(old) = old {
        if rc.handler == old.handler {
            return errs;
        }
        errs.append(validate_declared_immutable(&rc.handler, &old.handler, &hp));
    }
    if rc.handler.is_empty() {
        errs.push(FieldError::required(&hp, ""));
    } else if old.is_none() {
        errs.append(invalid_each(
            &hp,
            &rc.handler,
            name_is_dns_label(&rc.handler, false),
        ));
    }
    errs
}

/// The RuntimeClass strategy's `ValidateUpdate`
/// (`pkg/registry/node/runtimeclass/strategy.go`): `ValidateRuntimeClass` on
/// the **resulting** object (overhead quantities, scheduling tolerations and
/// node selector stay valid across updates), `ValidateRuntimeClassUpdate`
/// (object metadata), then the declarative rules.
#[must_use]
pub fn validate_runtime_class_update(new: &RuntimeClass, old: &RuntimeClass) -> ErrorList {
    validate_runtime_class_with(new, Some(old))
}

/// `json.Marshal` of an internal `core.Toleration` (no json tags).
fn toleration_value(t: &Toleration) -> BadValue {
    BadValue::GoSyntax(format!(
        "{{\"Key\":{},\"Operator\":{},\"Value\":{},\"Effect\":{},\"TolerationSeconds\":{}}}",
        json_quote(&t.key),
        json_quote(&t.operator),
        json_quote(&t.value),
        json_quote(&t.effect),
        t.toleration_seconds
            .map_or_else(|| "null".to_owned(), |s| s.to_string())
    ))
}

/// `validateScheduling`.
fn validate_scheduling(s: &Scheduling, path: &FieldPath, key_errors: &mut ErrorList) -> ErrorList {
    let mut errs = ErrorList::new();
    if s.node_selector.is_some() {
        errs.append(validate_labels(
            s.node_selector.as_ref(),
            &path.child("nodeSelector"),
        ));
    }
    let tp = path.child("tolerations");
    // Only the toleration key format is covered by declarative validation.
    for error in validate_tolerations(&s.tolerations, &tp) {
        if error.field.ends_with("].key") {
            key_errors.push(error);
        } else {
            errs.push(error);
        }
    }
    let mut seen = BTreeSet::new();
    for (i, t) in s.tolerations.iter().enumerate() {
        if !seen.insert((&t.key, &t.operator, &t.value, &t.effect)) {
            errs.push(FieldError::duplicate(&tp.index(i), toleration_value(t)));
        }
    }
    errs
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::Quantity;

    fn rc(name: &str, handler: &str) -> RuntimeClass {
        let mut rc = RuntimeClass::default();
        rc.metadata.name = name.to_owned();
        rc.metadata.resource_version = "1".to_owned();
        rc.handler = handler.to_owned();
        rc
    }

    fn bodies(errs: &ErrorList) -> Vec<String> {
        errs.iter()
            .map(|e| format!("{}: {}", e.field, e.body()))
            .collect()
    }

    #[test]
    fn valid_runtime_class_passes() {
        let mut c = rc("gvisor", "runsc");
        c.overhead = Some(Box::new(crate::node_v1::Overhead {
            pod_fixed: Some(
                [("cpu".to_owned(), Quantity::parse("100m").unwrap())]
                    .into_iter()
                    .collect(),
            ),
        }));
        assert_eq!(bodies(&validate_runtime_class(&c)), Vec::<String>::new());
    }

    #[test]
    fn handler_is_required_and_a_dns_label() {
        assert_eq!(
            bodies(&validate_runtime_class(&rc("a", ""))),
            ["handler: Required value"]
        );
        let errs = validate_runtime_class(&rc("a", "Not_A_Label"));
        assert!(errs.contains(FieldErrorType::Invalid, "handler"));
    }

    #[test]
    fn duplicate_tolerations_and_bad_selector_are_rejected() {
        let mut c = rc("a", "runc");
        let t = Toleration {
            key: "k".to_owned(),
            operator: "Exists".to_owned(),
            ..Toleration::default()
        };
        c.scheduling = Some(Box::new(Scheduling {
            node_selector: Some(
                [("bad key".to_owned(), "v".to_owned())]
                    .into_iter()
                    .collect(),
            ),
            tolerations: vec![t.clone(), t],
        }));
        let errs = validate_runtime_class(&c);
        assert!(errs.contains(FieldErrorType::Invalid, "scheduling.nodeSelector"));
        assert!(bodies(&errs).contains(
            &"scheduling.tolerations[1]: Duplicate value: {\"Key\":\"k\",\"Operator\":\"Exists\",\"Value\":\"\",\"Effect\":\"\",\"TolerationSeconds\":null}".to_owned()
        ));
    }

    #[test]
    fn handler_is_immutable() {
        let old = rc("a", "runc");
        let mut new = old.clone();
        new.metadata.labels = Some([("a".to_owned(), "b".to_owned())].into_iter().collect());
        assert!(validate_runtime_class_update(&new, &old).is_empty());
        // `validate.Immutable` (`zz_generated.validations.go`) reports `null`
        // and short-circuits the name format.
        for handler in ["kata", "Not_A_Label"] {
            new.handler = handler.to_owned();
            assert_eq!(
                bodies(&validate_runtime_class_update(&new, &old)),
                ["handler: Invalid value: null: field is immutable"]
            );
        }
    }

    #[test]
    fn clearing_the_handler_reports_immutable_then_required() {
        // Both rules short-circuit only the format check, not each other.
        let old = rc("a", "runc");
        let new = rc("a", "");
        assert_eq!(
            bodies(&validate_runtime_class_update(&new, &old)),
            [
                "handler: Invalid value: null: field is immutable",
                "handler: Required value"
            ]
        );
    }

    #[test]
    fn declarative_errors_follow_handwritten_errors() {
        let mut c = rc("a", "");
        c.scheduling = Some(Box::new(Scheduling {
            node_selector: None,
            tolerations: vec![Toleration {
                key: "bad key".to_owned(),
                operator: "Bogus".to_owned(),
                ..Toleration::default()
            }],
        }));
        let fields = |errs: &ErrorList| errs.iter().map(|e| e.field.clone()).collect::<Vec<_>>();
        assert_eq!(
            fields(&validate_runtime_class(&c)),
            [
                "scheduling.tolerations[0].operator",
                "handler",
                "scheduling.tolerations[0].key"
            ]
        );
        // Unchanged values are not declaratively revalidated on update.
        assert_eq!(
            fields(&validate_runtime_class_update(&c, &c)),
            ["scheduling.tolerations[0].operator"]
        );
    }
}
