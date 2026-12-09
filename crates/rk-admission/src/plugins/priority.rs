//! `Priority` built-in admission plugin.
//!
//! Mirrors upstream `k8s.io/kubernetes/plugin/pkg/admission/priority/admission.go`:
//! * On `Pod` `Create`:
//!   - Resolves `spec.priorityClassName` via [`ClusterStateLookup::get_priority_class`]
//!     (rejecting unknown class names with HTTP `403 Forbidden`), or falls back to
//!     [`ClusterStateLookup::default_priority_class`] when `priorityClassName` is empty.
//!   - When neither `priorityClassName` nor a cluster global default exists, assigns
//!     `spec.priority = Some(0)` and `spec.preemptionPolicy = Some("PreemptLowerPriority")`.
//!   - Rejects mismatched user-supplied `spec.priority` or `spec.preemptionPolicy`
//!     with HTTP `403 Forbidden`, while remaining strictly idempotent when values match.
//! * On `Pod` `Update`: preserves omitted `spec.priority` and `spec.preemptionPolicy`
//!   from `old_object`.
//! * On `PriorityClass` `Create` / `Update` (Phase-2 `Validate`): rejects setting
//!   `globalDefault: true` when another `PriorityClass` is already marked as global default.

use rk_api_meta::GroupResource;

use crate::chain::{AdmissionPhase, StateNeeds};
use crate::error::AdmissionError;
use crate::lookup::ClusterStateLookup;
use crate::object::{AdmissionAttributes, AdmissionObject, AdmissionOperation};

/// Canonical upstream plugin name.
pub const PLUGIN_NAME: &str = "Priority";

/// Default integer priority assigned when no `PriorityClass` is specified and
/// no cluster global default exists (`0`).
pub const DEFAULT_PRIORITY_WHEN_NO_DEFAULT_CLASS_EXISTS: i32 = 0;

/// Default `preemptionPolicy` assigned when no `PriorityClass` is specified and
/// no cluster global default exists (`"PreemptLowerPriority"`).
pub const DEFAULT_PREEMPTION_POLICY: &str = "PreemptLowerPriority";

struct ResolvedPriority {
    class_name: Option<String>,
    priority: i32,
    preemption_policy: String,
}

fn resolve_priority(
    class_name: &str,
    pod_name: &str,
    state: &dyn ClusterStateLookup,
) -> Result<ResolvedPriority, AdmissionError> {
    if class_name.is_empty() {
        if let Some(default_pc) = state.default_priority_class() {
            return Ok(ResolvedPriority {
                class_name: Some(default_pc.name.clone()),
                priority: default_pc.value,
                preemption_policy: default_pc.effective_preemption_policy().to_owned(),
            });
        }
        return Ok(ResolvedPriority {
            class_name: None,
            priority: DEFAULT_PRIORITY_WHEN_NO_DEFAULT_CLASS_EXISTS,
            preemption_policy: DEFAULT_PREEMPTION_POLICY.to_owned(),
        });
    }

    let Some(pc) = state.get_priority_class(class_name) else {
        let msg = format!("no PriorityClass with name {class_name} was found");
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name,
            &msg,
        ));
    };

    Ok(ResolvedPriority {
        class_name: Some(pc.name.clone()),
        priority: pc.value,
        preemption_policy: pc.effective_preemption_policy().to_owned(),
    })
}

fn check_explicit_priority(
    existing: Option<i32>,
    computed: i32,
    pod_name: &str,
) -> Result<(), AdmissionError> {
    if let Some(provided) = existing {
        if provided != computed {
            let msg = format!(
                "the integer value of priority ({provided}) must not be provided in pod spec; priority admission controller computed {computed} from the given PriorityClass name"
            );
            return Err(AdmissionError::forbidden(
                PLUGIN_NAME,
                GroupResource::new("", "pods"),
                pod_name,
                &msg,
            ));
        }
    }
    Ok(())
}

fn check_explicit_preemption(
    existing: Option<&str>,
    expected: &str,
    pod_name: &str,
) -> Result<(), AdmissionError> {
    if let Some(provided) = existing {
        if provided != expected {
            let msg = format!(
                "the string value of PreemptionPolicy ({provided}) must not be provided in pod spec; priority admission controller computed {expected} from the given PriorityClass name"
            );
            return Err(AdmissionError::forbidden(
                PLUGIN_NAME,
                GroupResource::new("", "pods"),
                pod_name,
                &msg,
            ));
        }
    }
    Ok(())
}

/// The [`StateNeeds`] of `Priority` in `phase`: all `PriorityClass`es on a
/// main-resource Pod `Create` ([`mutate`]) and on a `PriorityClass` `Create` /
/// `Update` ([`validate`]).
#[must_use]
pub fn state_needs(phase: AdmissionPhase, attrs: &AdmissionAttributes) -> StateNeeds {
    let priority_classes = !attrs.has_subresource()
        && match phase {
            AdmissionPhase::Mutate => {
                attrs.is_core_resource("pods") && attrs.operation == AdmissionOperation::Create
            }
            AdmissionPhase::Validate => {
                attrs.gvr.group == "scheduling.k8s.io"
                    && attrs.gvr.resource == "priorityclasses"
                    && matches!(
                        attrs.operation,
                        AdmissionOperation::Create | AdmissionOperation::Update
                    )
            }
        };
    StateNeeds {
        priority_classes,
        ..StateNeeds::NONE
    }
}

/// Mutating phase of `Priority` admission (`Pod` `Create` and `Update`).
pub fn mutate(
    attrs: &AdmissionAttributes,
    obj: &mut AdmissionObject,
    old_obj: Option<&AdmissionObject>,
    state: &dyn ClusterStateLookup,
) -> Result<(), AdmissionError> {
    if !attrs.is_core_resource("pods") || attrs.has_subresource() {
        return Ok(());
    }

    match attrs.operation {
        AdmissionOperation::Update => {
            let Some(pod) = obj.as_pod_mut() else {
                return Err(AdmissionError::bad_request(
                    PLUGIN_NAME,
                    "resource was marked with kind Pod but was unable to be converted",
                ));
            };
            let Some(old_pod) = old_obj.and_then(AdmissionObject::as_pod) else {
                return Err(AdmissionError::bad_request(
                    PLUGIN_NAME,
                    "resource was marked with kind Pod but was unable to be converted",
                ));
            };
            if pod.spec.priority.is_none() && old_pod.spec.priority.is_some() {
                pod.spec.priority = old_pod.spec.priority;
            }
            if pod.spec.preemption_policy.is_none() && old_pod.spec.preemption_policy.is_some() {
                pod.spec
                    .preemption_policy
                    .clone_from(&old_pod.spec.preemption_policy);
            }
            Ok(())
        }
        AdmissionOperation::Create => {
            let pod_name = attrs.effective_name(obj).to_owned();
            let Some(pod) = obj.as_pod_mut() else {
                return Err(AdmissionError::bad_request(
                    PLUGIN_NAME,
                    "resource was marked with kind Pod but was unable to be converted",
                ));
            };

            let resolved = resolve_priority(&pod.spec.priority_class_name, &pod_name, state)?;
            check_explicit_priority(pod.spec.priority, resolved.priority, &pod_name)?;
            check_explicit_preemption(
                pod.spec.preemption_policy.as_deref(),
                &resolved.preemption_policy,
                &pod_name,
            )?;

            if pod.spec.priority_class_name.is_empty() {
                if let Some(default_name) = resolved.class_name {
                    pod.spec.priority_class_name = default_name;
                }
            }
            pod.spec.priority = Some(resolved.priority);
            if pod.spec.preemption_policy.is_none() {
                pod.spec.preemption_policy = Some(resolved.preemption_policy);
            }
            Ok(())
        }
        AdmissionOperation::Delete | AdmissionOperation::Connect => Ok(()),
    }
}

/// Validating phase of `Priority` admission (`PriorityClass` `globalDefault` uniqueness).
pub fn validate(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    state: &dyn ClusterStateLookup,
) -> Result<(), AdmissionError> {
    if attrs.has_subresource() {
        return Ok(());
    }
    if attrs.gvr.group != "scheduling.k8s.io" || attrs.gvr.resource != "priorityclasses" {
        return Ok(());
    }
    if !matches!(
        attrs.operation,
        AdmissionOperation::Create | AdmissionOperation::Update
    ) {
        return Ok(());
    }

    let Some(pc) = obj.as_priority_class() else {
        return Err(AdmissionError::bad_request(
            PLUGIN_NAME,
            "resource was marked with kind PriorityClass but was unable to be converted",
        ));
    };

    if pc.global_default {
        if let Some(existing_default) = state.default_priority_class() {
            let pc_name = attrs.effective_name(obj);
            if attrs.operation == AdmissionOperation::Create
                || (attrs.operation == AdmissionOperation::Update
                    && existing_default.name != pc_name)
            {
                let msg = format!(
                    "PriorityClass {} is already marked as default. Only one default can exist",
                    existing_default.name
                );
                return Err(AdmissionError::forbidden(
                    PLUGIN_NAME,
                    GroupResource::new("scheduling.k8s.io", "priorityclasses"),
                    pc_name,
                    &msg,
                ));
            }
        }
    }

    Ok(())
}
