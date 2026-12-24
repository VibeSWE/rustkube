//! `RuntimeClass` built-in admission plugin.
//!
//! Exact port of upstream Kubernetes v1.38
//! `plugin/pkg/admission/runtimeclass/admission.go` and
//! `pkg/util/tolerations/tolerations.go`:
//!
//! * **Phase 1 (Mutating, `Pod` `Create`, no subresource):**
//!   - If `pod.spec.runtimeClassName` is `None` or empty, do nothing.
//!   - Look up the named `RuntimeClass` in [`ClusterStateLookup`]; if absent,
//!     reject with `403 Forbidden`.
//!   - Apply `runtimeClass.overhead.podFixed` to `pod.spec.overhead` (rejecting
//!     if the Pod already specifies a non-empty `overhead` that semantically
//!     differs).
//!   - Merge `runtimeClass.scheduling.nodeSelector` into `pod.spec.nodeSelector`
//!     (rejecting on conflicting values for the same key) and merge
//!     `runtimeClass.scheduling.tolerations` into `pod.spec.tolerations` via
//!     upstream's `MergeTolerations`.
//! * **Phase 2 (Validating, `Pod` `Create`, no subresource):**
//!   - Verify `pod.spec.overhead` matches the selected `RuntimeClass`'s
//!     `overhead.podFixed`, and reject a non-empty `pod.spec.overhead` when
//!     no `RuntimeClass` (or no `RuntimeClass.overhead`) is defined.

use std::collections::BTreeMap;

use rk_api_core::{Pod, Toleration};
use rk_api_meta::semantic::semantic_eq;
use rk_api_meta::{GroupResource, Quantity};

use crate::chain::StateNeeds;
use crate::error::AdmissionError;
use crate::lookup::{ClusterStateLookup, RuntimeClassInfo};
use crate::object::{AdmissionAttributes, AdmissionObject, AdmissionOperation};

/// Canonical upstream plugin name.
pub const PLUGIN_NAME: &str = "RuntimeClass";

fn should_ignore(attrs: &AdmissionAttributes) -> bool {
    attrs.operation != AdmissionOperation::Create
        || attrs.has_subresource()
        || !attrs.gvr.group.is_empty()
        || attrs.gvr.resource != "pods"
}

/// The [`StateNeeds`] of `RuntimeClass` (same in both phases): the Pod's
/// `RuntimeClass` on a main-resource Pod `Create`.
#[must_use]
pub fn state_needs(attrs: &AdmissionAttributes) -> StateNeeds {
    StateNeeds {
        runtime_class: !should_ignore(attrs),
        ..StateNeeds::NONE
    }
}

fn lookup_class(
    attrs: &AdmissionAttributes,
    pod: &Pod,
    state: &dyn ClusterStateLookup,
) -> Result<Option<RuntimeClassInfo>, AdmissionError> {
    let name = pod.spec.runtime_class_name.as_deref().unwrap_or_default();
    if name.is_empty() {
        return Ok(None);
    }
    let Some(rc) = state.get_runtime_class(name) else {
        let pod_name = if !attrs.name.is_empty() {
            attrs.name.as_str()
        } else {
            pod.metadata.name.as_str()
        };
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name,
            &format!("pod rejected: RuntimeClass {name:?} not found"),
        ));
    };
    Ok(Some(rc))
}

fn pod_name<'a>(attrs: &'a AdmissionAttributes, pod: &'a Pod) -> &'a str {
    if !attrs.name.is_empty() {
        attrs.name.as_str()
    } else {
        pod.metadata.name.as_str()
    }
}

/// Phase 1 (Mutating) of `RuntimeClass`.
pub fn mutate(
    attrs: &AdmissionAttributes,
    obj: &mut AdmissionObject,
    state: &dyn ClusterStateLookup,
) -> Result<(), AdmissionError> {
    if should_ignore(attrs) {
        return Ok(());
    }
    let Some(pod) = obj.as_pod_mut() else {
        return Ok(());
    };
    let Some(rc) = lookup_class(attrs, pod, state)? else {
        return Ok(());
    };
    set_overhead(attrs, pod, &rc)?;
    set_scheduling(attrs, pod, &rc)?;
    Ok(())
}

/// Phase 2 (Validating) of `RuntimeClass`.
pub fn validate(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    state: &dyn ClusterStateLookup,
) -> Result<(), AdmissionError> {
    if should_ignore(attrs) {
        return Ok(());
    }
    let Some(pod) = obj.as_pod() else {
        return Ok(());
    };
    let rc = lookup_class(attrs, pod, state)?;
    validate_overhead(attrs, pod, rc.as_ref())
}

fn set_overhead(
    attrs: &AdmissionAttributes,
    pod: &mut Pod,
    rc: &RuntimeClassInfo,
) -> Result<(), AdmissionError> {
    if !rc.has_overhead {
        return Ok(());
    }
    let pod_has_entries = pod.spec.overhead.as_ref().is_some_and(|m| !m.is_empty());
    if pod_has_entries && !semantic_eq(&rc.overhead_pod_fixed, &pod.spec.overhead) {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name(attrs, pod),
            "pod rejected: Pod's Overhead doesn't match RuntimeClass's defined Overhead",
        ));
    }
    pod.spec.overhead.clone_from(&rc.overhead_pod_fixed);
    Ok(())
}

fn set_scheduling(
    attrs: &AdmissionAttributes,
    pod: &mut Pod,
    rc: &RuntimeClassInfo,
) -> Result<(), AdmissionError> {
    if !rc.has_scheduling {
        return Ok(());
    }
    if let Some(rc_sel) = rc.node_selector.as_ref() {
        let name = pod_name(attrs, pod).to_owned();
        match pod.spec.node_selector.as_mut() {
            None => {
                pod.spec.node_selector = Some(rc_sel.clone());
            }
            Some(pod_sel) => {
                for (key, rc_val) in rc_sel {
                    if let Some(pod_val) = pod_sel.get(key) {
                        if pod_val != rc_val {
                            return Err(AdmissionError::forbidden(
                                PLUGIN_NAME,
                                GroupResource::new("", "pods"),
                                &name,
                                &format!(
                                    "conflict: runtimeClass.scheduling.nodeSelector[{key}] = {rc_val}; pod.spec.nodeSelector[{key}] = {pod_val}"
                                ),
                            ));
                        }
                    }
                    pod_sel.insert(key.clone(), rc_val.clone());
                }
            }
        }
    }
    if !rc.tolerations.is_empty() {
        pod.spec.tolerations = merge_tolerations(&pod.spec.tolerations, &rc.tolerations);
    }
    Ok(())
}

fn validate_overhead(
    attrs: &AdmissionAttributes,
    pod: &Pod,
    rc: Option<&RuntimeClassInfo>,
) -> Result<(), AdmissionError> {
    let is_set = |list: &Option<BTreeMap<String, Quantity>>| {
        list.as_ref().is_some_and(|list| !list.is_empty())
    };
    if let Some(rc) = rc.filter(|r| r.has_overhead && is_set(&r.overhead_pod_fixed)) {
        if !semantic_eq(&rc.overhead_pod_fixed, &pod.spec.overhead) {
            return Err(AdmissionError::forbidden(
                PLUGIN_NAME,
                GroupResource::new("", "pods"),
                pod_name(attrs, pod),
                "pod rejected: Pod's Overhead doesn't match RuntimeClass's defined Overhead",
            ));
        }
    } else if is_set(&pod.spec.overhead) {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name(attrs, pod),
            "pod rejected: Pod Overhead set without corresponding RuntimeClass defined Overhead",
        ));
    }
    Ok(())
}

/// Port of upstream `pkg/util/tolerations.MergeTolerations`.
///
/// Merges `first` and `second`, discarding any toleration subsumed by a
/// superset toleration. When two tolerations are equal, the earlier one wins.
#[must_use]
pub fn merge_tolerations(first: &[Toleration], second: &[Toleration]) -> Vec<Toleration> {
    let mut all = Vec::with_capacity(first.len().saturating_add(second.len()));
    all.extend_from_slice(first);
    all.extend_from_slice(second);
    let mut merged: Vec<Toleration> = Vec::with_capacity(all.len());

    'next: for (i, t) in all.iter().enumerate() {
        for t2 in &merged {
            if is_superset(t2, t) {
                continue 'next;
            }
        }
        if let Some(rest) = all.get(i + 1..) {
            for t2 in rest {
                if t != t2 && is_superset(t2, t) {
                    continue 'next;
                }
            }
        }
        merged.push(t.clone());
    }
    merged
}

/// Port of upstream `pkg/util/tolerations.isSuperset`.
fn is_superset(ss: &Toleration, t: &Toleration) -> bool {
    if t == ss {
        return true;
    }
    if t.key != ss.key && (!ss.key.is_empty() || ss.operator != "Exists") {
        return false;
    }
    if t.effect != ss.effect && !ss.effect.is_empty() {
        return false;
    }
    if ss.effect == "NoExecute" {
        if let Some(ss_secs) = ss.toleration_seconds {
            match t.toleration_seconds {
                None => return false,
                Some(t_secs) if t_secs > ss_secs => return false,
                Some(_) => {}
            }
        }
    }
    match ss.operator.as_str() {
        "Equal" | "" => (t.operator == "Equal" || t.operator.is_empty()) && t.value == ss.value,
        "Exists" => true,
        _ => false,
    }
}
