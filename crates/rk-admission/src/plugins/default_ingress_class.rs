//! `DefaultIngressClass` built-in mutating admission plugin.
//!
//! Mirrors upstream
//! `k8s.io/kubernetes/plugin/pkg/admission/network/defaultingressclass/admission.go`:
//! * Runs in Phase 1 (**Mutating**) on `networking.k8s.io/ingresses` `Create`
//!   requests (empty subresource only).
//! * If `spec.ingressClassName` is already set (including `Some("")`) OR the
//!   legacy annotation `kubernetes.io/ingress.class` is present (any value),
//!   leaves the `Ingress` unchanged.
//! * Otherwise searches cluster `networking.k8s.io/v1` `IngressClass` objects
//!   carrying `ingressclass.kubernetes.io/is-default-class: "true"`.
//! * When multiple default `IngressClass`es exist, picks the one with the newest
//!   `metadata.creationTimestamp`, breaking ties by lowest lexicographical
//!   `metadata.name`.
//! * When no default `IngressClass` exists, passes through unchanged.
//! * Strictly idempotent: a second call sees `spec.ingressClassName.is_some()`
//!   and is a no-op.

use crate::error::AdmissionError;
use crate::lookup::{ClusterStateLookup, IngressClassInfo};
use crate::object::{AdmissionAttributes, AdmissionObject, AdmissionOperation};

/// Canonical upstream plugin name.
pub const PLUGIN_NAME: &str = "DefaultIngressClass";

/// Legacy Ingress class annotation (`kubernetes.io/ingress.class`).
pub const ANNOTATION_INGRESS_CLASS: &str = "kubernetes.io/ingress.class";

/// Default `IngressClass` annotation (`ingressclass.kubernetes.io/is-default-class`).
pub const ANNOTATION_IS_DEFAULT_INGRESS_CLASS: &str =
    crate::lookup::ANNOTATION_IS_DEFAULT_INGRESS_CLASS;

const NETWORKING_GROUP: &str = "networking.k8s.io";
const INGRESSES_RESOURCE: &str = "ingresses";

/// Selects the default `IngressClass` using upstream tie-breaking:
/// newest `creationTimestamp` first, then lowest lexicographical `name`.
#[must_use]
pub fn select_default_ingress_class(classes: &[IngressClassInfo]) -> Option<&IngressClassInfo> {
    classes
        .iter()
        .filter(|class| class.is_default)
        .min_by(|a, b| {
            b.creation_timestamp
                .cmp(&a.creation_timestamp)
                .then_with(|| a.name.cmp(&b.name))
        })
}

/// Mutating phase of `DefaultIngressClass`.
///
/// # Errors
/// Returns `500 InternalError` if a `networking.k8s.io/ingresses` `Create`
/// request carries a non-`Ingress` [`AdmissionObject`], matching upstream
/// `errors.NewInternalError`.
pub fn mutate(
    attrs: &AdmissionAttributes,
    obj: &mut AdmissionObject,
    state: &dyn ClusterStateLookup,
) -> Result<(), AdmissionError> {
    if attrs.operation != AdmissionOperation::Create {
        return Ok(());
    }
    if attrs.gvr.group != NETWORKING_GROUP
        || attrs.gvr.resource != INGRESSES_RESOURCE
        || attrs.has_subresource()
    {
        return Ok(());
    }

    let Some(ingress) = obj.as_ingress_mut() else {
        return Err(AdmissionError::internal(
            PLUGIN_NAME,
            "Expected Ingress resource",
        ));
    };

    // IngressClassName field has been set (even if empty string ""), no default needed.
    if ingress.spec.ingress_class_name.is_some() {
        return Ok(());
    }

    // Legacy `kubernetes.io/ingress.class` annotation present (any value), no default needed.
    if ingress
        .metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(ANNOTATION_INGRESS_CLASS))
    {
        return Ok(());
    }

    let classes = state.list_ingress_classes();
    if let Some(default_class) = select_default_ingress_class(&classes) {
        ingress.spec.ingress_class_name = Some(default_class.name.clone());
    }

    Ok(())
}
