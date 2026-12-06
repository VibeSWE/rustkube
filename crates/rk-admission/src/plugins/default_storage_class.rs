//! `DefaultStorageClass` built-in admission plugin.
//!
//! Mirrors upstream
//! `k8s.io/kubernetes/plugin/pkg/admission/storage/storageclass/setdefault`:
//! * On `PersistentVolumeClaim` `Create` (main resource only), when
//!   `spec.storageClassName` is omitted (`None`) **and** the legacy
//!   `volume.beta.kubernetes.io/storage-class` annotation is absent, sets
//!   `spec.storageClassName` to the cluster's effective default `StorageClass`
//!   (if one exists).
//! * Strictly preserves explicit `spec.storageClassName: Some("")` opt-out,
//!   any explicit class name, and any legacy beta storage-class annotation.
//! * Strictly idempotent; `Update`, `Delete` and subresource requests are
//!   untouched.

use crate::lookup::ClusterStateLookup;
use crate::object::{AdmissionAttributes, AdmissionObject, AdmissionOperation};

/// Canonical upstream plugin name.
pub const PLUGIN_NAME: &str = "DefaultStorageClass";

/// Legacy storage-class annotation that suppresses default class assignment
/// whenever present (even if empty).
const BETA_STORAGE_CLASS_ANNOTATION: &str = "volume.beta.kubernetes.io/storage-class";

/// Mutating phase of `DefaultStorageClass`.
pub fn mutate(
    attrs: &AdmissionAttributes,
    obj: &mut AdmissionObject,
    state: &dyn ClusterStateLookup,
) {
    if attrs.operation != AdmissionOperation::Create || attrs.has_subresource() {
        return;
    }
    if !attrs.gvr.group.is_empty() || attrs.gvr.resource != "persistentvolumeclaims" {
        return;
    }
    let Some(pvc) = obj.as_pvc_mut() else {
        return;
    };
    if pvc.spec.storage_class_name.is_some() {
        return;
    }
    if pvc
        .metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(BETA_STORAGE_CLASS_ANNOTATION))
    {
        return;
    }
    if let Some(default_class) = state.default_storage_class() {
        if !default_class.is_empty() {
            pvc.spec.storage_class_name = Some(default_class);
        }
    }
}
