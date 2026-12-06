//! `StorageObjectInUseProtection` built-in admission plugin.
//!
//! Mirrors upstream
//! `k8s.io/kubernetes/plugin/pkg/admission/storage/storageobjectinuseprotection`:
//! * On `PersistentVolumeClaim` `Create`, adds the
//!   `kubernetes.io/pvc-protection` finalizer.
//! * On `PersistentVolume` `Create`, adds the `kubernetes.io/pv-protection`
//!   finalizer.
//! * On `storage.k8s.io` `VolumeAttributesClass` `Create`, adds the
//!   `kubernetes.io/vac-protection` finalizer.
//!
//! The finalizer is therefore present from the object's very first
//! revision: an object deleted before its protection controller's first
//! reconcile can never vanish while still in use. The protection controllers
//! keep their own add-finalizer path (objects created while the plugin was
//! disabled) and remain the only component that ever removes the finalizers.
//!
//! Enabled by default in [`crate::AdmissionConfig::all`] (matching upstream
//! `DefaultOffAdmissionPlugins`). Strictly idempotent; `Update`, `Delete` and
//! subresource requests are untouched.

use crate::object::{AdmissionAttributes, AdmissionObject, AdmissionOperation};

/// Canonical upstream plugin name.
pub const PLUGIN_NAME: &str = "StorageObjectInUseProtection";

/// Finalizer protecting a `PersistentVolumeClaim` in use by a pod.
pub const PVC_PROTECTION_FINALIZER: &str = "kubernetes.io/pvc-protection";

/// Finalizer protecting a `PersistentVolume` bound to a claim.
pub const PV_PROTECTION_FINALIZER: &str = "kubernetes.io/pv-protection";

/// Finalizer protecting a `VolumeAttributesClass` referenced by a PV or PVC.
pub const VAC_PROTECTION_FINALIZER: &str = "kubernetes.io/vac-protection";

/// The finalizer `StorageObjectInUseProtection` adds for `(group, resource)`,
/// if any.
#[must_use]
pub fn finalizer_for(group: &str, resource: &str) -> Option<&'static str> {
    match (group, resource) {
        ("", "persistentvolumeclaims") => Some(PVC_PROTECTION_FINALIZER),
        ("", "persistentvolumes") => Some(PV_PROTECTION_FINALIZER),
        ("storage.k8s.io", "volumeattributesclasses") => Some(VAC_PROTECTION_FINALIZER),
        _ => None,
    }
}

/// Mutating phase of `StorageObjectInUseProtection`.
pub fn mutate(attrs: &AdmissionAttributes, obj: &mut AdmissionObject) {
    if attrs.operation != AdmissionOperation::Create || attrs.has_subresource() {
        return;
    }
    let Some(finalizer) = finalizer_for(&attrs.gvr.group, &attrs.gvr.resource) else {
        return;
    };
    let meta = obj.metadata_mut();
    if !meta.finalizers.iter().any(|f| f == finalizer) {
        meta.finalizers.push(finalizer.to_owned());
    }
}
