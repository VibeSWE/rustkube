//! `DefaultStorageClass` built-in admission plugin.
//!
//! Exact port of upstream Kubernetes v1.37.3
//! `plugin/pkg/admission/storage/storageclass/setdefault/admission.go`:
//!
//! * On `PersistentVolumeClaim` `Create` (no subresource):
//!   - If the claim already specifies a class (`spec.storageClassName` is
//!     `Some(...)` — including `Some("")`, which explicitly opts out of
//!     defaulting — OR the beta annotation
//!     `volume.beta.kubernetes.io/storage-class` is present), do nothing.
//!   - Otherwise look up the cluster's default `StorageClass` via
//!     [`ClusterStateLookup::default_storage_class`] (marked by
//!     `storageclass.kubernetes.io/is-default-class: "true"` or its beta
//!     equivalent, newest `creationTimestamp` first then name ascending) and
//!     set `spec.storageClassName`.

use rk_api_core::PersistentVolumeClaim;

use crate::lookup::ClusterStateLookup;
use crate::object::{AdmissionAttributes, AdmissionObject, AdmissionOperation};

/// Canonical upstream plugin name.
pub const PLUGIN_NAME: &str = "DefaultStorageClass";

/// Legacy PVC annotation naming a StorageClass (`v1.BetaStorageClassAnnotation`).
pub const BETA_STORAGE_CLASS_ANNOTATION: &str = "volume.beta.kubernetes.io/storage-class";

/// GA StorageClass default annotation (`storageclass.kubernetes.io/is-default-class`).
pub const IS_DEFAULT_STORAGE_CLASS_ANNOTATION: &str = "storageclass.kubernetes.io/is-default-class";

/// Beta StorageClass default annotation (`storageclass.beta.kubernetes.io/is-default-class`).
pub const BETA_IS_DEFAULT_STORAGE_CLASS_ANNOTATION: &str =
    "storageclass.beta.kubernetes.io/is-default-class";

/// `helper.PersistentVolumeClaimHasClass`: `true` if the claim sets either the
/// beta storage-class annotation or `spec.storageClassName` (even `Some("")`).
#[must_use]
pub fn pvc_has_class(pvc: &PersistentVolumeClaim) -> bool {
    if pvc
        .metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(BETA_STORAGE_CLASS_ANNOTATION))
    {
        return true;
    }
    pvc.spec.storage_class_name.is_some()
}

/// `helper.GetPersistentVolumeClaimClass`: beta annotation first, then
/// `spec.storageClassName`, else `""`.
#[must_use]
pub fn get_pvc_class(pvc: &PersistentVolumeClaim) -> &str {
    if let Some(class) = pvc
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(BETA_STORAGE_CLASS_ANNOTATION))
    {
        return class.as_str();
    }
    pvc.spec.storage_class_name.as_deref().unwrap_or("")
}

/// Mutating phase of `DefaultStorageClass`.
pub fn mutate(
    attrs: &AdmissionAttributes,
    obj: &mut AdmissionObject,
    state: &dyn ClusterStateLookup,
) {
    if attrs.operation != AdmissionOperation::Create
        || attrs.has_subresource()
        || !attrs.gvr.group.is_empty()
        || attrs.gvr.resource != "persistentvolumeclaims"
    {
        return;
    }
    let Some(pvc) = obj.as_pvc_mut() else {
        return;
    };
    if pvc_has_class(pvc) {
        return;
    }
    if let Some(def) = state.default_storage_class() {
        pvc.spec.storage_class_name = Some(def.name);
    }
}
