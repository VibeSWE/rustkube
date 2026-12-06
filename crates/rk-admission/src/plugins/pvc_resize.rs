//! `PersistentVolumeClaimResize` built-in validating admission plugin.
//!
//! Exact port of upstream Kubernetes v1.37.3
//! `plugin/pkg/admission/storage/persistentvolume/resize/admission.go`:
//!
//! * On `PersistentVolumeClaim` `Update` (no subresource):
//!   - If `spec.resources.requests["storage"]` did not increase relative to
//!     the stored claim, allow.
//!   - If the stored claim is not in `status.phase == "Bound"`, reject with
//!     `403 Forbidden`: `"Only bound persistent volume claims can be expanded"`.
//!   - Otherwise resolve the claim's StorageClass (which must be non-empty and
//!     unchanged) from [`ClusterStateLookup::get_storage_class`] and require
//!     `allowVolumeExpansion == true`.

use rk_api_core::PersistentVolumeClaim;
use rk_api_meta::{GroupResource, Quantity};

use crate::error::AdmissionError;
use crate::lookup::ClusterStateLookup;
use crate::object::{AdmissionAttributes, AdmissionObject, AdmissionOperation};
use crate::plugins::default_storage_class::get_pvc_class;

/// Canonical upstream plugin name.
pub const PLUGIN_NAME: &str = "PersistentVolumeClaimResize";

fn storage_request(pvc: &PersistentVolumeClaim) -> Quantity {
    pvc.spec
        .resources
        .requests
        .as_ref()
        .and_then(|r| r.get("storage"))
        .cloned()
        .unwrap_or_default()
}

fn allow_resize(
    pvc: &PersistentVolumeClaim,
    old_pvc: &PersistentVolumeClaim,
    state: &dyn ClusterStateLookup,
) -> bool {
    let class = get_pvc_class(pvc);
    let old_class = get_pvc_class(old_pvc);
    if class.is_empty() || old_class.is_empty() || class != old_class {
        return false;
    }
    state
        .get_storage_class(class)
        .is_some_and(|sc| sc.allow_volume_expansion)
}

/// Validating phase of `PersistentVolumeClaimResize`.
pub fn validate(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    old_obj: Option<&AdmissionObject>,
    state: &dyn ClusterStateLookup,
) -> Result<(), AdmissionError> {
    if attrs.operation != AdmissionOperation::Update
        || attrs.has_subresource()
        || !attrs.gvr.group.is_empty()
        || attrs.gvr.resource != "persistentvolumeclaims"
    {
        return Ok(());
    }
    let (Some(pvc), Some(old_pvc)) = (obj.as_pvc(), old_obj.and_then(AdmissionObject::as_pvc))
    else {
        return Ok(());
    };
    let old_size = storage_request(old_pvc);
    let new_size = storage_request(pvc);
    if new_size.cmp(&old_size).is_le() {
        return Ok(());
    }
    let name = if !attrs.name.is_empty() {
        attrs.name.as_str()
    } else {
        pvc.metadata.name.as_str()
    };
    if old_pvc.status.phase != "Bound" {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "persistentvolumeclaims"),
            name,
            "Only bound persistent volume claims can be expanded",
        ));
    }
    if !allow_resize(pvc, old_pvc, state) {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "persistentvolumeclaims"),
            name,
            "only dynamically provisioned pvc can be resized and the storageclass that provisions the pvc must support resize",
        ));
    }
    Ok(())
}
