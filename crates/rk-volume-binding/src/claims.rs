//! Claim / volume helpers (`storagehelpers`, `pvutil`, `ephemeral`).

use std::collections::BTreeMap;

use rk_api_core::{ObjectReference, PersistentVolume, PersistentVolumeClaim, Pod};
use rk_api_meta::{ObjectMeta, Quantity};
use rk_api_storage::StorageClass;

use crate::consts::{
    ANN_BETA_DEFAULT_STORAGE_CLASS, ANN_BETA_STORAGE_CLASS, ANN_BIND_COMPLETED,
    ANN_BOUND_BY_CONTROLLER, ANN_DEFAULT_STORAGE_CLASS, BINDING_WAIT_FOR_FIRST_CONSUMER,
    RESOURCE_STORAGE, VOLUME_MODE_FILESYSTEM,
};

/// Annotation value, if present.
#[must_use]
pub fn annotation<'a>(meta: &'a ObjectMeta, key: &str) -> Option<&'a str> {
    meta.annotations
        .as_ref()
        .and_then(|a| a.get(key))
        .map(String::as_str)
}

/// `metav1.HasAnnotation`.
#[must_use]
pub fn has_annotation(meta: &ObjectMeta, key: &str) -> bool {
    annotation(meta, key).is_some()
}

/// `metav1.SetMetaDataAnnotation`.
pub fn set_annotation(meta: &mut ObjectMeta, key: &str, value: &str) {
    meta.annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(key.to_owned(), value.to_owned());
}

/// Removes an annotation; `true` if it was present.
pub fn remove_annotation(meta: &mut ObjectMeta, key: &str) -> bool {
    meta.annotations
        .as_mut()
        .is_some_and(|a| a.remove(key).is_some())
}

/// `true` if `meta.finalizers` contains `f`.
#[must_use]
pub fn has_finalizer(meta: &ObjectMeta, f: &str) -> bool {
    meta.finalizers.iter().any(|x| x == f)
}

/// `GetPersistentVolumeClaimClass`: the beta annotation wins, then
/// `spec.storageClassName`, else `""`.
#[must_use]
pub fn claim_class(pvc: &PersistentVolumeClaim) -> &str {
    if let Some(c) = annotation(&pvc.metadata, ANN_BETA_STORAGE_CLASS) {
        return c;
    }
    pvc.spec.storage_class_name.as_deref().unwrap_or("")
}

/// `true` when `pvc` omitted both `spec.storageClassName` (`None`) and the
/// beta storage-class annotation (so it should resolve to the unique default
/// `StorageClass`). An explicit `Some("")` opts out and returns `false`.
#[must_use]
pub fn claim_wants_default_class(pvc: &PersistentVolumeClaim) -> bool {
    pvc.spec.storage_class_name.is_none()
        && annotation(&pvc.metadata, ANN_BETA_STORAGE_CLASS).is_none()
}

/// `true` when `sc` is marked as a default `StorageClass` via
/// `storageclass.kubernetes.io/is-default-class: "true"` (or its beta twin).
#[must_use]
pub fn is_default_storage_class(sc: &StorageClass) -> bool {
    annotation(&sc.metadata, ANN_DEFAULT_STORAGE_CLASS) == Some("true")
        || annotation(&sc.metadata, ANN_BETA_DEFAULT_STORAGE_CLASS) == Some("true")
}

/// Returns the effective default `StorageClass` in `classes` (upstream
/// `pkg/volume/util/storageclass.go` `GetDefaultClass`): among classes marked
/// default, the most recently created one (`creationTimestamp` descending),
/// breaking ties by lexicographically smallest `metadata.name`.
#[must_use]
pub fn default_storage_class<'a, I>(classes: I) -> Option<&'a StorageClass>
where
    I: IntoIterator<Item = &'a StorageClass>,
{
    classes
        .into_iter()
        .filter(|sc| is_default_storage_class(sc))
        .min_by(|a, b| {
            b.metadata
                .creation_timestamp
                .cmp(&a.metadata.creation_timestamp)
                .then_with(|| a.metadata.name.cmp(&b.metadata.name))
        })
}

/// `GetPersistentVolumeClass`: the beta annotation wins, then
/// `spec.storageClassName`.
#[must_use]
pub fn pv_class(pv: &PersistentVolume) -> &str {
    if let Some(c) = annotation(&pv.metadata, ANN_BETA_STORAGE_CLASS) {
        return c;
    }
    &pv.spec.storage_class_name
}

fn storage_nanos(map: Option<&BTreeMap<String, Quantity>>) -> i128 {
    map.and_then(|m| m.get(RESOURCE_STORAGE))
        .and_then(Quantity::as_nanos_i128)
        .unwrap_or(0)
}

/// Exact requested storage of `pvc` in nano-units (`0` when absent).
#[must_use]
pub fn claim_request_nanos(pvc: &PersistentVolumeClaim) -> i128 {
    storage_nanos(pvc.spec.resources.requests.as_ref())
}

/// Exact storage capacity of `pv` in nano-units (`0` when absent).
#[must_use]
pub fn pv_capacity_nanos(pv: &PersistentVolume) -> i128 {
    storage_nanos(pv.spec.capacity.as_ref())
}

/// `CheckAccessModes`: every requested mode is offered by the volume.
#[must_use]
pub fn access_modes_satisfied(pvc: &PersistentVolumeClaim, pv: &PersistentVolume) -> bool {
    pvc.spec
        .access_modes
        .iter()
        .all(|m| pv.spec.access_modes.iter().any(|v| v == m))
}

/// `CheckVolumeModeMismatches` (unset = `Filesystem`).
#[must_use]
pub fn volume_mode_mismatch(pvc: &PersistentVolumeClaim, pv: &PersistentVolume) -> bool {
    let want = pvc
        .spec
        .volume_mode
        .as_deref()
        .unwrap_or(VOLUME_MODE_FILESYSTEM);
    let have = pv
        .spec
        .volume_mode
        .as_deref()
        .unwrap_or(VOLUME_MODE_FILESYSTEM);
    want != have
}

/// `VolumeAttributesClass` compatibility (unset ≡ `""`).
#[must_use]
pub fn attributes_class_matches(pvc: &PersistentVolumeClaim, pv: &PersistentVolume) -> bool {
    pvc.spec
        .volume_attributes_class_name
        .as_deref()
        .unwrap_or("")
        == pv
            .spec
            .volume_attributes_class_name
            .as_deref()
            .unwrap_or("")
}

/// `IsVolumeBoundToClaim`: `claimRef` names `pvc` and its UID is empty
/// (pre-bound by name) or equal to the claim's.
#[must_use]
pub fn is_volume_bound_to_claim(pv: &PersistentVolume, pvc: &PersistentVolumeClaim) -> bool {
    pv.spec.claim_ref.as_deref().is_some_and(|r| {
        r.name == pvc.metadata.name
            && r.namespace == pvc.metadata.namespace
            && (r.uid.is_empty() || r.uid == pvc.metadata.uid)
    })
}

/// `isPVCFullyBound`: `spec.volumeName` set and `bind-completed` annotated.
#[must_use]
pub fn is_claim_fully_bound(pvc: &PersistentVolumeClaim) -> bool {
    !pvc.spec.volume_name.is_empty() && has_annotation(&pvc.metadata, ANN_BIND_COMPLETED)
}

/// `IsDelayBindingMode`: the claim's class exists and is
/// `WaitForFirstConsumer` (no class, an unknown class or an unset mode —
/// the API default — mean `Immediate`).
#[must_use]
pub fn is_delay_binding_mode(class: Option<&StorageClass>) -> bool {
    class
        .and_then(|c| c.volume_binding_mode.as_deref())
        .is_some_and(|m| m == BINDING_WAIT_FOR_FIRST_CONSUMER)
}

/// `reference.GetReference(claim)`.
#[must_use]
pub fn claim_reference(pvc: &PersistentVolumeClaim) -> ObjectReference {
    ObjectReference {
        kind: "PersistentVolumeClaim".to_owned(),
        namespace: pvc.metadata.namespace.clone(),
        name: pvc.metadata.name.clone(),
        uid: pvc.metadata.uid.clone(),
        api_version: "v1".to_owned(),
        resource_version: pvc.metadata.resource_version.clone(),
        field_path: String::new(),
    }
}

/// `GetBindVolumeToClaim`: a copy of `pv` whose `claimRef` points at `pvc`
/// (with its UID), annotated `bound-by-controller` when the controller (not
/// a user pre-binding) established the link. Returns `(copy, dirty)`.
#[must_use]
pub fn bind_volume_to_claim(
    pv: &PersistentVolume,
    pvc: &PersistentVolumeClaim,
) -> (PersistentVolume, bool) {
    let by_controller = !is_volume_bound_to_claim(pv, pvc);
    let mut out = pv.clone();
    let mut dirty = false;
    let current = pv.spec.claim_ref.as_deref().is_some_and(|r| {
        r.name == pvc.metadata.name
            && r.namespace == pvc.metadata.namespace
            && r.uid == pvc.metadata.uid
    });
    if !current {
        out.spec.claim_ref = Some(Box::new(claim_reference(pvc)));
        dirty = true;
    }
    if by_controller && !has_annotation(&out.metadata, ANN_BOUND_BY_CONTROLLER) {
        set_annotation(&mut out.metadata, ANN_BOUND_BY_CONTROLLER, "yes");
        dirty = true;
    }
    (out, dirty)
}

/// `bindClaimToVolume` (object half): a copy of `pvc` with
/// `spec.volumeName = pv`, `bind-completed` and (when the controller chose
/// the volume) `bound-by-controller`. Returns `(copy, dirty)`.
#[must_use]
pub fn bind_claim_to_volume(
    pvc: &PersistentVolumeClaim,
    pv: &PersistentVolume,
) -> (PersistentVolumeClaim, bool) {
    let mut out = pvc.clone();
    let mut dirty = false;
    let by_controller = pvc.spec.volume_name != pv.metadata.name;
    if by_controller {
        out.spec.volume_name.clone_from(&pv.metadata.name);
        dirty = true;
    }
    if by_controller && !has_annotation(&out.metadata, ANN_BOUND_BY_CONTROLLER) {
        set_annotation(&mut out.metadata, ANN_BOUND_BY_CONTROLLER, "yes");
        dirty = true;
    }
    if !has_annotation(&out.metadata, ANN_BIND_COMPLETED) {
        set_annotation(&mut out.metadata, ANN_BIND_COMPLETED, "yes");
        dirty = true;
    }
    (out, dirty)
}

/// One claim a pod references.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PodClaimName {
    /// PVC name (`<pod>-<volume>` for generic ephemeral volumes).
    pub claim: String,
    /// `true` for a generic ephemeral volume (the PVC must be owned by the pod).
    pub ephemeral: bool,
}

/// `ephemeral.VolumeClaimName` + `podutil` claim enumeration: every PVC the
/// pod's volumes reference, in volume order.
#[must_use]
pub fn pod_claim_names(pod: &Pod) -> Vec<PodClaimName> {
    pod.spec
        .volumes
        .iter()
        .filter_map(|v| {
            if let Some(src) = v.volume_source.persistent_volume_claim.as_deref() {
                return Some(PodClaimName {
                    claim: src.claim_name.clone(),
                    ephemeral: false,
                });
            }
            v.volume_source.ephemeral.as_deref().map(|_| PodClaimName {
                claim: format!("{}-{}", pod.metadata.name, v.name),
                ephemeral: true,
            })
        })
        .collect()
}

/// `ephemeral.VolumeIsForPod`: the generated PVC is controlled by `pod`.
#[must_use]
pub fn claim_is_for_pod(pod: &Pod, pvc: &PersistentVolumeClaim) -> bool {
    pvc.metadata
        .owner_references
        .iter()
        .any(|r| r.controller == Some(true) && r.uid == pod.metadata.uid)
}

/// `true` when `pod` references the claim `name` (in its own namespace).
#[must_use]
pub fn pod_references_claim(pod: &Pod, name: &str) -> bool {
    pod.spec.volumes.iter().any(|v| {
        v.volume_source
            .persistent_volume_claim
            .as_deref()
            .is_some_and(|s| s.claim_name == name)
            || (v.volume_source.ephemeral.is_some()
                && name.len() == pod.metadata.name.len() + 1 + v.name.len()
                && name.starts_with(pod.metadata.name.as_str())
                && name.ends_with(v.name.as_str())
                && name
                    .as_bytes()
                    .get(pod.metadata.name.len())
                    .is_some_and(|b| *b == b'-'))
    })
}

/// `true` for a `Succeeded` / `Failed` pod.
#[must_use]
pub fn pod_is_terminal(pod: &Pod) -> bool {
    pod.status.phase == "Succeeded" || pod.status.phase == "Failed"
}
