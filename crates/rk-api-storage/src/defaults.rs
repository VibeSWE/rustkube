//! `storage.k8s.io/v1` defaulting: ports of
//! `k8s.io/kubernetes/pkg/apis/storage/v1` `SetDefaults_StorageClass`,
//! `SetDefaults_CSIDriver` and the generated
//! `SetObjectDefaults_VolumeAttachment` (Kubernetes v1.37.3; `SELinuxMountReadWriteOncePod`
//! is GA and `VolumeLimitScaling` beta-on, so both gated defaults apply).
//!
//! Every `apply_defaults_*` function is idempotent and only fills unset
//! fields.

use crate::storage_v1::{CSIDriver, StorageClass, VolumeAttachment};

fn set_if_none<T>(slot: &mut Option<T>, value: T) {
    if slot.is_none() {
        *slot = Some(value);
    }
}

/// `SetDefaults_StorageClass`: `reclaimPolicy: Delete`,
/// `volumeBindingMode: Immediate`.
pub fn apply_defaults_storage_class(sc: &mut StorageClass) {
    sc.reclaim_policy.get_or_insert_with(|| "Delete".to_owned());
    sc.volume_binding_mode
        .get_or_insert_with(|| "Immediate".to_owned());
}

/// `SetDefaults_CSIDriver`: `attachRequired: true`, `podInfoOnMount: false`,
/// `storageCapacity: false`, `fsGroupPolicy: ReadWriteOnceWithFSType`,
/// `volumeLifecycleModes: [Persistent]`, `requiresRepublish: false`,
/// `seLinuxMount: false`, `preventPodSchedulingIfMissing: false`.
pub fn apply_defaults_csi_driver(d: &mut CSIDriver) {
    let spec = &mut d.spec;
    set_if_none(&mut spec.attach_required, true);
    set_if_none(&mut spec.pod_info_on_mount, false);
    set_if_none(&mut spec.storage_capacity, false);
    spec.fs_group_policy
        .get_or_insert_with(|| "ReadWriteOnceWithFSType".to_owned());
    if spec.volume_lifecycle_modes.is_empty() {
        spec.volume_lifecycle_modes.push("Persistent".to_owned());
    }
    set_if_none(&mut spec.requires_republish, false);
    set_if_none(&mut spec.se_linux_mount, false);
    set_if_none(&mut spec.prevent_pod_scheduling_if_missing, false);
}

/// `SetObjectDefaults_VolumeAttachment`: the nested defaults of
/// `spec.source.inlineVolumeSpec`.
pub fn apply_defaults_volume_attachment(va: &mut VolumeAttachment) {
    if let Some(spec) = va.spec.source.inline_volume_spec.as_deref_mut() {
        rk_api_core::defaults::apply_defaults_inline_persistent_volume_spec(spec);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_class_defaults_are_idempotent() {
        let mut sc = StorageClass::default();
        apply_defaults_storage_class(&mut sc);
        assert_eq!(sc.reclaim_policy.as_deref(), Some("Delete"));
        assert_eq!(sc.volume_binding_mode.as_deref(), Some("Immediate"));
        sc.reclaim_policy = Some("Retain".to_owned());
        apply_defaults_storage_class(&mut sc);
        assert_eq!(sc.reclaim_policy.as_deref(), Some("Retain"));
    }

    #[test]
    fn csi_driver_defaults_match_upstream() {
        let mut d = CSIDriver::default();
        apply_defaults_csi_driver(&mut d);
        assert_eq!(d.spec.attach_required, Some(true));
        assert_eq!(d.spec.pod_info_on_mount, Some(false));
        assert_eq!(d.spec.storage_capacity, Some(false));
        assert_eq!(
            d.spec.fs_group_policy.as_deref(),
            Some("ReadWriteOnceWithFSType")
        );
        assert_eq!(d.spec.volume_lifecycle_modes, ["Persistent"]);
        assert_eq!(d.spec.requires_republish, Some(false));
        assert_eq!(d.spec.se_linux_mount, Some(false));
        assert_eq!(d.spec.prevent_pod_scheduling_if_missing, Some(false));
        let once = d.clone();
        apply_defaults_csi_driver(&mut d);
        assert_eq!(d, once);
    }
}
