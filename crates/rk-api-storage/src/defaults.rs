//! `storage.k8s.io/v1` defaulting: ports of
//! `k8s.io/kubernetes/pkg/apis/storage/v1` `SetDefaults_StorageClass` and
//! `SetDefaults_CSIDriver` (Kubernetes v1.37.3; `SELinuxMountReadWriteOncePod`
//! is GA and `VolumeLimitScaling` beta-on, so both gated defaults apply).
//!
//! Every `apply_defaults_*` function is idempotent and only fills unset
//! fields.

use crate::storage_v1::{CSIDriver, StorageClass};

fn set_if_none<T>(slot: &mut Option<T>, value: T) {
    if slot.is_none() {
        *slot = Some(value);
    }
}

/// `SetDefaults_StorageClass`: `reclaimPolicy: Delete`,
/// `volumeBindingMode: Immediate`.
pub fn apply_defaults_storage_class(sc: &mut StorageClass) {
    set_if_none(&mut sc.reclaim_policy, "Delete".to_owned());
    set_if_none(&mut sc.volume_binding_mode, "Immediate".to_owned());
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
    set_if_none(
        &mut spec.fs_group_policy,
        "ReadWriteOnceWithFSType".to_owned(),
    );
    if spec.volume_lifecycle_modes.is_empty() {
        spec.volume_lifecycle_modes.push("Persistent".to_owned());
    }
    set_if_none(&mut spec.requires_republish, false);
    set_if_none(&mut spec.se_linux_mount, false);
    set_if_none(&mut spec.prevent_pod_scheduling_if_missing, false);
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
