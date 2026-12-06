//! `storage.k8s.io/v1` defaulting: port of `SetDefaults_StorageClass`
//! (Kubernetes v1.37.3); mirrors the `StorageClass` rows of
//! [`crate::storage_v1::DEFAULTS`] (the `CSIDriverSpec` rows belong to a
//! kind `rk-apiserver` does not serve yet).

use crate::storage_v1::StorageClass;

/// `SetDefaults_StorageClass`: `reclaimPolicy: Delete`,
/// `volumeBindingMode: Immediate`. Idempotent.
pub fn apply_defaults_storage_class(sc: &mut StorageClass) {
    if sc.reclaim_policy.is_none() {
        sc.reclaim_policy = Some("Delete".to_owned());
    }
    if sc.volume_binding_mode.is_none() {
        sc.volume_binding_mode = Some("Immediate".to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_class_defaults_match_upstream() {
        let mut sc = StorageClass::default();
        apply_defaults_storage_class(&mut sc);
        assert_eq!(sc.reclaim_policy.as_deref(), Some("Delete"));
        assert_eq!(sc.volume_binding_mode.as_deref(), Some("Immediate"));
        sc.reclaim_policy = Some("Retain".to_owned());
        let once = sc.clone();
        apply_defaults_storage_class(&mut sc);
        assert_eq!(sc, once);
    }
}
