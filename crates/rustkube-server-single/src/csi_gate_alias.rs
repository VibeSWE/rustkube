//! Identical-source live PV alias helpers for [`crate::csi_gate`].

use std::collections::{BTreeMap, BTreeSet};

use rk_client_api::{GetOptions, NamespaceScope, RequestContext, RkClient};
use rk_kubelet::api::PvObj;
use rk_kubelet::volumes::{CsiVolume, SecretRef};

/// CSI source fields that must match across two distinct PVs sharing one
/// `(driver, volumeHandle)` on the same node so neither PV can alter the
/// other's credentials, filesystem settings, or mount mode (`RC16FC-02-C`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CsiSourceKey {
    stage_ref: Option<SecretRef>,
    publish_ref: Option<SecretRef>,
    fs_type: String,
    volume_attributes: BTreeMap<String, String>,
    block: bool,
    access_modes: BTreeSet<String>,
}

impl CsiSourceKey {
    /// Extracts the compatibility key from a resolved kubelet CSI volume.
    #[must_use]
    pub(crate) fn of(v: &CsiVolume) -> Self {
        Self {
            stage_ref: v.node_stage_secret_ref.clone(),
            publish_ref: v.node_publish_secret_ref.clone(),
            fs_type: v.fs_type.clone(),
            volume_attributes: v.volume_attributes.clone(),
            block: v.block,
            access_modes: v.access_modes.iter().cloned().collect(),
        }
    }
}

/// Returns `true` when `spec_pv` names an existing CSI `PersistentVolume`
/// pointing to the exact same `(driver, volume_id)` (e.g. a sibling alias PV
/// sharing one node `VolumeAttachment`).
pub(crate) async fn va_pv_matches_handle<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    spec_pv: Option<&str>,
    driver: &str,
    volume_id: &str,
) -> bool {
    let Some(name) = spec_pv.filter(|n| !n.is_empty()) else {
        return false;
    };
    let Ok(pv) = Box::pin(client.get_typed::<PvObj>(
        ctx,
        NamespaceScope::Cluster,
        name,
        &GetOptions::default(),
    ))
    .await
    else {
        return false;
    };
    pv.0.spec
        .persistent_volume_source
        .csi
        .as_deref()
        .is_some_and(|c| c.driver == driver && c.volume_handle == volume_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_kubelet::volumes::SecretRef;

    fn base_vol() -> CsiVolume {
        CsiVolume {
            pv_name: "pv-1".into(),
            driver: "d.csi".into(),
            volume_handle: "h".into(),
            fs_type: "ext4".into(),
            access_modes: vec!["ReadWriteOnce".into()],
            volume_attributes: BTreeMap::from([("k".into(), "v".into())]),
            ..CsiVolume::default()
        }
    }

    #[test]
    fn source_key_matches_identical_alias_and_ignores_per_pod_readonly() {
        let a = base_vol();
        let mut b = base_vol();
        b.pv_name = "pv-2".into();
        b.read_only = true;
        assert_eq!(CsiSourceKey::of(&a), CsiSourceKey::of(&b));
    }

    #[test]
    fn source_key_rejects_differing_secrets_or_attributes() {
        let a = base_vol();
        let mut b = base_vol();
        b.node_publish_secret_ref = Some(SecretRef {
            namespace: "ns".into(),
            name: "other".into(),
        });
        assert_ne!(CsiSourceKey::of(&a), CsiSourceKey::of(&b));

        let mut c = base_vol();
        c.volume_attributes.insert("k".into(), "other".into());
        assert_ne!(CsiSourceKey::of(&a), CsiSourceKey::of(&c));
    }

    fn gate_vol(pv: &str, uid: &str, handle: &str) -> CsiVolume {
        CsiVolume {
            pv_name: pv.into(),
            pv_uid: uid.into(),
            driver: "d".into(),
            volume_handle: handle.into(),
            ..CsiVolume::default()
        }
    }

    fn publish_op(pod: &str) -> rk_volume_manager::CsiOperation {
        rk_volume_manager::CsiOperation::Publish {
            pod: rk_volume_manager::PodUid::new(pod).unwrap(),
            live: false,
        }
    }

    fn csi_spec(pv: &str, handle: &str) -> rk_volume_manager::CsiVolumeSpec {
        rk_volume_manager::CsiVolumeSpec {
            driver: "d".into(),
            volume_handle: handle.into(),
            pv_name: Some(pv.into()),
            ..rk_volume_manager::CsiVolumeSpec::default()
        }
    }

    /// rc17 audit2 RC16FC-02-C: entries are per pod; a second PV with
    /// conflicting source (e.g. a different secret ref) is refused without
    /// changing anything, and an unregistered pod's operation holds.
    #[tokio::test]
    async fn entries_are_per_pod_and_conflicting_pvs_are_refused() {
        let gate = crate::csi_gate::Gate::new(None);
        let a = gate_vol("pv-a", "uid-a", "h");
        let mut b = gate_vol("pv-b", "uid-b", "h");
        b.node_publish_secret_ref = Some(SecretRef {
            namespace: "ns".into(),
            name: "sec-b".into(),
        });
        gate.register("pod-a", &[("data", &a)]).unwrap();
        let err = gate.register("pod-b", &[("data", &b)]).unwrap_err();
        assert!(err.contains("pv-a"), "{err}");
        assert!(gate.entry_pv_name(&publish_op("pod-b"), "d", "h").is_none());
        assert_eq!(
            gate.entry_pv_name(&publish_op("pod-a"), "d", "h")
                .as_deref(),
            Some("pv-a")
        );
        let held = gate
            .refresh(&publish_op("pod-b"), &csi_spec("pv-b", "h"))
            .await
            .unwrap_err();
        assert_eq!(held.code(), rk_csi_node::Code::Unavailable);
        gate.register("pod-c", &[("data", &a)]).unwrap();
        let none = BTreeMap::new();
        gate.retire("pod-a", &none);
        gate.retire("pod-c", &none);
        let prev = gate.register("pod-b", &[("data", &b)]).unwrap();
        assert!(prev.is_empty());
        gate.restore("pod-b", prev);
        assert!(gate.entry_pv_name(&publish_op("pod-b"), "d", "h").is_none());
    }

    /// Two distinct PVs with identical CSI source may mount simultaneously on
    /// the same node (upstream `MultiplePVMountSingleNodeCheck`), each keeping
    /// its own `GateEntry`, while a same-name UID swap is still refused.
    #[test]
    fn live_identical_source_alias_is_allowed_and_uid_swap_refused() {
        let gate = crate::csi_gate::Gate::new(None);
        let a = gate_vol("pv-a", "uid-a", "h");
        let b = gate_vol("pv-b", "uid-b", "h");
        let a_recreated = gate_vol("pv-a", "uid-a2", "h");
        gate.register("pod-a", &[("data", &a)]).unwrap();
        gate.register("pod-b", &[("data", &b)]).unwrap();
        assert_eq!(
            gate.entry_pv_name(&publish_op("pod-a"), "d", "h")
                .as_deref(),
            Some("pv-a")
        );
        assert_eq!(
            gate.entry_pv_name(&publish_op("pod-b"), "d", "h")
                .as_deref(),
            Some("pv-b")
        );
        assert!(gate.register("pod-c", &[("data", &a_recreated)]).is_err());
    }

    /// rc17 audit2 r9 R9-1: a pod retired while its stage is still held
    /// leaves the stage reserved for its PV: even an identical-source alias PV
    /// is refused, the same PV is accepted, until the stage is gone.
    #[tokio::test]
    async fn a_retired_pod_leaves_its_held_stage_reserved_for_its_pv() {
        let gate = crate::csi_gate::Gate::new(None);
        let a = gate_vol("pv-a", "uid-a", "h");
        let b = gate_vol("pv-b", "uid-b", "h");
        gate.register("pod-a", &[("data", &a)]).unwrap();
        let mut held = BTreeMap::new();
        held.insert(("d".to_owned(), "h".to_owned()), BTreeSet::new());
        gate.retire("pod-a", &held);
        gate.sync_reservations(&held);
        let err = gate.register("pod-b", &[("data", &b)]).unwrap_err();
        assert!(err.contains("persistentvolume pv-a"), "{err}");
        let prev = gate.register("pod-c", &[("data", &a)]).unwrap();
        gate.restore("pod-c", prev);
        gate.sync_reservations(&BTreeMap::new());
        gate.register("pod-b", &[("data", &b)]).unwrap();
    }
}
