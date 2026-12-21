//! Portable subset of [`crate::volumes_local`] on non-Linux targets.

use rk_api_core::core_v1 as v1;

use crate::error::Result;
use crate::volumes::{ClaimSource, VolumeKind};

/// A planned `local` PV (`spec.local`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalVolume {
    /// PV name (`spec.local` backing identity).
    pub pv_name: String,
    /// `spec.local.path` (directory or block device).
    pub path: String,
    /// `spec.local.fsType`.
    pub fs_type: String,
    /// `spec.volumeMode == "Block"`.
    pub block: bool,
    /// `persistentVolumeClaim.readOnly`.
    pub read_only: bool,
    /// Pod `securityContext.fsGroup`.
    pub fs_group: Option<u32>,
    /// Pod `securityContext.fsGroupChangePolicy`.
    pub fs_group_change_policy: String,
}

/// The [`ClaimSource`] of a `hostPath` or `local` PV.
pub(crate) fn host_path_claim(pv_name: &str, pv: &v1::PersistentVolume) -> ClaimSource {
    let src = &pv.spec.persistent_volume_source;
    if let Some(local) = src.local.as_deref() {
        return ClaimSource::Local {
            pv_name: pv_name.to_owned(),
            path: local.path.clone(),
            fs_type: local.fs_type.clone().unwrap_or_default(),
            block: pv.spec.volume_mode.as_deref() == Some("Block"),
        };
    }
    let Some(hp) = src.host_path.as_deref() else {
        return ClaimSource::Unsupported(format!(
            "persistentvolume {pv_name} is not a CSI, hostPath, local, nfs or local-path volume"
        ));
    };
    if pv.spec.volume_mode.as_deref() == Some("Block") {
        return ClaimSource::Unsupported(format!(
            "persistentvolume {pv_name}: raw block (volumeMode: Block) hostPath volumes \
             are not supported"
        ));
    }
    ClaimSource::HostPath {
        path: hp.path.clone(),
        type_: hp.type_.clone().unwrap_or_default(),
    }
}

/// Plans a claim bound to a `local` PV after the upstream volume-mode check.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_claim(
    pod: &v1::Pod,
    name: &str,
    pv_name: &str,
    path: &str,
    fs_type: &str,
    block: bool,
    read_only: bool,
    fs_group: Option<u32>,
    fs_group_change_policy: String,
) -> Result<VolumeKind> {
    let source = format!("persistentvolume {pv_name}");
    crate::csi_claim::check_claim_volume_mode(pod, name, &source, block)?;
    Ok(VolumeKind::Local(Box::new(LocalVolume {
        pv_name: pv_name.to_owned(),
        path: path.to_owned(),
        fs_type: fs_type.to_owned(),
        block,
        read_only,
        fs_group,
        fs_group_change_policy,
    })))
}
