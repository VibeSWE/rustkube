//! Portable subset of [`crate::volumes_nfs`] on non-Linux targets.

use rk_api_core::core_v1 as v1;

use crate::error::{ErrorKind, Result, err};
use crate::volumes::{ClaimSource, VolumeKind};

/// A planned in-tree `nfs` volume.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NfsVolume {
    /// Bound PV name (empty for inline `spec.volumes[].nfs` volumes).
    pub pv_name: String,
    /// `nfs.server` hostname or IP address.
    pub server: String,
    /// `nfs.path` exported absolute path on the server.
    pub path: String,
    /// Effective read-only flag.
    pub read_only: bool,
    /// `pv.spec.mountOptions`.
    pub mount_options: Vec<String>,
}

/// The [`ClaimSource`] of a `PersistentVolume` backed by `spec.nfs`.
pub(crate) fn nfs_claim(
    pv_name: &str,
    pv: &v1::PersistentVolume,
    nfs: &v1::NFSVolumeSource,
) -> ClaimSource {
    if pv.spec.volume_mode.as_deref() == Some("Block") {
        return ClaimSource::Unsupported(format!(
            "persistentvolume {pv_name}: raw block (volumeMode: Block) NFS volumes \
             are not supported"
        ));
    }
    ClaimSource::Nfs(Box::new(NfsVolume {
        pv_name: pv_name.to_owned(),
        server: nfs.server.clone(),
        path: nfs.path.clone(),
        read_only: nfs.read_only,
        mount_options: crate::csi_claim::pv_mount_options(pv),
    }))
}

/// Plans a claim bound to an `nfs` PV (fails closed on non-Linux hosts).
pub(crate) fn plan_claim(
    _pod: &v1::Pod,
    name: &str,
    _nv: &NfsVolume,
    _claim_read_only: bool,
) -> Result<VolumeKind> {
    Err(err(
        ErrorKind::Unsupported,
        format!("nfs volume {name:?}: in-tree NFS mounts are not supported on non-Linux hosts"),
    ))
}

/// Plans an inline `spec.volumes[].nfs` volume (fails closed on non-Linux hosts).
pub(crate) fn plan_inline(
    _pod: &v1::Pod,
    name: &str,
    _nfs: &v1::NFSVolumeSource,
) -> Result<VolumeKind> {
    Err(err(
        ErrorKind::Unsupported,
        format!("nfs volume {name:?}: in-tree NFS mounts are not supported on non-Linux hosts"),
    ))
}
