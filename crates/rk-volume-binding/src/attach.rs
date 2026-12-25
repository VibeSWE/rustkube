//! Volume attach naming shared by the attach/detach controller and the kubelet.

use rk_api_core::PersistentVolume;
use rk_api_storage::CSIDriver;

/// Upstream `getAttachmentName(volumeHandle, driver, nodeName)`:
/// `csi-<hex(sha256(handle + driver + node))>`.
#[must_use]
pub fn volume_attachment_name(volume_handle: &str, driver: &str, node: &str) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(volume_handle.as_bytes());
    ctx.update(driver.as_bytes());
    ctx.update(node.as_bytes());
    let digest = ctx.finish();
    let mut out = String::with_capacity(4 + 64);
    out.push_str("csi-");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in digest.as_ref() {
        for nib in [b >> 4, b & 0x0f] {
            out.push(char::from(
                HEX.get(usize::from(nib)).copied().unwrap_or(b'0'),
            ));
        }
    }
    out
}

/// CSI unique volume name as reported in `Node.status.volumesAttached` /
/// `volumesInUse`: `kubernetes.io/csi/<driver>^<handle>`.
#[must_use]
pub fn csi_unique_volume_name(driver: &str, volume_handle: &str) -> String {
    format!("kubernetes.io/csi/{driver}^{volume_handle}")
}

/// Prefix of the unique names of in-tree `iscsi` volumes.
pub const ISCSI_VOLUME_PREFIX: &str = "kubernetes.io/iscsi/";

/// Unique name of an in-tree `iscsi` volume (upstream
/// `iscsiPlugin.GetVolumeName`), from its fields as they are in the spec.
#[must_use]
pub fn iscsi_unique_volume_name(target_portal: &str, iqn: &str, lun: i32) -> String {
    format!("{ISCSI_VOLUME_PREFIX}{target_portal}:{iqn}:{lun}")
}

/// `true` unless the PV allows multi-node access (`ReadOnlyMany` /
/// `ReadWriteMany`) without `ReadWriteOncePod`.
#[must_use]
pub fn single_node_volume(pv: &PersistentVolume) -> bool {
    let has = |m: &str| pv.spec.access_modes.iter().any(|x| x == m);
    has("ReadWriteOncePod") || !(has("ReadOnlyMany") || has("ReadWriteMany"))
}

/// `CSIDriver.spec.attachRequired` (default `true`; a missing `CSIDriver`
/// object also requires attach, like the upstream CSI attacher).
#[must_use]
pub fn attach_required(driver: Option<&CSIDriver>) -> bool {
    driver.and_then(|d| d.spec.attach_required).unwrap_or(true)
}
