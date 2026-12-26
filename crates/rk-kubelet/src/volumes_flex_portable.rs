//! Portable subset of [`crate::volumes_flex`] on non-Linux targets.

use std::collections::BTreeMap;

use rk_api_core::core_v1 as v1;
use rk_client_api::{RequestContext, RkClient};
use rk_projected::SecretData;

use crate::csi_claim::{CsiSecrets, SecretRef};
use crate::error::{ErrorKind, Result, err};
use crate::volumes::{ClaimSource, VolumeKind};

/// A planned in-tree `flexVolume`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlexVolume {
    /// Bound PV name (empty for inline volumes).
    pub pv_name: String,
    /// `flexVolume.driver`.
    pub driver: String,
    /// `flexVolume.fsType`.
    pub fs_type: String,
    /// Effective read-only flag.
    pub read_only: bool,
    /// `flexVolume.options`.
    pub options: BTreeMap<String, String>,
    /// PV-level `secretRef`.
    pub secret_ref: Option<SecretRef>,
    /// Resolved base64 secret data.
    pub secrets: CsiSecrets,
    /// Secret resolution error, if any.
    pub secrets_error: String,
    /// Pod name.
    pub pod_name: String,
    /// Pod namespace.
    pub pod_namespace: String,
    /// Pod UID.
    pub pod_uid: String,
    /// Pod `serviceAccountName`.
    pub service_account_name: String,
    /// Pod `securityContext.fsGroup`.
    pub fs_group: Option<u32>,
    /// Pod `securityContext.fsGroupChangePolicy`.
    pub fs_group_change_policy: String,
}

/// The [`ClaimSource`] of a `PersistentVolume` backed by `spec.flexVolume`.
pub(crate) fn flex_claim(
    pv_name: &str,
    pv: &v1::PersistentVolume,
    flex: &v1::FlexPersistentVolumeSource,
) -> ClaimSource {
    if pv.spec.volume_mode.as_deref() == Some("Block") {
        return ClaimSource::Unsupported(format!(
            "persistentvolume {pv_name}: raw block (volumeMode: Block) FlexVolume volumes \
             are not supported"
        ));
    }
    ClaimSource::Flex(Box::new(FlexVolume {
        pv_name: pv_name.to_owned(),
        driver: flex.driver.clone(),
        fs_type: flex.fs_type.clone(),
        read_only: flex.read_only,
        options: flex.options.clone().unwrap_or_default(),
        secret_ref: flex.secret_ref.as_deref().map(SecretRef::of),
        ..FlexVolume::default()
    }))
}

/// No-op on non-Linux targets (FlexVolume fails closed at plan time).
pub(crate) async fn resolve<C: RkClient>(
    _client: &C,
    _ctx: &RequestContext,
    _claim_namespace: &str,
    _fv: &mut FlexVolume,
) {
}

/// The optional Secret name referenced by an inline `spec.volumes[].flexVolume`.
pub(crate) fn inline_secret(src: &v1::FlexVolumeSource) -> Option<String> {
    src.secret_ref
        .as_deref()
        .map(|r| r.name.clone())
        .filter(|n| !n.is_empty())
}

/// Plans a claim bound to a `flexVolume` PV (fails closed on non-Linux hosts).
pub(crate) fn plan_claim(
    _pod: &v1::Pod,
    name: &str,
    _fv: &FlexVolume,
    _claim_read_only: bool,
    _fs_group: Option<u32>,
    _fs_group_change_policy: String,
) -> Result<VolumeKind> {
    Err(err(
        ErrorKind::Unsupported,
        format!(
            "flexVolume {name:?}: in-tree FlexVolume mounts are not supported on non-Linux hosts"
        ),
    ))
}

/// Plans an inline `spec.volumes[].flexVolume` volume (fails closed on non-Linux hosts).
pub(crate) fn plan_inline(
    _pod: &v1::Pod,
    name: &str,
    _flex: &v1::FlexVolumeSource,
    _secrets: &BTreeMap<String, Option<SecretData>>,
    _fs_group: Option<u32>,
    _fs_group_change_policy: String,
) -> Result<VolumeKind> {
    Err(err(
        ErrorKind::Unsupported,
        format!(
            "flexVolume {name:?}: in-tree FlexVolume mounts are not supported on non-Linux hosts"
        ),
    ))
}
