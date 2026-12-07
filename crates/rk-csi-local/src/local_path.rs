//! `rancher.io/local-path` compatibility shim.
//!
//! `local-path-provisioner` stores each PV in
//! `<base>/<pv-name>_<namespace>_<pvc-name>` (`pv-name` is `pvc-<uid>`) and
//! emits plain `hostPath` (or `local`) PVs with a `kubernetes.io/hostname`
//! node affinity. This module recognises those directories and PVs so the
//! built-in driver can **adopt them in place**: the PV is re-expressed as a
//! CSI PV of `local.csi.rustkube.io` whose volume handle is the PV name and
//! whose context points at the very same directory — no data moves, the
//! inode published to pods is the inode local-path created.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rk_api_core::{CSIPersistentVolumeSource, PersistentVolume};
use rk_csi_node::Status;

use crate::confine::validate_id;
use crate::error;

/// Provisioner name of `local-path-provisioner`.
pub const LOCAL_PATH_PROVISIONER: &str = "rancher.io/local-path";

/// Default `local-path-provisioner` base directory.
pub const DEFAULT_LOCAL_PATH_ROOT: &str = "/opt/local-path-provisioner";

/// `pv.kubernetes.io/provisioned-by` annotation.
pub const PROVISIONED_BY_ANNOTATION: &str = "pv.kubernetes.io/provisioned-by";

/// Volume-context key carrying the absolute data directory.
pub const CTX_PATH: &str = "local.csi.rustkube.io/path";
/// Volume-context key carrying the origin (`provisioned` / `local-path`).
pub const CTX_ORIGIN: &str = "local.csi.rustkube.io/origin";
/// Volume-context key carrying the backend (`btrfs` / `portable`).
pub const CTX_BACKEND: &str = "local.csi.rustkube.io/backend";
/// Volume-context key carrying the capacity of an adopted volume.
pub const CTX_CAPACITY: &str = "local.csi.rustkube.io/capacity-bytes";
/// Volume-context key carrying the originating PVC UID recorded at creation.
pub const CTX_CLAIM_UID: &str = "local.csi.rustkube.io/claim-uid";
/// PV annotation and CSI volume-context key (`"true"`) recording an explicit
/// operator ownership handoff of an adopted `rancher.io/local-path` directory
/// to RustKube.
///
/// An adopted directory is never staged or published unless either:
/// - the driver's persisted [`crate::VolumeRecord::ownership_handed_off`]
///   was recorded via [`crate::LocalDriver::handoff_adopted_volume`], or
/// - the CSI request's `volume_context` carries
///   `local.csi.rustkube.io/ownership-handoff = "true"` derived by the kubelet
///   from the cluster-scoped `PersistentVolume`'s **current**
///   `metadata.annotations` on each read (never from a static key stored in
///   `spec.csi.volumeAttributes`).
///
/// K3s / `rancher.io/local-path` never sets this annotation, so an imported
/// K3s PV or a startup-adopted directory can never be bind-mounted read-write
/// by accident (preventing two-writer corruption).
pub const OWNERSHIP_HANDOFF_ANNOTATION: &str = "local.csi.rustkube.io/ownership-handoff";
/// Volume-context key for [`OWNERSHIP_HANDOFF_ANNOTATION`].
pub const CTX_OWNERSHIP_HANDOFF: &str = OWNERSHIP_HANDOFF_ANNOTATION;

/// `CreateVolume` parameter (external-provisioner `--extra-create-metadata`).
pub const PARAM_PVC_NAME: &str = "csi.storage.k8s.io/pvc/name";
/// `CreateVolume` parameter (external-provisioner `--extra-create-metadata`).
pub const PARAM_PVC_NAMESPACE: &str = "csi.storage.k8s.io/pvc/namespace";
/// `CreateVolume` parameter binding the volume to its originating PVC UID.
pub const PARAM_CLAIM_UID: &str = "local.csi.rustkube.io/claim-uid";
/// `CreateVolume` parameter marking a newly created volume as uncommitted until
/// its PersistentVolume object is published and bound via
/// [`crate::LocalDriver::commit_volume_owner`].
pub const PARAM_UNCOMMITTED: &str = "local.csi.rustkube.io/uncommitted";

/// A parsed `<pv-name>_<namespace>_<pvc-name>` directory name.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LocalPathDir {
    /// PV name (`pvc-<uid>`): becomes the CSI volume id.
    pub pv_name: String,
    /// PVC namespace.
    pub namespace: String,
    /// PVC name.
    pub pvc_name: String,
}

impl LocalPathDir {
    /// Parses a directory name. Kubernetes names never contain `_`, so the
    /// split is unambiguous.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        let mut it = name.split('_');
        let (pv, ns, pvc) = (it.next()?, it.next()?, it.next()?);
        if it.next().is_some() || pv.is_empty() || ns.is_empty() || pvc.is_empty() {
            return None;
        }
        validate_id("local-path PV name", pv).ok()?;
        Some(Self {
            pv_name: pv.to_owned(),
            namespace: ns.to_owned(),
            pvc_name: pvc.to_owned(),
        })
    }

    /// The directory name local-path would create.
    #[must_use]
    pub fn dir_name(&self) -> String {
        format!("{}_{}_{}", self.pv_name, self.namespace, self.pvc_name)
    }
}

/// A `rancher.io/local-path` PV re-expressed for the built-in driver.
#[derive(Clone, Debug, PartialEq)]
pub struct LocalPathMigration {
    /// CSI volume id (the PV name).
    pub volume_id: String,
    /// The existing data directory (adopted in place).
    pub path: PathBuf,
    /// `spec.capacity.storage` in bytes (`0` if unset).
    pub capacity_bytes: u64,
    /// Node from the `kubernetes.io/hostname` node affinity, if any.
    pub node: Option<String>,
    /// Parsed directory name, when it follows the local-path scheme.
    pub dir: Option<LocalPathDir>,
    /// The CSI source to put in the migrated PV.
    pub csi: CSIPersistentVolumeSource,
}

/// Re-expresses a `hostPath` / `local` PV provisioned by
/// `rancher.io/local-path` as a `driver_name` CSI PV over the same
/// directory.
///
/// Unless `force`, the PV must carry
/// `pv.kubernetes.io/provisioned-by: rancher.io/local-path` or use the
/// `local-path` StorageClass.
///
/// Always requires `spec.persistentVolumeReclaimPolicy == "Retain"` (D-7b /
/// R1 B3): if the source cluster PV still has `Delete` (or unset / `Recycle`),
/// releasing the old PVC triggers Rancher's teardown helper against the same
/// directory RustKube now serves. Patch and verify `Retain` on the source
/// cluster PV while still bound before cutover.
///
/// Deliberately never copies [`OWNERSHIP_HANDOFF_ANNOTATION`] into
/// `spec.csi.volumeAttributes`: operator consent is live state on the PV's
/// `metadata.annotations` read by the kubelet on each stage/publish, so
/// removing the annotation immediately revokes consent for new consumers.
///
/// # Errors
/// `INVALID_ARGUMENT` for PVs that are not local-path PVs or have no usable
/// path; `FAILED_PRECONDITION` when `spec.persistentVolumeReclaimPolicy` is
/// not `"Retain"`.
pub fn migrate_pv(
    pv: &PersistentVolume,
    driver_name: &str,
    force: bool,
) -> Result<LocalPathMigration, Status> {
    let name = pv.metadata.name.clone();
    validate_id("PV name", &name)?;
    let provisioned_by = pv
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(PROVISIONED_BY_ANNOTATION))
        .map(String::as_str);
    if !force
        && provisioned_by != Some(LOCAL_PATH_PROVISIONER)
        && pv.spec.storage_class_name != "local-path"
    {
        return Err(error::invalid(format!(
            "PV {name} was not provisioned by {LOCAL_PATH_PROVISIONER}"
        )));
    }
    if pv.spec.persistent_volume_reclaim_policy != "Retain" {
        let policy = if pv.spec.persistent_volume_reclaim_policy.is_empty() {
            "<unset>"
        } else {
            pv.spec.persistent_volume_reclaim_policy.as_str()
        };
        return Err(error::status(
            rk_csi_node::Code::FailedPrecondition,
            format!(
                "refusing to adopt local-path PV {name}: persistentVolumeReclaimPolicy is \
                 {policy:?} (must be \"Retain\" so the source K3s local-path-provisioner cannot \
                 delete the directory RustKube serves; patch the source PV to Retain while bound \
                 before cutover)"
            ),
        ));
    }
    let src = &pv.spec.persistent_volume_source;
    let raw = src
        .host_path
        .as_ref()
        .map(|h| h.path.clone())
        .or_else(|| src.local.as_ref().map(|l| l.path.clone()))
        .ok_or_else(|| {
            error::invalid(format!(
                "PV {name} has neither spec.hostPath nor spec.local"
            ))
        })?;
    let path = PathBuf::from(&raw);
    if !path.is_absolute() {
        return Err(error::invalid(format!(
            "PV {name} path {raw:?} is not absolute"
        )));
    }
    let capacity_bytes = pv
        .spec
        .capacity
        .as_ref()
        .and_then(|c| c.get("storage"))
        .and_then(rk_api_meta::Quantity::as_bytes_i64)
        .and_then(|b| u64::try_from(b).ok())
        .unwrap_or(0);
    let node = pv
        .spec
        .node_affinity
        .as_ref()
        .and_then(|a| a.required.as_ref())
        .and_then(|sel| {
            sel.node_selector_terms.iter().flatten().find_map(|t| {
                t.match_expressions.iter().find_map(|r| {
                    (r.key == "kubernetes.io/hostname" && r.operator == "In")
                        .then(|| r.values.first().cloned())
                        .flatten()
                })
            })
        });
    let dir = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(LocalPathDir::parse);
    let mut attrs = BTreeMap::new();
    attrs.insert(CTX_PATH.to_owned(), raw);
    attrs.insert(CTX_ORIGIN.to_owned(), "local-path".to_owned());
    if capacity_bytes > 0 {
        attrs.insert(CTX_CAPACITY.to_owned(), capacity_bytes.to_string());
    }
    Ok(LocalPathMigration {
        volume_id: name.clone(),
        path,
        capacity_bytes,
        node,
        dir,
        csi: CSIPersistentVolumeSource {
            driver: driver_name.to_owned(),
            volume_handle: name,
            volume_attributes: Some(attrs),
            ..CSIPersistentVolumeSource::default()
        },
    })
}

/// The directory name stem of `path` parsed as a local-path directory.
#[must_use]
pub fn parse_path(path: &Path) -> Option<LocalPathDir> {
    path.file_name()
        .and_then(|n| n.to_str())
        .and_then(LocalPathDir::parse)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dir_name_roundtrip() {
        let d = LocalPathDir::parse("pvc-0b1f_default_data-web-0").unwrap();
        assert_eq!(d.pv_name, "pvc-0b1f");
        assert_eq!(d.namespace, "default");
        assert_eq!(d.pvc_name, "data-web-0");
        assert_eq!(d.dir_name(), "pvc-0b1f_default_data-web-0");
        for bad in ["pvc", "a_b", "a_b_c_d", "_b_c", "a__c", "a/b_c_d", ".x_b_c"] {
            assert!(LocalPathDir::parse(bad).is_none(), "{bad}");
        }
    }
}
