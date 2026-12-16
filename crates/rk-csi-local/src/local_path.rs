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
/// F-084: volume-context key [`restore_exported_pv`] sets on a PV restored
/// from an [`EXPORTED_LOCAL_PV_ANNOTATION`] marker: the node the marker names.
/// Only that node's driver may re-seed the volume's record, and only after
/// verifying the directory there (see [`crate::stamp`]).
pub const CTX_RESTORED_NODE: &str = "local.csi.rustkube.io/restored-node";
/// F-084: volume-context key [`restore_exported_pv`] sets on a restored PV:
/// its uid (equal to the marker's [`EXPORTED_LOCAL_PV_UID_ANNOTATION`]).
pub const CTX_RESTORED_PV_UID: &str = "local.csi.rustkube.io/restored-pv-uid";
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

/// F-036: PV annotation stamped by `rustkube migrate export-snapshot` on a
/// RustKube-provisioned `local.csi.rustkube.io` volume exported to K3s as a
/// `Retain` `spec.hostPath` PV of type `Directory` (rc16 and older exported a
/// classless `spec.local` PV; both forms restore). Value: `"<node>:<path>"`,
/// the `kubernetes.io/hostname` node-affinity node and the volume path at
/// export.
///
/// Provenance stays truthful: the export never claims
/// `pv.kubernetes.io/provisioned-by: rancher.io/local-path`, so the K3s
/// local-path-provisioner never treats RustKube data as its own. On re-cutover
/// [`restore_exported_pv`] turns a PV whose marker still matches its spec back
/// into the `local.csi.rustkube.io` PV and drops the marker; a tampered
/// marker is refused.
///
/// F-078 trust model: the marker is structural, NOT authenticated. It is two
/// plain annotations, checked only for agreement with the PV's own spec
/// (uid, node affinity, path, `Retain`), so anyone who can write PVs on the
/// K3s side can forge one. That grants nothing new: the same principal can
/// already create a `local`/`hostPath` PV over any path. What the marker
/// cannot prove is that the directory holds this volume's data; that is
/// checked on the marker's node, by `migrate import-snapshot --node-name`
/// there, and at mount by that node's driver, which serves a `provisioned`
/// volume only from its own record of that id at that path (F-077), and
/// re-seeds a missing record only after verifying the directory itself
/// (F-084: its own `<storage root>/volumes/<id>`, see [`crate::stamp`]). A
/// re-cutover must therefore reuse each node's data-dir path. Operators:
/// before a re-cutover, audit PV write access on the K3s side and review
/// `restored_exported_pvs` / `exported_pvs_pending_node_verification` in the
/// import report.
pub const EXPORTED_LOCAL_PV_ANNOTATION: &str = "rustkube.io/exported-local-pv";
/// F-036: companion annotation carrying the PV `metadata.uid` at export. A
/// marker copied onto another PV object (different uid) is refused.
pub const EXPORTED_LOCAL_PV_UID_ANNOTATION: &str = "rustkube.io/exported-local-pv-uid";

/// The [`EXPORTED_LOCAL_PV_ANNOTATION`] value for `node` and `path`.
#[must_use]
pub fn exported_marker_value(node: &str, path: &str) -> String {
    format!("{node}:{path}")
}

/// The first `kubernetes.io/hostname In [node]` node-affinity value of `pv`.
#[must_use]
pub fn hostname_affinity_node(pv: &PersistentVolume) -> Option<String> {
    pv.spec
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
        })
}

/// A verified F-036 export marker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportedLocalPv {
    /// Node named by both the marker and the PV node affinity.
    pub node: String,
    /// Data directory named by both the marker and `spec.local` / `spec.hostPath`.
    pub path: String,
}

/// Verifies the F-036 export marker of `pv` against its own spec.
///
/// `Ok(None)` when the PV carries neither marker annotation. Otherwise the
/// marker is accepted only when:
/// - both annotations are present and `uid` equals `metadata.uid`;
/// - `<node>` equals the `kubernetes.io/hostname` node affinity;
/// - `<path>` equals `spec.local.path` (or `spec.hostPath.path`) and is a clean
///   absolute path;
/// - `spec.persistentVolumeReclaimPolicy == "Retain"`;
/// - the PV does not also claim `pv.kubernetes.io/provisioned-by:
///   rancher.io/local-path`.
///
/// The PV's `storageClassName` is not consulted: RustKube's own default class
/// is also named `local-path`. Pure: whether the directory exists is the
/// caller's check.
///
/// # Errors
/// A human-readable reason when a present marker does not match the PV.
pub fn verify_exported_marker(pv: &PersistentVolume) -> Result<Option<ExportedLocalPv>, String> {
    let anns = pv.metadata.annotations.as_ref();
    let marker = anns.and_then(|a| a.get(EXPORTED_LOCAL_PV_ANNOTATION));
    let uid = anns.and_then(|a| a.get(EXPORTED_LOCAL_PV_UID_ANNOTATION));
    let (marker, uid) = match (marker, uid) {
        (None, None) => return Ok(None),
        (Some(m), Some(u)) => (m, u),
        _ => {
            return Err(format!(
                "{EXPORTED_LOCAL_PV_ANNOTATION} and {EXPORTED_LOCAL_PV_UID_ANNOTATION} must both be set"
            ));
        }
    };
    if anns
        .and_then(|a| a.get(PROVISIONED_BY_ANNOTATION))
        .is_some_and(|v| v == LOCAL_PATH_PROVISIONER)
    {
        return Err(format!(
            "{EXPORTED_LOCAL_PV_ANNOTATION} contradicts {PROVISIONED_BY_ANNOTATION}={LOCAL_PATH_PROVISIONER} \
             (a RustKube export never claims local-path provenance)"
        ));
    }
    if uid.is_empty() || *uid != pv.metadata.uid {
        return Err(format!(
            "{EXPORTED_LOCAL_PV_UID_ANNOTATION} {uid:?} does not match metadata.uid {:?}",
            pv.metadata.uid
        ));
    }
    let Some((node, path)) = marker.split_once(':') else {
        return Err(format!(
            "{EXPORTED_LOCAL_PV_ANNOTATION} {marker:?} is not \"<node>:<path>\""
        ));
    };
    let affinity = hostname_affinity_node(pv);
    if node.is_empty() || affinity.as_deref() != Some(node) {
        return Err(format!(
            "{EXPORTED_LOCAL_PV_ANNOTATION} node {node:?} does not match the \
             kubernetes.io/hostname node affinity {affinity:?}"
        ));
    }
    let src = &pv.spec.persistent_volume_source;
    let spec_path = src
        .local
        .as_deref()
        .map(|l| l.path.as_str())
        .or_else(|| src.host_path.as_deref().map(|h| h.path.as_str()));
    if spec_path != Some(path) {
        return Err(format!(
            "{EXPORTED_LOCAL_PV_ANNOTATION} path {path:?} does not match the PV path {spec_path:?}"
        ));
    }
    let p = Path::new(path);
    if path.contains('\0')
        || !p.is_absolute()
        || !p.components().all(|c| {
            matches!(
                c,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
    {
        return Err(format!(
            "exported path {path:?} is not a clean absolute path"
        ));
    }
    if pv.spec.persistent_volume_reclaim_policy != "Retain" {
        return Err(format!(
            "reclaimPolicy is {:?} (an exported RustKube volume must stay Retain)",
            pv.spec.persistent_volume_reclaim_policy
        ));
    }
    Ok(Some(ExportedLocalPv {
        node: node.to_owned(),
        path: path.to_owned(),
    }))
}

/// F-036: turns a PV exported by `rustkube migrate export-snapshot` (marked
/// with a verified [`EXPORTED_LOCAL_PV_ANNOTATION`]) back into a
/// `driver_name` CSI PV over the same directory (origin `provisioned`, volume
/// handle = PV name), dropping `spec.local` / `spec.hostPath` and both marker
/// annotations. Everything else (uid, claimRef, node affinity, capacity,
/// `Retain`, status) is kept.
///
/// F-084: the CSI volume attributes also carry [`CTX_RESTORED_NODE`] (the
/// marker's node), [`CTX_RESTORED_PV_UID`] (the PV uid) and, when the PV is
/// bound, [`CTX_CLAIM_UID`] (its claimRef uid), so that node's driver can
/// re-seed a record it no longer has.
///
/// # Errors
/// `INVALID_ARGUMENT` when the PV carries no marker or a marker that does not
/// match its spec (see [`verify_exported_marker`]).
pub fn restore_exported_pv(
    pv: &PersistentVolume,
    driver_name: &str,
) -> Result<PersistentVolume, Status> {
    let m = migrate_pv(pv, driver_name, false)?;
    let Some(exported) = m.exported else {
        return Err(error::invalid(format!(
            "PV {} carries no {EXPORTED_LOCAL_PV_ANNOTATION} marker",
            pv.metadata.name
        )));
    };
    let mut csi = m.csi;
    let attrs = csi.volume_attributes.get_or_insert_with(BTreeMap::new);
    attrs.insert(CTX_RESTORED_NODE.to_owned(), exported.node);
    attrs.insert(CTX_RESTORED_PV_UID.to_owned(), pv.metadata.uid.clone());
    if let Some(claim_uid) = pv
        .spec
        .claim_ref
        .as_ref()
        .map(|c| c.uid.clone())
        .filter(|u| !u.is_empty())
    {
        attrs.insert(CTX_CLAIM_UID.to_owned(), claim_uid);
    }
    let mut out = pv.clone();
    if let Some(a) = out.metadata.annotations.as_mut() {
        a.remove(EXPORTED_LOCAL_PV_ANNOTATION);
        a.remove(EXPORTED_LOCAL_PV_UID_ANNOTATION);
    }
    if out
        .metadata
        .annotations
        .as_ref()
        .is_some_and(BTreeMap::is_empty)
    {
        out.metadata.annotations = None;
    }
    let src = &mut out.spec.persistent_volume_source;
    src.local = None;
    src.host_path = None;
    src.csi = Some(Box::new(csi));
    Ok(out)
}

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
    /// F-036: the verified export marker when the PV was exported by RustKube
    /// (the migration then restores origin `provisioned`, not `local-path`).
    pub exported: Option<ExportedLocalPv>,
}

/// Re-expresses a `hostPath` / `local` PV provisioned by
/// `rancher.io/local-path` as a `driver_name` CSI PV over the same
/// directory.
///
/// Unless `force`, the PV must carry
/// `pv.kubernetes.io/provisioned-by: rancher.io/local-path`, use the
/// `local-path` StorageClass, or carry a verified F-036
/// [`EXPORTED_LOCAL_PV_ANNOTATION`] (then the CSI origin is `provisioned`). A
/// present but mismatching export marker is always refused, even with `force`.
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
/// `INVALID_ARGUMENT` for PVs that are not local-path PVs, carry a tampered
/// export marker, or have no usable path; `FAILED_PRECONDITION` when `spec.persistentVolumeReclaimPolicy` is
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
    let exported = verify_exported_marker(pv)
        .map_err(|why| error::invalid(format!("PV {name} export marker refused: {why}")))?;
    if !force
        && exported.is_none()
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
    let node = hostname_affinity_node(pv);
    let dir = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(LocalPathDir::parse);
    let mut attrs = BTreeMap::new();
    attrs.insert(CTX_PATH.to_owned(), raw);
    let origin = if exported.is_some() {
        "provisioned"
    } else {
        "local-path"
    };
    attrs.insert(CTX_ORIGIN.to_owned(), origin.to_owned());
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
        exported,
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

    /// An F-036 exported PV as `rustkube migrate export-snapshot` writes it.
    fn exported_pv(node: &str, path: &str) -> PersistentVolume {
        use rk_api_core::{
            LocalVolumeSource, NodeSelector, NodeSelectorRequirement, NodeSelectorTerm,
            VolumeNodeAffinity,
        };
        let mut pv = PersistentVolume::default();
        pv.metadata.name = "pvc-rk-0".to_owned();
        pv.metadata.uid = "uid-pv".to_owned();
        pv.metadata.annotations = Some(BTreeMap::from([
            (
                EXPORTED_LOCAL_PV_ANNOTATION.to_owned(),
                exported_marker_value(node, path),
            ),
            (
                EXPORTED_LOCAL_PV_UID_ANNOTATION.to_owned(),
                "uid-pv".to_owned(),
            ),
            (
                PROVISIONED_BY_ANNOTATION.to_owned(),
                "local.csi.rustkube.io".to_owned(),
            ),
        ]));
        pv.spec.persistent_volume_source.local = Some(Box::new(LocalVolumeSource {
            path: path.to_owned(),
            ..LocalVolumeSource::default()
        }));
        pv.spec.node_affinity = Some(Box::new(VolumeNodeAffinity {
            required: Some(Box::new(NodeSelector {
                node_selector_terms: Some(vec![NodeSelectorTerm {
                    match_expressions: vec![NodeSelectorRequirement {
                        key: "kubernetes.io/hostname".to_owned(),
                        operator: "In".to_owned(),
                        values: vec!["node-1".to_owned()],
                    }],
                    match_fields: Vec::new(),
                }]),
            })),
        }));
        pv.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
        pv
    }

    #[test]
    fn exported_marker_restores_the_csi_pv_and_drops_the_marker() {
        let pv = exported_pv("node-1", "/data/csi-local/vols/pvc-rk-0");
        let v = verify_exported_marker(&pv).unwrap().unwrap();
        assert_eq!(v.node, "node-1");
        assert_eq!(v.path, "/data/csi-local/vols/pvc-rk-0");
        let out = restore_exported_pv(&pv, "local.csi.rustkube.io").unwrap();
        let src = &out.spec.persistent_volume_source;
        assert!(src.local.is_none() && src.host_path.is_none());
        let csi = src.csi.as_ref().unwrap();
        assert_eq!(csi.driver, "local.csi.rustkube.io");
        assert_eq!(csi.volume_handle, "pvc-rk-0");
        let attrs = csi.volume_attributes.as_ref().unwrap();
        assert_eq!(
            attrs.get(CTX_PATH).unwrap(),
            "/data/csi-local/vols/pvc-rk-0"
        );
        assert_eq!(attrs.get(CTX_ORIGIN).unwrap(), "provisioned");
        let anns = out.metadata.annotations.as_ref().unwrap();
        assert!(!anns.contains_key(EXPORTED_LOCAL_PV_ANNOTATION));
        assert!(!anns.contains_key(EXPORTED_LOCAL_PV_UID_ANNOTATION));
        assert_eq!(
            anns.get(PROVISIONED_BY_ANNOTATION).unwrap(),
            "local.csi.rustkube.io"
        );
        assert_eq!(out.metadata.uid, "uid-pv");
        assert_eq!(out.spec.persistent_volume_reclaim_policy, "Retain");
        assert!(out.spec.node_affinity.is_some());
    }

    /// RustKube's default class is named `local-path` too: the marker, not the
    /// class, decides.
    #[test]
    fn exported_marker_restores_a_local_path_class_pv() {
        let mut pv = exported_pv("node-1", "/data/csi-local/vols/pvc-rk-0");
        pv.spec.storage_class_name = "local-path".to_owned();
        let out = restore_exported_pv(&pv, "local.csi.rustkube.io").unwrap();
        let csi = out.spec.persistent_volume_source.csi.as_ref().unwrap();
        let attrs = csi.volume_attributes.as_ref().unwrap();
        assert_eq!(attrs.get(CTX_ORIGIN).unwrap(), "provisioned");
        assert_eq!(out.spec.storage_class_name, "local-path");
    }

    #[test]
    fn tampered_or_missing_export_markers_are_refused() {
        let base = || exported_pv("node-1", "/data/vols/pvc-rk-0");
        let mut wrong_node = base();
        wrong_node.metadata.annotations.as_mut().unwrap().insert(
            EXPORTED_LOCAL_PV_ANNOTATION.to_owned(),
            exported_marker_value("node-2", "/data/vols/pvc-rk-0"),
        );
        let mut wrong_path = base();
        wrong_path.metadata.annotations.as_mut().unwrap().insert(
            EXPORTED_LOCAL_PV_ANNOTATION.to_owned(),
            exported_marker_value("node-1", "/etc"),
        );
        let mut wrong_uid = base();
        wrong_uid.metadata.uid = "uid-other".to_owned();
        let mut no_uid = base();
        no_uid
            .metadata
            .annotations
            .as_mut()
            .unwrap()
            .remove(EXPORTED_LOCAL_PV_UID_ANNOTATION);
        let mut delete = base();
        delete.spec.persistent_volume_reclaim_policy = "Delete".to_owned();
        let mut claims_local_path = base();
        claims_local_path
            .metadata
            .annotations
            .as_mut()
            .unwrap()
            .insert(
                PROVISIONED_BY_ANNOTATION.to_owned(),
                LOCAL_PATH_PROVISIONER.to_owned(),
            );
        let dotdot = exported_pv("node-1", "/data/../etc");
        let no_sep = {
            let mut pv = base();
            pv.metadata
                .annotations
                .as_mut()
                .unwrap()
                .insert(EXPORTED_LOCAL_PV_ANNOTATION.to_owned(), "node-1".to_owned());
            pv
        };
        for (what, pv) in [
            ("wrong node", wrong_node),
            ("wrong path", wrong_path),
            ("wrong uid", wrong_uid),
            ("missing uid annotation", no_uid),
            ("Delete", delete),
            ("claims local-path provenance", claims_local_path),
            ("dotdot", dotdot),
            ("no separator", no_sep),
        ] {
            assert!(verify_exported_marker(&pv).is_err(), "{what} verified");
            assert!(
                restore_exported_pv(&pv, "local.csi.rustkube.io").is_err(),
                "{what} restored"
            );
            assert!(
                migrate_pv(&pv, "local.csi.rustkube.io", true).is_err(),
                "{what} forced"
            );
        }
        // An unmarked classless local PV is still not a restore candidate.
        let mut unmarked = base();
        unmarked.metadata.annotations = None;
        assert_eq!(verify_exported_marker(&unmarked), Ok(None));
        assert!(restore_exported_pv(&unmarked, "local.csi.rustkube.io").is_err());
        assert!(migrate_pv(&unmarked, "local.csi.rustkube.io", false).is_err());
    }
}
