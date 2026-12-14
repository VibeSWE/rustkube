//! Storage-version and volume-identity reverse conversions for RustKube -> K3s
//! etcd snapshot export:
//!
//! * `ClusterTrustBundle`: `certificates.k8s.io/v1` -> `certificates.k8s.io/v1beta1`
//! * `HorizontalPodAutoscaler`: `autoscaling/v1` -> `autoscaling/v2`
//! * `PersistentVolume`: `local.csi.rustkube.io` CSI PVs -> `rancher.io/local-path`
//!   `hostPath` of type `Directory` (adopted) or `local` (newly provisioned on
//!   RustKube), both with `Retain`, preserving `uid`, `claimRef`, `nodeAffinity`,
//!   `capacity`, `accessModes` and `status`. RC16FA-11: an adopted volume is
//!   never exported as `DirectoryOrCreate` (K3s's kubelet would create an empty
//!   directory in place of missing data) nor with `Delete`; either form only
//!   with a hostname node affinity naming the one node that holds it
//!   (RC16FA-11-C: a missing or ambiguous pin refuses the export).
//! * `PersistentVolume`: stored `rancher.io/local-path` `hostPath` / `local`
//!   PVs (RC16FA-11-A, identified exactly as adoption identifies them: the
//!   `rancher.io/local-path` provisioner annotation or the `local-path`
//!   class) stay in source form, but only with `Retain`, a `hostPath` type of
//!   `Directory` (`DirectoryOrCreate` / unset is rewritten), and a
//!   single-node affinity; anything else refuses the export.
//!
//! RC16FA-11-B: every exported local-path volume's affinity must pin one
//! node in every ORed term, a `<pv>_<ns>_<pvc>` directory must name the PV
//! and its claim, and the report lists name, uid, node and path for
//! node-side verification before K3s workloads restart. SeaweedFS and all
//! other PVs pass through byte-for-byte.

use rk_api_certificates::{ClusterTrustBundle, certificates_v1beta1};
use rk_api_meta::{ObjectMeta, TypeMeta};
use rk_apiserver::ApiKind;
use rk_apiserver::kind::types::{
    HorizontalPodAutoscaler, HorizontalPodAutoscalerV2, PersistentVolume,
};
use rk_csi_local::local_path::{
    EXPORTED_LOCAL_PV_ANNOTATION, EXPORTED_LOCAL_PV_UID_ANNOTATION, exported_marker_value,
};
use rk_wire::{DecodeOptions, FieldValidation};
use serde_json::{Map, Value};

use super::ctb;
use super::plan::decode_typed;

/// Built-in RustKube local CSI driver name.
pub const LOCAL_CSI_DRIVER: &str = "local.csi.rustkube.io";
/// Volume attribute carrying the absolute host directory path.
pub const LOCAL_CSI_PATH_ATTR: &str = "local.csi.rustkube.io/path";
/// Volume attribute marking an adopted `rancher.io/local-path` PV (`"local-path"`).
pub const LOCAL_CSI_ORIGIN_ATTR: &str = "local.csi.rustkube.io/origin";
/// Finalizer added by RustKube's local-CSI provisioner.
pub const LOCAL_CSI_FINALIZER: &str = "local.csi.rustkube.io/pv-deletion";
/// Provisioner name of K3s's `local-path-provisioner`.
pub const LOCAL_PATH_PROVISIONER: &str = "rancher.io/local-path";
/// Standard Kubernetes PV provisioner annotation.
pub const PROVISIONED_BY_ANNOTATION: &str = "pv.kubernetes.io/provisioned-by";

/// Summary of one `local.csi.rustkube.io` PersistentVolume converted for K3s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConvertedLocalPv {
    /// PV `metadata.name`.
    pub name: String,
    /// PV `metadata.uid`.
    pub uid: String,
    /// Exported volume kind (`"hostPath"` for adopted local-path, `"local"` for RustKube-provisioned).
    pub target_kind: String,
    /// Host directory path preserved on the node.
    pub path: String,
    /// The single node the PV's affinity pins it to.
    pub node: String,
    /// The rk-csi-local volume id whose durable identity record the node
    /// check compares the directory with (RC16FA-11-B): the CSI
    /// `volumeHandle`, or the PV name for a stored local-path PV (the id
    /// adoption gives it).
    pub volume_id: String,
    /// `true` for a stored `rancher.io/local-path` `hostPath`/`local` PV
    /// (served by adoption, never rewritten to CSI in storage); `false` for a
    /// `local.csi.rustkube.io` PV converted back.
    pub rancher: bool,
}

pub(crate) fn storage_opts() -> DecodeOptions {
    DecodeOptions {
        validation: FieldValidation::Ignore,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    }
}

/// Converts a `ClusterTrustBundle` from RustKube's `certificates.k8s.io/v1`
/// storage form back to upstream K3s's `certificates.k8s.io/v1beta1` storage
/// protobuf. Passes through if already `v1beta1`.
pub(crate) fn export_ctb(raw: &[u8]) -> Result<(Vec<u8>, ObjectMeta, bool), String> {
    let opts = storage_opts();
    if raw.starts_with(b"k8s\0") {
        let u = rk_wire::parse_unknown(raw).map_err(|e| format!("protobuf envelope: {e}"))?;
        if u.api_version == ctb::API_VERSION_V1BETA1 {
            let v1b1: certificates_v1beta1::ClusterTrustBundle =
                rk_wire::decode_protobuf(raw, &opts)
                    .map_err(|e| format!("v1beta1 ClusterTrustBundle decode: {e}"))?;
            return Ok((raw.to_vec(), v1b1.metadata, false));
        }
    }
    let (v1, d) = decode_typed::<ClusterTrustBundle>(raw)?;
    let mut v1beta1 = certificates_v1beta1::ClusterTrustBundle {
        type_meta: TypeMeta::new(ctb::API_VERSION_V1BETA1, "ClusterTrustBundle"),
        metadata: v1.metadata,
        spec: certificates_v1beta1::ClusterTrustBundleSpec {
            signer_name: v1.spec.signer_name,
            trust_bundle: v1.spec.trust_bundle,
        },
    };
    v1beta1.metadata.resource_version.clear();
    let mut out = Vec::with_capacity(d.value.len());
    rk_wire::encode_protobuf(&v1beta1, &mut out)
        .map_err(|e| format!("v1beta1 ClusterTrustBundle encode: {e}"))?;
    let back: certificates_v1beta1::ClusterTrustBundle = rk_wire::decode_protobuf(&out, &opts)
        .map_err(|e| format!("converted v1beta1 ClusterTrustBundle self-check: {e}"))?;
    Ok((out, back.metadata, true))
}

/// Exports an HPA in upstream K3s's `autoscaling/v2` storage protobuf form.
/// Already-`v2` values pass through byte-for-byte; `v1` values convert via
/// `HorizontalPodAutoscaler::encode_for_storage` (upstream `v1_to_v2`).
pub(crate) fn export_hpa(raw: &[u8]) -> Result<(Vec<u8>, ObjectMeta, bool), String> {
    let opts = storage_opts();
    if raw.starts_with(b"k8s\0") {
        let u = rk_wire::parse_unknown(raw).map_err(|e| format!("protobuf envelope: {e}"))?;
        if u.api_version == rk_api_autoscaling::API_VERSION_V2 {
            let v2 = HorizontalPodAutoscalerV2::decode_from_storage(raw, &opts)
                .map_err(|e| format!("autoscaling/v2 HPA decode: {e}"))?;
            return Ok((raw.to_vec(), v2.metadata, false));
        }
    }
    let (mut v1, _) = decode_typed::<HorizontalPodAutoscaler>(raw)?;
    v1.metadata.resource_version.clear();
    let mut tmp = Vec::with_capacity(raw.len() + 64);
    v1.encode_for_storage(&mut tmp)
        .map_err(|e| format!("autoscaling/v2 HPA encode: {e}"))?;
    let mut v2 = HorizontalPodAutoscalerV2::decode_from_storage(&tmp, &opts)
        .map_err(|e| format!("converted autoscaling/v2 HPA decode: {e}"))?;
    v2.stamp_type_meta();
    let mut out = Vec::with_capacity(tmp.len() + 32);
    v2.encode_for_storage(&mut out)
        .map_err(|e| format!("autoscaling/v2 HPA re-encode: {e}"))?;
    let back = HorizontalPodAutoscalerV2::decode_from_storage(&out, &opts)
        .map_err(|e| format!("converted autoscaling/v2 HPA self-check: {e}"))?;
    Ok((out, back.metadata, true))
}

/// Converts a `local.csi.rustkube.io` PV back to upstream K3s volume identity:
/// - `origin == "local-path"` -> `hostPath` of type `Directory`
///   (`rancher.io/local-path`, `reclaimPolicy: Retain`): a missing directory
///   fails the mount on K3s instead of being created empty (RC16FA-11)
/// - provisioned on RustKube -> `local` PV (`reclaimPolicy: Retain`), preserving
///   `nodeAffinity`, `claimRef`, `uid`, `capacity`, `accessModes`, `status`,
///   and (F-036) stamped with `rustkube.io/exported-local-pv: "<node>:<path>"`
///   plus `rustkube.io/exported-local-pv-uid` when it has a uid, so a
///   re-cutover can restore it.
///
/// Both forms are refused unless the affinity pins exactly one node
/// (RC16FA-11-B / 11-C).
///
/// Stored `rancher.io/local-path` PVs go through the RC16FA-11-A guard (see
/// the module docs); all other PVs (incl. SeaweedFS CSI and unrelated
/// hostPath/local) pass through byte-for-byte.
pub(crate) fn export_pv(
    raw: &[u8],
) -> Result<(Vec<u8>, ObjectMeta, Option<ConvertedLocalPv>), String> {
    let (pv, d) = decode_typed::<PersistentVolume>(raw)?;
    let is_local_csi = pv
        .spec
        .persistent_volume_source
        .csi
        .as_ref()
        .is_some_and(|c| c.driver == LOCAL_CSI_DRIVER);
    if !is_local_csi {
        return match export_local_path_pv(&pv)? {
            None => Ok((d.value, d.meta, None)),
            Some((None, info)) => Ok((d.value, d.meta, Some(info))),
            Some((Some(out), info)) => self_checked(out, info),
        };
    }
    let csi = pv
        .spec
        .persistent_volume_source
        .csi
        .as_ref()
        .ok_or_else(|| "missing spec.csi".to_owned())?;
    let volume_id = csi.volume_handle.clone();
    let attrs = csi.volume_attributes.as_ref();
    let path = attrs
        .and_then(|m| m.get(LOCAL_CSI_PATH_ATTR))
        .map(String::as_str)
        .unwrap_or_default();
    if !path.starts_with('/') || path.split('/').any(|seg| seg == "..") {
        return Err(format!(
            "local.csi.rustkube.io PV `{}` is missing a valid absolute `{LOCAL_CSI_PATH_ATTR}` attribute",
            pv.metadata.name
        ));
    }
    let is_adopted = attrs
        .and_then(|m| m.get(LOCAL_CSI_ORIGIN_ATTR))
        .is_some_and(|v| v == "local-path");
    let pinned = pinned_node(&pv, is_adopted, path)?;

    // F-036: only a PV with a uid can carry a verifiable marker (every one
    // exported is pinned to one node); one without exports unmarked.
    let export_node = (!pv.metadata.uid.is_empty()).then_some(pinned.as_str());

    let mut json_buf = Vec::new();
    rk_wire::encode_json(&pv, &mut json_buf).map_err(|e| format!("PV JSON encode: {e}"))?;
    let mut doc: Value =
        serde_json::from_slice(&json_buf).map_err(|e| format!("PV JSON parse: {e}"))?;

    if let Some(meta) = doc.get_mut("metadata").and_then(Value::as_object_mut) {
        if let Some(fins) = meta.get_mut("finalizers").and_then(Value::as_array_mut) {
            fins.retain(|v| v.as_str() != Some(LOCAL_CSI_FINALIZER));
            if fins.is_empty() {
                meta.remove("finalizers");
            }
        }
        let anns = meta
            .entry("annotations".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(amap) = anns.as_object_mut() {
            if is_adopted {
                amap.insert(
                    PROVISIONED_BY_ANNOTATION.to_owned(),
                    Value::String(LOCAL_PATH_PROVISIONER.to_owned()),
                );
            } else if let Some(node) = export_node {
                // F-036: a truthful RustKube marker (never local-path's
                // provisioned-by) so a later re-cutover can restore this PV.
                amap.insert(
                    EXPORTED_LOCAL_PV_ANNOTATION.to_owned(),
                    Value::String(exported_marker_value(node, path)),
                );
                amap.insert(
                    EXPORTED_LOCAL_PV_UID_ANNOTATION.to_owned(),
                    Value::String(pv.metadata.uid.clone()),
                );
            }
        }
    }

    let spec = doc
        .get_mut("spec")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| "PV missing spec object".to_owned())?;
    spec.remove("csi");
    let target_kind = if is_adopted {
        let mut hp = Map::new();
        hp.insert("path".to_owned(), Value::String(path.to_owned()));
        // RC16FA-11: `Directory`, never `DirectoryOrCreate`: a missing
        // backing directory must fail the mount, not become an empty one.
        hp.insert("type".to_owned(), Value::String("Directory".to_owned()));
        spec.insert("hostPath".to_owned(), Value::Object(hp));
        "hostPath"
    } else {
        let mut loc = Map::new();
        loc.insert("path".to_owned(), Value::String(path.to_owned()));
        spec.insert("local".to_owned(), Value::Object(loc));
        "local"
    };
    // Both forms: K3s's reclaimers must never delete a migrated directory.
    spec.insert(
        "persistentVolumeReclaimPolicy".to_owned(),
        Value::String("Retain".to_owned()),
    );

    let rewritten = serde_json::to_vec(&doc).map_err(|e| format!("PV JSON serialize: {e}"))?;
    let opts = storage_opts();
    let mut warnings = Vec::new();
    let mut out_pv: PersistentVolume = rk_wire::decode_json(&rewritten, &opts, &mut warnings)
        .map_err(|e| format!("converted PV JSON decode: {e}"))?;
    out_pv.metadata.resource_version.clear();
    out_pv.stamp_type_meta();
    let mut out = Vec::with_capacity(raw.len());
    out_pv
        .encode_for_storage(&mut out)
        .map_err(|e| format!("converted PV protobuf encode: {e}"))?;
    let info = ConvertedLocalPv {
        name: pv.metadata.name.clone(),
        uid: pv.metadata.uid.clone(),
        target_kind: target_kind.to_owned(),
        path: path.to_owned(),
        node: pinned,
        volume_id,
        rancher: false,
    };
    self_checked(out, info)
}

/// Decodes a converted PV back (self-check) for its metadata.
fn self_checked(
    out: Vec<u8>,
    info: ConvertedLocalPv,
) -> Result<(Vec<u8>, ObjectMeta, Option<ConvertedLocalPv>), String> {
    let back = PersistentVolume::decode_from_storage(&out, &storage_opts())
        .map_err(|e| format!("converted PV self-check decode: {e}"))?;
    Ok((out, back.metadata, Some(info)))
}

/// The single node a `local.csi.rustkube.io` PV is pinned to.
///
/// RC16FA-11: a node-local directory lives on exactly one node; without a
/// hostname affinity K3s could mount the PV on any node, where the data is
/// not. RC16FA-11-B: the affinity must pin exactly one node, and a
/// local-path directory name must name this PV and its claim. RC16FA-11-C:
/// this holds for every built-in CSI volume converted to a node-local path
/// (adopted or provisioned, whatever its origin), never only adopted ones.
///
/// # Errors
/// Why the PV cannot be rolled back.
fn pinned_node(pv: &PersistentVolume, is_adopted: bool, path: &str) -> Result<String, String> {
    let node = single_hostname_node(pv).map_err(|why| {
        let target = if is_adopted {
            "a hostPath"
        } else {
            "a local volume"
        };
        format!(
            "local.csi.rustkube.io PV `{}` {why}: refusing to export it as {target} K3s could \
             mount on a node without its data",
            pv.metadata.name
        )
    })?;
    if is_adopted {
        check_local_path_identity(pv, path)?;
    }
    Ok(node)
}

/// The one node `pv`'s required node affinity pins it to (RC16FA-11-B).
///
/// Node selector terms are ORed (upstream `nodeaffinity.go`), so every term
/// must carry a `kubernetes.io/hostname In [<one node>]` requirement, every
/// such requirement must name exactly one node, and all of them the same one.
/// Any other selector could schedule the volume's consumers on a node that
/// does not hold its directory (or holds an unrelated one at the same path).
///
/// # Errors
/// Why the affinity is missing or ambiguous.
pub(crate) fn single_hostname_node(pv: &PersistentVolume) -> Result<String, String> {
    const HOSTNAME: &str = "kubernetes.io/hostname";
    let terms = pv
        .spec
        .node_affinity
        .as_ref()
        .and_then(|a| a.required.as_ref())
        .and_then(|sel| sel.node_selector_terms.as_ref())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| format!("has no {HOSTNAME} node affinity"))?;
    let mut node: Option<&str> = None;
    for (i, term) in terms.iter().enumerate() {
        let mut pinned = false;
        for r in term.match_expressions.iter().filter(|r| r.key == HOSTNAME) {
            let [value] = r.values.as_slice() else {
                return Err(format!(
                    "has an ambiguous node affinity: term {i} requires {HOSTNAME} {} {:?} \
                     (must be In exactly one node)",
                    r.operator, r.values
                ));
            };
            if r.operator != "In" || value.is_empty() {
                return Err(format!(
                    "has an ambiguous node affinity: term {i} requires {HOSTNAME} {} {:?} \
                     (must be In exactly one node)",
                    r.operator, r.values
                ));
            }
            match node {
                Some(n) if n != value => {
                    return Err(format!(
                        "has an ambiguous node affinity: its terms pin both {n:?} and {value:?}"
                    ));
                }
                _ => node = Some(value),
            }
            pinned = true;
        }
        if !pinned {
            return Err(format!(
                "has an ambiguous node affinity: term {i} does not pin {HOSTNAME} (terms are \
                 ORed, so it admits other nodes)"
            ));
        }
    }
    node.map(str::to_owned)
        .ok_or_else(|| format!("has no {HOSTNAME} node affinity"))
}

/// The re-encoded PV (`None`: export the stored bytes) and its report entry.
type LocalPathExport = (Option<Vec<u8>>, ConvertedLocalPv);

/// RC16FA-11-A: a stored `rancher.io/local-path` `hostPath` / `local` PV (the
/// predicate adoption uses: `provisioned-by: rancher.io/local-path` or
/// `storageClassName: local-path`). It stays in its source form in RustKube's
/// store (the kubelet adopts it in memory), so it goes back as stored except
/// that rollback may never create, reclaim or misplace its directory:
/// `Retain` is required, a `hostPath` of type `DirectoryOrCreate` (or no
/// type) becomes `Directory` (a missing directory fails the mount on K3s),
/// any other `hostPath` type is refused, and the affinity must pin one node.
/// RC16FA-11-B: a `hostPath` / `local` PV still carrying an F-036 export
/// marker (an import on another node left it in that form, F-077) is
/// node-local too and goes through the same guard. Any other PV is `None`
/// (unrelated `hostPath`s pass through untouched).
fn export_local_path_pv(pv: &PersistentVolume) -> Result<Option<LocalPathExport>, String> {
    let provisioned_by = pv
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(PROVISIONED_BY_ANNOTATION))
        .map(String::as_str);
    let rancher = provisioned_by == Some(LOCAL_PATH_PROVISIONER)
        || pv.spec.storage_class_name == "local-path";
    // RC16FA-11-B: a PV still carrying an F-036 export marker (left in its
    // `local` form by an import on another node, F-077) is node-local too.
    let marked = pv
        .metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(EXPORTED_LOCAL_PV_ANNOTATION));
    if !rancher && !marked {
        return Ok(None);
    }
    let label = if rancher {
        "rancher.io/local-path"
    } else {
        "exported local"
    };
    let src = &pv.spec.persistent_volume_source;
    let (kind, path, hp_type) = if let Some(hp) = src.host_path.as_deref() {
        (
            "hostPath",
            hp.path.as_str(),
            Some(hp.type_.as_deref().unwrap_or_default()),
        )
    } else if let Some(l) = src.local.as_deref() {
        ("local", l.path.as_str(), None)
    } else {
        return Ok(None);
    };
    let name = &pv.metadata.name;
    if !path.starts_with('/') || path.split('/').any(|seg| seg == "..") {
        return Err(format!(
            "{label} PV `{name}` has no clean absolute spec.{kind}.path ({path:?})"
        ));
    }
    if pv.spec.persistent_volume_reclaim_policy != "Retain" {
        return Err(format!(
            "{label} PV `{name}` has reclaimPolicy {:?}: K3s's \
             local-path-provisioner would delete {path} once its claim is released; patch it \
             to Retain before exporting",
            pv.spec.persistent_volume_reclaim_policy
        ));
    }
    let node = single_hostname_node(pv)
        .map_err(|why| format!("{label} PV `{name}` {why}: refusing to export it"))?;
    check_local_path_identity(pv, path)?;
    let rewritten = match hp_type {
        None | Some("Directory") => None,
        Some("" | "DirectoryOrCreate") => {
            let mut out_pv = pv.clone();
            if let Some(hp) = out_pv.spec.persistent_volume_source.host_path.as_mut() {
                hp.type_ = Some("Directory".to_owned());
            }
            out_pv.metadata.resource_version.clear();
            out_pv.stamp_type_meta();
            let mut out = Vec::new();
            out_pv
                .encode_for_storage(&mut out)
                .map_err(|e| format!("{label} PV `{name}` encode: {e}"))?;
            Some(out)
        }
        Some(other) => {
            return Err(format!(
                "{label} PV `{name}` has hostPath type {other:?} (only a \
                 directory volume can be rolled back)"
            ));
        }
    };
    Ok(Some((
        rewritten,
        ConvertedLocalPv {
            name: name.clone(),
            uid: pv.metadata.uid.clone(),
            target_kind: kind.to_owned(),
            path: path.to_owned(),
            node,
            volume_id: name.clone(),
            rancher,
        },
    )))
}

/// RC16FA-11-B: a local-path directory named `<pv>_<namespace>_<pvc>` (what
/// `local-path-provisioner` creates) must name this PV and, when bound, its
/// claim: rollback must not hand K3s a PV over another volume's directory.
/// Directories of another shape (a custom `pathPattern`) are not checked
/// here; the export report lists every such volume for node-side
/// verification before K3s workloads restart.
fn check_local_path_identity(pv: &PersistentVolume, path: &str) -> Result<(), String> {
    let Some(dir) = rk_csi_local::local_path::parse_path(std::path::Path::new(path)) else {
        return Ok(());
    };
    let name = &pv.metadata.name;
    let claim = pv
        .spec
        .claim_ref
        .as_ref()
        .map(|c| (c.namespace.as_str(), c.name.as_str()))
        .filter(|(ns, n)| !ns.is_empty() || !n.is_empty());
    let claim_mismatch = claim.filter(|&(ns, n)| ns != dir.namespace || n != dir.pvc_name);
    if dir.pv_name != *name || claim_mismatch.is_some() {
        return Err(format!(
            "local-path PV `{name}` (claim {claim:?}) points at {path}, the directory of PV \
             `{}` for claim {}/{}: refusing to export a PV over another volume's directory",
            dir.pv_name, dir.namespace, dir.pvc_name
        ));
    }
    Ok(())
}
