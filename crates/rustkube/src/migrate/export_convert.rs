//! Storage-version and volume-identity reverse conversions for RustKube -> K3s
//! etcd snapshot export:
//!
//! * `ClusterTrustBundle`: `certificates.k8s.io/v1` -> `certificates.k8s.io/v1beta1`
//! * `HorizontalPodAutoscaler`: `autoscaling/v1` -> `autoscaling/v2`
//! * `CSINode`: remove RustKube's local driver and just its field ownership
//! * `PersistentVolume` (RC16FA-11, r11): every node-local volume is derived
//!   from API state alone and goes back as a `Retain` `hostPath` of type
//!   `Directory` pinned to exactly one node: an adopted `rancher.io/local-path`
//!   PV as the original K3s object recorded at import ([`super::adopted_pv`]),
//!   a RustKube-provisioned `local.csi.rustkube.io` PV from its own path
//!   attribute and single-node affinity. Anything not derivable that way
//!   refuses the export; SeaweedFS and all other PVs pass through
//!   byte-for-byte.

use std::collections::BTreeMap;

use rk_api_certificates::{ClusterTrustBundle, certificates_v1beta1};
use rk_api_meta::{FieldsV1, ObjectMeta, TypeMeta};
use rk_apiserver::ApiKind;
use rk_apiserver::kind::types::{
    CSINode, HorizontalPodAutoscaler, HorizontalPodAutoscalerV2, PersistentVolume,
};
use rk_csi_local::local_path::{
    EXPORTED_LOCAL_PV_ANNOTATION, EXPORTED_LOCAL_PV_UID_ANNOTATION, exported_marker_value,
};
use rk_wire::{DecodeOptions, FieldValidation};
use serde_json::{Map, Value};

use super::adopted_pv::{AdoptedPvRecord, check_live, export_original, is_adopted_local_path};
use super::bundle::Strict;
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

/// Summary of one node-local PersistentVolume exported to K3s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConvertedLocalPv {
    /// PV `metadata.name`.
    pub name: String,
    /// PV `metadata.uid`.
    pub uid: String,
    /// Exported volume kind: `"hostPath"` (of type `Directory`), or `"local"`
    /// for an adopted PV recorded with `spec.local` (exported unchanged).
    pub target_kind: String,
    /// Host directory path preserved on the node.
    pub path: String,
    /// The single node the PV's affinity pins it to.
    pub node: String,
    /// `true` for an adopted `rancher.io/local-path` PV (exported from its
    /// import-time record); `false` for a RustKube-provisioned
    /// `local.csi.rustkube.io` PV converted back.
    pub rancher: bool,
    /// The recorded `hostPath` type (`"DirectoryOrCreate"`, or `""` when
    /// unset) of an adopted PV exported as type `Directory` instead; `None`
    /// when the type was kept.
    pub rewritten_from: Option<String>,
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

/// ROLLBACK-RESIDUE-CSINODE. Keep the live object, including external drivers
/// registered since import. The built-in driver has no K3s counterpart.
/// Its field ownership can outlive the registration itself.
pub(crate) fn export_csi_node(raw: &[u8]) -> Result<(Vec<u8>, ObjectMeta, bool), String> {
    let (mut node, d) = decode_typed::<CSINode>(raw)?;
    if d.transcoded {
        // The typed JSON reader accepts repeated members, which could hide
        // a registration or another manager's ownership.
        serde_json::from_slice::<Strict>(raw).map_err(|e| format!("CSINode JSON: {e}"))?;
    }
    let mut changed = false;
    if let Some(drivers) = &mut node.spec.drivers {
        let before = drivers.len();
        drivers.retain(|d| d.name != LOCAL_CSI_DRIVER);
        if before - drivers.len() > 1 {
            return Err(format!("CSINode spec.drivers repeats {LOCAL_CSI_DRIVER}"));
        }
        changed = before != drivers.len();
        // K3s decodes an empty protobuf repeated field as a nil slice
        // (`"drivers":null`). Keep the CSINode even when no drivers remain.
        if changed && drivers.is_empty() {
            node.spec.drivers = None;
        }
    }
    for (i, mut entry) in core::mem::take(&mut node.metadata.managed_fields)
        .into_iter()
        .enumerate()
    {
        if let Some(fields) = &entry.fields_v1 {
            let update = without_local_driver(fields)
                .map_err(|e| format!("CSINode metadata.managedFields[{i}].fieldsV1: {e}"))?;
            if let Some(remaining) = update {
                changed = true;
                if remaining.is_empty() {
                    continue;
                }
                entry.fields_v1 = Some(FieldsV1::new(
                    serde_json::to_vec(&remaining)
                        .map_err(|e| format!("CSINode managedFields encode: {e}"))?,
                ));
            }
        }
        node.metadata.managed_fields.push(entry);
    }
    if !changed {
        return Ok((d.value, d.meta, false));
    }
    let mut out = Vec::with_capacity(d.value.len());
    node.encode_for_storage(&mut out)
        .map_err(|e| format!("CSINode encode: {e}"))?;
    let back = CSINode::decode_from_storage(&out, &storage_opts())
        .map_err(|e| format!("converted CSINode self-check: {e}"))?;
    if back != node {
        return Err("converted CSINode changed during storage round-trip".to_owned());
    }
    Ok((out, back.metadata, true))
}

/// `None` means the original field set stays byte-for-byte. An empty result
/// removes this manager only. An empty *pre-existing* object or a `.` sibling
/// denotes ownership in its own right, so prune only newly emptied ancestors.
fn without_local_driver(fields: &FieldsV1) -> Result<Option<Map<String, Value>>, String> {
    let mut json = Vec::new();
    fields.write_json(&mut json).map_err(|e| e.to_string())?;
    let Strict(root) =
        serde_json::from_slice(&json).map_err(|e| format!("invalid field set: {e}"))?;
    let mut root = match root {
        Value::Null => return Ok(None),
        Value::Object(map) => map,
        _ => return Err("expected a field set object".to_owned()),
    };
    let Some(spec) = root.get_mut("f:spec") else {
        return Ok(None);
    };
    let spec = spec.as_object_mut().ok_or("f:spec is not an object")?;
    let Some(drivers) = spec.get_mut("f:drivers") else {
        return Ok(None);
    };
    let drivers = drivers
        .as_object_mut()
        .ok_or("f:drivers is not an object")?;
    let mut target = None;
    for (key, subtree) in drivers.iter() {
        let Some(selector) = key.strip_prefix("k:") else {
            continue;
        };
        // A list-map selector is itself JSON. Match exactly one key, even
        // when the writer used different whitespace or escaping.
        let Strict(selector) = serde_json::from_str(selector)
            .map_err(|e| format!("invalid f:drivers selector: {e}"))?;
        let selector = selector
            .as_object()
            .ok_or("f:drivers selector is not an object")?;
        if selector.len() != 1
            || selector.get("name").and_then(Value::as_str) != Some(LOCAL_CSI_DRIVER)
        {
            continue;
        }
        if !subtree.is_object() || target.is_some() {
            return Err("invalid or repeated built-in driver ownership".to_owned());
        }
        target = Some(key.clone());
    }
    let Some(target) = target else {
        return Ok(None);
    };
    drivers.remove(&target);
    if drivers.is_empty() {
        spec.remove("f:drivers");
    }
    if spec.is_empty() {
        root.remove("f:spec");
    }
    Ok(Some(root))
}

/// Converts a PersistentVolume for K3s, deriving every node-local volume
/// from API state alone (RC16FA-11, r11):
/// - a PV whose storage name has an import-time adoption record goes back as
///   the ORIGINAL K3s object that record holds, only while the live PV still
///   is that object ([`check_live`], [`export_original`]). The record is
///   looked up first, before any classification by source, class or
///   annotation (RC16FA-11-R11-01), so a replacement or a lost annotation is
///   a mismatch; an adopted `rancher.io/local-path` PV
///   ([`is_adopted_local_path`]) without a usable record is refused;
/// - a RustKube-provisioned `local.csi.rustkube.io` PV is derived from its
///   own immutable spec: the `local.csi.rustkube.io/path` volume attribute
///   and the hostname affinity pinning exactly one node (RC16FA-11-C), only
///   with origin `provisioned` and the path the provisioner's layout gives
///   its volume handle (RC16FA-11-R11-02, [`check_provisioned_path`]);
///   it keeps `uid`, `claimRef`, `nodeAffinity`, `capacity`, `accessModes`
///   and `status`, and (F-036) carries `rustkube.io/exported-local-pv:
///   "<node>:<path>"` plus `rustkube.io/exported-local-pv-uid` when it has a
///   uid, so a re-cutover can restore it;
/// - a `local.csi.rustkube.io` PV with origin `local-path` (adopted outside
///   import: no recorded K3s original exists) and a non-CSI PV carrying a
///   RustKube export marker (import restores every marked PV to CSI form) are
///   refused.
///
/// Every exported node-local PV is `Retain` and fails closed on K3s: a
/// `hostPath` of type `Directory`, which K3s's kubelet refuses to mount when
/// the directory is missing on its node instead of creating an empty one
/// (`pkg/volume/hostpath/host_path.go:481-489`), or an adopted PV's recorded
/// `spec.local`, exported unchanged since its bind mount fails on a missing
/// source (`pkg/volume/local/local.go` `SetUpAt`; ROLLBACK-PV-LOCAL-SPEC).
/// Data identity at mount after rollback is then K3s's responsibility. All
/// other PVs (SeaweedFS CSI, unrelated `hostPath` / `local`) pass through
/// byte-for-byte.
///
/// # Errors
/// Why the PV cannot be rolled back (a mandatory reject: nothing is
/// published).
pub(crate) fn export_pv(
    raw: &[u8],
    storage_name: &str,
    adopted: &BTreeMap<String, Result<AdoptedPvRecord, String>>,
) -> Result<(Vec<u8>, ObjectMeta, Option<ConvertedLocalPv>), String> {
    let (pv, d) = decode_typed::<PersistentVolume>(raw)?;
    // RC16FA-11-R11-01: the import record decides first, by the PV's storage
    // name, whatever the live object now looks like: a lost provisioner
    // annotation or a same-name replacement with another source is a
    // mismatch (mandatory), never a reason to skip the record.
    if let Some(rec) = adopted.get(storage_name) {
        let rec = rec
            .as_ref()
            .map_err(|e| format!("adopted PV `{storage_name}`: {e}"))?;
        check_live(rec, &pv)?;
        let (out, info) = export_original(rec)?;
        return self_checked(out, info);
    }
    let local_csi = pv
        .spec
        .persistent_volume_source
        .csi
        .as_ref()
        .is_some_and(|c| c.driver == LOCAL_CSI_DRIVER);
    if local_csi {
        export_provisioned(&pv, raw.len())
    } else {
        export_non_csi(&pv, d)
    }
}

/// [`export_pv`] for a PV that is not a `local.csi.rustkube.io` one.
fn export_non_csi(
    pv: &PersistentVolume,
    d: super::plan::Decoded,
) -> Result<(Vec<u8>, ObjectMeta, Option<ConvertedLocalPv>), String> {
    let name = &pv.metadata.name;
    // A recorded PV was exported by [`export_pv`] already.
    if is_adopted_local_path(pv) {
        return Err(format!(
            "adopted PV `{name}` has no adoption record: the store was imported before this \
             build recorded each adopted K3s object (or the PV was created on RustKube), so its \
             original has no trustworthy rollback form; re-import from K3s with this build"
        ));
    }
    let marked = pv.metadata.annotations.as_ref().is_some_and(|a| {
        a.contains_key(EXPORTED_LOCAL_PV_ANNOTATION)
            || a.contains_key(EXPORTED_LOCAL_PV_UID_ANNOTATION)
    });
    if marked {
        return Err(format!(
            "PV `{name}` carries a RustKube export marker but is not a local.csi.rustkube.io PV \
             (import restores every marked PV to CSI form): refusing to export it as an \
             unverified node-local volume"
        ));
    }
    Ok((d.value, d.meta, None))
}

/// Exercise the same marker and identity checks as a later import.
fn verify_reimport(
    pv: &PersistentVolume,
    out_pv: &PersistentVolume,
    path: &str,
    pinned: &str,
) -> Result<(), String> {
    let name = &pv.metadata.name;
    let restored = rk_csi_local::local_path::restore_exported_pv(out_pv, LOCAL_CSI_DRIVER)
        .map_err(|e| format!("PV `{name}` cannot be re-imported: {e}"))?;
    if restored.metadata.uid != pv.metadata.uid
        || restored
            .spec
            .persistent_volume_source
            .csi
            .as_ref()
            .is_none_or(|csi| {
                let attrs = csi.volume_attributes.as_ref();
                csi.volume_handle != *name
                    || attrs
                        .and_then(|m| m.get(LOCAL_CSI_PATH_ATTR))
                        .map(String::as_str)
                        != Some(path)
                    || attrs
                        .and_then(|m| m.get(rk_csi_local::local_path::CTX_RESTORED_NODE))
                        .map(String::as_str)
                        != Some(pinned)
            })
    {
        return Err(format!("PV `{name}` changes volume identity on re-import"));
    }
    Ok(())
}

/// [`export_pv`] for a `local.csi.rustkube.io` PV: only a RustKube-provisioned
/// one, derived from its own path attribute and single-node affinity.
fn export_provisioned(
    pv: &PersistentVolume,
    raw_len: usize,
) -> Result<(Vec<u8>, ObjectMeta, Option<ConvertedLocalPv>), String> {
    let name = &pv.metadata.name;
    let attrs = pv
        .spec
        .persistent_volume_source
        .csi
        .as_ref()
        .and_then(|c| c.volume_attributes.as_ref());
    if attrs
        .and_then(|m| m.get(LOCAL_CSI_ORIGIN_ATTR))
        .is_some_and(|v| v == "local-path")
    {
        return Err(format!(
            "local.csi.rustkube.io PV `{name}` has origin local-path: a CSI PV adopted outside \
             import has no recorded K3s original, so it has no trustworthy rollback form"
        ));
    }
    let path = attrs
        .and_then(|m| m.get(LOCAL_CSI_PATH_ATTR))
        .map(String::as_str)
        .unwrap_or_default();
    if !path.starts_with('/') || path.split('/').any(|seg| seg == "..") {
        return Err(format!(
            "local.csi.rustkube.io PV `{name}` is missing a valid absolute \
             `{LOCAL_CSI_PATH_ATTR}` attribute"
        ));
    }
    let pinned = single_hostname_node(pv).map_err(|why| {
        format!(
            "local.csi.rustkube.io PV `{name}` {why}: refusing to export it as a hostPath K3s \
             could mount on a node without its data"
        )
    })?;
    check_provisioned_path(pv, attrs, path)?;

    if pv.metadata.uid.is_empty() {
        return Err(format!("PV `{name}` has no UID to verify on re-import"));
    }

    let mut json_buf = Vec::new();
    rk_wire::encode_json(pv, &mut json_buf).map_err(|e| format!("PV JSON encode: {e}"))?;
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
            // F-036: a truthful RustKube marker (never local-path's
            // provisioned-by) so a later re-cutover can restore this PV.
            amap.insert(
                EXPORTED_LOCAL_PV_ANNOTATION.to_owned(),
                Value::String(exported_marker_value(&pinned, path)),
            );
            amap.insert(
                EXPORTED_LOCAL_PV_UID_ANNOTATION.to_owned(),
                Value::String(pv.metadata.uid.clone()),
            );
        }
    }

    let spec = doc
        .get_mut("spec")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| "PV missing spec object".to_owned())?;
    spec.remove("csi");
    let mut hp = Map::new();
    hp.insert("path".to_owned(), Value::String(path.to_owned()));
    // `Directory`, never `DirectoryOrCreate`: a missing backing directory
    // must fail the mount on K3s, not become an empty one.
    hp.insert("type".to_owned(), Value::String("Directory".to_owned()));
    spec.insert("hostPath".to_owned(), Value::Object(hp));
    // K3s's reclaimers must never delete a migrated directory.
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
    verify_reimport(pv, &out_pv, path, &pinned)?;
    let mut out = Vec::with_capacity(raw_len);
    out_pv
        .encode_for_storage(&mut out)
        .map_err(|e| format!("converted PV protobuf encode: {e}"))?;
    let info = ConvertedLocalPv {
        name: name.clone(),
        uid: pv.metadata.uid.clone(),
        target_kind: "hostPath".to_owned(),
        path: path.to_owned(),
        node: pinned,
        rancher: false,
        rewritten_from: None,
    };
    self_checked(out, info)
}

/// RC16FA-11-R11-02: the path attribute of a `local.csi.rustkube.io` PV is
/// authoritative only for a volume the built-in provisioner created: origin
/// `provisioned` and the path its layout gives the volume handle,
/// `<data-dir>/csi-local/volumes/<handle>` (the driver stages and publishes
/// such a volume by handle, and checks the path only for that origin). Any
/// other origin, a missing one, or a path that is not the handle's directory
/// could hand K3s a different directory than the one RustKube wrote to, so
/// it is refused (mandatory).
fn check_provisioned_path(
    pv: &PersistentVolume,
    attrs: Option<&BTreeMap<String, String>>,
    path: &str,
) -> Result<(), String> {
    const HINT: &str = "reconcile the volume on the source, or recreate it through the \
                        built-in provisioner, then export again";
    let name = &pv.metadata.name;
    let origin = attrs
        .and_then(|m| m.get(LOCAL_CSI_ORIGIN_ATTR))
        .map(String::as_str);
    if origin != Some("provisioned") {
        return Err(format!(
            "local.csi.rustkube.io PV `{name}` has origin {}: only a volume the built-in \
             provisioner created (origin provisioned) has an authoritative \
             `{LOCAL_CSI_PATH_ATTR}`; {HINT}",
            origin.map_or_else(|| "(none)".to_owned(), |o| format!("{o:?}"))
        ));
    }
    let handle = pv
        .spec
        .persistent_volume_source
        .csi
        .as_ref()
        .map_or("", |c| c.volume_handle.as_str());
    if handle != name {
        return Err(format!(
            "PV `{name}` differs from its volume handle, which re-import would replace with the PV name; reconcile the source volume before rollback"
        ));
    }
    let p = std::path::Path::new(path);
    let canonical = !handle.is_empty()
        && handle != "."
        && handle != ".."
        && !handle.contains('/')
        && p.file_name() == Some(std::ffi::OsStr::new(handle))
        && p.parent().is_some_and(|d| d.ends_with("csi-local/volumes"));
    if !canonical {
        return Err(format!(
            "local.csi.rustkube.io PV `{name}`: `{LOCAL_CSI_PATH_ATTR}` {path} is not the built-in \
             provisioner's directory for volume handle {handle:?} \
             (<data-dir>/csi-local/volumes/{handle}), so it does not say where the volume's data \
             is; {HINT}"
        ));
    }
    Ok(())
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

/// RC16FA-11-B: a local-path directory named `<pv>_<namespace>_<pvc>` (what
/// `local-path-provisioner` creates) must name this PV and, when bound, its
/// claim: rollback must not hand K3s a PV over another volume's directory.
/// Directories of another shape (a custom `pathPattern`) are not checked
/// here: the PV is the recorded K3s original either way, and K3s refuses to
/// mount a missing directory.
pub(crate) fn check_local_path_identity(pv: &PersistentVolume, path: &str) -> Result<(), String> {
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
