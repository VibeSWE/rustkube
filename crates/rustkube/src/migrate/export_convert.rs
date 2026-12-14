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
//!   directory in place of missing data) nor with `Delete`, and only with a
//!   hostname node affinity naming the node that holds it. SeaweedFS and all
//!   other PVs pass through byte-for-byte.

use rk_api_certificates::{ClusterTrustBundle, certificates_v1beta1};
use rk_api_meta::{ObjectMeta, TypeMeta};
use rk_apiserver::ApiKind;
use rk_apiserver::kind::types::{
    HorizontalPodAutoscaler, HorizontalPodAutoscalerV2, PersistentVolume,
};
use rk_csi_local::local_path::{
    EXPORTED_LOCAL_PV_ANNOTATION, EXPORTED_LOCAL_PV_UID_ANNOTATION, exported_marker_value,
    hostname_affinity_node,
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
    /// Exported volume kind (`"hostPath"` for adopted local-path, `"local"` for RustKube-provisioned).
    pub target_kind: String,
    /// Host directory path preserved on the node.
    pub path: String,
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
///   (`rancher.io/local-path`, `reclaimPolicy: Retain`; refused without a
///   hostname node affinity): a missing directory fails the mount on K3s
///   instead of being created empty (RC16FA-11)
/// - provisioned on RustKube -> `local` PV (`reclaimPolicy: Retain`), preserving
///   `nodeAffinity`, `claimRef`, `uid`, `capacity`, `accessModes`, `status`,
///   and (F-036) stamped with `rustkube.io/exported-local-pv: "<node>:<path>"`
///   plus `rustkube.io/exported-local-pv-uid` when it has a hostname node
///   affinity and a uid, so a re-cutover can restore it.
///
/// All non-`local.csi.rustkube.io` PVs (incl. SeaweedFS CSI and hostPath/local)
/// pass through byte-for-byte.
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
        return Ok((d.value, d.meta, None));
    }
    let csi = pv
        .spec
        .persistent_volume_source
        .csi
        .as_ref()
        .ok_or_else(|| "missing spec.csi".to_owned())?;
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
    // RC16FA-11: an adopted directory lives on exactly one node; without a
    // hostname affinity K3s could mount the PV on any node, where the data
    // is not.
    if is_adopted && hostname_affinity_node(&pv).is_none_or(|n| n.is_empty()) {
        return Err(format!(
            "adopted local.csi.rustkube.io PV `{}` has no kubernetes.io/hostname node affinity: \
             refusing to export it as a hostPath K3s could mount on a node without its data",
            pv.metadata.name
        ));
    }

    // F-036: only a PV pinned to one node with a uid can carry a verifiable
    // marker; any other RustKube-provisioned PV exports unmarked.
    let export_node =
        hostname_affinity_node(&pv).filter(|n| !n.is_empty() && !pv.metadata.uid.is_empty());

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
            } else if let Some(node) = export_node.as_deref() {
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
    let back = PersistentVolume::decode_from_storage(&out, &opts)
        .map_err(|e| format!("converted PV self-check decode: {e}"))?;
    let info = ConvertedLocalPv {
        name: back.metadata.name.clone(),
        target_kind: target_kind.to_owned(),
        path: path.to_owned(),
    };
    Ok((out, back.metadata, Some(info)))
}
