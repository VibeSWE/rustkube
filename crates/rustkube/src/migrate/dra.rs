//! `resource.k8s.io` (DRA) storage-version conversion for snapshot / bundle import.
//!
//! Upstream Kubernetes v1.37.3 stores `devicetaintrules` as `resource.k8s.io/v1beta2`
//! (`pkg/kubeapiserver/default_storage_factory_builder.go:87`) and older clusters
//! stored `deviceclasses`, `resourceclaims`, `resourceclaimtemplates` and
//! `resourceslices` as `resource.k8s.io/v1beta1` or `resource.k8s.io/v1beta2`
//! (and `devicetaintrules` as `resource.k8s.io/v1alpha3`). RustKube serves and
//! stores all five kinds as `resource.k8s.io/v1`.
//!
//! Conversions follow upstream `pkg/apis/resource/{v1beta2,v1beta1,v1alpha3}/conversion.go`:
//! * `v1beta2` and `v1alpha3` (`DeviceTaintRule`) are structurally identical to `v1`.
//! * `v1beta1` differs in three structs:
//!   1. `DeviceRequest` (`pkg/apis/resource/v1beta1/conversion.go:47-113`): flat main
//!      request fields (`deviceClassName`, `selectors`, `allocationMode`, `count`,
//!      `adminAccess`, `tolerations`, `capacity`, `derivedAttributes`) move into
//!      `exactly` whenever any of them is set (`hasAnyMainRequestFieldsSet`).
//!   2. `ResourceSliceSpec` (`conversion.go:167-182`): empty `nodeName: ""` and
//!      `allNodes: false` become omitted (`None`).
//!   3. `Device` (`conversion.go:201-261`): `basic.*` fields flatten directly onto
//!      the `Device` object.
//!
//! All JSON decodes use [`FieldValidation::Strict`] so unknown fields (such as
//! tombstoned fields from pre-1.37 clusters or unrecognized future fields) fail
//! closed with a clear error instead of being silently dropped.

use rk_api_meta::schema::Message;
use rk_api_resource::{resource_v1alpha3, resource_v1beta1, resource_v1beta2};
use rk_apiserver::registry::ResourceId;
use rk_wire::{DecodeOptions, FieldValidation};
use serde_json::{Map, Value};

/// `resource.k8s.io/v1`.
pub const API_VERSION_V1: &str = "resource.k8s.io/v1";
/// `resource.k8s.io/v1beta2`.
pub const API_VERSION_V1BETA2: &str = "resource.k8s.io/v1beta2";
/// `resource.k8s.io/v1beta1`.
pub const API_VERSION_V1BETA1: &str = "resource.k8s.io/v1beta1";
/// `resource.k8s.io/v1alpha3`.
pub const API_VERSION_V1ALPHA3: &str = "resource.k8s.io/v1alpha3";

/// Strict decode options used for all DRA objects (no silent field drops).
#[must_use]
pub fn strict_opts() -> DecodeOptions {
    DecodeOptions {
        validation: FieldValidation::Strict,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    }
}

/// Returns `true` when `api_version` is a convertible DRA API version for `id`.
#[must_use]
pub fn supports_version(id: ResourceId, api_version: &str) -> bool {
    match id {
        ResourceId::DeviceClasses
        | ResourceId::ResourceClaims
        | ResourceId::ResourceClaimTemplates
        | ResourceId::ResourceSlices => matches!(
            api_version,
            API_VERSION_V1 | API_VERSION_V1BETA2 | API_VERSION_V1BETA1
        ),
        ResourceId::DeviceTaintRules => matches!(
            api_version,
            API_VERSION_V1 | API_VERSION_V1BETA2 | API_VERSION_V1ALPHA3
        ),
        _ => false,
    }
}

/// Converts a non-`v1` DRA storage value (`v1beta2`, `v1beta1`, or `v1alpha3`
/// protobuf envelope or JSON) into `resource.k8s.io/v1` JSON.
///
/// Returns `Ok(None)` when `raw` is already `resource.k8s.io/v1` (or not a
/// convertible DRA version, letting the caller's strict `v1` codec decode or
/// report the exact error).
///
/// # Errors
/// Returns a descriptive error on malformed protobuf/JSON, unknown JSON fields
/// (`FieldValidation::Strict`), or kind/version mismatch.
pub fn as_v1_json(id: ResourceId, raw: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let api_version = if raw.starts_with(b"k8s\0") {
        let u = rk_wire::parse_unknown(raw).map_err(|e| format!("protobuf envelope: {e}"))?;
        u.api_version.to_owned()
    } else if raw.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
        let probe: Value = serde_json::from_slice(raw).map_err(|e| format!("JSON decode: {e}"))?;
        probe
            .get("apiVersion")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    } else {
        return Ok(None);
    };

    if api_version.is_empty() || api_version == API_VERSION_V1 {
        return Ok(None);
    }

    match (id, api_version.as_str()) {
        // ---- v1beta2 (structurally identical to v1) -------------------------
        (ResourceId::DeviceClasses, API_VERSION_V1BETA2) => {
            decode_and_rewrite::<resource_v1beta2::DeviceClass>(raw, API_VERSION_V1BETA2, |_| {})
                .map(Some)
        }
        (ResourceId::ResourceClaims, API_VERSION_V1BETA2) => {
            decode_and_rewrite::<resource_v1beta2::ResourceClaim>(raw, API_VERSION_V1BETA2, |_| {})
                .map(Some)
        }
        (ResourceId::ResourceClaimTemplates, API_VERSION_V1BETA2) => {
            decode_and_rewrite::<resource_v1beta2::ResourceClaimTemplate>(
                raw,
                API_VERSION_V1BETA2,
                |_| {},
            )
            .map(Some)
        }
        (ResourceId::ResourceSlices, API_VERSION_V1BETA2) => {
            decode_and_rewrite::<resource_v1beta2::ResourceSlice>(raw, API_VERSION_V1BETA2, |_| {})
                .map(Some)
        }
        (ResourceId::DeviceTaintRules, API_VERSION_V1BETA2) => decode_and_rewrite::<
            resource_v1beta2::DeviceTaintRule,
        >(
            raw, API_VERSION_V1BETA2, |_| {}
        )
        .map(Some),
        // ---- v1beta1 (upstream `pkg/apis/resource/v1beta1/conversion.go`) ---
        (ResourceId::DeviceClasses, API_VERSION_V1BETA1) => {
            decode_and_rewrite::<resource_v1beta1::DeviceClass>(raw, API_VERSION_V1BETA1, |_| {})
                .map(Some)
        }
        (ResourceId::ResourceClaims, API_VERSION_V1BETA1) => {
            decode_and_rewrite::<resource_v1beta1::ResourceClaim>(
                raw,
                API_VERSION_V1BETA1,
                convert_v1beta1_claim,
            )
            .map(Some)
        }
        (ResourceId::ResourceClaimTemplates, API_VERSION_V1BETA1) => {
            decode_and_rewrite::<resource_v1beta1::ResourceClaimTemplate>(
                raw,
                API_VERSION_V1BETA1,
                convert_v1beta1_claim_template,
            )
            .map(Some)
        }
        (ResourceId::ResourceSlices, API_VERSION_V1BETA1) => {
            decode_and_rewrite::<resource_v1beta1::ResourceSlice>(
                raw,
                API_VERSION_V1BETA1,
                convert_v1beta1_slice,
            )
            .map(Some)
        }
        // ---- v1alpha3 (DeviceTaintRule only; structurally identical to v1) --
        (ResourceId::DeviceTaintRules, API_VERSION_V1ALPHA3) => decode_and_rewrite::<
            resource_v1alpha3::DeviceTaintRule,
        >(
            raw, API_VERSION_V1ALPHA3, |_| {}
        )
        .map(Some),
        _ => Ok(None),
    }
}

fn decode_and_rewrite<T: Message + Default>(
    raw: &[u8],
    from_version: &str,
    transform: impl FnOnce(&mut Value),
) -> Result<Vec<u8>, String> {
    let opts = strict_opts();
    let typed: T = if raw.starts_with(b"k8s\0") {
        rk_wire::decode_protobuf(raw, &opts)
            .map_err(|e| format!("{from_version} protobuf decode: {e}"))?
    } else {
        let mut warnings = Vec::new();
        rk_wire::decode_json(raw, &opts, &mut warnings)
            .map_err(|e| format!("{from_version} JSON decode: {e}"))?
    };
    let mut buf = Vec::new();
    rk_wire::encode_json(&typed, &mut buf).map_err(|e| format!("{from_version} encode: {e}"))?;
    let mut doc: Value =
        serde_json::from_slice(&buf).map_err(|e| format!("{from_version} JSON: {e}"))?;
    transform(&mut doc);
    if let Some(obj) = doc.as_object_mut() {
        obj.insert(
            "apiVersion".to_owned(),
            Value::String(API_VERSION_V1.to_owned()),
        );
    }
    serde_json::to_vec(&doc).map_err(|e| format!("{API_VERSION_V1} encode: {e}"))
}

/// Upstream `Convert_v1beta1_DeviceRequest_To_resource_DeviceRequest`
/// (`pkg/apis/resource/v1beta1/conversion.go:47-113`).
fn convert_v1beta1_requests(requests: &mut Value) {
    const MAIN_FIELDS: [&str; 8] = [
        "deviceClassName",
        "selectors",
        "allocationMode",
        "count",
        "adminAccess",
        "tolerations",
        "capacity",
        "derivedAttributes",
    ];
    let Some(items) = requests.as_array_mut() else {
        return;
    };
    for req in items {
        let Some(obj) = req.as_object_mut() else {
            continue;
        };
        let mut exact = Map::new();
        let mut any_set = false;
        for field in MAIN_FIELDS {
            if let Some(val) = obj.remove(field) {
                let is_set = match field {
                    "deviceClassName" | "allocationMode" => {
                        val.as_str().is_some_and(|s| !s.is_empty())
                    }
                    "count" => val.as_i64().is_some_and(|n| n != 0),
                    "selectors" | "tolerations" | "derivedAttributes" => {
                        val.as_array().is_some_and(|a| !a.is_empty())
                    }
                    "adminAccess" | "capacity" => !val.is_null(),
                    _ => false,
                };
                if is_set {
                    any_set = true;
                }
                if !val.is_null() {
                    exact.insert(field.to_owned(), val);
                }
            }
        }
        if any_set {
            obj.insert("exactly".to_owned(), Value::Object(exact));
        }
    }
}

fn convert_v1beta1_claim(doc: &mut Value) {
    if let Some(requests) = doc
        .get_mut("spec")
        .and_then(|s| s.get_mut("devices"))
        .and_then(|d| d.get_mut("requests"))
    {
        convert_v1beta1_requests(requests);
    }
}

fn convert_v1beta1_claim_template(doc: &mut Value) {
    if let Some(requests) = doc
        .get_mut("spec")
        .and_then(|s| s.get_mut("spec"))
        .and_then(|s| s.get_mut("devices"))
        .and_then(|d| d.get_mut("requests"))
    {
        convert_v1beta1_requests(requests);
    }
}

/// Upstream `Convert_v1beta1_ResourceSliceSpec_To_resource_ResourceSliceSpec`
/// (`conversion.go:167-182`) and `Convert_v1beta1_Device_To_resource_Device`
/// (`conversion.go:201-261`).
fn convert_v1beta1_slice(doc: &mut Value) {
    let Some(spec) = doc.get_mut("spec").and_then(Value::as_object_mut) else {
        return;
    };
    if spec.get("nodeName").and_then(Value::as_str) == Some("") {
        spec.remove("nodeName");
    }
    if spec.get("allNodes").and_then(Value::as_bool) == Some(false) {
        spec.remove("allNodes");
    }
    if let Some(devices) = spec.get_mut("devices").and_then(Value::as_array_mut) {
        for dev in devices {
            let Some(obj) = dev.as_object_mut() else {
                continue;
            };
            if let Some(Value::Object(basic)) = obj.remove("basic") {
                for (k, v) in basic {
                    obj.insert(k, v);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::ObjectMeta;
    use rk_api_resource::{DeviceTaintRule, ResourceClaim, ResourceSlice};

    #[test]
    fn v1beta2_protobuf_devicetaintrule_converts_to_v1() {
        let mut v1b2 = resource_v1beta2::DeviceTaintRule {
            type_meta: resource_v1beta2::DeviceTaintRule::type_meta(),
            metadata: ObjectMeta {
                name: "drain-gpu".to_owned(),
                uid: "uid-dtr-b2".to_owned(),
                ..ObjectMeta::default()
            },
            spec: resource_v1beta2::DeviceTaintRuleSpec {
                device_selector: Some(Box::new(resource_v1beta2::DeviceTaintSelector {
                    driver: Some("gpu.example.com".to_owned()),
                    pool: Some("node-a".to_owned()),
                    device: Some("gpu-0".to_owned()),
                })),
                taint: resource_v1beta2::DeviceTaint {
                    key: "example.com/unhealthy".to_owned(),
                    value: "true".to_owned(),
                    effect: "NoExecute".to_owned(),
                    time_added: None,
                },
            },
            status: resource_v1beta2::DeviceTaintRuleStatus::default(),
        };
        let mut pb = Vec::new();
        rk_wire::encode_protobuf(&v1b2, &mut pb).unwrap();
        let json_v1 = as_v1_json(ResourceId::DeviceTaintRules, &pb)
            .unwrap()
            .expect("v1beta2 converts to v1");
        let mut w = Vec::new();
        let v1: DeviceTaintRule = rk_wire::decode_json(&json_v1, &strict_opts(), &mut w).unwrap();
        assert_eq!(v1.metadata.uid, "uid-dtr-b2");
        assert_eq!(v1.spec.taint.effect, "NoExecute");
        assert_eq!(v1.spec.taint.key, "example.com/unhealthy");
        assert_eq!(
            v1.spec
                .device_selector
                .as_deref()
                .and_then(|s| s.driver.as_deref()),
            Some("gpu.example.com")
        );
        // v1alpha3 also converts identically.
        v1b2.metadata.name = "drain-gpu".to_owned();
        let v1a3 = resource_v1alpha3::DeviceTaintRule {
            type_meta: resource_v1alpha3::DeviceTaintRule::type_meta(),
            metadata: v1b2.metadata,
            spec: resource_v1alpha3::DeviceTaintRuleSpec {
                device_selector: None,
                taint: resource_v1alpha3::DeviceTaint {
                    key: "example.com/unhealthy".to_owned(),
                    value: String::new(),
                    effect: "NoSchedule".to_owned(),
                    time_added: None,
                },
            },
            status: resource_v1alpha3::DeviceTaintRuleStatus::default(),
        };
        let mut pb_a3 = Vec::new();
        rk_wire::encode_protobuf(&v1a3, &mut pb_a3).unwrap();
        let json_v1_a3 = as_v1_json(ResourceId::DeviceTaintRules, &pb_a3)
            .unwrap()
            .expect("v1alpha3 converts to v1");
        let v1_a3: DeviceTaintRule =
            rk_wire::decode_json(&json_v1_a3, &strict_opts(), &mut w).unwrap();
        assert_eq!(v1_a3.spec.taint.effect, "NoSchedule");
    }

    #[test]
    fn v1beta1_protobuf_claim_and_slice_convert_to_v1() {
        let claim_b1 = resource_v1beta1::ResourceClaim {
            type_meta: resource_v1beta1::ResourceClaim::type_meta(),
            metadata: ObjectMeta {
                name: "claim-b1".to_owned(),
                namespace: "demo".to_owned(),
                uid: "uid-rc-b1".to_owned(),
                ..ObjectMeta::default()
            },
            spec: resource_v1beta1::ResourceClaimSpec {
                devices: resource_v1beta1::DeviceClaim {
                    requests: Some(vec![
                        resource_v1beta1::DeviceRequest {
                            name: "gpu".to_owned(),
                            device_class_name: "gpu.example.com".to_owned(),
                            allocation_mode: "ExactCount".to_owned(),
                            count: 2,
                            tolerations: vec![resource_v1beta1::DeviceToleration {
                                key: "example.com/unhealthy".to_owned(),
                                operator: "Exists".to_owned(),
                                effect: "NoExecute".to_owned(),
                                ..resource_v1beta1::DeviceToleration::default()
                            }],
                            ..resource_v1beta1::DeviceRequest::default()
                        },
                        resource_v1beta1::DeviceRequest {
                            name: "fallback".to_owned(),
                            first_available: vec![resource_v1beta1::DeviceSubRequest {
                                name: "sub".to_owned(),
                                device_class_name: "gpu.example.com".to_owned(),
                                ..resource_v1beta1::DeviceSubRequest::default()
                            }],
                            ..resource_v1beta1::DeviceRequest::default()
                        },
                    ]),
                    ..resource_v1beta1::DeviceClaim::default()
                },
            },
            status: resource_v1beta1::ResourceClaimStatus::default(),
        };
        let mut pb = Vec::new();
        rk_wire::encode_protobuf(&claim_b1, &mut pb).unwrap();
        let json_v1 = as_v1_json(ResourceId::ResourceClaims, &pb)
            .unwrap()
            .expect("v1beta1 claim converts");
        let mut w = Vec::new();
        let v1: ResourceClaim = rk_wire::decode_json(&json_v1, &strict_opts(), &mut w).unwrap();
        assert_eq!(v1.metadata.uid, "uid-rc-b1");
        let reqs = v1.spec.devices.requests.as_deref().unwrap();
        let exact = reqs[0].exactly.as_deref().unwrap();
        assert_eq!(exact.device_class_name, "gpu.example.com");
        assert_eq!(exact.count, 2);
        assert_eq!(exact.tolerations.len(), 1);
        assert!(reqs[1].exactly.is_none());
        assert_eq!(reqs[1].first_available.len(), 1);

        let slice_b1 = resource_v1beta1::ResourceSlice {
            type_meta: resource_v1beta1::ResourceSlice::type_meta(),
            metadata: ObjectMeta {
                name: "slice-b1".to_owned(),
                uid: "uid-rs-b1".to_owned(),
                ..ObjectMeta::default()
            },
            spec: resource_v1beta1::ResourceSliceSpec {
                driver: "gpu.example.com".to_owned(),
                pool: resource_v1beta1::ResourcePool {
                    name: "node-a".to_owned(),
                    generation: 1,
                    resource_slice_count: 1,
                },
                node_name: String::new(),
                all_nodes: false,
                devices: vec![resource_v1beta1::Device {
                    name: "gpu-0".to_owned(),
                    basic: Some(Box::new(resource_v1beta1::BasicDevice {
                        taints: vec![resource_v1beta1::DeviceTaint {
                            key: "example.com/taint".to_owned(),
                            value: "yes".to_owned(),
                            effect: "NoExecute".to_owned(),
                            time_added: None,
                        }],
                        ..resource_v1beta1::BasicDevice::default()
                    })),
                }],
                ..resource_v1beta1::ResourceSliceSpec::default()
            },
        };
        let mut pb_s = Vec::new();
        rk_wire::encode_protobuf(&slice_b1, &mut pb_s).unwrap();
        let json_s = as_v1_json(ResourceId::ResourceSlices, &pb_s)
            .unwrap()
            .expect("v1beta1 slice converts");
        let v1_s: ResourceSlice = rk_wire::decode_json(&json_s, &strict_opts(), &mut w).unwrap();
        assert!(v1_s.spec.node_name.is_none());
        assert!(v1_s.spec.all_nodes.is_none());
        assert_eq!(v1_s.spec.devices[0].name, "gpu-0");
        assert_eq!(v1_s.spec.devices[0].taints[0].key, "example.com/taint");
    }
}
