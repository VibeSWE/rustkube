//! `autoscaling/v1` ⇄ `autoscaling/v2` `HorizontalPodAutoscaler`
//! conversion (port of `pkg/apis/autoscaling/v1/conversion.go`, Kubernetes
//! v1.37.3).
//!
//! `autoscaling/v2` is the storage version (upstream
//! `StorageVersion: autoscaling/v2`); `autoscaling/v1` is a cohabiting view
//! whose `encode_for_storage` / `decode_from_storage` convert through here,
//! so both versions read and write one `/registry/horizontalpodautoscalers/`
//! object.
//!
//! What `v1` cannot express rides in the upstream annotations, so a
//! v2 → v1 → v2 round trip (a `v1` client updating a `v2` object) is
//! lossless:
//!
//! * [`METRIC_SPECS_ANNOTATION`] — every spec metric except the `cpu`
//!   `Utilization` one (which maps to `targetCPUUtilizationPercentage`), in
//!   the `autoscaling/v1` `MetricSpec` JSON shape,
//! * [`METRIC_STATUSES_ANNOTATION`] — **all** current metrics (the raw `cpu`
//!   value included) in the `v1` `MetricStatus` shape,
//! * [`CONDITIONS_ANNOTATION`] — the status conditions,
//! * [`BEHAVIOR_ANNOTATION`] — `spec.behavior` (internal/`v2` JSON).
//!
//! Converting back consumes (removes) those annotations. A malformed
//! annotation is left in place rather than failing the request (upstream
//! returns a conversion error).

use std::collections::BTreeMap;

use rk_api_autoscaling::autoscaling_v2::{
    self as v2, HorizontalPodAutoscaler as HpaV2, MetricSpec, MetricStatus,
};
use rk_api_autoscaling::defaults::v2::DEFAULT_CPU_UTILIZATION;
use rk_api_autoscaling::{
    HorizontalPodAutoscaler as HpaV1, HorizontalPodAutoscalerSpec, HorizontalPodAutoscalerStatus,
};
use rk_api_meta::TypeMeta;
use rk_api_meta::schema::Message;
use serde_json::{Map, Value};

/// `autoscaling.MetricSpecsAnnotation`.
pub const METRIC_SPECS_ANNOTATION: &str = "autoscaling.alpha.kubernetes.io/metrics";
/// `autoscaling.MetricStatusesAnnotation`.
pub const METRIC_STATUSES_ANNOTATION: &str = "autoscaling.alpha.kubernetes.io/current-metrics";
/// `autoscaling.HorizontalPodAutoscalerConditionsAnnotation`.
pub const CONDITIONS_ANNOTATION: &str = "autoscaling.alpha.kubernetes.io/conditions";
/// `autoscaling.BehaviorSpecsAnnotation`.
pub const BEHAVIOR_ANNOTATION: &str = "autoscaling.alpha.kubernetes.io/behavior";

fn to_value<M: Message>(m: &M) -> Option<Value> {
    let mut buf = Vec::new();
    rk_wire::encode_json(m, &mut buf).ok()?;
    serde_json::from_slice(&buf).ok()
}

fn from_value<M: Message>(v: &Value) -> Option<M> {
    let raw = serde_json::to_vec(v).ok()?;
    let mut warnings = Vec::new();
    rk_wire::decode_json(&raw, &rk_wire::DecodeOptions::default(), &mut warnings).ok()
}

/// A JSON object of the `Some` / non-null entries of `kv`.
fn obj<const N: usize>(kv: [(&str, Option<&Value>); N]) -> Value {
    let mut m = Map::new();
    for (k, v) in kv {
        if let Some(v) = v.filter(|v| !v.is_null()) {
            m.insert(k.to_owned(), v.clone());
        }
    }
    Value::Object(m)
}

fn at<'a>(v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(v, |v, k| v.get(*k))
}

fn s(v: &str) -> Value {
    Value::String(v.to_owned())
}

fn is_cpu_utilization(m: &MetricSpec) -> bool {
    m.type_ == "Resource"
        && m.resource
            .as_deref()
            .is_some_and(|r| r.name == "cpu" && r.target.average_utilization.is_some())
}

// ---- v2 JSON -> v1 JSON -----------------------------------------------------

/// `Convert_autoscaling_MetricSpec_To_v1_MetricSpec` over JSON.
fn spec_to_v1(m: &Value) -> Value {
    let ty = m.get("type").and_then(Value::as_str).unwrap_or_default();
    let (key, body) = match ty {
        "Object" => {
            let o = m.get("object").unwrap_or(&Value::Null);
            (
                "object",
                obj([
                    ("target", o.get("describedObject")),
                    ("metricName", at(o, &["metric", "name"])),
                    ("targetValue", at(o, &["target", "value"])),
                    ("selector", at(o, &["metric", "selector"])),
                    ("averageValue", at(o, &["target", "averageValue"])),
                ]),
            )
        }
        "Pods" => {
            let p = m.get("pods").unwrap_or(&Value::Null);
            (
                "pods",
                obj([
                    ("metricName", at(p, &["metric", "name"])),
                    ("targetAverageValue", at(p, &["target", "averageValue"])),
                    ("selector", at(p, &["metric", "selector"])),
                ]),
            )
        }
        "Resource" | "ContainerResource" => {
            let key = if ty == "Resource" {
                "resource"
            } else {
                "containerResource"
            };
            let r = m.get(key).unwrap_or(&Value::Null);
            (
                key,
                obj([
                    ("name", r.get("name")),
                    (
                        "targetAverageUtilization",
                        at(r, &["target", "averageUtilization"]),
                    ),
                    ("targetAverageValue", at(r, &["target", "averageValue"])),
                    ("container", r.get("container")),
                ]),
            )
        }
        "External" => {
            let e = m.get("external").unwrap_or(&Value::Null);
            (
                "external",
                obj([
                    ("metricName", at(e, &["metric", "name"])),
                    ("metricSelector", at(e, &["metric", "selector"])),
                    ("targetValue", at(e, &["target", "value"])),
                    ("targetAverageValue", at(e, &["target", "averageValue"])),
                ]),
            )
        }
        _ => return obj([("type", m.get("type"))]),
    };
    obj([("type", Some(&s(ty))), (key, Some(&body))])
}

/// `Convert_autoscaling_MetricStatus_To_v1_MetricStatus` over JSON.
fn status_to_v1(m: &Value) -> Value {
    let ty = m.get("type").and_then(Value::as_str).unwrap_or_default();
    let (key, body) = match ty {
        "Object" => {
            let o = m.get("object").unwrap_or(&Value::Null);
            (
                "object",
                obj([
                    ("target", o.get("describedObject")),
                    ("metricName", at(o, &["metric", "name"])),
                    ("currentValue", at(o, &["current", "value"])),
                    ("selector", at(o, &["metric", "selector"])),
                    ("averageValue", at(o, &["current", "averageValue"])),
                ]),
            )
        }
        "Pods" => {
            let p = m.get("pods").unwrap_or(&Value::Null);
            (
                "pods",
                obj([
                    ("metricName", at(p, &["metric", "name"])),
                    ("currentAverageValue", at(p, &["current", "averageValue"])),
                    ("selector", at(p, &["metric", "selector"])),
                ]),
            )
        }
        "Resource" | "ContainerResource" => {
            let key = if ty == "Resource" {
                "resource"
            } else {
                "containerResource"
            };
            let r = m.get(key).unwrap_or(&Value::Null);
            (
                key,
                obj([
                    ("name", r.get("name")),
                    (
                        "currentAverageUtilization",
                        at(r, &["current", "averageUtilization"]),
                    ),
                    ("currentAverageValue", at(r, &["current", "averageValue"])),
                    ("container", r.get("container")),
                ]),
            )
        }
        "External" => {
            let e = m.get("external").unwrap_or(&Value::Null);
            (
                "external",
                obj([
                    ("metricName", at(e, &["metric", "name"])),
                    ("metricSelector", at(e, &["metric", "selector"])),
                    ("currentValue", at(e, &["current", "value"])),
                    ("currentAverageValue", at(e, &["current", "averageValue"])),
                ]),
            )
        }
        _ => return obj([("type", m.get("type"))]),
    };
    obj([("type", Some(&s(ty))), (key, Some(&body))])
}

// ---- v1 JSON -> v2 JSON -----------------------------------------------------

fn metric_id(name: Option<&Value>, selector: Option<&Value>) -> Value {
    obj([("name", name), ("selector", selector)])
}

/// `Convert_v1_MetricSpec_To_autoscaling_MetricSpec` over JSON (the target
/// type follows upstream: `Utilization` when a utilization is set, `Value` /
/// `AverageValue` by which value is present).
fn spec_from_v1(m: &Value) -> Value {
    let ty = m.get("type").and_then(Value::as_str).unwrap_or_default();
    let (key, body) = match ty {
        "Object" => {
            let o = m.get("object").unwrap_or(&Value::Null);
            let avg = o.get("averageValue").filter(|v| !v.is_null());
            let target = if avg.is_some() {
                obj([("type", Some(&s("AverageValue"))), ("averageValue", avg)])
            } else {
                obj([("type", Some(&s("Value"))), ("value", o.get("targetValue"))])
            };
            (
                "object",
                obj([
                    ("describedObject", o.get("target")),
                    ("target", Some(&target)),
                    (
                        "metric",
                        Some(&metric_id(o.get("metricName"), o.get("selector"))),
                    ),
                ]),
            )
        }
        "Pods" => {
            let p = m.get("pods").unwrap_or(&Value::Null);
            let target = obj([
                ("type", Some(&s("AverageValue"))),
                ("averageValue", p.get("targetAverageValue")),
            ]);
            (
                "pods",
                obj([
                    (
                        "metric",
                        Some(&metric_id(p.get("metricName"), p.get("selector"))),
                    ),
                    ("target", Some(&target)),
                ]),
            )
        }
        "Resource" | "ContainerResource" => {
            let key = if ty == "Resource" {
                "resource"
            } else {
                "containerResource"
            };
            let r = m.get(key).unwrap_or(&Value::Null);
            let util = r.get("targetAverageUtilization").filter(|v| !v.is_null());
            let kind = if util.is_some() {
                "Utilization"
            } else {
                "AverageValue"
            };
            let target = obj([
                ("type", Some(&s(kind))),
                ("averageUtilization", util),
                ("averageValue", r.get("targetAverageValue")),
            ]);
            (
                key,
                obj([
                    ("name", r.get("name")),
                    ("target", Some(&target)),
                    ("container", r.get("container")),
                ]),
            )
        }
        "External" => {
            let e = m.get("external").unwrap_or(&Value::Null);
            let avg = e.get("targetAverageValue").filter(|v| !v.is_null());
            let kind = if avg.is_some() {
                "AverageValue"
            } else {
                "Value"
            };
            let target = obj([
                ("type", Some(&s(kind))),
                ("value", e.get("targetValue")),
                ("averageValue", avg),
            ]);
            (
                "external",
                obj([
                    (
                        "metric",
                        Some(&metric_id(e.get("metricName"), e.get("metricSelector"))),
                    ),
                    ("target", Some(&target)),
                ]),
            )
        }
        _ => return obj([("type", m.get("type"))]),
    };
    obj([("type", Some(&s(ty))), (key, Some(&body))])
}

/// `Convert_v1_MetricStatus_To_autoscaling_MetricStatus` over JSON.
fn status_from_v1(m: &Value) -> Value {
    let ty = m.get("type").and_then(Value::as_str).unwrap_or_default();
    let (key, body) = match ty {
        "Object" => {
            let o = m.get("object").unwrap_or(&Value::Null);
            let current = obj([
                ("value", o.get("currentValue")),
                ("averageValue", o.get("averageValue")),
            ]);
            (
                "object",
                obj([
                    (
                        "metric",
                        Some(&metric_id(o.get("metricName"), o.get("selector"))),
                    ),
                    ("current", Some(&current)),
                    ("describedObject", o.get("target")),
                ]),
            )
        }
        "Pods" => {
            let p = m.get("pods").unwrap_or(&Value::Null);
            let current = obj([("averageValue", p.get("currentAverageValue"))]);
            (
                "pods",
                obj([
                    (
                        "metric",
                        Some(&metric_id(p.get("metricName"), p.get("selector"))),
                    ),
                    ("current", Some(&current)),
                ]),
            )
        }
        "Resource" | "ContainerResource" => {
            let key = if ty == "Resource" {
                "resource"
            } else {
                "containerResource"
            };
            let r = m.get(key).unwrap_or(&Value::Null);
            let current = obj([
                ("averageUtilization", r.get("currentAverageUtilization")),
                ("averageValue", r.get("currentAverageValue")),
            ]);
            (
                key,
                obj([
                    ("name", r.get("name")),
                    ("current", Some(&current)),
                    ("container", r.get("container")),
                ]),
            )
        }
        "External" => {
            let e = m.get("external").unwrap_or(&Value::Null);
            let current = obj([
                ("value", e.get("currentValue")),
                ("averageValue", e.get("currentAverageValue")),
            ]);
            (
                "external",
                obj([
                    (
                        "metric",
                        Some(&metric_id(e.get("metricName"), e.get("metricSelector"))),
                    ),
                    ("current", Some(&current)),
                ]),
            )
        }
        _ => return obj([("type", m.get("type"))]),
    };
    obj([("type", Some(&s(ty))), (key, Some(&body))])
}

// ---- behavior JSON conversion (v2 camelCase <-> upstream internal PascalCase)

fn policy_to_v1(p: &Value) -> Value {
    obj([
        ("Type", p.get("type")),
        ("Value", p.get("value")),
        ("PeriodSeconds", p.get("periodSeconds")),
    ])
}

fn rules_to_v1(r: &Value) -> Value {
    let policies = r
        .get("policies")
        .and_then(Value::as_array)
        .map(|arr| Value::Array(arr.iter().map(policy_to_v1).collect()));
    obj([
        (
            "StabilizationWindowSeconds",
            r.get("stabilizationWindowSeconds"),
        ),
        ("SelectPolicy", r.get("selectPolicy")),
        ("Policies", policies.as_ref()),
        ("Tolerance", r.get("tolerance")),
    ])
}

/// Converts `autoscaling/v2` `HorizontalPodAutoscalerBehavior` JSON into the
/// upstream internal Go PascalCase JSON written to [`BEHAVIOR_ANNOTATION`].
fn behavior_to_v1(b: &Value) -> Value {
    let up = b.get("scaleUp").filter(|v| !v.is_null()).map(rules_to_v1);
    let down = b.get("scaleDown").filter(|v| !v.is_null()).map(rules_to_v1);
    obj([("ScaleUp", up.as_ref()), ("ScaleDown", down.as_ref())])
}

fn either<'a>(v: &'a Value, pascal: &str, camel: &str) -> Option<&'a Value> {
    v.get(pascal).or_else(|| v.get(camel))
}

fn policy_from_v1(p: &Value) -> Option<Value> {
    if !p.is_object() {
        return None;
    }
    Some(obj([
        ("type", either(p, "Type", "type")),
        ("value", either(p, "Value", "value")),
        ("periodSeconds", either(p, "PeriodSeconds", "periodSeconds")),
    ]))
}

fn rules_from_v1(r: &Value) -> Option<Value> {
    if !r.is_object() {
        return None;
    }
    let policies = match either(r, "Policies", "policies").filter(|v| !v.is_null()) {
        Some(v) => {
            let arr = v.as_array()?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(policy_from_v1(item)?);
            }
            Some(Value::Array(out))
        }
        None => None,
    };
    Some(obj([
        (
            "stabilizationWindowSeconds",
            either(
                r,
                "StabilizationWindowSeconds",
                "stabilizationWindowSeconds",
            ),
        ),
        ("selectPolicy", either(r, "SelectPolicy", "selectPolicy")),
        ("policies", policies.as_ref()),
        ("tolerance", either(r, "Tolerance", "tolerance")),
    ]))
}

/// Normalizes [`BEHAVIOR_ANNOTATION`] JSON from upstream internal Go
/// PascalCase (or v2 camelCase) into `autoscaling/v2` camelCase JSON.
fn behavior_from_v1(v: &Value) -> Option<Value> {
    if !v.is_object() {
        return None;
    }
    let up = match either(v, "ScaleUp", "scaleUp").filter(|x| !x.is_null()) {
        Some(r) => Some(rules_from_v1(r)?),
        None => None,
    };
    let down = match either(v, "ScaleDown", "scaleDown").filter(|x| !x.is_null()) {
        Some(r) => Some(rules_from_v1(r)?),
        None => None,
    };
    Some(obj([
        ("scaleUp", up.as_ref()),
        ("scaleDown", down.as_ref()),
    ]))
}

// ---- object conversion ------------------------------------------------------

fn put_json(ann: &mut BTreeMap<String, String>, key: &str, v: &Value) {
    if let Ok(enc) = serde_json::to_string(v) {
        ann.insert(key.to_owned(), enc);
    }
}

/// `autoscaling/v2` → `autoscaling/v1`
/// (`Convert_autoscaling_HorizontalPodAutoscaler_To_v1_HorizontalPodAutoscaler`).
#[must_use]
pub fn v2_to_v1(hpa: &HpaV2) -> HpaV1 {
    let mut metadata = hpa.metadata.clone();
    let mut ann = metadata.annotations.take().unwrap_or_default();
    let spec = &hpa.spec;
    let cpu_idx = spec.metrics.iter().position(is_cpu_utilization);
    let target_cpu = cpu_idx
        .and_then(|i| spec.metrics.get(i))
        .and_then(|m| m.resource.as_deref())
        .and_then(|r| r.target.average_utilization);
    let other: Vec<Value> = spec
        .metrics
        .iter()
        .enumerate()
        .filter(|(i, _)| Some(*i) != cpu_idx)
        .filter_map(|(_, m)| to_value(m))
        .map(|v| spec_to_v1(&v))
        .collect();
    if !other.is_empty() {
        put_json(&mut ann, METRIC_SPECS_ANNOTATION, &Value::Array(other));
    }
    let current = hpa.status.current_metrics.as_deref().unwrap_or_default();
    if !current.is_empty() {
        let all: Vec<Value> = current
            .iter()
            .filter_map(to_value)
            .map(|v| status_to_v1(&v))
            .collect();
        put_json(&mut ann, METRIC_STATUSES_ANNOTATION, &Value::Array(all));
    }
    if let Some(b) = spec.behavior.as_deref().and_then(to_value) {
        put_json(&mut ann, BEHAVIOR_ANNOTATION, &behavior_to_v1(&b));
    }
    if !hpa.status.conditions.is_empty() {
        let conds: Vec<Value> = hpa.status.conditions.iter().filter_map(to_value).collect();
        put_json(&mut ann, CONDITIONS_ANNOTATION, &Value::Array(conds));
    }
    metadata.annotations = (!ann.is_empty()).then_some(ann);
    let current_cpu = current
        .iter()
        .filter(|m| m.type_ == "Resource")
        .filter_map(|m| m.resource.as_deref())
        .filter(|r| r.name == "cpu")
        .find_map(|r| r.current.average_utilization);
    HpaV1 {
        type_meta: TypeMeta::new(rk_api_autoscaling::API_VERSION, "HorizontalPodAutoscaler"),
        metadata,
        spec: HorizontalPodAutoscalerSpec {
            scale_target_ref: rk_api_autoscaling::CrossVersionObjectReference {
                kind: spec.scale_target_ref.kind.clone(),
                name: spec.scale_target_ref.name.clone(),
                api_version: spec.scale_target_ref.api_version.clone(),
            },
            min_replicas: spec.min_replicas,
            max_replicas: spec.max_replicas,
            target_cpu_utilization_percentage: target_cpu,
        },
        status: HorizontalPodAutoscalerStatus {
            observed_generation: hpa.status.observed_generation,
            last_scale_time: hpa.status.last_scale_time,
            current_replicas: hpa.status.current_replicas,
            desired_replicas: hpa.status.desired_replicas,
            current_cpu_utilization_percentage: current_cpu,
        },
    }
}

/// Removes and parses annotation `key` as a JSON array (a malformed value
/// stays in place).
fn take_array(ann: &mut BTreeMap<String, String>, key: &str) -> Option<Vec<Value>> {
    let parsed = serde_json::from_str::<Vec<Value>>(ann.get(key)?).ok()?;
    ann.remove(key);
    Some(parsed)
}

fn cpu_metric_status(utilization: i32) -> MetricStatus {
    MetricStatus {
        type_: "Resource".to_owned(),
        resource: Some(Box::new(v2::ResourceMetricStatus {
            name: "cpu".to_owned(),
            current: v2::MetricValueStatus {
                average_utilization: Some(utilization),
                ..v2::MetricValueStatus::default()
            },
        })),
        ..MetricStatus::default()
    }
}

fn cpu_metric_spec(utilization: i32) -> MetricSpec {
    let mut m = rk_api_autoscaling::defaults::v2::default_cpu_metric();
    if let Some(r) = m.resource.as_deref_mut() {
        r.target.average_utilization = Some(utilization);
    }
    m
}

/// `autoscaling/v1` → `autoscaling/v2`
/// (`Convert_v1_HorizontalPodAutoscaler_To_autoscaling_HorizontalPodAutoscaler`).
#[must_use]
pub fn v1_to_v2(hpa: &HpaV1) -> HpaV2 {
    let mut metadata = hpa.metadata.clone();
    let mut ann = metadata.annotations.take().unwrap_or_default();
    let mut metrics: Vec<MetricSpec> = take_array(&mut ann, METRIC_SPECS_ANNOTATION)
        .unwrap_or_default()
        .iter()
        .filter_map(|v| from_value(&spec_from_v1(v)))
        .collect();
    if let Some(cpu) = hpa.spec.target_cpu_utilization_percentage {
        metrics.push(cpu_metric_spec(cpu));
    }
    // `autoscaling/v1` formerly defaulted CPU in the controller; the
    // conversion makes it explicit once the full metric set is known.
    if metrics.is_empty() {
        metrics.push(cpu_metric_spec(DEFAULT_CPU_UTILIZATION));
    }
    let current_metrics = match take_array(&mut ann, METRIC_STATUSES_ANNOTATION) {
        // The annotation holds every status (the raw cpu value included).
        Some(all) => Some(
            all.iter()
                .filter_map(|v| from_value(&status_from_v1(v)))
                .collect(),
        ),
        None => hpa
            .status
            .current_cpu_utilization_percentage
            .map(|cpu| vec![cpu_metric_status(cpu)]),
    };
    let conditions = take_array(&mut ann, CONDITIONS_ANNOTATION)
        .unwrap_or_default()
        .iter()
        .filter_map(from_value)
        .collect();
    let behavior = ann
        .get(BEHAVIOR_ANNOTATION)
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|v| behavior_from_v1(&v))
        .and_then(|v| from_value::<v2::HorizontalPodAutoscalerBehavior>(&v));
    if behavior.is_some() {
        ann.remove(BEHAVIOR_ANNOTATION);
    }
    metadata.annotations = (!ann.is_empty()).then_some(ann);
    let r = &hpa.spec.scale_target_ref;
    HpaV2 {
        type_meta: TypeMeta::new(
            rk_api_autoscaling::API_VERSION_V2,
            "HorizontalPodAutoscaler",
        ),
        metadata,
        spec: v2::HorizontalPodAutoscalerSpec {
            scale_target_ref: v2::CrossVersionObjectReference {
                kind: r.kind.clone(),
                name: r.name.clone(),
                api_version: r.api_version.clone(),
            },
            min_replicas: hpa.spec.min_replicas,
            max_replicas: hpa.spec.max_replicas,
            metrics,
            behavior: behavior.map(Box::new),
        },
        status: v2::HorizontalPodAutoscalerStatus {
            observed_generation: hpa.status.observed_generation,
            last_scale_time: hpa.status.last_scale_time,
            current_replicas: hpa.status.current_replicas,
            desired_replicas: hpa.status.desired_replicas,
            current_metrics,
            conditions,
        },
    }
}

/// Decodes a stored HPA entry into `autoscaling/v2`, whichever version's
/// envelope it carries (entries written before `v2` became the storage
/// version are `autoscaling/v1`).
pub(crate) fn decode_v2(
    raw: &[u8],
    opts: &rk_wire::DecodeOptions,
) -> Result<HpaV2, rk_wire::WireError> {
    let legacy =
        rk_wire::parse_unknown(raw).is_ok_and(|u| u.api_version == rk_api_autoscaling::API_VERSION);
    if legacy {
        rk_wire::decode_protobuf::<HpaV1>(raw, opts).map(|v1| v1_to_v2(&v1))
    } else {
        rk_wire::decode_protobuf::<HpaV2>(raw, opts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::{LabelSelector, Quantity, Time};

    fn q(s: &str) -> Quantity {
        s.parse().unwrap_or_default()
    }

    fn rich_v2() -> HpaV2 {
        let mut hpa = HpaV2::default();
        hpa.metadata.name = "web".to_owned();
        hpa.metadata.namespace = "default".to_owned();
        hpa.metadata.annotations = Some([("keep".to_owned(), "me".to_owned())].into());
        hpa.spec.scale_target_ref = v2::CrossVersionObjectReference {
            kind: "Deployment".to_owned(),
            name: "web".to_owned(),
            api_version: "apps/v1".to_owned(),
        };
        hpa.spec.min_replicas = Some(2);
        hpa.spec.max_replicas = 9;
        let selector = Some(Box::new(LabelSelector {
            match_labels: Some([("tier".to_owned(), "fe".to_owned())].into()),
            ..LabelSelector::default()
        }));
        hpa.spec.metrics = vec![
            MetricSpec {
                type_: "Pods".to_owned(),
                pods: Some(Box::new(v2::PodsMetricSource {
                    metric: v2::MetricIdentifier {
                        name: "qps".to_owned(),
                        selector: selector.clone(),
                    },
                    target: v2::MetricTarget {
                        type_: "AverageValue".to_owned(),
                        average_value: Some(q("10")),
                        ..v2::MetricTarget::default()
                    },
                })),
                ..MetricSpec::default()
            },
            MetricSpec {
                type_: "External".to_owned(),
                external: Some(Box::new(v2::ExternalMetricSource {
                    metric: v2::MetricIdentifier {
                        name: "queue".to_owned(),
                        selector,
                    },
                    target: v2::MetricTarget {
                        type_: "Value".to_owned(),
                        value: Some(q("30")),
                        ..v2::MetricTarget::default()
                    },
                })),
                ..MetricSpec::default()
            },
            MetricSpec {
                type_: "Resource".to_owned(),
                resource: Some(Box::new(v2::ResourceMetricSource {
                    name: "memory".to_owned(),
                    target: v2::MetricTarget {
                        type_: "AverageValue".to_owned(),
                        average_value: Some(q("512Mi")),
                        ..v2::MetricTarget::default()
                    },
                })),
                ..MetricSpec::default()
            },
            cpu_metric_spec(70),
        ];
        hpa.spec.behavior = Some(Box::new(v2::HorizontalPodAutoscalerBehavior {
            scale_down: Some(Box::new(v2::HPAScalingRules {
                stabilization_window_seconds: Some(120),
                select_policy: Some("Min".to_owned()),
                policies: vec![v2::HPAScalingPolicy {
                    type_: "Pods".to_owned(),
                    value: 1,
                    period_seconds: 60,
                }],
                tolerance: None,
            })),
            scale_up: None,
        }));
        hpa.status.current_replicas = 3;
        hpa.status.desired_replicas = 4;
        hpa.status.current_metrics = Some(vec![
            MetricStatus {
                type_: "Pods".to_owned(),
                pods: Some(Box::new(v2::PodsMetricStatus {
                    metric: v2::MetricIdentifier {
                        name: "qps".to_owned(),
                        selector: None,
                    },
                    current: v2::MetricValueStatus {
                        average_value: Some(q("7")),
                        ..v2::MetricValueStatus::default()
                    },
                })),
                ..MetricStatus::default()
            },
            cpu_metric_status(55),
        ]);
        hpa.status.conditions = vec![v2::HorizontalPodAutoscalerCondition {
            type_: "AbleToScale".to_owned(),
            status: "True".to_owned(),
            last_transition_time: Time::from_unix_seconds(1_700_000_000),
            reason: "ReadyForNewScale".to_owned(),
            message: "ok".to_owned(),
            observed_generation: None,
        }];
        hpa
    }

    #[test]
    fn v2_to_v1_maps_cpu_and_annotates_the_rest() {
        let v1 = v2_to_v1(&rich_v2());
        assert_eq!(v1.spec.target_cpu_utilization_percentage, Some(70));
        assert_eq!(v1.status.current_cpu_utilization_percentage, Some(55));
        assert_eq!((v1.spec.min_replicas, v1.spec.max_replicas), (Some(2), 9));
        let ann = v1.metadata.annotations.clone().unwrap_or_default();
        assert_eq!(ann.get("keep").map(String::as_str), Some("me"));
        let specs: Value = serde_json::from_str(&ann[METRIC_SPECS_ANNOTATION]).unwrap();
        assert_eq!(
            specs,
            serde_json::json!([
                {"type":"Pods","pods":{"metricName":"qps","targetAverageValue":"10",
                    "selector":{"matchLabels":{"tier":"fe"}}}},
                {"type":"External","external":{"metricName":"queue",
                    "metricSelector":{"matchLabels":{"tier":"fe"}},"targetValue":"30"}},
                {"type":"Resource","resource":{"name":"memory","targetAverageValue":"512Mi"}}
            ])
        );
        let statuses: Value = serde_json::from_str(&ann[METRIC_STATUSES_ANNOTATION]).unwrap();
        assert_eq!(
            statuses,
            serde_json::json!([
                {"type":"Pods","pods":{"metricName":"qps","currentAverageValue":"7"}},
                {"type":"Resource","resource":{"name":"cpu","currentAverageUtilization":55}}
            ])
        );
        assert!(ann.contains_key(BEHAVIOR_ANNOTATION));
        assert!(ann.contains_key(CONDITIONS_ANNOTATION));
    }

    #[test]
    fn v2_v1_v2_round_trip_is_lossless() {
        let v2 = rich_v2();
        let back = v1_to_v2(&v2_to_v1(&v2));
        assert_eq!(back.metadata, v2.metadata);
        assert_eq!(back.spec, v2.spec);
        assert_eq!(back.status, v2.status);
    }

    #[test]
    fn plain_v1_converts_with_explicit_cpu_default() {
        let mut v1 = HpaV1::default();
        v1.spec.max_replicas = 3;
        let v2 = v1_to_v2(&v1);
        assert_eq!(
            v2.spec.metrics,
            vec![cpu_metric_spec(DEFAULT_CPU_UTILIZATION)]
        );
        assert!(v2.metadata.annotations.is_none());
        v1.spec.target_cpu_utilization_percentage = Some(42);
        v1.status.current_cpu_utilization_percentage = Some(12);
        let v2 = v1_to_v2(&v1);
        assert_eq!(v2.spec.metrics, vec![cpu_metric_spec(42)]);
        assert_eq!(v2.status.current_metrics, Some(vec![cpu_metric_status(12)]));
        let again = v2_to_v1(&v2);
        assert_eq!(again.spec, v1.spec);
        assert_eq!(again.status, v1.status);
        // The cpu status rides in the current-metrics annotation (raw value).
        assert!(again.metadata.annotations.is_some_and(|a| a.len() == 1));
    }

    #[test]
    fn stored_v1_entries_decode_as_v2() {
        let mut v1 = HpaV1 {
            type_meta: TypeMeta::new(rk_api_autoscaling::API_VERSION, "HorizontalPodAutoscaler"),
            ..Default::default()
        };
        v1.metadata.name = "legacy".to_owned();
        v1.spec.max_replicas = 5;
        v1.spec.target_cpu_utilization_percentage = Some(60);
        let mut raw = Vec::new();
        rk_wire::encode_protobuf(&v1, &mut raw).unwrap();
        let opts = rk_wire::DecodeOptions::default();
        let v2 = decode_v2(&raw, &opts).unwrap();
        assert_eq!(v2.metadata.name, "legacy");
        assert_eq!(v2.spec.metrics, vec![cpu_metric_spec(60)]);
        let mut raw2 = Vec::new();
        rk_wire::encode_protobuf(&v2, &mut raw2).unwrap();
        assert_eq!(decode_v2(&raw2, &opts).unwrap(), v2);
    }

    #[test]
    fn condition_observed_generation_survives_v1_round_trip() {
        let mut v2 = rich_v2();
        v2.status.conditions[0].observed_generation = Some(7);
        let v1 = v2_to_v1(&v2);
        let ann = v1.metadata.annotations.as_ref().unwrap();
        let conds: Value = serde_json::from_str(&ann[CONDITIONS_ANNOTATION]).unwrap();
        assert_eq!(conds[0]["observedGeneration"], 7);
        let back = v1_to_v2(&v1);
        assert_eq!(back.status.conditions[0].observed_generation, Some(7));
    }

    #[test]
    fn cpu_average_value_before_average_utilization_preserves_both() {
        let mut v2 = rich_v2();
        v2.spec.metrics = vec![
            MetricSpec {
                type_: "Resource".to_owned(),
                resource: Some(Box::new(v2::ResourceMetricSource {
                    name: "cpu".to_owned(),
                    target: v2::MetricTarget {
                        type_: "AverageValue".to_owned(),
                        average_value: Some(q("500m")),
                        ..v2::MetricTarget::default()
                    },
                })),
                ..MetricSpec::default()
            },
            cpu_metric_spec(75),
        ];
        v2.status.current_metrics = Some(vec![
            MetricStatus {
                type_: "Resource".to_owned(),
                resource: Some(Box::new(v2::ResourceMetricStatus {
                    name: "cpu".to_owned(),
                    current: v2::MetricValueStatus {
                        average_value: Some(q("250m")),
                        ..v2::MetricValueStatus::default()
                    },
                })),
                ..MetricStatus::default()
            },
            cpu_metric_status(62),
        ]);
        let v1 = v2_to_v1(&v2);
        assert_eq!(v1.spec.target_cpu_utilization_percentage, Some(75));
        assert_eq!(v1.status.current_cpu_utilization_percentage, Some(62));
        let back = v1_to_v2(&v1);
        assert_eq!(back.spec.metrics, v2.spec.metrics);
        assert_eq!(back.status.current_metrics, v2.status.current_metrics);
    }

    #[test]
    fn behavior_annotation_accepts_upstream_pascal_case_and_camel_case() {
        let v2 = rich_v2();
        let v1 = v2_to_v1(&v2);
        let ann = v1.metadata.annotations.as_ref().unwrap();
        let wire: Value = serde_json::from_str(&ann[BEHAVIOR_ANNOTATION]).unwrap();
        assert_eq!(
            wire,
            serde_json::json!({
                "ScaleDown": {
                    "StabilizationWindowSeconds": 120,
                    "SelectPolicy": "Min",
                    "Policies": [{"Type": "Pods", "Value": 1, "PeriodSeconds": 60}]
                }
            })
        );
        // Round-trip upstream PascalCase (including ScaleUp + ScaleDown).
        let mut v1_pascal = HpaV1::default();
        v1_pascal.spec.max_replicas = 5;
        v1_pascal.metadata.annotations = Some(
            [(
                BEHAVIOR_ANNOTATION.to_owned(),
                serde_json::json!({
                    "ScaleUp": {
                        "StabilizationWindowSeconds": 30,
                        "SelectPolicy": "Max",
                        "Policies": [{"Type": "Percent", "Value": 100, "PeriodSeconds": 15}]
                    },
                    "ScaleDown": {
                        "StabilizationWindowSeconds": 120,
                        "SelectPolicy": "Min",
                        "Policies": [{"Type": "Pods", "Value": 2, "PeriodSeconds": 60}]
                    }
                })
                .to_string(),
            )]
            .into(),
        );
        let decoded = v1_to_v2(&v1_pascal);
        let b = decoded.spec.behavior.as_deref().expect("behavior decoded");
        let up = b.scale_up.as_deref().expect("scaleUp");
        assert_eq!(up.stabilization_window_seconds, Some(30));
        assert_eq!(up.select_policy.as_deref(), Some("Max"));
        assert_eq!(up.policies.len(), 1);
        assert_eq!(up.policies[0].type_, "Percent");
        assert_eq!(up.policies[0].value, 100);
        assert_eq!(up.policies[0].period_seconds, 15);
        let down = b.scale_down.as_deref().expect("scaleDown");
        assert_eq!(down.stabilization_window_seconds, Some(120));
        assert_eq!(down.select_policy.as_deref(), Some("Min"));
        assert_eq!(down.policies[0].type_, "Pods");
        assert_eq!(down.policies[0].value, 2);
        assert_eq!(down.policies[0].period_seconds, 60);
        assert!(decoded.metadata.annotations.is_none());

        // CamelCase is also accepted.
        let mut v1_camel = HpaV1::default();
        v1_camel.spec.max_replicas = 5;
        v1_camel.metadata.annotations = Some(
            [(
                BEHAVIOR_ANNOTATION.to_owned(),
                serde_json::json!({
                    "scaleDown": {
                        "stabilizationWindowSeconds": 90,
                        "selectPolicy": "Disabled",
                        "policies": [{"type": "Pods", "value": 1, "periodSeconds": 30}]
                    }
                })
                .to_string(),
            )]
            .into(),
        );
        let decoded_camel = v1_to_v2(&v1_camel);
        let down_c = decoded_camel
            .spec
            .behavior
            .as_deref()
            .and_then(|b| b.scale_down.as_deref())
            .expect("camelCase scaleDown");
        assert_eq!(down_c.stabilization_window_seconds, Some(90));
        assert_eq!(down_c.select_policy.as_deref(), Some("Disabled"));
        assert_eq!(down_c.policies[0].period_seconds, 30);
    }
}
