//! `HorizontalPodAutoscaler` storage-version conversion.
//!
//! Upstream stores every HPA — even one created through `autoscaling/v1` — as its
//! storage version `autoscaling/v2`; RustKube serves and stores `autoscaling/v1`. An
//! `autoscaling/v2` value (protobuf envelope or JSON) is decoded with the
//! `rk-api-autoscaling` v2 codec and converted exactly like upstream's
//! `Convert_autoscaling_HorizontalPodAutoscaler_To_v1_HorizontalPodAutoscaler`
//! (`pkg/apis/autoscaling/v1/conversion.go`, Kubernetes v1.37.3):
//!
//! * `spec.targetCPUUtilizationPercentage` / `status.currentCPUUtilizationPercentage`
//!   from the CPU `Resource` utilization metric;
//! * every other spec metric in `autoscaling.alpha.kubernetes.io/metrics`, every
//!   current metric in `…/current-metrics`, the behavior in `…/behavior` and the
//!   conditions in `…/conditions` (pre-existing round-trip annotations dropped
//!   first), each in the `autoscaling/v1` (behavior: internal) JSON shape upstream
//!   writes, fields in Go struct order — so nothing the v2 object held is lost and
//!   upstream's own v1→v2 conversion would restore it. A metric's label selector is a
//!   Go pointer (`*metav1.LabelSelector`, `omitempty`): a set but empty selector is
//!   kept as `{}` (it differs from an absent one), only an absent one is omitted.
//!
//! The result is `autoscaling/v1` JSON, which the planner transcodes to the storage
//! protobuf with the API server's own codec.

use rk_api_autoscaling::{API_VERSION_V2, autoscaling_v2};
use rk_wire::{DecodeOptions, FieldValidation};
use serde_json::{Map, Value};

/// `autoscaling.alpha.kubernetes.io/metrics`.
pub const METRIC_SPECS_ANNOTATION: &str = "autoscaling.alpha.kubernetes.io/metrics";
/// `autoscaling.alpha.kubernetes.io/current-metrics`.
pub const METRIC_STATUSES_ANNOTATION: &str = "autoscaling.alpha.kubernetes.io/current-metrics";
/// `autoscaling.alpha.kubernetes.io/behavior`.
pub const BEHAVIOR_ANNOTATION: &str = "autoscaling.alpha.kubernetes.io/behavior";
/// `autoscaling.alpha.kubernetes.io/conditions`.
pub const CONDITIONS_ANNOTATION: &str = "autoscaling.alpha.kubernetes.io/conditions";
const ROUND_TRIP: [&str; 4] = [
    METRIC_SPECS_ANNOTATION,
    METRIC_STATUSES_ANNOTATION,
    BEHAVIOR_ANNOTATION,
    CONDITIONS_ANNOTATION,
];

fn opts() -> DecodeOptions {
    DecodeOptions {
        validation: FieldValidation::Ignore,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    }
}

/// `Some(autoscaling/v1 JSON)` when `raw` is an `autoscaling/v2` HPA (protobuf
/// envelope or JSON); `None` for anything else (decoded by the v1 codec).
pub fn v2_as_v1_json(raw: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let v2: autoscaling_v2::HorizontalPodAutoscaler = if raw.starts_with(b"k8s\0") {
        let u = rk_wire::parse_unknown(raw).map_err(|e| format!("protobuf envelope: {e}"))?;
        if u.api_version != API_VERSION_V2 {
            return Ok(None);
        }
        rk_wire::decode_protobuf(raw, &opts())
            .map_err(|e| format!("autoscaling/v2 protobuf decode: {e}"))?
    } else if raw.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
        let probe: Value = serde_json::from_slice(raw).map_err(|e| format!("JSON decode: {e}"))?;
        if probe.get("apiVersion").and_then(Value::as_str) != Some(API_VERSION_V2) {
            return Ok(None);
        }
        let mut warnings = Vec::new();
        rk_wire::decode_json(raw, &opts(), &mut warnings)
            .map_err(|e| format!("autoscaling/v2 JSON decode: {e}"))?
    } else {
        return Ok(None);
    };
    let mut buf = Vec::new();
    rk_wire::encode_json(&v2, &mut buf).map_err(|e| format!("autoscaling/v2 encode: {e}"))?;
    let doc: Value = serde_json::from_slice(&buf).map_err(|e| format!("autoscaling/v2: {e}"))?;
    let v1 = convert(&doc);
    serde_json::to_vec(&v1)
        .map(Some)
        .map_err(|e| format!("autoscaling/v1 encode: {e}"))
}

fn at<'v>(v: &'v Value, path: &[&str]) -> Option<&'v Value> {
    let mut cur = v;
    for p in path {
        cur = cur.get(p)?;
    }
    (!cur.is_null()).then_some(cur)
}

fn s<'v>(v: &'v Value, path: &[&str]) -> &'v str {
    at(v, path).and_then(Value::as_str).unwrap_or_default()
}

/// A JSON object written in Go `encoding/json` struct-field order.
struct GoObj(String);

impl GoObj {
    fn new() -> Self {
        Self(String::from("{"))
    }

    /// Always written (`raw` is JSON).
    fn raw(mut self, key: &str, raw: &str) -> Self {
        if self.0.len() > 1 {
            self.0.push(',');
        }
        self.0.push('"');
        self.0.push_str(key);
        self.0.push_str("\":");
        self.0.push_str(raw);
        self
    }

    /// A non-pointer field: the value, or `zero` (JSON) when absent.
    fn or(self, key: &str, v: Option<&Value>, zero: &str) -> Self {
        match v {
            Some(v) => self.raw(key, &v.to_string()),
            None => self.raw(key, zero),
        }
    }

    /// An `omitempty` field: omitted when absent, `""`, `[]` or `{}`.
    fn omit(self, key: &str, v: Option<&Value>) -> Self {
        let empty = match v {
            None | Some(Value::Null) => true,
            Some(Value::String(x)) => x.is_empty(),
            Some(Value::Array(a)) => a.is_empty(),
            Some(Value::Object(o)) => o.is_empty(),
            Some(_) => false,
        };
        match v {
            Some(v) if !empty => self.raw(key, &v.to_string()),
            _ => self,
        }
    }

    /// A `*metav1.LabelSelector` `omitempty` field: omitted only when the pointer is
    /// nil (absent or `null`); a set selector — even an empty one — is written, in Go
    /// order, so `selector: {}` stays `{}`.
    fn selector(self, key: &str, v: Option<&Value>) -> Self {
        match v {
            Some(v) if !v.is_null() => self.raw(key, &label_selector(v)),
            _ => self,
        }
    }

    /// A pointer field without `omitempty`: the value or `null`.
    fn ptr(self, key: &str, v: Option<&Value>) -> Self {
        self.or(key, v, "null")
    }

    fn done(mut self) -> String {
        self.0.push('}');
        self.0
    }
}

/// A `metav1.LabelSelector` in Go struct order (`matchLabels`, `matchExpressions`,
/// both `omitempty`; each requirement `key`, `operator`, `values,omitempty`).
fn label_selector(v: &Value) -> String {
    let exprs = at(v, &["matchExpressions"])
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .map(|a| {
            json_array(a.iter().map(|r| {
                GoObj::new()
                    .or("key", at(r, &["key"]), "\"\"")
                    .or("operator", at(r, &["operator"]), "\"\"")
                    .omit("values", at(r, &["values"]))
                    .done()
            }))
        });
    let o = GoObj::new().omit("matchLabels", at(v, &["matchLabels"]));
    match exprs {
        Some(e) => o.raw("matchExpressions", &e).done(),
        None => o.done(),
    }
}

/// `autoscaling/v1` `CrossVersionObjectReference` of a v2 one.
fn xref(v: Option<&Value>) -> String {
    let v = v.unwrap_or(&Value::Null);
    GoObj::new()
        .or("kind", at(v, &["kind"]), "\"\"")
        .or("name", at(v, &["name"]), "\"\"")
        .omit("apiVersion", at(v, &["apiVersion"]))
        .done()
}

const ZERO_QUANTITY: &str = "\"0\"";

/// `autoscaling/v1` `MetricSpec` of a v2 one (`Convert_autoscaling_MetricSpec_To_v1_…`).
fn metric_spec(m: &Value) -> String {
    let mut o = GoObj::new().or("type", at(m, &["type"]), "\"\"");
    if let Some(x) = at(m, &["object"]) {
        let inner = GoObj::new()
            .raw("target", &xref(at(x, &["describedObject"])))
            .or("metricName", at(x, &["metric", "name"]), "\"\"")
            .or("targetValue", at(x, &["target", "value"]), ZERO_QUANTITY)
            .selector("selector", at(x, &["metric", "selector"]))
            .omit("averageValue", at(x, &["target", "averageValue"]))
            .done();
        o = o.raw("object", &inner);
    }
    if let Some(x) = at(m, &["pods"]) {
        let inner = GoObj::new()
            .or("metricName", at(x, &["metric", "name"]), "\"\"")
            .or(
                "targetAverageValue",
                at(x, &["target", "averageValue"]),
                ZERO_QUANTITY,
            )
            .selector("selector", at(x, &["metric", "selector"]))
            .done();
        o = o.raw("pods", &inner);
    }
    if let Some(x) = at(m, &["resource"]) {
        let inner = GoObj::new()
            .or("name", at(x, &["name"]), "\"\"")
            .omit(
                "targetAverageUtilization",
                at(x, &["target", "averageUtilization"]),
            )
            .omit("targetAverageValue", at(x, &["target", "averageValue"]))
            .done();
        o = o.raw("resource", &inner);
    }
    if let Some(x) = at(m, &["containerResource"]) {
        let inner = GoObj::new()
            .or("name", at(x, &["name"]), "\"\"")
            .omit(
                "targetAverageUtilization",
                at(x, &["target", "averageUtilization"]),
            )
            .omit("targetAverageValue", at(x, &["target", "averageValue"]))
            .or("container", at(x, &["container"]), "\"\"")
            .done();
        o = o.raw("containerResource", &inner);
    }
    if let Some(x) = at(m, &["external"]) {
        let inner = GoObj::new()
            .or("metricName", at(x, &["metric", "name"]), "\"\"")
            .selector("metricSelector", at(x, &["metric", "selector"]))
            .omit("targetValue", at(x, &["target", "value"]))
            .omit("targetAverageValue", at(x, &["target", "averageValue"]))
            .done();
        o = o.raw("external", &inner);
    }
    o.done()
}

/// `autoscaling/v1` `MetricStatus` of a v2 one.
fn metric_status(m: &Value) -> String {
    let mut o = GoObj::new().or("type", at(m, &["type"]), "\"\"");
    if let Some(x) = at(m, &["object"]) {
        let inner = GoObj::new()
            .raw("target", &xref(at(x, &["describedObject"])))
            .or("metricName", at(x, &["metric", "name"]), "\"\"")
            .or("currentValue", at(x, &["current", "value"]), ZERO_QUANTITY)
            .selector("selector", at(x, &["metric", "selector"]))
            .omit("averageValue", at(x, &["current", "averageValue"]))
            .done();
        o = o.raw("object", &inner);
    }
    if let Some(x) = at(m, &["pods"]) {
        let inner = GoObj::new()
            .or("metricName", at(x, &["metric", "name"]), "\"\"")
            .or(
                "currentAverageValue",
                at(x, &["current", "averageValue"]),
                ZERO_QUANTITY,
            )
            .selector("selector", at(x, &["metric", "selector"]))
            .done();
        o = o.raw("pods", &inner);
    }
    if let Some(x) = at(m, &["resource"]) {
        let inner = GoObj::new()
            .or("name", at(x, &["name"]), "\"\"")
            .omit(
                "currentAverageUtilization",
                at(x, &["current", "averageUtilization"]),
            )
            .or(
                "currentAverageValue",
                at(x, &["current", "averageValue"]),
                ZERO_QUANTITY,
            )
            .done();
        o = o.raw("resource", &inner);
    }
    if let Some(x) = at(m, &["containerResource"]) {
        let inner = GoObj::new()
            .or("name", at(x, &["name"]), "\"\"")
            .omit(
                "currentAverageUtilization",
                at(x, &["current", "averageUtilization"]),
            )
            .or(
                "currentAverageValue",
                at(x, &["current", "averageValue"]),
                ZERO_QUANTITY,
            )
            .or("container", at(x, &["container"]), "\"\"")
            .done();
        o = o.raw("containerResource", &inner);
    }
    if let Some(x) = at(m, &["external"]) {
        let inner = GoObj::new()
            .or("metricName", at(x, &["metric", "name"]), "\"\"")
            .selector("metricSelector", at(x, &["metric", "selector"]))
            .or("currentValue", at(x, &["current", "value"]), ZERO_QUANTITY)
            .omit("currentAverageValue", at(x, &["current", "averageValue"]))
            .done();
        o = o.raw("external", &inner);
    }
    o.done()
}

/// The internal `HPAScalingRules` (no JSON tags upstream: Go field names).
fn scaling_rules(r: Option<&Value>) -> String {
    let Some(r) = r else {
        return "null".to_owned();
    };
    let policies = at(r, &["policies"]).and_then(Value::as_array).map_or_else(
        || "null".to_owned(),
        |ps| {
            let items: Vec<String> = ps
                .iter()
                .map(|p| {
                    GoObj::new()
                        .or("Type", at(p, &["type"]), "\"\"")
                        .or("Value", at(p, &["value"]), "0")
                        .or("PeriodSeconds", at(p, &["periodSeconds"]), "0")
                        .done()
                })
                .collect();
            let mut out = String::from("[");
            out.push_str(&items.join(","));
            out.push(']');
            out
        },
    );
    GoObj::new()
        .ptr(
            "StabilizationWindowSeconds",
            at(r, &["stabilizationWindowSeconds"]),
        )
        .ptr("SelectPolicy", at(r, &["selectPolicy"]))
        .raw("Policies", &policies)
        .ptr("Tolerance", at(r, &["tolerance"]))
        .done()
}

/// `autoscaling/v1` `HorizontalPodAutoscalerCondition` of a v2 one.
fn condition(c: &Value) -> String {
    GoObj::new()
        .or("type", at(c, &["type"]), "\"\"")
        .or("status", at(c, &["status"]), "\"\"")
        .or("lastTransitionTime", at(c, &["lastTransitionTime"]), "null")
        .omit("reason", at(c, &["reason"]))
        .omit("message", at(c, &["message"]))
        .omit("observedGeneration", at(c, &["observedGeneration"]))
        .done()
}

fn json_array(items: impl Iterator<Item = String>) -> String {
    let v: Vec<String> = items.collect();
    let mut out = String::from("[");
    out.push_str(&v.join(","));
    out.push(']');
    out
}

/// `true` for a `Resource` `cpu` metric carrying a target average utilization.
fn is_cpu_utilization_target(m: &Value) -> bool {
    s(m, &["type"]) == "Resource"
        && s(m, &["resource", "name"]) == "cpu"
        && at(m, &["resource", "target", "averageUtilization"]).is_some()
}

fn put(o: &mut Map<String, Value>, key: &str, v: Option<&Value>) {
    if let Some(v) = v {
        o.insert(key.to_owned(), v.clone());
    }
}

/// The `autoscaling/v1` object of an `autoscaling/v2` one (JSON documents).
fn convert(v2: &Value) -> Value {
    let metrics: &[Value] = at(v2, &["spec", "metrics"])
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let current: &[Value] = at(v2, &["status", "currentMetrics"])
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let conditions: &[Value] = at(v2, &["status", "conditions"])
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);

    let mut meta = at(v2, &["metadata"])
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    meta.remove("resourceVersion");
    let mut ann = meta
        .remove("annotations")
        .and_then(|a| match a {
            Value::Object(o) => Some(o),
            _ => None,
        })
        .unwrap_or_default();
    for k in ROUND_TRIP {
        ann.remove(k);
    }
    let other: Vec<&Value> = metrics
        .iter()
        .filter(|m| !is_cpu_utilization_target(m))
        .collect();
    if !other.is_empty() {
        let enc = json_array(other.iter().copied().map(metric_spec));
        ann.insert(METRIC_SPECS_ANNOTATION.to_owned(), Value::String(enc));
    }
    if !current.is_empty() {
        let enc = json_array(current.iter().map(metric_status));
        ann.insert(METRIC_STATUSES_ANNOTATION.to_owned(), Value::String(enc));
    }
    if let Some(b) = at(v2, &["spec", "behavior"]) {
        let enc = GoObj::new()
            .raw("ScaleUp", &scaling_rules(at(b, &["scaleUp"])))
            .raw("ScaleDown", &scaling_rules(at(b, &["scaleDown"])))
            .done();
        ann.insert(BEHAVIOR_ANNOTATION.to_owned(), Value::String(enc));
    }
    if !conditions.is_empty() {
        let enc = json_array(conditions.iter().map(condition));
        ann.insert(CONDITIONS_ANNOTATION.to_owned(), Value::String(enc));
    }
    if !ann.is_empty() {
        meta.insert("annotations".to_owned(), Value::Object(ann));
    }

    let mut spec = Map::new();
    put(
        &mut spec,
        "scaleTargetRef",
        at(v2, &["spec", "scaleTargetRef"]),
    );
    put(&mut spec, "minReplicas", at(v2, &["spec", "minReplicas"]));
    put(&mut spec, "maxReplicas", at(v2, &["spec", "maxReplicas"]));
    put(
        &mut spec,
        "targetCPUUtilizationPercentage",
        metrics
            .iter()
            .find(|m| is_cpu_utilization_target(m))
            .and_then(|m| at(m, &["resource", "target", "averageUtilization"])),
    );

    let mut status = Map::new();
    for f in [
        "observedGeneration",
        "lastScaleTime",
        "currentReplicas",
        "desiredReplicas",
    ] {
        put(&mut status, f, at(v2, &["status", f]));
    }
    // Upstream keeps overwriting: the last CPU utilization status wins.
    put(
        &mut status,
        "currentCPUUtilizationPercentage",
        current
            .iter()
            .filter(|m| s(m, &["type"]) == "Resource" && s(m, &["resource", "name"]) == "cpu")
            .filter_map(|m| at(m, &["resource", "current", "averageUtilization"]))
            .next_back(),
    );

    let mut out = Map::new();
    out.insert(
        "apiVersion".to_owned(),
        Value::String(rk_api_autoscaling::API_VERSION.to_owned()),
    );
    out.insert(
        "kind".to_owned(),
        Value::String("HorizontalPodAutoscaler".to_owned()),
    );
    out.insert("metadata".to_owned(), Value::Object(meta));
    out.insert("spec".to_owned(), Value::Object(spec));
    out.insert("status".to_owned(), Value::Object(status));
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;
    use serde_json::json;

    #[test]
    fn go_order_and_omitempty() {
        let v = json!({"a": "", "b": 3});
        let o = GoObj::new()
            .or("z", at(&v, &["missing"]), "\"\"")
            .omit("a", at(&v, &["a"]))
            .omit("b", at(&v, &["b"]))
            .ptr("p", None)
            .done();
        assert_eq!(o, r#"{"z":"","b":3,"p":null}"#);
    }

    #[test]
    fn cpu_target_moves_to_the_v1_field_and_others_to_annotations() {
        let v2 = json!({
            "apiVersion": "autoscaling/v2", "kind": "HorizontalPodAutoscaler",
            "metadata": {"name": "web", "namespace": "demo", "uid": "u1", "resourceVersion": "7",
                "annotations": {"keep": "me", METRIC_SPECS_ANNOTATION: "stale"}},
            "spec": {"scaleTargetRef": {"kind": "Deployment", "name": "web", "apiVersion": "apps/v1"},
                "minReplicas": 2, "maxReplicas": 9,
                "metrics": [
                    {"type": "Resource", "resource": {"name": "cpu",
                        "target": {"type": "Utilization", "averageUtilization": 70}}},
                    {"type": "Pods", "pods": {"metric": {"name": "pps"},
                        "target": {"type": "AverageValue", "averageValue": "1k"}}}],
                "behavior": {"scaleDown": {"stabilizationWindowSeconds": 300, "selectPolicy": "Max",
                    "policies": [{"type": "Percent", "value": 100, "periodSeconds": 15}]}}},
            "status": {"currentReplicas": 2, "desiredReplicas": 3,
                "currentMetrics": [{"type": "Resource", "resource": {"name": "cpu",
                    "current": {"averageUtilization": 55, "averageValue": "120m"}}}],
                "conditions": [{"type": "AbleToScale", "status": "True",
                    "lastTransitionTime": "2026-01-02T03:04:05Z", "reason": "ReadyForNewScale"}]}
        });
        let v1 = convert(&v2);
        assert_eq!(v1["apiVersion"], "autoscaling/v1");
        assert_eq!(v1["spec"]["targetCPUUtilizationPercentage"], 70);
        assert_eq!(v1["spec"]["minReplicas"], 2);
        assert_eq!(v1["status"]["currentCPUUtilizationPercentage"], 55);
        assert_eq!(v1["status"]["desiredReplicas"], 3);
        assert!(v1["metadata"].get("resourceVersion").is_none());
        let ann = &v1["metadata"]["annotations"];
        assert_eq!(ann["keep"], "me");
        assert_eq!(
            ann[METRIC_SPECS_ANNOTATION],
            r#"[{"type":"Pods","pods":{"metricName":"pps","targetAverageValue":"1k"}}]"#
        );
        assert_eq!(
            ann[METRIC_STATUSES_ANNOTATION],
            r#"[{"type":"Resource","resource":{"name":"cpu","currentAverageUtilization":55,"currentAverageValue":"120m"}}]"#
        );
        assert_eq!(
            ann[BEHAVIOR_ANNOTATION],
            r#"{"ScaleUp":null,"ScaleDown":{"StabilizationWindowSeconds":300,"SelectPolicy":"Max","Policies":[{"Type":"Percent","Value":100,"PeriodSeconds":15}],"Tolerance":null}}"#
        );
        assert_eq!(
            ann[CONDITIONS_ANNOTATION],
            r#"[{"type":"AbleToScale","status":"True","lastTransitionTime":"2026-01-02T03:04:05Z","reason":"ReadyForNewScale"}]"#
        );
    }

    /// One metric of each selector-carrying type (`Object`, `Pods`, `External`) with
    /// the given `metric` identifier, as a spec metric and as a current metric.
    fn selector_hpa(metric: &Value) -> Value {
        let obj = json!({"kind": "Service", "name": "front", "apiVersion": "v1"});
        json!({
            "apiVersion": "autoscaling/v2", "kind": "HorizontalPodAutoscaler",
            "metadata": {"name": "sel", "namespace": "demo", "uid": "u2"},
            "spec": {"scaleTargetRef": {"kind": "Deployment", "name": "web"}, "maxReplicas": 3,
                "metrics": [
                    {"type": "Object", "object": {"describedObject": obj, "metric": metric,
                        "target": {"type": "Value", "value": "5"}}},
                    {"type": "Pods", "pods": {"metric": metric,
                        "target": {"type": "AverageValue", "averageValue": "1k"}}},
                    {"type": "External", "external": {"metric": metric,
                        "target": {"type": "Value", "value": "7"}}}]},
            "status": {"desiredReplicas": 1, "currentMetrics": [
                {"type": "Object", "object": {"describedObject": obj, "metric": metric,
                    "current": {"value": "4"}}},
                {"type": "Pods", "pods": {"metric": metric, "current": {"averageValue": "900"}}},
                {"type": "External", "external": {"metric": metric, "current": {"value": "6"}}}]}
        })
    }

    /// The `(spec, status)` round-trip annotations of `v2` (JSON) converted through
    /// the codec exactly as an import does: from v2 JSON and from v2 protobuf.
    fn selector_annotations(v2: &Value) -> [(String, String); 2] {
        let json_v2 = serde_json::to_vec(v2).unwrap();
        let mut w = Vec::new();
        let typed: autoscaling_v2::HorizontalPodAutoscaler =
            rk_wire::decode_json(&json_v2, &DecodeOptions::default(), &mut w).unwrap();
        let mut pb_v2 = Vec::new();
        rk_wire::encode_protobuf(&typed, &mut pb_v2).unwrap();
        [json_v2, pb_v2].map(|bytes| {
            let v1: Value =
                serde_json::from_slice(&v2_as_v1_json(&bytes).unwrap().unwrap()).unwrap();
            let ann = &v1["metadata"]["annotations"];
            (
                ann[METRIC_SPECS_ANNOTATION].as_str().unwrap().to_owned(),
                ann[METRIC_STATUSES_ANNOTATION].as_str().unwrap().to_owned(),
            )
        })
    }

    #[test]
    fn an_explicitly_empty_metric_selector_is_kept_and_an_absent_one_omitted() {
        // `selector: {}` is a set (non-nil) pointer: upstream writes `{}`.
        let empty = json!({"name": "m", "selector": {}});
        for (spec, status) in selector_annotations(&selector_hpa(&empty)) {
            assert_eq!(
                spec,
                concat!(
                    r#"[{"type":"Object","object":{"target":{"kind":"Service","name":"front","apiVersion":"v1"},"metricName":"m","targetValue":"5","selector":{}}},"#,
                    r#"{"type":"Pods","pods":{"metricName":"m","targetAverageValue":"1k","selector":{}}},"#,
                    r#"{"type":"External","external":{"metricName":"m","metricSelector":{},"targetValue":"7"}}]"#
                )
            );
            assert_eq!(
                status,
                concat!(
                    r#"[{"type":"Object","object":{"target":{"kind":"Service","name":"front","apiVersion":"v1"},"metricName":"m","currentValue":"4","selector":{}}},"#,
                    r#"{"type":"Pods","pods":{"metricName":"m","currentAverageValue":"900","selector":{}}},"#,
                    r#"{"type":"External","external":{"metricName":"m","metricSelector":{},"currentValue":"6"}}]"#
                )
            );
        }
        // An absent (nil) selector — or an explicit `null` — is omitted.
        for metric in [json!({"name": "m"}), json!({"name": "m", "selector": null})] {
            for (spec, status) in selector_annotations(&selector_hpa(&metric)) {
                assert!(!spec.contains("elector"), "{spec}");
                assert!(!status.contains("elector"), "{status}");
                assert!(spec.contains(r#""external":{"metricName":"m","targetValue":"7"}"#));
                assert!(
                    status.contains(r#""pods":{"metricName":"m","currentAverageValue":"900"}"#)
                );
            }
        }
        // A populated selector is written in Go struct order.
        let full = json!({"name": "m", "selector": {
            "matchExpressions": [{"values": ["a", "b"], "operator": "In", "key": "tier"},
                {"operator": "Exists", "key": "zone"}],
            "matchLabels": {"b": "2", "a": "1"}}});
        let want = r#"{"matchLabels":{"a":"1","b":"2"},"matchExpressions":[{"key":"tier","operator":"In","values":["a","b"]},{"key":"zone","operator":"Exists"}]}"#;
        for (spec, status) in selector_annotations(&selector_hpa(&full)) {
            assert!(
                spec.contains(&format!(r#""metricSelector":{want}"#)),
                "{spec}"
            );
            assert!(spec.contains(&format!(r#""selector":{want}"#)), "{spec}");
            assert!(
                status.contains(&format!(r#""metricSelector":{want}"#)),
                "{status}"
            );
            assert!(
                status.contains(&format!(r#""selector":{want}"#)),
                "{status}"
            );
        }
        assert_eq!(label_selector(&json!({})), "{}");
        assert_eq!(
            label_selector(&json!({"matchLabels": {}, "matchExpressions": []})),
            "{}"
        );
    }

    #[test]
    fn non_v2_values_are_left_to_the_v1_codec() {
        assert!(
            v2_as_v1_json(br#"{"apiVersion":"autoscaling/v1"}"#)
                .unwrap()
                .is_none()
        );
        assert!(v2_as_v1_json(b"not json").unwrap().is_none());
    }
}
