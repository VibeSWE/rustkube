//! `autoscaling/v1` <-> `autoscaling/v2` HorizontalPodAutoscaler conversion:
//! a port of `pkg/apis/autoscaling/v1/conversion.go` and
//! `pkg/apis/autoscaling/v2/conversion.go` (Kubernetes v1.37.3).
//!
//! `autoscaling/v2` is the storage version. A v1 object carries everything
//! v1 has no field for in round-trip annotations, exactly like upstream:
//!
//! * `autoscaling.alpha.kubernetes.io/metrics`: every metric other than the
//!   CPU utilization target (v1 `MetricSpec` JSON);
//! * `autoscaling.alpha.kubernetes.io/current-metrics`: every current
//!   metric (v1 `MetricStatus` JSON);
//! * `autoscaling.alpha.kubernetes.io/conditions`: the status conditions;
//! * `autoscaling.alpha.kubernetes.io/behavior`: the scaling behavior (the
//!   internal type's Go-field JSON, as upstream marshals it).
//!
//! The reserved annotations never survive on a v2 object and a v1 object
//! only carries the ones this conversion produced
//! (`DropRoundTripHorizontalPodAutoscalerAnnotations`): a stale or forged
//! reserved annotation cannot turn into spec or status. An annotation Go's
//! `json.Unmarshal` would reject (wrong JSON type, unparsable quantity) is
//! ignored as a whole, like upstream.
//!
//! The JSON is written field by field in Go struct order, so the payloads
//! are byte-identical to upstream's `json.Marshal`.

use std::cell::Cell;
use std::collections::BTreeMap;

use rk_api_autoscaling::autoscaling_v2 as v2;
use rk_api_autoscaling::defaults::DEFAULT_CPU_UTILIZATION;
use rk_api_autoscaling::{
    CrossVersionObjectReference, HorizontalPodAutoscaler as HpaV1, HorizontalPodAutoscalerSpec,
    HorizontalPodAutoscalerStatus,
};
use rk_api_meta::generated::meta_v1::LabelSelector;
use rk_api_meta::{Quantity, Time};
use serde_json::{Map, Value};

/// Other-metrics annotation.
pub const METRIC_SPECS_ANNOTATION: &str = "autoscaling.alpha.kubernetes.io/metrics";
/// Current-metrics annotation.
pub const METRIC_STATUSES_ANNOTATION: &str = "autoscaling.alpha.kubernetes.io/current-metrics";
/// Conditions annotation.
pub const CONDITIONS_ANNOTATION: &str = "autoscaling.alpha.kubernetes.io/conditions";
/// Behavior annotation.
pub const BEHAVIOR_ANNOTATION: &str = "autoscaling.alpha.kubernetes.io/behavior";

/// Every annotation `DropRoundTripHorizontalPodAutoscalerAnnotations`
/// removes (the two tolerance annotations are reserved but never produced).
pub const ROUND_TRIP_ANNOTATIONS: [&str; 6] = [
    METRIC_SPECS_ANNOTATION,
    BEHAVIOR_ANNOTATION,
    "autoscaling.alpha.kubernetes.io/scale-down-tolerance",
    "autoscaling.alpha.kubernetes.io/scale-up-tolerance",
    METRIC_STATUSES_ANNOTATION,
    CONDITIONS_ANNOTATION,
];

/// The status-carrying round-trip annotations (a v1 main-resource update
/// must not change them: they are status).
pub const STATUS_ANNOTATIONS: [&str; 2] = [METRIC_STATUSES_ANNOTATION, CONDITIONS_ANNOTATION];

/// `DropRoundTripHorizontalPodAutoscalerAnnotations`: the v2 conversions
/// apply it in both directions, so a v2 object never carries a reserved
/// annotation in a request, in storage or in a response.
pub fn drop_round_trip_annotations(annotations: &mut Option<BTreeMap<String, String>>) {
    if let Some(a) = annotations.as_mut() {
        for key in ROUND_TRIP_ANNOTATIONS {
            a.remove(key);
        }
        if a.is_empty() {
            *annotations = None;
        }
    }
}

// ---------------------------------------------------------------------------
// Go `json.Marshal` writer (struct field order, `omitempty`).
// ---------------------------------------------------------------------------

/// A Go string literal: `json.Marshal` also escapes `<`, `>`, `&` and the
/// two Unicode line separators.
fn go_string(s: &str) -> String {
    let mut out = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned());
    if out.contains(['<', '>', '&', '\u{2028}', '\u{2029}']) {
        out = out
            .replace('<', "\\u003c")
            .replace('>', "\\u003e")
            .replace('&', "\\u0026")
            .replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029");
    }
    out
}

/// One JSON object under construction.
struct Obj(String);

impl Obj {
    fn new() -> Self {
        Self(String::from("{"))
    }

    fn raw(&mut self, key: &str, value: &str) -> &mut Self {
        if self.0.len() > 1 {
            self.0.push(',');
        }
        self.0.push('"');
        self.0.push_str(key);
        self.0.push_str("\":");
        self.0.push_str(value);
        self
    }

    fn opt(&mut self, key: &str, value: Option<String>) -> &mut Self {
        if let Some(v) = value {
            self.raw(key, &v);
        }
        self
    }

    fn str(&mut self, key: &str, value: &str) -> &mut Self {
        self.raw(key, &go_string(value))
    }

    /// A non-pointer `resource.Quantity`: the zero value marshals as `"0"`.
    fn quantity(&mut self, key: &str, q: Option<&Quantity>) -> &mut Self {
        self.raw(key, &go_string(q.map_or("0", Quantity::as_str)))
    }

    fn finish(&mut self) -> String {
        let mut out = core::mem::take(&mut self.0);
        out.push('}');
        out
    }
}

fn array(items: impl Iterator<Item = String>) -> String {
    let mut out = String::from("[");
    for (i, item) in items.enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&item);
    }
    out.push(']');
    out
}

fn opt_quantity(q: Option<&Quantity>) -> Option<String> {
    q.map(|q| go_string(q.as_str()))
}

fn opt_selector(sel: Option<&LabelSelector>) -> Option<String> {
    let mut out = Vec::new();
    rk_wire::encode_json(sel?, &mut out).ok()?;
    String::from_utf8(out).ok()
}

fn object_ref_json(r: &v2::CrossVersionObjectReference) -> String {
    let mut o = Obj::new();
    o.str("kind", &r.kind).str("name", &r.name);
    if !r.api_version.is_empty() {
        o.str("apiVersion", &r.api_version);
    }
    o.finish()
}

fn is_cpu_utilization(m: &v2::MetricSpec) -> bool {
    m.type_ == "Resource"
        && m.resource
            .as_deref()
            .is_some_and(|r| r.name == "cpu" && r.target.average_utilization.is_some())
}

/// `Convert_autoscaling_MetricSpec_To_v1_MetricSpec`.
fn metric_spec_v1(m: &v2::MetricSpec) -> String {
    let mut out = Obj::new();
    out.str("type", &m.type_);
    if let Some(s) = m.object.as_deref() {
        let mut o = Obj::new();
        o.raw("target", &object_ref_json(&s.described_object))
            .str("metricName", &s.metric.name)
            .quantity("targetValue", s.target.value.as_ref())
            .opt("selector", opt_selector(s.metric.selector.as_deref()))
            .opt(
                "averageValue",
                opt_quantity(s.target.average_value.as_ref()),
            );
        out.raw("object", &o.finish());
    }
    if let Some(s) = m.pods.as_deref() {
        let mut o = Obj::new();
        o.str("metricName", &s.metric.name)
            .quantity("targetAverageValue", s.target.average_value.as_ref())
            .opt("selector", opt_selector(s.metric.selector.as_deref()));
        out.raw("pods", &o.finish());
    }
    let resource = |name: &str, target: &v2::MetricTarget, container: Option<&str>| {
        let mut o = Obj::new();
        o.str("name", name)
            .opt(
                "targetAverageUtilization",
                target.average_utilization.map(|v| v.to_string()),
            )
            .opt(
                "targetAverageValue",
                opt_quantity(target.average_value.as_ref()),
            );
        if let Some(c) = container {
            o.str("container", c);
        }
        o.finish()
    };
    if let Some(s) = m.resource.as_deref() {
        out.raw("resource", &resource(&s.name, &s.target, None));
    }
    if let Some(s) = m.container_resource.as_deref() {
        out.raw(
            "containerResource",
            &resource(&s.name, &s.target, Some(&s.container)),
        );
    }
    if let Some(s) = m.external.as_deref() {
        let mut o = Obj::new();
        o.str("metricName", &s.metric.name)
            .opt("metricSelector", opt_selector(s.metric.selector.as_deref()))
            .opt("targetValue", opt_quantity(s.target.value.as_ref()))
            .opt(
                "targetAverageValue",
                opt_quantity(s.target.average_value.as_ref()),
            );
        out.raw("external", &o.finish());
    }
    out.finish()
}

/// `Convert_autoscaling_MetricStatus_To_v1_MetricStatus`.
fn metric_status_v1(m: &v2::MetricStatus) -> String {
    let mut out = Obj::new();
    out.str("type", &m.type_);
    if let Some(s) = m.object.as_deref() {
        let mut o = Obj::new();
        o.raw("target", &object_ref_json(&s.described_object))
            .str("metricName", &s.metric.name)
            .quantity("currentValue", s.current.value.as_ref())
            .opt("selector", opt_selector(s.metric.selector.as_deref()))
            .opt(
                "averageValue",
                opt_quantity(s.current.average_value.as_ref()),
            );
        out.raw("object", &o.finish());
    }
    if let Some(s) = m.pods.as_deref() {
        let mut o = Obj::new();
        o.str("metricName", &s.metric.name)
            .quantity("currentAverageValue", s.current.average_value.as_ref())
            .opt("selector", opt_selector(s.metric.selector.as_deref()));
        out.raw("pods", &o.finish());
    }
    let resource = |name: &str, current: &v2::MetricValueStatus, container: Option<&str>| {
        let mut o = Obj::new();
        o.str("name", name)
            .opt(
                "currentAverageUtilization",
                current.average_utilization.map(|v| v.to_string()),
            )
            .quantity("currentAverageValue", current.average_value.as_ref());
        if let Some(c) = container {
            o.str("container", c);
        }
        o.finish()
    };
    if let Some(s) = m.resource.as_deref() {
        out.raw("resource", &resource(&s.name, &s.current, None));
    }
    if let Some(s) = m.container_resource.as_deref() {
        out.raw(
            "containerResource",
            &resource(&s.name, &s.current, Some(&s.container)),
        );
    }
    if let Some(s) = m.external.as_deref() {
        let mut o = Obj::new();
        o.str("metricName", &s.metric.name)
            .opt("metricSelector", opt_selector(s.metric.selector.as_deref()))
            .quantity("currentValue", s.current.value.as_ref())
            .opt(
                "currentAverageValue",
                opt_quantity(s.current.average_value.as_ref()),
            );
        out.raw("external", &o.finish());
    }
    out.finish()
}

fn condition_v1(c: &v2::HorizontalPodAutoscalerCondition) -> String {
    let mut time = Vec::new();
    c.last_transition_time.write_json(&mut time);
    let mut o = Obj::new();
    o.str("type", &c.type_).str("status", &c.status).raw(
        "lastTransitionTime",
        core::str::from_utf8(&time).unwrap_or("null"),
    );
    if !c.reason.is_empty() {
        o.str("reason", &c.reason);
    }
    if !c.message.is_empty() {
        o.str("message", &c.message);
    }
    o.opt(
        "observedGeneration",
        c.observed_generation.map(|g| g.to_string()),
    );
    o.finish()
}

/// `json.Marshal` of the internal `autoscaling.HPAScalingRules` (no JSON
/// tags: Go field names, nothing omitted).
fn rules_internal(r: Option<&v2::HPAScalingRules>) -> String {
    let Some(r) = r else {
        return "null".to_owned();
    };
    let null = || "null".to_owned();
    let policies = r.policies.as_ref().map_or_else(null, |policies| {
        array(policies.iter().map(|p| {
            let mut o = Obj::new();
            o.str("Type", &p.type_)
                .raw("Value", &p.value.to_string())
                .raw("PeriodSeconds", &p.period_seconds.to_string());
            o.finish()
        }))
    });
    let mut o = Obj::new();
    o.raw(
        "StabilizationWindowSeconds",
        &r.stabilization_window_seconds
            .map_or_else(null, |v| v.to_string()),
    )
    .raw(
        "SelectPolicy",
        &r.select_policy.as_deref().map_or_else(null, go_string),
    )
    .raw("Policies", &policies)
    .raw(
        "Tolerance",
        &opt_quantity(r.tolerance.as_ref()).unwrap_or_else(null),
    );
    o.finish()
}

/// `Convert_autoscaling_HorizontalPodAutoscaler_To_v1_HorizontalPodAutoscaler`.
pub fn v2_to_v1(hpa: &v2::HorizontalPodAutoscaler) -> HpaV1 {
    let mut metadata = hpa.metadata.clone();
    // Only the annotations produced below may be set.
    let mut annotations = metadata.annotations.take().unwrap_or_default();
    for key in ROUND_TRIP_ANNOTATIONS {
        annotations.remove(key);
    }
    let other = || hpa.spec.metrics.iter().filter(|m| !is_cpu_utilization(m));
    if other().next().is_some() {
        annotations.insert(
            METRIC_SPECS_ANNOTATION.to_owned(),
            array(other().map(metric_spec_v1)),
        );
    }
    // Every current metric is saved, the CPU utilization one included (the
    // raw value has no v1 field).
    let current = hpa.status.current_metrics.as_deref().unwrap_or(&[]);
    if !current.is_empty() {
        annotations.insert(
            METRIC_STATUSES_ANNOTATION.to_owned(),
            array(current.iter().map(metric_status_v1)),
        );
    }
    if let Some(b) = hpa.spec.behavior.as_deref() {
        let mut o = Obj::new();
        o.raw("ScaleUp", &rules_internal(b.scale_up.as_deref()))
            .raw("ScaleDown", &rules_internal(b.scale_down.as_deref()));
        annotations.insert(BEHAVIOR_ANNOTATION.to_owned(), o.finish());
    }
    if !hpa.status.conditions.is_empty() {
        annotations.insert(
            CONDITIONS_ANNOTATION.to_owned(),
            array(hpa.status.conditions.iter().map(condition_v1)),
        );
    }
    metadata.annotations = (!annotations.is_empty()).then_some(annotations);
    let r = &hpa.spec.scale_target_ref;
    HpaV1 {
        type_meta: rk_api_meta::TypeMeta::default(),
        metadata,
        spec: HorizontalPodAutoscalerSpec {
            scale_target_ref: CrossVersionObjectReference {
                kind: r.kind.clone(),
                name: r.name.clone(),
                api_version: r.api_version.clone(),
            },
            min_replicas: hpa.spec.min_replicas,
            max_replicas: hpa.spec.max_replicas,
            // The FIRST CPU utilization target (`break`).
            target_cpu_utilization_percentage: hpa
                .spec
                .metrics
                .iter()
                .find(|m| is_cpu_utilization(m))
                .and_then(|m| m.resource.as_deref()?.target.average_utilization),
        },
        status: HorizontalPodAutoscalerStatus {
            observed_generation: hpa.status.observed_generation,
            last_scale_time: hpa.status.last_scale_time,
            current_replicas: hpa.status.current_replicas,
            desired_replicas: hpa.status.desired_replicas,
            // The LAST CPU utilization status (the upstream loop has no
            // `break`).
            current_cpu_utilization_percentage: current
                .iter()
                .filter(|m| m.type_ == "Resource")
                .filter_map(|m| m.resource.as_deref())
                .filter(|r| r.name == "cpu")
                .filter_map(|r| r.current.average_utilization)
                .next_back(),
        },
    }
}

// ---------------------------------------------------------------------------
// v1 -> v2: Go `json.Unmarshal` reader.
// ---------------------------------------------------------------------------

/// One JSON object being read the way Go's `json.Unmarshal` reads a
/// struct: case-insensitive keys, unknown keys ignored, `null` leaves the
/// zero value, and a value of the wrong JSON type is an error (`bad`),
/// which makes the caller ignore the whole annotation.
#[derive(Clone, Copy)]
struct Rd<'a> {
    m: &'a Map<String, Value>,
    bad: &'a Cell<bool>,
}

static EMPTY: std::sync::LazyLock<Map<String, Value>> = std::sync::LazyLock::new(Map::new);

impl<'a> Rd<'a> {
    /// A struct-typed JSON value (`null` is the zero value).
    fn of(v: &'a Value, bad: &'a Cell<bool>) -> Self {
        let m = match v {
            Value::Object(m) => m,
            Value::Null => &*EMPTY,
            _ => {
                bad.set(true);
                &*EMPTY
            }
        };
        Self { m, bad }
    }

    fn get(&self, key: &str) -> Option<&'a Value> {
        self.m
            .get(key)
            .or_else(|| {
                self.m
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(key))
                    .map(|(_, v)| v)
            })
            .filter(|v| !v.is_null())
    }

    fn fail<T>(&self) -> Option<T> {
        self.bad.set(true);
        None
    }

    fn opt_str(&self, key: &str) -> Option<String> {
        match self.get(key)? {
            Value::String(s) => Some(s.clone()),
            _ => self.fail(),
        }
    }

    fn str(&self, key: &str) -> String {
        self.opt_str(key).unwrap_or_default()
    }

    fn i32(&self, key: &str) -> Option<i32> {
        let v = self.get(key)?;
        match v.as_i64().and_then(|v| i32::try_from(v).ok()) {
            Some(v) => Some(v),
            None => self.fail(),
        }
    }

    fn i64(&self, key: &str) -> Option<i64> {
        let v = self.get(key)?;
        v.as_i64().or_else(|| self.fail())
    }

    /// `resource.Quantity.UnmarshalJSON`: a string or a bare number.
    fn quantity(&self, key: &str) -> Option<Quantity> {
        let parsed = match self.get(key)? {
            Value::String(s) => Quantity::parse(s.trim()),
            Value::Number(n) => Quantity::parse(&n.to_string()),
            _ => return self.fail(),
        };
        parsed.ok().or_else(|| self.fail())
    }

    fn selector(&self, key: &str) -> Option<Box<LabelSelector>> {
        let v = self.get(key)?;
        if !v.is_object() {
            return self.fail();
        }
        let raw = serde_json::to_vec(v).ok()?;
        let mut warnings = Vec::new();
        let opts = rk_wire::DecodeOptions::default();
        match rk_wire::decode_json::<LabelSelector>(&raw, &opts, &mut warnings) {
            Ok(sel) => Some(Box::new(sel)),
            Err(_) => self.fail(),
        }
    }

    /// A pointer-to-struct field.
    fn obj(&self, key: &str) -> Option<Rd<'a>> {
        self.get(key).map(|v| Rd::of(v, self.bad))
    }

    /// `metav1.Time.UnmarshalJSON`: an RFC 3339 string.
    fn time(&self, key: &str) -> Time {
        match self.get(key) {
            None => Time::default(),
            Some(Value::String(s)) => Time::parse(s)
                .ok()
                .or_else(|| self.fail())
                .unwrap_or_default(),
            Some(_) => self.fail().unwrap_or_default(),
        }
    }

    fn object_ref(&self, key: &str) -> v2::CrossVersionObjectReference {
        self.obj(key)
            .map(|o| v2::CrossVersionObjectReference {
                kind: o.str("kind"),
                name: o.str("name"),
                api_version: o.str("apiVersion"),
            })
            .unwrap_or_default()
    }

    fn identifier(&self, selector_key: &str) -> v2::MetricIdentifier {
        v2::MetricIdentifier {
            name: self.str("metricName"),
            selector: self.selector(selector_key),
        }
    }
}

/// `Convert_v1_MetricSpec_To_autoscaling_MetricSpec`.
fn metric_spec_v2(m: Rd<'_>) -> v2::MetricSpec {
    let mut out = v2::MetricSpec {
        type_: m.str("type"),
        ..v2::MetricSpec::default()
    };
    if let Some(o) = m.obj("object") {
        let average_value = o.quantity("averageValue");
        let target_value = o.quantity("targetValue").unwrap_or_default();
        let (type_, value) = if average_value.is_none() {
            ("Value", Some(target_value))
        } else {
            // Only a non-zero `targetValue` is kept next to an average
            // value: v1 cannot omit the field and writes `"0"`.
            (
                "AverageValue",
                (!target_value.is_zero()).then_some(target_value),
            )
        };
        out.object = Some(Box::new(v2::ObjectMetricSource {
            described_object: o.object_ref("target"),
            target: v2::MetricTarget {
                type_: type_.to_owned(),
                value,
                average_value,
                average_utilization: None,
            },
            metric: o.identifier("selector"),
        }));
    }
    if let Some(o) = m.obj("pods") {
        out.pods = Some(Box::new(v2::PodsMetricSource {
            metric: o.identifier("selector"),
            target: v2::MetricTarget {
                type_: "AverageValue".to_owned(),
                value: None,
                average_value: Some(o.quantity("targetAverageValue").unwrap_or_default()),
                average_utilization: None,
            },
        }));
    }
    let resource_target = |o: Rd<'_>| {
        let average_utilization = o.i32("targetAverageUtilization");
        v2::MetricTarget {
            type_: if average_utilization.is_none() {
                "AverageValue"
            } else {
                "Utilization"
            }
            .to_owned(),
            value: None,
            average_value: o.quantity("targetAverageValue"),
            average_utilization,
        }
    };
    if let Some(o) = m.obj("resource") {
        out.resource = Some(Box::new(v2::ResourceMetricSource {
            name: o.str("name"),
            target: resource_target(o),
        }));
    }
    if let Some(o) = m.obj("containerResource") {
        out.container_resource = Some(Box::new(v2::ContainerResourceMetricSource {
            name: o.str("name"),
            target: resource_target(o),
            container: o.str("container"),
        }));
    }
    if let Some(o) = m.obj("external") {
        let value = o.quantity("targetValue");
        out.external = Some(Box::new(v2::ExternalMetricSource {
            metric: o.identifier("metricSelector"),
            target: v2::MetricTarget {
                type_: if value.is_none() {
                    "AverageValue"
                } else {
                    "Value"
                }
                .to_owned(),
                value,
                average_value: o.quantity("targetAverageValue"),
                average_utilization: None,
            },
        }));
    }
    out
}

/// `Convert_v1_MetricStatus_To_autoscaling_MetricStatus`.
fn metric_status_v2(m: Rd<'_>) -> v2::MetricStatus {
    let mut out = v2::MetricStatus {
        type_: m.str("type"),
        ..v2::MetricStatus::default()
    };
    // A non-pointer v1 quantity always converts to a pointer.
    let zero_or = |o: Rd<'_>, key: &str| Some(o.quantity(key).unwrap_or_default());
    if let Some(o) = m.obj("object") {
        out.object = Some(Box::new(v2::ObjectMetricStatus {
            metric: o.identifier("selector"),
            current: v2::MetricValueStatus {
                value: zero_or(o, "currentValue"),
                average_value: o.quantity("averageValue"),
                average_utilization: None,
            },
            described_object: o.object_ref("target"),
        }));
    }
    if let Some(o) = m.obj("pods") {
        out.pods = Some(Box::new(v2::PodsMetricStatus {
            metric: o.identifier("selector"),
            current: v2::MetricValueStatus {
                value: None,
                average_value: zero_or(o, "currentAverageValue"),
                average_utilization: None,
            },
        }));
    }
    let resource_current = |o: Rd<'_>| v2::MetricValueStatus {
        value: None,
        average_value: zero_or(o, "currentAverageValue"),
        average_utilization: o.i32("currentAverageUtilization"),
    };
    if let Some(o) = m.obj("resource") {
        out.resource = Some(Box::new(v2::ResourceMetricStatus {
            name: o.str("name"),
            current: resource_current(o),
        }));
    }
    if let Some(o) = m.obj("containerResource") {
        out.container_resource = Some(Box::new(v2::ContainerResourceMetricStatus {
            name: o.str("name"),
            current: resource_current(o),
            container: o.str("container"),
        }));
    }
    if let Some(o) = m.obj("external") {
        out.external = Some(Box::new(v2::ExternalMetricStatus {
            metric: o.identifier("metricSelector"),
            current: v2::MetricValueStatus {
                value: zero_or(o, "currentValue"),
                average_value: o.quantity("currentAverageValue"),
                average_utilization: None,
            },
        }));
    }
    out
}

fn rules_v2(o: Rd<'_>) -> Box<v2::HPAScalingRules> {
    let policies = match o.get("Policies") {
        None => None,
        Some(Value::Array(ps)) => Some(
            ps.iter()
                .map(|p| {
                    let p = Rd::of(p, o.bad);
                    v2::HPAScalingPolicy {
                        type_: p.str("Type"),
                        value: p.i32("Value").unwrap_or(0),
                        period_seconds: p.i32("PeriodSeconds").unwrap_or(0),
                    }
                })
                .collect(),
        ),
        Some(_) => o.fail(),
    };
    Box::new(v2::HPAScalingRules {
        stabilization_window_seconds: o.i32("StabilizationWindowSeconds"),
        select_policy: o.opt_str("SelectPolicy"),
        policies,
        tolerance: o.quantity("Tolerance"),
    })
}

fn cpu_utilization_metric(utilization: i32) -> v2::MetricSpec {
    v2::MetricSpec {
        type_: "Resource".to_owned(),
        resource: Some(Box::new(v2::ResourceMetricSource {
            name: "cpu".to_owned(),
            target: v2::MetricTarget {
                type_: "Utilization".to_owned(),
                average_utilization: Some(utilization),
                ..v2::MetricTarget::default()
            },
        })),
        ..v2::MetricSpec::default()
    }
}

/// `json.Unmarshal` of an annotation into a slice of structs, converted
/// element by element; `None` when the annotation is absent or Go would
/// have returned an error (the annotation is then ignored).
fn parse_list<T>(
    annotations: &BTreeMap<String, String>,
    key: &str,
    convert: impl Fn(Rd<'_>) -> T,
) -> Option<Vec<T>> {
    let parsed = serde_json::from_str::<Value>(annotations.get(key)?).ok()?;
    let items = match &parsed {
        Value::Array(items) => items.as_slice(),
        // `null` unmarshals into a nil slice without an error.
        Value::Null => &[],
        _ => return None,
    };
    let bad = Cell::new(false);
    let out: Vec<T> = items.iter().map(|v| convert(Rd::of(v, &bad))).collect();
    (!bad.get()).then_some(out)
}

/// Decode only the metric fields needed by both API conversion and Table
/// output. A malformed annotation is ignored as a whole in both paths.
pub(crate) fn metrics_from_v1(
    hpa: &HpaV1,
    annotations: &BTreeMap<String, String>,
) -> (Vec<v2::MetricSpec>, Option<Vec<v2::MetricStatus>>) {
    // The annotation metrics come first and the CPU target last
    // (`outMetrics[len(otherMetrics)] = out.Spec.Metrics[0]`).
    let mut metrics =
        parse_list(annotations, METRIC_SPECS_ANNOTATION, metric_spec_v2).unwrap_or_default();
    if let Some(cpu) = hpa.spec.target_cpu_utilization_percentage {
        metrics.push(cpu_utilization_metric(cpu));
    }
    // The former implicit controller default, made explicit.
    if metrics.is_empty() {
        metrics.push(cpu_utilization_metric(DEFAULT_CPU_UTILIZATION));
    }
    // The annotation has more information than the v1 status field.
    let current_metrics =
        match parse_list(annotations, METRIC_STATUSES_ANNOTATION, metric_status_v2) {
            Some(current) => Some(current),
            None => hpa.status.current_cpu_utilization_percentage.map(|cpu| {
                vec![v2::MetricStatus {
                    type_: "Resource".to_owned(),
                    resource: Some(Box::new(v2::ResourceMetricStatus {
                        name: "cpu".to_owned(),
                        current: v2::MetricValueStatus {
                            average_utilization: Some(cpu),
                            ..v2::MetricValueStatus::default()
                        },
                    })),
                    ..v2::MetricStatus::default()
                }]
            }),
        }
        .filter(|current| !current.is_empty());
    (metrics, current_metrics)
}

/// `Convert_v1_HorizontalPodAutoscaler_To_autoscaling_HorizontalPodAutoscaler`.
pub fn v1_to_v2(hpa: &HpaV1) -> v2::HorizontalPodAutoscaler {
    let mut metadata = hpa.metadata.clone();
    let annotations: BTreeMap<String, String> = metadata.annotations.take().unwrap_or_default();
    let (metrics, current_metrics) = metrics_from_v1(hpa, &annotations);
    let behavior = annotations
        .get(BEHAVIOR_ANNOTATION)
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|parsed| {
            let bad = Cell::new(false);
            let o = Rd::of(&parsed, &bad);
            let behavior = v2::HorizontalPodAutoscalerBehavior {
                scale_up: o.obj("ScaleUp").map(rules_v2),
                scale_down: o.obj("ScaleDown").map(rules_v2),
            };
            // `behavior != (autoscaling.HorizontalPodAutoscalerBehavior{})`.
            (!bad.get() && (behavior.scale_up.is_some() || behavior.scale_down.is_some()))
                .then(|| Box::new(behavior))
        });
    let conditions = parse_list(&annotations, CONDITIONS_ANNOTATION, |c| {
        v2::HorizontalPodAutoscalerCondition {
            type_: c.str("type"),
            status: c.str("status"),
            last_transition_time: c.time("lastTransitionTime"),
            reason: c.str("reason"),
            message: c.str("message"),
            observed_generation: c.i64("observedGeneration"),
        }
    })
    .unwrap_or_default();
    let kept: BTreeMap<String, String> = annotations
        .into_iter()
        .filter(|(k, _)| !ROUND_TRIP_ANNOTATIONS.contains(&k.as_str()))
        .collect();
    metadata.annotations = (!kept.is_empty()).then_some(kept);
    let r = &hpa.spec.scale_target_ref;
    v2::HorizontalPodAutoscaler {
        type_meta: rk_api_meta::TypeMeta::default(),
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
            behavior,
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

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn q(s: &str) -> Option<Quantity> {
        Some(Quantity::parse(s).unwrap())
    }

    fn sample_v2() -> v2::HorizontalPodAutoscaler {
        let mut hpa = v2::HorizontalPodAutoscaler::default();
        hpa.metadata.name = "web".to_owned();
        hpa.metadata.annotations = Some([("team".to_owned(), "a".to_owned())].into());
        hpa.spec.scale_target_ref = v2::CrossVersionObjectReference {
            kind: "Deployment".to_owned(),
            name: "web".to_owned(),
            api_version: "apps/v1".to_owned(),
        };
        hpa.spec.min_replicas = Some(1);
        hpa.spec.max_replicas = 10;
        hpa.spec.metrics = vec![
            v2::MetricSpec {
                type_: "External".to_owned(),
                external: Some(Box::new(v2::ExternalMetricSource {
                    metric: v2::MetricIdentifier {
                        name: "queue".to_owned(),
                        selector: Some(Box::new(LabelSelector {
                            match_labels: Some([("q".to_owned(), "a".to_owned())].into()),
                            ..LabelSelector::default()
                        })),
                    },
                    target: v2::MetricTarget {
                        type_: "AverageValue".to_owned(),
                        average_value: q("30"),
                        ..v2::MetricTarget::default()
                    },
                })),
                ..v2::MetricSpec::default()
            },
            v2::MetricSpec {
                type_: "Pods".to_owned(),
                pods: Some(Box::new(v2::PodsMetricSource {
                    metric: v2::MetricIdentifier {
                        name: "qps".to_owned(),
                        selector: None,
                    },
                    target: v2::MetricTarget {
                        type_: "AverageValue".to_owned(),
                        average_value: q("100m"),
                        ..v2::MetricTarget::default()
                    },
                })),
                ..v2::MetricSpec::default()
            },
            cpu_utilization_metric(70),
        ];
        hpa.spec.behavior = Some(Box::new(v2::HorizontalPodAutoscalerBehavior {
            scale_up: Some(Box::new(v2::HPAScalingRules {
                stabilization_window_seconds: Some(0),
                select_policy: Some("Max".to_owned()),
                policies: Some(vec![v2::HPAScalingPolicy {
                    type_: "Pods".to_owned(),
                    value: 4,
                    period_seconds: 15,
                }]),
                tolerance: q("50m"),
            })),
            scale_down: None,
        }));
        hpa.status.current_replicas = 3;
        hpa.status.desired_replicas = 4;
        hpa.status.current_metrics = Some(vec![v2::MetricStatus {
            type_: "Resource".to_owned(),
            resource: Some(Box::new(v2::ResourceMetricStatus {
                name: "cpu".to_owned(),
                current: v2::MetricValueStatus {
                    value: None,
                    average_value: q("350m"),
                    average_utilization: Some(35),
                },
            })),
            ..v2::MetricStatus::default()
        }]);
        hpa.status.conditions = vec![v2::HorizontalPodAutoscalerCondition {
            type_: "AbleToScale".to_owned(),
            status: "True".to_owned(),
            last_transition_time: Time::from_unix_seconds(1_700_000_000),
            reason: "ReadyForNewScale".to_owned(),
            message: "recommended size matches current size".to_owned(),
            observed_generation: None,
        }];
        hpa
    }

    /// The round trip upstream's `TestRoundTrip*` fuzzers guarantee for the
    /// fields v1 can carry, and the exact annotation payloads kubectl and
    /// v1 clients read.
    #[test]
    fn v2_survives_a_trip_through_v1() {
        let hpa = sample_v2();
        let v1 = v2_to_v1(&hpa);
        assert_eq!(v1.spec.target_cpu_utilization_percentage, Some(70));
        assert_eq!(v1.status.current_cpu_utilization_percentage, Some(35));
        let a = v1.metadata.annotations.as_ref().unwrap();
        assert_eq!(a["team"], "a");
        assert_eq!(
            a[METRIC_SPECS_ANNOTATION],
            r#"[{"type":"External","external":{"metricName":"queue","metricSelector":{"matchLabels":{"q":"a"}},"targetAverageValue":"30"}},{"type":"Pods","pods":{"metricName":"qps","targetAverageValue":"100m"}}]"#
        );
        assert_eq!(
            a[METRIC_STATUSES_ANNOTATION],
            r#"[{"type":"Resource","resource":{"name":"cpu","currentAverageUtilization":35,"currentAverageValue":"350m"}}]"#
        );
        assert_eq!(
            a[BEHAVIOR_ANNOTATION],
            r#"{"ScaleUp":{"StabilizationWindowSeconds":0,"SelectPolicy":"Max","Policies":[{"Type":"Pods","Value":4,"PeriodSeconds":15}],"Tolerance":"50m"},"ScaleDown":null}"#
        );
        assert_eq!(
            a[CONDITIONS_ANNOTATION],
            r#"[{"type":"AbleToScale","status":"True","lastTransitionTime":"2023-11-14T22:13:20Z","reason":"ReadyForNewScale","message":"recommended size matches current size"}]"#
        );
        assert_eq!(v1_to_v2(&v1), hpa);
    }

    #[test]
    fn behavior_annotation_preserves_null_and_empty_policies() {
        for (policies, json) in [(None, "null"), (Some(Vec::new()), "[]")] {
            let mut hpa = sample_v2();
            let behavior = hpa.spec.behavior.as_mut().unwrap();
            behavior.scale_up.as_mut().unwrap().policies = policies;
            let v1 = v2_to_v1(&hpa);
            let annotation = &v1.metadata.annotations.as_ref().unwrap()[BEHAVIOR_ANNOTATION];
            assert!(
                annotation.contains(&format!(r#""Policies":{json}"#)),
                "{annotation}"
            );
            assert_eq!(v1_to_v2(&v1), hpa);
        }
    }

    /// `TestHorizontalPodAutoscalerAnnotations`-style rows: a plain v1 HPA
    /// gets the CPU metric (explicit, or the 80% default), malformed
    /// annotations are ignored, and stale round-trip annotations on a v2
    /// object never leak into the v1 view.
    #[test]
    fn v1_defaults_and_bad_annotations() {
        let mut v1 = HpaV1::default();
        v1.spec.max_replicas = 3;
        let got = v1_to_v2(&v1);
        assert_eq!(got.spec.metrics, vec![cpu_utilization_metric(80)]);
        assert!(got.spec.behavior.is_none());

        v1.spec.target_cpu_utilization_percentage = Some(55);
        v1.metadata.annotations = Some(
            [
                (METRIC_SPECS_ANNOTATION.to_owned(), "not json".to_owned()),
                (BEHAVIOR_ANNOTATION.to_owned(), "{}".to_owned()),
                (
                    "autoscaling.alpha.kubernetes.io/scale-down-tolerance".to_owned(),
                    "0.5".to_owned(),
                ),
                (CONDITIONS_ANNOTATION.to_owned(), "abc".to_owned()),
                ("keep".to_owned(), "me".to_owned()),
            ]
            .into(),
        );
        let got = v1_to_v2(&v1);
        assert_eq!(got.spec.metrics, vec![cpu_utilization_metric(55)]);
        assert!(got.spec.behavior.is_none());
        assert!(got.status.conditions.is_empty());
        assert_eq!(
            got.metadata.annotations,
            Some([("keep".to_owned(), "me".to_owned())].into())
        );

        let mut hpa = v2::HorizontalPodAutoscaler::default();
        hpa.metadata.annotations =
            Some([(METRIC_SPECS_ANNOTATION.to_owned(), "stale".to_owned())].into());
        hpa.spec.metrics = vec![cpu_utilization_metric(80)];
        assert_eq!(v2_to_v1(&hpa).metadata.annotations, None);
    }

    /// Review finding (stale reserved annotation): a v2 object without
    /// `spec.behavior` but with a forged behavior annotation must not gain
    /// a behavior through a v1 round trip, and Go-invalid payloads are
    /// ignored as a whole instead of being half-applied.
    #[test]
    fn reserved_annotations_never_become_spec() {
        let forged = r#"{"ScaleUp":{"StabilizationWindowSeconds":7,"SelectPolicy":null,"Policies":null,"Tolerance":null},"ScaleDown":null}"#;
        let mut hpa = v2::HorizontalPodAutoscaler::default();
        hpa.metadata.annotations = Some(
            [
                (BEHAVIOR_ANNOTATION.to_owned(), forged.to_owned()),
                (
                    "autoscaling.alpha.kubernetes.io/scale-up-tolerance".to_owned(),
                    "1".to_owned(),
                ),
            ]
            .into(),
        );
        hpa.spec.metrics = vec![cpu_utilization_metric(80)];
        let v1 = v2_to_v1(&hpa);
        assert_eq!(v1.metadata.annotations, None);
        assert!(v1_to_v2(&v1).spec.behavior.is_none());

        // The same payload on a v1 object IS the behavior (that is how v1
        // clients set it) ...
        let mut v1 = HpaV1::default();
        v1.metadata.annotations =
            Some([(BEHAVIOR_ANNOTATION.to_owned(), forged.to_owned())].into());
        let got = v1_to_v2(&v1);
        assert_eq!(
            got.spec
                .behavior
                .unwrap()
                .scale_up
                .unwrap()
                .stabilization_window_seconds,
            Some(7)
        );
        assert_eq!(got.metadata.annotations, None);
        // ... unless Go's decoder would reject it (a string where an int32
        // is expected, a metric with an unparsable quantity).
        for (key, raw) in [
            (
                BEHAVIOR_ANNOTATION,
                r#"{"ScaleUp":{"StabilizationWindowSeconds":"7"}}"#,
            ),
            (
                METRIC_SPECS_ANNOTATION,
                r#"[{"type":"Pods","pods":{"metricName":"qps","targetAverageValue":"abc"}}]"#,
            ),
            (METRIC_SPECS_ANNOTATION, r#"[{"type":7}]"#),
        ] {
            let mut v1 = HpaV1::default();
            v1.metadata.annotations = Some([(key.to_owned(), raw.to_owned())].into());
            let got = v1_to_v2(&v1);
            assert!(got.spec.behavior.is_none(), "{raw}");
            assert_eq!(got.spec.metrics, vec![cpu_utilization_metric(80)], "{raw}");
        }
    }

    /// Upstream keeps the FIRST CPU utilization target and the LAST CPU
    /// utilization status, drops a zero `targetValue` next to an object
    /// metric's average value, and carries `observedGeneration` in the
    /// conditions annotation.
    #[test]
    fn cpu_selection_object_average_and_condition_generation() {
        let mut hpa = v2::HorizontalPodAutoscaler::default();
        hpa.spec.metrics = vec![
            cpu_utilization_metric(60),
            v2::MetricSpec {
                type_: "Object".to_owned(),
                object: Some(Box::new(v2::ObjectMetricSource {
                    described_object: v2::CrossVersionObjectReference {
                        kind: "Service".to_owned(),
                        name: "web".to_owned(),
                        api_version: "v1".to_owned(),
                    },
                    target: v2::MetricTarget {
                        type_: "AverageValue".to_owned(),
                        average_value: q("5"),
                        ..v2::MetricTarget::default()
                    },
                    metric: v2::MetricIdentifier {
                        name: "rps".to_owned(),
                        selector: None,
                    },
                })),
                ..v2::MetricSpec::default()
            },
            cpu_utilization_metric(90),
        ];
        let cpu_status = |u: i32| v2::MetricStatus {
            type_: "Resource".to_owned(),
            resource: Some(Box::new(v2::ResourceMetricStatus {
                name: "cpu".to_owned(),
                current: v2::MetricValueStatus {
                    value: None,
                    average_value: q("1"),
                    average_utilization: Some(u),
                },
            })),
            ..v2::MetricStatus::default()
        };
        hpa.status.current_metrics = Some(vec![cpu_status(11), cpu_status(22)]);
        hpa.status.conditions = vec![v2::HorizontalPodAutoscalerCondition {
            type_: "ScalingActive".to_owned(),
            status: "False".to_owned(),
            last_transition_time: Time::from_unix_seconds(1_700_000_000),
            reason: String::new(),
            message: String::new(),
            observed_generation: Some(4),
        }];
        let v1 = v2_to_v1(&hpa);
        assert_eq!(v1.spec.target_cpu_utilization_percentage, Some(60));
        assert_eq!(v1.status.current_cpu_utilization_percentage, Some(22));
        let a = v1.metadata.annotations.as_ref().unwrap();
        assert_eq!(
            a[METRIC_SPECS_ANNOTATION],
            r#"[{"type":"Object","object":{"target":{"kind":"Service","name":"web","apiVersion":"v1"},"metricName":"rps","targetValue":"0","averageValue":"5"}}]"#
        );
        assert_eq!(
            a[CONDITIONS_ANNOTATION],
            r#"[{"type":"ScalingActive","status":"False","lastTransitionTime":"2023-11-14T22:13:20Z","observedGeneration":4}]"#
        );
        let back = v1_to_v2(&v1);
        // Both CPU targets were dropped from the annotation; the first one
        // comes back, after the object metric.
        assert_eq!(back.spec.metrics.len(), 2);
        assert_eq!(back.spec.metrics[0], hpa.spec.metrics[1]);
        assert_eq!(back.spec.metrics[1], cpu_utilization_metric(60));
        assert_eq!(back.status, hpa.status);
    }
}
