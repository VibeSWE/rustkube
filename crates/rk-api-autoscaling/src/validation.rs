//! `autoscaling/v2` validation: port of
//! `k8s.io/kubernetes/pkg/apis/autoscaling/validation` (Kubernetes v1.37.3)
//! for HorizontalPodAutoscaler (create, update, `/status`), with the options
//! `pkg/registry/autoscaling/horizontalpodautoscaler` computes under the
//! v1.37 default feature gates (`HPAScaleToZero` beta and on:
//! `minReplicas: 0` is allowed with an Object or External metric).
//!
//! `autoscaling/v1` objects are validated after conversion to v2, like
//! upstream validates the internal type.

use rk_api_core::validation::validate_container_resource_name;
use rk_api_meta::Quantity;

use crate::autoscaling_v2::{
    CrossVersionObjectReference, HPAScalingRules, HorizontalPodAutoscaler,
    HorizontalPodAutoscalerSpec, MetricIdentifier, MetricSpec, MetricTarget,
};

pub use rk_api_meta::validation::*;

/// `MaxPeriodSeconds`: the longest scaling-policy period (30 minutes).
pub const MAX_PERIOD_SECONDS: i32 = 1800;
/// `MaxStabilizationWindowSeconds`: the longest stabilization window (1h).
pub const MAX_STABILIZATION_WINDOW_SECONDS: i32 = 3600;

const SELECT_POLICIES: [&str; 3] = ["Disabled", "Max", "Min"];
const POLICY_TYPES: [&str; 2] = ["Percent", "Pods"];
const METRIC_SOURCE_TYPES: [&str; 5] = [
    "ContainerResource",
    "External",
    "Object",
    "Pods",
    "Resource",
];

/// A named Go string type: `json.Marshal` quoting.
fn named(s: &str) -> BadValue {
    BadValue::GoSyntax(json_quote(s))
}

/// `CrossVersionObjectReferenceValidationOptions`.
#[derive(Clone, Copy, Debug)]
struct RefOptions {
    allow_empty_api_group: bool,
    allow_invalid_api_version: bool,
}

/// `HorizontalPodAutoscalerSpecValidationOptions`.
#[derive(Clone, Copy, Debug)]
struct SpecOptions {
    min_replicas_lower_bound: i32,
    scale_target_ref: RefOptions,
    object_metrics: RefOptions,
}

/// `schema.ParseGroupVersion` + `ValidateAPIVersion`.
fn validate_api_version(api_version: &str, opts: RefOptions) -> Result<(), String> {
    if opts.allow_invalid_api_version {
        return Ok(());
    }
    let group = match api_version.matches('/').count() {
        0 => "",
        1 => api_version.split_once('/').map_or("", |(g, _)| g),
        _ => return Err(format!("unexpected GroupVersion string: {api_version}")),
    };
    if !opts.allow_empty_api_group && group.is_empty() {
        return Err("apiVersion must specify API group".to_owned());
    }
    Ok(())
}

/// `validationOptionsForHorizontalPodAutoscaler`.
fn options(new: &HorizontalPodAutoscaler, old: Option<&HorizontalPodAutoscaler>) -> SpecOptions {
    let mut opts = SpecOptions {
        // `HPAScaleToZero` is on by default in v1.37.
        min_replicas_lower_bound: 0,
        scale_target_ref: RefOptions {
            allow_empty_api_group: false,
            allow_invalid_api_version: false,
        },
        object_metrics: RefOptions {
            allow_empty_api_group: true,
            allow_invalid_api_version: false,
        },
    };
    let (n, o) = (
        &new.spec.scale_target_ref,
        old.map(|o| &o.spec.scale_target_ref),
    );
    if o.is_some_and(|o| o.api_version == n.api_version && o.kind == n.kind) {
        opts.scale_target_ref.allow_invalid_api_version = true;
    } else if n.kind == "ReplicationController" {
        opts.scale_target_ref.allow_empty_api_group = true;
    }
    if let Some(old) = old {
        let old_invalid = old.spec.metrics.iter().any(|m| {
            m.type_ == "Object"
                && m.object.as_deref().is_some_and(|obj| {
                    validate_api_version(&obj.described_object.api_version, opts.object_metrics)
                        .is_err()
                })
        });
        if old_invalid {
            opts.object_metrics.allow_invalid_api_version = true;
        }
    }
    opts
}

/// `ValidateCrossVersionObjectReference`.
fn validate_cross_version_object_reference(
    r: &CrossVersionObjectReference,
    path: &FieldPath,
    opts: RefOptions,
) -> ErrorList {
    let mut errs = ErrorList::new();
    for (name, value) in [("kind", &r.kind), ("name", &r.name)] {
        let p = path.child(name);
        if value.is_empty() {
            errs.push(FieldError::required(&p, ""));
        } else {
            for msg in is_valid_path_segment_name(value) {
                errs.push(FieldError::invalid(&p, value.as_str(), msg));
            }
        }
    }
    if let Err(e) = validate_api_version(&r.api_version, opts) {
        errs.push(FieldError::invalid(
            &path.child("apiVersion"),
            r.api_version.as_str(),
            e,
        ));
    }
    errs
}

/// `validateHorizontalPodAutoscalerSpec`.
fn validate_spec(
    spec: &HorizontalPodAutoscalerSpec,
    path: &FieldPath,
    opts: SpecOptions,
) -> ErrorList {
    let mut errs = ErrorList::new();
    let lower = opts.min_replicas_lower_bound;
    if let Some(min) = spec.min_replicas.filter(|m| *m < lower) {
        errs.push(FieldError::invalid(
            &path.child("minReplicas"),
            min,
            format!("must be greater than or equal to {lower}"),
        ));
    }
    let max = spec.max_replicas;
    let mp = path.child("maxReplicas");
    if max == 0 {
        // Declarative `+k8s:required`: no detail.
        errs.push(FieldError::required(&mp, ""));
    } else if max < 0 {
        errs.push(FieldError::invalid(
            &mp,
            max,
            "must be greater than or equal to 1",
        ));
    }
    if spec.min_replicas.is_some_and(|min| max < min) {
        errs.push(FieldError::invalid(
            &mp,
            max,
            "must be greater than or equal to `minReplicas`",
        ));
    }
    errs.append(validate_cross_version_object_reference(
        &spec.scale_target_ref,
        &path.child("scaleTargetRef"),
        opts.scale_target_ref,
    ));
    errs.append(validate_metrics(
        &spec.metrics,
        &path.child("metrics"),
        spec.min_replicas,
        opts.object_metrics,
    ));
    if let Some(behavior) = spec.behavior.as_deref() {
        let bp = path.child("behavior");
        errs.append(validate_scaling_rules(
            behavior.scale_up.as_deref(),
            &bp.child("scaleUp"),
        ));
        errs.append(validate_scaling_rules(
            behavior.scale_down.as_deref(),
            &bp.child("scaleDown"),
        ));
    }
    errs
}

/// `ValidateHorizontalPodAutoscaler` (create).
#[must_use]
pub fn validate_horizontal_pod_autoscaler(hpa: &HorizontalPodAutoscaler) -> ErrorList {
    let mut errs = validate_object_meta(
        &hpa.metadata,
        true,
        name_is_dns_subdomain,
        &FieldPath::new("metadata"),
    );
    errs.append(validate_spec(
        &hpa.spec,
        &FieldPath::new("spec"),
        options(hpa, None),
    ));
    errs
}

/// `ValidateHorizontalPodAutoscalerUpdate`.
#[must_use]
pub fn validate_horizontal_pod_autoscaler_update(
    new: &HorizontalPodAutoscaler,
    old: &HorizontalPodAutoscaler,
) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    errs.append(validate_spec(
        &new.spec,
        &FieldPath::new("spec"),
        options(new, Some(old)),
    ));
    errs
}

/// `ValidateHorizontalPodAutoscalerStatusUpdate`.
#[must_use]
pub fn validate_horizontal_pod_autoscaler_status_update(
    new: &HorizontalPodAutoscaler,
    old: &HorizontalPodAutoscaler,
) -> ErrorList {
    let mut errs =
        validate_object_meta_update(&new.metadata, &old.metadata, &FieldPath::new("metadata"));
    let sp = FieldPath::new("status");
    for (i, c) in new.status.conditions.iter().enumerate() {
        if let Some(g) = c.observed_generation {
            errs.append(validate_nonnegative_field(
                g,
                &sp.child("conditions").index(i).child("observedGeneration"),
            ));
        }
    }
    errs.append(validate_nonnegative_field(
        i64::from(new.status.current_replicas),
        &sp.child("currentReplicas"),
    ));
    errs.append(validate_nonnegative_field(
        i64::from(new.status.desired_replicas),
        &sp.child("desiredReplicas"),
    ));
    errs
}

/// `validateMetrics`.
fn validate_metrics(
    metrics: &[MetricSpec],
    path: &FieldPath,
    min_replicas: Option<i32>,
    opts: RefOptions,
) -> ErrorList {
    let mut errs = ErrorList::new();
    for (i, m) in metrics.iter().enumerate() {
        errs.append(validate_metric_spec(m, &path.index(i), opts));
    }
    let scale_to_zero_capable = metrics
        .iter()
        .any(|m| m.type_ == "Object" || m.type_ == "External");
    if min_replicas == Some(0) && !scale_to_zero_capable {
        errs.push(FieldError::forbidden(
            path,
            "must specify at least one Object or External metric to support scaling to zero replicas",
        ));
    }
    errs
}

/// `validateScalingRules`.
fn validate_scaling_rules(rules: Option<&HPAScalingRules>, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let Some(rules) = rules else {
        return errs;
    };
    if let Some(w) = rules.stabilization_window_seconds {
        let wp = path.child("stabilizationWindowSeconds");
        if w < 0 {
            errs.push(FieldError::invalid(
                &wp,
                w,
                "must be greater than or equal to zero",
            ));
        }
        if w > MAX_STABILIZATION_WINDOW_SECONDS {
            errs.push(FieldError::invalid(
                &wp,
                w,
                format!("must be less than or equal to {MAX_STABILIZATION_WINDOW_SECONDS}"),
            ));
        }
    }
    if let Some(p) = rules.select_policy.as_deref() {
        if !SELECT_POLICIES.contains(&p) {
            errs.push(FieldError::not_supported(
                &path.child("selectPolicy"),
                named(p),
                &SELECT_POLICIES,
            ));
        }
    }
    let pp = path.child("policies");
    let policies = rules.policies.as_deref().unwrap_or_default();
    if policies.is_empty() {
        errs.push(FieldError::required(
            &pp,
            "must specify at least one Policy",
        ));
    }
    for (i, policy) in policies.iter().enumerate() {
        let ip = pp.index(i);
        if !POLICY_TYPES.contains(&policy.type_.as_str()) {
            errs.push(FieldError::not_supported(
                &ip.child("type"),
                named(&policy.type_),
                &POLICY_TYPES,
            ));
        }
        if policy.value <= 0 {
            errs.push(FieldError::invalid(
                &ip.child("value"),
                policy.value,
                "must be greater than zero",
            ));
        }
        if policy.period_seconds <= 0 {
            errs.push(FieldError::invalid(
                &ip.child("periodSeconds"),
                policy.period_seconds,
                "must be greater than zero",
            ));
        }
        if policy.period_seconds > MAX_PERIOD_SECONDS {
            errs.push(FieldError::invalid(
                &ip.child("periodSeconds"),
                policy.period_seconds,
                format!("must be less than or equal to {MAX_PERIOD_SECONDS}"),
            ));
        }
    }
    if let Some(t) = rules.tolerance.as_ref() {
        // `ValidateNonnegativeQuantity`.
        if *t < Quantity::default() {
            errs.push(FieldError::invalid(
                &path.child("tolerance"),
                t.as_str(),
                "must be greater than or equal to 0",
            ));
        }
    }
    errs
}

/// `validateMetricSpec`.
#[allow(clippy::too_many_lines)]
fn validate_metric_spec(spec: &MetricSpec, path: &FieldPath, opts: RefOptions) -> ErrorList {
    let mut errs = ErrorList::new();
    let tp = path.child("type");
    let ty = spec.type_.as_str();
    if ty.is_empty() {
        errs.push(FieldError::required(
            &tp,
            "must specify a metric source type",
        ));
    }
    if !METRIC_SOURCE_TYPES.contains(&ty) {
        errs.push(FieldError::not_supported(
            &tp,
            named(ty),
            &METRIC_SOURCE_TYPES,
        ));
    }
    // Upstream validates only the first populated source, in this order.
    let mut present: Vec<&str> = Vec::new();
    if let Some(src) = spec.object.as_deref() {
        present.push("object");
        let p = path.child("object");
        errs.append(validate_cross_version_object_reference(
            &src.described_object,
            &p.child("describedObject"),
            opts,
        ));
        errs.append(validate_metric_identifier(&src.metric, &p.child("metric")));
        errs.append(validate_metric_target(&src.target, &p.child("target")));
        if src.target.value.is_none() && src.target.average_value.is_none() {
            errs.push(FieldError::required(
                &p.child("target").child("averageValue"),
                "must set either a target value or averageValue",
            ));
        }
    }
    if let Some(src) = spec.external.as_deref() {
        present.push("external");
        if present.len() == 1 {
            let p = path.child("external");
            errs.append(validate_metric_identifier(&src.metric, &p.child("metric")));
            errs.append(validate_metric_target(&src.target, &p.child("target")));
            match (&src.target.value, &src.target.average_value) {
                (None, None) => errs.push(FieldError::required(
                    &p.child("target").child("averageValue"),
                    "must set either a target value for metric or a per-pod target",
                )),
                (Some(_), Some(_)) => errs.push(FieldError::forbidden(
                    &p.child("target").child("value"),
                    "may not set both a target value for metric and a per-pod target",
                )),
                _ => {}
            }
        }
    }
    if let Some(src) = spec.pods.as_deref() {
        present.push("pods");
        if present.len() == 1 {
            let p = path.child("pods");
            errs.append(validate_metric_identifier(&src.metric, &p.child("metric")));
            errs.append(validate_metric_target(&src.target, &p.child("target")));
            if src.target.average_value.is_none() {
                errs.push(FieldError::required(
                    &p.child("target").child("averageValue"),
                    "must specify a positive target averageValue",
                ));
            }
        }
    }
    let utilization_or_value = |target: &MetricTarget, p: &FieldPath, errs: &mut ErrorList| {
        errs.append(validate_metric_target(target, &p.child("target")));
        match (&target.average_utilization, &target.average_value) {
            (None, None) => errs.push(FieldError::required(
                &p.child("target").child("averageUtilization"),
                "must set either a target raw value or a target utilization",
            )),
            (Some(_), Some(_)) => errs.push(FieldError::forbidden(
                &p.child("target").child("averageValue"),
                "may not set both a target raw value and a target utilization",
            )),
            _ => {}
        }
    };
    if let Some(src) = spec.resource.as_deref() {
        present.push("resource");
        if present.len() == 1 {
            let p = path.child("resource");
            if src.name.is_empty() {
                errs.push(FieldError::required(
                    &p.child("name"),
                    "must specify a resource name",
                ));
            }
            utilization_or_value(&src.target, &p, &mut errs);
        }
    }
    if let Some(src) = spec.container_resource.as_deref() {
        present.push("containerResource");
        if present.len() == 1 {
            let p = path.child("containerResource");
            if src.name.is_empty() {
                errs.push(FieldError::required(
                    &p.child("name"),
                    "must specify a resource name",
                ));
            } else {
                errs.append(validate_container_resource_name(
                    &src.name,
                    &p.child("name"),
                ));
            }
            if src.container.is_empty() {
                errs.push(FieldError::required(
                    &p.child("container"),
                    "must specify a container",
                ));
            } else {
                errs.append(validate_dns1123_label(
                    &src.container,
                    &p.child("container"),
                ));
            }
            utilization_or_value(&src.target, &p, &mut errs);
        }
    }
    let expected = match ty {
        "Object" => Some(("object", spec.object.is_some())),
        "Pods" => Some(("pods", spec.pods.is_some())),
        "Resource" => Some(("resource", spec.resource.is_some())),
        "External" => Some(("external", spec.external.is_some())),
        "ContainerResource" => Some(("containerResource", spec.container_resource.is_some())),
        _ => None,
    };
    match expected {
        Some((field, false)) => errs.push(FieldError::required(
            &path.child(field),
            "must populate information for the given metric source",
        )),
        Some(_) => {}
        None => errs.push(FieldError::not_supported(
            &tp,
            named(ty),
            &METRIC_SOURCE_TYPES,
        )),
    }
    if present.len() != 1 {
        // `sets.String` iteration order is random upstream; sorted here.
        let mut extra: Vec<&str> = present
            .into_iter()
            .filter(|f| Some(*f) != expected.map(|(e, _)| e))
            .collect();
        extra.sort_unstable();
        for field in extra {
            errs.push(FieldError::forbidden(
                &path.child(field),
                "must populate the given metric source only",
            ));
        }
    }
    errs
}

/// `validateMetricTarget`.
fn validate_metric_target(mt: &MetricTarget, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let tp = path.child("type");
    if mt.type_.is_empty() {
        errs.push(FieldError::required(
            &tp,
            "must specify a metric target type",
        ));
    }
    if !matches!(mt.type_.as_str(), "Utilization" | "Value" | "AverageValue") {
        errs.push(FieldError::invalid(
            &tp,
            named(&mt.type_),
            "must be either Utilization, Value, or AverageValue",
        ));
    }
    let zero = Quantity::default();
    for (name, q) in [("value", &mt.value), ("averageValue", &mt.average_value)] {
        if let Some(q) = q.as_ref().filter(|q| **q <= zero) {
            errs.push(FieldError::invalid(
                &path.child(name),
                named(q.as_str()),
                "must be positive",
            ));
        }
    }
    if let Some(u) = mt.average_utilization.filter(|u| *u < 1) {
        errs.push(FieldError::invalid(
            &path.child("averageUtilization"),
            u,
            "must be greater than 0",
        ));
    }
    errs
}

/// `validateMetricIdentifier`.
fn validate_metric_identifier(id: &MetricIdentifier, path: &FieldPath) -> ErrorList {
    let mut errs = ErrorList::new();
    let np = path.child("name");
    if id.name.is_empty() {
        errs.push(FieldError::required(&np, "must specify a metric name"));
    } else {
        for msg in is_valid_path_segment_name(&id.name) {
            errs.push(FieldError::invalid(&np, id.name.as_str(), msg));
        }
    }
    errs
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::semicolon_if_nothing_returned
)]
mod tests {
    use super::*;
    use crate::autoscaling_v2::{
        ExternalMetricSource, HPAScalingPolicy, HorizontalPodAutoscalerBehavior,
        ObjectMetricSource, PodsMetricSource, ResourceMetricSource,
    };
    use crate::defaults::v2::apply_defaults_horizontal_pod_autoscaler;

    fn msgs(errs: &ErrorList) -> Vec<String> {
        errs.iter()
            .map(|e| format!("{}: {}", e.field, e.body()))
            .collect()
    }

    fn valid() -> HorizontalPodAutoscaler {
        let mut hpa = HorizontalPodAutoscaler::default();
        hpa.metadata.name = "myautoscaler".to_owned();
        hpa.metadata.namespace = "default".to_owned();
        hpa.metadata.resource_version = "1".to_owned();
        hpa.spec.scale_target_ref = CrossVersionObjectReference {
            kind: "Deployment".to_owned(),
            name: "myrc".to_owned(),
            api_version: "apps/v1".to_owned(),
        };
        hpa.spec.max_replicas = 5;
        apply_defaults_horizontal_pod_autoscaler(&mut hpa);
        hpa
    }

    fn q(s: &str) -> Option<Quantity> {
        Some(Quantity::parse(s).unwrap())
    }

    fn check(f: &dyn Fn(&mut HorizontalPodAutoscaler), want: &[&str]) {
        let mut hpa = valid();
        f(&mut hpa);
        assert_eq!(msgs(&validate_horizontal_pod_autoscaler(&hpa)), want);
    }

    fn external(target: MetricTarget) -> MetricSpec {
        MetricSpec {
            type_: "External".to_owned(),
            external: Some(Box::new(ExternalMetricSource {
                metric: MetricIdentifier {
                    name: "queue".to_owned(),
                    selector: None,
                },
                target,
            })),
            ..MetricSpec::default()
        }
    }

    /// `TestValidateHorizontalPodAutoscaler` success and failure rows
    /// (`validation_test.go`), by upstream message.
    #[test]
    fn validate_spec_rows() {
        check(&|_| {}, &[]);
        check(
            &|h| h.spec.min_replicas = Some(-1),
            &["spec.minReplicas: Invalid value: -1: must be greater than or equal to 0"],
        );
        check(
            &|h| h.spec.max_replicas = 0,
            &[
                "spec.maxReplicas: Required value",
                "spec.maxReplicas: Invalid value: 0: must be greater than or equal to `minReplicas`",
            ],
        );
        check(
            &|h| h.spec.min_replicas = Some(7),
            &["spec.maxReplicas: Invalid value: 5: must be greater than or equal to `minReplicas`"],
        );
        check(
            &|h| h.spec.scale_target_ref.kind = String::new(),
            &["spec.scaleTargetRef.kind: Required value"],
        );
        check(
            &|h| h.spec.scale_target_ref.kind = "..".to_owned(),
            &["spec.scaleTargetRef.kind: Invalid value: \"..\": may not be '..'"],
        );
        check(
            &|h| h.spec.scale_target_ref.name = "my/rc".to_owned(),
            &["spec.scaleTargetRef.name: Invalid value: \"my/rc\": may not contain '/'"],
        );
        check(
            &|h| h.spec.scale_target_ref.api_version = "v1".to_owned(),
            &[
                "spec.scaleTargetRef.apiVersion: Invalid value: \"v1\": apiVersion must specify API group",
            ],
        );
        check(
            &|h| {
                h.spec.scale_target_ref.api_version = "v1".to_owned();
                h.spec.scale_target_ref.kind = "ReplicationController".to_owned();
            },
            &[],
        );
        check(
            &|h| h.spec.scale_target_ref.api_version = "a/b/c".to_owned(),
            &[
                "spec.scaleTargetRef.apiVersion: Invalid value: \"a/b/c\": unexpected GroupVersion string: a/b/c",
            ],
        );
        // Scale to zero needs an Object or External metric.
        check(
            &|h| h.spec.min_replicas = Some(0),
            &[
                "spec.metrics: Forbidden: must specify at least one Object or External metric to support scaling to zero replicas",
            ],
        );
        check(
            &|h| {
                h.spec.min_replicas = Some(0);
                h.spec.metrics = vec![external(MetricTarget {
                    type_: "Value".to_owned(),
                    value: q("300m"),
                    ..MetricTarget::default()
                })];
            },
            &[],
        );
        // Metric sources.
        check(
            &|h| {
                h.spec.metrics[0]
                    .resource
                    .as_mut()
                    .unwrap()
                    .target
                    .average_utilization = Some(0)
            },
            &[
                "spec.metrics[0].resource.target.averageUtilization: Invalid value: 0: must be greater than 0",
            ],
        );
        check(
            &|h| {
                h.spec.metrics[0].resource.as_mut().unwrap().target = MetricTarget {
                    type_: "Utilization".to_owned(),
                    ..MetricTarget::default()
                };
            },
            &[
                "spec.metrics[0].resource.target.averageUtilization: Required value: must set either a target raw value or a target utilization",
            ],
        );
        check(
            &|h| {
                h.spec.metrics[0]
                    .resource
                    .as_mut()
                    .unwrap()
                    .target
                    .average_value = q("100m")
            },
            &[
                "spec.metrics[0].resource.target.averageValue: Forbidden: may not set both a target raw value and a target utilization",
            ],
        );
        check(
            &|h| h.spec.metrics[0].resource.as_mut().unwrap().name = String::new(),
            &["spec.metrics[0].resource.name: Required value: must specify a resource name"],
        );
        check(
            &|h| h.spec.metrics[0].type_ = "Bogus".to_owned(),
            &[
                "spec.metrics[0].type: Unsupported value: \"Bogus\": supported values: \"ContainerResource\", \"External\", \"Object\", \"Pods\", \"Resource\"",
                "spec.metrics[0].type: Unsupported value: \"Bogus\": supported values: \"ContainerResource\", \"External\", \"Object\", \"Pods\", \"Resource\"",
            ],
        );
        check(
            &|h| h.spec.metrics[0].type_ = "Pods".to_owned(),
            &[
                "spec.metrics[0].pods: Required value: must populate information for the given metric source",
            ],
        );
        check(
            &|h| {
                h.spec.metrics[0].pods = Some(Box::new(PodsMetricSource {
                    metric: MetricIdentifier {
                        name: "qps".to_owned(),
                        selector: None,
                    },
                    target: MetricTarget {
                        type_: "AverageValue".to_owned(),
                        average_value: q("1"),
                        ..MetricTarget::default()
                    },
                }));
            },
            &["spec.metrics[0].pods: Forbidden: must populate the given metric source only"],
        );
        check(
            &|h| {
                h.spec.metrics = vec![external(MetricTarget {
                    type_: "Value".to_owned(),
                    value: q("1"),
                    average_value: q("1"),
                    ..MetricTarget::default()
                })];
            },
            &[
                "spec.metrics[0].external.target.value: Forbidden: may not set both a target value for metric and a per-pod target",
            ],
        );
        check(
            &|h| {
                h.spec.metrics = vec![external(MetricTarget {
                    type_: "Value".to_owned(),
                    value: q("-1"),
                    ..MetricTarget::default()
                })];
            },
            &["spec.metrics[0].external.target.value: Invalid value: \"-1\": must be positive"],
        );
        check(
            &|h| {
                let mut m = external(MetricTarget {
                    type_: "Bogus".to_owned(),
                    value: q("1"),
                    ..MetricTarget::default()
                });
                m.external.as_mut().unwrap().metric.name = "a/b".to_owned();
                h.spec.metrics = vec![m];
            },
            &[
                "spec.metrics[0].external.metric.name: Invalid value: \"a/b\": may not contain '/'",
                "spec.metrics[0].external.target.type: Invalid value: \"Bogus\": must be either Utilization, Value, or AverageValue",
            ],
        );
        check(
            &|h| {
                h.spec.metrics = vec![MetricSpec {
                    type_: "Object".to_owned(),
                    object: Some(Box::new(ObjectMetricSource {
                        described_object: CrossVersionObjectReference {
                            kind: "Service".to_owned(),
                            name: "svc".to_owned(),
                            api_version: "v1".to_owned(),
                        },
                        target: MetricTarget {
                            type_: "Value".to_owned(),
                            ..MetricTarget::default()
                        },
                        metric: MetricIdentifier::default(),
                    })),
                    ..MetricSpec::default()
                }];
            },
            &[
                "spec.metrics[0].object.metric.name: Required value: must specify a metric name",
                "spec.metrics[0].object.target.averageValue: Required value: must set either a target value or averageValue",
            ],
        );
        check(
            &|h| {
                h.spec.metrics = vec![MetricSpec {
                    type_: "Resource".to_owned(),
                    resource: Some(Box::new(ResourceMetricSource {
                        name: "memory".to_owned(),
                        target: MetricTarget {
                            type_: "AverageValue".to_owned(),
                            average_value: q("100Mi"),
                            ..MetricTarget::default()
                        },
                    })),
                    ..MetricSpec::default()
                }];
            },
            &[],
        );
    }

    /// `TestValidateBehavior` rows.
    #[test]
    fn validate_behavior_rows() {
        let with = |rules: HPAScalingRules, want: &[&str]| {
            check(
                &|h| {
                    h.spec.behavior = Some(Box::new(HorizontalPodAutoscalerBehavior {
                        scale_up: Some(Box::new(rules.clone())),
                        scale_down: None,
                    }));
                },
                want,
            );
        };
        let policy = |t: &str, value, period_seconds| HPAScalingPolicy {
            type_: t.to_owned(),
            value,
            period_seconds,
        };
        let rules = |window, select: &str, policies| HPAScalingRules {
            stabilization_window_seconds: window,
            select_policy: Some(select.to_owned()),
            policies: Some(policies),
            tolerance: None,
        };
        with(rules(Some(3600), "Min", vec![policy("Pods", 1, 1800)]), &[]);
        with(
            rules(Some(-1), "Max", vec![policy("Pods", 1, 60)]),
            &[
                "spec.behavior.scaleUp.stabilizationWindowSeconds: Invalid value: -1: must be greater than or equal to zero",
            ],
        );
        with(
            rules(Some(3601), "Max", vec![policy("Pods", 1, 60)]),
            &[
                "spec.behavior.scaleUp.stabilizationWindowSeconds: Invalid value: 3601: must be less than or equal to 3600",
            ],
        );
        with(
            rules(None, "Bogus", vec![policy("Pods", 1, 60)]),
            &[
                "spec.behavior.scaleUp.selectPolicy: Unsupported value: \"Bogus\": supported values: \"Disabled\", \"Max\", \"Min\"",
            ],
        );
        with(
            rules(None, "Max", vec![policy("Bogus", 0, 0)]),
            &[
                "spec.behavior.scaleUp.policies[0].type: Unsupported value: \"Bogus\": supported values: \"Percent\", \"Pods\"",
                "spec.behavior.scaleUp.policies[0].value: Invalid value: 0: must be greater than zero",
                "spec.behavior.scaleUp.policies[0].periodSeconds: Invalid value: 0: must be greater than zero",
            ],
        );
        with(
            rules(None, "Max", vec![policy("Percent", 10, 1801)]),
            &[
                "spec.behavior.scaleUp.policies[0].periodSeconds: Invalid value: 1801: must be less than or equal to 1800",
            ],
        );
        let mut tolerant = rules(None, "Max", vec![policy("Pods", 1, 60)]);
        tolerant.tolerance = q("-0.1");
        with(
            tolerant,
            &[
                "spec.behavior.scaleUp.tolerance: Invalid value: \"-100m\": must be greater than or equal to 0",
            ],
        );
    }

    /// `TestValidateHorizontalPodAutoscalerUpdate`-style rows: an unchanged
    /// (legacy) invalid `apiVersion` is tolerated on update; status rules.
    #[test]
    fn validate_update_and_status() {
        let mut old = valid();
        old.spec.scale_target_ref.api_version = "v1".to_owned();
        let mut new = old.clone();
        new.spec.max_replicas = 9;
        assert_eq!(
            msgs(&validate_horizontal_pod_autoscaler_update(&new, &old)),
            Vec::<String>::new()
        );
        new.spec.scale_target_ref.kind = "StatefulSet".to_owned();
        assert_eq!(
            msgs(&validate_horizontal_pod_autoscaler_update(&new, &old)),
            [
                "spec.scaleTargetRef.apiVersion: Invalid value: \"v1\": apiVersion must specify API group"
            ]
        );
        let old = valid();
        let mut new = old.clone();
        new.status.current_replicas = -1;
        new.status.desired_replicas = -2;
        assert_eq!(
            msgs(&validate_horizontal_pod_autoscaler_status_update(
                &new, &old
            )),
            [
                "status.currentReplicas: Invalid value: -1: must be greater than or equal to 0",
                "status.desiredReplicas: Invalid value: -2: must be greater than or equal to 0",
            ]
        );
    }
}
