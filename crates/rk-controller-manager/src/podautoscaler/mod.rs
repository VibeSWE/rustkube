//! `horizontal-pod-autoscaler-controller`: a port of upstream
//! `pkg/controller/podautoscaler/horizontal.go` (Kubernetes v1.37.3) over
//! `autoscaling/v2`.
//!
//! One sync ([`Horizontal::reconcile_autoscaler`]) reads the target's
//! `/scale`, asks the [`ReplicaCalculator`] for a proposal per metric
//! (Resource, ContainerResource, Pods, Object, External; the largest valid
//! proposal wins, and invalid metrics only block a scale-**down**), then
//! normalises it — downscale stabilisation and the built-in scale-up limit
//! without `spec.behavior`, stabilisation windows, scaling policies and
//! `selectPolicy` with it — clamps to `minReplicas` / `maxReplicas`, writes
//! `/scale` and records `status` and the `AbleToScale` / `ScalingActive` /
//! `ScalingLimited` / `ScaledToZero` conditions.
//!
//! # State
//!
//! Like upstream the controller keeps, **per HPA** and only while it
//! exists, its recent recommendations and scale events (bounded by the
//! stabilisation window / longest policy period: an outdated slot is
//! reused) and its parsed pod selector (for `AmbiguousSelector`). Nothing
//! is kept per pod. Pods come from the shared pod informer through its
//! label index; the only API reads per sync are the target's `/scale` and
//! the metrics queries.
//!
//! # Time
//!
//! Every time comparison uses the manager's injected clock; each HPA is
//! re-synced every [`DEFAULT_SYNC_PERIOD`] (upstream's fixed-interval rate
//! limiter), immediately on a `metadata.generation` change.
//!
//! # Deviations
//!
//! * Upstream's `ConsistencyStore` (skip a sync until the informer shows
//!   the controller's own last status write) is not ported: a sync on a
//!   stale cache recomputes the same status and the write is elided or
//!   conflicts and is retried next period.
//! * The custom metrics API transport is not available (see
//!   [`metrics::RestMetricsClient`]); the Pods / Object calculations are
//!   ported and covered with a fake client.

pub mod metrics;
pub mod replica_calculator;

use core::future::Future;
use core::time::Duration;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use rk_api_autoscaling::Scale;
use rk_api_autoscaling::autoscaling_v2::{
    ContainerResourceMetricStatus, ExternalMetricStatus, HPAScalingRules, HorizontalPodAutoscaler,
    HorizontalPodAutoscalerBehavior, HorizontalPodAutoscalerCondition,
    HorizontalPodAutoscalerStatus, MetricIdentifier, MetricSpec, MetricStatus, MetricTarget,
    MetricValueStatus, ObjectMetricStatus, PodsMetricStatus, ResourceMetricStatus,
};
use rk_api_autoscaling::defaults::v2 as v2_defaults;
use rk_api_core::Pod;
use rk_api_meta::Time;
use rk_api_meta::wellknown::{Format, Quantity};
use rk_client_api::{
    GetOptions, GroupVersionResource, NamespaceScope, ObjectRef, PatchBody, PatchOptions, RkClient,
    Subresource, UpdateOptions,
};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, Lister, ObjectKey, SharedIndexInformer};
use rk_meta_soa::LabelSelector as Selector;

use self::metrics::{MetricsClient, Nanos, go_label_selector, label_selector_as_selector};
use self::replica_calculator::{DEFAULT_TOLERANCE, ReplicaCalculator, Tolerances};
use crate::patch::status_diff_patch_bytes;
use crate::registry::ResourceRegistry;
use crate::resource::Kube;
use crate::util::{ControllerContext, client_err, is_conflict, object_ref};

/// The served HPA type.
pub type HpaObj = Kube<HorizontalPodAutoscaler>;

/// Event source component (upstream `horizontal-pod-autoscaler`).
pub const COMPONENT: &str = "horizontal-pod-autoscaler";
/// `--horizontal-pod-autoscaler-sync-period` default.
pub const DEFAULT_SYNC_PERIOD: Duration = Duration::from_secs(15);
/// `--horizontal-pod-autoscaler-downscale-stabilization` default.
pub const DEFAULT_DOWNSCALE_STABILIZATION: Duration = Duration::from_secs(5 * 60);

const SCALE_UP_LIMIT_FACTOR: f64 = 2.0;
const SCALE_UP_LIMIT_MINIMUM: f64 = 4.0;

const ABLE_TO_SCALE: &str = "AbleToScale";
const SCALING_ACTIVE: &str = "ScalingActive";
const SCALING_LIMITED: &str = "ScalingLimited";
const SCALED_TO_ZERO: &str = "ScaledToZero";

/// One event the sync wants recorded on the HPA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HpaEvent {
    /// `Warning` (else `Normal`).
    pub warning: bool,
    /// Reason.
    pub reason: &'static str,
    /// Message.
    pub message: String,
}

fn warn(events: &mut Vec<HpaEvent>, reason: &'static str, message: impl Into<String>) {
    events.push(HpaEvent {
        warning: true,
        reason,
        message: message.into(),
    });
}

/// How many times one sync recomputes from a fresh `Scale` after the
/// target's `spec.replicas` changed under a conflicting `/scale` write.
pub const MAX_SCALE_RECOMPUTES: u8 = 3;

/// Recompute request of one [`Horizontal::reconcile_autoscaler`] pass.
#[derive(Clone, Copy, Debug)]
struct Recompute {
    /// A recompute may still be requested.
    allowed: bool,
    /// The pass aborted (nothing written): recompute from the fresh `Scale`.
    requested: bool,
}

/// How the `/scale` write of a rescale ended.
#[derive(Debug)]
enum Rescale {
    /// Written.
    Written,
    /// Failed (non-conflict, or conflicts exhausted the retries).
    Failed(ControllerError),
    /// A conflict revealed that the target's `spec.replicas` changed.
    InputsChanged,
}

/// What a sync needs from the API: the REST mapping of the scale target,
/// its `/scale` and the HPA status write.
pub trait ScaleControl: Send + Sync {
    /// `RESTMapper.RESTMappings(GroupKind)`: every served resource of the
    /// kind, preferred version first.
    fn mappings(&self, group: &str, kind: &str) -> Vec<GroupVersionResource>;

    /// `GET <resource>/<name>/scale`.
    fn get_scale(
        &self,
        namespace: &str,
        resource: &GroupVersionResource,
        name: &str,
    ) -> impl Future<Output = Result<Scale, ControllerError>> + Send;

    /// `PUT <resource>/<name>/scale`.
    fn update_scale(
        &self,
        namespace: &str,
        resource: &GroupVersionResource,
        scale: &Scale,
    ) -> impl Future<Output = Result<Scale, ControllerError>> + Send;

    /// `PUT horizontalpodautoscalers/<name>/status`.
    fn update_status(
        &self,
        hpa: &HorizontalPodAutoscaler,
    ) -> impl Future<Output = Result<(), ControllerError>> + Send;

    /// `PATCH horizontalpodautoscalers/<name>/status` with only the diff from
    /// `old` (defaults to [`Self::update_status`] for in-memory test fakes).
    fn update_status_diff(
        &self,
        _old: &HorizontalPodAutoscalerStatus,
        hpa: &HorizontalPodAutoscaler,
    ) -> impl Future<Output = Result<(), ControllerError>> + Send {
        self.update_status(hpa)
    }
}

#[derive(Clone, Copy, Debug)]
struct Recommendation {
    recommendation: i32,
    timestamp: Nanos,
}

#[derive(Clone, Copy, Debug)]
struct ScaleEvent {
    /// Absolute value.
    replica_change: i32,
    timestamp: Nanos,
    outdated: bool,
}

#[derive(Default)]
struct State {
    recommendations: BTreeMap<String, Vec<Recommendation>>,
    scale_up_events: BTreeMap<String, Vec<ScaleEvent>>,
    scale_down_events: BTreeMap<String, Vec<ScaleEvent>>,
    /// `hpaSelectorTracker`: `(namespace, name)` -> the target's pod
    /// selector (`None` = `labels.Nothing()` until the first sync).
    selectors: BTreeMap<(String, String), Option<Selector>>,
}

/// `NormalizationArg`.
struct NormalizationArg<'a> {
    key: &'a str,
    scale_up: &'a HPAScalingRules,
    scale_down: &'a HPAScalingRules,
    min_replicas: i32,
    max_replicas: i32,
    current_replicas: i32,
    desired_replicas: i32,
}

fn secs(n: i32) -> Nanos {
    Nanos::from(n) * 1_000_000_000
}

fn dur(d: Duration) -> Nanos {
    Nanos::try_from(d.as_nanos()).unwrap_or(Nanos::MAX)
}

fn to_time(now: Nanos) -> Time {
    Time::from_unix_seconds(i64::try_from(now.div_euclid(1_000_000_000)).unwrap_or(0))
}

/// `setCondition`.
fn set_condition(
    hpa: &mut HorizontalPodAutoscaler,
    type_: &str,
    status: bool,
    reason: &str,
    message: impl Into<String>,
    now: Nanos,
) {
    let status = if status { "True" } else { "False" };
    let list = &mut hpa.status.conditions;
    let idx = match list.iter().position(|c| c.type_ == type_) {
        Some(i) => i,
        None => {
            list.push(HorizontalPodAutoscalerCondition {
                type_: type_.to_owned(),
                ..HorizontalPodAutoscalerCondition::default()
            });
            list.len() - 1
        }
    };
    let Some(cond) = list.get_mut(idx) else {
        return;
    };
    if cond.status != status {
        cond.last_transition_time = to_time(now);
    }
    status.clone_into(&mut cond.status);
    reason.clone_into(&mut cond.reason);
    cond.message = message.into();
}

fn has_object_or_external_metrics(hpa: &HorizontalPodAutoscaler) -> bool {
    hpa.spec
        .metrics
        .iter()
        .any(|m| m.type_ == "Object" || m.type_ == "External")
}

fn scaled_to_zero_condition(hpa: &HorizontalPodAutoscaler) -> bool {
    hpa.status
        .conditions
        .iter()
        .find(|c| c.type_ == SCALED_TO_ZERO)
        .is_some_and(|c| c.status == "True")
}

/// `calculateScaleUpLimit`.
#[allow(clippy::cast_possible_truncation)]
fn calculate_scale_up_limit(current_replicas: i32) -> i32 {
    (SCALE_UP_LIMIT_FACTOR * f64::from(current_replicas)).max(SCALE_UP_LIMIT_MINIMUM) as i32
}

/// `convertDesiredReplicasWithRules`: `(replicas, reason, message)`.
fn convert_desired_replicas_with_rules(
    current_replicas: i32,
    desired_replicas: i32,
    hpa_min_replicas: i32,
    hpa_max_replicas: i32,
) -> (i32, &'static str, &'static str) {
    let scale_up_limit = calculate_scale_up_limit(current_replicas);
    let (maximum, reason, message) = if hpa_max_replicas > scale_up_limit {
        (
            scale_up_limit,
            "ScaleUpLimit",
            "the desired replica count is increasing faster than the maximum scale rate",
        )
    } else {
        (
            hpa_max_replicas,
            "TooManyReplicas",
            "the desired replica count is more than the maximum replica count",
        )
    };
    if desired_replicas < hpa_min_replicas {
        return (
            hpa_min_replicas,
            "TooFewReplicas",
            "the desired replica count is less than the minimum replica count",
        );
    } else if desired_replicas > maximum {
        return (maximum, reason, message);
    }
    (
        desired_replicas,
        "DesiredWithinRange",
        "the desired count is within the acceptable range",
    )
}

/// `getReplicasChangePerPeriod`.
fn replicas_change_per_period(period_seconds: i32, events: &[ScaleEvent], now: Nanos) -> i32 {
    let cutoff = now - secs(period_seconds);
    events
        .iter()
        .filter(|e| e.timestamp > cutoff)
        .fold(0i32, |acc, e| acc.saturating_add(e.replica_change))
}

/// `markScaleEventsOutdated`.
fn mark_scale_events_outdated(events: &mut [ScaleEvent], longest_policy_period: i32, now: Nanos) {
    let cutoff = now - secs(longest_policy_period);
    for e in events {
        if e.timestamp < cutoff {
            e.outdated = true;
        }
    }
}

/// `getLongestPolicyPeriod`.
fn longest_policy_period(rules: &HPAScalingRules) -> i32 {
    rules
        .policies
        .iter()
        .map(|p| p.period_seconds)
        .max()
        .unwrap_or(0)
        .max(0)
}

fn select_policy(rules: &HPAScalingRules) -> &str {
    rules.select_policy.as_deref().unwrap_or("Max")
}

/// `calculateScaleUpLimitWithScalingRules`.
#[allow(clippy::cast_possible_truncation)]
fn scale_up_limit_with_rules(
    current_replicas: i32,
    up: &[ScaleEvent],
    down: &[ScaleEvent],
    rules: &HPAScalingRules,
    now: Nanos,
) -> i32 {
    let min_change = match select_policy(rules) {
        "Disabled" => return current_replicas,
        "Min" => true,
        _ => false,
    };
    // For scaling up, the lowest change (`Min`) is the minimum value.
    let mut result = if min_change { i32::MAX } else { i32::MIN };
    for policy in &rules.policies {
        let added = replicas_change_per_period(policy.period_seconds, up, now);
        let deleted = replicas_change_per_period(policy.period_seconds, down, now);
        let period_start = current_replicas - added + deleted;
        let proposed = match policy.type_.as_str() {
            "Pods" => period_start.saturating_add(policy.value),
            "Percent" => {
                // The proposal is rounded up.
                (f64::from(period_start) * (1.0 + f64::from(policy.value) / 100.0)).ceil() as i32
            }
            _ => 0,
        };
        result = if min_change {
            result.min(proposed)
        } else {
            result.max(proposed)
        };
    }
    result
}

/// `calculateScaleDownLimitWithBehaviors`.
#[allow(clippy::cast_possible_truncation)]
fn scale_down_limit_with_rules(
    current_replicas: i32,
    up: &[ScaleEvent],
    down: &[ScaleEvent],
    rules: &HPAScalingRules,
    now: Nanos,
) -> i32 {
    let min_change = match select_policy(rules) {
        "Disabled" => return current_replicas,
        "Min" => true,
        _ => false,
    };
    // For scaling down, the lowest change (`Min`) is the maximum value.
    let mut result = if min_change { i32::MIN } else { i32::MAX };
    for policy in &rules.policies {
        let added = replicas_change_per_period(policy.period_seconds, up, now);
        let deleted = replicas_change_per_period(policy.period_seconds, down, now);
        let period_start = current_replicas - added + deleted;
        let proposed = match policy.type_.as_str() {
            "Pods" => period_start.saturating_sub(policy.value),
            // The proposal is rounded down (Go truncation).
            "Percent" => (f64::from(period_start) * (1.0 - f64::from(policy.value) / 100.0)) as i32,
            _ => 0,
        };
        result = if min_change {
            result.max(proposed)
        } else {
            result.min(proposed)
        };
    }
    result
}

/// `buildQuantity`.
fn build_quantity(resource: &str, raw: i64) -> Quantity {
    let format = if resource == "memory" {
        Format::BinarySI
    } else {
        Format::DecimalSI
    };
    Quantity::new_milli(raw, format)
}

fn milli(q: &Quantity) -> i64 {
    q.as_milli_i64().unwrap_or(i64::MAX)
}

fn decimal(v: i64) -> Option<Quantity> {
    Some(Quantity::new_milli(v, Format::DecimalSI))
}

/// `resource.Quantity.AsApproximateFloat64`.
#[allow(clippy::cast_precision_loss)]
fn approximate_f64(q: &Quantity) -> f64 {
    q.as_nanos_i128().map_or(0.0, |n| n as f64 / 1e9)
}

/// The controller's algorithm and per-HPA memory, independent of informers
/// and transports.
pub struct Horizontal<M> {
    calc: ReplicaCalculator<M>,
    tolerance: f64,
    downscale_stabilisation_window: Duration,
    state: Mutex<State>,
}

impl<M: MetricsClient> Horizontal<M> {
    /// A controller core with upstream's default tolerance and downscale
    /// stabilisation window.
    pub fn new(calc: ReplicaCalculator<M>) -> Self {
        Self {
            calc,
            tolerance: DEFAULT_TOLERANCE,
            downscale_stabilisation_window: DEFAULT_DOWNSCALE_STABILIZATION,
            state: Mutex::new(State::default()),
        }
    }

    /// Overrides `--horizontal-pod-autoscaler-downscale-stabilization`.
    #[must_use]
    pub fn with_downscale_stabilisation_window(mut self, window: Duration) -> Self {
        self.downscale_stabilisation_window = window;
        self
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `enqueueHPA`'s `selectorTracker.PutIfAbsent(key, labels.Nothing())`.
    pub fn track(&self, namespace: &str, name: &str) {
        self.state()
            .selectors
            .entry((namespace.to_owned(), name.to_owned()))
            .or_insert(None);
    }

    /// `deleteHPA` + the not-found branch of `reconcileKey`: drops every
    /// piece of state kept for the HPA.
    pub fn forget(&self, namespace: &str, name: &str) {
        let key = format!("{namespace}/{name}");
        let mut st = self.state();
        st.selectors
            .remove(&(namespace.to_owned(), name.to_owned()));
        st.recommendations.remove(&key);
        st.scale_up_events.remove(&key);
        st.scale_down_events.remove(&key);
    }

    /// Number of HPAs with state (tests / leak checks).
    #[must_use]
    pub fn tracked(&self) -> usize {
        let st = self.state();
        st.selectors
            .len()
            .max(st.recommendations.len())
            .max(st.scale_up_events.len())
            .max(st.scale_down_events.len())
    }

    /// `tolerancesForHpa` (`HPAConfigurableTolerance` is GA).
    fn tolerances(&self, hpa: &HorizontalPodAutoscaler) -> Tolerances {
        let mut t = Tolerances {
            scale_down: self.tolerance,
            scale_up: self.tolerance,
        };
        if let Some(b) = hpa.spec.behavior.as_deref() {
            if let Some(q) = b.scale_down.as_deref().and_then(|r| r.tolerance.as_ref()) {
                t.scale_down = approximate_f64(q);
            }
            if let Some(q) = b.scale_up.as_deref().and_then(|r| r.tolerance.as_ref()) {
                t.scale_up = approximate_f64(q);
            }
        }
        t
    }

    /// `getUnableComputeReplicaCountCondition`.
    fn unable_condition(
        events: &mut Vec<HpaEvent>,
        reason: &'static str,
        err: &str,
    ) -> (&'static str, String) {
        warn(events, reason, err);
        (
            reason,
            format!("the HPA was unable to compute the replica count: {err}"),
        )
    }

    /// `validateAndParseSelector`.
    fn validate_and_parse_selector(
        &self,
        hpa: &mut HorizontalPodAutoscaler,
        selector: &str,
        now: Nanos,
        events: &mut Vec<HpaEvent>,
    ) -> Result<Selector, String> {
        if selector.is_empty() {
            let msg = "selector is required";
            warn(events, "SelectorRequired", msg);
            set_condition(
                hpa,
                SCALING_ACTIVE,
                false,
                "InvalidSelector",
                "the HPA target's scale is missing a selector",
                now,
            );
            return Err(msg.to_owned());
        }
        let parsed = match Selector::parse(selector) {
            Ok(s) => s,
            Err(e) => {
                let msg = format!(
                    "couldn't convert selector into a corresponding internal selector object: {}",
                    e.0
                );
                warn(events, "InvalidSelector", msg.clone());
                set_condition(
                    hpa,
                    SCALING_ACTIVE,
                    false,
                    "InvalidSelector",
                    msg.clone(),
                    now,
                );
                return Err(msg);
            }
        };
        let (ns, name) = (&hpa.metadata.namespace, &hpa.metadata.name);
        {
            let mut st = self.state();
            match st.selectors.get_mut(&(ns.clone(), name.clone())) {
                Some(slot) => *slot = Some(parsed.clone()),
                None => {
                    return Err(format!("HPA {ns}/{name} was deleted during reconciliation"));
                }
            }
        }
        let pods = (self.calc.pods)(ns, &parsed);
        // `HPAsMatchingPods(namespace, pods, 2)`.
        let selecting: Vec<String> = {
            let st = self.state();
            st.selectors
                .range((ns.clone(), String::new())..)
                .take_while(|((n, _), _)| n == ns)
                .filter(|(_, sel)| {
                    sel.as_ref().is_some_and(|sel| {
                        pods.iter().any(|p| {
                            sel.matches_with(|k| {
                                p.0.metadata
                                    .labels
                                    .as_ref()
                                    .and_then(|l| l.get(k))
                                    .map(String::as_str)
                            })
                        })
                    })
                })
                .take(2)
                .map(|((n, name), _)| format!("{{{name} {n}}}"))
                .collect()
        };
        if selecting.len() > 1 {
            let msg = format!(
                "pods by selector {selector} are controlled by more than one HPA (e.g. [{}])",
                selecting.join(" ")
            );
            warn(events, "AmbiguousSelector", msg.clone());
            set_condition(
                hpa,
                SCALING_ACTIVE,
                false,
                "AmbiguousSelector",
                msg.clone(),
                now,
            );
            return Err(msg);
        }
        Ok(parsed)
    }

    /// `computeStatusForResourceMetricGeneric`: `(replicas, status, name)`.
    #[allow(clippy::too_many_arguments)]
    async fn resource_metric_generic(
        &self,
        current_replicas: i32,
        target: &MetricTarget,
        resource: &str,
        hpa: &HorizontalPodAutoscaler,
        container: &str,
        selector: &Selector,
        container_source: bool,
        now: Nanos,
    ) -> Result<(i32, MetricValueStatus, String), String> {
        let namespace = hpa.metadata.namespace.as_str();
        let tolerances = self.tolerances(hpa);
        if let Some(average) = target.average_value.as_ref() {
            let (replicas, raw) = self
                .calc
                .get_raw_resource_replicas(
                    current_replicas,
                    milli(average),
                    resource,
                    tolerances,
                    namespace,
                    selector,
                    container,
                    now,
                )
                .await
                .map_err(|e| format!("failed to get {resource} usage: {e}"))?;
            let status = MetricValueStatus {
                average_value: Some(build_quantity(resource, raw)),
                ..MetricValueStatus::default()
            };
            return Ok((replicas, status, format!("{resource} resource")));
        }
        let Some(target_utilization) = target.average_utilization else {
            return Err("invalid resource metric source: neither an average utilization target nor an average value (usage) target was set".to_owned());
        };
        let (replicas, percentage, raw) = self
            .calc
            .get_resource_replicas(
                current_replicas,
                target_utilization,
                resource,
                tolerances,
                namespace,
                selector,
                container,
                now,
            )
            .await
            .map_err(|e| format!("failed to get {resource} utilization: {e}"))?;
        let name = if container_source {
            format!("{resource} container resource utilization (percentage of request)")
        } else {
            format!("{resource} resource utilization (percentage of request)")
        };
        let status = MetricValueStatus {
            average_utilization: Some(percentage),
            average_value: Some(build_quantity(resource, raw)),
            ..MetricValueStatus::default()
        };
        Ok((replicas, status, name))
    }

    /// `computeReplicasForMetric`: `Ok((replicas, metric name))`, or
    /// `Err((condition reason, condition message, error))`.
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    async fn compute_replicas_for_metric(
        &self,
        hpa: &HorizontalPodAutoscaler,
        spec: &MetricSpec,
        spec_replicas: i32,
        status_replicas: i32,
        selector: &Selector,
        status: &mut MetricStatus,
        now: Nanos,
        events: &mut Vec<HpaEvent>,
    ) -> Result<(i32, String), (&'static str, String, String)> {
        let ns = hpa.metadata.namespace.as_str();
        let tolerances = self.tolerances(hpa);
        let fail =
            |events: &mut Vec<HpaEvent>, reason: &'static str, cause: String, err: String| {
                let (reason, message) = Self::unable_condition(events, reason, &cause);
                (reason, message, err)
            };
        match (spec.type_.as_str(), spec) {
            (
                "Object",
                MetricSpec {
                    object: Some(o), ..
                },
            ) => {
                const REASON: &str = "FailedGetObjectMetric";
                let metric_selector = label_selector_as_selector(o.metric.selector.as_deref())
                    .map_err(|e| {
                        let err = format!("failed to get object metric value: {e}");
                        fail(events, REASON, e, err)
                    })?;
                let mut st = ObjectMetricStatus {
                    described_object: o.described_object.clone(),
                    metric: MetricIdentifier {
                        name: o.metric.name.clone(),
                        selector: o.metric.selector.clone(),
                    },
                    current: MetricValueStatus::default(),
                };
                let (replicas, name) = match (o.target.type_.as_str(), &o.target) {
                    (
                        "Value",
                        MetricTarget {
                            value: Some(value), ..
                        },
                    ) => {
                        let (replicas, usage) = self
                            .calc
                            .get_object_metric_replicas(
                                spec_replicas,
                                milli(value),
                                &o.metric.name,
                                tolerances,
                                ns,
                                &o.described_object,
                                selector,
                                &metric_selector,
                            )
                            .await
                            .map_err(|e| {
                                let err = format!("failed to get object metric value: {e}");
                                fail(events, REASON, e, err)
                            })?;
                        st.current.value = decimal(usage);
                        (
                            replicas,
                            format!("{} metric {}", o.described_object.kind, o.metric.name),
                        )
                    }
                    (
                        "AverageValue",
                        MetricTarget {
                            average_value: Some(average),
                            ..
                        },
                    ) => {
                        let (replicas, usage) = self
                            .calc
                            .get_object_per_pod_metric_replicas(
                                status_replicas,
                                milli(average),
                                &o.metric.name,
                                tolerances,
                                ns,
                                &o.described_object,
                                &metric_selector,
                            )
                            .await
                            .map_err(|e| {
                                let err = format!(
                                    "failed to get object metric value: failed to get {} object metric: {e}",
                                    o.metric.name
                                );
                                fail(events, REASON, e, err)
                            })?;
                        st.current.average_value = decimal(usage);
                        (
                            replicas,
                            format!(
                                "external metric {}({})",
                                o.metric.name,
                                go_label_selector(o.metric.selector.as_deref())
                            ),
                        )
                    }
                    _ => {
                        let e = "invalid object metric source: neither a value target nor an average value target was set".to_owned();
                        let err = format!("failed to get object metric value: {e}");
                        return Err(fail(events, REASON, e, err));
                    }
                };
                *status = MetricStatus {
                    type_: "Object".to_owned(),
                    object: Some(Box::new(st)),
                    ..MetricStatus::default()
                };
                Ok((replicas, name))
            }
            ("Pods", MetricSpec { pods: Some(p), .. }) => {
                const REASON: &str = "FailedGetPodsMetric";
                let metric_selector = label_selector_as_selector(p.metric.selector.as_deref())
                    .map_err(|e| {
                        let err = format!("failed to get pods metric value: {e}");
                        fail(events, REASON, e, err)
                    })?;
                let target = p.target.average_value.as_ref().map_or(0, milli);
                let (replicas, usage) = self
                    .calc
                    .get_metric_replicas(
                        spec_replicas,
                        target,
                        &p.metric.name,
                        tolerances,
                        ns,
                        selector,
                        &metric_selector,
                        now,
                    )
                    .await
                    .map_err(|e| {
                        let err = format!("failed to get pods metric value: {e}");
                        fail(events, REASON, e, err)
                    })?;
                *status = MetricStatus {
                    type_: "Pods".to_owned(),
                    pods: Some(Box::new(PodsMetricStatus {
                        metric: MetricIdentifier {
                            name: p.metric.name.clone(),
                            selector: p.metric.selector.clone(),
                        },
                        current: MetricValueStatus {
                            average_value: decimal(usage),
                            ..MetricValueStatus::default()
                        },
                    })),
                    ..MetricStatus::default()
                };
                Ok((replicas, format!("pods metric {}", p.metric.name)))
            }
            (
                "Resource",
                MetricSpec {
                    resource: Some(r), ..
                },
            ) => {
                let (replicas, current, name) = self
                    .resource_metric_generic(
                        spec_replicas,
                        &r.target,
                        &r.name,
                        hpa,
                        "",
                        selector,
                        false,
                        now,
                    )
                    .await
                    .map_err(|e| {
                        let err = format!("failed to get {} resource metric value: {e}", r.name);
                        fail(events, "FailedGetResourceMetric", e, err)
                    })?;
                *status = MetricStatus {
                    type_: "Resource".to_owned(),
                    resource: Some(Box::new(ResourceMetricStatus {
                        name: r.name.clone(),
                        current,
                    })),
                    ..MetricStatus::default()
                };
                Ok((replicas, name))
            }
            (
                "ContainerResource",
                MetricSpec {
                    container_resource: Some(r),
                    ..
                },
            ) => {
                let (replicas, current, name) = self
                    .resource_metric_generic(
                        spec_replicas,
                        &r.target,
                        &r.name,
                        hpa,
                        &r.container,
                        selector,
                        true,
                        now,
                    )
                    .await
                    .map_err(|e| {
                        let err =
                            format!("failed to get {} container metric value: {e}", r.container);
                        fail(events, "FailedGetContainerResourceMetric", e, err)
                    })?;
                *status = MetricStatus {
                    type_: "ContainerResource".to_owned(),
                    container_resource: Some(Box::new(ContainerResourceMetricStatus {
                        name: r.name.clone(),
                        container: r.container.clone(),
                        current,
                    })),
                    ..MetricStatus::default()
                };
                Ok((replicas, name))
            }
            (
                "External",
                MetricSpec {
                    external: Some(x), ..
                },
            ) => {
                const REASON: &str = "FailedGetExternalMetric";
                let metric = &x.metric;
                let mut current = MetricValueStatus::default();
                let replicas = if let Some(average) = x.target.average_value.as_ref() {
                    let (replicas, usage) = self
                        .calc
                        .get_external_per_pod_metric_replicas(
                            status_replicas,
                            milli(average),
                            &metric.name,
                            tolerances,
                            ns,
                            metric.selector.as_deref(),
                        )
                        .await
                        .map_err(|e| {
                            let err = format!(
                                "failed to get {0} external metric value: failed to get {0} external metric: {e}",
                                metric.name
                            );
                            fail(events, REASON, e, err)
                        })?;
                    current.average_value = decimal(usage);
                    replicas
                } else if let Some(value) = x.target.value.as_ref() {
                    let (replicas, usage) = self
                        .calc
                        .get_external_metric_replicas(
                            spec_replicas,
                            milli(value),
                            &metric.name,
                            tolerances,
                            ns,
                            metric.selector.as_deref(),
                            selector,
                        )
                        .await
                        .map_err(|e| {
                            let err = format!(
                                "failed to get {0} external metric value: failed to get external metric {0}: {e}",
                                metric.name
                            );
                            fail(events, REASON, e, err)
                        })?;
                    current.value = decimal(usage);
                    replicas
                } else {
                    let e = "invalid external metric source: neither a value target nor an average value target was set".to_owned();
                    let err = format!("failed to get {} external metric value: {e}", metric.name);
                    return Err(fail(events, REASON, e, err));
                };
                *status = MetricStatus {
                    type_: "External".to_owned(),
                    external: Some(Box::new(ExternalMetricStatus {
                        metric: MetricIdentifier {
                            name: metric.name.clone(),
                            selector: metric.selector.clone(),
                        },
                        current,
                    })),
                    ..MetricStatus::default()
                };
                Ok((
                    replicas,
                    format!(
                        "external metric {}({})",
                        metric.name,
                        go_label_selector(metric.selector.as_deref())
                    ),
                ))
            }
            (other, _) => {
                let e = format!("unknown metric source type {other:?}");
                Err(fail(events, "InvalidMetricSourceType", e.clone(), e))
            }
        }
    }

    /// `computeReplicasForMetrics`: `(replicas, metric, statuses, error)`;
    /// `replicas == -1` means "unable to compute".
    async fn compute_replicas_for_metrics(
        &self,
        hpa: &mut HorizontalPodAutoscaler,
        scale: &Scale,
        now: Nanos,
        events: &mut Vec<HpaEvent>,
    ) -> (i32, String, Vec<MetricStatus>, Option<String>) {
        let selector =
            match self.validate_and_parse_selector(hpa, &scale.status.selector, now, events) {
                Ok(s) => s,
                Err(e) => return (-1, String::new(), Vec::new(), Some(e)),
            };
        let (spec_replicas, status_replicas) = (scale.spec.replicas, scale.status.replicas);
        let specs = hpa.spec.metrics.clone();
        let mut statuses = vec![MetricStatus::default(); specs.len()];
        let mut invalid = 0usize;
        let mut first_invalid: Option<(&'static str, String, String)> = None;
        let (mut replicas, mut metric) = (0i32, String::new());
        for (spec, status) in specs.iter().zip(statuses.iter_mut()) {
            match self
                .compute_replicas_for_metric(
                    hpa,
                    spec,
                    spec_replicas,
                    status_replicas,
                    &selector,
                    status,
                    now,
                    events,
                )
                .await
            {
                Err(e) => {
                    if invalid == 0 {
                        first_invalid = Some(e);
                    }
                    invalid += 1;
                }
                Ok((proposal, name)) => {
                    if replicas == 0 || proposal > replicas {
                        replicas = proposal;
                        metric = name;
                    }
                }
            }
        }
        let invalid_err = first_invalid.as_ref().map(|(_, _, e)| {
            format!(
                "invalid metrics ({invalid} invalid out of {} ), first error is: {e}",
                specs.len()
            )
            .replace(" )", ")")
        });
        // Every metric invalid, or some invalid and the valid ones would
        // scale down: report the first failure and do not scale.
        if invalid >= specs.len() || (invalid > 0 && replicas < spec_replicas) {
            if let Some((reason, message, _)) = first_invalid {
                set_condition(hpa, SCALING_ACTIVE, false, reason, message, now);
            }
            return (-1, String::new(), statuses, invalid_err);
        }
        set_condition(
            hpa,
            SCALING_ACTIVE,
            true,
            "ValidMetricFound",
            format!("the HPA was able to successfully calculate a replica count from {metric}"),
            now,
        );
        (replicas, metric, statuses, invalid_err)
    }

    /// `stabilizeRecommendation`.
    fn stabilize_recommendation(&self, key: &str, prenormalized: i32, now: Nanos) -> i32 {
        let cutoff = now - dur(self.downscale_stabilisation_window);
        let mut st = self.state();
        let recs = st.recommendations.entry(key.to_owned()).or_default();
        let mut max_recommendation = prenormalized;
        let mut old_sample = None;
        for (i, rec) in recs.iter().enumerate() {
            if rec.timestamp < cutoff {
                old_sample = Some(i);
            } else if rec.recommendation > max_recommendation {
                max_recommendation = rec.recommendation;
            }
        }
        let new = Recommendation {
            recommendation: prenormalized,
            timestamp: now,
        };
        match old_sample.and_then(|i| recs.get_mut(i)) {
            Some(slot) => *slot = new,
            None => recs.push(new),
        }
        max_recommendation
    }

    /// `normalizeDesiredReplicas`.
    fn normalize_desired_replicas(
        &self,
        hpa: &mut HorizontalPodAutoscaler,
        key: &str,
        current_replicas: i32,
        prenormalized: i32,
        min_replicas: i32,
        now: Nanos,
    ) -> i32 {
        let stabilized = self.stabilize_recommendation(key, prenormalized, now);
        if stabilized == prenormalized {
            set_condition(
                hpa,
                ABLE_TO_SCALE,
                true,
                "ReadyForNewScale",
                "recommended size matches current size",
                now,
            );
        } else {
            set_condition(
                hpa,
                ABLE_TO_SCALE,
                true,
                "ScaleDownStabilized",
                "recent recommendations were higher than current one, applying the highest recent recommendation",
                now,
            );
        }
        let (desired, reason, message) = convert_desired_replicas_with_rules(
            current_replicas,
            stabilized,
            min_replicas,
            hpa.spec.max_replicas,
        );
        set_condition(
            hpa,
            SCALING_LIMITED,
            desired != stabilized,
            reason,
            message,
            now,
        );
        desired
    }

    /// `stabilizeRecommendationWithBehaviors`.
    fn stabilize_recommendation_with_behaviors(
        &self,
        args: &NormalizationArg<'_>,
        now: Nanos,
    ) -> (i32, &'static str, &'static str) {
        let up_cutoff = now - secs(args.scale_up.stabilization_window_seconds.unwrap_or(0));
        let down_window = args
            .scale_down
            .stabilization_window_seconds
            .map_or_else(|| dur(self.downscale_stabilisation_window), secs);
        let down_cutoff = now - down_window;
        let mut up_recommendation = args.desired_replicas;
        let mut down_recommendation = args.desired_replicas;
        let mut st = self.state();
        let recs = st.recommendations.entry(args.key.to_owned()).or_default();
        let mut old_sample = None;
        for (i, rec) in recs.iter().enumerate() {
            if rec.timestamp > up_cutoff {
                up_recommendation = up_recommendation.min(rec.recommendation);
            }
            if rec.timestamp > down_cutoff {
                down_recommendation = down_recommendation.max(rec.recommendation);
            }
            if rec.timestamp < up_cutoff && rec.timestamp < down_cutoff {
                old_sample = Some(i);
            }
        }
        // Bring the recommendation within the stabilised range.
        let mut recommendation = args.current_replicas;
        if recommendation < up_recommendation {
            recommendation = up_recommendation;
        }
        if recommendation > down_recommendation {
            recommendation = down_recommendation;
        }
        let new = Recommendation {
            recommendation: args.desired_replicas,
            timestamp: now,
        };
        match old_sample.and_then(|i| recs.get_mut(i)) {
            Some(slot) => *slot = new,
            None => recs.push(new),
        }
        if args.desired_replicas >= args.current_replicas {
            (
                recommendation,
                "ScaleUpStabilized",
                "recent recommendations were lower than current one, applying the lowest recent recommendation",
            )
        } else {
            (
                recommendation,
                "ScaleDownStabilized",
                "recent recommendations were higher than current one, applying the highest recent recommendation",
            )
        }
    }

    /// `convertDesiredReplicasWithBehaviorRate`.
    fn convert_desired_replicas_with_behavior_rate(
        &self,
        args: &NormalizationArg<'_>,
        now: Nanos,
    ) -> (i32, &'static str, &'static str) {
        let st = self.state();
        let up = st
            .scale_up_events
            .get(args.key)
            .map_or(&[][..], Vec::as_slice);
        let down = st
            .scale_down_events
            .get(args.key)
            .map_or(&[][..], Vec::as_slice);
        if args.desired_replicas > args.current_replicas {
            let limit =
                scale_up_limit_with_rules(args.current_replicas, up, down, args.scale_up, now)
                    .max(args.current_replicas);
            let (maximum, reason, message) = if args.max_replicas > limit {
                (
                    limit,
                    "ScaleUpLimit",
                    "the desired replica count is increasing faster than the maximum scale rate",
                )
            } else {
                (
                    args.max_replicas,
                    "TooManyReplicas",
                    "the desired replica count is more than the maximum replica count",
                )
            };
            if args.desired_replicas > maximum {
                return (maximum, reason, message);
            }
        } else if args.desired_replicas < args.current_replicas {
            let limit =
                scale_down_limit_with_rules(args.current_replicas, up, down, args.scale_down, now)
                    .min(args.current_replicas);
            let (minimum, reason, message) = if args.min_replicas < limit {
                (
                    limit,
                    "ScaleDownLimit",
                    "the desired replica count is decreasing faster than the maximum scale rate",
                )
            } else {
                (
                    args.min_replicas,
                    "TooFewReplicas",
                    "the desired replica count is less than the minimum replica count",
                )
            };
            if args.desired_replicas < minimum {
                return (minimum, reason, message);
            }
        }
        (
            args.desired_replicas,
            "DesiredWithinRange",
            "the desired count is within the acceptable range",
        )
    }

    /// `normalizeDesiredReplicasWithBehaviors`.
    #[allow(clippy::too_many_arguments)]
    fn normalize_desired_replicas_with_behaviors(
        &self,
        hpa: &mut HorizontalPodAutoscaler,
        behavior: &HorizontalPodAutoscalerBehavior,
        key: &str,
        current_replicas: i32,
        prenormalized: i32,
        min_replicas: i32,
        now: Nanos,
    ) -> i32 {
        let (default_up, default_down) = (
            v2_defaults::default_scale_up_rules(),
            v2_defaults::default_scale_down_rules(),
        );
        let mut args = NormalizationArg {
            key,
            scale_up: behavior.scale_up.as_deref().unwrap_or(&default_up),
            scale_down: behavior.scale_down.as_deref().unwrap_or(&default_down),
            min_replicas,
            max_replicas: hpa.spec.max_replicas,
            current_replicas,
            desired_replicas: prenormalized,
        };
        let (stabilized, reason, message) =
            self.stabilize_recommendation_with_behaviors(&args, now);
        args.desired_replicas = stabilized;
        if stabilized == prenormalized {
            set_condition(
                hpa,
                ABLE_TO_SCALE,
                true,
                "ReadyForNewScale",
                "recommended size matches current size",
                now,
            );
        } else {
            // "ScaleUpStabilized" || "ScaleDownStabilized"
            set_condition(hpa, ABLE_TO_SCALE, true, reason, message, now);
        }
        let (desired, reason, message) =
            self.convert_desired_replicas_with_behavior_rate(&args, now);
        set_condition(
            hpa,
            SCALING_LIMITED,
            desired != stabilized,
            reason,
            message,
            now,
        );
        desired
    }

    /// `storeScaleEvent`.
    fn store_scale_event(
        &self,
        behavior: Option<&HorizontalPodAutoscalerBehavior>,
        key: &str,
        prev_replicas: i32,
        new_replicas: i32,
        now: Nanos,
    ) {
        let Some(behavior) = behavior else {
            return; // no behavior: the events would never be read
        };
        let (default_up, default_down) = (
            v2_defaults::default_scale_up_rules(),
            v2_defaults::default_scale_down_rules(),
        );
        let up = new_replicas > prev_replicas;
        let rules = if up {
            behavior.scale_up.as_deref().unwrap_or(&default_up)
        } else {
            behavior.scale_down.as_deref().unwrap_or(&default_down)
        };
        let mut st = self.state();
        let events = if up {
            st.scale_up_events.entry(key.to_owned()).or_default()
        } else {
            st.scale_down_events.entry(key.to_owned()).or_default()
        };
        mark_scale_events_outdated(events, longest_policy_period(rules), now);
        let new = ScaleEvent {
            replica_change: (new_replicas - prev_replicas).abs(),
            timestamp: now,
            outdated: false,
        };
        // Upstream keeps the LAST outdated slot.
        match events.iter().rposition(|e| e.outdated) {
            Some(i) => {
                if let Some(slot) = events.get_mut(i) {
                    *slot = new;
                }
            }
            None => events.push(new),
        }
    }

    /// `setStatus`.
    fn set_status(
        hpa: &mut HorizontalPodAutoscaler,
        current_replicas: i32,
        desired_replicas: i32,
        metric_statuses: Vec<MetricStatus>,
        rescale: bool,
        now: Nanos,
    ) {
        hpa.status = HorizontalPodAutoscalerStatus {
            // `HPAGeneration` (beta, on).
            observed_generation: Some(hpa.metadata.generation),
            last_scale_time: if rescale {
                Some(to_time(now))
            } else {
                hpa.status.last_scale_time
            },
            current_replicas,
            desired_replicas,
            current_metrics: (!metric_statuses.is_empty()).then_some(metric_statuses),
            conditions: core::mem::take(&mut hpa.status.conditions),
        };
    }

    /// `updateStatusIfNeeded`.
    async fn update_status_if_needed<K: ScaleControl>(
        control: &K,
        old: &HorizontalPodAutoscalerStatus,
        hpa: &HorizontalPodAutoscaler,
        events: &mut Vec<HpaEvent>,
    ) -> Result<(), String> {
        if *old == hpa.status {
            return Ok(());
        }
        control.update_status_diff(old, hpa).await.map_err(|e| {
            warn(events, "FailedUpdateStatus", e.to_string());
            format!("failed to update status for {}: {e}", hpa.metadata.name)
        })
    }

    /// `reconcileAutoscaler`: one full sync of `shared` (the cached
    /// object), at wall time `now`. Events to record on the HPA are pushed
    /// to `events`.
    ///
    /// When a `409 Conflict` on the `/scale` write reveals that the target's
    /// `spec.replicas` changed concurrently (e.g. an operator scaled it to
    /// zero, which disables autoscaling), the pre-conflict decision is NOT
    /// re-applied: the whole pass is recomputed from the fresh `Scale`
    /// (bounded by [`MAX_SCALE_RECOMPUTES`]), its partial events discarded.
    ///
    /// # Errors
    /// The upstream error text (already reflected in conditions / events).
    pub async fn reconcile_autoscaler<K: ScaleControl>(
        &self,
        control: &K,
        shared: &HorizontalPodAutoscaler,
        now: Nanos,
        events: &mut Vec<HpaEvent>,
    ) -> Result<(), String> {
        let mark = events.len();
        for pass in 0..=MAX_SCALE_RECOMPUTES {
            let mut recompute = Recompute {
                allowed: pass < MAX_SCALE_RECOMPUTES,
                requested: false,
            };
            let res = Box::pin(self.reconcile_autoscaler_pass(
                control,
                shared,
                now,
                events,
                &mut recompute,
            ))
            .await;
            if !recompute.requested {
                return res;
            }
            events.truncate(mark);
        }
        Err("the target's scale kept changing concurrently".to_owned())
    }

    /// One pass of [`Self::reconcile_autoscaler`]; sets
    /// `recompute.requested` (only when `recompute.allowed`) and returns
    /// without writing anything when the target's `spec.replicas` changed
    /// under a conflicting `/scale` write.
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    async fn reconcile_autoscaler_pass<K: ScaleControl>(
        &self,
        control: &K,
        shared: &HorizontalPodAutoscaler,
        now: Nanos,
        events: &mut Vec<HpaEvent>,
        recompute: &mut Recompute,
    ) -> Result<(), String> {
        let mut hpa = shared.clone();
        let original = hpa.status.clone();
        let key = format!("{}/{}", hpa.metadata.namespace, hpa.metadata.name);
        let target = hpa.spec.scale_target_ref.clone();
        let reference = format!("{}/{}/{}", target.kind, hpa.metadata.namespace, target.name);
        let ns = hpa.metadata.namespace.clone();

        macro_rules! failed_get_scale {
            ($err:expr, $ret:expr) => {{
                let err: String = $err;
                warn(events, "FailedGetScale", err.clone());
                set_condition(
                    &mut hpa,
                    ABLE_TO_SCALE,
                    false,
                    "FailedGetScale",
                    format!(
                        "the HPA controller was unable to get the target's current scale: {err}"
                    ),
                    now,
                );
                // The status write is best effort here (upstream
                // `utilruntime.HandleError`).
                let _ignored =
                    Self::update_status_if_needed(control, &original, &hpa, events).await;
                return Err($ret(err));
            }};
        }

        // `schema.ParseGroupVersion`.
        let group = match target.api_version.matches('/').count() {
            0 => String::new(),
            1 => target
                .api_version
                .split_once('/')
                .map_or_else(String::new, |(g, _)| g.to_owned()),
            _ => failed_get_scale!(
                format!("unexpected GroupVersion string: {}", target.api_version),
                |e| format!("invalid API version in scale target reference: {e}")
            ),
        };
        let mappings = control.mappings(&group, &target.kind);
        if mappings.is_empty() {
            failed_get_scale!(
                format!("no matches for kind {:?} in group {:?}", target.kind, group),
                |e| format!("unable to determine resource for scale target reference: {e}")
            );
        }
        // `scaleForResourceMappings`: first mapping that answers.
        let mut found = None;
        let mut first_err = None;
        for resource in &mappings {
            match control.get_scale(&ns, resource, &target.name).await {
                Ok(scale) => {
                    found = Some((scale, resource.clone()));
                    break;
                }
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        let Some((mut scale, resource)) = found else {
            let err =
                first_err.map_or_else(|| "unrecognized resource".to_owned(), |e| e.to_string());
            failed_get_scale!(err, |e| format!(
                "failed to query scale subresource for {reference}: {e}"
            ));
        };
        set_condition(
            &mut hpa,
            ABLE_TO_SCALE,
            true,
            "SucceededGetScale",
            "the HPA controller was able to get the target's current scale",
            now,
        );
        let current_replicas = scale.spec.replicas;
        // `recordInitialRecommendation`.
        self.state()
            .recommendations
            .entry(key.clone())
            .or_insert_with(|| {
                vec![Recommendation {
                    recommendation: current_replicas,
                    timestamp: now,
                }]
            });

        let mut metric_statuses: Vec<MetricStatus> = Vec::new();
        let mut desired_replicas = 0i32;
        let mut rescale_reason = String::new();
        let min_replicas = hpa.spec.min_replicas.unwrap_or(1);
        let mut rescale = true;
        let mut ret_err: Option<String> = None;

        // `HPAScaleToZero` (beta, on).
        let has_object_or_external = has_object_or_external_metrics(&hpa);
        let scaled_to_zero = scaled_to_zero_condition(&hpa);
        let can_scale_from_zero = scaled_to_zero && has_object_or_external;
        let mut needs_metric_computation = true;
        if current_replicas == 0 {
            // `shouldComputeMetricsForZeroReplicas`: scaled to zero by the
            // HPA itself (and able to come back), or by someone else
            // (autoscaling disabled).
            needs_metric_computation = (min_replicas != 0 && scaled_to_zero) || can_scale_from_zero;
            if !needs_metric_computation {
                desired_replicas = 0;
                rescale = false;
                set_condition(
                    &mut hpa,
                    SCALING_ACTIVE,
                    false,
                    "ScalingDisabled",
                    "scaling is disabled since the replica count of the target is zero",
                    now,
                );
            }
        } else if current_replicas > hpa.spec.max_replicas {
            "Current number of replicas above Spec.MaxReplicas".clone_into(&mut rescale_reason);
            desired_replicas = hpa.spec.max_replicas;
            needs_metric_computation = false;
        } else if current_replicas < min_replicas {
            "Current number of replicas below Spec.MinReplicas".clone_into(&mut rescale_reason);
            desired_replicas = min_replicas;
            needs_metric_computation = false;
        }

        if needs_metric_computation {
            let (metric_desired, metric_name, statuses, err) = self
                .compute_replicas_for_metrics(&mut hpa, &scale, now, events)
                .await;
            metric_statuses = statuses;
            if let Some(err) = err {
                if metric_desired == -1 {
                    let desired = hpa.status.desired_replicas;
                    Self::set_status(
                        &mut hpa,
                        current_replicas,
                        desired,
                        metric_statuses,
                        false,
                        now,
                    );
                    let _ignored =
                        Self::update_status_if_needed(control, &original, &hpa, events).await;
                    warn(events, "FailedComputeMetricsReplicas", err.clone());
                    return Err(format!(
                        "failed to compute desired number of replicas based on listed metrics for {reference}: {err}"
                    ));
                }
                ret_err = Some(err);
            }
            let mut rescale_metric = String::new();
            if metric_desired > desired_replicas {
                desired_replicas = metric_desired;
                rescale_metric = metric_name;
            }
            if desired_replicas > current_replicas {
                rescale_reason = format!("{rescale_metric} above target");
            }
            if desired_replicas < current_replicas {
                "All metrics below target".clone_into(&mut rescale_reason);
            }
            desired_replicas = match hpa.spec.behavior.clone() {
                None => self.normalize_desired_replicas(
                    &mut hpa,
                    &key,
                    current_replicas,
                    desired_replicas,
                    min_replicas,
                    now,
                ),
                Some(behavior) => self.normalize_desired_replicas_with_behaviors(
                    &mut hpa,
                    &behavior,
                    &key,
                    current_replicas,
                    desired_replicas,
                    min_replicas,
                    now,
                ),
            };
            // Coming back from an HPA-driven scale to zero after
            // `minReplicas` was raised: at least `minReplicas`.
            if current_replicas == 0
                && min_replicas != 0
                && scaled_to_zero
                && desired_replicas < min_replicas
            {
                desired_replicas = min_replicas;
                if rescale_reason.is_empty() {
                    "Current number of replicas below Spec.MinReplicas"
                        .clone_into(&mut rescale_reason);
                }
            }
            rescale = desired_replicas != current_replicas;
        }

        if rescale {
            // `retry.RetryOnConflict(retry.DefaultRetry, ...)`: 5 attempts.
            // A retry re-applies `desired_replicas` ONLY while the target's
            // `spec.replicas` is still the `current_replicas` the decision
            // was computed from; otherwise (e.g. an operator's concurrent
            // scale to zero, `ScalingDisabled`) the blind write is aborted
            // and the pass recomputed from the fresh `Scale`.
            let mut attempt = 0;
            let outcome = loop {
                scale.spec.replicas = desired_replicas;
                match control.update_scale(&ns, &resource, &scale).await {
                    Ok(_) => break Rescale::Written,
                    Err(e) => {
                        attempt += 1;
                        if !is_conflict(&e) || attempt >= 5 {
                            break Rescale::Failed(e);
                        }
                        if let Ok(latest) = control.get_scale(&ns, &resource, &target.name).await {
                            if latest.spec.replicas != current_replicas {
                                break Rescale::InputsChanged;
                            }
                            scale = latest;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            };
            let result = match outcome {
                Rescale::Written => Ok(()),
                Rescale::Failed(e) => Err(e),
                Rescale::InputsChanged if recompute.allowed => {
                    recompute.requested = true;
                    return Ok(());
                }
                Rescale::InputsChanged => Err(ControllerError::reconcile(
                    "the target's scale kept changing concurrently",
                )),
            };
            if let Err(e) = result {
                warn(
                    events,
                    "FailedRescale",
                    format!("New size: {desired_replicas}; reason: {rescale_reason}; error: {e}"),
                );
                set_condition(
                    &mut hpa,
                    ABLE_TO_SCALE,
                    false,
                    "FailedUpdateScale",
                    format!("the HPA controller was unable to update the target scale: {e}"),
                    now,
                );
                let desired = hpa.status.desired_replicas;
                Self::set_status(
                    &mut hpa,
                    current_replicas,
                    desired,
                    metric_statuses,
                    false,
                    now,
                );
                let _ignored =
                    Self::update_status_if_needed(control, &original, &hpa, events).await;
                return Err(format!("failed to rescale {reference}: {e}"));
            }
            set_condition(
                &mut hpa,
                ABLE_TO_SCALE,
                true,
                "SucceededRescale",
                format!(
                    "the HPA controller was able to update the target scale to {desired_replicas}"
                ),
                now,
            );
            events.push(HpaEvent {
                warning: false,
                reason: "SuccessfulRescale",
                message: format!("New size: {desired_replicas}; reason: {rescale_reason}"),
            });
            self.store_scale_event(
                hpa.spec.behavior.as_deref(),
                &key,
                current_replicas,
                desired_replicas,
                now,
            );
            if current_replicas > 0
                && desired_replicas == 0
                && min_replicas == 0
                && has_object_or_external
            {
                set_condition(
                    &mut hpa,
                    SCALED_TO_ZERO,
                    true,
                    "ScaledToZero",
                    "the HPA controller scaled the workload to zero",
                    now,
                );
            } else {
                set_condition(
                    &mut hpa,
                    SCALED_TO_ZERO,
                    false,
                    "NotScaledToZero",
                    "the HPA controller did not scale the workload to zero",
                    now,
                );
            }
        } else {
            desired_replicas = current_replicas;
        }

        Self::set_status(
            &mut hpa,
            current_replicas,
            desired_replicas,
            metric_statuses,
            rescale,
            now,
        );
        Self::update_status_if_needed(control, &original, &hpa, events).await?;
        ret_err.map_or(Ok(()), Err)
    }
}

/// Informers the controller reads.
#[derive(Clone)]
pub struct HpaInformers {
    /// `autoscaling/v2` HPAs.
    pub hpas: SharedIndexInformer<HpaObj>,
    /// Pods (shared).
    pub pods: SharedIndexInformer<Kube<Pod>>,
}

impl core::fmt::Debug for HpaInformers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HpaInformers").finish_non_exhaustive()
    }
}

/// The informer-wired HPA controller.
pub struct HorizontalController<C, S, M> {
    ctx: ControllerContext<C, S>,
    hpas: Lister<HpaObj>,
    core: Arc<Horizontal<M>>,
    registry: ResourceRegistry,
    sync_period: Duration,
}

impl<C, S, M> HorizontalController<C, S, M>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
    M: MetricsClient,
{
    /// Creates the reconciler over shared informers; `metrics` answers the
    /// resource / custom / external metrics queries and `registry` maps the
    /// scale target's kind to its resource.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        inf: &HpaInformers,
        metrics: M,
        registry: ResourceRegistry,
    ) -> Self {
        let pods = inf.pods.lister();
        let calc = ReplicaCalculator {
            metrics,
            pods: Arc::new(move |ns: &str, sel: &Selector| {
                pods.list_namespace_by_selector(ns, sel)
            }),
            cpu_initialization_period: replica_calculator::DEFAULT_CPU_INITIALIZATION_PERIOD,
            delay_of_initial_readiness_status: replica_calculator::DEFAULT_INITIAL_READINESS_DELAY,
        };
        Self {
            ctx,
            hpas: inf.hpas.lister(),
            core: Arc::new(Horizontal::new(calc)),
            registry,
            sync_period: DEFAULT_SYNC_PERIOD,
        }
    }

    /// Overrides `--horizontal-pod-autoscaler-sync-period`.
    #[must_use]
    pub fn with_sync_period(mut self, period: Duration) -> Self {
        self.sync_period = period;
        self
    }

    /// Builds the informer-wired [`Controller`].
    ///
    /// # Errors
    /// [`ControllerError`] when the controller cannot be constructed.
    pub fn into_controller(
        self,
        config: ControllerConfig,
        inf: &HpaInformers,
    ) -> Result<Arc<Controller<ObjectKey, Self>>, ControllerError> {
        let core = Arc::clone(&self.core);
        let ctrl = Arc::new(Controller::new(self, config)?);
        // `enqueueHPA` on add and on a generation change (`updateHPA`);
        // every other update waits for the periodic re-sync, which is
        // already queued. `deleteHPA` drops the per-HPA state.
        ctrl.watch_informer_many(&inf.hpas, move |ev: &InformerEvent<HpaObj>| {
            let hpa = ev.object();
            let (ns, name) = (&hpa.metadata.namespace, &hpa.metadata.name);
            let key = ObjectKey::namespaced(ns, name);
            match ev {
                InformerEvent::Added(_) => {
                    core.track(ns, name);
                    Some(key)
                }
                InformerEvent::Modified { old, new } => {
                    (old.metadata.generation != new.metadata.generation).then_some(key)
                }
                InformerEvent::Deleted(_) => {
                    core.forget(ns, name);
                    None
                }
                InformerEvent::Resync(_) => None,
            }
        });
        Ok(ctrl)
    }

    fn now(&self) -> Nanos {
        let t = self.ctx.clock.now_wall_micro();
        Nanos::from(t.unix_seconds()) * 1_000_000_000 + Nanos::from(t.nanos())
    }

    /// `reconcileKey`.
    async fn sync(&self, key: &ObjectKey) -> Result<ReconcileAction, ControllerError> {
        let Some(cached) = self.hpas.get(key.namespace(), key.name()) else {
            self.core.forget(key.namespace(), key.name());
            return Ok(ReconcileAction::Done);
        };
        self.core.track(key.namespace(), key.name());
        let mut events = Vec::new();
        // The outcome is already in the conditions and events; like
        // upstream's fixed-interval rate limiter, a failed sync is simply
        // retried at the next period.
        let _outcome = self
            .core
            .reconcile_autoscaler(self, &cached.0, self.now(), &mut events)
            .await;
        let involved = object_ref(&cached.0);
        for e in events {
            let type_ = if e.warning { "Warning" } else { "Normal" };
            self.ctx
                .emit_event(COMPONENT, involved.clone(), type_, e.reason, e.message);
        }
        Ok(ReconcileAction::RequeueAfter(self.sync_period))
    }
}

impl<C, S, M> ScaleControl for HorizontalController<C, S, M>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
    M: MetricsClient,
{
    fn mappings(&self, group: &str, kind: &str) -> Vec<GroupVersionResource> {
        self.registry
            .all()
            .into_iter()
            .filter(|r| r.gvr.group == group && r.kind == kind)
            .map(|r| r.gvr)
            .collect()
    }

    async fn get_scale(
        &self,
        namespace: &str,
        resource: &GroupVersionResource,
        name: &str,
    ) -> Result<Scale, ControllerError> {
        let target = ObjectRef::namespaced(resource.clone(), namespace, name);
        self.ctx
            .client
            .get_subresource_typed::<Kube<Scale>>(
                &self.ctx.request,
                &target,
                &Subresource::Scale,
                &GetOptions::default(),
            )
            .await
            .map(|s| s.0)
            .map_err(client_err)
    }

    async fn update_scale(
        &self,
        namespace: &str,
        resource: &GroupVersionResource,
        scale: &Scale,
    ) -> Result<Scale, ControllerError> {
        use rk_client_api::ResourceObject as _;
        let target = ObjectRef::namespaced(resource.clone(), namespace, &scale.metadata.name);
        let body = Kube::new(scale.clone()).encode(self.ctx.sink.preferred_format())?;
        let raw = self
            .ctx
            .sink
            .update_subresource(
                &self.ctx.request,
                &target,
                &Subresource::Scale,
                body,
                &UpdateOptions::default(),
            )
            .await?;
        Ok(Kube::<Scale>::decode(&raw.body)?.0)
    }

    async fn update_status(&self, hpa: &HorizontalPodAutoscaler) -> Result<(), ControllerError> {
        self.ctx
            .sink
            .update_status(
                &self.ctx.request,
                &Kube::new(hpa.clone()),
                &UpdateOptions::default(),
            )
            .await
            .map(|_| ())
    }

    async fn update_status_diff(
        &self,
        old: &HorizontalPodAutoscalerStatus,
        hpa: &HorizontalPodAutoscaler,
    ) -> Result<(), ControllerError> {
        let bytes = status_diff_patch_bytes(&hpa.metadata, old, &hpa.status, None)?;
        self.ctx
            .sink
            .patch_status::<HpaObj>(
                &self.ctx.request,
                NamespaceScope::namespaced(hpa.metadata.namespace.clone()),
                &hpa.metadata.name,
                PatchBody::merge_patch(bytes),
                &PatchOptions::default(),
            )
            .await
            .map(|_| ())
    }
}

impl<C, S, M> Reconciler<ObjectKey> for HorizontalController<C, S, M>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
    M: MetricsClient,
{
    async fn reconcile(
        &self,
        key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        Box::pin(self.sync(&key)).await
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg(test)]
#[path = "missing_metrics_tests.rs"]
mod missing_metrics_tests;
