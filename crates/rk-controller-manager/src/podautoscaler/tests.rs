//! Ports of the upstream HPA controller unit tests
//! (`pkg/controller/podautoscaler/horizontal_test.go`, Kubernetes v1.37.3).
//! Every test keeps the upstream test name and every table row the upstream
//! case name; the fixture ([`Scenario`]) is upstream's `horizontalScenario`
//! (pods `test-pod-<i>` with two containers each requesting half of the
//! pod's CPU, metrics reporting half of the level per container).
//!
//! Ported in full: `TestConvertDesiredReplicasWithRules`,
//! `TestCalculateScaleUpLimitWithScalingRules`,
//! `TestCalculateScaleDownLimitWithBehaviors`, `TestNormalizeDesiredReplicas`,
//! `TestScalingWithRules` (all 40 rows, generated from the Go table),
//! `TestStoreScaleEvents`, `TestNormalizeDesiredReplicasWithBehavior`,
//! `TestScaleCPU`, `TestScaleContainerResource`, `TestEventCreated`,
//! `TestEventNotCreated`, `TestUpscaleCap`,
//! `TestUpscaleCapGreaterThanMaxReplicas`,
//! `TestConditionInvalidSelectorMissing`,
//! `TestConditionInvalidSelectorUnparsable`,
//! `TestConditionInvalidSourceType`, `TestConditionFailedGetScale`,
//! `TestConditionFailedUpdateScale`, `TestStabilizeDownscale`,
//! `TestHPARescaleWithSuccessfulConflictRetry`,
//! `TestNoScaleDownOneMetricInvalid`, `TestScaleUpOneMetricEmpty`.
//!
//! Ported in part (the rows named in each test): `TestTolerance`,
//! `TestReplicaLimits`, `TestScaleToZeroBehavior`,
//! `TestConditionFailedGetMetrics` (the resource, external, pods and object
//! rows).
//!
//! Same scenario, this file's own fixture (not upstream's row for row):
//! `TestConditionAmbiguousSelectorWhenFullSelectorOverlapBetweenHPAs`,
//! `TestConditionNoAmbiguousSelectorWhenNoSelectorOverlapBetweenHPAs`,
//! `TestAvoidUnnecessaryUpdates`.
//!
//! Not ported: the `monitor` metric-label tests
//! (`TestReconciliationDurationIsRecorded*`, the `expectedReported*`
//! columns: no Prometheus monitor here), the `ConsistencyStore` tests
//! (not ported, see the module docs), `TestEnqueueHPA*` /
//! `TestUpdateHPAEnqueueBehavior` (the queue is `rk-controller-runtime`'s;
//! the handler is covered through the shipped-server suite) and the
//! custom-metrics rows that only differ by the fake REST payload.

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines
)]

use std::collections::VecDeque;

use rk_api_autoscaling::autoscaling_v2::{
    ContainerResourceMetricSource, CrossVersionObjectReference, ExternalMetricSource,
    HPAScalingPolicy, ObjectMetricSource, PodsMetricSource, ResourceMetricSource,
};
use rk_api_autoscaling::defaults::v2::{generate_scale_down_rules, generate_scale_up_rules};
use rk_api_core::{Container, PodCondition};
use rk_api_meta::Status;
use rk_client_api::ClientError;

use super::metrics::PodMetric;
use super::metrics::PodMetricsInfo;
use super::*;

const NOW_S: i64 = 1_700_000_000;
const NOW: Nanos = NOW_S as Nanos * 1_000_000_000;
const KEY: &str = "test-namespace/test-hpa";

fn block_on<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(f)
}

fn status_err(code: i32, reason: &str, message: &str) -> ControllerError {
    client_err(ClientError::from_status(Status {
        status: "Failure".to_owned(),
        message: message.to_owned(),
        reason: reason.to_owned(),
        code,
        ..Status::default()
    }))
}

/// `generateScalingRules(pods, podsPeriod, percent, percentPeriod, window)`.
fn rules(a: [i32; 5]) -> HPAScalingRules {
    let [pods, pods_period, percent, percent_period, window] = a;
    let mut policies = Vec::new();
    if pods != 0 {
        policies.push(HPAScalingPolicy {
            type_: "Pods".to_owned(),
            value: pods,
            period_seconds: pods_period,
        });
    }
    if percent != 0 {
        policies.push(HPAScalingPolicy {
            type_: "Percent".to_owned(),
            value: percent,
            period_seconds: percent_period,
        });
    }
    HPAScalingRules {
        stabilization_window_seconds: Some(window),
        select_policy: Some("Max".to_owned()),
        policies: Some(policies),
        tolerance: None,
    }
}

/// `generateEventsUniformDistribution`.
#[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
fn uniform_events(raw: &[i32], period_seconds: i32) -> Vec<ScaleEvent> {
    let segment = f64::from(period_seconds) / raw.len() as f64;
    raw.iter()
        .enumerate()
        .map(|(idx, &change)| {
            let boundary =
                (f64::from(period_seconds) - segment * (idx as f64 + 1.0) + segment / 2.0) as i64;
            ScaleEvent {
                replica_change: change,
                timestamp: NOW - Nanos::from(boundary) * 1_000_000_000,
                outdated: false,
            }
        })
        .collect()
}

fn rec(recommendation: i32, minutes_ago: i64) -> Recommendation {
    Recommendation {
        recommendation,
        timestamp: NOW - Nanos::from(minutes_ago) * 60_000_000_000,
    }
}

fn ev(replica_change: i32, seconds_ago: i64) -> ScaleEvent {
    ScaleEvent {
        replica_change,
        timestamp: NOW - Nanos::from(seconds_ago) * 1_000_000_000,
        outdated: false,
    }
}

#[derive(Clone, Default)]
struct FakeMetrics {
    levels: Vec<u64>,
    /// Error of every query (`TestConditionFailedGetMetrics`).
    err: Option<String>,
    /// Metric names answering "no metrics" (`TestScaleUpOneMetricEmpty`).
    empty: Vec<String>,
}

impl FakeMetrics {
    fn check(&self, name: &str, api: &str) -> Result<(), String> {
        if let Some(e) = &self.err {
            return Err(format!(
                "unable to fetch metrics from {api} metrics API: {e}"
            ));
        }
        if self.levels.is_empty() || self.empty.iter().any(|n| n == name) {
            return Err(format!("no metrics returned from {api} metrics API"));
        }
        Ok(())
    }

    fn per_pod(&self, value: impl Fn(u64) -> i64) -> PodMetricsInfo {
        self.levels
            .iter()
            .enumerate()
            .map(|(i, &level)| {
                (
                    format!("test-pod-{i}"),
                    PodMetric {
                        timestamp: NOW,
                        window: Duration::from_secs(60),
                        value: value(level),
                    },
                )
            })
            .collect()
    }
}

#[allow(clippy::cast_possible_wrap)]
impl MetricsClient for FakeMetrics {
    async fn get_resource_metric(
        &self,
        resource: &str,
        _namespace: &str,
        _selector: &Selector,
        container: &str,
    ) -> Result<PodMetricsInfo, String> {
        self.check(resource, "resource")?;
        Ok(self.per_pod(|cpu| {
            let half = (cpu / 2) as i64;
            if container.is_empty() { half * 2 } else { half }
        }))
    }

    async fn get_raw_metric(
        &self,
        metric_name: &str,
        _namespace: &str,
        _selector: &Selector,
        _metric_selector: &Selector,
    ) -> Result<PodMetricsInfo, String> {
        self.check(metric_name, "custom")?;
        Ok(self.per_pod(|v| v as i64))
    }

    async fn get_object_metric(
        &self,
        metric_name: &str,
        _namespace: &str,
        _object: &CrossVersionObjectReference,
        _metric_selector: &Selector,
    ) -> Result<i64, String> {
        self.check(metric_name, "custom")?;
        Ok(self.levels[0] as i64)
    }

    async fn get_external_metric(
        &self,
        metric_name: &str,
        _namespace: &str,
        _selector: &Selector,
    ) -> Result<Vec<i64>, String> {
        self.check(metric_name, "external")?;
        Ok(self.levels.iter().map(|&v| v as i64).collect())
    }
}

struct FakeControl {
    spec_replicas: Mutex<i32>,
    status_replicas: i32,
    selector: String,
    get_err: Option<String>,
    update_errs: Mutex<VecDeque<ControllerError>>,
    /// The concurrent writer behind an injected update error: when set,
    /// the target's `spec.replicas` becomes this value as the error is
    /// returned (e.g. an operator's scale to zero causing the `409`).
    concurrent_spec_replicas: Mutex<Option<i32>>,
    scale_updates: Mutex<Vec<i32>>,
    status_updates: Mutex<Vec<HorizontalPodAutoscaler>>,
}

impl ScaleControl for FakeControl {
    fn mappings(&self, group: &str, kind: &str) -> Vec<GroupVersionResource> {
        match (group, kind) {
            ("", "ReplicationController") => {
                vec![GroupVersionResource::new(
                    "",
                    "v1",
                    "replicationcontrollers",
                )]
            }
            ("apps", "Deployment") => vec![GroupVersionResource::new("apps", "v1", "deployments")],
            ("apps", "ReplicaSet") => vec![GroupVersionResource::new("apps", "v1", "replicasets")],
            _ => Vec::new(),
        }
    }

    async fn get_scale(
        &self,
        namespace: &str,
        _resource: &GroupVersionResource,
        name: &str,
    ) -> Result<Scale, ControllerError> {
        if let Some(e) = &self.get_err {
            return Err(status_err(500, "InternalError", e));
        }
        let mut scale = Scale::default();
        name.clone_into(&mut scale.metadata.name);
        namespace.clone_into(&mut scale.metadata.namespace);
        scale.spec.replicas = *self.spec_replicas.lock().unwrap();
        scale.status.replicas = self.status_replicas;
        scale.status.selector.clone_from(&self.selector);
        Ok(scale)
    }

    async fn update_scale(
        &self,
        _namespace: &str,
        _resource: &GroupVersionResource,
        scale: &Scale,
    ) -> Result<Scale, ControllerError> {
        if let Some(e) = self.update_errs.lock().unwrap().pop_front() {
            if let Some(replicas) = self.concurrent_spec_replicas.lock().unwrap().take() {
                *self.spec_replicas.lock().unwrap() = replicas;
            }
            return Err(e);
        }
        self.scale_updates.lock().unwrap().push(scale.spec.replicas);
        *self.spec_replicas.lock().unwrap() = scale.spec.replicas;
        Ok(scale.clone())
    }

    async fn update_status(&self, hpa: &HorizontalPodAutoscaler) -> Result<(), ControllerError> {
        self.status_updates.lock().unwrap().push(hpa.clone());
        Ok(())
    }
}

/// Upstream `horizontalScenario`.
#[derive(Clone)]
struct Scenario {
    min_replicas: i32,
    max_replicas: i32,
    spec_replicas: i32,
    status_replicas: i32,
    scale_up_rules: Option<HPAScalingRules>,
    scale_down_rules: Option<HPAScalingRules>,
    cpu_target: i32,
    reported_levels: Vec<u64>,
    /// Milli-CPU per pod.
    reported_cpu_requests: Option<Vec<i64>>,
    metrics_target: Vec<MetricSpec>,
    reported_pod_readiness: Option<Vec<bool>>,
    /// `true` = `hotCPUCreationTime()` (now), `false` = cool (3 minutes ago).
    reported_pod_hot: Option<Vec<bool>>,
    reported_pod_phase: Option<Vec<&'static str>>,
    reported_pod_deletion: Option<Vec<bool>>,
    resource: (&'static str, &'static str, &'static str),
    initial_conditions: Vec<HorizontalPodAutoscalerCondition>,
    recommendations: Option<Vec<Recommendation>>,
    selector: String,
    metrics: FakeMetrics,
}

impl Default for Scenario {
    fn default() -> Self {
        Self {
            min_replicas: 0,
            max_replicas: 0,
            spec_replicas: 0,
            status_replicas: 0,
            scale_up_rules: None,
            scale_down_rules: None,
            cpu_target: 0,
            reported_levels: Vec::new(),
            reported_cpu_requests: None,
            metrics_target: Vec::new(),
            reported_pod_readiness: None,
            reported_pod_hot: None,
            reported_pod_phase: None,
            reported_pod_deletion: None,
            resource: ("test-rc", "v1", "ReplicationController"),
            initial_conditions: Vec::new(),
            recommendations: None,
            selector: "name=test-pod".to_owned(),
            metrics: FakeMetrics::default(),
        }
    }
}

struct Outcome {
    result: Result<(), String>,
    scale_updates: Vec<i32>,
    status: Option<HorizontalPodAutoscaler>,
    status_writes: usize,
    events: Vec<HpaEvent>,
}

impl Outcome {
    fn condition(&self, type_: &str) -> (String, String) {
        let hpa = self.status.as_ref().expect("a status update");
        hpa.status
            .conditions
            .iter()
            .find(|c| c.type_ == type_)
            .map_or_else(
                || panic!("no {type_} condition in {:?}", hpa.status.conditions),
                |c| (c.status.clone(), c.reason.clone()),
            )
    }

    fn has_condition(&self, type_: &str, status: &str, reason: &str) -> bool {
        self.condition(type_) == (status.to_owned(), reason.to_owned())
    }
}

impl Scenario {
    fn pods(&self) -> Vec<Arc<Kube<Pod>>> {
        let n = self
            .reported_cpu_requests
            .as_ref()
            .map_or(usize::try_from(self.status_replicas).unwrap(), Vec::len);
        (0..n)
            .map(|i| {
                let mut pod = Pod::default();
                pod.metadata.name = format!("test-pod-{i}");
                "test-namespace".clone_into(&mut pod.metadata.namespace);
                pod.metadata.labels = Some(
                    [("name".to_owned(), "test-pod".to_owned())]
                        .into_iter()
                        .collect(),
                );
                let ready = self.reported_pod_readiness.as_ref().is_none_or(|r| r[i]);
                // Upstream's zero `metav1.Time` start: long ago.
                let start = match self.reported_pod_hot.as_ref().map(|h| h[i]) {
                    None => Time::from_unix_seconds(0),
                    Some(true) => Time::from_unix_seconds(NOW_S),
                    Some(false) => Time::from_unix_seconds(NOW_S - 180),
                };
                self.reported_pod_phase
                    .as_ref()
                    .map_or("Running", |p| p[i])
                    .clone_into(&mut pod.status.phase);
                pod.status.conditions.push(PodCondition {
                    type_: "Ready".to_owned(),
                    status: if ready { "True" } else { "False" }.to_owned(),
                    last_transition_time: start,
                    ..PodCondition::default()
                });
                pod.status.start_time = Some(start);
                if self.reported_pod_deletion.as_ref().is_some_and(|d| d[i]) {
                    pod.metadata.deletion_timestamp = Some(Time::from_unix_seconds(NOW_S));
                }
                let request = self.reported_cpu_requests.as_ref().map_or(1000, |r| r[i]);
                for name in ["container1", "container2"] {
                    let mut c = Container::default();
                    name.clone_into(&mut c.name);
                    c.resources.requests = Some(
                        [(
                            "cpu".to_owned(),
                            Quantity::new_milli(request / 2, Format::DecimalSI),
                        )]
                        .into_iter()
                        .collect(),
                    );
                    pod.spec.containers.get_or_insert_with(Vec::new).push(c);
                }
                Arc::new(Kube::new(pod))
            })
            .collect()
    }

    /// `buildHPA`.
    fn hpa(&self) -> HorizontalPodAutoscaler {
        let mut hpa = HorizontalPodAutoscaler::default();
        "test-hpa".clone_into(&mut hpa.metadata.name);
        "test-namespace".clone_into(&mut hpa.metadata.namespace);
        hpa.spec.scale_target_ref = CrossVersionObjectReference {
            name: self.resource.0.to_owned(),
            api_version: self.resource.1.to_owned(),
            kind: self.resource.2.to_owned(),
        };
        hpa.spec.min_replicas = Some(self.min_replicas);
        hpa.spec.max_replicas = self.max_replicas;
        if self.scale_up_rules.is_some() || self.scale_down_rules.is_some() {
            // `SetDefaults_HorizontalPodAutoscalerBehavior`.
            hpa.spec.behavior = Some(Box::new(HorizontalPodAutoscalerBehavior {
                scale_up: Some(Box::new(generate_scale_up_rules(
                    self.scale_up_rules.as_ref(),
                ))),
                scale_down: Some(Box::new(generate_scale_down_rules(
                    self.scale_down_rules.as_ref(),
                ))),
            }));
        }
        hpa.status.current_replicas = self.spec_replicas;
        hpa.status.desired_replicas = self.spec_replicas;
        hpa.status.conditions.clone_from(&self.initial_conditions);
        if self.cpu_target > 0 {
            hpa.spec.metrics.push(cpu_metric(self.cpu_target));
        }
        hpa.spec.metrics.extend(self.metrics_target.iter().cloned());
        hpa
    }

    fn core(&self) -> Horizontal<FakeMetrics> {
        let pods = self.pods();
        let mut metrics = self.metrics.clone();
        metrics.levels.clone_from(&self.reported_levels);
        let calc = ReplicaCalculator {
            metrics,
            pods: Arc::new(move |_ns: &str, sel: &Selector| {
                pods.iter()
                    .filter(|p| {
                        sel.matches_with(|k| {
                            p.0.metadata
                                .labels
                                .as_ref()
                                .and_then(|l| l.get(k))
                                .map(String::as_str)
                        })
                    })
                    .cloned()
                    .collect()
            }),
            // `defaultTestingCPUInitializationPeriod` /
            // `defaultTestingDelayOfInitialReadinessStatus`.
            cpu_initialization_period: Duration::from_secs(2 * 60),
            delay_of_initial_readiness_status: Duration::from_secs(10),
        };
        let core = Horizontal::new(calc);
        core.track("test-namespace", "test-hpa");
        if let Some(recs) = &self.recommendations {
            core.state()
                .recommendations
                .insert(KEY.to_owned(), recs.clone());
        }
        core
    }

    fn control(&self) -> FakeControl {
        FakeControl {
            spec_replicas: Mutex::new(self.spec_replicas),
            status_replicas: self.status_replicas,
            selector: self.selector.clone(),
            get_err: None,
            update_errs: Mutex::new(VecDeque::new()),
            concurrent_spec_replicas: Mutex::new(None),
            scale_updates: Mutex::new(Vec::new()),
            status_updates: Mutex::new(Vec::new()),
        }
    }

    fn run_with(
        &self,
        core: &Horizontal<FakeMetrics>,
        control: &FakeControl,
        hpa: &HorizontalPodAutoscaler,
        now: Nanos,
    ) -> Outcome {
        let mut events = Vec::new();
        let result = block_on(core.reconcile_autoscaler(control, hpa, now, &mut events));
        let statuses = control.status_updates.lock().unwrap();
        Outcome {
            result,
            scale_updates: control.scale_updates.lock().unwrap().clone(),
            status: statuses.last().cloned(),
            status_writes: statuses.len(),
            events,
        }
    }

    fn run(&self) -> Outcome {
        self.run_with(&self.core(), &self.control(), &self.hpa(), NOW)
    }
}

fn cpu_metric(utilization: i32) -> MetricSpec {
    MetricSpec {
        type_: "Resource".to_owned(),
        resource: Some(Box::new(ResourceMetricSource {
            name: "cpu".to_owned(),
            target: MetricTarget {
                type_: "Utilization".to_owned(),
                average_utilization: Some(utilization),
                ..MetricTarget::default()
            },
        })),
        ..MetricSpec::default()
    }
}

fn container_cpu_metric(container: &str, utilization: i32) -> MetricSpec {
    MetricSpec {
        type_: "ContainerResource".to_owned(),
        container_resource: Some(Box::new(ContainerResourceMetricSource {
            name: "cpu".to_owned(),
            container: container.to_owned(),
            target: MetricTarget {
                type_: "Utilization".to_owned(),
                average_utilization: Some(utilization),
                ..MetricTarget::default()
            },
        })),
        ..MetricSpec::default()
    }
}

fn external_metric(name: &str, value_milli: Option<i64>, average_milli: Option<i64>) -> MetricSpec {
    let q = |v| Quantity::new_milli(v, Format::DecimalSI);
    MetricSpec {
        type_: "External".to_owned(),
        external: Some(Box::new(ExternalMetricSource {
            metric: MetricIdentifier {
                name: name.to_owned(),
                selector: Some(Box::default()),
            },
            target: MetricTarget {
                type_: if value_milli.is_some() {
                    "Value"
                } else {
                    "AverageValue"
                }
                .to_owned(),
                value: value_milli.map(q),
                average_value: average_milli.map(q),
                average_utilization: None,
            },
        })),
        ..MetricSpec::default()
    }
}

fn pods_metric(name: &str, average_milli: i64) -> MetricSpec {
    MetricSpec {
        type_: "Pods".to_owned(),
        pods: Some(Box::new(PodsMetricSource {
            metric: MetricIdentifier {
                name: name.to_owned(),
                selector: None,
            },
            target: MetricTarget {
                type_: "AverageValue".to_owned(),
                average_value: Some(Quantity::new_milli(average_milli, Format::DecimalSI)),
                ..MetricTarget::default()
            },
        })),
        ..MetricSpec::default()
    }
}

fn object_metric(name: &str, value_milli: i64) -> MetricSpec {
    MetricSpec {
        type_: "Object".to_owned(),
        object: Some(Box::new(ObjectMetricSource {
            described_object: CrossVersionObjectReference {
                api_version: "apps/v1".to_owned(),
                kind: "Deployment".to_owned(),
                name: "some-deployment".to_owned(),
            },
            metric: MetricIdentifier {
                name: name.to_owned(),
                selector: None,
            },
            target: MetricTarget {
                type_: "Value".to_owned(),
                value: Some(Quantity::new_milli(value_milli, Format::DecimalSI)),
                ..MetricTarget::default()
            },
        })),
        ..MetricSpec::default()
    }
}

fn cpu(
    min: i32,
    max: i32,
    replicas: i32,
    target: i32,
    levels: &[u64],
    requests: &[i64],
) -> Scenario {
    Scenario {
        min_replicas: min,
        max_replicas: max,
        spec_replicas: replicas,
        status_replicas: replicas,
        cpu_target: target,
        reported_levels: levels.to_vec(),
        reported_cpu_requests: Some(requests.to_vec()),
        ..Scenario::default()
    }
}

// ---------------------------------------------------------------- pure

#[test]
fn test_convert_desired_replicas_with_rules() {
    // (current, desired, min, max, expected, condition, annotation)
    let cases = [
        (
            5,
            7,
            3,
            8,
            7,
            "DesiredWithinRange",
            "prenormalized desired replicas within range",
        ),
        (
            3,
            1,
            2,
            8,
            2,
            "TooFewReplicas",
            "prenormalized desired replicas < minReplicas",
        ),
        (
            1,
            0,
            0,
            10,
            0,
            "DesiredWithinRange",
            "prenormalized desired zeroed replicas within range",
        ),
        (
            20,
            1000,
            1,
            10,
            10,
            "TooManyReplicas",
            "maxReplicas is the limit because maxReplicas < scaleUpLimit",
        ),
        (
            3,
            1000,
            1,
            2000,
            calculate_scale_up_limit(3),
            "ScaleUpLimit",
            "scaleUpLimit is the limit because scaleUpLimit < maxReplicas",
        ),
    ];
    for (current, desired, min, max, expected, condition, name) in cases {
        let (got, reason, _) = convert_desired_replicas_with_rules(current, desired, min, max);
        assert_eq!((got, reason), (expected, condition), "{name}");
    }
}

fn min_change_rules() -> HPAScalingRules {
    HPAScalingRules {
        stabilization_window_seconds: Some(300),
        select_policy: Some("Min".to_owned()),
        ..rules([2, 60, 50, 60, 0])
    }
}

#[test]
fn test_calculate_scale_up_limit_with_scaling_rules() {
    assert_eq!(
        scale_up_limit_with_rules(1, &[], &[], &min_change_rules(), NOW),
        2
    );
}

#[test]
fn test_calculate_scale_down_limit_with_behaviors() {
    assert_eq!(
        scale_down_limit_with_rules(5, &[], &[], &min_change_rules(), NOW),
        3
    );
}

fn bare_core() -> Horizontal<FakeMetrics> {
    Scenario::default().core()
}

#[test]
fn test_normalize_desired_replicas() {
    // (name, recommendations, prenormalized, expected stabilized, expected log length)
    let cases: Vec<(&str, Vec<Recommendation>, i32, i32, usize)> = vec![
        ("empty log", vec![], 5, 5, 1),
        ("stabilize", vec![rec(4, 2), rec(5, 1)], 3, 5, 3),
        ("no stabilize", vec![rec(1, 2), rec(2, 1)], 3, 3, 3),
        (
            "no stabilize - old recommendations",
            vec![rec(10, 10), rec(9, 9)],
            3,
            3,
            2,
        ),
        (
            "stabilize - old recommendations",
            vec![rec(10, 10), rec(4, 1), rec(5, 2), rec(9, 9)],
            3,
            5,
            4,
        ),
    ];
    for (name, recs, prenormalized, expected, log_len) in cases {
        let core = bare_core();
        core.state().recommendations.insert(String::new(), recs);
        assert_eq!(
            core.stabilize_recommendation("", prenormalized, NOW),
            expected,
            "{name}"
        );
        assert_eq!(core.state().recommendations[""].len(), log_len, "{name}");
    }
}

#[derive(Clone, Copy)]
struct R {
    name: &'static str,
    up_events: (&'static [i32], i32),
    down_events: (&'static [i32], i32),
    up_rules: Option<[i32; 5]>,
    down_rules: Option<[i32; 5]>,
    min: i32,
    max: i32,
    current: i32,
    desired: i32,
    expected: i32,
    condition: &'static str,
}

const D: R = R {
    name: "",
    up_events: (&[], 1),
    down_events: (&[], 1),
    up_rules: None,
    down_rules: None,
    min: 0,
    max: 0,
    current: 0,
    desired: 0,
    expected: 0,
    condition: "",
};

#[test]
fn test_scaling_with_rules() {
    let cases = [
        R {
            name: "prenormalized desired replicas within range",
            min: 3,
            max: 8,
            current: 5,
            desired: 7,
            expected: 7,
            condition: "DesiredWithinRange",
            ..D
        },
        R {
            name: "prenormalized desired replicas < minReplicas",
            min: 2,
            max: 8,
            current: 3,
            desired: 1,
            expected: 2,
            condition: "TooFewReplicas",
            ..D
        },
        R {
            name: "prenormalized desired replicas within range when minReplicas is 0",
            min: 0,
            max: 10,
            current: 1,
            desired: 0,
            expected: 0,
            condition: "DesiredWithinRange",
            ..D
        },
        R {
            name: "maxReplicas is the limit because maxReplicas < scaleUpLimit",
            min: 1,
            max: 10,
            current: 20,
            desired: 1000,
            expected: 10,
            condition: "TooManyReplicas",
            ..D
        },
        R {
            name: "desired replica count is more than the maximum replica count",
            min: 100,
            max: 150,
            current: 100,
            desired: 1000,
            expected: 150,
            condition: "TooManyReplicas",
            ..D
        },
        R {
            name: "scaleUpLimit is the limit because scaleUpLimit < maxReplicas with user policies",
            up_rules: Some([0, 0, 1, 60, 0]),
            min: 1,
            max: 2000,
            current: 3,
            desired: 1000,
            expected: 4,
            condition: "ScaleUpLimit",
            ..D
        },
        R {
            name: "scaleUp with default behavior",
            min: 1,
            max: 1000,
            current: 10,
            desired: 50,
            expected: 20,
            condition: "ScaleUpLimit",
            ..D
        },
        R {
            name: "scaleUp with pods policy larger than percent policy",
            up_rules: Some([100, 60, 100, 60, 0]),
            min: 1,
            max: 1000,
            current: 10,
            desired: 500,
            expected: 110,
            condition: "ScaleUpLimit",
            ..D
        },
        R {
            name: "scaleUp with percent policy larger than pods policy",
            up_rules: Some([2, 60, 100, 60, 0]),
            min: 1,
            max: 1000,
            current: 10,
            desired: 500,
            expected: 20,
            condition: "ScaleUpLimit",
            ..D
        },
        R {
            name: "scaleUp with spec MaxReplicas limitation with large pod policy",
            up_rules: Some([100, 60, 0, 0, 0]),
            min: 1,
            max: 1000,
            current: 10,
            desired: 50,
            expected: 50,
            condition: "DesiredWithinRange",
            ..D
        },
        R {
            name: "scaleUp with spec MaxReplicas limitation with large percent policy",
            up_rules: Some([10000, 60, 0, 0, 0]),
            min: 1,
            max: 1000,
            current: 10,
            desired: 50,
            expected: 50,
            condition: "DesiredWithinRange",
            ..D
        },
        R {
            name: "scaleUp with pod policy limitation",
            up_rules: Some([30, 60, 0, 0, 0]),
            min: 1,
            max: 1000,
            current: 10,
            desired: 50,
            expected: 40,
            condition: "ScaleUpLimit",
            ..D
        },
        R {
            name: "scaleUp with percent policy limitation",
            up_rules: Some([0, 0, 200, 60, 0]),
            min: 1,
            max: 1000,
            current: 10,
            desired: 50,
            expected: 30,
            condition: "ScaleUpLimit",
            ..D
        },
        R {
            name: "scaleDown with percent policy larger than pod policy",
            down_rules: Some([20, 60, 1, 60, 300]),
            min: 1,
            max: 1000,
            current: 100,
            desired: 2,
            expected: 80,
            condition: "ScaleDownLimit",
            ..D
        },
        R {
            name: "scaleDown with pod policy larger than percent policy",
            down_rules: Some([2, 60, 1, 60, 300]),
            min: 1,
            max: 1000,
            current: 100,
            desired: 2,
            expected: 98,
            condition: "ScaleDownLimit",
            ..D
        },
        R {
            name: "scaleDown with spec MinReplicas limitation with large pod policy",
            down_rules: Some([100, 60, 0, 0, 300]),
            min: 1,
            max: 1000,
            current: 10,
            desired: 0,
            expected: 1,
            condition: "TooFewReplicas",
            ..D
        },
        R {
            name: "scaleDown with spec MinReplicas limitation with large percent policy",
            down_rules: Some([0, 0, 100, 60, 300]),
            min: 5,
            max: 1000,
            current: 10,
            desired: 2,
            expected: 5,
            condition: "TooFewReplicas",
            ..D
        },
        R {
            name: "scaleDown with pod policy limitation",
            down_rules: Some([5, 60, 0, 0, 300]),
            min: 1,
            max: 1000,
            current: 10,
            desired: 2,
            expected: 5,
            condition: "ScaleDownLimit",
            ..D
        },
        R {
            name: "scaleDown with percent policy limitation",
            down_rules: Some([0, 0, 50, 60, 300]),
            min: 1,
            max: 1000,
            current: 10,
            desired: 5,
            expected: 5,
            condition: "DesiredWithinRange",
            ..D
        },
        R {
            name: "scaleUp with spec MaxReplicas limitation with large pod policy and events",
            up_events: (&[1, 5, 9], 120),
            up_rules: Some([300, 60, 0, 0, 0]),
            min: 1,
            max: 200,
            current: 100,
            desired: 500,
            expected: 200,
            condition: "TooManyReplicas",
            ..D
        },
        R {
            name: "scaleUp with spec MaxReplicas limitation with large percent policy and events",
            up_events: (&[1, 5, 9], 120),
            up_rules: Some([0, 0, 10000, 60, 0]),
            min: 1,
            max: 200,
            current: 100,
            desired: 500,
            expected: 200,
            condition: "TooManyReplicas",
            ..D
        },
        R {
            name: "scaleUp with currentReplicas limitation with rate.PeriodSeconds with a lot of recent scale up events",
            up_events: (&[1, 5, 9], 120),
            up_rules: Some([5, 120, 0, 0, 0]),
            min: 1,
            max: 1000,
            current: 100,
            desired: 500,
            expected: 100,
            condition: "ScaleUpLimit",
            ..D
        },
        R {
            name: "scaleUp with pod policy and previous scale up events",
            up_events: (&[1, 5, 9], 120),
            up_rules: Some([150, 120, 0, 0, 0]),
            min: 1,
            max: 1000,
            current: 100,
            desired: 500,
            expected: 235,
            condition: "ScaleUpLimit",
            ..D
        },
        R {
            name: "scaleUp with percent policy and previous scale up events",
            up_events: (&[1, 5, 9], 120),
            up_rules: Some([0, 0, 200, 120, 0]),
            min: 1,
            max: 1000,
            current: 100,
            desired: 500,
            expected: 255,
            condition: "ScaleUpLimit",
            ..D
        },
        R {
            name: "scaleUp with percent policy and previous scale up and down events",
            up_events: (&[4], 120),
            down_events: (&[2], 120),
            up_rules: Some([0, 0, 300, 300, 0]),
            min: 1,
            max: 1000,
            current: 6,
            desired: 24,
            expected: 16,
            condition: "ScaleUpLimit",
            ..D
        },
        R {
            name: "scaleDown with default policy and previous events",
            down_events: (&[1, 5, 9], 120),
            min: 1,
            max: 1000,
            current: 10,
            desired: 5,
            expected: 5,
            condition: "DesiredWithinRange",
            ..D
        },
        R {
            name: "scaleDown with spec MinReplicas=nil limitation with large pod policy and previous events",
            down_events: (&[1, 5, 9], 120),
            down_rules: Some([115, 120, 0, 0, 300]),
            min: 1,
            max: 1000,
            current: 100,
            desired: 0,
            expected: 1,
            condition: "TooFewReplicas",
            ..D
        },
        R {
            name: "scaleDown with spec MinReplicas limitation with large pod policy and previous events",
            down_events: (&[1, 5, 9], 120),
            down_rules: Some([130, 120, 0, 0, 300]),
            min: 5,
            max: 1000,
            current: 100,
            desired: 0,
            expected: 5,
            condition: "TooFewReplicas",
            ..D
        },
        R {
            name: "scaleDown with spec MinReplicas limitation with large percent policy and previous events",
            down_events: (&[1, 5, 9], 120),
            down_rules: Some([0, 0, 100, 120, 300]),
            min: 5,
            max: 1000,
            current: 100,
            desired: 2,
            expected: 5,
            condition: "TooFewReplicas",
            ..D
        },
        R {
            name: "scaleDown with pod policy limitation and previous events",
            down_events: (&[1, 5, 9], 120),
            down_rules: Some([5, 120, 0, 0, 300]),
            min: 1,
            max: 1000,
            current: 100,
            desired: 2,
            expected: 100,
            condition: "ScaleDownLimit",
            ..D
        },
        R {
            name: "scaleDown with percent policy limitation and previous events",
            down_events: (&[2, 4, 6], 120),
            down_rules: Some([0, 0, 50, 120, 300]),
            min: 1,
            max: 1000,
            current: 100,
            desired: 0,
            expected: 56,
            condition: "ScaleDownLimit",
            ..D
        },
        R {
            name: "scaleDown with percent policy and previous scale up and down events",
            up_events: (&[2], 120),
            down_events: (&[4], 120),
            down_rules: Some([0, 0, 50, 180, 0]),
            min: 1,
            max: 1000,
            current: 10,
            desired: 1,
            expected: 6,
            condition: "ScaleDownLimit",
            ..D
        },
        R {
            name: "scaleDown with previous events preventing further scale down",
            down_events: (&[10, 10, 10], 120),
            down_rules: Some([0, 0, 10, 120, 300]),
            min: 1,
            max: 1000,
            current: 100,
            desired: 0,
            expected: 100,
            condition: "ScaleDownLimit",
            ..D
        },
        R {
            name: "scaleDown with with previous events still allowing more scale down",
            down_events: (&[10, 10, 10], 120),
            down_rules: Some([0, 0, 1000, 120, 300]),
            min: 1,
            max: 1000,
            current: 10,
            desired: 5,
            expected: 5,
            condition: "DesiredWithinRange",
            ..D
        },
        R {
            name: "check 'outdated' flag for events for one behavior for up",
            up_events: (&[8, 12, 9, 11], 120),
            up_rules: Some([1000, 60, 0, 0, 0]),
            min: 1,
            max: 1000,
            current: 100,
            desired: 200,
            expected: 200,
            condition: "DesiredWithinRange",
            ..D
        },
        R {
            name: "check that events were not marked 'outdated' for two different policies in the behavior for up",
            up_events: (&[8, 12, 9, 11], 120),
            up_rules: Some([1000, 120, 100, 60, 0]),
            min: 1,
            max: 1000,
            current: 100,
            desired: 200,
            expected: 200,
            condition: "DesiredWithinRange",
            ..D
        },
        R {
            name: "check that events were marked 'outdated' for two different policies in the behavior for up",
            up_events: (&[8, 12, 9, 11], 120),
            up_rules: Some([1000, 30, 100, 60, 0]),
            min: 1,
            max: 1000,
            current: 100,
            desired: 200,
            expected: 200,
            condition: "DesiredWithinRange",
            ..D
        },
        R {
            name: "check 'outdated' flag for events for one behavior for down",
            down_events: (&[8, 12, 9, 11], 120),
            down_rules: Some([1000, 60, 0, 0, 300]),
            min: 1,
            max: 1000,
            current: 100,
            desired: 5,
            expected: 5,
            condition: "DesiredWithinRange",
            ..D
        },
        R {
            name: "check that events were not marked 'outdated' for two different policies in the behavior for down",
            down_events: (&[8, 12, 9, 11], 120),
            down_rules: Some([1000, 120, 100, 60, 300]),
            min: 1,
            max: 1000,
            current: 100,
            desired: 5,
            expected: 5,
            condition: "DesiredWithinRange",
            ..D
        },
        R {
            name: "check that events were marked 'outdated' for two different policies in the behavior for down",
            down_events: (&[8, 12, 9, 11], 120),
            down_rules: Some([1000, 30, 100, 60, 300]),
            min: 1,
            max: 1000,
            current: 100,
            desired: 5,
            expected: 5,
            condition: "DesiredWithinRange",
            ..D
        },
    ];
    assert_eq!(cases.len(), 40);
    for tc in cases {
        let core = bare_core();
        {
            let mut st = core.state();
            st.scale_up_events.insert(
                String::new(),
                uniform_events(tc.up_events.0, tc.up_events.1),
            );
            st.scale_down_events.insert(
                String::new(),
                uniform_events(tc.down_events.0, tc.down_events.1),
            );
        }
        let up = generate_scale_up_rules(tc.up_rules.map(rules).as_ref());
        let down = generate_scale_down_rules(tc.down_rules.map(rules).as_ref());
        let arg = NormalizationArg {
            key: "",
            scale_up: &up,
            scale_down: &down,
            min_replicas: tc.min,
            max_replicas: tc.max,
            current_replicas: tc.current,
            desired_replicas: tc.desired,
        };
        let (replicas, condition, _) = core.convert_desired_replicas_with_behavior_rate(&arg, NOW);
        assert_eq!(
            (replicas, condition),
            (tc.expected, tc.condition),
            "{}",
            tc.name
        );
    }
}

#[test]
fn test_store_scale_events() {
    // (name, replica change, previous events, expected (change, outdated)
    //  after the store, rules, expected change within 60 s before it)
    type Case = (
        &'static str,
        i32,
        Vec<ScaleEvent>,
        Vec<(i32, bool)>,
        Option<[i32; 5]>,
        i32,
    );
    let cases: Vec<Case> = vec![
        (
            "empty entries with default behavior",
            5,
            vec![],
            vec![],
            None,
            0,
        ),
        (
            "empty entries with two-policy-behavior",
            5,
            vec![],
            vec![(5, false)],
            Some([10, 60, 100, 60, 0]),
            0,
        ),
        (
            "one outdated entry to be kept untouched without behavior",
            5,
            vec![ev(7, 61)],
            vec![(7, false)],
            None,
            0,
        ),
        (
            "one outdated entry to be replaced with behavior",
            5,
            vec![ev(7, 61)],
            vec![(5, false)],
            Some([10, 60, 100, 60, 0]),
            0,
        ),
        (
            "one actual entry to be not touched with behavior",
            5,
            vec![ev(7, 58)],
            vec![(7, false), (5, false)],
            Some([10, 60, 100, 60, 0]),
            7,
        ),
        (
            "two entries, one of them to be replaced",
            5,
            vec![ev(7, 61), ev(6, 59)],
            vec![(5, false), (6, false)],
            Some([10, 60, 0, 0, 0]),
            6,
        ),
        (
            "replace one entry, use policies with different periods",
            5,
            vec![ev(8, 29), ev(6, 59), ev(7, 61), ev(9, 61)],
            vec![(8, false), (6, false), (7, true), (5, false)],
            Some([10, 60, 100, 30, 0]),
            14,
        ),
        (
            "two entries, both actual",
            5,
            vec![ev(7, 58), ev(6, 59)],
            vec![(7, false), (6, false), (5, false)],
            Some([10, 120, 100, 30, 0]),
            13,
        ),
    ];
    for (name, change, prev, expected, scaling_rules, expected_change) in cases {
        for up in [true, false] {
            let behavior = scaling_rules.map(|r| {
                let r = Some(Box::new(rules(r)));
                if up {
                    HorizontalPodAutoscalerBehavior {
                        scale_up: r,
                        scale_down: None,
                    }
                } else {
                    HorizontalPodAutoscalerBehavior {
                        scale_up: None,
                        scale_down: r,
                    }
                }
            });
            let core = bare_core();
            assert_eq!(
                replicas_change_per_period(60, &prev, NOW),
                expected_change,
                "{name}"
            );
            let new_replicas = if up { 10 + change } else { 10 - change };
            {
                let mut st = core.state();
                let map = if up {
                    &mut st.scale_up_events
                } else {
                    &mut st.scale_down_events
                };
                map.insert(String::new(), prev.clone());
            }
            core.store_scale_event(behavior.as_ref(), "", 10, new_replicas, NOW);
            let st = core.state();
            let map = if up {
                &st.scale_up_events
            } else {
                &st.scale_down_events
            };
            let got: Vec<(i32, bool)> = map[""]
                .iter()
                .map(|e| (e.replica_change, e.outdated))
                .collect();
            assert_eq!(got, expected, "{name} (up: {up})");
        }
    }
}

#[test]
fn test_normalize_desired_replicas_with_behavior() {
    // (name, recommendations, current, prenormalized, expected stabilized,
    //  expected stored recommendations, up window, down window)
    type Case = (
        &'static str,
        Vec<Recommendation>,
        i32,
        i32,
        i32,
        Option<Vec<i32>>,
        i32,
        i32,
    );
    let cases: Vec<Case> = vec![
        (
            "empty recommendations for scaling down",
            vec![],
            100,
            5,
            5,
            Some(vec![5]),
            0,
            0,
        ),
        (
            "simple scale down stabilization",
            vec![rec(4, 2), rec(5, 1)],
            100,
            3,
            5,
            Some(vec![4, 5, 3]),
            0,
            60 * 3,
        ),
        (
            "simple scale up stabilization",
            vec![rec(4, 2), rec(5, 1)],
            1,
            7,
            4,
            Some(vec![4, 5, 7]),
            60 * 5,
            0,
        ),
        (
            "no scale down stabilization",
            vec![rec(1, 2), rec(2, 1)],
            100,
            3,
            3,
            Some(vec![1, 2, 3]),
            60 * 5,
            0,
        ),
        (
            "no scale up stabilization",
            vec![rec(4, 2), rec(5, 1)],
            1,
            3,
            3,
            Some(vec![4, 5, 3]),
            0,
            60 * 5,
        ),
        (
            "no scale down stabilization, reuse recommendation element",
            vec![rec(10, 10), rec(9, 9)],
            100,
            3,
            3,
            Some(vec![10, 3]),
            0,
            0,
        ),
        (
            "no scale up stabilization, reuse recommendation element",
            vec![rec(10, 10), rec(9, 9)],
            1,
            100,
            100,
            Some(vec![10, 100]),
            0,
            0,
        ),
        (
            "scale down stabilization, reuse one of obsolete recommendation element",
            vec![rec(10, 10), rec(4, 1), rec(5, 2), rec(9, 9)],
            100,
            3,
            5,
            Some(vec![10, 4, 5, 3]),
            0,
            3 * 60,
        ),
        (
            "scale up stabilization, reuse one of obsolete recommendation element",
            vec![rec(10, 100), rec(6, 1), rec(5, 2), rec(9, 3)],
            1,
            100,
            5,
            Some(vec![100, 6, 5, 9]),
            300,
            0,
        ),
        (
            "scale up and down stabilization, do not scale up when prenormalized rec goes down",
            vec![rec(2, 100), rec(3, 3)],
            2,
            1,
            2,
            None,
            300,
            300,
        ),
        (
            "scale up and down stabilization, do not scale down when prenormalized rec goes up",
            vec![rec(2, 100), rec(1, 3)],
            2,
            3,
            2,
            None,
            300,
            300,
        ),
    ];
    for (name, recs, current, prenormalized, expected, stored, up_window, down_window) in cases {
        let core = bare_core();
        core.state().recommendations.insert(String::new(), recs);
        let up = HPAScalingRules {
            stabilization_window_seconds: Some(up_window),
            ..HPAScalingRules::default()
        };
        let down = HPAScalingRules {
            stabilization_window_seconds: Some(down_window),
            ..HPAScalingRules::default()
        };
        let arg = NormalizationArg {
            key: "",
            scale_up: &up,
            scale_down: &down,
            min_replicas: 0,
            max_replicas: 0,
            current_replicas: current,
            desired_replicas: prenormalized,
        };
        let (r, _, _) = core.stabilize_recommendation_with_behaviors(&arg, NOW);
        assert_eq!(r, expected, "{name}");
        if let Some(stored) = stored {
            let got: Vec<i32> = core.state().recommendations[""]
                .iter()
                .map(|r| r.recommendation)
                .collect();
            assert_eq!(got, stored, "{name}");
        }
    }
}

// ------------------------------------------------------------ scenarios

fn readiness(v: &[bool]) -> Option<Vec<bool>> {
    Some(v.to_vec())
}

#[test]
fn test_scale_cpu() {
    let k = 1000i64;
    let up = || cpu(2, 6, 3, 30, &[300, 500, 700], &[k, k, k]);
    let down = || Scenario {
        recommendations: Some(Vec::new()),
        ..cpu(2, 6, 5, 50, &[100, 300, 500, 250, 250], &[k, k, k, k, k])
    };
    // (name, fixture, expected desired replicas, expected scale updated)
    let cases: Vec<(&str, Scenario, i32, bool)> = vec![
        ("scale up", up(), 5, true),
        (
            "scale up with unready pods results in less scale",
            Scenario {
                reported_pod_readiness: readiness(&[false, true, true]),
                ..up()
            },
            4,
            true,
        ),
        (
            "scale up with hot cpu pods results in less scale",
            Scenario {
                reported_pod_hot: Some(vec![true, false, false]),
                ..up()
            },
            4,
            true,
        ),
        (
            "scale up ignores failed pods",
            Scenario {
                reported_pod_readiness: readiness(&[true, true, false, false]),
                reported_pod_phase: Some(vec!["Running", "Running", "Failed", "Failed"]),
                ..cpu(2, 6, 2, 30, &[500, 700], &[k, k, k, k])
            },
            4,
            true,
        ),
        (
            "scale up ignores deletion pods",
            Scenario {
                reported_pod_readiness: readiness(&[true, true, false, false]),
                reported_pod_phase: Some(vec!["Running"; 4]),
                reported_pod_deletion: Some(vec![false, false, true, true]),
                ..cpu(2, 6, 2, 30, &[500, 700], &[k, k, k, k])
            },
            4,
            true,
        ),
        (
            "scale up deployment",
            Scenario {
                resource: ("test-dep", "apps/v1", "Deployment"),
                ..up()
            },
            5,
            true,
        ),
        (
            "scale up replicaset",
            Scenario {
                resource: ("test-replicaset", "apps/v1", "ReplicaSet"),
                ..up()
            },
            5,
            true,
        ),
        (
            "no scale up when all unready pods bring utilization within target",
            Scenario {
                reported_pod_readiness: readiness(&[true, false, false]),
                ..cpu(2, 6, 3, 30, &[400, 500, 700], &[k, k, k])
            },
            3,
            false,
        ),
        ("scale down", down(), 3, true),
        (
            "scale down includes unready pods",
            Scenario {
                reported_pod_readiness: readiness(&[true, true, true, false, false]),
                ..down()
            },
            2,
            true,
        ),
        (
            "scale down ignores hot cpu pods",
            Scenario {
                reported_pod_hot: Some(vec![false, false, false, true, true]),
                ..down()
            },
            2,
            true,
        ),
        (
            "scale down ignores failed pods",
            Scenario {
                reported_cpu_requests: Some(vec![k; 7]),
                reported_pod_readiness: readiness(&[true, true, true, true, true, false, false]),
                reported_pod_phase: Some(vec![
                    "Running", "Running", "Running", "Running", "Running", "Failed", "Failed",
                ]),
                ..down()
            },
            3,
            true,
        ),
        (
            "scale down ignores deletion pods",
            Scenario {
                reported_cpu_requests: Some(vec![k; 7]),
                reported_pod_readiness: readiness(&[true, true, true, true, true, false, false]),
                reported_pod_phase: Some(vec!["Running"; 7]),
                reported_pod_deletion: Some(vec![false, false, false, false, false, true, true]),
                ..down()
            },
            3,
            true,
        ),
    ];
    assert_eq!(cases.len(), 13);
    for (name, fixture, desired, updated) in cases {
        let out = fixture.run();
        assert_eq!(out.result, Ok(()), "{name}");
        let status = out.status.as_ref().unwrap();
        assert_eq!(status.status.desired_replicas, desired, "{name}");
        assert_eq!(
            out.scale_updates,
            if updated { vec![desired] } else { vec![] },
            "{name}"
        );
    }
}

#[test]
fn test_scale_container_resource() {
    let k = 1000i64;
    let up = Scenario {
        metrics_target: vec![container_cpu_metric("container1", 30)],
        ..cpu(2, 6, 3, 0, &[300, 500, 700], &[k, k, k])
    };
    let out = up.run();
    assert_eq!(out.scale_updates, vec![5], "scale up container resource");
    let down = Scenario {
        metrics_target: vec![container_cpu_metric("container2", 50)],
        recommendations: Some(Vec::new()),
        ..cpu(2, 6, 5, 0, &[100, 300, 500, 250, 250], &[k, k, k, k, k])
    };
    let out = down.run();
    assert_eq!(out.scale_updates, vec![3], "scale down container resource");
    let current = out.status.unwrap().status.current_metrics.unwrap();
    let st = current[0].container_resource.as_ref().unwrap();
    assert_eq!(
        (st.container.as_str(), st.name.as_str()),
        ("container2", "cpu")
    );
}

#[test]
fn test_tolerance() {
    let cases: Vec<(&str, Scenario)> = vec![
        (
            "CPU resource metric within tolerance",
            cpu(1, 5, 3, 100, &[1010, 1030, 1020], &[900, 1000, 1100]),
        ),
        (
            "pods metric within tolerance",
            Scenario {
                metrics_target: vec![pods_metric("qps", 20_000)],
                ..cpu(1, 5, 3, 0, &[20_000, 20_001, 21_000], &[900, 1000, 1100])
            },
        ),
        (
            "object metric with value target within tolerance",
            Scenario {
                metrics_target: vec![object_metric("qps", 20_000)],
                ..cpu(1, 5, 3, 0, &[20_050], &[900, 1000, 1100])
            },
        ),
        (
            "external metric with value target within tolerance",
            Scenario {
                min_replicas: 2,
                max_replicas: 6,
                spec_replicas: 4,
                status_replicas: 4,
                metrics_target: vec![external_metric("qps", Some(8666), None)],
                reported_levels: vec![8600],
                ..Scenario::default()
            },
        ),
    ];
    for (name, fixture) in cases {
        let out = fixture.run();
        assert_eq!(out.result, Ok(()), "{name}");
        assert!(out.scale_updates.is_empty(), "{name}");
        assert_eq!(
            out.status.as_ref().unwrap().status.desired_replicas,
            fixture.spec_replicas,
            "{name}"
        );
        assert!(
            out.has_condition("AbleToScale", "True", "ReadyForNewScale"),
            "{name}"
        );
        assert!(
            out.has_condition("ScalingActive", "True", "ValidMetricFound"),
            "{name}"
        );
        assert!(
            out.has_condition("ScalingLimited", "False", "DesiredWithinRange"),
            "{name}"
        );
    }
}

/// `TestConfigurableTolerance` "scale up with large tolerance" /
/// "scale down with small tolerance" shape: the per-direction tolerance of
/// `behavior` replaces the controller-wide 10%.
#[test]
fn test_configurable_tolerance() {
    let k = 1000i64;
    // 60% over target: scales with the default tolerance, not with 0.7.
    let mut wide = rules([0, 0, 100, 15, 0]);
    wide.tolerance = Some(Quantity::new_milli(700, Format::DecimalSI));
    let base = || cpu(1, 10, 3, 50, &[800, 800, 800], &[k, k, k]);
    assert_eq!(base().run().scale_updates, vec![5]);
    let out = Scenario {
        scale_up_rules: Some(wide),
        ..base()
    }
    .run();
    assert!(out.scale_updates.is_empty());
    // 4% under target: no scale-down by default, one with a 1% tolerance.
    let mut narrow = rules([0, 0, 100, 15, 0]);
    narrow.tolerance = Some(Quantity::new_milli(10, Format::DecimalSI));
    let base = || Scenario {
        recommendations: Some(Vec::new()),
        ..cpu(1, 100, 50, 50, &[480; 50], &[k; 50])
    };
    assert!(base().run().scale_updates.is_empty());
    let out = Scenario {
        scale_down_rules: Some(narrow),
        ..base()
    }
    .run();
    assert_eq!(out.scale_updates, vec![48]);
}

#[test]
fn test_replica_limits() {
    let reqs = [900, 1000, 1100];
    let empty = || Some(Vec::new());
    let out = Scenario {
        recommendations: empty(),
        ..cpu(2, 5, 3, 90, &[10, 95, 10], &reqs)
    }
    .run();
    assert_eq!(
        out.scale_updates,
        vec![2],
        "scale down clamped to min replicas"
    );
    assert!(out.has_condition("ScalingLimited", "True", "TooFewReplicas"));
    assert!(out.has_condition("ScaledToZero", "False", "NotScaledToZero"));

    let out = Scenario {
        recommendations: empty(),
        ..cpu(0, 5, 3, 90, &[0, 0, 0], &reqs)
    }
    .run();
    assert_eq!(
        out.scale_updates,
        vec![0],
        "scale down to zero when min replicas is zero"
    );
    assert!(out.has_condition("ScalingLimited", "False", "DesiredWithinRange"));
    // Only a resource metric: the HPA could never come back.
    assert!(out.has_condition("ScaledToZero", "False", "NotScaledToZero"));

    let out = Scenario {
        recommendations: empty(),
        ..cpu(2, 5, 3, 90, &[0, 0, 0], &reqs)
    }
    .run();
    assert_eq!(
        out.scale_updates,
        vec![2],
        "scale down clamped to min when desired is zero"
    );
    assert!(out.has_condition("ScalingLimited", "True", "TooFewReplicas"));

    // "no scaling when spec replicas is zero": autoscaling is disabled.
    let out = cpu(1, 5, 0, 90, &[], &[]).run();
    assert!(out.scale_updates.is_empty());
    assert!(out.has_condition("ScalingActive", "False", "ScalingDisabled"));
    assert_eq!(out.status.as_ref().unwrap().status.desired_replicas, 0);

    // "scale up clamped to max replicas".
    let out = cpu(2, 5, 3, 90, &[8000, 9500, 1000], &reqs).run();
    assert_eq!(out.scale_updates, vec![5]);
    assert!(out.has_condition("ScalingLimited", "True", "TooManyReplicas"));

    // Current above max / below min: corrected without consulting metrics.
    let out = cpu(2, 5, 7, 90, &[], &[]).run();
    assert_eq!(out.scale_updates, vec![5]);
    assert_eq!(
        out.events.last().unwrap().message,
        "New size: 5; reason: Current number of replicas above Spec.MaxReplicas"
    );
    let out = cpu(2, 5, 1, 90, &[], &[]).run();
    assert_eq!(out.scale_updates, vec![2]);
    assert_eq!(
        out.events.last().unwrap().message,
        "New size: 2; reason: Current number of replicas below Spec.MinReplicas"
    );
}

/// `TestScaleToZeroBehavior`: an HPA with an external metric scales to zero
/// (recording `ScaledToZero`) and back from zero once the metric returns.
#[test]
fn test_scale_to_zero_behavior() {
    let base = Scenario {
        min_replicas: 0,
        max_replicas: 5,
        spec_replicas: 3,
        status_replicas: 3,
        metrics_target: vec![external_metric("qps", Some(1000), None)],
        reported_levels: vec![0],
        recommendations: Some(Vec::new()),
        ..Scenario::default()
    };
    let out = base.run();
    assert_eq!(out.scale_updates, vec![0]);
    assert!(out.has_condition("ScaledToZero", "True", "ScaledToZero"));

    // At zero with the condition: metrics are computed and the target
    // comes back.
    let back = Scenario {
        spec_replicas: 0,
        status_replicas: 0,
        reported_levels: vec![3000],
        initial_conditions: out.status.as_ref().unwrap().status.conditions.clone(),
        ..base
    };
    let out = back.run();
    assert_eq!(out.scale_updates, vec![3]);
    assert!(out.has_condition("ScaledToZero", "False", "NotScaledToZero"));

    // At zero WITHOUT the condition (someone else scaled it down):
    // autoscaling stays disabled.
    let out = Scenario {
        initial_conditions: Vec::new(),
        ..back
    }
    .run();
    assert!(out.scale_updates.is_empty());
    assert!(out.has_condition("ScalingActive", "False", "ScalingDisabled"));
}

#[test]
fn test_event_created() {
    let out = cpu(1, 5, 1, 50, &[200], &[200]).run();
    assert_eq!(out.scale_updates, vec![2]);
    assert_eq!(
        out.events,
        vec![HpaEvent {
            warning: false,
            reason: "SuccessfulRescale",
            message:
                "New size: 2; reason: cpu resource utilization (percentage of request) above target"
                    .to_owned(),
        }]
    );
    let status = out.status.unwrap().status;
    assert_eq!(status.last_scale_time, Some(Time::from_unix_seconds(NOW_S)));
    let metric = status.current_metrics.unwrap()[0].resource.clone().unwrap();
    assert_eq!(metric.current.average_utilization, Some(100));
    assert_eq!(
        metric.current.average_value.unwrap().as_milli_i64(),
        Some(200)
    );
}

#[test]
fn test_event_not_created() {
    let out = cpu(1, 5, 2, 50, &[200, 200], &[400, 400]).run();
    assert!(out.scale_updates.is_empty());
    assert!(out.events.is_empty());
    assert!(out.has_condition("AbleToScale", "True", "ReadyForNewScale"));
    assert_eq!(out.status.unwrap().status.last_scale_time, None);
}

#[test]
fn test_upscale_cap() {
    let out = Scenario {
        scale_up_rules: Some(rules([0, 0, 700, 60, 0])),
        ..cpu(1, 100, 3, 10, &[100, 200, 300], &[100, 100, 100])
    }
    .run();
    assert_eq!(out.scale_updates, vec![24]);
    assert!(out.has_condition("ScalingLimited", "True", "ScaleUpLimit"));
}

#[test]
fn test_upscale_cap_greater_than_max_replicas() {
    let out = Scenario {
        scale_up_rules: Some(rules([0, 0, 700, 60, 0])),
        ..cpu(1, 20, 3, 10, &[100, 200, 300], &[100, 100, 100])
    }
    .run();
    assert_eq!(out.scale_updates, vec![20]);
    assert!(out.has_condition("ScalingLimited", "True", "TooManyReplicas"));
}

#[test]
fn test_condition_invalid_selector_missing() {
    let out = Scenario {
        selector: String::new(),
        ..cpu(1, 100, 3, 10, &[100, 200, 300], &[100, 100, 100])
    }
    .run();
    assert_eq!(
        out.result.clone().unwrap_err(),
        "failed to compute desired number of replicas based on listed metrics for ReplicationController/test-namespace/test-rc: selector is required"
    );
    assert!(out.scale_updates.is_empty());
    assert!(out.has_condition("AbleToScale", "True", "SucceededGetScale"));
    assert!(out.has_condition("ScalingActive", "False", "InvalidSelector"));
    assert_eq!(out.events[0].reason, "SelectorRequired");
    assert_eq!(out.events[1].reason, "FailedComputeMetricsReplicas");
}

#[test]
fn test_condition_invalid_selector_unparsable() {
    let out = Scenario {
        selector: "cheddar cheese".to_owned(),
        ..cpu(1, 100, 3, 10, &[100, 200, 300], &[100, 100, 100])
    }
    .run();
    assert!(out.result.is_err());
    assert!(out.has_condition("AbleToScale", "True", "SucceededGetScale"));
    assert!(out.has_condition("ScalingActive", "False", "InvalidSelector"));
    assert_eq!(out.events[0].reason, "InvalidSelector");
}

#[test]
fn test_condition_ambiguous_selector_when_full_selector_overlap_between_hpas() {
    let s = cpu(1, 100, 3, 10, &[100, 200, 300], &[100, 100, 100]);
    let core = s.core();
    // A second HPA whose target selects the same pods.
    core.state().selectors.insert(
        ("test-namespace".to_owned(), "other-hpa".to_owned()),
        Some(Selector::parse("name=test-pod").unwrap()),
    );
    let out = s.run_with(&core, &s.control(), &s.hpa(), NOW);
    assert!(
        out.result
            .clone()
            .unwrap_err()
            .contains("pods by selector name=test-pod are controlled by more than one HPA")
    );
    assert!(out.scale_updates.is_empty());
    assert!(out.has_condition("ScalingActive", "False", "AmbiguousSelector"));
    assert_eq!(out.events[0].reason, "AmbiguousSelector");
}

#[test]
fn test_condition_no_ambiguous_selector_when_no_selector_overlap_between_hpas() {
    let s = cpu(1, 100, 3, 10, &[100, 200, 300], &[100, 100, 100]);
    let core = s.core();
    core.state().selectors.insert(
        ("test-namespace".to_owned(), "other-hpa".to_owned()),
        Some(Selector::parse("cheddar=cheese").unwrap()),
    );
    // Same selector, other namespace: no overlap either.
    core.state().selectors.insert(
        ("other-namespace".to_owned(), "other-hpa".to_owned()),
        Some(Selector::parse("name=test-pod").unwrap()),
    );
    let out = s.run_with(&core, &s.control(), &s.hpa(), NOW);
    assert_eq!(out.result, Ok(()));
    assert!(out.has_condition("ScalingActive", "True", "ValidMetricFound"));
}

#[test]
fn test_condition_failed_get_metrics() {
    let failing = FakeMetrics {
        err: Some("something went wrong".to_owned()),
        ..FakeMetrics::default()
    };
    let cases = [
        (
            "FailedGetResourceMetric",
            vec![cpu_metric(10)],
            "failed to get cpu resource metric value: failed to get cpu utilization: unable to get metrics for resource cpu: unable to fetch metrics from resource metrics API: something went wrong",
        ),
        (
            "FailedGetExternalMetric",
            vec![external_metric("qps", Some(1000), None)],
            "failed to get qps external metric value: failed to get external metric qps: unable to get external metric test-namespace/qps/&LabelSelector{MatchLabels:map[string]string{},MatchExpressions:[]LabelSelectorRequirement{},}: unable to fetch metrics from external metrics API: something went wrong",
        ),
        (
            "FailedGetPodsMetric",
            vec![pods_metric("qps", 1000)],
            "failed to get pods metric value: unable to get metric qps: unable to fetch metrics from custom metrics API: something went wrong",
        ),
        (
            "FailedGetObjectMetric",
            vec![object_metric("qps", 1000)],
            "failed to get object metric value: unable to get metric qps on Deployment test-namespace/some-deployment: unable to fetch metrics from custom metrics API: something went wrong",
        ),
    ];
    for (reason, metrics_target, err) in cases {
        let out = Scenario {
            metrics_target,
            metrics: failing.clone(),
            ..cpu(1, 100, 3, 0, &[100, 200, 300], &[100, 100, 100])
        }
        .run();
        assert_eq!(
            out.result.clone().unwrap_err(),
            format!(
                "failed to compute desired number of replicas based on listed metrics for ReplicationController/test-namespace/test-rc: invalid metrics (1 invalid out of 1), first error is: {err}"
            ),
            "{reason}"
        );
        assert!(out.scale_updates.is_empty(), "{reason}");
        assert!(
            out.has_condition("AbleToScale", "True", "SucceededGetScale"),
            "{reason}"
        );
        assert!(
            out.has_condition("ScalingActive", "False", reason),
            "{reason}"
        );
        assert_eq!(out.events[0].reason, reason);
        assert!(out.events[0].warning);
        assert_eq!(
            out.status.as_ref().unwrap().status.desired_replicas,
            3,
            "{reason}"
        );
    }
}

#[test]
fn test_condition_invalid_source_type() {
    let out = Scenario {
        metrics_target: vec![MetricSpec {
            type_: "CheddarResource".to_owned(),
            ..MetricSpec::default()
        }],
        ..cpu(1, 100, 3, 0, &[100, 200, 300], &[100, 100, 100])
    }
    .run();
    assert!(
        out.result
            .clone()
            .unwrap_err()
            .contains("unknown metric source type \"CheddarResource\"")
    );
    assert!(out.has_condition("ScalingActive", "False", "InvalidMetricSourceType"));
}

#[test]
fn test_condition_failed_get_scale() {
    let s = cpu(1, 100, 3, 10, &[100, 200, 300], &[100, 100, 100]);
    let control = FakeControl {
        get_err: Some("something went wrong".to_owned()),
        ..s.control()
    };
    let out = s.run_with(&s.core(), &control, &s.hpa(), NOW);
    assert!(out.result.clone().unwrap_err().starts_with(
        "failed to query scale subresource for ReplicationController/test-namespace/test-rc: "
    ));
    assert!(out.has_condition("AbleToScale", "False", "FailedGetScale"));
    assert_eq!(out.events[0].reason, "FailedGetScale");

    // Unknown kind / unparsable apiVersion: same condition, no /scale read.
    for (resource, err) in [
        (
            ("test-rc", "v1", "Cheddar"),
            "unable to determine resource for scale target reference: no matches for kind \"Cheddar\" in group \"\"",
        ),
        (
            ("test-rc", "a/b/c", "Deployment"),
            "invalid API version in scale target reference: unexpected GroupVersion string: a/b/c",
        ),
    ] {
        let s = Scenario {
            resource,
            ..s.clone()
        };
        let out = s.run();
        assert_eq!(out.result.clone().unwrap_err(), err);
        assert!(out.has_condition("AbleToScale", "False", "FailedGetScale"));
    }
}

#[test]
fn test_condition_failed_update_scale() {
    let s = cpu(1, 5, 3, 100, &[150, 150, 150], &[100, 100, 100]);
    let control = s.control();
    control.update_errs.lock().unwrap().push_back(status_err(
        500,
        "InternalError",
        "something went wrong",
    ));
    let out = s.run_with(&s.core(), &control, &s.hpa(), NOW);
    assert!(
        out.result
            .clone()
            .unwrap_err()
            .starts_with("failed to rescale ReplicationController/test-namespace/test-rc: ")
    );
    assert!(out.scale_updates.is_empty());
    assert!(out.has_condition("AbleToScale", "False", "FailedUpdateScale"));
    assert!(out.has_condition("ScalingActive", "True", "ValidMetricFound"));
    assert_eq!(out.events[0].reason, "FailedRescale");
    // `desiredReplicas` keeps its previous value.
    assert_eq!(out.status.unwrap().status.desired_replicas, 3);
}

#[test]
fn test_hpa_rescale_with_successful_conflict_retry() {
    let s = cpu(1, 5, 3, 100, &[150, 150, 150], &[100, 100, 100]);
    let control = s.control();
    control.update_errs.lock().unwrap().push_back(status_err(
        409,
        "Conflict",
        "the object has been modified",
    ));
    let out = s.run_with(&s.core(), &control, &s.hpa(), NOW);
    assert_eq!(out.result, Ok(()));
    assert_eq!(out.scale_updates, vec![5]);
    assert!(out.has_condition("AbleToScale", "True", "SucceededRescale"));
}

/// Astra R5 P1-6: an operator scaling the target to zero concurrently (the
/// cause of the `409` on the HPA's `/scale` write) is preserved: the retry
/// sees the refreshed `spec.replicas == 0`, aborts the blind write of the
/// pre-conflict decision and recomputes from the fresh `Scale`
/// (`ScalingDisabled`, `desiredReplicas == 0`). Any other concurrent
/// replica change is likewise recomputed rather than overwritten.
#[test]
fn r6_p1_6_conflict_retry_preserves_concurrent_operator_scale_to_zero() {
    let s = cpu(1, 5, 3, 100, &[150, 150, 150], &[100, 100, 100]);
    let control = s.control();
    control.update_errs.lock().unwrap().push_back(status_err(
        409,
        "Conflict",
        "the object has been modified",
    ));
    *control.concurrent_spec_replicas.lock().unwrap() = Some(0);
    let out = s.run_with(&s.core(), &control, &s.hpa(), NOW);
    assert_eq!(out.result, Ok(()));
    assert!(
        out.scale_updates.is_empty(),
        "the pre-conflict decision must NOT be re-applied: {:?}",
        out.scale_updates
    );
    assert_eq!(
        *control.spec_replicas.lock().unwrap(),
        0,
        "the operator's scale to zero must be preserved"
    );
    assert!(out.has_condition("ScalingActive", "False", "ScalingDisabled"));
    let status = out.status.as_ref().unwrap();
    assert_eq!(status.status.desired_replicas, 0);
    assert_eq!(status.status.current_replicas, 0);
    assert!(
        out.events.iter().all(|e| e.reason != "SuccessfulRescale"),
        "the aborted pass's events are discarded: {:?}",
        out.events
    );

    // A concurrent change to another non-zero count is recomputed from the
    // fresh `Scale` too (here: 4 replicas at 150% -> clamped to max 5).
    let control = s.control();
    control.update_errs.lock().unwrap().push_back(status_err(
        409,
        "Conflict",
        "the object has been modified",
    ));
    *control.concurrent_spec_replicas.lock().unwrap() = Some(4);
    let out = s.run_with(&s.core(), &control, &s.hpa(), NOW);
    assert_eq!(out.result, Ok(()));
    assert_eq!(out.scale_updates, vec![5]);
    assert_eq!(out.status.as_ref().unwrap().status.current_replicas, 4);
}

#[test]
fn test_stabilize_downscale() {
    // The recommendation of 4 one minute ago holds the target at 4 although
    // the metrics now ask for 2; the one of 10 is outside the window.
    let s = Scenario {
        recommendations: Some(vec![rec(10, 10), rec(4, 1)]),
        spec_replicas: 4,
        status_replicas: 4,
        ..cpu(1, 5, 4, 100, &[50, 50, 50], &[100, 100, 100])
    };
    let core = s.core();
    let out = s.run_with(&core, &s.control(), &s.hpa(), NOW);
    assert_eq!(out.result, Ok(()));
    assert!(out.scale_updates.is_empty());
    assert_eq!(out.status.as_ref().unwrap().status.desired_replicas, 4);
    assert!(out.has_condition("AbleToScale", "True", "ScaleDownStabilized"));
    // The outdated slot was reused: the log does not grow without bound.
    assert_eq!(core.state().recommendations[KEY].len(), 2);
    // Once the window (5 minutes) has passed the scale-down goes through.
    let out = s.run_with(&core, &s.control(), &s.hpa(), NOW + 301_000_000_000);
    assert_eq!(out.scale_updates, vec![2]);
    assert_eq!(
        out.events.last().unwrap().message,
        "New size: 2; reason: All metrics below target"
    );
}

#[test]
fn test_avoid_unnecessary_updates() {
    let s = cpu(2, 6, 3, 30, &[300, 300, 300], &[1000, 1000, 1000]);
    let core = s.core();
    // The first sync records the conditions and current metrics; a second
    // sync over the resulting object computes the same status and writes
    // nothing.
    let first = s.run_with(&core, &s.control(), &s.hpa(), NOW);
    assert_eq!(first.status_writes, 1);
    assert!(first.scale_updates.is_empty());
    let stored = first.status.unwrap();
    let second = s.run_with(&core, &s.control(), &stored, NOW + 15_000_000_000);
    assert_eq!(second.result, Ok(()));
    assert_eq!(second.status_writes, 0);
}

#[test]
fn test_no_scale_down_one_metric_invalid() {
    let out = Scenario {
        metrics_target: vec![MetricSpec {
            type_: "CheddarResource".to_owned(),
            ..MetricSpec::default()
        }],
        recommendations: Some(Vec::new()),
        ..cpu(1, 5, 5, 50, &[100, 300, 500, 250, 250], &[1000; 5])
    }
    .run();
    assert!(out.result.is_err());
    assert!(out.scale_updates.is_empty());
    assert!(out.has_condition("AbleToScale", "True", "SucceededGetScale"));
    assert!(out.has_condition("ScalingActive", "False", "InvalidMetricSourceType"));
    assert_eq!(out.status.unwrap().status.desired_replicas, 5);
}

#[test]
fn test_scale_up_one_metric_empty() {
    // The CPU metric asks for more replicas; the external one has no data.
    let out = Scenario {
        metrics_target: vec![external_metric("qps", None, Some(100_000))],
        metrics: FakeMetrics {
            empty: vec!["qps".to_owned()],
            ..FakeMetrics::default()
        },
        ..cpu(2, 6, 3, 30, &[300, 400, 500], &[1000, 1000, 1000])
    }
    .run();
    // The scale-up goes through; the sync still reports the invalid metric.
    assert_eq!(out.scale_updates, vec![4]);
    assert!(out.result.clone().unwrap_err().starts_with("invalid metrics (1 invalid out of 2), first error is: failed to get qps external metric value"));
    assert!(out.has_condition("ScalingActive", "True", "ValidMetricFound"));
}

/// Per-HPA state is dropped with the HPA (`deleteHPA`).
#[test]
fn forget_drops_all_state() {
    let s = Scenario {
        scale_up_rules: Some(rules([0, 0, 700, 60, 0])),
        ..cpu(1, 100, 3, 10, &[100, 200, 300], &[100, 100, 100])
    };
    let core = s.core();
    let out = s.run_with(&core, &s.control(), &s.hpa(), NOW);
    assert_eq!(out.scale_updates, vec![24]);
    assert_eq!(core.tracked(), 1);
    core.forget("test-namespace", "test-hpa");
    assert_eq!(core.tracked(), 0);
}

/// R2 P1-1: an Object metric describing a `Namespace` must always query the
/// HPA's own namespace (`namespaces/<hpa-ns>/metrics/<metric>`), never
/// `describedObject.name` (which could cross into another namespace).
#[test]
fn r2_p1_1_namespace_object_metric_uses_hpa_namespace() {
    use super::metrics::{MetricsClient as _, MetricsFetch, MetricsQuery, RestMetricsClient};
    use crate::registry::ResourceRegistry;

    let seen = Arc::new(Mutex::new(Vec::<MetricsQuery>::new()));
    let seen_cb = Arc::clone(&seen);
    let fetch = MetricsFetch::new(move |q: MetricsQuery| {
        seen_cb.lock().unwrap().push(q.clone());
        let val = if q.path == "namespaces/ns-a/metrics/qps" {
            serde_json::json!({ "value": "12" })
        } else {
            serde_json::json!({ "value": "999" })
        };
        Box::pin(async move { Ok(vec![val]) })
    });
    let client = RestMetricsClient::new(fetch, ResourceRegistry::builtin());
    let obj = CrossVersionObjectReference {
        kind: "Namespace".to_owned(),
        name: "ns-b".to_owned(),
        api_version: "v1".to_owned(),
    };
    let got = block_on(client.get_object_metric("qps", "ns-a", &obj, &Selector::everything()))
        .expect("object metric for Namespace should succeed");
    let queries = seen.lock().unwrap();
    assert_eq!(queries.len(), 1);
    assert_eq!(queries[0].namespace, "");
    assert_eq!(
        queries[0].path, "namespaces/ns-a/metrics/qps",
        "HPA in ns-a must not query ns-b's namespace metric"
    );
    assert_eq!(got, 12_000, "must return ns-a's metric, not ns-b's");
}

/// R2 P1-8 (client decoding): malformed quantities or invalid items in
/// external/object/raw/resource metrics must return an error (never `0`) so
/// the HPA holds replicas rather than scaling down.
#[test]
fn r2_p1_8_malformed_metrics_response_errors_and_holds_replicas() {
    use super::metrics::{MetricsClient as _, MetricsFetch, MetricsQuery, RestMetricsClient};
    use crate::registry::ResourceRegistry;

    let fetch = MetricsFetch::new(|q: MetricsQuery| {
        let items = match q.api {
            "external" => vec![serde_json::json!({ "value": "not-a-quantity" })],
            "custom" if q.path.starts_with("pods/") => {
                vec![serde_json::json!({
                    "describedObject": { "name": "p1" },
                    "timestamp": "2026-01-01T00:00:00Z",
                    "value": "bogus"
                })]
            }
            "custom" => vec![serde_json::json!({ "value": "bogus" })],
            _ => vec![serde_json::json!({
                "metadata": { "name": "p1" },
                "timestamp": "2026-01-01T00:00:00Z",
                "window": "30s",
                "containers": [{ "name": "c", "usage": { "cpu": "not-a-cpu" } }]
            })],
        };
        Box::pin(async move { Ok(items) })
    });
    let client = RestMetricsClient::new(fetch, ResourceRegistry::builtin());
    let sel = Selector::everything();
    assert!(
        block_on(client.get_external_metric("q", "default", &sel)).is_err(),
        "invalid external metric quantity must fail, not decode to 0"
    );
    assert!(
        block_on(client.get_raw_metric("q", "default", &sel, &sel)).is_err(),
        "invalid raw metric quantity must fail, not decode to 0"
    );
    let obj = CrossVersionObjectReference {
        kind: "Service".to_owned(),
        name: "svc".to_owned(),
        api_version: "v1".to_owned(),
    };
    assert!(
        block_on(client.get_object_metric("q", "default", &obj, &sel)).is_err(),
        "invalid object metric quantity must fail, not decode to 0"
    );
    assert!(
        block_on(client.get_resource_metric("cpu", "default", &sel, "")).is_err(),
        "invalid resource metric quantity must fail"
    );
}

/// R2 P1-9: a Pod with Pod-level memory requests and container-level CPU
/// requests uses the sum of the container requests for CPU. Since v1.38 the
/// Pod overhead does not count: upstream reads the container requests
/// themselves (`calculateRequests`, case "Pod-level request set only for
/// another resource: sum container requests").
#[test]
fn r2_p1_9_mixed_pod_level_memory_and_container_cpu_requests() {
    use rk_api_core::ResourceRequirements;

    let s = cpu(1, 10, 2, 50, &[500, 500], &[250, 250]);
    let mut pods = s.pods();
    for p in &mut pods {
        let mut pod = (**p).clone();
        // Pod-level memory ONLY; CPU remains on the containers (2 * 125m = 250m);
        // the 50m pod overhead is left out -> 500/250 = 200%.
        pod.0.spec.resources = Some(Box::new(ResourceRequirements {
            requests: Some(BTreeMap::from([(
                "memory".to_owned(),
                Quantity::parse("512Mi").unwrap(),
            )])),
            ..ResourceRequirements::default()
        }));
        pod.0.spec.overhead = Some(BTreeMap::from([(
            "cpu".to_owned(),
            Quantity::parse("50m").unwrap(),
        )]));
        *p = Arc::new(pod);
    }
    let calc = ReplicaCalculator {
        metrics: FakeMetrics {
            levels: vec![500, 500],
            ..FakeMetrics::default()
        },
        pods: Arc::new(move |_, _| pods.clone()),
        cpu_initialization_period: Duration::from_secs(300),
        delay_of_initial_readiness_status: Duration::from_secs(30),
    };
    let (replicas, util, _raw) = block_on(calc.get_resource_replicas(
        2,
        50,
        "cpu",
        Tolerances {
            scale_down: 0.1,
            scale_up: 0.1,
        },
        "test-namespace",
        &Selector::everything(),
        "",
        NOW,
    ))
    .expect("mixed pod-level memory + container-level CPU requests must succeed");
    // Usage 500m per pod / request 250m = 200% utilization; target 50% -> 2 * 200/50 = 8.
    assert_eq!(util, 200);
    assert_eq!(replicas, 8);
}

/// R2 P2-3: `RestMetricsClient` discovers a `v1beta1`-only custom metrics
/// adapter instead of hardcoding `v1beta2`.
#[test]
fn r2_p2_3_custom_metrics_client_discovers_v1beta1_adapter() {
    use super::metrics::{
        MetricsClient as _, MetricsFetch, MetricsQuery, RestMetricsClient,
        select_custom_metrics_version,
    };
    use crate::registry::ResourceRegistry;

    let v1beta1_doc = serde_json::json!({
        "kind": "APIGroup",
        "name": "custom.metrics.k8s.io",
        "preferredVersion": { "version": "v1beta1" },
        "versions": [{ "version": "v1beta1" }]
    });
    assert_eq!(select_custom_metrics_version(&v1beta1_doc), Ok("v1beta1"));

    let v1beta2_doc = serde_json::json!({
        "kind": "APIGroup",
        "name": "custom.metrics.k8s.io",
        "preferredVersion": { "version": "v1beta2" },
        "versions": [{ "version": "v1beta2" }, { "version": "v1beta1" }]
    });
    assert_eq!(select_custom_metrics_version(&v1beta2_doc), Ok("v1beta2"));

    let seen = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let seen_cb = Arc::clone(&seen);
    let fetch = MetricsFetch::new(move |q: MetricsQuery| {
        seen_cb.lock().unwrap().push(q.version);
        Box::pin(async move {
            Ok(vec![serde_json::json!({
                "describedObject": { "name": "p1" },
                "timestamp": "2026-01-01T00:00:00Z",
                "value": "42"
            })])
        })
    })
    .with_custom_version_discovery(move || {
        let doc = v1beta1_doc.clone();
        Box::pin(async move { select_custom_metrics_version(&doc) })
    });
    let client = RestMetricsClient::new(fetch, ResourceRegistry::builtin());
    let sel = Selector::everything();
    let raw = block_on(client.get_raw_metric("rps", "default", &sel, &sel)).unwrap();
    assert_eq!(raw["p1"].value, 42_000);
    let obj = CrossVersionObjectReference {
        kind: "Service".to_owned(),
        name: "web".to_owned(),
        api_version: "v1".to_owned(),
    };
    let val = block_on(client.get_object_metric("rps", "default", &obj, &sel)).unwrap();
    assert_eq!(val, 42_000);
    assert_eq!(*seen.lock().unwrap(), vec!["v1beta1", "v1beta1"]);
}

/// R3b P1-6: malformed typed fields (`timestamp`, `window`, `windowSeconds`)
/// in external and resource metrics responses must be strictly rejected so the
/// HPA holds current replicas instead of downscaling on valid low values.
#[test]
fn r3b_p1_6_malformed_timestamp_and_window_rejected_and_hpa_holds_replicas() {
    use super::metrics::{MetricsClient as _, MetricsFetch, MetricsQuery, RestMetricsClient};
    use crate::registry::ResourceRegistry;

    // Helper: run an HPA currently at 5 replicas against a `RestMetricsClient`
    // backed by `fetch` (stabilization window 0 so any accepted low sample
    // would immediately downscale to 1).
    let run_hpa = |scenario: Scenario, fetch: MetricsFetch| -> Outcome {
        let pods = scenario.pods();
        let calc = ReplicaCalculator {
            metrics: RestMetricsClient::new(fetch, ResourceRegistry::builtin()),
            pods: Arc::new(move |_, _| pods.clone()),
            cpu_initialization_period: Duration::from_secs(2 * 60),
            delay_of_initial_readiness_status: Duration::from_secs(10),
        };
        let core = Horizontal::new(calc);
        core.track("test-namespace", "test-hpa");
        core.state()
            .recommendations
            .insert(KEY.to_owned(), Vec::new());
        let control = scenario.control();
        let hpa = scenario.hpa();
        let mut events = Vec::new();
        let result = block_on(core.reconcile_autoscaler(&control, &hpa, NOW, &mut events));
        let statuses = control.status_updates.lock().unwrap();
        Outcome {
            result,
            scale_updates: control.scale_updates.lock().unwrap().clone(),
            status: statuses.last().cloned(),
            status_writes: statuses.len(),
            events,
        }
    };

    // (a) External metric with valid low `value` ("100m" vs target "1000m",
    // ratio 0.1 -> ceil(5 * 0.1) = 1) + malformed `timestamp` -> MUST reject & hold 5!
    let ext_scenario = Scenario {
        min_replicas: 1,
        max_replicas: 10,
        spec_replicas: 5,
        status_replicas: 5,
        metrics_target: vec![external_metric("qps", Some(1000), None)],
        ..Scenario::default()
    };
    let bad_ext_ts = MetricsFetch::new(|_: MetricsQuery| {
        Box::pin(async move {
            Ok(vec![serde_json::json!({
                "metricName": "qps",
                "timestamp": "not-a-timestamp",
                "value": "100m"
            })])
        })
    });
    let out = run_hpa(ext_scenario.clone(), bad_ext_ts);
    assert!(
        out.result.is_err(),
        "external metric with malformed timestamp must error"
    );
    assert!(
        out.scale_updates.is_empty(),
        "HPA must not downscale on external metric with malformed timestamp: {:?}",
        out.scale_updates
    );
    assert_eq!(out.status.as_ref().unwrap().status.desired_replicas, 5);
    assert!(out.has_condition("ScalingActive", "False", "FailedGetExternalMetric"));

    // Sanity: same low external metric with a valid RFC3339 timestamp DOES scale down 5 -> 1.
    let good_ext = MetricsFetch::new(|_: MetricsQuery| {
        Box::pin(async move {
            Ok(vec![serde_json::json!({
                "metricName": "qps",
                "timestamp": "2026-01-01T00:00:00Z",
                "value": "100m"
            })])
        })
    });
    let out_good = run_hpa(ext_scenario, good_ext);
    assert_eq!(out_good.result, Ok(()));
    assert_eq!(out_good.scale_updates, vec![1]);

    // (b) Resource metric with valid low CPU ("10m" vs 1000m request, 50% target,
    // which would downscale 5 -> 1) + malformed `timestamp` OR malformed `window`
    // -> MUST reject & hold 5!
    let res_scenario = Scenario {
        min_replicas: 1,
        max_replicas: 10,
        spec_replicas: 5,
        status_replicas: 5,
        cpu_target: 50,
        reported_cpu_requests: Some(vec![1000; 5]),
        ..Scenario::default()
    };
    for (label, ts, win) in [
        (
            "bad_timestamp_str",
            serde_json::json!("not-a-timestamp"),
            serde_json::json!("30s"),
        ),
        (
            "bad_timestamp_num",
            serde_json::json!(12345),
            serde_json::json!("30s"),
        ),
        (
            "bad_window_str",
            serde_json::json!("2026-01-01T00:00:00Z"),
            serde_json::json!("bogus"),
        ),
        (
            "bad_window_no_unit",
            serde_json::json!("2026-01-01T00:00:00Z"),
            serde_json::json!("30"),
        ),
        (
            "bad_window_neg",
            serde_json::json!("2026-01-01T00:00:00Z"),
            serde_json::json!("-5s"),
        ),
        (
            "bad_window_num",
            serde_json::json!("2026-01-01T00:00:00Z"),
            serde_json::json!(30),
        ),
    ] {
        let fetch = MetricsFetch::new(move |_: MetricsQuery| {
            let ts = ts.clone();
            let win = win.clone();
            Box::pin(async move {
                Ok((0..5)
                    .map(|i| {
                        serde_json::json!({
                            "metadata": { "name": format!("test-pod-{i}") },
                            "timestamp": ts,
                            "window": win,
                            "containers": [
                                { "name": "container1", "usage": { "cpu": "5m" } },
                                { "name": "container2", "usage": { "cpu": "5m" } }
                            ]
                        })
                    })
                    .collect())
            })
        });
        let out = run_hpa(res_scenario.clone(), fetch);
        assert!(out.result.is_err(), "{label}: must error");
        assert!(
            out.scale_updates.is_empty(),
            "{label}: HPA must hold 5 replicas, got {:?}",
            out.scale_updates
        );
        assert_eq!(
            out.status.as_ref().unwrap().status.desired_replicas,
            5,
            "{label}"
        );
        assert!(
            out.has_condition("ScalingActive", "False", "FailedGetResourceMetric"),
            "{label}"
        );
    }
    // Sanity: same low resource metric with valid timestamp & window DOES scale down 5 -> 1.
    let good_res = MetricsFetch::new(|_: MetricsQuery| {
        Box::pin(async move {
            Ok((0..5)
                .map(|i| {
                    serde_json::json!({
                        "metadata": { "name": format!("test-pod-{i}") },
                        "timestamp": "2026-01-01T00:00:00Z",
                        "window": "30s",
                        "containers": [
                            { "name": "container1", "usage": { "cpu": "5m" } },
                            { "name": "container2", "usage": { "cpu": "5m" } }
                        ]
                    })
                })
                .collect())
        })
    });
    let out_res_good = run_hpa(res_scenario, good_res);
    assert_eq!(out_res_good.result, Ok(()));
    assert_eq!(out_res_good.scale_updates, vec![1]);

    // (c) Direct decoder checks for raw/object/external malformed `window`/`windowSeconds` & `timestamp`.
    let bad_custom = MetricsFetch::new(|q: MetricsQuery| {
        let item = match q.api {
            "external" => serde_json::json!({
                "metricName": "q",
                "timestamp": "2026-01-01T00:00:00Z",
                "window": "thirty",
                "value": "1"
            }),
            _ => serde_json::json!({
                "describedObject": { "name": "p1" },
                "timestamp": "bad-ts",
                "windowSeconds": -1,
                "value": "1"
            }),
        };
        Box::pin(async move { Ok(vec![item]) })
    });
    let client = RestMetricsClient::new(bad_custom, ResourceRegistry::builtin());
    let sel = Selector::everything();
    assert!(block_on(client.get_external_metric("q", "default", &sel)).is_err());
    assert!(block_on(client.get_raw_metric("q", "default", &sel, &sel)).is_err());
    let obj = CrossVersionObjectReference {
        kind: "Service".to_owned(),
        name: "svc".to_owned(),
        api_version: "v1".to_owned(),
    };
    assert!(block_on(client.get_object_metric("q", "default", &obj, &sel)).is_err());
}

/// Astra R3 P1-4: strictly select the wire JSON field name for `WindowSeconds`
/// by API and version (`"window"` on `external.metrics.k8s.io/v1beta1` and
/// `custom.metrics.k8s.io/v1beta1`; `"windowSeconds"` on
/// `custom.metrics.k8s.io/v1beta2`) and enforce signed `i64` bounds so malformed
/// adapter replies never drive HPA downscaling.
#[test]
fn r4_p1_4_metrics_window_field_strictly_matches_api_version() {
    use super::metrics::{MetricsClient as _, MetricsFetch, MetricsQuery, RestMetricsClient};
    use crate::registry::ResourceRegistry;

    let run_hpa = |scenario: Scenario, fetch: MetricsFetch| -> Outcome {
        let pods = scenario.pods();
        let calc = ReplicaCalculator {
            metrics: RestMetricsClient::new(fetch, ResourceRegistry::builtin()),
            pods: Arc::new(move |_, _| pods.clone()),
            cpu_initialization_period: Duration::from_secs(2 * 60),
            delay_of_initial_readiness_status: Duration::from_secs(10),
        };
        let core = Horizontal::new(calc);
        core.track("test-namespace", "test-hpa");
        core.state()
            .recommendations
            .insert(KEY.to_owned(), Vec::new());
        let control = scenario.control();
        let hpa = scenario.hpa();
        let mut events = Vec::new();
        let result = block_on(core.reconcile_autoscaler(&control, &hpa, NOW, &mut events));
        let statuses = control.status_updates.lock().unwrap();
        Outcome {
            result,
            scale_updates: control.scale_updates.lock().unwrap().clone(),
            status: statuses.last().cloned(),
            status_writes: statuses.len(),
            events,
        }
    };

    let malformed_values: &[(&str, serde_json::Value)] = &[
        ("string", serde_json::json!("thirty")),
        ("bool", serde_json::json!(true)),
        ("float", serde_json::json!(30.5)),
        ("negative", serde_json::json!(-1)),
        (
            "out_of_i64_range",
            serde_json::json!(9_223_372_036_854_775_808u64),
        ),
    ];

    // 1. `external.metrics.k8s.io/v1beta1` uses JSON `"window"`.
    let ext_scenario = Scenario {
        min_replicas: 1,
        max_replicas: 10,
        spec_replicas: 5,
        status_replicas: 5,
        metrics_target: vec![external_metric("qps", Some(1000), None)],
        ..Scenario::default()
    };
    for (label, bad_val) in malformed_values {
        let bad_val = bad_val.clone();
        let fetch = MetricsFetch::new(move |_: MetricsQuery| {
            let v = bad_val.clone();
            Box::pin(async move {
                Ok(vec![serde_json::json!({
                    "metricName": "qps",
                    "timestamp": "2026-01-01T00:00:00Z",
                    "window": v,
                    "value": "100m"
                })])
            })
        });
        let out = run_hpa(ext_scenario.clone(), fetch);
        assert!(out.result.is_err(), "external v1beta1 {label}: must reject");
        assert!(
            out.scale_updates.is_empty(),
            "external v1beta1 {label}: HPA must hold 5 replicas, got {:?}",
            out.scale_updates
        );
        assert_eq!(out.status.as_ref().unwrap().status.desired_replicas, 5);
        assert!(out.has_condition("ScalingActive", "False", "FailedGetExternalMetric"));
    }
    let valid_ext = MetricsFetch::new(|_: MetricsQuery| {
        Box::pin(async move {
            Ok(vec![serde_json::json!({
                "metricName": "qps",
                "timestamp": "2026-01-01T00:00:00Z",
                "window": 30,
                "value": "100m"
            })])
        })
    });
    let out_ext_ok = run_hpa(ext_scenario, valid_ext);
    assert_eq!(out_ext_ok.result, Ok(()));
    assert_eq!(out_ext_ok.scale_updates, vec![1]);

    // 2. `custom.metrics.k8s.io/v1beta1` (`"window"`) AND
    //    `custom.metrics.k8s.io/v1beta2` (`"windowSeconds"`).
    let sel = Selector::everything();
    let obj_ref = CrossVersionObjectReference {
        kind: "Service".to_owned(),
        name: "web".to_owned(),
        api_version: "v1".to_owned(),
    };
    let pods_scenario = Scenario {
        min_replicas: 1,
        max_replicas: 10,
        spec_replicas: 5,
        status_replicas: 5,
        metrics_target: vec![pods_metric("rps", 1000)],
        ..Scenario::default()
    };

    for (version, field) in [("v1beta1", "window"), ("v1beta2", "windowSeconds")] {
        for (label, bad_val) in malformed_values {
            let bad_val = bad_val.clone();
            let make_fetch = || {
                let v = bad_val.clone();
                MetricsFetch::new(move |_: MetricsQuery| {
                    let v = v.clone();
                    Box::pin(async move {
                        let items: Vec<serde_json::Value> = (0..5)
                            .map(|i| {
                                let mut m = serde_json::json!({
                                    "describedObject": { "name": format!("test-pod-{i}") },
                                    "timestamp": "2026-01-01T00:00:00Z",
                                    "value": "100m"
                                });
                                m.as_object_mut()
                                    .unwrap()
                                    .insert(field.to_owned(), v.clone());
                                m
                            })
                            .collect();
                        Ok(items)
                    })
                })
                .with_custom_version_discovery(move || Box::pin(async move { Ok(version) }))
            };

            // Full HPA reconcile must reject and hold 5 replicas (no downscale to 1).
            let out = run_hpa(pods_scenario.clone(), make_fetch());
            assert!(
                out.result.is_err(),
                "custom {version} pods {label}: must reject"
            );
            assert!(
                out.scale_updates.is_empty(),
                "custom {version} pods {label}: HPA must hold 5 replicas"
            );
            assert_eq!(out.status.as_ref().unwrap().status.desired_replicas, 5);
            assert!(out.has_condition("ScalingActive", "False", "FailedGetPodsMetric"));

            // Object metric must also reject the exact version's malformed field.
            let obj_v = bad_val.clone();
            let obj_fetch = MetricsFetch::new(move |_: MetricsQuery| {
                let v = obj_v.clone();
                Box::pin(async move {
                    let mut m = serde_json::json!({
                        "describedObject": { "name": "web" },
                        "timestamp": "2026-01-01T00:00:00Z",
                        "value": "100m"
                    });
                    m.as_object_mut().unwrap().insert(field.to_owned(), v);
                    Ok(vec![m])
                })
            })
            .with_custom_version_discovery(move || Box::pin(async move { Ok(version) }));
            let obj_client = RestMetricsClient::new(obj_fetch, ResourceRegistry::builtin());
            assert!(
                block_on(obj_client.get_object_metric("rps", "default", &obj_ref, &sel)).is_err(),
                "custom {version} object {label}: must reject"
            );
        }

        // Valid integer on the version's wire field succeeds and parses exact Duration.
        let ok_fetch = MetricsFetch::new(move |_: MetricsQuery| {
            Box::pin(async move {
                let mut m = serde_json::json!({
                    "describedObject": { "name": "test-pod-0" },
                    "timestamp": "2026-01-01T00:00:00Z",
                    "value": "100m"
                });
                m.as_object_mut()
                    .unwrap()
                    .insert(field.to_owned(), serde_json::json!(45));
                Ok(vec![m])
            })
        })
        .with_custom_version_discovery(move || Box::pin(async move { Ok(version) }));
        let client = RestMetricsClient::new(ok_fetch, ResourceRegistry::builtin());
        let raw = block_on(client.get_raw_metric("rps", "default", &sel, &sel))
            .expect("valid custom metric window must parse");
        assert_eq!(raw["test-pod-0"].window, Duration::from_secs(45));
        assert_eq!(raw["test-pod-0"].value, 100);
        let obj_val = block_on(client.get_object_metric("rps", "default", &obj_ref, &sel))
            .expect("valid custom object metric window must parse");
        assert_eq!(obj_val, 100);
    }
}

/// Regression: after a transient external-metrics timeout (`FailedGetExternalMetric`),
/// the next HPA reconcile against KEDA's `ExternalMetricValueList` payload
/// (`metricLabels: null`, integer string `value`) must recover to
/// `ScalingActive=True` and scale `1 -> 2`.
#[test]
fn external_metric_recovers_after_transient_timeout_with_keda_payload() {
    use super::metrics::{MetricsFetch, MetricsQuery, RestMetricsClient};
    use crate::registry::ResourceRegistry;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let scenario = Scenario {
        min_replicas: 1,
        max_replicas: 5,
        spec_replicas: 1,
        status_replicas: 1,
        metrics_target: vec![external_metric("s0-cron-utc-0000-2359", None, Some(1000))],
        ..Scenario::default()
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_cb = Arc::clone(&calls);
    let fetch = MetricsFetch::new(move |_: MetricsQuery| {
        let attempt = calls_cb.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            if attempt == 0 {
                Err("context deadline exceeded".to_owned())
            } else {
                Ok(vec![serde_json::json!({
                    "metricName": "s0-cron-utc-0000-2359",
                    "metricLabels": null,
                    "timestamp": "2026-01-01T00:00:15Z",
                    "value": "2"
                })])
            }
        })
    });

    let pods = scenario.pods();
    let calc = ReplicaCalculator {
        metrics: RestMetricsClient::new(fetch, ResourceRegistry::builtin()),
        pods: Arc::new(move |_, _| pods.clone()),
        cpu_initialization_period: Duration::from_secs(2 * 60),
        delay_of_initial_readiness_status: Duration::from_secs(10),
    };
    let core = Horizontal::new(calc);
    core.track("test-namespace", "test-hpa");
    core.state()
        .recommendations
        .insert(KEY.to_owned(), Vec::new());
    let control = scenario.control();
    let hpa = scenario.hpa();

    // Sync #1: transient timeout holds replicas at 1 and sets FailedGetExternalMetric.
    let mut events_1 = Vec::new();
    let res_1 = block_on(core.reconcile_autoscaler(&control, &hpa, NOW, &mut events_1));
    assert!(res_1.is_err(), "sync #1 must report timeout error");
    assert!(
        control.scale_updates.lock().unwrap().is_empty(),
        "sync #1 must not scale on timeout"
    );
    let hpa_after_1 = control
        .status_updates
        .lock()
        .unwrap()
        .last()
        .cloned()
        .expect("sync #1 must persist status");
    assert!(
        hpa_after_1.status.conditions.iter().any(|c| {
            c.type_ == "ScalingActive"
                && c.status == "False"
                && c.reason == "FailedGetExternalMetric"
        }),
        "expected ScalingActive=False/FailedGetExternalMetric, got {:?}",
        hpa_after_1.status.conditions
    );

    // Sync #2: external metrics API recovers with KEDA payload (`metricLabels: null`, `value: "2"`).
    let mut events_2 = Vec::new();
    let t2 = NOW + 15 * 1_000_000_000;
    let res_2 = block_on(core.reconcile_autoscaler(&control, &hpa_after_1, t2, &mut events_2));
    assert_eq!(res_2, Ok(()), "sync #2 must recover cleanly");
    assert_eq!(
        *control.scale_updates.lock().unwrap(),
        vec![2],
        "sync #2 must scale 1 -> 2"
    );
    let hpa_after_2 = control
        .status_updates
        .lock()
        .unwrap()
        .last()
        .cloned()
        .expect("sync #2 must persist status");
    assert_eq!(hpa_after_2.status.desired_replicas, 2);
    assert!(
        hpa_after_2.status.conditions.iter().any(|c| {
            c.type_ == "ScalingActive" && c.status == "True" && c.reason == "ValidMetricFound"
        }),
        "expected ScalingActive=True/ValidMetricFound, got {:?}",
        hpa_after_2.status.conditions
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[path = "k138_tests.rs"]
mod k138_tests;
