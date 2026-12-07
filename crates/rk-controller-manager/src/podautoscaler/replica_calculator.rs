//! Port of upstream `pkg/controller/podautoscaler/replica_calculator.go`
//! (Kubernetes v1.37.3): from metric samples and the target's pods to a
//! replica proposal, including the handling of unready, missing and ignored
//! pods and the scale-up / scale-down tolerances.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use rk_api_autoscaling::autoscaling_v2::CrossVersionObjectReference;
use rk_api_core::Pod;
use rk_api_meta::LabelSelector as MetaLabelSelector;
use rk_meta_soa::LabelSelector as Selector;

use super::metrics::{
    MetricsClient, Nanos, PodMetric, PodMetricsInfo, get_metric_usage_ratio,
    get_resource_utilization_ratio, go_label_selector, label_selector_as_selector, time_nanos,
};
use crate::resource::Kube;
use crate::util::is_pod_ready;

/// `--horizontal-pod-autoscaler-tolerance` default.
pub const DEFAULT_TOLERANCE: f64 = 0.1;
/// `--horizontal-pod-autoscaler-cpu-initialization-period` default.
pub const DEFAULT_CPU_INITIALIZATION_PERIOD: Duration = Duration::from_secs(5 * 60);
/// `--horizontal-pod-autoscaler-initial-readiness-delay` default.
pub const DEFAULT_INITIAL_READINESS_DELAY: Duration = Duration::from_secs(30);

/// Scale-down / scale-up tolerances (`Tolerances`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Tolerances {
    /// Tolerance below the target.
    pub scale_down: f64,
    /// Tolerance above the target.
    pub scale_up: f64,
}

impl Tolerances {
    /// Whether `usage_ratio` needs no scaling.
    #[must_use]
    pub fn is_within(self, usage_ratio: f64) -> bool {
        (1.0 - self.scale_down) <= usage_ratio && usage_ratio <= (1.0 + self.scale_up)
    }
}

/// The pods of one namespace matching a selector (the pod informer's
/// lister in the controller, a fixture in tests).
pub type PodLister = Arc<dyn Fn(&str, &Selector) -> Vec<Arc<Kube<Pod>>> + Send + Sync>;

/// `ReplicaCalculator`.
pub struct ReplicaCalculator<M> {
    /// Metrics access.
    pub metrics: M,
    /// Pod lister.
    pub pods: PodLister,
    /// `cpuInitializationPeriod`.
    pub cpu_initialization_period: Duration,
    /// `delayOfInitialReadinessStatus`.
    pub delay_of_initial_readiness_status: Duration,
}

const NO_PODS: &str = "no pods returned by selector while calculating replica count";
const NO_POD_METRICS: &str = "did not receive metrics for targeted pods (pods might be unready)";

// Go float -> int32 conversions of in-range values truncate; `ceil` first.
#[allow(clippy::cast_possible_truncation)]
fn ceil_i32(v: f64) -> i32 {
    v.ceil() as i32
}

#[allow(clippy::cast_precision_loss)]
fn f(v: i64) -> f64 {
    v as f64
}

#[allow(clippy::cast_precision_loss)]
fn count(n: usize) -> f64 {
    n as f64
}

struct Groups {
    ready: usize,
    unready: BTreeSet<String>,
    missing: BTreeSet<String>,
    ignored: BTreeSet<String>,
}

fn nanos(d: Duration) -> Nanos {
    Nanos::try_from(d.as_nanos()).unwrap_or(Nanos::MAX)
}

/// `groupPods`.
fn group_pods(
    pods: &[Arc<Kube<Pod>>],
    metrics: &PodMetricsInfo,
    resource: &str,
    cpu_initialization_period: Duration,
    delay_of_initial_readiness_status: Duration,
    now: Nanos,
) -> Groups {
    let mut g = Groups {
        ready: 0,
        unready: BTreeSet::new(),
        missing: BTreeSet::new(),
        ignored: BTreeSet::new(),
    };
    for pod in pods {
        let pod = &pod.0;
        let name = &pod.metadata.name;
        if pod.metadata.deletion_timestamp.is_some() || pod.status.phase == "Failed" {
            g.ignored.insert(name.clone());
            continue;
        }
        // Pending pods are unready.
        if pod.status.phase == "Pending" {
            g.unready.insert(name.clone());
            continue;
        }
        // Pods missing metrics.
        let Some(metric) = metrics.get(name) else {
            g.missing.insert(name.clone());
            continue;
        };
        // Unready pods are ignored (CPU only).
        if resource == "cpu" {
            let condition = pod.status.conditions.iter().find(|c| c.type_ == "Ready");
            let unready = match (condition, pod.status.start_time.as_ref()) {
                (Some(condition), Some(start)) => {
                    let start = time_nanos(start);
                    let transition = time_nanos(&condition.last_transition_time);
                    if start + nanos(cpu_initialization_period) > now {
                        // Within the initialization period: ignore the
                        // sample if the pod is unready or the sample was
                        // (partly) collected before it became ready.
                        condition.status == "False"
                            || metric.timestamp < transition + nanos(metric.window)
                    } else {
                        // Afterwards: unready only if it has never been
                        // ready.
                        condition.status == "False"
                            && start + nanos(delay_of_initial_readiness_status) > transition
                    }
                }
                _ => true,
            };
            if unready {
                g.unready.insert(name.clone());
                continue;
            }
        }
        g.ready += 1;
    }
    g
}

/// Upstream `resourcehelpers.IsSupportedPodLevelResource`.
fn is_supported_pod_level_resource(name: &str) -> bool {
    name == "cpu" || name == "memory" || name.starts_with("hugepages-")
}

/// Upstream `resourcehelpers.IsPodLevelRequestsSet`.
fn is_pod_level_requests_set(pod: &Pod) -> bool {
    pod.spec
        .resources
        .as_deref()
        .and_then(|r| r.requests.as_ref())
        .is_some_and(|reqs| reqs.keys().any(|k| is_supported_pod_level_resource(k)))
}

fn add_resource_map(
    dst: &mut BTreeMap<String, i64>,
    src: &BTreeMap<String, rk_api_meta::wellknown::Quantity>,
) {
    for (k, q) in src {
        let v = q.as_milli_i64().unwrap_or(i64::MAX);
        dst.entry(k.clone())
            .and_modify(|e| *e = e.saturating_add(v))
            .or_insert(v);
    }
}

fn add_milli_map(dst: &mut BTreeMap<String, i64>, src: &BTreeMap<String, i64>) {
    for (k, &v) in src {
        dst.entry(k.clone())
            .and_modify(|e| *e = e.saturating_add(v))
            .or_insert(v);
    }
}

fn max_milli_map(dst: &mut BTreeMap<String, i64>, src: &BTreeMap<String, i64>) {
    for (k, &v) in src {
        dst.entry(k.clone())
            .and_modify(|e| *e = (*e).max(v))
            .or_insert(v);
    }
}

/// Upstream `resourcehelpers.AggregateContainerRequests` + `PodRequests`
/// (`staging/src/k8s.io/component-helpers/resource/helpers.go:152`):
/// aggregates container + sidecar/init requests, overlays every specified
/// supported pod-level resource, then adds `pod.spec.overhead`.
fn effective_pod_requests(pod: &Pod) -> BTreeMap<String, i64> {
    let mut result = BTreeMap::new();
    for c in pod.spec.containers.iter().flatten() {
        if let Some(reqs) = &c.resources.requests {
            add_resource_map(&mut result, reqs);
        }
    }
    let mut restartable_init = BTreeMap::new();
    let mut init_max = BTreeMap::new();
    for c in &pod.spec.init_containers {
        let mut c_reqs = BTreeMap::new();
        if let Some(reqs) = &c.resources.requests {
            add_resource_map(&mut c_reqs, reqs);
        }
        if c.restart_policy.as_deref() == Some("Always") {
            add_milli_map(&mut result, &c_reqs);
            add_milli_map(&mut restartable_init, &c_reqs);
            max_milli_map(&mut init_max, &restartable_init);
        } else {
            add_milli_map(&mut c_reqs, &restartable_init);
            max_milli_map(&mut init_max, &c_reqs);
        }
    }
    max_milli_map(&mut result, &init_max);

    if let Some(pod_reqs) = pod
        .spec
        .resources
        .as_deref()
        .and_then(|r| r.requests.as_ref())
    {
        for (k, q) in pod_reqs {
            if is_supported_pod_level_resource(k) {
                result.insert(k.clone(), q.as_milli_i64().unwrap_or(i64::MAX));
            }
        }
    }
    if let Some(overhead) = &pod.spec.overhead {
        add_resource_map(&mut result, overhead);
    }
    result
}

/// `calculatePodRequestsFromContainers` / `calculatePodLevelRequests`.
fn pod_request(pod: &Pod, container: &str, resource: &str) -> Result<i64, String> {
    // `PodLevelResources` (beta, on): for whole-pod metrics when any supported
    // pod-level request is set, compute effective whole-pod requests matching
    // upstream `resourcehelpers.PodRequests`.
    if container.is_empty() && is_pod_level_requests_set(pod) {
        let effective = effective_pod_requests(pod);
        return effective.get(resource).copied().ok_or_else(|| {
            format!(
                "missing pod-level request for {resource} in Pod {}",
                pod.metadata.name
            )
        });
    }
    let sidecars = pod
        .spec
        .init_containers
        .iter()
        .filter(|c| c.restart_policy.as_deref() == Some("Always"));
    let mut request = 0i64;
    for c in pod.spec.containers.iter().flatten().chain(sidecars) {
        if container.is_empty() || container == c.name {
            let Some(q) = c.resources.requests.as_ref().and_then(|r| r.get(resource)) else {
                return Err(format!(
                    "missing request for {resource} in container {} of Pod {}",
                    c.name, pod.metadata.name
                ));
            };
            request = request.saturating_add(q.as_milli_i64().unwrap_or(i64::MAX));
        }
        if container == c.name {
            return Ok(request);
        }
    }
    if !container.is_empty() {
        return Err(format!(
            "container {container} not found in Pod {}",
            pod.metadata.name
        ));
    }
    Ok(request)
}

fn calculate_requests(
    pods: &[Arc<Kube<Pod>>],
    container: &str,
    resource: &str,
) -> Result<BTreeMap<String, i64>, String> {
    pods.iter()
        .map(|p| {
            Ok((
                p.0.metadata.name.clone(),
                pod_request(&p.0, container, resource)?,
            ))
        })
        .collect()
}

fn remove_metrics_for_pods(metrics: &mut PodMetricsInfo, pods: &BTreeSet<String>) {
    for p in pods {
        metrics.remove(p);
    }
}

fn zero(now: Nanos) -> PodMetric {
    PodMetric {
        timestamp: now,
        window: Duration::ZERO,
        value: 0,
    }
}

impl<M: MetricsClient> ReplicaCalculator<M> {
    /// `GetResourceReplicas`: `(replicas, utilization %, raw average)`.
    ///
    /// # Errors
    /// The upstream message.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_resource_replicas(
        &self,
        current_replicas: i32,
        target_utilization: i32,
        resource: &str,
        tolerances: Tolerances,
        namespace: &str,
        selector: &Selector,
        container: &str,
        now: Nanos,
    ) -> Result<(i32, i32, i64), String> {
        let mut metrics = self
            .metrics
            .get_resource_metric(resource, namespace, selector, container)
            .await
            .map_err(|e| format!("unable to get metrics for resource {resource}: {e}"))?;
        let pods = (self.pods)(namespace, selector);
        if pods.is_empty() {
            return Err(NO_PODS.to_owned());
        }
        let g = group_pods(
            &pods,
            &metrics,
            resource,
            self.cpu_initialization_period,
            self.delay_of_initial_readiness_status,
            now,
        );
        remove_metrics_for_pods(&mut metrics, &g.ignored);
        remove_metrics_for_pods(&mut metrics, &g.unready);
        if metrics.is_empty() {
            return Err(NO_POD_METRICS.to_owned());
        }
        let requests = calculate_requests(&pods, container, resource)?;
        let (usage_ratio, utilization, raw) =
            get_resource_utilization_ratio(&metrics, &requests, target_utilization)?;

        let scale_up_with_unready = !g.unready.is_empty() && usage_ratio > 1.0;
        if !scale_up_with_unready && g.missing.is_empty() {
            if tolerances.is_within(usage_ratio) {
                return Ok((current_replicas, utilization, raw));
            }
            // No unready or missing pods: scale on the ready ones.
            return Ok((ceil_i32(usage_ratio * count(g.ready)), utilization, raw));
        }
        if !g.missing.is_empty() {
            if usage_ratio < 1.0 {
                // Scale-down: missing pods count as using the target (at
                // least 100% of their request).
                let fallback = i64::from(target_utilization.max(100));
                for pod in &g.missing {
                    let request = requests.get(pod).copied().unwrap_or(0);
                    metrics.insert(
                        pod.clone(),
                        PodMetric {
                            value: request.saturating_mul(fallback) / 100,
                            ..zero(now)
                        },
                    );
                }
            } else if usage_ratio > 1.0 {
                // Scale-up: missing pods count as using nothing.
                for pod in &g.missing {
                    metrics.insert(pod.clone(), zero(now));
                }
            }
        }
        if scale_up_with_unready {
            for pod in &g.unready {
                metrics.insert(pod.clone(), zero(now));
            }
        }
        let (new_ratio, _, _) =
            get_resource_utilization_ratio(&metrics, &requests, target_utilization)?;
        if tolerances.is_within(new_ratio)
            || (usage_ratio < 1.0 && new_ratio > 1.0)
            || (usage_ratio > 1.0 && new_ratio < 1.0)
        {
            // Within tolerance now, or the direction flipped: do nothing.
            return Ok((current_replicas, utilization, raw));
        }
        let new_replicas = ceil_i32(new_ratio * count(metrics.len()));
        if (new_ratio < 1.0 && new_replicas > current_replicas)
            || (new_ratio > 1.0 && new_replicas < current_replicas)
        {
            return Ok((current_replicas, utilization, raw));
        }
        Ok((new_replicas, utilization, raw))
    }

    /// `GetRawResourceReplicas`: `(replicas, average usage)`.
    ///
    /// # Errors
    /// The upstream message.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_raw_resource_replicas(
        &self,
        current_replicas: i32,
        target_usage: i64,
        resource: &str,
        tolerances: Tolerances,
        namespace: &str,
        selector: &Selector,
        container: &str,
        now: Nanos,
    ) -> Result<(i32, i64), String> {
        let metrics = self
            .metrics
            .get_resource_metric(resource, namespace, selector, container)
            .await
            .map_err(|e| format!("unable to get metrics for resource {resource}: {e}"))?;
        self.calc_plain_metric_replicas(
            metrics,
            current_replicas,
            target_usage,
            tolerances,
            namespace,
            selector,
            resource,
            now,
        )
    }

    /// `GetMetricReplicas` (Pods metric source): `(replicas, average usage)`.
    ///
    /// # Errors
    /// The upstream message.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_metric_replicas(
        &self,
        current_replicas: i32,
        target_usage: i64,
        metric_name: &str,
        tolerances: Tolerances,
        namespace: &str,
        selector: &Selector,
        metric_selector: &Selector,
        now: Nanos,
    ) -> Result<(i32, i64), String> {
        let metrics = self
            .metrics
            .get_raw_metric(metric_name, namespace, selector, metric_selector)
            .await
            .map_err(|e| format!("unable to get metric {metric_name}: {e}"))?;
        self.calc_plain_metric_replicas(
            metrics,
            current_replicas,
            target_usage,
            tolerances,
            namespace,
            selector,
            "",
            now,
        )
    }

    /// `calcPlainMetricReplicas`.
    #[allow(clippy::too_many_arguments)]
    fn calc_plain_metric_replicas(
        &self,
        mut metrics: PodMetricsInfo,
        current_replicas: i32,
        target_usage: i64,
        tolerances: Tolerances,
        namespace: &str,
        selector: &Selector,
        resource: &str,
        now: Nanos,
    ) -> Result<(i32, i64), String> {
        let pods = (self.pods)(namespace, selector);
        if pods.is_empty() {
            return Err(NO_PODS.to_owned());
        }
        let g = group_pods(
            &pods,
            &metrics,
            resource,
            self.cpu_initialization_period,
            self.delay_of_initial_readiness_status,
            now,
        );
        remove_metrics_for_pods(&mut metrics, &g.ignored);
        remove_metrics_for_pods(&mut metrics, &g.unready);
        if metrics.is_empty() {
            return Err(NO_POD_METRICS.to_owned());
        }
        let (usage_ratio, usage) = get_metric_usage_ratio(&metrics, target_usage);
        let scale_up_with_unready = !g.unready.is_empty() && usage_ratio > 1.0;
        if !scale_up_with_unready && g.missing.is_empty() {
            if tolerances.is_within(usage_ratio) {
                return Ok((current_replicas, usage));
            }
            return Ok((ceil_i32(usage_ratio * count(g.ready)), usage));
        }
        if !g.missing.is_empty() {
            if usage_ratio < 1.0 {
                for pod in &g.missing {
                    metrics.insert(
                        pod.clone(),
                        PodMetric {
                            value: target_usage,
                            ..zero(now)
                        },
                    );
                }
            } else if usage_ratio > 1.0 {
                for pod in &g.missing {
                    metrics.insert(pod.clone(), zero(now));
                }
            }
        }
        if scale_up_with_unready {
            for pod in &g.unready {
                metrics.insert(pod.clone(), zero(now));
            }
        }
        let (new_ratio, _) = get_metric_usage_ratio(&metrics, target_usage);
        if tolerances.is_within(new_ratio)
            || (usage_ratio < 1.0 && new_ratio > 1.0)
            || (usage_ratio > 1.0 && new_ratio < 1.0)
        {
            return Ok((current_replicas, usage));
        }
        let new_replicas = ceil_i32(new_ratio * count(metrics.len()));
        if (new_ratio < 1.0 && new_replicas > current_replicas)
            || (new_ratio > 1.0 && new_replicas < current_replicas)
        {
            return Ok((current_replicas, usage));
        }
        Ok((new_replicas, usage))
    }

    /// `GetObjectMetricReplicas`: `(replicas, usage)`.
    ///
    /// # Errors
    /// The upstream message.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_object_metric_replicas(
        &self,
        current_replicas: i32,
        target_usage: i64,
        metric_name: &str,
        tolerances: Tolerances,
        namespace: &str,
        object: &CrossVersionObjectReference,
        selector: &Selector,
        metric_selector: &Selector,
    ) -> Result<(i32, i64), String> {
        let usage = self
            .object_metric(metric_name, namespace, object, metric_selector)
            .await?;
        let usage_ratio = f(usage) / f(target_usage);
        let replicas = self.usage_ratio_replica_count(
            current_replicas,
            usage_ratio,
            tolerances,
            namespace,
            selector,
        )?;
        Ok((replicas, usage))
    }

    async fn object_metric(
        &self,
        metric_name: &str,
        namespace: &str,
        object: &CrossVersionObjectReference,
        metric_selector: &Selector,
    ) -> Result<i64, String> {
        self.metrics
            .get_object_metric(metric_name, namespace, object, metric_selector)
            .await
            .map_err(|e| {
                format!(
                    "unable to get metric {metric_name} on {} {namespace}/{}: {e}",
                    object.kind, object.name
                )
            })
    }

    /// `getUsageRatioReplicaCount`.
    fn usage_ratio_replica_count(
        &self,
        current_replicas: i32,
        usage_ratio: f64,
        tolerances: Tolerances,
        namespace: &str,
        selector: &Selector,
    ) -> Result<i32, String> {
        if current_replicas == 0 {
            // Scale from zero: the ratio alone decides.
            return Ok(ceil_i32(usage_ratio));
        }
        if tolerances.is_within(usage_ratio) {
            return Ok(current_replicas);
        }
        let ready = self
            .ready_pods_count(namespace, selector)
            .map_err(|e| format!("unable to calculate ready pods: {e}"))?;
        let replicas = usage_ratio * count(ready);
        Ok(if replicas > f64::from(i32::MAX) {
            i32::MAX
        } else {
            ceil_i32(replicas)
        })
    }

    /// `getReadyPodsCount`.
    fn ready_pods_count(&self, namespace: &str, selector: &Selector) -> Result<usize, String> {
        let pods = (self.pods)(namespace, selector);
        if pods.is_empty() {
            return Err(NO_PODS.to_owned());
        }
        Ok(pods
            .iter()
            .filter(|p| p.0.status.phase == "Running" && is_pod_ready(&p.0))
            .count())
    }

    /// `GetObjectPerPodMetricReplicas`: `(replicas, per-pod usage)`.
    ///
    /// # Errors
    /// The upstream message.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_object_per_pod_metric_replicas(
        &self,
        status_replicas: i32,
        target_average_usage: i64,
        metric_name: &str,
        tolerances: Tolerances,
        namespace: &str,
        object: &CrossVersionObjectReference,
        metric_selector: &Selector,
    ) -> Result<(i32, i64), String> {
        let usage = self
            .object_metric(metric_name, namespace, object, metric_selector)
            .await?;
        let mut replicas = status_replicas;
        let usage_ratio = f(usage) / (f(target_average_usage) * f64::from(replicas));
        if !tolerances.is_within(usage_ratio) {
            // Update the number of replicas only outside the tolerance.
            replicas = ceil_i32(f(usage) / f(target_average_usage));
        }
        #[allow(clippy::cast_possible_truncation)]
        let per_pod = (f(usage) / f64::from(status_replicas)).ceil() as i64;
        Ok((replicas, per_pod))
    }

    async fn external_metric(
        &self,
        metric_name: &str,
        namespace: &str,
        metric_selector: Option<&MetaLabelSelector>,
    ) -> Result<Vec<i64>, String> {
        let selector = label_selector_as_selector(metric_selector)?;
        self.metrics
            .get_external_metric(metric_name, namespace, &selector)
            .await
            .map_err(|e| {
                format!(
                    "unable to get external metric {namespace}/{metric_name}/{}: {e}",
                    go_label_selector(metric_selector)
                )
            })
    }

    /// `GetExternalMetricReplicas` (a `Value` target): `(replicas, usage)`.
    ///
    /// # Errors
    /// The upstream message.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_external_metric_replicas(
        &self,
        current_replicas: i32,
        target_usage: i64,
        metric_name: &str,
        tolerances: Tolerances,
        namespace: &str,
        metric_selector: Option<&MetaLabelSelector>,
        pod_selector: &Selector,
    ) -> Result<(i32, i64), String> {
        let metrics = self
            .external_metric(metric_name, namespace, metric_selector)
            .await?;
        let mut usage = 0i64;
        for v in metrics {
            if v > 0 && usage > i64::MAX - v {
                usage = i64::MAX;
                break;
            }
            usage = usage.wrapping_add(v);
        }
        let usage_ratio = f(usage) / f(target_usage);
        let replicas = self.usage_ratio_replica_count(
            current_replicas,
            usage_ratio,
            tolerances,
            namespace,
            pod_selector,
        )?;
        Ok((replicas, usage))
    }

    /// `GetExternalPerPodMetricReplicas` (an `AverageValue` target):
    /// `(replicas, per-pod usage)`.
    ///
    /// # Errors
    /// The upstream message.
    pub async fn get_external_per_pod_metric_replicas(
        &self,
        status_replicas: i32,
        target_usage_per_pod: i64,
        metric_name: &str,
        tolerances: Tolerances,
        namespace: &str,
        metric_selector: Option<&MetaLabelSelector>,
    ) -> Result<(i32, i64), String> {
        let metrics = self
            .external_metric(metric_name, namespace, metric_selector)
            .await?;
        let mut usage = 0i64;
        for v in metrics {
            usage = usage.wrapping_add(v);
            if usage < 0 {
                usage = i64::MAX;
                break;
            }
        }
        let mut replicas = status_replicas;
        let usage_ratio = f(usage) / (f(target_usage_per_pod) * f64::from(replicas));
        if !tolerances.is_within(usage_ratio) {
            let result = (f(usage) / f(target_usage_per_pod)).ceil();
            replicas = if result > f64::from(i32::MAX) {
                i32::MAX
            } else {
                ceil_i32(result)
            };
        }
        #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
        let per_pod = if f(usage) >= i64::MAX as f64 {
            i64::MAX
        } else {
            (f(usage) / f64::from(status_replicas)).ceil() as i64
        };
        Ok((replicas, per_pod))
    }
}
