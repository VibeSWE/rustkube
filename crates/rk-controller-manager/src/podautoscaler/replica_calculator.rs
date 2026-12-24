//! Port of upstream `pkg/controller/podautoscaler/replica_calculator.go`
//! (Kubernetes v1.38.0): from metric samples and the target's pods to a
//! replica proposal, including the handling of unready, missing and ignored
//! pods and the scale-up / scale-down tolerances.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use rk_api_autoscaling::autoscaling_v2::CrossVersionObjectReference;
use rk_api_core::{Container, ExtraNodeAllocatableResource, Pod};
use rk_api_meta::LabelSelector as MetaLabelSelector;
use rk_api_meta::wellknown::Quantity;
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

/// `ceilToInt32`: rounds up; a float cast saturates at the `i32` range.
#[allow(clippy::cast_possible_truncation)]
pub(super) fn ceil_i32(v: f64) -> i32 {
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
        // Terminating and terminal (`IsPodTerminal`) pods.
        if pod.metadata.deletion_timestamp.is_some()
            || matches!(pod.status.phase.as_str(), "Failed" | "Succeeded")
        {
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

type Quantities = BTreeMap<String, Quantity>;

fn milli_of(list: Option<&Quantities>, resource: &str) -> Option<i64> {
    list?
        .get(resource)
        .map(|q| q.as_milli_i64().unwrap_or(i64::MAX))
}

/// The regular and restartable init containers, in `ContainerIter` order.
fn metered_containers(pod: &Pod) -> impl Iterator<Item = &Container> {
    pod.spec
        .init_containers
        .iter()
        .filter(|c| c.restart_policy.as_deref() == Some("Always"))
        .chain(pod.spec.containers.iter().flatten())
}

/// `getExtraNodeAllocatableResources`: the entry of one container, or of the
/// whole pod for an empty name.
fn extra_entry<'a>(pod: &'a Pod, container: &str) -> Option<&'a ExtraNodeAllocatableResource> {
    pod.status
        .extra_node_allocatable_resources
        .iter()
        .find(|e| e.container_name == container)
}

/// `extraNodeAllocatableRequest`: what the metered containers can access of
/// the pod's extra node allocatable resources (DRA allocations), counted
/// once. The pod-scoped part counts only up to what they can access.
fn extra_node_allocatable_request(pod: &Pod, resource: &str) -> i64 {
    let (mut container_only, mut accessible_pod_scoped) = (0i64, 0i64);
    for c in metered_containers(pod) {
        let Some(entry) = extra_entry(pod, &c.name) else {
            continue;
        };
        let request = milli_of(entry.requests.as_ref(), resource).unwrap_or(0);
        let limit = milli_of(entry.limits.as_ref(), resource).unwrap_or(0);
        container_only = container_only.saturating_add(request);
        accessible_pod_scoped =
            accessible_pod_scoped.saturating_add(limit.saturating_sub(request).max(0));
    }
    let pod_total = extra_entry(pod, "")
        .and_then(|e| milli_of(e.requests.as_ref(), resource))
        .unwrap_or(0);
    let pod_scoped = pod_total.saturating_sub(container_only).max(0);
    container_only.saturating_add(pod_scoped.min(accessible_pod_scoped))
}

/// `calculateRequests` for one pod.
fn pod_request(pod: &Pod, container: &str, resource: &str) -> Result<i64, String> {
    if container.is_empty() {
        // `podLevelRequest` (`PodLevelResources`): a pod-level request for
        // this resource is the pod's request. A container named in the HPA
        // takes precedence.
        let pod_level = pod.spec.resources.as_deref();
        if let Some(request) = pod_level.and_then(|r| milli_of(r.requests.as_ref(), resource)) {
            return Ok(request);
        }
    }
    // `calculatePodRequestsFromContainers`.
    let mut request = 0i64;
    for c in metered_containers(pod) {
        let named = container == c.name;
        if !container.is_empty() && !named {
            continue;
        }
        let spec = milli_of(c.resources.requests.as_ref(), resource);
        // An extra node allocatable resource stands in for a missing spec
        // request. The limits, because the requests leave out the pod-scoped
        // part the container can access.
        let extra = if named || spec.is_none() {
            extra_entry(pod, &c.name).and_then(|e| milli_of(e.limits.as_ref(), resource))
        } else {
            None
        };
        if spec.is_none() && extra.is_none() {
            return Err(format!(
                "missing request for {resource} in container {} of Pod {}",
                c.name, pod.metadata.name
            ));
        }
        request = request.saturating_add(spec.unwrap_or(0));
        if named {
            // Container names are unique inside the pod.
            return Ok(request.saturating_add(extra.unwrap_or(0)));
        }
    }
    if !container.is_empty() {
        return Err(format!(
            "container {container} not found in Pod {}",
            pod.metadata.name
        ));
    }
    // The pod's extra resources are added once, not per container.
    Ok(request.saturating_add(extra_node_allocatable_request(pod, resource)))
}

pub(super) fn calculate_requests(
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

/// `getPerPodReplicas`: the current count when the usage is within
/// tolerance, else the total usage over the per-pod target. With no replicas
/// the ratio is undefined, so the tolerance does not apply.
fn per_pod_replicas(
    total_usage: i64,
    target_per_pod: i64,
    status_replicas: i32,
    tolerances: Tolerances,
) -> i32 {
    if status_replicas != 0 {
        let usage_ratio = f(total_usage) / (f(target_per_pod) * f64::from(status_replicas));
        if tolerances.is_within(usage_ratio) {
            return status_replicas;
        }
    }
    ceil_i32(f(total_usage) / f(target_per_pod))
}

/// `getPerPodUsage`: 0 when there are no replicas to divide by.
#[allow(clippy::cast_possible_truncation)]
fn per_pod_usage(usage: i64, status_replicas: i32) -> i64 {
    if f(usage) >= f(i64::MAX) {
        return i64::MAX;
    }
    if status_replicas == 0 {
        return 0;
    }
    (f(usage) / f64::from(status_replicas)).ceil() as i64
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
        Ok(ceil_i32(usage_ratio * count(ready)))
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
        Ok((
            per_pod_replicas(usage, target_average_usage, status_replicas, tolerances),
            per_pod_usage(usage, status_replicas),
        ))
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
        Ok((
            per_pod_replicas(usage, target_usage_per_pod, status_replicas, tolerances),
            per_pod_usage(usage, status_replicas),
        ))
    }
}
