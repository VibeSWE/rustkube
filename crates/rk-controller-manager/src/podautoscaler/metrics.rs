//! Metrics access of the HPA controller: upstream
//! `pkg/controller/podautoscaler/metrics` (`interfaces.go`, `utilization.go`
//! and the REST client of `client.go`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rk_api_autoscaling::autoscaling_v2::CrossVersionObjectReference;
use rk_api_meta::wellknown::Quantity;
use rk_api_meta::{LabelSelector as MetaLabelSelector, Time};
use rk_client_api::{
    CollectionRef, GroupVersionResource, ListOptions, NamespaceScope, RequestContext, RkClient,
};
use rk_meta_soa::LabelSelector as Selector;
use rk_meta_soa::selector::{Op, Requirement};

use crate::registry::ResourceRegistry;

/// Unix nanoseconds (the controller's injected wall clock).
pub type Nanos = i128;

/// `metricServerDefaultMetricWindow`.
pub const DEFAULT_METRIC_WINDOW: Duration = Duration::from_secs(60);

/// `metricsclient.PodMetric`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PodMetric {
    /// Sample time.
    pub timestamp: Nanos,
    /// Sample window.
    pub window: Duration,
    /// Milli-value.
    pub value: i64,
}

/// `metricsclient.PodMetricsInfo`: pod name -> sample.
pub type PodMetricsInfo = BTreeMap<String, PodMetric>;

/// `metricsclient.MetricsClient`. Errors are the upstream message texts
/// (they end up verbatim in conditions and events).
pub trait MetricsClient: Send + Sync + 'static {
    /// CPU / memory usage of the selected pods (of one container when
    /// `container` is non-empty).
    fn get_resource_metric(
        &self,
        resource: &str,
        namespace: &str,
        selector: &Selector,
        container: &str,
    ) -> impl Future<Output = Result<PodMetricsInfo, String>> + Send;

    /// A custom per-pod metric.
    fn get_raw_metric(
        &self,
        metric_name: &str,
        namespace: &str,
        selector: &Selector,
        metric_selector: &Selector,
    ) -> impl Future<Output = Result<PodMetricsInfo, String>> + Send;

    /// A custom metric describing one object (milli-value).
    fn get_object_metric(
        &self,
        metric_name: &str,
        namespace: &str,
        object: &CrossVersionObjectReference,
        metric_selector: &Selector,
    ) -> impl Future<Output = Result<i64, String>> + Send;

    /// An external metric: one milli-value per returned series.
    fn get_external_metric(
        &self,
        metric_name: &str,
        namespace: &str,
        selector: &Selector,
    ) -> impl Future<Output = Result<Vec<i64>, String>> + Send;
}

/// `GetResourceUtilizationRatio`: `(ratio, utilization %, raw average)`.
///
/// # Errors
/// `no metrics returned matched known pods`.
pub fn get_resource_utilization_ratio(
    metrics: &PodMetricsInfo,
    requests: &BTreeMap<String, i64>,
    target_utilization: i32,
) -> Result<(f64, i32, i64), String> {
    let (mut metrics_total, mut requests_total, mut entries) = (0i64, 0i64, 0i64);
    for (pod, metric) in metrics {
        let Some(request) = requests.get(pod) else {
            continue;
        };
        metrics_total = metrics_total.saturating_add(metric.value);
        requests_total = requests_total.saturating_add(*request);
        entries += 1;
    }
    if requests_total == 0 {
        return Err("no metrics returned matched known pods".to_owned());
    }
    // Go: `int32((metricsTotal * 100) / requestsTotal)` (truncating).
    #[allow(clippy::cast_possible_truncation)]
    let current = (metrics_total.saturating_mul(100) / requests_total) as i32;
    Ok((
        f64::from(current) / f64::from(target_utilization),
        current,
        metrics_total / entries,
    ))
}

/// `GetMetricUsageRatio`: `(ratio, average usage)`. `metrics` is non-empty.
#[must_use]
pub fn get_metric_usage_ratio(metrics: &PodMetricsInfo, target_usage: i64) -> (f64, i64) {
    let total = metrics
        .values()
        .fold(0i64, |acc, m| acc.saturating_add(m.value));
    let n = i64::try_from(metrics.len()).unwrap_or(i64::MAX).max(1);
    let current = total / n;
    #[allow(clippy::cast_precision_loss)]
    (current as f64 / target_usage as f64, current)
}

/// `metav1.LabelSelectorAsSelector`: `None` selects nothing upstream; the
/// metrics clients only use the result's string form, which is empty both
/// for "nothing" and for "everything".
///
/// # Errors
/// The upstream text for an invalid operator / value list.
pub fn label_selector_as_selector(sel: Option<&MetaLabelSelector>) -> Result<Selector, String> {
    let Some(sel) = sel else {
        return Ok(Selector::everything());
    };
    let mut reqs = Vec::new();
    for (k, v) in sel.match_labels.iter().flatten() {
        reqs.push(Requirement::new(k.clone(), Op::Eq, [v.clone()]));
    }
    for e in &sel.match_expressions {
        let op = match e.operator.as_str() {
            "In" => Op::In,
            "NotIn" => Op::NotIn,
            "Exists" => Op::Exists,
            "DoesNotExist" => Op::DoesNotExist,
            other => return Err(format!("{other:?} is not a valid label selector operator")),
        };
        let needs_values = matches!(op, Op::In | Op::NotIn);
        if needs_values == e.values.is_empty() {
            return Err(if needs_values {
                format!(
                    "values: Invalid value: []: for 'in', 'notin' operators, values set can't be empty (key {:?})",
                    e.key
                )
            } else {
                format!(
                    "values: Invalid value: {:?}: values set must be empty for exists and does not exist",
                    e.values
                )
            });
        }
        reqs.push(Requirement::new(e.key.clone(), op, e.values.clone()));
    }
    reqs.sort();
    Ok(Selector::new(reqs))
}

/// Go's `%+v` of a `*metav1.LabelSelector` (its generated `String()`), as
/// it appears in upstream condition messages.
#[must_use]
pub fn go_label_selector(sel: Option<&MetaLabelSelector>) -> String {
    let Some(sel) = sel else {
        return "nil".to_owned();
    };
    let mut out = String::from("&LabelSelector{MatchLabels:map[string]string{");
    for (k, v) in sel.match_labels.iter().flatten() {
        let _ignored = write!(out, "{k}: {v},");
    }
    out.push_str("},MatchExpressions:[]LabelSelectorRequirement{");
    for e in &sel.match_expressions {
        let _ignored = write!(
            out,
            "LabelSelectorRequirement{{Key:{},Operator:{},Values:[{}],}},",
            e.key,
            e.operator,
            e.values.join(" ")
        );
    }
    out.push_str("},}");
    out
}

/// One metrics API request: `GET /apis/<group>/<version>/namespaces/<namespace>/<path>`
/// (or `/apis/<group>/<version>/<path>` when `namespace` is empty) with the
/// `labelSelector` / `metricLabelSelector` query parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetricsQuery {
    /// `resource`, `custom` or `external` (error texts).
    pub api: &'static str,
    /// API group.
    pub group: &'static str,
    /// API version.
    pub version: &'static str,
    /// Namespace (empty: root scoped).
    pub namespace: String,
    /// Path below the namespace: `pods`, `<metric>`, `pods/*/<metric>`,
    /// `<resource>/<name>/<metric>`.
    pub path: String,
    /// `labelSelector`.
    pub label_selector: String,
    /// `metricLabelSelector` (custom metrics only).
    pub metric_label_selector: String,
}

/// Future of one [`MetricsFetch`] call: the `items` of the returned list.
pub type MetricsFetchFuture =
    Pin<Box<dyn Future<Output = Result<Vec<serde_json::Value>, String>> + Send>>;

/// The transport of [`RestMetricsClient`]: answers a [`MetricsQuery`] with
/// the `items` of the returned list (a single object answers as one item).
#[derive(Clone)]
pub struct MetricsFetch(Arc<dyn Fn(MetricsQuery) -> MetricsFetchFuture + Send + Sync>);

impl MetricsFetch {
    /// Wraps a transport function.
    pub fn new(f: impl Fn(MetricsQuery) -> MetricsFetchFuture + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }
}

impl core::fmt::Debug for MetricsFetch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MetricsFetch")
    }
}

/// The metrics client of a running controller manager (upstream
/// `NewRESTMetricsClient`):
///
/// * resource metrics — `metrics.k8s.io/v1beta1` `pods` (`resourceMetricsClient`);
/// * custom metrics — `custom.metrics.k8s.io/v1beta2` `pods/*/<metric>` and
///   `<resource>/<name>/<metric>` (`customMetricsClient`);
/// * external metrics — `external.metrics.k8s.io/v1beta1` `<metric>`
///   (`externalMetricsClient`).
///
/// The transport is a [`MetricsFetch`]. [`Self::from_client`] builds one over
/// an [`RkClient`], which addresses a metrics API as a plain collection: it
/// reaches the resource and external APIs, while the multi-segment custom
/// metrics paths answer "not found" (the controller then records
/// `FailedGetPodsMetric` / `FailedGetObjectMetric`, as on a cluster without
/// a custom metrics adapter). A server embedding the manager passes a fetch
/// over its own HTTP surface to reach aggregated APIs in full.
#[derive(Clone)]
pub struct RestMetricsClient {
    fetch: MetricsFetch,
    registry: ResourceRegistry,
}

impl core::fmt::Debug for RestMetricsClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RestMetricsClient").finish_non_exhaustive()
    }
}

impl RestMetricsClient {
    /// A client over `fetch`; `registry` maps an Object metric's described
    /// kind to its resource.
    #[must_use]
    pub fn new(fetch: MetricsFetch, registry: ResourceRegistry) -> Self {
        Self { fetch, registry }
    }

    /// A client issuing collection reads through `client` as `ctx`.
    #[must_use]
    pub fn from_client<C: RkClient + Clone + 'static>(
        client: C,
        ctx: RequestContext,
        registry: ResourceRegistry,
    ) -> Self {
        let fetch = MetricsFetch::new(move |q: MetricsQuery| {
            let (client, ctx) = (client.clone(), ctx.clone());
            let fut: MetricsFetchFuture = Box::pin(async move {
                if q.path.contains('/') {
                    return Err(format!(
                        "the server could not find the requested resource ({}/{} {} is not reachable through this client)",
                        q.group, q.version, q.path
                    ));
                }
                let scope = if q.namespace.is_empty() {
                    NamespaceScope::Cluster
                } else {
                    NamespaceScope::Namespaced(q.namespace.clone())
                };
                let collection = CollectionRef::new(
                    GroupVersionResource::new(q.group, q.version, q.path.as_str()),
                    scope,
                );
                let opts = ListOptions {
                    label_selector: q.label_selector.clone(),
                    ..ListOptions::default()
                };
                let list = client
                    .list(&ctx, &collection, &opts)
                    .await
                    .map_err(|e| e.to_string())?;
                list.items
                    .iter()
                    .map(|raw| {
                        serde_json::from_slice::<serde_json::Value>(raw.body.as_slice())
                            .map_err(|e| e.to_string())
                    })
                    .collect()
            });
            fut
        });
        Self::new(fetch, registry)
    }

    async fn items(&self, q: MetricsQuery) -> Result<Vec<serde_json::Value>, String> {
        let api = q.api;
        let items = (self.fetch.0)(q)
            .await
            .map_err(|e| format!("unable to fetch metrics from {api} metrics API: {e}"))?;
        if items.is_empty() {
            return Err(format!("no metrics returned from {api} metrics API"));
        }
        Ok(items)
    }
}

/// `v[path[0]][path[1]]...` (`Null` when absent).
fn at<'a>(v: &'a serde_json::Value, path: &[&str]) -> &'a serde_json::Value {
    static NULL: serde_json::Value = serde_json::Value::Null;
    path.iter()
        .try_fold(v, |v, key| v.get(key))
        .unwrap_or(&NULL)
}

fn json_time(v: &serde_json::Value) -> Nanos {
    v.as_str()
        .and_then(|s| Time::parse(s).ok())
        .map_or(0, |t| time_nanos(&t))
}

/// Unix nanoseconds of a `metav1.Time`.
#[must_use]
pub fn time_nanos(t: &Time) -> Nanos {
    Nanos::from(t.unix_seconds()) * 1_000_000_000 + Nanos::from(t.nanos())
}

fn json_milli(v: Option<&serde_json::Value>) -> Option<i64> {
    let q = match v? {
        serde_json::Value::String(s) => Quantity::parse(s).ok()?,
        serde_json::Value::Number(n) => Quantity::parse(&n.to_string()).ok()?,
        _ => return None,
    };
    q.as_milli_i64()
}

/// Go `time.ParseDuration` for the forms the metrics API emits
/// (`30s`, `1m0s`, `15.5s`, `500ms`).
fn json_window(v: &serde_json::Value) -> Duration {
    let Some(s) = v.as_str() else {
        return DEFAULT_METRIC_WINDOW;
    };
    let mut total = 0f64;
    let mut num = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() || c == '.' {
            num.push(c);
            continue;
        }
        let mut unit = String::from(c);
        while let Some(&n) = chars.peek() {
            if n.is_ascii_digit() || n == '.' {
                break;
            }
            unit.push(n);
            chars.next();
        }
        let scale = match unit.as_str() {
            "h" => 3600.0,
            "m" => 60.0,
            "s" => 1.0,
            "ms" => 1e-3,
            "us" | "µs" => 1e-6,
            "ns" => 1e-9,
            _ => return DEFAULT_METRIC_WINDOW,
        };
        total += num.parse::<f64>().unwrap_or(0.0) * scale;
        num.clear();
    }
    Duration::try_from_secs_f64(total).unwrap_or(DEFAULT_METRIC_WINDOW)
}

impl MetricsClient for RestMetricsClient {
    async fn get_resource_metric(
        &self,
        resource: &str,
        namespace: &str,
        selector: &Selector,
        container: &str,
    ) -> Result<PodMetricsInfo, String> {
        let items = self
            .items(MetricsQuery {
                api: "resource",
                group: "metrics.k8s.io",
                version: "v1beta1",
                namespace: namespace.to_owned(),
                path: "pods".to_owned(),
                label_selector: selector.to_string(),
                metric_label_selector: String::new(),
            })
            .await?;
        let mut res = PodMetricsInfo::new();
        for m in &items {
            let name = at(m, &["metadata", "name"]).as_str().unwrap_or_default();
            let sample = |value| PodMetric {
                timestamp: json_time(at(m, &["timestamp"])),
                window: json_window(at(m, &["window"])),
                value,
            };
            let containers = at(m, &["containers"])
                .as_array()
                .map_or(&[][..], Vec::as_slice);
            if container.is_empty() {
                // `getPodMetrics`: every container must report the resource.
                let mut sum = 0i64;
                let mut missing = containers.is_empty();
                for c in containers {
                    match json_milli(at(c, &["usage"]).get(resource)) {
                        Some(v) => sum = sum.saturating_add(v),
                        None => {
                            missing = true;
                            break;
                        }
                    }
                }
                if !missing {
                    res.insert(name.to_owned(), sample(sum));
                }
            } else if let Some(c) = containers
                .iter()
                .find(|c| at(c, &["name"]).as_str() == Some(container))
            {
                // `getContainerMetrics`.
                if let Some(v) = json_milli(at(c, &["usage"]).get(resource)) {
                    res.insert(name.to_owned(), sample(v));
                }
            }
        }
        Ok(res)
    }

    async fn get_raw_metric(
        &self,
        metric_name: &str,
        namespace: &str,
        selector: &Selector,
        metric_selector: &Selector,
    ) -> Result<PodMetricsInfo, String> {
        let items = self
            .items(MetricsQuery {
                api: "custom",
                group: "custom.metrics.k8s.io",
                version: "v1beta2",
                namespace: namespace.to_owned(),
                path: format!("pods/*/{metric_name}"),
                label_selector: selector.to_string(),
                metric_label_selector: metric_selector.to_string(),
            })
            .await?;
        Ok(items
            .iter()
            .map(|m| {
                let window = at(m, &["windowSeconds"])
                    .as_u64()
                    .map_or(DEFAULT_METRIC_WINDOW, Duration::from_secs);
                (
                    at(m, &["describedObject", "name"])
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    PodMetric {
                        timestamp: json_time(at(m, &["timestamp"])),
                        window,
                        value: json_milli(m.get("value")).unwrap_or(0),
                    },
                )
            })
            .collect())
    }

    async fn get_object_metric(
        &self,
        metric_name: &str,
        namespace: &str,
        object: &CrossVersionObjectReference,
        metric_selector: &Selector,
    ) -> Result<i64, String> {
        // `schema.ParseGroupVersion` + `mapper.RESTMapping`.
        let group = object.api_version.split_once('/').map_or("", |(g, _)| g);
        let fail = |e: String| format!("unable to fetch metrics from custom metrics API: {e}");
        let (ns, path) = if object.kind == "Namespace" && group.is_empty() {
            // Root scoped: `namespaces/<name>/metrics/<metric>`.
            (
                String::new(),
                format!("namespaces/{}/metrics/{metric_name}", object.name),
            )
        } else {
            let Some(info) = self
                .registry
                .all()
                .into_iter()
                .find(|r| r.gvr.group == group && r.kind == object.kind)
            else {
                return Err(fail(format!(
                    "no matches for kind {:?} in group {:?}",
                    object.kind, group
                )));
            };
            // `schema.GroupResource.String()`.
            let resource = if group.is_empty() {
                info.gvr.resource.clone()
            } else {
                format!("{}.{group}", info.gvr.resource)
            };
            (
                namespace.to_owned(),
                format!("{resource}/{}/{metric_name}", object.name),
            )
        };
        let items = (self.fetch.0)(MetricsQuery {
            api: "custom",
            group: "custom.metrics.k8s.io",
            version: "v1beta2",
            namespace: ns,
            path,
            label_selector: String::new(),
            metric_label_selector: metric_selector.to_string(),
        })
        .await
        .map_err(fail)?;
        match items.as_slice() {
            [one] => Ok(json_milli(one.get("value")).unwrap_or(0)),
            other => Err(fail(format!(
                "the custom metrics API server returned {} results when we asked for exactly one",
                other.len()
            ))),
        }
    }

    async fn get_external_metric(
        &self,
        metric_name: &str,
        namespace: &str,
        selector: &Selector,
    ) -> Result<Vec<i64>, String> {
        let items = self
            .items(MetricsQuery {
                api: "external",
                group: "external.metrics.k8s.io",
                version: "v1beta1",
                namespace: namespace.to_owned(),
                path: metric_name.to_owned(),
                label_selector: selector.to_string(),
                metric_label_selector: String::new(),
            })
            .await?;
        Ok(items
            .iter()
            .map(|m| json_milli(m.get("value")).unwrap_or(0))
            .collect())
    }
}
