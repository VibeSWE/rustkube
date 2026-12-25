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
use rk_api_meta::wellknown::{Duration as MetaDuration, Quantity};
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
    // Sums of `i64` values, kept exact.
    let (mut metrics_total, mut requests_total, mut entries) = (0i128, 0i128, 0i128);
    for (pod, metric) in metrics {
        let Some(request) = requests.get(pod) else {
            continue;
        };
        metrics_total += i128::from(metric.value);
        requests_total += i128::from(*request);
        entries += 1;
    }
    if requests_total == 0 {
        return Err("no metrics returned matched known pods".to_owned());
    }
    let percentage = metrics_total * 100 / requests_total;
    let current =
        i32::try_from(percentage).unwrap_or(if percentage < 0 { i32::MIN } else { i32::MAX });
    Ok((
        f64::from(current) / f64::from(target_utilization),
        current,
        average(metrics_total, entries),
    ))
}

/// The average of `n` `i64` values from their exact total; it always fits.
fn average(total: i128, n: i128) -> i64 {
    let average = total / n.max(1);
    i64::try_from(average).unwrap_or(if average < 0 { i64::MIN } else { i64::MAX })
}

/// `GetMetricUsageRatio`: `(ratio, average usage)`. `metrics` is non-empty.
#[must_use]
pub fn get_metric_usage_ratio(metrics: &PodMetricsInfo, target_usage: i64) -> (f64, i64) {
    let (total, n) = metrics.values().fold((0i128, 0i128), |(total, n), m| {
        (total + i128::from(m.value), n + 1)
    });
    let current = average(total, n);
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

/// Future resolving the preferred supported `custom.metrics.k8s.io` version
/// (`"v1beta2"` or `"v1beta1"`) from discovery.
pub type CustomVersionFuture = Pin<Box<dyn Future<Output = Result<&'static str, String>> + Send>>;

type FetchFn = Arc<dyn Fn(MetricsQuery) -> MetricsFetchFuture + Send + Sync>;
type CustomVersionFn = Arc<dyn Fn() -> CustomVersionFuture + Send + Sync>;

/// Selects a supported `custom.metrics.k8s.io` API version (`v1beta2` or
/// `v1beta1`) from an `APIGroup` discovery JSON document.
///
/// # Errors
/// When the document advertises neither `v1beta2` nor `v1beta1`.
pub fn select_custom_metrics_version(
    group_doc: &serde_json::Value,
) -> Result<&'static str, String> {
    let supported = |v: &str| match v {
        "v1beta2" => Some("v1beta2"),
        "v1beta1" => Some("v1beta1"),
        _ => None,
    };
    if let Some(pref) = group_doc
        .get("preferredVersion")
        .and_then(|p| p.get("version"))
        .and_then(serde_json::Value::as_str)
        .and_then(supported)
    {
        return Ok(pref);
    }
    let mut found_v1beta1 = false;
    if let Some(versions) = group_doc
        .get("versions")
        .and_then(serde_json::Value::as_array)
    {
        for entry in versions {
            match entry.get("version").and_then(serde_json::Value::as_str) {
                Some("v1beta2") => return Ok("v1beta2"),
                Some("v1beta1") => found_v1beta1 = true,
                _ => {}
            }
        }
    }
    if found_v1beta1 {
        return Ok("v1beta1");
    }
    Err(
        "no supported custom.metrics.k8s.io API version (v1beta2 or v1beta1) found in discovery"
            .to_owned(),
    )
}

/// The transport of [`RestMetricsClient`]: answers a [`MetricsQuery`] with
/// the `items` of the returned list (and optionally discovers the served
/// `custom.metrics.k8s.io` version).
#[derive(Clone)]
pub struct MetricsFetch {
    fetch: FetchFn,
    discover_custom_version: Option<CustomVersionFn>,
}

impl MetricsFetch {
    /// Wraps a transport function.
    pub fn new(f: impl Fn(MetricsQuery) -> MetricsFetchFuture + Send + Sync + 'static) -> Self {
        Self {
            fetch: Arc::new(f),
            discover_custom_version: None,
        }
    }

    /// Attaches a `custom.metrics.k8s.io` version discovery callback (returns
    /// `"v1beta2"` or `"v1beta1"`).
    #[must_use]
    pub fn with_custom_version_discovery(
        mut self,
        f: impl Fn() -> CustomVersionFuture + Send + Sync + 'static,
    ) -> Self {
        self.discover_custom_version = Some(Arc::new(f));
        self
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
        let items = (self.fetch.fetch)(q)
            .await
            .map_err(|e| format!("unable to fetch metrics from {api} metrics API: {e}"))?;
        if items.is_empty() {
            return Err(format!("no metrics returned from {api} metrics API"));
        }
        Ok(items)
    }

    async fn custom_metrics_version(&self) -> Result<&'static str, String> {
        match &self.fetch.discover_custom_version {
            Some(discover) => discover().await,
            None => Ok("v1beta2"),
        }
    }
}

/// `v[path[0]][path[1]]...` (`Null` when absent).
fn at<'a>(v: &'a serde_json::Value, path: &[&str]) -> &'a serde_json::Value {
    static NULL: serde_json::Value = serde_json::Value::Null;
    path.iter()
        .try_fold(v, |v, key| v.get(key))
        .unwrap_or(&NULL)
}

fn parse_json_time(v: Option<&serde_json::Value>, field: &str) -> Result<Nanos, String> {
    match v {
        None | Some(serde_json::Value::Null) => Ok(0),
        Some(serde_json::Value::String(s)) => {
            let t = Time::parse(s).map_err(|e| format!("invalid {field} ({s:?}): {e}"))?;
            Ok(time_nanos(&t))
        }
        Some(other) => Err(format!(
            "invalid {field}: expected RFC3339 string, got {other}"
        )),
    }
}

/// Unix nanoseconds of a `metav1.Time`.
#[must_use]
pub fn time_nanos(t: &Time) -> Nanos {
    Nanos::from(t.unix_seconds()) * 1_000_000_000 + Nanos::from(t.nanos())
}

fn parse_json_milli(v: Option<&serde_json::Value>, field: &str) -> Result<i64, String> {
    let val = v.ok_or_else(|| format!("missing metric quantity {field}"))?;
    let raw = match val {
        serde_json::Value::String(s) => s.as_str(),
        serde_json::Value::Number(n) => {
            let s = n.to_string();
            let q = Quantity::parse(&s)
                .map_err(|e| format!("invalid metric quantity {field} ({s:?}): {e}"))?;
            return q
                .as_milli_i64()
                .ok_or_else(|| format!("out-of-range metric quantity {field} ({s:?})"));
        }
        other => {
            return Err(format!(
                "invalid metric quantity {field}: unexpected {other}"
            ));
        }
    };
    let q = Quantity::parse(raw)
        .map_err(|e| format!("invalid metric quantity {field} ({raw:?}): {e}"))?;
    q.as_milli_i64()
        .ok_or_else(|| format!("out-of-range metric quantity {field} ({raw:?})"))
}

/// Strictly parses `metav1.Duration` (`time.ParseDuration`), rejecting
/// malformed strings, negative durations, and non-string JSON values.
fn parse_json_window(v: Option<&serde_json::Value>, field: &str) -> Result<Duration, String> {
    match v {
        None | Some(serde_json::Value::Null) => Ok(DEFAULT_METRIC_WINDOW),
        Some(serde_json::Value::String(s)) => {
            let d = MetaDuration::parse(s).map_err(|e| format!("invalid {field} ({s:?}): {e}"))?;
            d.to_std()
                .ok_or_else(|| format!("invalid negative {field} ({s:?})"))
        }
        Some(other) => Err(format!(
            "invalid {field}: expected duration string, got {other}"
        )),
    }
}

/// Wire JSON field name for `WindowSeconds` (`*int64`) in `custom.metrics.k8s.io`:
/// `v1beta1` serializes it as `"window"`, whereas `v1beta2` uses `"windowSeconds"`.
fn custom_metrics_window_field(version: &str) -> &'static str {
    if version == "v1beta1" {
        "window"
    } else {
        "windowSeconds"
    }
}

/// Strictly parses optional `*int64` window-seconds fields (`window` in
/// `external.metrics.k8s.io/v1beta1` and `custom.metrics.k8s.io/v1beta1`;
/// `windowSeconds` in `custom.metrics.k8s.io/v1beta2`), rejecting non-integer,
/// out-of-`i64`-range, and negative values.
fn parse_json_window_seconds(
    v: Option<&serde_json::Value>,
    field: &str,
) -> Result<Duration, String> {
    match v {
        None | Some(serde_json::Value::Null) => Ok(DEFAULT_METRIC_WINDOW),
        Some(serde_json::Value::Number(n)) => n
            .as_i64()
            .and_then(|secs| u64::try_from(secs).ok())
            .map(Duration::from_secs)
            .ok_or_else(|| {
                format!("invalid {field}: expected non-negative int64 integer, got {n}")
            }),
        Some(other) => Err(format!("invalid {field}: expected integer, got {other}")),
    }
}

fn validate_optional_string(v: Option<&serde_json::Value>, field: &str) -> Result<(), String> {
    match v {
        None | Some(serde_json::Value::Null | serde_json::Value::String(_)) => Ok(()),
        Some(other) => Err(format!("invalid {field}: expected string, got {other}")),
    }
}

fn validate_optional_string_map(v: Option<&serde_json::Value>, field: &str) -> Result<(), String> {
    match v {
        None | Some(serde_json::Value::Null) => Ok(()),
        Some(serde_json::Value::Object(map)) => {
            for (k, val) in map {
                if !val.is_string() {
                    return Err(format!("invalid {field}.{k}: expected string, got {val}"));
                }
            }
            Ok(())
        }
        Some(other) => Err(format!("invalid {field}: expected object, got {other}")),
    }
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
        let fail = |e: String| format!("unable to fetch metrics from resource metrics API: {e}");
        let mut res = PodMetricsInfo::new();
        for m in &items {
            if !m.is_object() {
                return Err(fail("expected PodMetrics JSON object item".to_owned()));
            }
            let Some(name) = at(m, &["metadata", "name"])
                .as_str()
                .filter(|s| !s.is_empty())
            else {
                return Err(fail("missing metadata.name in PodMetrics item".to_owned()));
            };
            let timestamp = parse_json_time(m.get("timestamp"), "timestamp").map_err(fail)?;
            let window = parse_json_window(m.get("window"), "window").map_err(fail)?;
            let sample = |value| PodMetric {
                timestamp,
                window,
                value,
            };
            let containers = match m.get("containers") {
                None | Some(serde_json::Value::Null) => &[][..],
                Some(serde_json::Value::Array(arr)) => arr.as_slice(),
                Some(_) => return Err(fail("containers field must be an array".to_owned())),
            };
            if container.is_empty() {
                // `getPodMetrics`: every container must report the resource.
                let mut sum = 0i64;
                let mut missing = containers.is_empty();
                for c in containers {
                    if !c.is_object() {
                        return Err(fail("container entry must be a JSON object".to_owned()));
                    }
                    let Some(usage) = c.get("usage") else {
                        missing = true;
                        break;
                    };
                    if usage.is_null() {
                        missing = true;
                        break;
                    }
                    if !usage.is_object() {
                        return Err(fail("container usage must be a JSON object".to_owned()));
                    }
                    match usage.get(resource) {
                        None | Some(serde_json::Value::Null) => {
                            missing = true;
                            break;
                        }
                        Some(raw) => {
                            let v = parse_json_milli(Some(raw), resource).map_err(fail)?;
                            sum = sum.saturating_add(v);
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
                if let Some(usage) = c.get("usage").filter(|u| !u.is_null()) {
                    if !usage.is_object() {
                        return Err(fail("container usage must be a JSON object".to_owned()));
                    }
                    if let Some(raw) = usage.get(resource).filter(|u| !u.is_null()) {
                        let v = parse_json_milli(Some(raw), resource).map_err(fail)?;
                        res.insert(name.to_owned(), sample(v));
                    }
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
        let fail = |e: String| format!("unable to fetch metrics from custom metrics API: {e}");
        let version = self.custom_metrics_version().await.map_err(fail)?;
        let items = self
            .items(MetricsQuery {
                api: "custom",
                group: "custom.metrics.k8s.io",
                version,
                namespace: namespace.to_owned(),
                path: format!("pods/*/{metric_name}"),
                label_selector: selector.to_string(),
                metric_label_selector: metric_selector.to_string(),
            })
            .await?;
        let window_field = custom_metrics_window_field(version);
        let mut res = PodMetricsInfo::new();
        for m in &items {
            if !m.is_object() {
                return Err(fail("expected MetricValue JSON object item".to_owned()));
            }
            let Some(name) = at(m, &["describedObject", "name"])
                .as_str()
                .filter(|s| !s.is_empty())
            else {
                return Err(fail(
                    "missing describedObject.name in MetricValue item".to_owned(),
                ));
            };
            let timestamp = parse_json_time(m.get("timestamp"), "timestamp").map_err(fail)?;
            let window =
                parse_json_window_seconds(m.get(window_field), window_field).map_err(fail)?;
            let value = parse_json_milli(m.get("value"), "value").map_err(fail)?;
            res.insert(
                name.to_owned(),
                PodMetric {
                    timestamp,
                    window,
                    value,
                },
            );
        }
        Ok(res)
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
        let version = self.custom_metrics_version().await.map_err(fail)?;
        let (ns, path) = if object.kind == "Namespace" && group.is_empty() {
            // Upstream `customMetricsClient.GetObjectMetric`: root-scoped
            // `namespaces/<hpa-ns>/metrics/<metric>`. Always uses the HPA's
            // own namespace, never `describedObject.name`, so an HPA cannot
            // cross the namespace boundary.
            (
                String::new(),
                format!("namespaces/{namespace}/metrics/{metric_name}"),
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
                info.gvr.resource
            } else {
                format!("{}.{group}", info.gvr.resource)
            };
            (
                namespace.to_owned(),
                format!("{resource}/{}/{metric_name}", object.name),
            )
        };
        let items = (self.fetch.fetch)(MetricsQuery {
            api: "custom",
            group: "custom.metrics.k8s.io",
            version,
            namespace: ns,
            path,
            label_selector: String::new(),
            metric_label_selector: metric_selector.to_string(),
        })
        .await
        .map_err(fail)?;
        match items.as_slice() {
            [one] => {
                if !one.is_object() {
                    return Err(fail("expected MetricValue JSON object item".to_owned()));
                }
                let window_field = custom_metrics_window_field(version);
                let _ = parse_json_time(one.get("timestamp"), "timestamp").map_err(fail)?;
                let _ =
                    parse_json_window_seconds(one.get(window_field), window_field).map_err(fail)?;
                parse_json_milli(one.get("value"), "value").map_err(fail)
            }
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
        let fail = |e: String| format!("unable to fetch metrics from external metrics API: {e}");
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
        let mut out = Vec::with_capacity(items.len());
        for m in &items {
            if !m.is_object() {
                return Err(fail(
                    "expected ExternalMetricValue JSON object item".to_owned(),
                ));
            }
            validate_optional_string(m.get("metricName"), "metricName").map_err(fail)?;
            validate_optional_string_map(m.get("metricLabels"), "metricLabels").map_err(fail)?;
            let _ = parse_json_time(m.get("timestamp"), "timestamp").map_err(fail)?;
            // `external.metrics.k8s.io/v1beta1`: `ExternalMetricValue.WindowSeconds`
            // serializes as JSON `"window"`.
            let _ = parse_json_window_seconds(m.get("window"), "window").map_err(fail)?;
            out.push(parse_json_milli(m.get("value"), "value").map_err(fail)?);
        }
        Ok(out)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod exploit_tests {
    use super::*;

    #[test]
    fn exploit_hpa_utilization_overflow_clamps_to_i32_max() {
        let mut metrics = PodMetricsInfo::new();
        metrics.insert(
            "pod-0".to_owned(),
            PodMetric {
                timestamp: 1,
                window: DEFAULT_METRIC_WINDOW,
                value: 30_000_000, // 30M milli-units against 1 milli-unit request => 3_000_000_000% > i32::MAX
            },
        );
        let mut requests = BTreeMap::new();
        requests.insert("pod-0".to_owned(), 1);
        let (ratio, util_pct, _avg) =
            get_resource_utilization_ratio(&metrics, &requests, 50).unwrap();
        assert_eq!(
            util_pct,
            i32::MAX,
            "utilization overflow must clamp to i32::MAX, never wrap negative"
        );
        assert!(ratio > 0.0, "ratio must stay positive on overflow");
    }
}
