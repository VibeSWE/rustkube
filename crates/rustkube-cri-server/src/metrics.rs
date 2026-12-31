//! `ListMetricDescriptors` and `ListPodSandboxMetrics`: the cAdvisor metrics of
//! pods and containers, for a kubelet running with `PodAndContainerStatsFromCRI`.

use core::future::Future;
use core::pin::Pin;
use std::collections::BTreeMap;
use std::sync::Arc;

use rk_csi_node::proto::Message as _;
use rk_csi_node::server::decode_request;
use rk_csi_node::{Code, Status};
use rk_kubelet::runtime::{ImageService, PodRuntime};
use rk_kubelet_streaming::cadvisor::{MetricFamily, MetricSample};

use crate::handler::{CriReadOnlyHandler, map_rt_err};
use crate::proto;

type Collected = Pin<Box<dyn Future<Output = rk_kubelet::Result<Vec<MetricFamily>>> + Send>>;

/// Collects the metrics of every running pod. Samples name their pod in the
/// labels `namespace` and `pod` and their container's ID in `name` (empty for
/// the sandbox).
#[derive(Clone)]
pub struct MetricsSource(Arc<dyn Fn() -> Collected + Send + Sync>);

impl MetricsSource {
    /// A source calling `collect` for each request.
    pub fn new<F, Fut>(collect: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = rk_kubelet::Result<Vec<MetricFamily>>> + Send + 'static,
    {
        Self(Arc::new(move || Box::pin(collect())))
    }
}

impl core::fmt::Debug for MetricsSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MetricsSource")
    }
}

/// The label names of `family`: the values of a sample follow this order.
fn label_keys(family: &MetricFamily) -> Vec<String> {
    let mut keys = Vec::<String>::new();
    for (key, _) in family.samples.iter().flat_map(|s| &s.labels) {
        if !keys.contains(key) {
            keys.push(key.clone());
        }
    }
    keys
}

fn metric(family: &MetricFamily, keys: &[String], sample: &MetricSample) -> proto::Metric {
    // Whole numbers below 2^53 are exact in both forms.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let whole = (sample.value.fract() == 0.0
        && (0.0..9_007_199_254_740_992.0).contains(&sample.value))
    .then_some(sample.value as u64);
    proto::Metric {
        name: family.name.clone(),
        // 0: read now, not a cached value.
        timestamp: 0,
        metric_type: if family.counter {
            proto::METRIC_COUNTER
        } else {
            proto::METRIC_GAUGE
        },
        label_values: keys.iter().map(|k| sample.label(k).to_owned()).collect(),
        value: whole.map(|value| proto::UInt64Value { value }),
        double_value: whole.is_none().then(|| proto::DoubleValue {
            bits: sample.value.to_bits(),
        }),
    }
}

/// `families` by sandbox and container. `sandboxes`: IDs by namespace and name.
fn by_sandbox(
    families: &[MetricFamily],
    sandboxes: &BTreeMap<(String, String), String>,
) -> Vec<proto::PodSandboxMetrics> {
    type Groups = (Vec<proto::Metric>, BTreeMap<String, Vec<proto::Metric>>);
    let mut pods = BTreeMap::<&String, Groups>::new();
    for family in families {
        let keys = label_keys(family);
        for sample in &family.samples {
            let pod = (
                sample.label("namespace").to_owned(),
                sample.label("pod").to_owned(),
            );
            let Some(id) = sandboxes.get(&pod) else {
                continue;
            };
            let (own, containers) = pods.entry(id).or_default();
            let m = metric(family, &keys, sample);
            match (sample.label("container"), sample.label("name")) {
                ("" | "POD", _) | (_, "") => own.push(m),
                (_, container) => containers.entry(container.to_owned()).or_default().push(m),
            }
        }
    }
    pods.into_iter()
        .map(|(id, (metrics, containers))| proto::PodSandboxMetrics {
            pod_sandbox_id: id.clone(),
            metrics,
            container_metrics: containers
                .into_iter()
                .map(|(container_id, metrics)| proto::ContainerMetrics {
                    container_id,
                    metrics,
                })
                .collect(),
        })
        .collect()
}

impl<R: PodRuntime, I: ImageService> CriReadOnlyHandler<R, I> {
    async fn metric_families(&self) -> Result<Vec<MetricFamily>, Status> {
        let source = self
            .metrics
            .as_ref()
            .ok_or_else(|| Status::new(Code::Unimplemented, "this CRI socket serves no metrics"))?;
        (source.0)()
            .await
            .map_err(|e| map_rt_err("collect metrics", &e))
    }

    pub(crate) async fn handle_metric_descriptors(&self, raw: &[u8]) -> Result<Vec<u8>, Status> {
        let _req: proto::ListMetricDescriptorsRequest = decode_request(raw)?;
        let descriptors = self
            .metric_families()
            .await?
            .iter()
            .map(|f| proto::MetricDescriptor {
                name: f.name.clone(),
                help: f.help.clone(),
                label_keys: label_keys(f),
            })
            .collect();
        Ok(proto::ListMetricDescriptorsResponse { descriptors }.encode_to_vec())
    }

    pub(crate) async fn handle_pod_sandbox_metrics(&self, raw: &[u8]) -> Result<Vec<u8>, Status> {
        let _req: proto::ListPodSandboxMetricsRequest = decode_request(raw)?;
        let families = self.metric_families().await?;
        let mut sandboxes = self
            .runtime
            .list_sandboxes()
            .await
            .map_err(|e| map_rt_err("list_sandboxes", &e))?;
        // The newest of one name wins.
        sandboxes.retain(|sb| sb.ready);
        sandboxes.sort_by_key(|sb| sb.created_ns);
        let ids = sandboxes
            .into_iter()
            .map(|sb| ((sb.namespace, sb.name), sb.pod_uid))
            .collect();
        let pod_metrics = by_sandbox(&families, &ids);
        Ok(proto::ListPodSandboxMetricsResponse { pod_metrics }.encode_to_vec())
    }
}
