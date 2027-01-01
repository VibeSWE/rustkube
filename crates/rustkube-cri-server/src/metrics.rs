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
use rk_kubelet_streaming::cadvisor::{MetricDescription, MetricFamily, MetricSample};

use crate::handler::{CriReadOnlyHandler, map_rt_err};
use crate::proto;

type Collected = Pin<Box<dyn Future<Output = rk_kubelet::Result<Vec<MetricFamily>>> + Send>>;

/// Collects the metrics of every running pod. Samples name their pod in the
/// labels `namespace` and `pod` and their container's ID in `name` (empty for
/// the sandbox).
#[derive(Clone)]
pub struct MetricsSource {
    /// What `ListMetricDescriptors` answers: the same on an idle node, and the
    /// order of the label values of every sample.
    descriptors: Arc<[MetricDescription]>,
    collect: Arc<dyn Fn() -> Collected + Send + Sync>,
}

impl MetricsSource {
    /// A source calling `collect` for each `ListPodSandboxMetrics`. It returns
    /// families among `descriptors`; any other has no labels a client could read
    /// and is left out.
    pub fn new<F, Fut>(descriptors: Arc<[MetricDescription]>, collect: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = rk_kubelet::Result<Vec<MetricFamily>>> + Send + 'static,
    {
        Self {
            descriptors,
            collect: Arc::new(move || Box::pin(collect())),
        }
    }
}

impl core::fmt::Debug for MetricsSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MetricsSource")
            .field("descriptors", &self.descriptors.len())
            .finish_non_exhaustive()
    }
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
    descriptors: &[MetricDescription],
    families: &[MetricFamily],
    sandboxes: &BTreeMap<(String, String), String>,
) -> Vec<proto::PodSandboxMetrics> {
    type Groups = (Vec<proto::Metric>, BTreeMap<String, Vec<proto::Metric>>);
    let mut pods = BTreeMap::<&String, Groups>::new();
    for family in families {
        let Some(described) = descriptors.iter().find(|d| d.name == family.name) else {
            continue;
        };
        for sample in &family.samples {
            let pod = (
                sample.label("namespace").to_owned(),
                sample.label("pod").to_owned(),
            );
            let Some(id) = sandboxes.get(&pod) else {
                continue;
            };
            let (own, containers) = pods.entry(id).or_default();
            let m = metric(family, &described.label_keys, sample);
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
    fn metrics_source(&self) -> Result<&MetricsSource, Status> {
        self.metrics
            .as_ref()
            .ok_or_else(|| Status::new(Code::Unimplemented, "this CRI socket serves no metrics"))
    }

    pub(crate) fn handle_metric_descriptors(&self, raw: &[u8]) -> Result<Vec<u8>, Status> {
        let _req: proto::ListMetricDescriptorsRequest = decode_request(raw)?;
        let descriptors = self
            .metrics_source()?
            .descriptors
            .iter()
            .map(|d| proto::MetricDescriptor {
                name: d.name.clone(),
                help: d.help.clone(),
                label_keys: d.label_keys.clone(),
            })
            .collect();
        Ok(proto::ListMetricDescriptorsResponse { descriptors }.encode_to_vec())
    }

    pub(crate) async fn handle_pod_sandbox_metrics(&self, raw: &[u8]) -> Result<Vec<u8>, Status> {
        let _req: proto::ListPodSandboxMetricsRequest = decode_request(raw)?;
        let source = self.metrics_source()?;
        let families = (source.collect)()
            .await
            .map_err(|e| map_rt_err("collect metrics", &e))?;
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
        let pod_metrics = by_sandbox(&source.descriptors, &families, &ids);
        Ok(proto::ListPodSandboxMetricsResponse { pod_metrics }.encode_to_vec())
    }
}
