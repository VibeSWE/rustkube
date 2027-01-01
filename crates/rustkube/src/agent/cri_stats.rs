//! `--cri-stats-endpoint`: `/metrics/cadvisor` with the pod and container
//! metrics of a CRI runtime (`ListPodSandboxMetrics`) instead of the kubelet's
//! own cgroup reads, as upstream with `PodAndContainerStatsFromCRI`.

use std::path::Path;
use std::sync::Arc;

use rk_kubelet_streaming::cadvisor::CadvisorStatsSource;

use super::{AgentConfig, AgentError};

/// Refuses what [`source`] could not use.
pub(super) fn validate(socket: &Path) -> Result<(), String> {
    if !cfg!(feature = "cri") {
        return Err("--cri-stats-endpoint requires a build with --features cri".to_owned());
    }
    if !socket.is_absolute() {
        return Err("--cri-stats-endpoint must be an absolute socket path".to_owned());
    }
    Ok(())
}

/// The configured source (`None`: the kubelet's own). Must be called on the
/// agent's runtime, which the scrapes use.
#[cfg(feature = "cri")]
pub(super) fn source(
    cfg: &AgentConfig,
) -> Result<Option<Arc<dyn CadvisorStatsSource>>, AgentError> {
    use rustkube_cri_client::{CriClient, CriEndpoint, CriTimeouts};

    let Some(socket) = &cfg.cri_stats_endpoint else {
        return Ok(None);
    };
    let failed = |e: String| super::agent_err(format!("--cri-stats-endpoint: {e}"));
    let endpoint = CriEndpoint::parse(&format!("cri:{}", socket.display()))
        .map_err(|e| failed(e.to_string()))?;
    let client =
        CriClient::connect(endpoint, CriTimeouts::default()).map_err(|e| failed(e.to_string()))?;
    let runtime = tokio::runtime::Handle::current();
    let fetch = move || {
        let client = client.clone();
        runtime
            .block_on(async move {
                let descriptors = client.list_metric_descriptors().await?;
                let pods = client.list_pod_sandbox_metrics().await?;
                Ok(families(descriptors, pods))
            })
            .map_err(|e: rustkube_cri_client::CriError| std::io::Error::other(e.to_string()))
    };
    rk_metrics::global().kubelet().metrics_from_cri.set(1);
    Ok(Some(rustkube_server_single::cri_cadvisor_source(
        &cfg.node_name,
        super::AgentKubelet::usage_mode(cfg),
        Arc::new(fetch),
    )))
}

#[cfg(not(feature = "cri"))]
pub(super) fn source(
    cfg: &AgentConfig,
) -> Result<Option<Arc<dyn CadvisorStatsSource>>, AgentError> {
    match &cfg.cri_stats_endpoint {
        None => Ok(None),
        Some(socket) => Err(super::agent_err(validate(socket).err().unwrap_or_default())),
    }
}

/// The runtime's samples under their descriptors. One without a descriptor, or
/// whose label values do not match it, has no usable labels and is dropped, as
/// upstream does.
#[cfg(feature = "cri")]
fn families(
    descriptors: Vec<rustkube_cri_client::proto::MetricDescriptor>,
    pods: Vec<rustkube_cri_client::proto::PodSandboxMetrics>,
) -> Vec<rk_kubelet_streaming::cadvisor::MetricFamily> {
    use rk_kubelet_streaming::cadvisor::{MetricFamily, MetricSample};

    let mut by_name: std::collections::BTreeMap<String, (Vec<String>, MetricFamily)> = descriptors
        .into_iter()
        .map(|d| {
            let family = MetricFamily {
                name: d.name.clone(),
                help: d.help,
                ..MetricFamily::default()
            };
            (d.name, (d.label_keys, family))
        })
        .collect();
    let metrics = pods.into_iter().flat_map(|p| {
        p.metrics
            .into_iter()
            .chain(p.container_metrics.into_iter().flat_map(|c| c.metrics))
    });
    for m in metrics {
        let Some((keys, family)) = by_name.get_mut(&m.name) else {
            continue;
        };
        // Counters are far below 2^53.
        #[allow(clippy::cast_precision_loss)]
        let value = match (m.double_value, m.value) {
            (Some(d), _) => d.value,
            (None, Some(v)) => v.value as f64,
            (None, None) => continue,
        };
        if keys.len() != m.label_values.len() {
            continue;
        }
        family.counter = m.metric_type == 0;
        family.samples.push(MetricSample {
            labels: keys.iter().cloned().zip(m.label_values).collect(),
            value,
        });
    }
    by_name
        .into_values()
        .map(|(_, family)| family)
        .filter(|f| !f.samples.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_endpoint_needs_the_cri_feature_and_an_absolute_path() {
        let enabled = cfg!(feature = "cri");
        assert_eq!(validate(Path::new("/run/cri.sock")).is_ok(), enabled);
        assert!(validate(Path::new("cri.sock")).is_err());
    }

    #[cfg(feature = "cri")]
    #[test]
    fn samples_take_their_labels_from_the_descriptor() {
        use rustkube_cri_client::proto::{
            ContainerMetrics, DoubleValue, Metric, MetricDescriptor, PodSandboxMetrics, UInt64Value,
        };
        let metric = |name: &str, labels: &[&str]| Metric {
            name: name.to_owned(),
            label_values: labels.iter().map(|l| (*l).to_owned()).collect(),
            ..Metric::default()
        };
        let descriptors = vec![MetricDescriptor {
            name: "cpu".to_owned(),
            help: "h".to_owned(),
            label_keys: vec!["pod".to_owned()],
        }];
        let pods = vec![PodSandboxMetrics {
            pod_sandbox_id: "u".to_owned(),
            metrics: vec![
                Metric {
                    value: Some(UInt64Value { value: 7 }),
                    metric_type: 1,
                    ..metric("cpu", &["a"])
                },
                metric("cpu", &["no value"]),
                metric("unknown", &["a"]),
            ],
            container_metrics: vec![ContainerMetrics {
                container_id: "c".to_owned(),
                metrics: vec![
                    Metric {
                        double_value: Some(DoubleValue { value: 0.5 }),
                        metric_type: 1,
                        ..metric("cpu", &["b"])
                    },
                    Metric {
                        value: Some(UInt64Value { value: 9 }),
                        ..metric("cpu", &["too", "many"])
                    },
                ],
            }],
        }];
        let text = rk_kubelet_streaming::cadvisor::render(&families(descriptors, pods));
        assert_eq!(
            text,
            "# HELP cpu h\n# TYPE cpu gauge\ncpu{pod=\"a\"} 7\ncpu{pod=\"b\"} 0.5\n"
        );
    }
}
