//! `/metrics/cadvisor` over the CRI: the kubelet's side, which takes pod and
//! container metrics from a CRI runtime, and the runtime's side, which
//! collects them for its CRI service.

use std::path::PathBuf;
use std::sync::Arc;

use rk_api_core::{ContainerState, ContainerStateRunning, ContainerStatus, Pod};
use rk_api_meta::Time;
use rk_kubelet::runtime::PodRuntime as _;
use rk_kubelet_streaming::cadvisor::{
    CadvisorSnapshot, CadvisorStatsSource, MetricDescription, MetricFamily, families, pod_catalog,
};
#[cfg(feature = "cri")]
use rk_kubelet_streaming::cadvisor::render;

use crate::cadvisor_collect::KubeletCadvisorStats;
use crate::kubelet_env::NodePodRuntime;
use crate::node_metrics::{CGROUP_V2_ROOT, UsageMode};

/// Reads the pod and container metrics of a CRI runtime. Called on a blocking
/// thread.
#[cfg(feature = "cri")]
pub type CriMetricsFetch = Arc<dyn Fn() -> std::io::Result<Vec<MetricFamily>> + Send + Sync>;

/// `/metrics/cadvisor` with pod and container metrics from a CRI runtime's
/// `ListPodSandboxMetrics` (`PodAndContainerStatsFromCRI`); only the node's own
/// series are read locally. A runtime that cannot be read fails the scrape:
/// local numbers never stand in for it.
#[cfg(feature = "cri")]
struct CriCadvisorStats {
    node: KubeletCadvisorStats,
    fetch: CriMetricsFetch,
}

#[cfg(feature = "cri")]
impl CadvisorStatsSource for CriCadvisorStats {
    fn cadvisor_snapshot(&self) -> CadvisorSnapshot {
        self.node.cadvisor_snapshot()
    }

    fn cadvisor_text(&self) -> std::io::Result<String> {
        let mut all = families(&self.cadvisor_snapshot());
        all.extend((self.fetch)()?);
        Ok(render(&all))
    }
}

/// The [`CadvisorStatsSource`] of a kubelet that takes pod and container
/// metrics from `fetch`.
#[cfg(feature = "cri")]
#[must_use]
pub fn cri_cadvisor_source(
    node: &str,
    usage: UsageMode,
    fetch: CriMetricsFetch,
) -> Arc<dyn CadvisorStatsSource> {
    Arc::new(CriCadvisorStats {
        node: KubeletCadvisorStats::new(
            node,
            PathBuf::from(CGROUP_V2_ROOT),
            usage,
            Arc::new(Vec::new),
            None,
        ),
        fetch,
    })
}

/// The cAdvisor metrics of what runs in `runtime`, for its CRI service: the
/// kubelet's collector over the runtime's own sandboxes and containers.
///
/// # Errors
/// The runtime cannot be listed.
pub async fn runtime_cadvisor_families(
    runtime: &NodePodRuntime,
    usage: &UsageMode,
) -> rk_kubelet::Result<Vec<MetricFamily>> {
    let sandboxes = runtime.list_sandboxes().await?;
    let containers = runtime.list_containers(None).await?;
    let mut pods = runtime_pods(sandboxes, &containers);
    for pod in &mut pods {
        for c in &mut pod.status.container_statuses {
            let image = runtime.container_image(&pod.metadata.uid, &c.name).await;
            c.image = image.unwrap_or_default();
        }
    }
    let usage = usage.clone();
    let collect = move || {
        let snapshot = KubeletCadvisorStats::new(
            RUNTIME_NODE,
            PathBuf::from(CGROUP_V2_ROOT),
            usage,
            Arc::new(move || pods.clone()),
            None,
        )
        .cadvisor_snapshot();
        let mut out = families(&CadvisorSnapshot {
            containers: snapshot.containers,
            pod_network: snapshot.pod_network,
            ..CadvisorSnapshot::default()
        });
        out.retain(|f| f.name != KUBELET_ONLY);
        out
    };
    tokio::task::spawn_blocking(collect)
        .await
        .map_err(|e| rk_kubelet::Error::new(rk_kubelet::ErrorKind::Runtime, e.to_string()))
}

/// Measured in the kubelet's log directory, which the runtime does not know.
const KUBELET_ONLY: &str = "container_fs_usage_bytes";

/// What [`runtime_cadvisor_families`] can return, whatever runs.
#[must_use]
pub fn runtime_cadvisor_descriptors() -> Arc<[MetricDescription]> {
    pod_catalog()
        .iter()
        .filter(|d| d.name != KUBELET_ONLY)
        .cloned()
        .collect()
}

/// `spec.nodeName` of [`runtime_pods`].
const RUNTIME_NODE: &str = "runtime";

/// The running pods as the runtime knows them, in the shape the collector reads.
/// Of two sandboxes with one namespace and name, the newest.
fn runtime_pods(
    mut sandboxes: Vec<rk_kubelet::runtime::SandboxInfo>,
    containers: &[rk_kubelet::runtime::ContainerInfo],
) -> Vec<Pod> {
    sandboxes.retain(|sb| sb.ready);
    sandboxes.sort_by_key(|sb| core::cmp::Reverse(sb.created_ns));
    let mut seen = std::collections::BTreeSet::new();
    sandboxes.retain(|sb| seen.insert((sb.namespace.clone(), sb.name.clone())));
    sandboxes
        .into_iter()
        .map(|sb| {
            let mut pod = Pod::default();
            RUNTIME_NODE.clone_into(&mut pod.spec.node_name);
            // Unknown: do not take the interfaces of the node for the pod's own.
            pod.spec.host_network = sb.host_network.unwrap_or(true);
            pod.status.container_statuses = containers
                .iter()
                .filter(|c| c.pod_uid == sb.pod_uid && c.is_running())
                .map(|c| {
                    let started = i64::try_from(c.started_ns / 1_000_000_000).unwrap_or(0);
                    ContainerStatus {
                        name: c.name.clone(),
                        container_id: format!("rustkube://{}", c.id),
                        state: ContainerState {
                            running: Some(Box::new(ContainerStateRunning {
                                started_at: Time::from_unix_seconds(started),
                            })),
                            ..ContainerState::default()
                        },
                        ..ContainerStatus::default()
                    }
                })
                .collect();
            pod.metadata.namespace = sb.namespace;
            pod.metadata.name = sb.name;
            pod.metadata.uid = sb.pod_uid;
            pod
        })
        .collect()
}
