//! Built-in `metrics.k8s.io/v1beta1` sample source for `rustkube-server-single`.
//!
//! Feeds [`rk_metrics_api::MetricsApi`] on the local node without writing to
//! storage:
//! * In [`RuntimeMode::Rt`], enumerates live running Pods bound to this node
//!   from `RaftStore` and scrapes real cgroup v2 counters through
//!   [`rk_kubelet_streaming::stats::CgroupV2StatsSource`].
//! * In [`RuntimeMode::Fake`] (tests and `--fake-runtime` sandboxes with no
//!   real container cgroups), advances monotonic per-container CPU counters
//!   from live running Pods bound to this node, encodes canonical kubelet
//!   `/metrics/resource` Prometheus text via `rk_kubelet_streaming::stats::encode`,
//!   and feeds it through `rk_metrics_api::parse_resource_metrics`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rk_api_core::Pod;
use rk_kubelet_streaming::stats::{
    CgroupV2StatsSource, ContainerCgroupEntry, ContainerResourceStats, PodCgroupEntry,
    PodResourceStats, ResourceSnapshot, ResourceStatsSource as _, encode as encode_stats,
};
use rk_metrics_api::{
    BoxFuture, ColdStart, Error, MetricsApi, MetricsConfig, MetricsSource, ParseLimits,
    ResourceSample, ScrapePermit, parse_resource_metrics,
};
use rk_raft_store::RaftStore;
use rk_store_api::{KvStore as _, Revision};

use crate::config::{DEFAULT_RT_CGROUP_PARENT, RuntimeMode, ServerConfig};
use crate::node_graph::PREFIX_PODS;

/// Annotation honored **only** in [`RuntimeMode::Fake`] to set a fake pod's
/// simulated CPU usage per container in millicores (default `10`).
pub const ANN_FAKE_CPU_MILLICORES: &str = "rustkube.io/fake-cpu-millicores";
/// Annotation honored **only** in [`RuntimeMode::Fake`] to set a fake pod's
/// simulated working-set memory per container in bytes (default `16 MiB`).
pub const ANN_FAKE_MEMORY_BYTES: &str = "rustkube.io/fake-memory-bytes";

const DEFAULT_FAKE_CPU_MILLICORES: u64 = 10;
const DEFAULT_FAKE_MEMORY_BYTES: u64 = 16 * 1024 * 1024;
const CGROUP_V2_ROOT: &str = "/sys/fs/cgroup";

#[derive(Default)]
struct FakeNodeState {
    last_scrape: Option<Instant>,
    node_cpu_seconds: f64,
    /// `(pod_uid, container_name) -> (cumulative_cpu_seconds, start_time_seconds)`.
    containers: BTreeMap<(String, String), (f64, f64)>,
}

/// Local-node [`MetricsSource`] feeding the shipped server's built-in
/// [`MetricsApi`].
pub(crate) struct LocalNodeMetricsSource {
    node_name: String,
    store: RaftStore,
    fake_runtime: bool,
    pod_cgroup_rel_parent: PathBuf,
    fake_state: Mutex<FakeNodeState>,
}

impl LocalNodeMetricsSource {
    fn new(config: &ServerConfig, store: RaftStore) -> Self {
        let pod_parent = config
            .rt_pod_cgroup_parent
            .as_deref()
            .unwrap_or_else(|| Path::new(DEFAULT_RT_CGROUP_PARENT));
        let pod_cgroup_rel_parent = pod_parent
            .strip_prefix(CGROUP_V2_ROOT)
            .unwrap_or(pod_parent)
            .to_path_buf();
        Self {
            node_name: config.node_name.clone(),
            store,
            fake_runtime: matches!(config.runtime, RuntimeMode::Fake),
            pod_cgroup_rel_parent,
            fake_state: Mutex::new(FakeNodeState::default()),
        }
    }

    async fn running_local_pods(&self) -> Result<Vec<Pod>, Error> {
        let opts = rk_wire::DecodeOptions::default();
        let mut pods = Vec::new();
        let mut cursor: Option<Vec<u8>> = None;
        let mut rev: Option<Revision> = None;
        loop {
            let page = self
                .store
                .list_page(PREFIX_PODS, cursor.as_deref(), 512, rev)
                .await
                .map_err(|e| Error::scrape(format!("list pods for built-in metrics: {e}")))?;
            rev = Some(page.rev);
            for kv in page.entries {
                let Ok(pod) = rk_wire::decode_protobuf::<Pod>(&kv.value, &opts) else {
                    continue;
                };
                if pod.spec.node_name == self.node_name
                    && pod.status.phase == "Running"
                    && pod.metadata.deletion_timestamp.is_none()
                {
                    pods.push(pod);
                }
            }
            match page.continue_after {
                Some(next) => cursor = Some(next.to_vec()),
                None => break,
            }
        }
        Ok(pods)
    }

    fn snapshot_fake(&self, pods: &[Pod]) -> ResourceSnapshot {
        let now_inst = Instant::now();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64());

        let mut st = self
            .fake_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let dt = st.last_scrape.map_or(0.0, |prev| {
            now_inst.saturating_duration_since(prev).as_secs_f64()
        });
        st.last_scrape = Some(now_inst);

        let mut live_keys = BTreeSet::new();
        let mut snap = ResourceSnapshot::default();
        let mut node_cpu_delta = 0.05 * dt;
        let mut node_mem_bytes = 64 * 1024 * 1024u64;

        for pod in pods {
            let ann = pod.metadata.annotations.as_ref();
            let cpu_milli = ann
                .and_then(|a| a.get(ANN_FAKE_CPU_MILLICORES))
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(DEFAULT_FAKE_CPU_MILLICORES);
            let mem_bytes = ann
                .and_then(|a| a.get(ANN_FAKE_MEMORY_BYTES))
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(DEFAULT_FAKE_MEMORY_BYTES);
            #[allow(clippy::cast_precision_loss)]
            let rate_cores = (cpu_milli as f64) / 1_000.0;

            let pod_key_id = if pod.metadata.uid.is_empty() {
                format!("{}/{}", pod.metadata.namespace, pod.metadata.name)
            } else {
                pod.metadata.uid.clone()
            };

            let mut pod_cpu = 0.0f64;
            let mut pod_mem = 0u64;
            let mut has_container = false;

            for c in pod.spec.containers.iter().flatten() {
                has_container = true;
                let key = (pod_key_id.clone(), c.name.clone());
                live_keys.insert(key.clone());
                let (cum_cpu, start_time) = match st.containers.get_mut(&key) {
                    Some(entry) => {
                        let delta = rate_cores * dt;
                        entry.0 += delta;
                        node_cpu_delta += delta;
                        *entry
                    }
                    None => {
                        let init = (0.0, now_unix);
                        st.containers.insert(key, init);
                        init
                    }
                };
                pod_cpu += cum_cpu;
                pod_mem = pod_mem.saturating_add(mem_bytes);
                snap.containers.push(ContainerResourceStats {
                    namespace: pod.metadata.namespace.clone(),
                    pod: pod.metadata.name.clone(),
                    container: c.name.clone(),
                    cpu_usage_seconds: Some(cum_cpu),
                    memory_working_set_bytes: Some(mem_bytes),
                    start_time_seconds: start_time,
                });
            }

            if has_container {
                node_mem_bytes = node_mem_bytes.saturating_add(pod_mem);
                snap.pods.push(PodResourceStats {
                    namespace: pod.metadata.namespace.clone(),
                    pod: pod.metadata.name.clone(),
                    cpu_usage_seconds: Some(pod_cpu),
                    memory_working_set_bytes: Some(pod_mem),
                });
            }
        }

        st.containers.retain(|k, _| live_keys.contains(k));
        st.node_cpu_seconds += node_cpu_delta;
        snap.node_cpu_usage_seconds = Some(st.node_cpu_seconds);
        snap.node_memory_working_set_bytes = Some(node_mem_bytes);
        snap
    }

    fn cgroup_entries(&self, pods: &[Pod]) -> Vec<PodCgroupEntry> {
        let mut entries = Vec::with_capacity(pods.len());
        for pod in pods {
            if pod.metadata.uid.is_empty() {
                continue;
            }
            let pod_rel = self
                .pod_cgroup_rel_parent
                .join(format!("pod-{}", pod.metadata.uid));
            let containers = pod
                .spec
                .containers
                .iter()
                .flatten()
                .map(|c| ContainerCgroupEntry {
                    name: c.name.clone(),
                    cgroup_rel_path: pod_rel.join(&c.name),
                    start_time_seconds: None,
                })
                .collect();
            entries.push(PodCgroupEntry {
                namespace: pod.metadata.namespace.clone(),
                name: pod.metadata.name.clone(),
                cgroup_rel_path: Some(pod_rel),
                containers,
            });
        }
        entries
    }
}

impl MetricsSource for LocalNodeMetricsSource {
    fn node_name(&self) -> &str {
        &self.node_name
    }

    fn scrape(&self) -> BoxFuture<'_, rk_metrics_api::Result<ResourceSample>> {
        Box::pin(async move {
            let pods = self.running_local_pods().await?;
            let snap = if self.fake_runtime {
                self.snapshot_fake(&pods)
            } else {
                let entries = self.cgroup_entries(&pods);
                tokio::task::spawn_blocking(move || {
                    CgroupV2StatsSource::new(CGROUP_V2_ROOT)
                        .with_pods(entries)
                        .snapshot()
                })
                .await
                .map_err(|e| Error::scrape(format!("cgroup metrics scrape task failed: {e}")))?
            };
            let mut text = String::new();
            encode_stats(&snap, &mut text);
            parse_resource_metrics(text.as_bytes(), &ParseLimits::default())
        })
    }

    fn scrape_with_permit(
        &self,
        permit: ScrapePermit,
    ) -> BoxFuture<'_, rk_metrics_api::Result<ResourceSample>> {
        Box::pin(async move {
            let pods = self.running_local_pods().await?;
            let snap = if self.fake_runtime {
                let s = self.snapshot_fake(&pods);
                drop(permit);
                s
            } else {
                let entries = self.cgroup_entries(&pods);
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    CgroupV2StatsSource::new(CGROUP_V2_ROOT)
                        .with_pods(entries)
                        .snapshot()
                })
                .await
                .map_err(|e| Error::scrape(format!("cgroup metrics scrape task failed: {e}")))?
            };
            let mut text = String::new();
            encode_stats(&snap, &mut text);
            parse_resource_metrics(text.as_bytes(), &ParseLimits::default())
        })
    }
}

/// Builds the shipped server's built-in [`MetricsApi`] wired to the local node
/// sample source.
pub(crate) fn build_builtin_metrics_api(
    config: &ServerConfig,
    store: &RaftStore,
) -> Arc<MetricsApi> {
    let api = Arc::new(MetricsApi::new(MetricsConfig {
        min_scrape_interval: Duration::from_secs(2),
        cold_start: ColdStart::Sample(Duration::from_millis(250)),
        ..MetricsConfig::default()
    }));
    let source: Arc<dyn MetricsSource> =
        Arc::new(LocalNodeMetricsSource::new(config, store.clone()));
    api.set_sources(vec![source]);
    api
}
