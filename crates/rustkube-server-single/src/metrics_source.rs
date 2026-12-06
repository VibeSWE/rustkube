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
/// Prefix of every `rustkube-rt` container cgroup leaf (`crates/rustkube-rt/src/ids.rs`).
const RT_LEAF_PREFIX: &str = "ctr-";
/// Maximum pod UID length accepted by `rustkube-rt/src/ids.rs`.
const MAX_POD_UID: usize = 63;
/// Maximum runtime container ID length accepted as a single cgroup leaf component.
const MAX_CONTAINER_ID: usize = 128;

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
    cgroup_root: PathBuf,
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
            cgroup_root: PathBuf::from(CGROUP_V2_ROOT),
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
}

/// Validates a pod UID per `rustkube-rt/src/ids.rs` (`[A-Za-z0-9][A-Za-z0-9_-]{0,62}`).
fn is_valid_pod_uid(s: &str) -> bool {
    let b = s.as_bytes();
    let Some((&first, _)) = b.split_first() else {
        return false;
    };
    b.len() <= MAX_POD_UID
        && first.is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

/// Validates a runtime container ID as a single non-traversing path component
/// per `rustkube-anchor::wire::ContainerId` (`[A-Za-z0-9_][A-Za-z0-9._-]*`).
fn is_valid_container_id(s: &str) -> bool {
    let b = s.as_bytes();
    let Some((&first, _)) = b.split_first() else {
        return false;
    };
    b.len() <= MAX_CONTAINER_ID
        && (first.is_ascii_alphanumeric() || first == b'_')
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// Strips any CRI runtime scheme prefix (such as `"rustkube://"` or `"rk://"`)
/// from a `PodStatus.containerStatuses[*].containerID`.
fn strip_container_id_scheme(raw: &str) -> &str {
    raw.split_once("://").map_or(raw, |(_, id)| id)
}

/// Resolves a container's relative cgroup v2 leaf path under `cgroup_root`,
/// matching `rustkube-rt/src/ids.rs::resolve_existing_leaf`:
/// `pod-<uid>/ctr-<runtime-container-id>` first, falling back to a pre-R2 real
/// directory `pod-<uid>/<runtime-container-id>` only when `<id>` does not
/// start with `ctr-`.
fn resolve_container_cgroup_rel(cgroup_root: &Path, pod_rel: &Path, runtime_id: &str) -> PathBuf {
    let cur_rel = pod_rel.join(format!("{RT_LEAF_PREFIX}{runtime_id}"));
    let is_dir = |rel: &Path| {
        std::fs::symlink_metadata(cgroup_root.join(rel)).is_ok_and(|m| m.file_type().is_dir())
    };
    if is_dir(&cur_rel) {
        return cur_rel;
    }
    if !runtime_id.starts_with(RT_LEAF_PREFIX) {
        let legacy_rel = pod_rel.join(runtime_id);
        if is_dir(&legacy_rel) {
            return legacy_rel;
        }
    }
    cur_rel
}

/// Builds [`PodCgroupEntry`] records for `pods` using each running container's
/// runtime `containerID` from `pod.status.container_statuses` (which changes
/// across container restarts as the restart attempt increments), matching the
/// `pod-<uid>/ctr-<runtime-container-id>` layout created by `rustkube-rt`.
pub(crate) fn build_rt_cgroup_entries(
    cgroup_root: &Path,
    pod_cgroup_rel_parent: &Path,
    pods: &[Pod],
) -> Vec<PodCgroupEntry> {
    let mut entries = Vec::with_capacity(pods.len());
    for pod in pods {
        if !is_valid_pod_uid(&pod.metadata.uid) {
            continue;
        }
        let pod_rel = pod_cgroup_rel_parent.join(format!("pod-{}", pod.metadata.uid));
        let statuses: BTreeMap<&str, &rk_api_core::ContainerStatus> = pod
            .status
            .container_statuses
            .iter()
            .map(|st| (st.name.as_str(), st))
            .collect();
        let containers = pod
            .spec
            .containers
            .iter()
            .flatten()
            .map(|c| {
                let st = statuses.get(c.name.as_str()).copied();
                let runtime_id = st
                    .map(|s| strip_container_id_scheme(&s.container_id))
                    .filter(|id| is_valid_container_id(id));
                let cgroup_rel_path = match runtime_id {
                    Some(id) => resolve_container_cgroup_rel(cgroup_root, &pod_rel, id),
                    None if is_valid_container_id(&c.name) => {
                        resolve_container_cgroup_rel(cgroup_root, &pod_rel, &c.name)
                    }
                    None => pod_rel.join(format!("{RT_LEAF_PREFIX}unknown")),
                };
                #[allow(clippy::cast_precision_loss)]
                let start_time_seconds = st
                    .and_then(|s| s.state.running.as_deref())
                    .map(|r| r.started_at)
                    .filter(|t| !t.is_zero())
                    .map(|t| t.unix_seconds() as f64);
                ContainerCgroupEntry {
                    name: c.name.clone(),
                    cgroup_rel_path,
                    start_time_seconds,
                }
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
                let cgroup_root = self.cgroup_root.clone();
                let pod_parent = self.pod_cgroup_rel_parent.clone();
                tokio::task::spawn_blocking(move || {
                    let entries = build_rt_cgroup_entries(&cgroup_root, &pod_parent, &pods);
                    CgroupV2StatsSource::new(&cgroup_root)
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
                let cgroup_root = self.cgroup_root.clone();
                let pod_parent = self.pod_cgroup_rel_parent.clone();
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    let entries = build_rt_cgroup_entries(&cgroup_root, &pod_parent, &pods);
                    CgroupV2StatsSource::new(&cgroup_root)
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

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_core::{
        Container, ContainerState, ContainerStateRunning, ContainerStatus, PodSpec, PodStatus,
    };
    use rk_api_meta::{ObjectMeta, Time};
    use tempfile::TempDir;

    fn write_cgroup_stats(dir: &Path, cpu_usec: u64, mem_current: u64, inactive_file: u64) {
        std::fs::create_dir_all(dir).expect("create cgroup dir");
        std::fs::write(dir.join("cpu.stat"), format!("usage_usec {cpu_usec}\n"))
            .expect("write cpu.stat");
        std::fs::write(dir.join("memory.current"), format!("{mem_current}\n"))
            .expect("write memory.current");
        std::fs::write(
            dir.join("memory.stat"),
            format!("inactive_file {inactive_file}\n"),
        )
        .expect("write memory.stat");
    }

    fn pod_with_status(
        uid: &str,
        container_name: &str,
        container_id: &str,
        started_at_unix: i64,
    ) -> Pod {
        Pod {
            metadata: ObjectMeta {
                name: "web-0".to_owned(),
                namespace: "default".to_owned(),
                uid: uid.to_owned(),
                ..ObjectMeta::default()
            },
            spec: PodSpec {
                node_name: "node-a".to_owned(),
                containers: Some(vec![Container {
                    name: container_name.to_owned(),
                    image: "busybox:1.36".to_owned(),
                    ..Container::default()
                }]),
                ..PodSpec::default()
            },
            status: PodStatus {
                phase: "Running".to_owned(),
                container_statuses: vec![ContainerStatus {
                    name: container_name.to_owned(),
                    container_id: container_id.to_owned(),
                    state: ContainerState {
                        running: Some(Box::new(ContainerStateRunning {
                            started_at: Time::from_unix_seconds(started_at_unix),
                        })),
                        ..ContainerState::default()
                    },
                    ..ContainerStatus::default()
                }],
                ..PodStatus::default()
            },
            ..Pod::default()
        }
    }

    #[test]
    fn r3a_p1_3_reads_rustkube_rt_ctr_leaf_and_tracks_restarts() {
        let root = TempDir::new().expect("tempdir");
        let parent_rel = Path::new("rustkube.slice");
        // Node-level root cgroup stats.
        write_cgroup_stats(root.path(), 10_000_000, 512 * 1024 * 1024, 64 * 1024 * 1024);

        let uid = "0b8c3f6e-9d2a-4c1e-8f7b-5a6d4e3c2b1a";
        let pod_dir = root.path().join(parent_rel).join(format!("pod-{uid}"));
        // Real Linux cgroup v2 exposes rolled-up stats at the pod directory too.
        write_cgroup_stats(&pod_dir, 2_500_000, 48 * 1024 * 1024, 8 * 1024 * 1024);

        // Attempt 0: exact `rustkube-rt` cgroup leaf `pod-<uid>/ctr-<runtime-container-id>`.
        // Notice there is NO `pod-<uid>/app` directory!
        let cid0 = rk_kubelet::runtime::container_id(uid, "app", 0);
        write_cgroup_stats(
            &pod_dir.join(format!("ctr-{cid0}")),
            2_500_000,        // 2.5 CPU-seconds
            48 * 1024 * 1024, // 48 MiB current
            8 * 1024 * 1024,  // 8 MiB inactive_file -> 40 MiB working set
        );

        let pod0 = pod_with_status(uid, "app", &format!("rustkube://{cid0}"), 1_750_000_000);
        let entries0 = build_rt_cgroup_entries(root.path(), parent_rel, &[pod0]);
        assert_eq!(entries0.len(), 1);
        assert_eq!(
            entries0[0].containers[0].cgroup_rel_path,
            parent_rel
                .join(format!("pod-{uid}"))
                .join(format!("ctr-{cid0}"))
        );

        let snap0 = CgroupV2StatsSource::new(root.path())
            .with_pods(entries0)
            .snapshot();
        assert!(
            !snap0.scrape_error,
            "attempt 0 scrape must succeed: {snap0:?}"
        );
        let mut text0 = String::new();
        encode_stats(&snap0, &mut text0);
        let sample0 = parse_resource_metrics(text0.as_bytes(), &ParseLimits::default())
            .expect("parse attempt 0 resource metrics");
        let key = rk_metrics_api::prom::ContainerKey {
            namespace: "default".to_owned(),
            pod: "web-0".to_owned(),
            container: "app".to_owned(),
        };
        assert_eq!(sample0.containers.len(), 1);
        let c0 = sample0
            .containers
            .get(&key)
            .expect("attempt 0 container sample");
        assert_eq!(c0.usage.cpu_ns, Some(2_500_000_000));
        assert_eq!(
            c0.usage.memory_bytes,
            Some(40 * 1024 * 1024),
            "working set = memory.current - inactive_file"
        );
        assert_eq!(c0.start_ns, Some(1_750_000_000 * 1_000_000_000));

        // Simulate a container restart (attempt 1): old attempt-0 cgroup dir
        // may still linger, while pod status now points to `rustkube://<cid1>`.
        let cid1 = rk_kubelet::runtime::container_id(uid, "app", 1);
        assert_ne!(cid0, cid1);
        write_cgroup_stats(
            &pod_dir.join(format!("ctr-{cid1}")),
            900_000,          // 0.9 CPU-seconds in restarted container
            96 * 1024 * 1024, // 96 MiB current
            16 * 1024 * 1024, // 16 MiB inactive_file -> 80 MiB working set
        );

        let pod1 = pod_with_status(uid, "app", &format!("rustkube://{cid1}"), 1_750_000_120);
        let entries1 = build_rt_cgroup_entries(root.path(), parent_rel, &[pod1]);
        assert_eq!(
            entries1[0].containers[0].cgroup_rel_path,
            parent_rel
                .join(format!("pod-{uid}"))
                .join(format!("ctr-{cid1}"))
        );
        let snap1 = CgroupV2StatsSource::new(root.path())
            .with_pods(entries1)
            .snapshot();
        assert!(
            !snap1.scrape_error,
            "attempt 1 scrape must succeed: {snap1:?}"
        );
        let mut text1 = String::new();
        encode_stats(&snap1, &mut text1);
        let sample1 = parse_resource_metrics(text1.as_bytes(), &ParseLimits::default())
            .expect("parse attempt 1 resource metrics");
        let c1 = sample1
            .containers
            .get(&key)
            .expect("attempt 1 container sample");
        assert_eq!(c1.usage.cpu_ns, Some(900_000_000));
        assert_eq!(c1.usage.memory_bytes, Some(80 * 1024 * 1024));
        assert_eq!(c1.start_ns, Some(1_750_000_120 * 1_000_000_000));

        // Also verify `rk://` scheme prefix and pre-R2 legacy `<id>` fallback.
        let legacy_id = "legacy-ctr-0";
        write_cgroup_stats(&pod_dir.join(legacy_id), 1_000_000, 32 * 1024 * 1024, 0);
        let pod_legacy = pod_with_status(uid, "app", &format!("rk://{legacy_id}"), 1_750_000_200);
        let entries_legacy = build_rt_cgroup_entries(root.path(), parent_rel, &[pod_legacy]);
        assert_eq!(
            entries_legacy[0].containers[0].cgroup_rel_path,
            parent_rel.join(format!("pod-{uid}")).join(legacy_id)
        );

        // Path-traversal containerID or pod UID must be rejected safely.
        let evil_pod = pod_with_status("../escape", "app", "rustkube://ok-0", 1_750_000_000);
        assert!(build_rt_cgroup_entries(root.path(), parent_rel, &[evil_pod]).is_empty());
        let evil_cid = pod_with_status(uid, "app", "rustkube://../../etc", 1_750_000_000);
        let entries_evil = build_rt_cgroup_entries(root.path(), parent_rel, &[evil_cid]);
        assert_eq!(
            entries_evil[0].containers[0].cgroup_rel_path,
            parent_rel.join(format!("pod-{uid}")).join("ctr-app"),
            "invalid containerID must not traverse outside pod cgroup"
        );
    }
}
