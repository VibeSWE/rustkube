//! On-demand `/metrics/cadvisor` collector for the embedded / agent kubelet.
//!
//! Reads live cgroup v2 statistics (`cpu.stat`, `cpu.max`, `cpu.weight`,
//! `memory.current`, `memory.stat`, `memory.peak`, `memory.events`,
//! `memory.max`, `memory.low`, `memory.swap.current`, `memory.swap.max`,
//! `io.stat`, `pids.current`, `pids.max`, `cgroup.procs`) and `/proc/<pid>`
//! (`fd`, `status`, `limits`) strictly when `/metrics/cadvisor` is scraped,
//! without adding any overhead to `/metrics/resource` or `/stats/summary`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rk_api_core::{Container, ContainerStatus, Pod};
use rk_kubelet_streaming::cadvisor::{
    CadvisorContainerStats, CadvisorContainerTarget, CadvisorFsDeviceStats,
    CadvisorNetInterfaceStats, CadvisorPodNetworkStats, CadvisorSnapshot, CadvisorStatsSource,
    DEFAULT_CPU_PERIOD_US, collect_container_cgroup, host_page_size, milli_cpu_to_shares,
    read_cgroup_first_pid, read_node_fs_stats, read_node_root_stats, read_proc_net_dev,
    read_proc_pid_net_dev, round_down_to_page_size, unix_now_seconds,
};
use rk_kubelet_streaming::summary::bounded_du;
use rustkube_rt::ids::{ContainerId, PodUid, resolve_existing_leaf};

use crate::node_metrics::{
    FAKE_DEFAULT_CPU_MILLI, FAKE_DEFAULT_MEMORY_BYTES, SyncPodLister, UsageMode,
    proc_stat_cpu_seconds,
};

/// Upper bound on directory entries walked when measuring a container's CRI log
/// directory for `container_fs_usage_bytes`.
const MAX_LOG_DU_ENTRIES: usize = 256;

/// On-demand cAdvisor collector backing `/metrics/cadvisor` on both the
/// authenticated kubelet HTTPS endpoint (`:10250`) and the opt-in loopback
/// read-only listener (`:10255`).
pub(crate) struct KubeletCadvisorStats {
    node: String,
    cgroup_root: PathBuf,
    proc_root: PathBuf,
    log_root: Option<PathBuf>,
    mode: UsageMode,
    lister: SyncPodLister,
}

impl core::fmt::Debug for KubeletCadvisorStats {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KubeletCadvisorStats")
            .field("node", &self.node)
            .field("cgroup_root", &self.cgroup_root)
            .field("proc_root", &self.proc_root)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl KubeletCadvisorStats {
    /// Construct a new on-demand cAdvisor collector for `node`.
    #[must_use]
    pub(crate) fn new(
        node: impl Into<String>,
        cgroup_root: PathBuf,
        mode: UsageMode,
        lister: SyncPodLister,
        log_root: Option<PathBuf>,
    ) -> Self {
        Self {
            node: node.into(),
            cgroup_root,
            proc_root: PathBuf::from("/proc"),
            log_root,
            mode,
            lister,
        }
    }
    fn collect_cgroup_pod_network(&self, p: &Pod, leaf: &Path) -> Option<CadvisorPodNetworkStats> {
        let pid = read_cgroup_first_pid(leaf)?;
        let interfaces = read_proc_pid_net_dev(&self.proc_root, pid);
        if interfaces.is_empty() {
            return None;
        }
        let pod_rel = leaf.parent().map_or_else(
            || rel_to(&self.cgroup_root, leaf),
            |par| rel_to(&self.cgroup_root, par),
        );
        let pod_id = {
            let s = pod_rel.to_string_lossy();
            let trimmed = s.trim_start_matches('/');
            if trimmed.is_empty() {
                "/".to_owned()
            } else {
                format!("/{trimmed}")
            }
        };
        Some(CadvisorPodNetworkStats {
            id: pod_id,
            name: format!("pod-{}", p.metadata.uid),
            image: String::new(),
            namespace: p.metadata.namespace.clone(),
            pod: p.metadata.name.clone(),
            container: "POD".to_owned(),
            interfaces,
        })
    }

    fn collect_node_fs_and_network(
        &self,
    ) -> (Vec<CadvisorFsDeviceStats>, Vec<CadvisorNetInterfaceStats>) {
        match &self.mode {
            UsageMode::Cgroup { .. } => (
                read_node_fs_stats(&self.proc_root, Path::new("/"))
                    .into_iter()
                    .collect(),
                read_proc_net_dev(&self.proc_root.join("net/dev"), true),
            ),
            UsageMode::Fake => (
                vec![CadvisorFsDeviceStats {
                    device: "/dev/sda1".to_owned(),
                    limit_bytes: 10 << 30,
                    usage_bytes: 1 << 30,
                    inodes_total: 655_360,
                    inodes_free: 600_000,
                    ..CadvisorFsDeviceStats::default()
                }],
                vec![CadvisorNetInterfaceStats {
                    interface: "eth0".to_owned(),
                    receive_bytes_total: 1024,
                    receive_packets_total: 8,
                    receive_errors_total: 0,
                    receive_packets_dropped_total: 0,
                    transmit_bytes_total: 1024,
                    transmit_packets_total: 8,
                    transmit_errors_total: 0,
                    transmit_packets_dropped_total: 0,
                }],
            ),
        }
    }
}

fn fake_pod_network(p: &Pod) -> CadvisorPodNetworkStats {
    CadvisorPodNetworkStats {
        id: format!("/kubepods/pod-{}", p.metadata.uid),
        name: format!("pod-{}", p.metadata.uid),
        image: String::new(),
        namespace: p.metadata.namespace.clone(),
        pod: p.metadata.name.clone(),
        container: "POD".to_owned(),
        interfaces: vec![CadvisorNetInterfaceStats {
            interface: "eth0".to_owned(),
            receive_bytes_total: 256,
            receive_packets_total: 4,
            receive_errors_total: 0,
            receive_packets_dropped_total: 0,
            transmit_bytes_total: 256,
            transmit_packets_total: 4,
            transmit_errors_total: 0,
            transmit_packets_dropped_total: 0,
        }],
    }
}

impl CadvisorStatsSource for KubeletCadvisorStats {
    fn cadvisor_snapshot(&self) -> CadvisorSnapshot {
        let pods = (self.lister)();
        let now_s = unix_now_seconds();
        let now_ms = unix_ms();
        let meminfo = self.proc_root.join("meminfo");
        let (mut node_cpu, node_mem) = read_node_root_stats(&self.cgroup_root, &meminfo);
        if node_cpu.is_none() {
            node_cpu = std::fs::read_to_string(self.proc_root.join("stat"))
                .ok()
                .as_deref()
                .and_then(proc_stat_cpu_seconds);
        }

        let mut ctr_map: BTreeMap<(String, String, String), CadvisorContainerStats> =
            BTreeMap::new();
        let mut pod_net_map: BTreeMap<(String, String), CadvisorPodNetworkStats> = BTreeMap::new();

        for p in pods
            .iter()
            .filter(|p| p.spec.node_name == self.node)
            .filter(|p| !matches!(p.status.phase.as_str(), "Succeeded" | "Failed"))
        {
            let pod_key = (p.metadata.namespace.clone(), p.metadata.name.clone());
            for ctr in running_cadvisor_containers(p) {
                let stats = match &self.mode {
                    UsageMode::Cgroup { pod_parent, .. } => {
                        let Some(uid) = PodUid::new(&p.metadata.uid) else {
                            continue;
                        };
                        let Some(cid) = ContainerId::new(&ctr.runtime_id) else {
                            continue;
                        };
                        let Ok(leaf) = resolve_existing_leaf(pod_parent, &uid, &cid) else {
                            continue;
                        };
                        if !p.spec.host_network && !pod_net_map.contains_key(&pod_key) {
                            if let Some(pnet) = self.collect_cgroup_pod_network(p, &leaf) {
                                pod_net_map.insert(pod_key.clone(), pnet);
                            }
                        }
                        let rel = rel_to(&self.cgroup_root, &leaf);
                        let fs_usage_bytes = self
                            .log_root
                            .as_deref()
                            .map_or(0, |lr| container_log_bytes(lr, p, &ctr.name));
                        #[allow(clippy::cast_precision_loss)]
                        let started = (ctr.started_unix_s > 0).then_some(ctr.started_unix_s as f64);
                        let target = CadvisorContainerTarget {
                            namespace: p.metadata.namespace.clone(),
                            pod: p.metadata.name.clone(),
                            container: ctr.name.clone(),
                            runtime_id: ctr.runtime_id,
                            image: ctr.image,
                            cgroup_rel_path: rel,
                            start_time_seconds: started,
                            spec_cpu_request_milli: ctr.request_cpu_milli,
                            spec_memory_limit_bytes: ctr.limit_memory_bytes,
                            fs_usage_bytes,
                        };
                        collect_container_cgroup(&self.cgroup_root, &self.proc_root, &target, now_s)
                    }
                    UsageMode::Fake => {
                        if !p.spec.host_network && !pod_net_map.contains_key(&pod_key) {
                            pod_net_map.insert(pod_key.clone(), fake_pod_network(p));
                        }
                        fake_cadvisor_container(p, &ctr, now_s, now_ms)
                    }
                };
                ctr_map.insert(
                    (
                        p.metadata.namespace.clone(),
                        p.metadata.name.clone(),
                        stats.container.clone(),
                    ),
                    stats,
                );
            }
        }

        let (node_fs, node_network) = self.collect_node_fs_and_network();

        CadvisorSnapshot {
            node_cpu_usage_seconds: node_cpu,
            node_memory_working_set_bytes: node_mem,
            node_fs,
            node_network,
            pod_network: pod_net_map.into_values().collect(),
            containers: ctr_map.into_values().collect(),
        }
    }
}

struct RunningContainerInfo {
    name: String,
    runtime_id: String,
    image: String,
    started_unix_s: i64,
    request_cpu_milli: u64,
    request_memory_bytes: u64,
    limit_cpu_milli: u64,
    limit_memory_bytes: u64,
}

fn qty_of(
    map: Option<&BTreeMap<String, rk_api_meta::Quantity>>,
    key: &str,
    f: fn(&rk_api_meta::Quantity) -> Option<i64>,
) -> u64 {
    map.and_then(|r| r.get(key))
        .and_then(f)
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0)
}

fn running_cadvisor_containers(p: &Pod) -> Vec<RunningContainerInfo> {
    fn spec_of<'a>(specs: &'a [Container], name: &str) -> Option<&'a Container> {
        specs.iter().find(|c| c.name == name)
    }
    let regular = p.spec.containers.as_deref().unwrap_or_default();
    let init = p.spec.init_containers.as_slice();
    let s = &p.status;
    s.container_statuses
        .iter()
        .map(|cs| (spec_of(regular, &cs.name), cs))
        .chain(
            s.init_container_statuses
                .iter()
                .map(|cs| (spec_of(init, &cs.name), cs)),
        )
        .chain(s.ephemeral_container_statuses.iter().map(|cs| (None, cs)))
        .filter_map(|(spec, cs)| build_running_info(spec, cs))
        .collect()
}

fn build_running_info(
    spec: Option<&Container>,
    cs: &ContainerStatus,
) -> Option<RunningContainerInfo> {
    let running = cs.state.running.as_ref()?;
    let runtime_id = cs
        .container_id
        .split_once("://")
        .map_or(cs.container_id.as_str(), |(_, id)| id);
    if runtime_id.is_empty() {
        return None;
    }
    let image = if !cs.image.is_empty() {
        cs.image.clone()
    } else {
        spec.map_or_else(String::new, |c| c.image.clone())
    };
    let reqs = spec.and_then(|c| c.resources.requests.as_ref());
    let lims = spec.and_then(|c| c.resources.limits.as_ref());
    Some(RunningContainerInfo {
        name: cs.name.clone(),
        runtime_id: runtime_id.to_owned(),
        image,
        started_unix_s: running.started_at.unix_seconds(),
        request_cpu_milli: qty_of(reqs, "cpu", rk_api_meta::Quantity::as_milli_i64),
        request_memory_bytes: qty_of(reqs, "memory", rk_api_meta::Quantity::as_bytes_i64),
        limit_cpu_milli: qty_of(lims, "cpu", rk_api_meta::Quantity::as_milli_i64),
        limit_memory_bytes: qty_of(lims, "memory", rk_api_meta::Quantity::as_bytes_i64),
    })
}

fn rel_to(root: &Path, path: &Path) -> PathBuf {
    path.strip_prefix(root)
        .map_or_else(|_| path.to_path_buf(), Path::to_path_buf)
}

fn container_log_bytes(log_root: &Path, p: &Pod, container_name: &str) -> u64 {
    if p.metadata.uid.is_empty() {
        return 0;
    }
    let dir = log_root
        .join(format!(
            "{}_{}_{}",
            p.metadata.namespace, p.metadata.name, p.metadata.uid
        ))
        .join(container_name);
    bounded_du(&dir, MAX_LOG_DU_ENTRIES).map_or(0, |du| du.bytes)
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn fake_cadvisor_container(
    p: &Pod,
    c: &RunningContainerInfo,
    now_s: f64,
    now_ms: u64,
) -> CadvisorContainerStats {
    let cpu_m = if c.request_cpu_milli == 0 {
        FAKE_DEFAULT_CPU_MILLI
    } else {
        c.request_cpu_milli
    };
    let mem = if c.request_memory_bytes == 0 {
        FAKE_DEFAULT_MEMORY_BYTES
    } else {
        c.request_memory_bytes
    };
    let start_ms = u64::try_from(c.started_unix_s)
        .unwrap_or(0)
        .saturating_mul(1_000);
    let cpu_ns = u128::from(cpu_m) * 1_000 * u128::from(now_ms.saturating_sub(start_ms));
    #[allow(clippy::cast_precision_loss)]
    let cpu_secs = cpu_ns as f64 / 1e9;
    #[allow(clippy::cast_precision_loss)]
    let start_time_seconds = if c.started_unix_s > 0 {
        c.started_unix_s as f64
    } else {
        now_s
    };
    let page = host_page_size();
    let spec_cpu_quota = (c.limit_cpu_milli > 0).then(|| {
        c.limit_cpu_milli
            .saturating_mul(DEFAULT_CPU_PERIOD_US)
            .div_ceil(1000)
            .max(1000)
    });
    let spec_cpu_shares = if c.request_cpu_milli > 0 {
        milli_cpu_to_shares(c.request_cpu_milli)
    } else if c.limit_cpu_milli > 0 {
        milli_cpu_to_shares(c.limit_cpu_milli)
    } else {
        milli_cpu_to_shares(0)
    };
    CadvisorContainerStats {
        id: format!("/kubepods/pod-{}/ctr-{}", p.metadata.uid, c.runtime_id),
        name: c.runtime_id.clone(),
        image: c.image.clone(),
        namespace: p.metadata.namespace.clone(),
        pod: p.metadata.name.clone(),
        container: c.name.clone(),
        start_time_seconds,
        last_seen_seconds: now_s,
        cpu_usage_seconds_total: cpu_secs,
        cpu_user_seconds_total: cpu_secs * 0.8,
        cpu_system_seconds_total: cpu_secs * 0.2,
        cpu_cfs_periods_total: None,
        cpu_cfs_throttled_periods_total: None,
        cpu_cfs_throttled_seconds_total: None,
        spec_cpu_period: DEFAULT_CPU_PERIOD_US,
        spec_cpu_shares,
        spec_cpu_quota,
        memory_usage_bytes: mem,
        memory_working_set_bytes: mem,
        memory_rss_bytes: mem,
        memory_cache_bytes: 0,
        memory_mapped_file_bytes: 0,
        memory_max_usage_bytes: mem,
        memory_swap_bytes: 0,
        memory_failcnt: 0,
        memory_events_high_total: 0,
        memory_events_max_total: 0,
        oom_events_total: 0,
        pgfault: 0,
        pgmajfault: 0,
        spec_memory_limit_bytes: round_down_to_page_size(c.limit_memory_bytes, page),
        spec_memory_reservation_limit_bytes: 0,
        spec_memory_swap_limit_bytes: 0,
        processes: 1,
        threads: 1,
        threads_max: 0,
        file_descriptors: 3,
        sockets: 0,
        ulimit_max_open_files_soft: 1024,
        blkio: Vec::new(),
        fs_usage_bytes: 0,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;

    use rk_api_core::{ContainerState, ContainerStateRunning, ResourceRequirements};
    use rk_api_meta::{Quantity, Time};
    use rk_kubelet_streaming::cadvisor::encode;

    use super::*;

    fn sample_busybox_pod(node: &str, name: &str, uid: &str, ctr_id: &str) -> Pod {
        let mut limits = BTreeMap::new();
        limits.insert("memory".to_owned(), "80M".parse::<Quantity>().unwrap());
        let mut p = Pod::default();
        p.metadata.namespace = "container-metrics".to_owned();
        p.metadata.name = name.to_owned();
        p.metadata.uid = uid.to_owned();
        p.spec.node_name = node.to_owned();
        p.spec.containers = Some(vec![Container {
            name: "busybox-container".to_owned(),
            image: "busybox:1.36".to_owned(),
            resources: ResourceRequirements {
                limits: Some(limits),
                requests: None,
                claims: None,
            },
            ..Container::default()
        }]);
        p.status.phase = "Running".to_owned();
        p.status.container_statuses = vec![ContainerStatus {
            name: "busybox-container".to_owned(),
            image: "busybox:1.36".to_owned(),
            container_id: format!("rustkube://{ctr_id}"),
            state: ContainerState {
                running: Some(Box::new(ContainerStateRunning {
                    started_at: Time::from_unix_seconds(
                        i64::try_from(unix_ms() / 1000).unwrap_or(1_700_000_000) - 5,
                    ),
                })),
                ..ContainerState::default()
            },
            ..ContainerStatus::default()
        }];
        p
    }

    #[test]
    fn collects_cgroup_v2_and_fake_mode_with_exact_spec_invariants() {
        let dir = tempfile::tempdir().unwrap();
        let cg = dir.path().join("cgroup");
        let pod_parent = cg.join("rustkube");
        let uid = "11111111-2222-3333-4444-555555555555";
        let ctr_id = "abcdef0123456789";
        let leaf = pod_parent
            .join(format!("pod-{uid}"))
            .join(format!("ctr-{ctr_id}"));
        std::fs::create_dir_all(&leaf).unwrap();
        std::fs::write(cg.join("cpu.stat"), "usage_usec 1000000\n").unwrap();
        std::fs::write(cg.join("memory.current"), "16777216\n").unwrap();
        std::fs::write(cg.join("memory.stat"), "inactive_file 1048576\n").unwrap();

        std::fs::write(
            leaf.join("cpu.stat"),
            "usage_usec 200000\nuser_usec 150000\nsystem_usec 50000\n",
        )
        .unwrap();
        std::fs::write(leaf.join("cpu.max"), "max 100000\n").unwrap();
        std::fs::write(leaf.join("cpu.weight"), "1\n").unwrap();
        std::fs::write(leaf.join("memory.current"), "1048576\n").unwrap();
        std::fs::write(
            leaf.join("memory.stat"),
            "anon 524288\nfile 262144\nfile_mapped 32768\ninactive_file 65536\npgfault 100\npgmajfault 1\n",
        )
        .unwrap();
        std::fs::write(leaf.join("memory.peak"), "2097152\n").unwrap();
        std::fs::write(
            leaf.join("memory.events"),
            "high 0\nmax 0\noom 0\noom_kill 0\n",
        )
        .unwrap();
        std::fs::write(leaf.join("memory.max"), "79998976\n").unwrap();
        std::fs::write(leaf.join("memory.swap.current"), "0\n").unwrap();
        std::fs::write(leaf.join("memory.swap.max"), "0\n").unwrap();
        std::fs::write(leaf.join("pids.current"), "1\n").unwrap();
        std::fs::write(leaf.join("pids.max"), "max\n").unwrap();
        std::fs::write(
            leaf.join("cgroup.procs"),
            format!("{}\n", std::process::id()),
        )
        .unwrap();

        let pod = sample_busybox_pod("node-a", "stats-busybox-0", uid, ctr_id);
        let lister: SyncPodLister = Arc::new(move || vec![pod.clone()]);

        let cgroup_src = KubeletCadvisorStats::new(
            "node-a",
            cg.clone(),
            UsageMode::cgroup(pod_parent, "rt.sock"),
            Arc::clone(&lister),
            None,
        );
        let snap = cgroup_src.cadvisor_snapshot();
        assert_eq!(snap.containers.len(), 1);
        let c = &snap.containers[0];
        assert_eq!(c.spec_cpu_period, 100_000);
        assert_eq!(c.spec_cpu_shares, 2);
        assert_eq!(c.spec_memory_limit_bytes, 79_998_976);
        assert_eq!(c.id, format!("/rustkube/pod-{uid}/ctr-{ctr_id}"));
        assert_eq!(c.processes, 1);
        assert!(c.file_descriptors >= 3);

        let mut text = String::new();
        encode(&snap, &mut text);
        assert!(text.contains("container_spec_cpu_period{"));
        assert!(text.contains("} 100000\n"));
        assert!(text.contains("container_spec_cpu_shares{"));
        assert!(text.contains("} 2\n"));
        assert!(text.contains("} 79998976\n"));
        for required_series in [
            "container_fs_limit_bytes{",
            "container_fs_inodes_total{",
            "container_fs_inodes_free{",
            "container_fs_reads_merged_total{",
            "container_fs_writes_merged_total{",
            "container_fs_sector_reads_total{",
            "container_fs_sector_writes_total{",
            "container_fs_read_seconds_total{",
            "container_fs_write_seconds_total{",
            "container_fs_io_current{",
            "container_fs_io_time_seconds_total{",
            "container_fs_io_time_weighted_seconds_total{",
            "container_network_receive_bytes_total{",
            "container_network_transmit_bytes_total{",
            "container_network_receive_packets_total{",
            "container_network_transmit_packets_total{",
            "container_network_receive_errors_total{",
            "container_network_transmit_errors_total{",
            "container_network_receive_packets_dropped_total{",
            "container_network_transmit_packets_dropped_total{",
        ] {
            assert!(
                text.contains(required_series),
                "missing expected cAdvisor series {required_series}"
            );
        }

        // Fake runtime mode preserves the same spec invariants for tests.
        let fake_src = KubeletCadvisorStats::new("node-a", cg, UsageMode::Fake, lister, None);
        let fsnap = fake_src.cadvisor_snapshot();
        assert_eq!(fsnap.containers.len(), 1);
        assert_eq!(fsnap.node_fs.len(), 1);
        assert_eq!(fsnap.node_network.len(), 1);
        assert_eq!(fsnap.pod_network.len(), 1);
        assert_eq!(fsnap.pod_network[0].container, "POD");
        assert_eq!(fsnap.containers[0].spec_cpu_period, 100_000);
        assert_eq!(fsnap.containers[0].spec_cpu_shares, 2);
        assert_eq!(fsnap.containers[0].spec_memory_limit_bytes, 79_998_976);
    }
}
