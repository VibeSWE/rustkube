//! Kubelet volume metrics source backed by the kubelet's pod lookup and the
//! on-disk volume layout under `<data-dir>/kubelet`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rk_api_core::core_v1 as v1;
use rk_kubelet::KubeletPodLookup;
use rk_kubelet::mirror_pod::is_synthetic_control_plane_pod;
use rk_kubelet::volume_metrics::ResolvedVolumeMetric;
use rk_kubelet_streaming::volume_metrics::{
    VolumeManagerVolumeCount, VolumeMetricsSnapshot, VolumeMetricsSource, VolumeStatsSample,
    stat_volume_path,
};

/// Volume metrics source for one kubelet (shared by the embedded node and joined agents).
#[derive(Clone)]
pub struct NodeVolumeMetricsSource {
    kubelet_root: PathBuf,
    csi_root: PathBuf,
    pods: KubeletPodLookup,
}

impl core::fmt::Debug for NodeVolumeMetricsSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NodeVolumeMetricsSource")
            .field("kubelet_root", &self.kubelet_root)
            .field("csi_root", &self.csi_root)
            .finish_non_exhaustive()
    }
}

impl NodeVolumeMetricsSource {
    /// Creates the source for `data_dir` (kubelet root `<data_dir>/kubelet`).
    #[must_use]
    pub fn new(data_dir: &Path, pods: KubeletPodLookup) -> Self {
        let kubelet_root = data_dir.join("kubelet");
        let csi_root = kubelet_root.join("csi");
        Self {
            kubelet_root,
            csi_root,
            pods,
        }
    }

    /// Creates the source rooted directly at `kubelet_root` (tests).
    #[must_use]
    pub fn with_kubelet_root(kubelet_root: PathBuf, pods: KubeletPodLookup) -> Self {
        let csi_root = kubelet_root.join("csi");
        Self {
            kubelet_root,
            csi_root,
            pods,
        }
    }

    fn build_snapshot(&self) -> VolumeMetricsSnapshot {
        let mut desired: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut actual: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut stats: Vec<VolumeStatsSample> = Vec::new();
        let mut seen_claims: BTreeSet<(String, String)> = BTreeSet::new();

        for pod in self.pods.pods() {
            if is_synthetic_control_plane_pod(&pod)
                || pod.metadata.deletion_timestamp.is_some()
                || matches!(pod.status.phase.as_str(), "Succeeded" | "Failed")
            {
                continue;
            }
            let api_uid = pod.metadata.uid.clone();
            let runtime_uid = self.pods.runtime_uid(&api_uid);
            let resolved = self.pods.resolved_volumes(&api_uid);
            let volumes = if resolved.is_empty() {
                fallback_volumes(&pod)
            } else {
                resolved
            };
            for vol in &volumes {
                let key = if let (Some(claim), Some(pv)) = (&vol.claim_name, &vol.csi_pv_name) {
                    format!("{claim}/{pv}")
                } else if let Some(claim) = &vol.claim_name {
                    claim.clone()
                } else {
                    format!("{}/{}/{}", vol.namespace, vol.pod_name, vol.volume_name)
                };
                desired
                    .entry(vol.plugin_name.clone())
                    .or_default()
                    .insert(key.clone());
                let (path, exists) = self.resolve_volume_path(&pod, &runtime_uid, vol);
                if exists {
                    actual
                        .entry(vol.plugin_name.clone())
                        .or_default()
                        .insert(key);
                }
                let Some(claim) = &vol.claim_name else {
                    continue;
                };
                let claim_key = (vol.namespace.clone(), claim.clone());
                if seen_claims.contains(&claim_key) {
                    continue;
                }
                let path_stats = path.as_deref().and_then(stat_volume_path);
                let fallback_capacity = vol.capacity_bytes.unwrap_or(0);
                let sample = if let Some(s) = path_stats.filter(|s| s.capacity_bytes > 0) {
                    VolumeStatsSample {
                        namespace: vol.namespace.clone(),
                        persistent_volume_claim: claim.clone(),
                        available_bytes: s.available_bytes,
                        capacity_bytes: s.capacity_bytes,
                        used_bytes: s.used_bytes,
                        inodes: s.inodes,
                        inodes_free: s.inodes_free,
                        inodes_used: s.inodes_used,
                    }
                } else if fallback_capacity > 0 {
                    VolumeStatsSample {
                        namespace: vol.namespace.clone(),
                        persistent_volume_claim: claim.clone(),
                        available_bytes: fallback_capacity,
                        capacity_bytes: fallback_capacity,
                        used_bytes: 0,
                        inodes: 0,
                        inodes_free: 0,
                        inodes_used: 0,
                    }
                } else {
                    continue;
                };
                seen_claims.insert(claim_key);
                stats.push(sample);
            }
        }

        let mut plugin_counts = Vec::new();
        for (plugin_name, keys) in &desired {
            if !keys.is_empty() {
                plugin_counts.push(VolumeManagerVolumeCount {
                    plugin_name: plugin_name.clone(),
                    state: "desired_state_of_world".to_owned(),
                    count: keys.len() as u64,
                });
            }
        }
        for (plugin_name, keys) in &actual {
            if !keys.is_empty() {
                plugin_counts.push(VolumeManagerVolumeCount {
                    plugin_name: plugin_name.clone(),
                    state: "actual_state_of_world".to_owned(),
                    count: keys.len() as u64,
                });
            }
        }
        VolumeMetricsSnapshot {
            plugin_counts,
            stats,
        }
    }

    /// Resolves the host path of a volume; `(path, exists)`.
    fn resolve_volume_path(
        &self,
        pod: &v1::Pod,
        runtime_uid: &str,
        vol: &ResolvedVolumeMetric,
    ) -> (Option<PathBuf>, bool) {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(p) = &vol.host_path {
            candidates.push(PathBuf::from(p));
        }
        let pod_uid = &pod.metadata.uid;
        let uids: [&str; 2] = [runtime_uid, pod_uid.as_str()];
        if let Some(dir) = &vol.csi_pv_name {
            for uid in uids {
                if uid.is_empty() {
                    continue;
                }
                candidates.push(
                    self.csi_root
                        .join("pods")
                        .join(uid)
                        .join("volumes/kubernetes.io~csi")
                        .join(dir)
                        .join("mount"),
                );
                candidates.push(
                    self.kubelet_root
                        .join("pods")
                        .join(uid)
                        .join("volumes/kubernetes.io~csi")
                        .join(dir)
                        .join("mount"),
                );
            }
        }
        for uid in uids {
            if uid.is_empty() {
                continue;
            }
            candidates.push(
                self.kubelet_root
                    .join("pods")
                    .join(uid)
                    .join("volumes")
                    .join(&vol.volume_name),
            );
            // Built-in/local PVCs may be published under a plugin directory.
            if let Some(plugin) = vol.plugin_name.strip_prefix("kubernetes.io/") {
                let dir_name = plugin.replace('/', "~");
                candidates.push(
                    self.kubelet_root
                        .join("pods")
                        .join(uid)
                        .join("volumes")
                        .join(dir_name)
                        .join(&vol.volume_name),
                );
            }
        }
        for candidate in &candidates {
            if candidate.exists() {
                return (Some(candidate.clone()), true);
            }
        }
        // A CSI directory may use the PV name; when unknown, use the sole
        // published directory for this pod's volume alias.
        for uid in uids {
            if uid.is_empty() {
                continue;
            }
            if let Some(found) = find_csi_publish(&self.csi_root, uid, &vol.volume_name) {
                return (Some(found), true);
            }
            if let Some(found) = find_csi_publish(&self.kubelet_root, uid, &vol.volume_name) {
                return (Some(found), true);
            }
        }
        (candidates.into_iter().next(), false)
    }
}

impl VolumeMetricsSource for NodeVolumeMetricsSource {
    fn snapshot(&self) -> VolumeMetricsSnapshot {
        self.build_snapshot()
    }
}

/// Builds the volume metrics source for a node's kubelet endpoint.
#[must_use]
pub fn node_volume_metrics_source(
    data_dir: &Path,
    pods: KubeletPodLookup,
) -> Arc<dyn VolumeMetricsSource> {
    Arc::new(NodeVolumeMetricsSource::new(data_dir, pods))
}

fn fallback_volumes(pod: &v1::Pod) -> Vec<ResolvedVolumeMetric> {
    let namespace = pod.metadata.namespace.clone();
    let pod_name = pod.metadata.name.clone();
    let mut out = Vec::new();
    for vol in &pod.spec.volumes {
        let src = &vol.volume_source;
        let (plugin_name, claim_name, block, host_path, csi_pv_name, inline_ephemeral) =
            if let Some(pvc) = src.persistent_volume_claim.as_deref() {
                (
                    "kubernetes.io/csi".to_owned(),
                    Some(pvc.claim_name.clone()),
                    false,
                    None,
                    Some(vol.name.clone()),
                    false,
                )
            } else if src.ephemeral.is_some() {
                (
                    "kubernetes.io/csi".to_owned(),
                    Some(format!("{pod_name}-{}", vol.name)),
                    false,
                    None,
                    Some(vol.name.clone()),
                    false,
                )
            } else if let Some(csi) = src.csi.as_deref() {
                (
                    format!("kubernetes.io/csi:{}", csi.driver),
                    None,
                    false,
                    None,
                    Some(vol.name.clone()),
                    true,
                )
            } else if src.empty_dir.is_some() {
                (
                    "kubernetes.io/empty-dir".to_owned(),
                    None,
                    false,
                    None,
                    None,
                    false,
                )
            } else if let Some(hp) = src.host_path.as_deref() {
                (
                    "kubernetes.io/host-path".to_owned(),
                    None,
                    false,
                    Some(hp.path.clone()),
                    None,
                    false,
                )
            } else if src.config_map.is_some() {
                (
                    "kubernetes.io/configmap".to_owned(),
                    None,
                    false,
                    None,
                    None,
                    false,
                )
            } else if src.secret.is_some() {
                (
                    "kubernetes.io/secret".to_owned(),
                    None,
                    false,
                    None,
                    None,
                    false,
                )
            } else if src.downward_api.is_some() {
                (
                    "kubernetes.io/downward-api".to_owned(),
                    None,
                    false,
                    None,
                    None,
                    false,
                )
            } else if src.projected.is_some() {
                (
                    "kubernetes.io/projected".to_owned(),
                    None,
                    false,
                    None,
                    None,
                    false,
                )
            } else {
                continue;
            };
        out.push(ResolvedVolumeMetric {
            namespace: namespace.clone(),
            pod_name: pod_name.clone(),
            pod_uid: pod.metadata.uid.clone(),
            volume_name: vol.name.clone(),
            plugin_name,
            claim_name,
            block,
            capacity_bytes: None,
            csi_pv_name,
            host_path,
            inline_ephemeral,
        });
    }
    out
}

fn find_csi_publish(root: &Path, uid: &str, volume_name: &str) -> Option<PathBuf> {
    let dir = root.join("pods").join(uid).join("volumes");
    let csi_dir = if dir.join("kubernetes.io~csi").is_dir()
        || root.file_name().and_then(|n| n.to_str()) == Some("csi")
    {
        dir.join("kubernetes.io~csi")
    } else {
        dir
    };
    let rd = std::fs::read_dir(&csi_dir).ok()?;
    let mut subdirs: Vec<PathBuf> = rd
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    subdirs.sort();
    for sub in &subdirs {
        let journal = sub.join("vol_data.json");
        if let Ok(text) = std::fs::read_to_string(&journal) {
            if text.contains(&format!("\"rkVolumeAlias\":\"{volume_name}\"")) {
                let mount = sub.join("mount");
                if mount.exists() {
                    return Some(mount);
                }
            }
        }
    }
    if let [only] = subdirs.as_slice() {
        let mount = only.join("mount");
        if mount.exists() {
            return Some(mount);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_core::core_v1 as v1;
    use rk_api_meta::ObjectMeta;
    use rk_kubelet::volume_metrics::VolumeMetricsState;
    use rk_kubelet::volumes::{ClaimSource, CsiVolume, VolumeSources};

    fn csi_claim(driver: &str, pv_name: &str, block: bool) -> ClaimSource {
        ClaimSource::Csi(Box::new(CsiVolume {
            pv_name: pv_name.to_owned(),
            driver: driver.to_owned(),
            block,
            ..CsiVolume::default()
        }))
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn snapshot_reports_filesystem_ephemeral_and_block_volume_stats() {
        let tmp = tempfile::tempdir().unwrap();
        let kubelet_root = tmp.path().join("kubelet");
        let csi_root = kubelet_root.join("csi");
        let ns = "default";
        let pod_name = "app";
        let uid = "pod-uid-1";
        let pod = v1::Pod {
            metadata: ObjectMeta {
                name: pod_name.to_owned(),
                namespace: ns.to_owned(),
                uid: uid.to_owned(),
                ..ObjectMeta::default()
            },
            spec: v1::PodSpec {
                containers: Some(vec![v1::Container {
                    name: "app".to_owned(),
                    volume_mounts: vec![
                        v1::VolumeMount {
                            name: "fs".to_owned(),
                            mount_path: "/fs".to_owned(),
                            ..v1::VolumeMount::default()
                        },
                        v1::VolumeMount {
                            name: "eph".to_owned(),
                            mount_path: "/eph".to_owned(),
                            ..v1::VolumeMount::default()
                        },
                    ],
                    volume_devices: vec![v1::VolumeDevice {
                        name: "blk".to_owned(),
                        device_path: "/dev/xvda".to_owned(),
                    }],
                    ..v1::Container::default()
                }]),
                volumes: vec![
                    v1::Volume {
                        name: "fs".to_owned(),
                        volume_source: v1::VolumeSource {
                            persistent_volume_claim: Some(Box::new(
                                v1::PersistentVolumeClaimVolumeSource {
                                    claim_name: "data".to_owned(),
                                    read_only: false,
                                },
                            )),
                            ..v1::VolumeSource::default()
                        },
                    },
                    v1::Volume {
                        name: "eph".to_owned(),
                        volume_source: v1::VolumeSource {
                            ephemeral: Some(Box::new(v1::EphemeralVolumeSource::default())),
                            ..v1::VolumeSource::default()
                        },
                    },
                    v1::Volume {
                        name: "blk".to_owned(),
                        volume_source: v1::VolumeSource {
                            persistent_volume_claim: Some(Box::new(
                                v1::PersistentVolumeClaimVolumeSource {
                                    claim_name: "block-data".to_owned(),
                                    read_only: false,
                                },
                            )),
                            ..v1::VolumeSource::default()
                        },
                    },
                ],
                ..v1::PodSpec::default()
            },
            status: v1::PodStatus {
                phase: "Running".to_owned(),
                ..v1::PodStatus::default()
            },
            ..v1::Pod::default()
        };
        let mut sources = VolumeSources::default();
        sources.claims.insert(
            "data".to_owned(),
            csi_claim("local.csi.rustkube.io", "pvc-fs", false),
        );
        sources.claims.insert(
            "app-eph".to_owned(),
            csi_claim("local.csi.rustkube.io", "pvc-eph", false),
        );
        sources.claims.insert(
            "block-data".to_owned(),
            csi_claim("local.csi.rustkube.io", "pvc-block", true),
        );
        sources.claim_capacity.insert("data".to_owned(), 4096);
        sources.claim_capacity.insert("app-eph".to_owned(), 8192);
        sources
            .claim_capacity
            .insert("block-data".to_owned(), 16384);

        // Filesystem and generic-ephemeral CSI publications on disk.
        for pv in ["pvc-fs", "pvc-eph"] {
            let mount = csi_root
                .join("pods")
                .join(uid)
                .join("volumes/kubernetes.io~csi")
                .join(pv)
                .join("mount");
            std::fs::create_dir_all(&mount).unwrap();
        }
        let state = Arc::new(VolumeMetricsState::new());
        state.update_pod(uid, &pod, Some(&sources));
        let lookup = KubeletPodLookup::from_pods(vec![pod]).with_volume_metrics(state);
        let source = NodeVolumeMetricsSource::with_kubelet_root(kubelet_root, lookup);
        let snapshot = source.snapshot();

        let count = |state_name: &str| {
            snapshot
                .plugin_counts
                .iter()
                .find(|c| {
                    c.plugin_name == "kubernetes.io/csi:local.csi.rustkube.io"
                        && c.state == state_name
                })
                .map_or(0, |c| c.count)
        };
        assert_eq!(count("desired_state_of_world"), 3);
        assert_eq!(count("actual_state_of_world"), 2);

        let stat = |claim: &str| {
            snapshot
                .stats
                .iter()
                .find(|s| s.namespace == ns && s.persistent_volume_claim == claim)
        };
        let fs = stat("data").expect("filesystem PVC stats");
        assert!(fs.capacity_bytes > 0);
        assert!(stat("app-eph").is_some(), "generic ephemeral PVC stats");
        let block = stat("block-data").expect("block PVC stats");
        assert_eq!(block.capacity_bytes, 16384);
        assert_eq!(block.available_bytes, 16384);
        assert_eq!(snapshot.stats.len(), 3);
    }
}
