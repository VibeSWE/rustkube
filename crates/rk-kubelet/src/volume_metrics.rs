//! Per-pod resolved volume metadata for kubelet volume metrics.
//!
//! The pod worker records the volume source each pod resolved (PVC → PV CSI driver,
//! raw-block mode, backing capacity, inline CSI driver, or a built-in volume plugin)
//! in a shared [`VolumeMetricsState`]. The kubelet endpoint snapshots it at scrape time
//! to emit `volume_manager_total_volumes` and the six `kubelet_volume_stats_*` gauges.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use rk_api_core::core_v1 as v1;

use crate::volumes::{ClaimSource, InlineCsiSource, VolumeSources, volume_claim};

/// Extracts PV/PVC storage capacity in bytes (if positive) and records it in
/// `claim_capacity` for volume stats reporting.
pub(crate) fn record_claim_capacity(
    claim_capacity: &mut std::collections::BTreeMap<String, u64>,
    claim: &str,
    pv: &v1::PersistentVolume,
    pvc: &v1::PersistentVolumeClaim,
) {
    let capacity_bytes = pv
        .spec
        .capacity
        .as_ref()
        .and_then(|c| c.get("storage"))
        .and_then(rk_api_meta::Quantity::as_bytes_i64)
        .or_else(|| {
            pvc.status
                .capacity
                .as_ref()
                .and_then(|c| c.get("storage"))
                .and_then(rk_api_meta::Quantity::as_bytes_i64)
        })
        .and_then(|b| u64::try_from(b).ok())
        .filter(|&b| b > 0);
    if let Some(cap) = capacity_bytes {
        claim_capacity.insert(claim.to_owned(), cap);
    }
}

/// Resolved metadata for one pod volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedVolumeMetric {
    /// Pod namespace.
    pub namespace: String,
    /// Pod name.
    pub pod_name: String,
    /// Runtime pod UID (the directory key under `<kubelet>/pods` or `<kubelet>/csi/pods`).
    pub pod_uid: String,
    /// `pod.spec.volumes[].name`.
    pub volume_name: String,
    /// Full qualified plugin label (`kubernetes.io/csi:<driver>` for CSI, the
    /// built-in plugin name otherwise).
    pub plugin_name: String,
    /// Backing claim name (persistent PVC or generic ephemeral `<pod>-<volume>`).
    pub claim_name: Option<String>,
    /// Raw block (`volumeMode: Block`) publication.
    pub block: bool,
    /// Capacity in bytes from PV/PVC metadata (fallback for block volumes).
    pub capacity_bytes: Option<u64>,
    /// CSI publish directory name (PV name or pod volume alias).
    pub csi_pv_name: Option<String>,
    /// Host path of a hostPath/local PV claim.
    pub host_path: Option<String>,
    /// Inline ephemeral CSI volume (`pod.spec.volumes[].csi`).
    pub inline_ephemeral: bool,
}

/// Shared per-pod resolved volume metadata updated by pod workers and read by
/// the kubelet metrics endpoint.
#[derive(Debug, Default)]
pub struct VolumeMetricsState {
    inner: Mutex<HashMap<String, Vec<ResolvedVolumeMetric>>>,
}

impl VolumeMetricsState {
    /// Creates an empty state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the resolved volume metadata of pod `pod_uid`.
    pub fn update_pod(&self, pod_uid: &str, pod: &v1::Pod, sources: Option<&VolumeSources>) {
        let previous = self
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(pod_uid)
            .cloned()
            .unwrap_or_default();
        let namespace = pod.metadata.namespace.clone();
        let pod_name = pod.metadata.name.clone();
        let mut out = Vec::with_capacity(pod.spec.volumes.len());
        for vol in &pod.spec.volumes {
            let prev = previous.iter().find(|p| p.volume_name == vol.name);
            let mut entry = ResolvedVolumeMetric {
                namespace: namespace.clone(),
                pod_name: pod_name.clone(),
                pod_uid: pod_uid.to_owned(),
                volume_name: vol.name.clone(),
                plugin_name: String::new(),
                claim_name: None,
                block: false,
                capacity_bytes: None,
                csi_pv_name: None,
                host_path: None,
                inline_ephemeral: false,
            };
            let src = &vol.volume_source;
            if let Some((claim, _)) = volume_claim(pod, vol) {
                entry.claim_name = Some(claim.clone());
                let resolved = sources.and_then(|s| {
                    s.claims
                        .get(&claim)
                        .map(|c| (c, s.claim_capacity.get(&claim)))
                });
                match resolved {
                    Some((ClaimSource::Csi(csi), cap)) => {
                        entry.plugin_name = format!("kubernetes.io/csi:{}", csi.driver);
                        entry.block = csi.block;
                        entry.capacity_bytes =
                            cap.copied().or_else(|| prev.and_then(|p| p.capacity_bytes));
                        entry.csi_pv_name = Some(if csi.pv_name.is_empty() {
                            vol.name.clone()
                        } else {
                            csi.pv_name.clone()
                        });
                    }
                    Some((ClaimSource::HostPath { path, .. }, cap)) => {
                        "kubernetes.io/host-path".clone_into(&mut entry.plugin_name);
                        entry.capacity_bytes =
                            cap.copied().or_else(|| prev.and_then(|p| p.capacity_bytes));
                        entry.host_path = Some(path.clone());
                    }
                    Some((ClaimSource::Local { path, block, .. }, cap)) => {
                        "kubernetes.io/local-volume".clone_into(&mut entry.plugin_name);
                        entry.block = *block;
                        entry.capacity_bytes =
                            cap.copied().or_else(|| prev.and_then(|p| p.capacity_bytes));
                        entry.host_path = Some(path.clone());
                    }
                    Some((ClaimSource::Iscsi(iv), cap)) => {
                        "kubernetes.io/iscsi".clone_into(&mut entry.plugin_name);
                        entry.block = iv.block;
                        entry.capacity_bytes =
                            cap.copied().or_else(|| prev.and_then(|p| p.capacity_bytes));
                    }
                    Some((ClaimSource::Nfs(_), cap)) => {
                        "kubernetes.io/nfs".clone_into(&mut entry.plugin_name);
                        entry.capacity_bytes =
                            cap.copied().or_else(|| prev.and_then(|p| p.capacity_bytes));
                    }
                    _ => {
                        if let Some(p) = prev {
                            entry.plugin_name.clone_from(&p.plugin_name);
                            entry.block = p.block;
                            entry.capacity_bytes = p.capacity_bytes;
                            entry.csi_pv_name.clone_from(&p.csi_pv_name);
                            entry.host_path.clone_from(&p.host_path);
                            entry.inline_ephemeral = p.inline_ephemeral;
                        } else {
                            "kubernetes.io/csi".clone_into(&mut entry.plugin_name);
                        }
                    }
                }
            } else if let Some(csi_src) = src.csi.as_deref() {
                entry.inline_ephemeral = true;
                entry.csi_pv_name = Some(vol.name.clone());
                match sources.and_then(|s| s.inline_csi.get(&vol.name)) {
                    Some(InlineCsiSource::Ready(csi)) => {
                        entry.plugin_name = format!("kubernetes.io/csi:{}", csi.driver);
                        entry.block = csi.block;
                    }
                    _ => {
                        entry.plugin_name = format!("kubernetes.io/csi:{}", csi_src.driver);
                    }
                }
            } else if src.empty_dir.is_some() {
                "kubernetes.io/empty-dir".clone_into(&mut entry.plugin_name);
            } else if let Some(hp) = src.host_path.as_deref() {
                "kubernetes.io/host-path".clone_into(&mut entry.plugin_name);
                entry.host_path = Some(hp.path.clone());
            } else if src.config_map.is_some() {
                "kubernetes.io/configmap".clone_into(&mut entry.plugin_name);
            } else if src.secret.is_some() {
                "kubernetes.io/secret".clone_into(&mut entry.plugin_name);
            } else if src.downward_api.is_some() {
                "kubernetes.io/downward-api".clone_into(&mut entry.plugin_name);
            } else if src.projected.is_some() {
                "kubernetes.io/projected".clone_into(&mut entry.plugin_name);
            } else if let Some(p) = prev {
                entry.plugin_name.clone_from(&p.plugin_name);
                entry.block = p.block;
                entry.capacity_bytes = p.capacity_bytes;
                entry.csi_pv_name.clone_from(&p.csi_pv_name);
                entry.host_path.clone_from(&p.host_path);
                entry.claim_name.clone_from(&p.claim_name);
            } else {
                continue;
            }
            out.push(entry);
        }
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(pod_uid.to_owned(), out);
    }

    /// Removes a pod's resolved volume metadata.
    pub fn remove_pod(&self, pod_uid: &str) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(pod_uid);
    }

    /// Returns the resolved volume metadata of pod `runtime_uid`.
    #[must_use]
    pub fn pod_volumes(&self, runtime_uid: &str) -> Vec<ResolvedVolumeMetric> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(runtime_uid)
            .cloned()
            .unwrap_or_default()
    }

    /// Returns every resolved volume entry.
    #[must_use]
    pub fn all_volumes(&self) -> Vec<ResolvedVolumeMetric> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .flatten()
            .cloned()
            .collect()
    }
}
