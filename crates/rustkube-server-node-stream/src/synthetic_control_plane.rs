//! Synthetic control-plane pods (`kube-controller-manager-<node>` /
//! `kube-scheduler-<node>`): reserved log targets and loopback port-forward
//! identity for `MetricsGrabber` and the controller-manager/scheduler metrics.

use super::*;
use rk_kubelet::mirror_pod::is_synthetic_control_plane_pod;

impl NodeStreamingBackend {
    /// Returns the synthetic control-plane pod identity when `pod` names one.
    /// Falls back to the reserved `kube-system` control-plane name prefix when
    /// the kubelet informer has not observed the freshly created pod yet.
    pub(super) fn synthetic_control_plane_pod(&self, pod: &PodRef) -> Option<String> {
        if let Some(pods) = &self.pods {
            if let Some((obj, _status)) = pods.pod_and_status(&pod.namespace, &pod.name) {
                if !is_synthetic_control_plane_pod(&obj.0) {
                    return None;
                }
                if let Some(uid) = &pod.uid {
                    if uid != "synthetic-control-plane" && uid != &obj.metadata.uid {
                        return None;
                    }
                }
                return Some(obj.metadata.uid.clone());
            }
        }
        let reserved_name = pod.namespace == "kube-system"
            && (pod.name.starts_with("kube-controller-manager-")
                || pod.name.starts_with("kube-scheduler-"));
        if reserved_name {
            return Some(
                pod.uid
                    .clone()
                    .unwrap_or_else(|| "synthetic-control-plane".to_owned()),
            );
        }
        None
    }

    pub(super) async fn synthetic_log_target(
        &self,
        target: &ContainerRef,
        uid: &str,
    ) -> Result<ConfinedLogTarget, BackendError> {
        let pod_dir = format!("{}_{}_{}", target.pod.namespace, target.pod.name, uid);
        let confined = ConfinedLogTarget::cri(
            self.log_root.clone(),
            pod_dir,
            target.container.clone(),
            "0.log".to_owned(),
        )?
        .with_attempt_state(AttemptState::Terminated);
        let path = confined.full_path();
        tokio::task::spawn_blocking(move || {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .open(&path)?;
            Ok::<(), io::Error>(())
        })
        .await
        .map_err(|e| BackendError::internal(format!("synthetic log task failed: {e}")))?
        .map_err(|e| io_error("create synthetic control-plane log", &e))?;
        Ok(confined)
    }
}
