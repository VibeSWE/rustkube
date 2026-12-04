//! `autoscaling/v1` defaulting: port of `SetDefaults_HorizontalPodAutoscaler`
//! (Kubernetes v1.37.3); mirrors [`crate::autoscaling_v1::DEFAULTS`]. The
//! `ScaleSpec.replicas = 0` `+default` row is the Go zero value of a
//! non-pointer field, so it needs no code.

use crate::autoscaling_v1::HorizontalPodAutoscaler;

/// Default `HorizontalPodAutoscalerSpec.minReplicas`.
pub const DEFAULT_MIN_REPLICAS: i32 = 1;

/// `SetDefaults_HorizontalPodAutoscaler`: `minReplicas: 1`.
pub fn apply_defaults_horizontal_pod_autoscaler(hpa: &mut HorizontalPodAutoscaler) {
    hpa.spec.min_replicas.get_or_insert(DEFAULT_MIN_REPLICAS);
}
