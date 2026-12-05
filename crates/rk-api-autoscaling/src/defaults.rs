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

/// `autoscaling/v2` defaulting: ports of `SetDefaults_HorizontalPodAutoscaler`
/// and `SetDefaults_HorizontalPodAutoscalerBehavior` (Kubernetes v1.37.3);
/// mirrors [`crate::autoscaling_v2::DEFAULTS`].
pub mod v2 {
    use crate::autoscaling_v2::{
        HPAScalingPolicy, HPAScalingRules, HorizontalPodAutoscaler, MetricSpec, MetricTarget,
        ResourceMetricSource,
    };

    /// `autoscaling.DefaultCPUUtilization`: the CPU utilization target of an
    /// HPA without metrics.
    pub const DEFAULT_CPU_UTILIZATION: i32 = 80;
    /// Default scaling-policy `periodSeconds` (`scaleUpPeriod` / `scaleDownPeriod`).
    const DEFAULT_PERIOD_SECONDS: i32 = 15;

    fn policy(type_: &str, value: i32) -> HPAScalingPolicy {
        HPAScalingPolicy {
            type_: type_.to_owned(),
            value,
            period_seconds: DEFAULT_PERIOD_SECONDS,
        }
    }

    /// `copyHPAScalingRules(from, defaults)`: explicitly set fields win.
    fn fill(rules: &mut HPAScalingRules, defaults: HPAScalingRules) {
        if rules.select_policy.is_none() {
            rules.select_policy = defaults.select_policy;
        }
        if rules.stabilization_window_seconds.is_none() {
            rules.stabilization_window_seconds = defaults.stabilization_window_seconds;
        }
        if rules.policies.is_empty() {
            rules.policies = defaults.policies;
        }
    }

    /// `GenerateHPAScaleUpRules`: no stabilization, `Max` of 4 pods / 100 %
    /// per 15 s.
    fn scale_up_defaults() -> HPAScalingRules {
        HPAScalingRules {
            stabilization_window_seconds: Some(0),
            select_policy: Some("Max".to_owned()),
            policies: vec![policy("Pods", 4), policy("Percent", 100)],
            tolerance: None,
        }
    }

    /// `GenerateHPAScaleDownRules`: `Max` of 100 % per 15 s; the
    /// stabilization window stays unset (the controller flag applies).
    fn scale_down_defaults() -> HPAScalingRules {
        HPAScalingRules {
            stabilization_window_seconds: None,
            select_policy: Some("Max".to_owned()),
            policies: vec![policy("Percent", 100)],
            tolerance: None,
        }
    }

    /// The default `cpu` `Utilization` metric of an HPA without metrics.
    #[must_use]
    pub fn default_cpu_metric() -> MetricSpec {
        MetricSpec {
            type_: "Resource".to_owned(),
            resource: Some(Box::new(ResourceMetricSource {
                name: "cpu".to_owned(),
                target: MetricTarget {
                    type_: "Utilization".to_owned(),
                    average_utilization: Some(DEFAULT_CPU_UTILIZATION),
                    ..MetricTarget::default()
                },
            })),
            ..MetricSpec::default()
        }
    }

    /// `SetDefaults_HorizontalPodAutoscaler`: `minReplicas: 1`, the default
    /// CPU metric when `metrics` is empty, and (only when `behavior` is set)
    /// fully-populated `scaleUp` / `scaleDown` rules. Idempotent.
    pub fn apply_defaults_horizontal_pod_autoscaler(hpa: &mut HorizontalPodAutoscaler) {
        let spec = &mut hpa.spec;
        spec.min_replicas.get_or_insert(super::DEFAULT_MIN_REPLICAS);
        if spec.metrics.is_empty() {
            spec.metrics.push(default_cpu_metric());
        }
        if let Some(behavior) = spec.behavior.as_deref_mut() {
            let up = behavior.scale_up.get_or_insert_with(Box::default);
            fill(up, scale_up_defaults());
            let down = behavior.scale_down.get_or_insert_with(Box::default);
            fill(down, scale_down_defaults());
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::autoscaling_v2::HorizontalPodAutoscalerBehavior;

        #[test]
        fn hpa_v2_defaults_match_upstream() {
            let mut hpa = HorizontalPodAutoscaler::default();
            apply_defaults_horizontal_pod_autoscaler(&mut hpa);
            assert_eq!(hpa.spec.min_replicas, Some(1));
            assert_eq!(hpa.spec.metrics, vec![default_cpu_metric()]);
            assert!(
                hpa.spec.behavior.is_none(),
                "behavior is only filled when set"
            );

            hpa.spec.behavior = Some(Box::new(HorizontalPodAutoscalerBehavior {
                scale_down: Some(Box::new(HPAScalingRules {
                    stabilization_window_seconds: Some(60),
                    ..HPAScalingRules::default()
                })),
                ..HorizontalPodAutoscalerBehavior::default()
            }));
            apply_defaults_horizontal_pod_autoscaler(&mut hpa);
            let b = hpa.spec.behavior.as_deref().cloned().unwrap_or_default();
            assert_eq!(b.scale_up.as_deref(), Some(&scale_up_defaults()));
            let down = b.scale_down.as_deref().cloned().unwrap_or_default();
            assert_eq!(down.stabilization_window_seconds, Some(60));
            assert_eq!(down.select_policy.as_deref(), Some("Max"));
            assert_eq!(down.policies, vec![policy("Percent", 100)]);
            let once = hpa.clone();
            apply_defaults_horizontal_pod_autoscaler(&mut hpa);
            assert_eq!(hpa, once, "idempotent");
        }
    }
}
