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

/// `autoscaling.DefaultCPUUtilization`: the CPU utilization target of an
/// HPA without metrics.
pub const DEFAULT_CPU_UTILIZATION: i32 = 80;

/// `autoscaling/v2` `SetDefaults_HorizontalPodAutoscaler` /
/// `SetDefaults_HorizontalPodAutoscalerBehavior` (Kubernetes v1.37.3).
pub mod v2 {
    use super::{DEFAULT_CPU_UTILIZATION, DEFAULT_MIN_REPLICAS};
    use crate::autoscaling_v2::{
        HPAScalingPolicy, HPAScalingRules, HorizontalPodAutoscaler, MetricSpec, MetricTarget,
        ResourceMetricSource,
    };

    /// `autoscalingv2.MaxChangePolicySelect`.
    pub const SELECT_POLICY_MAX: &str = "Max";
    /// `autoscalingv2.MinChangePolicySelect`.
    pub const SELECT_POLICY_MIN: &str = "Min";
    /// `autoscalingv2.DisabledPolicySelect`.
    pub const SELECT_POLICY_DISABLED: &str = "Disabled";
    /// `autoscalingv2.PodsScalingPolicy`.
    pub const POLICY_PODS: &str = "Pods";
    /// `autoscalingv2.PercentScalingPolicy`.
    pub const POLICY_PERCENT: &str = "Percent";

    fn policy(type_: &str, value: i32, period_seconds: i32) -> HPAScalingPolicy {
        HPAScalingPolicy {
            type_: type_.to_owned(),
            value,
            period_seconds,
        }
    }

    /// `defaultHPAScaleUpRules`: no stabilization, the larger of 4 pods or
    /// 100% per 15 seconds.
    #[must_use]
    pub fn default_scale_up_rules() -> HPAScalingRules {
        HPAScalingRules {
            stabilization_window_seconds: Some(0),
            select_policy: Some(SELECT_POLICY_MAX.to_owned()),
            policies: vec![policy(POLICY_PODS, 4, 15), policy(POLICY_PERCENT, 100, 15)],
            tolerance: None,
        }
    }

    /// `defaultHPAScaleDownRules`: the controller-wide stabilization window
    /// (`stabilizationWindowSeconds: nil`), 100% per 15 seconds.
    #[must_use]
    pub fn default_scale_down_rules() -> HPAScalingRules {
        HPAScalingRules {
            stabilization_window_seconds: None,
            select_policy: Some(SELECT_POLICY_MAX.to_owned()),
            policies: vec![policy(POLICY_PERCENT, 100, 15)],
            tolerance: None,
        }
    }

    /// `copyHPAScalingRules(from, to)`. An explicitly empty `policies` list
    /// is indistinguishable from an absent one in the generated type and is
    /// treated as absent (upstream keeps a non-nil empty list, which then
    /// fails validation with "must specify at least one Policy").
    fn merge(from: Option<&HPAScalingRules>, mut to: HPAScalingRules) -> HPAScalingRules {
        let Some(from) = from else {
            return to;
        };
        if from.select_policy.is_some() {
            to.select_policy.clone_from(&from.select_policy);
        }
        if from.stabilization_window_seconds.is_some() {
            to.stabilization_window_seconds = from.stabilization_window_seconds;
        }
        if !from.policies.is_empty() {
            to.policies.clone_from(&from.policies);
        }
        if from.tolerance.is_some() {
            to.tolerance.clone_from(&from.tolerance);
        }
        to
    }

    /// `GenerateHPAScaleUpRules`.
    #[must_use]
    pub fn generate_scale_up_rules(rules: Option<&HPAScalingRules>) -> HPAScalingRules {
        merge(rules, default_scale_up_rules())
    }

    /// `GenerateHPAScaleDownRules`.
    #[must_use]
    pub fn generate_scale_down_rules(rules: Option<&HPAScalingRules>) -> HPAScalingRules {
        merge(rules, default_scale_down_rules())
    }

    /// `SetDefaults_HorizontalPodAutoscaler`: `minReplicas: 1`, an 80% CPU
    /// utilization metric when none is given, and both behavior rule sets
    /// completed when `behavior` is set.
    pub fn apply_defaults_horizontal_pod_autoscaler(hpa: &mut HorizontalPodAutoscaler) {
        let spec = &mut hpa.spec;
        spec.min_replicas.get_or_insert(DEFAULT_MIN_REPLICAS);
        if spec.metrics.is_empty() {
            spec.metrics = vec![MetricSpec {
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
            }];
        }
        if let Some(behavior) = spec.behavior.as_deref_mut() {
            behavior.scale_up = Some(Box::new(generate_scale_up_rules(
                behavior.scale_up.as_deref(),
            )));
            behavior.scale_down = Some(Box::new(generate_scale_down_rules(
                behavior.scale_down.as_deref(),
            )));
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::autoscaling_v2::HorizontalPodAutoscalerBehavior;

        /// `TestSetDefaultHPA` / `TestGenerateScaleUpRules` /
        /// `TestGenerateScaleDownRules` (`pkg/apis/autoscaling/v2/defaults_test.go`).
        #[test]
        fn set_default_hpa_and_behavior() {
            let mut hpa = HorizontalPodAutoscaler::default();
            apply_defaults_horizontal_pod_autoscaler(&mut hpa);
            assert_eq!(hpa.spec.min_replicas, Some(1));
            let m = &hpa.spec.metrics[0];
            assert_eq!(m.type_, "Resource");
            let r = m.resource.as_deref().unwrap();
            assert_eq!(
                (r.name.as_str(), r.target.type_.as_str()),
                ("cpu", "Utilization")
            );
            assert_eq!(r.target.average_utilization, Some(80));
            assert!(hpa.spec.behavior.is_none());

            hpa.spec.behavior = Some(Box::new(HorizontalPodAutoscalerBehavior {
                scale_up: None,
                scale_down: Some(Box::new(HPAScalingRules {
                    stabilization_window_seconds: Some(25),
                    select_policy: Some("Min".to_owned()),
                    policies: vec![policy(POLICY_PODS, 2, 10)],
                    tolerance: None,
                })),
            }));
            apply_defaults_horizontal_pod_autoscaler(&mut hpa);
            let b = hpa.spec.behavior.as_deref().unwrap();
            assert_eq!(b.scale_up.as_deref(), Some(&default_scale_up_rules()));
            let down = b.scale_down.as_deref().unwrap();
            assert_eq!(down.stabilization_window_seconds, Some(25));
            assert_eq!(down.select_policy.as_deref(), Some("Min"));
            assert_eq!(down.policies, vec![policy(POLICY_PODS, 2, 10)]);
            // Partial rules keep the default policies.
            let up = generate_scale_up_rules(Some(&HPAScalingRules {
                stabilization_window_seconds: Some(120),
                ..HPAScalingRules::default()
            }));
            assert_eq!(up.stabilization_window_seconds, Some(120));
            assert_eq!(up.policies, default_scale_up_rules().policies);
            assert_eq!(
                generate_scale_down_rules(None).stabilization_window_seconds,
                None
            );
        }
    }
}
