//! HorizontalPodAutoscaler defaulting.

#[path = "../../rk-api-core/tests/support/wire.rs"]
mod wire;

use proptest::prelude::*;
use rk_api_autoscaling::autoscaling_v1::{self, HorizontalPodAutoscaler};
use rk_api_autoscaling::defaults::apply_defaults_horizontal_pod_autoscaler;

#[test]
fn defaults_agree_with_generated_table() {
    let mut hpa = HorizontalPodAutoscaler::default();
    apply_defaults_horizontal_pod_autoscaler(&mut hpa);
    let audit = wire::audit_defaults(
        &hpa,
        wire::Tables {
            defaults: &autoscaling_v1::DEFAULTS,
            name: autoscaling_v1::name,
        },
    );
    assert!(audit.mismatches.is_empty(), "{:#?}", audit.mismatches);
    assert!(
        audit.checked.iter().any(|c| c.contains("minReplicas")),
        "{audit:?}"
    );
}

proptest! {
    #[test]
    fn defaulting_is_idempotent(min in prop::option::of(0_i32..100)) {
        let mut hpa = HorizontalPodAutoscaler::default();
        hpa.spec.min_replicas = min;
        apply_defaults_horizontal_pod_autoscaler(&mut hpa);
        prop_assert_eq!(hpa.spec.min_replicas, Some(min.unwrap_or(1)));
        let once = hpa.clone();
        apply_defaults_horizontal_pod_autoscaler(&mut hpa);
        prop_assert_eq!(hpa, once);
    }
}
