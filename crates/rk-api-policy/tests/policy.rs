//! PodDisruptionBudget wire round trips.

#[path = "../../rk-api-core/tests/support/wire.rs"]
mod wire;

use rk_api_meta::{IntOrString, LabelSelector, ObjectMeta, TypeMeta};
use rk_api_policy::policy_v1::{PodDisruptionBudget, PodDisruptionBudgetSpec};

#[test]
fn pdb_round_trips() {
    let pdb = PodDisruptionBudget {
        type_meta: PodDisruptionBudget::type_meta(),
        metadata: ObjectMeta {
            name: "web".into(),
            namespace: "default".into(),
            ..ObjectMeta::default()
        },
        spec: PodDisruptionBudgetSpec {
            min_available: Some(IntOrString::from("50%")),
            selector: Some(Box::new(LabelSelector {
                match_labels: Some([("app".to_owned(), "web".to_owned())].into_iter().collect()),
                ..LabelSelector::default()
            })),
            unhealthy_pod_eviction_policy: Some("AlwaysAllow".into()),
            ..PodDisruptionBudgetSpec::default()
        },
        ..PodDisruptionBudget::default()
    };
    let (j, p) = wire::round_trip(&pdb).expect("round trip");
    assert_eq!(j, pdb);
    assert_eq!(
        p,
        PodDisruptionBudget {
            type_meta: TypeMeta::default(),
            ..pdb
        }
    );
}
