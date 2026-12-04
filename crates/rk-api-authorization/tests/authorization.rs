//! SubjectAccessReview wire round trips.

#[path = "../../rk-api-core/tests/support/wire.rs"]
mod wire;

use rk_api_authorization::authorization_v1::{
    ResourceAttributes, SubjectAccessReview, SubjectAccessReviewSpec, SubjectAccessReviewStatus,
};
use rk_api_meta::TypeMeta;

#[test]
fn subject_access_review_round_trips() {
    let sar = SubjectAccessReview {
        type_meta: SubjectAccessReview::type_meta(),
        spec: SubjectAccessReviewSpec {
            resource_attributes: Some(Box::new(ResourceAttributes {
                namespace: "default".into(),
                verb: "list".into(),
                group: "apps".into(),
                version: "v1".into(),
                resource: "deployments".into(),
                ..ResourceAttributes::default()
            })),
            user: "alice".into(),
            groups: vec!["devs".into(), "system:authenticated".into()],
            extra: Some(
                [
                    ("scopes".to_owned(), Some(vec!["read".to_owned()])),
                    ("empty".to_owned(), Some(Vec::new())),
                ]
                .into_iter()
                .collect(),
            ),
            uid: "u-1".into(),
            ..SubjectAccessReviewSpec::default()
        },
        status: SubjectAccessReviewStatus {
            allowed: true,
            reason: "RBAC: allowed by ClusterRoleBinding \"devs\"".into(),
            ..SubjectAccessReviewStatus::default()
        },
        ..SubjectAccessReview::default()
    };
    let (j, p) = wire::round_trip(&sar).expect("round trip");
    assert_eq!(j, sar);
    assert_eq!(
        p,
        SubjectAccessReview {
            type_meta: TypeMeta::default(),
            ..sar
        }
    );
}
