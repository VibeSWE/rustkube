//! TokenReview wire round trips (including the `PROTO_WRAPPED` `extra`
//! map) and TokenRequest defaulting.

#[path = "../../rk-api-core/tests/support/wire.rs"]
mod wire;

use rk_api_authentication::authentication_v1::{
    self, TokenRequest, TokenReview, TokenReviewSpec, TokenReviewStatus, UserInfo,
};
use rk_api_authentication::defaults::apply_defaults_token_request;
use rk_api_meta::TypeMeta;

#[test]
fn token_review_round_trips() {
    let review = TokenReview {
        type_meta: TokenReview::type_meta(),
        spec: TokenReviewSpec {
            token: "eyJhbGciOi.payload.sig".into(),
            audiences: vec!["https://kubernetes.default.svc".into()],
        },
        status: TokenReviewStatus {
            authenticated: true,
            user: UserInfo {
                username: "system:serviceaccount:default:web".into(),
                uid: "5f1c3a8e".into(),
                groups: vec![
                    "system:serviceaccounts".into(),
                    "system:authenticated".into(),
                ],
                extra: Some(
                    [
                        (
                            "authentication.kubernetes.io/pod-name".to_owned(),
                            Some(vec!["web-0".to_owned()]),
                        ),
                        (
                            "example.com/scopes".to_owned(),
                            Some(vec!["a".to_owned(), "b".to_owned()]),
                        ),
                    ]
                    .into_iter()
                    .collect(),
                ),
            },
            audiences: vec!["https://kubernetes.default.svc".into()],
            error: String::new(),
        },
        ..TokenReview::default()
    };
    let (j, p) = wire::round_trip(&review).expect("round trip");
    assert_eq!(j, review);
    assert_eq!(
        p,
        TokenReview {
            type_meta: TypeMeta::default(),
            ..review
        }
    );
}

#[test]
fn token_request_defaults() {
    let mut tr = TokenRequest::default();
    apply_defaults_token_request(&mut tr);
    assert_eq!(tr.spec.expiration_seconds, Some(3600));
    let once = tr.clone();
    apply_defaults_token_request(&mut tr);
    assert_eq!(tr, once);
    let audit = wire::audit_defaults(
        &tr,
        wire::Tables {
            defaults: &authentication_v1::DEFAULTS,
            name: authentication_v1::name,
        },
    );
    assert!(
        audit.mismatches.is_empty() && audit.checked.len() == 1,
        "{audit:?}"
    );
}
