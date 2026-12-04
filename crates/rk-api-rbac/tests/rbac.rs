//! RBAC defaulting, validation boundaries and ClusterRole wire round trips.

#[path = "../../rk-api-core/tests/support/wire.rs"]
mod wire;

use proptest::prelude::*;
use rk_api_meta::{LabelSelector, ObjectMeta, TypeMeta};
use rk_api_rbac::defaults::{apply_defaults_cluster_role_binding, apply_defaults_role_binding};
use rk_api_rbac::rbac_v1::{
    self, AggregationRule, ClusterRole, ClusterRoleBinding, PolicyRule, Role, RoleBinding, RoleRef,
    Subject,
};
use rk_api_rbac::validation::{
    ErrorList, FieldError, FieldErrorType as T, validate_cluster_role,
    validate_cluster_role_binding, validate_cluster_role_binding_update, validate_role,
    validate_role_binding,
};

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

fn rule(verbs: &[&str], groups: &[&str], resources: &[&str]) -> PolicyRule {
    PolicyRule {
        verbs: Some(strings(verbs)),
        api_groups: strings(groups),
        resources: strings(resources),
        ..PolicyRule::default()
    }
}

fn cluster_role() -> ClusterRole {
    ClusterRole {
        type_meta: ClusterRole::type_meta(),
        metadata: ObjectMeta {
            name: "system:aggregate-to-view".into(),
            ..ObjectMeta::default()
        },
        rules: Some(vec![
            rule(
                &["get", "list", "watch"],
                &["", "apps"],
                &["pods", "deployments/scale"],
            ),
            PolicyRule {
                verbs: Some(strings(&["get"])),
                non_resource_urls: strings(&["/healthz", "/metrics/*"]),
                ..PolicyRule::default()
            },
        ]),
        aggregation_rule: Some(Box::new(AggregationRule {
            cluster_role_selectors: vec![LabelSelector {
                match_labels: Some(
                    [(
                        "rbac.example.com/aggregate-to-view".to_owned(),
                        "true".to_owned(),
                    )]
                    .into_iter()
                    .collect(),
                ),
                ..LabelSelector::default()
            }],
        })),
    }
}

fn binding(subject: Subject) -> ClusterRoleBinding {
    let mut b = ClusterRoleBinding {
        metadata: ObjectMeta {
            name: "viewers".into(),
            resource_version: "3".into(),
            ..ObjectMeta::default()
        },
        subjects: vec![subject],
        role_ref: RoleRef {
            kind: "ClusterRole".into(),
            name: "view".into(),
            ..RoleRef::default()
        },
        ..ClusterRoleBinding::default()
    };
    apply_defaults_cluster_role_binding(&mut b);
    b
}

#[track_caller]
fn assert_only(errs: &ErrorList, ty: T, field: &str) {
    assert!(errs.contains(ty, field), "missing {ty:?} {field} in {errs}");
    assert!(
        errs.iter().all(|e| e.field == field),
        "unexpected extra errors: {errs}"
    );
}

#[test]
fn cluster_role_round_trips_and_validates() {
    let r = cluster_role();
    assert!(
        validate_cluster_role(&r).is_empty(),
        "{}",
        validate_cluster_role(&r)
    );
    let (j, p) = wire::round_trip(&r).expect("round trip");
    assert_eq!(j, r);
    assert_eq!(
        p,
        ClusterRole {
            type_meta: TypeMeta::default(),
            ..r
        }
    );
}

#[test]
fn policy_rule_boundaries() {
    let role = |rules: Vec<PolicyRule>| Role {
        metadata: ObjectMeta {
            name: "r".into(),
            namespace: "default".into(),
            ..ObjectMeta::default()
        },
        rules: Some(rules),
        ..Role::default()
    };
    assert_only(
        &validate_role(&role(vec![rule(&[], &[""], &["pods"])])),
        T::Required,
        "rules[0].verbs",
    );
    assert_only(
        &validate_role(&role(vec![rule(&["get"], &[], &["pods"])])),
        T::Required,
        "rules[0].apiGroups",
    );
    let nonres = PolicyRule {
        verbs: Some(strings(&["get"])),
        non_resource_urls: strings(&["/healthz"]),
        ..PolicyRule::default()
    };
    assert_only(
        &validate_role(&role(vec![nonres.clone()])),
        T::Invalid,
        "rules[0].nonResourceURLs",
    );
    let mixed = PolicyRule {
        resources: strings(&["pods"]),
        ..nonres
    };
    let mut cr = cluster_role();
    cr.rules = Some(vec![mixed]);
    assert_only(
        &validate_cluster_role(&cr),
        T::Invalid,
        "rules[0].nonResourceURLs",
    );
    cr.rules = None;
    cr.aggregation_rule = Some(Box::default());
    assert_only(
        &validate_cluster_role(&cr),
        T::Required,
        "aggregationRule.clusterRoleSelectors",
    );
    cr.aggregation_rule = None;
    cr.metadata.name = "a/b".into();
    assert_only(&validate_cluster_role(&cr), T::Invalid, "metadata.name");
}

#[test]
fn binding_rules() {
    let sa = Subject {
        kind: "ServiceAccount".into(),
        name: "default".into(),
        ..Subject::default()
    };
    assert_only(
        &validate_cluster_role_binding(&binding(sa.clone())),
        T::Required,
        "subjects[0].namespace",
    );
    let ok = binding(Subject {
        namespace: "kube-system".into(),
        ..sa
    });
    assert!(validate_cluster_role_binding(&ok).is_empty());
    let user = binding(Subject {
        kind: "User".into(),
        name: "alice".into(),
        ..Subject::default()
    });
    assert_eq!(user.subjects[0].api_group, "rbac.authorization.k8s.io");
    assert!(validate_cluster_role_binding(&user).is_empty());
    let mut bad_ref = user.clone();
    bad_ref.role_ref.kind = "Role".into();
    assert_only(
        &validate_cluster_role_binding(&bad_ref),
        T::NotSupported,
        "roleRef.kind",
    );
    let mut moved = user.clone();
    moved.role_ref.name = "edit".into();
    let errs = validate_cluster_role_binding_update(&moved, &user);
    assert_only(&errs, T::Immutable, "roleRef");
    // `ValidateImmutableField`: upstream's `field is immutable` message with
    // the `json.Marshal`ed internal `rbac.RoleRef`.
    assert_eq!(
        errs.as_slice().first().map(FieldError::body).as_deref(),
        Some(
            r#"Invalid value: {"APIGroup":"rbac.authorization.k8s.io","Kind":"ClusterRole","Name":"edit"}: field is immutable"#
        )
    );
    let mut rb = RoleBinding {
        metadata: ObjectMeta {
            name: "rb".into(),
            namespace: "default".into(),
            ..ObjectMeta::default()
        },
        subjects: vec![Subject {
            kind: "Robot".into(),
            name: "x".into(),
            ..Subject::default()
        }],
        role_ref: RoleRef {
            kind: "Role".into(),
            name: "r".into(),
            ..RoleRef::default()
        },
        ..RoleBinding::default()
    };
    apply_defaults_role_binding(&mut rb);
    assert_only(
        &validate_role_binding(&rb),
        T::NotSupported,
        "subjects[0].kind",
    );
}

#[test]
fn defaults_agree_with_generated_table() {
    let b = binding(Subject {
        kind: "Group".into(),
        name: "devs".into(),
        ..Subject::default()
    });
    let audit = wire::audit_defaults(
        &b,
        wire::Tables {
            defaults: &rbac_v1::DEFAULTS,
            name: rbac_v1::name,
        },
    );
    assert!(audit.mismatches.is_empty(), "{:#?}", audit.mismatches);
    assert!(!audit.checked.is_empty());
}

proptest! {
    #[test]
    fn binding_defaulting_is_idempotent(kind in prop::sample::select(vec!["User", "Group", "ServiceAccount", "Other"]), group in prop_oneof![Just(String::new()), "[a-z.]{1,12}"]) {
        let mut b = binding(Subject { kind: kind.into(), api_group: group, name: "n".into(), ..Subject::default() });
        let once = b.clone();
        apply_defaults_cluster_role_binding(&mut b);
        prop_assert_eq!(b, once);
    }
}
