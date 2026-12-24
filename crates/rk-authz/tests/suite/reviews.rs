//! `SubjectAccessReview` family and the default-deny authorizer chain.

use std::sync::{Arc, Mutex};

use rk_api_authorization::{
    FieldSelectorAttributes, LabelSelectorAttributes, LocalSubjectAccessReview,
    NonResourceAttributes, ResourceAttributes, SelfSubjectAccessReview,
    SelfSubjectAccessReviewSpec, SelfSubjectRulesReview, SelfSubjectRulesReviewSpec,
    SubjectAccessReview, SubjectAccessReviewSpec,
};
use rk_api_meta::FieldSelectorRequirement;
use rk_authz::sar::{
    FieldErrorKind, local_subject_access_review, self_subject_access_review,
    self_subject_rules_review, subject_access_review,
};
use rk_authz::selectors::SelectorStatus;
use rk_authz::{
    AlwaysAllow, AlwaysDeny, Attributes, Authorizer, AuthorizerChain, AuthorizerResult,
    AuthzRequest, ChainError, Decision, PrivilegedGroups, RbacAuthorizer, ReviewError,
    SnapshotStore, UserInfo,
};

use crate::{identity, realistic_cache};

fn resource_attrs(
    ns: &str,
    verb: &str,
    group: &str,
    resource: &str,
    sub: &str,
    name: &str,
) -> Option<Box<ResourceAttributes>> {
    Some(Box::new(ResourceAttributes {
        namespace: ns.into(),
        verb: verb.into(),
        group: group.into(),
        resource: resource.into(),
        subresource: sub.into(),
        name: name.into(),
        ..ResourceAttributes::default()
    }))
}

fn sar(
    user: &str,
    groups: &[&str],
    ra: Option<Box<ResourceAttributes>>,
    nra: Option<Box<NonResourceAttributes>>,
) -> SubjectAccessReview {
    SubjectAccessReview {
        spec: SubjectAccessReviewSpec {
            resource_attributes: ra,
            non_resource_attributes: nra,
            user: user.into(),
            groups: groups.iter().map(|g| (*g).to_owned()).collect(),
            ..SubjectAccessReviewSpec::default()
        },
        ..SubjectAccessReview::default()
    }
}

#[test]
fn subject_access_review_against_snapshot() {
    let snap = realistic_cache().compile();
    let out = subject_access_review(
        &snap,
        sar(
            "dan",
            &["payments-devs"],
            resource_attrs("payments", "patch", "apps", "deployments", "", "api"),
            None,
        ),
    )
    .unwrap();
    assert!(out.status.allowed);
    assert!(!out.status.denied);
    assert_eq!(
        out.status.reason,
        "RBAC: allowed by RoleBinding \"devs/payments\" of ClusterRole \"edit\" to Group \"payments-devs\""
    );
    let denied = subject_access_review(
        &snap,
        sar(
            "dan",
            &["payments-devs"],
            resource_attrs("search", "patch", "apps", "deployments", "", "api"),
            None,
        ),
    )
    .unwrap();
    assert!(!denied.status.allowed && !denied.status.denied);
    assert!(denied.status.reason.is_empty());
    let url = subject_access_review(
        &snap,
        sar(
            "x",
            &["system:authenticated"],
            None,
            Some(Box::new(NonResourceAttributes {
                path: "/apis".into(),
                verb: "get".into(),
            })),
        ),
    )
    .unwrap();
    assert!(url.status.allowed);
    assert_eq!(
        url.status.reason,
        "RBAC: allowed by ClusterRoleBinding \"system:discovery\" of ClusterRole \"system:discovery\" to Group \"system:authenticated\""
    );
}

#[test]
fn subject_access_review_validation() {
    let snap = realistic_cache().compile();
    let Err(ReviewError::Invalid(errs)) = subject_access_review(&snap, sar("", &[], None, None))
    else {
        panic!("expected Invalid");
    };
    let fields: Vec<&str> = errs.iter().map(|e| e.field.as_str()).collect();
    assert_eq!(fields, ["spec", "spec.user"]);
    // The union moved to declarative validation in v1.38
    // (`+k8s:beta(since: "1.38")=+k8s:unionMember`), with its message text.
    assert_eq!(
        errs[0].detail,
        "must specify one of: `resourceAttributes`, `nonResourceAttributes`"
    );
    let both = sar(
        "u",
        &[],
        resource_attrs("", "get", "", "pods", "", ""),
        Some(Box::new(NonResourceAttributes {
            path: "/x".into(),
            verb: "get".into(),
        })),
    );
    let Err(ReviewError::Invalid(errs)) = subject_access_review(&snap, both) else {
        panic!("expected Invalid");
    };
    assert_eq!(
        errs[0].detail,
        "must specify exactly one of: `resourceAttributes`, `nonResourceAttributes`"
    );
    let mut named = sar(
        "u",
        &[],
        resource_attrs("", "get", "", "pods", "", ""),
        None,
    );
    named.metadata.name = "nope".into();
    assert!(matches!(
        subject_access_review(&snap, named),
        Err(ReviewError::Invalid(_))
    ));
}

#[test]
fn self_subject_access_review_uses_caller_identity() {
    let snap = realistic_cache().compile();
    let me = identity(
        "system:serviceaccount:ml:app",
        &["system:serviceaccounts", "system:authenticated"],
    );
    let review = |verb: &str, name: &str| SelfSubjectAccessReview {
        spec: SelfSubjectAccessReviewSpec {
            resource_attributes: resource_attrs("ml", verb, "", "configmaps", "", name),
            non_resource_attributes: None,
            ..SelfSubjectAccessReviewSpec::default()
        },
        ..SelfSubjectAccessReview::default()
    };
    assert!(
        self_subject_access_review(&snap, &me, review("get", "app-config"))
            .unwrap()
            .status
            .allowed
    );
    assert!(
        !self_subject_access_review(&snap, &me, review("list", ""))
            .unwrap()
            .status
            .allowed
    );
    assert!(matches!(
        self_subject_access_review(&snap, &me, SelfSubjectAccessReview::default()),
        Err(ReviewError::Invalid(_))
    ));
}

#[test]
fn local_subject_access_review_namespace_rules() {
    let snap = realistic_cache().compile();
    let lsar = |ns: &str, attr_ns: &str| LocalSubjectAccessReview {
        metadata: crate::meta(ns, "", &[]),
        spec: SubjectAccessReviewSpec {
            resource_attributes: resource_attrs(attr_ns, "list", "", "pods", "", ""),
            user: "audrey".into(),
            groups: vec!["auditors".into()],
            ..SubjectAccessReviewSpec::default()
        },
        ..LocalSubjectAccessReview::default()
    };
    assert!(
        local_subject_access_review(&snap, "ml", lsar("ml", "ml"))
            .unwrap()
            .status
            .allowed
    );
    assert!(
        !local_subject_access_review(&snap, "default", lsar("default", "default"))
            .unwrap()
            .status
            .allowed
    );
    // Upstream `ValidateLocalSubjectAccessReview`: HTTP 422 with the field path.
    let err = local_subject_access_review(&snap, "ml", lsar("ml", "search")).unwrap_err();
    assert_eq!(err.http_status(), 422);
    let ReviewError::Invalid(errs) = err else {
        panic!("expected Invalid");
    };
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].field, "spec.resourceAttributes.namespace");
    assert_eq!(errs[0].detail, "must match metadata.namespace");
    // An empty object namespace is filled from the request before validation.
    let filled = local_subject_access_review(&snap, "ml", lsar("", "ml")).unwrap();
    assert!(filled.status.allowed);
    assert_eq!(filled.metadata.namespace, "ml");
    let err = local_subject_access_review(&snap, "", lsar("", "")).unwrap_err();
    assert!(matches!(err, ReviewError::BadRequest(_)));
    assert_eq!(err.http_status(), 400);
    assert!(matches!(
        local_subject_access_review(&snap, "ml", lsar("search", "ml")),
        Err(ReviewError::BadRequest(_))
    ));
    let mut url = lsar("ml", "ml");
    url.spec.resource_attributes = None;
    url.spec.non_resource_attributes = Some(Box::new(NonResourceAttributes {
        path: "/x".into(),
        verb: "get".into(),
    }));
    let Err(ReviewError::Invalid(errs)) = local_subject_access_review(&snap, "ml", url) else {
        panic!("expected Invalid");
    };
    assert!(
        errs.iter()
            .any(|e| e.detail == "disallowed on this kind of request")
    );
}

#[test]
fn self_subject_rules_review_lists_effective_rules() {
    let snap = realistic_cache().compile();
    let me = identity(
        "system:serviceaccount:ml:app",
        &["system:serviceaccounts", "system:authenticated"],
    );
    let review = |ns: &str| SelfSubjectRulesReview {
        spec: SelfSubjectRulesReviewSpec {
            namespace: ns.into(),
        },
        ..SelfSubjectRulesReview::default()
    };
    let out = self_subject_rules_review(&snap, &me, review("ml")).unwrap();
    let rr = out.status.resource_rules.unwrap();
    assert!(
        rr.iter()
            .any(|r| r.resources == ["configmaps"] && r.resource_names == ["app-config"])
    );
    assert!(
        rr.iter()
            .any(|r| r.resources == ["selfsubjectaccessreviews", "selfsubjectrulesreviews"])
    );
    let nrr = out.status.non_resource_rules.unwrap();
    assert!(
        nrr.iter()
            .any(|r| r.non_resource_urls.iter().any(|u| u == "/openid/v1/jwks"))
    );
    assert!(!out.status.incomplete);
    assert!(out.status.evaluation_error.is_empty());
    let other = self_subject_rules_review(&snap, &me, review("search")).unwrap();
    assert!(
        !other
            .status
            .resource_rules
            .unwrap()
            .iter()
            .any(|r| r.resources == ["configmaps"])
    );
    assert_eq!(
        self_subject_rules_review(&snap, &me, review("")).unwrap_err(),
        ReviewError::BadRequest("no namespace on request".into())
    );
}

#[test]
fn rbac_authorizer_rules_for_tracks_current_snapshot() {
    let snap = realistic_cache().compile();
    let expected = snap.clone();
    let store = Arc::new(SnapshotStore::new(snap));
    let rbac = RbacAuthorizer::new(Arc::clone(&store));
    let me = identity(
        "system:serviceaccount:ml:app",
        &["system:serviceaccounts", "system:authenticated"],
    );
    let subject = rk_authz::Subject::from_identity(&me);

    let got = rbac.rules_for(&subject, "ml");
    assert_eq!(got, Authorizer::rules_for(&expected, &subject, "ml"));
    assert!(!got.resource_rules.is_empty());
    assert!(!got.non_resource_rules.is_empty());

    store.store(rk_authz::RbacObjectCache::default().compile());
    assert_eq!(
        rbac.rules_for(&subject, "ml"),
        rk_authz::RuleResolution::default()
    );
}

#[test]
fn authorizer_chain_is_default_deny_first_decision_wins() {
    let store = Arc::new(SnapshotStore::new(realistic_cache().compile()));
    let rbac: Arc<dyn Authorizer> = Arc::new(RbacAuthorizer::new(Arc::clone(&store)));
    let groups = vec!["auditors".to_owned()];
    let user = UserInfo::new("audrey", &groups);
    let read = AuthzRequest::resource(user, "list", "ml", rk_authz::ResourceAttrs::new("", "pods"));
    let write = AuthzRequest::resource(
        user,
        "delete",
        "ml",
        rk_authz::ResourceAttrs::new("", "pods").name("p"),
    );

    let empty = AuthorizerChain::default();
    assert!(empty.is_empty());
    assert!(!empty.is_allowed(&read), "empty chain denies");

    let chain = AuthorizerChain::new(vec![Arc::clone(&rbac)]);
    assert!(chain.is_allowed(&read));
    assert!(!chain.is_allowed(&write));
    assert_eq!(chain.decide_request(&write), Decision::NoOpinion);

    struct Deny;
    impl Authorizer for Deny {
        fn decide(&self, _attrs: &Attributes<'_>) -> Decision {
            Decision::Deny
        }
    }
    let deny_first = AuthorizerChain::new(vec![Arc::new(Deny), Arc::clone(&rbac)]);
    assert_eq!(deny_first.decide_request(&read), Decision::Deny);
    let rbac_first = AuthorizerChain::new(vec![Arc::clone(&rbac), Arc::new(Deny)]);
    assert_eq!(rbac_first.decide_request(&read), Decision::Allow);
    assert_eq!(rbac_first.decide_request(&write), Decision::Deny);
    let mut fallback = AuthorizerChain::new(vec![Arc::clone(&rbac), Arc::new(AlwaysDeny)]);
    let explained = fallback.explain(&Attributes::from(write));
    assert_eq!(explained.decision, Decision::NoOpinion);
    assert_eq!(explained.reason, "Everything is forbidden.");
    fallback.push(Arc::new(AlwaysAllow));
    assert_eq!(fallback.len(), 3);
    assert!(fallback.is_allowed(&write));

    let review = subject_access_review(
        &deny_first,
        crate::reviews::sar(
            "audrey",
            &["auditors"],
            resource_attrs("ml", "list", "", "pods", "", ""),
            None,
        ),
    )
    .unwrap();
    assert!(review.status.denied && !review.status.allowed);
}

#[test]
fn privileged_group_is_first_in_chain_and_reasons_are_named() {
    // Drop the bootstrap `cluster-admin` binding so RBAC has no grant for
    // system:masters.
    let mut cache = realistic_cache();
    assert!(cache.remove_cluster_role_binding("cluster-admin").is_some());
    let snap = cache.compile();
    let masters = vec!["system:masters".to_owned()];
    let su = UserInfo::new("root", &masters);
    let req = AuthzRequest::resource(
        su,
        "delete",
        "kube-system",
        rk_authz::ResourceAttrs::new("", "secrets"),
    );
    struct Deny;
    impl Authorizer for Deny {
        fn decide(&self, _attrs: &Attributes<'_>) -> Decision {
            Decision::Deny
        }
    }
    // RBAC alone never special-cases system:masters.
    assert_eq!(snap.authorize(&req), Decision::NoOpinion);
    // Upstream layout: the privileged group wins before a later Deny.
    let chain = AuthorizerChain::with_privileged_group(vec![
        ("deny".to_owned(), Arc::new(Deny) as Arc<dyn Authorizer>),
        ("rbac".to_owned(), Arc::new(snap) as Arc<dyn Authorizer>),
    ])
    .unwrap();
    assert_eq!(chain.decide_request(&req), Decision::Allow);
    assert_eq!(chain.len(), 3);
    // All-NoOpinion: reasons carry the authorizer names (upstream union).
    let none: Vec<String> = Vec::new();
    let nobody = UserInfo::new("nobody", &none);
    struct Opinionless(&'static str);
    impl Authorizer for Opinionless {
        fn decide(&self, _attrs: &Attributes<'_>) -> Decision {
            Decision::NoOpinion
        }
        fn explain(&self, _attrs: &Attributes<'_>) -> AuthorizerResult {
            AuthorizerResult {
                decision: Decision::NoOpinion,
                reason: self.0.to_owned(),
                error: String::new(),
            }
        }
    }
    let named = AuthorizerChain::with_privileged_group(vec![
        (
            "webhook-a".to_owned(),
            Arc::new(Opinionless("no match")) as Arc<dyn Authorizer>,
        ),
        (
            "deny-all".to_owned(),
            Arc::new(AlwaysDeny) as Arc<dyn Authorizer>,
        ),
    ])
    .unwrap();
    let r = named.explain(&Attributes::from(AuthzRequest::non_resource(
        nobody, "get", "/x",
    )));
    assert_eq!(r.decision, Decision::NoOpinion);
    assert_eq!(
        r.reason,
        "webhook-a: no match\ndeny-all: Everything is forbidden."
    );
}

/// Records the full attributes the chain hands to an authorizer.
#[derive(Default)]
struct Recorder(Mutex<Vec<String>>);

impl Authorizer for Recorder {
    fn decide(&self, attrs: &Attributes<'_>) -> Decision {
        let line = format!(
            "uid={} extra={:?} version={} field={:?}/{:?} label={:?}/{:?}",
            attrs.uid,
            attrs.extra.get("scopes"),
            attrs.api_version,
            attrs.field_selector.map(|f| f.raw_selector.clone()),
            attrs.field_selector_status,
            attrs.label_selector.map(|l| l.raw_selector.clone()),
            attrs.label_selector_status,
        );
        self.0.lock().unwrap().push(line);
        Decision::NoOpinion
    }
}

#[test]
fn full_attributes_reach_custom_authorizers_and_selector_errors_surface() {
    let recorder = Arc::new(Recorder::default());
    let chain = AuthorizerChain::new(vec![Arc::clone(&recorder) as Arc<dyn Authorizer>]);
    let mut review = sar(
        "u",
        &["g"],
        Some(Box::new(ResourceAttributes {
            namespace: "ns".into(),
            verb: "list".into(),
            resource: "pods".into(),
            field_selector: Some(Box::new(FieldSelectorAttributes {
                raw_selector: "spec.nodeName=n1".into(),
                requirements: Vec::new(),
            })),
            label_selector: Some(Box::new(LabelSelectorAttributes {
                raw_selector: "app in (".into(),
                requirements: Vec::new(),
            })),
            ..ResourceAttributes::default()
        })),
        None,
    );
    review.spec.uid = "uid-1".into();
    review.spec.extra = Some(
        [("scopes".to_owned(), Some(vec!["read".to_owned()]))]
            .into_iter()
            .collect(),
    );
    let out = subject_access_review(&chain, review).unwrap();
    assert!(!out.status.allowed);
    assert_eq!(
        out.status.evaluation_error,
        "spec.resourceAttributes.labelSelector ignored due to parse error"
    );
    let seen = recorder.0.lock().unwrap().clone();
    assert_eq!(
        seen,
        [format!(
            "uid=uid-1 extra=Some([\"read\"]) version=* field=Some(\"spec.nodeName=n1\")/{:?} label=Some(\"app in (\")/{:?}",
            SelectorStatus::Parsed(1),
            SelectorStatus::Ignored
        )]
    );
    // Partially ignored requirements (field selectors).
    let partial = sar(
        "u",
        &[],
        Some(Box::new(ResourceAttributes {
            verb: "list".into(),
            resource: "pods".into(),
            field_selector: Some(Box::new(FieldSelectorAttributes {
                raw_selector: String::new(),
                requirements: vec![
                    FieldSelectorRequirement {
                        key: "a".into(),
                        operator: "In".into(),
                        values: vec!["x".into()],
                    },
                    FieldSelectorRequirement {
                        key: "b".into(),
                        operator: "Exists".into(),
                        values: vec![],
                    },
                ],
            })),
            ..ResourceAttributes::default()
        })),
        None,
    );
    let out = subject_access_review(&chain, partial).unwrap();
    assert_eq!(
        out.status.evaluation_error,
        "spec.resourceAttributes.fieldSelector partially ignored due to parse error"
    );
    // Self reviews carry the authenticated identity's uid / extra.
    let mut me = identity("me", &["g"]);
    me.uid = "uid-me".into();
    me.extra.insert("scopes".into(), vec!["all".into()]);
    let ssar = SelfSubjectAccessReview {
        spec: SelfSubjectAccessReviewSpec {
            resource_attributes: resource_attrs("ns", "get", "", "pods", "", "p"),
            non_resource_attributes: None,
            ..SelfSubjectAccessReviewSpec::default()
        },
        ..SelfSubjectAccessReview::default()
    };
    self_subject_access_review(&chain, &me, ssar).unwrap();
    let last = recorder.0.lock().unwrap().last().cloned().unwrap();
    assert!(
        last.starts_with("uid=uid-me extra=Some([\"all\"]) version=*"),
        "{last}"
    );
}

#[test]
fn access_review_validation_parity() {
    let snap = realistic_cache().compile();
    let me = identity("me", &["system:authenticated"]);
    // SelfSubjectAccessReview metadata must be empty.
    let mut named = SelfSubjectAccessReview {
        spec: SelfSubjectAccessReviewSpec {
            resource_attributes: resource_attrs("ns", "get", "", "pods", "", ""),
            non_resource_attributes: None,
            ..SelfSubjectAccessReviewSpec::default()
        },
        ..SelfSubjectAccessReview::default()
    };
    named.metadata.name = "nope".into();
    let err = self_subject_access_review(&snap, &me, named).unwrap_err();
    assert_eq!(err.http_status(), 422);
    let ReviewError::Invalid(errs) = err else {
        panic!("expected Invalid");
    };
    assert_eq!(errs[0].field, "metadata");
    // Selector validation on SAR, SSAR and LSAR.
    let bad_selector = || {
        let mut ra = resource_attrs("ml", "list", "", "pods", "", "").unwrap();
        ra.label_selector = Some(Box::new(LabelSelectorAttributes {
            raw_selector: "a=b".into(),
            requirements: vec![rk_api_meta::LabelSelectorRequirement {
                key: "a".into(),
                operator: "In".into(),
                values: vec![],
            }],
        }));
        ra.field_selector = Some(Box::new(FieldSelectorAttributes::default()));
        Some(ra)
    };
    let expect = [
        (
            FieldErrorKind::Required,
            "spec.resourceAttributes.fieldSelector.requirements",
        ),
        (
            FieldErrorKind::Invalid,
            "spec.resourceAttributes.labelSelector.rawSelector",
        ),
        (
            FieldErrorKind::Required,
            "spec.resourceAttributes.labelSelector.requirements[0].values",
        ),
    ];
    let check = |err: ReviewError| {
        let ReviewError::Invalid(errs) = err else {
            panic!("expected Invalid");
        };
        let got: Vec<(FieldErrorKind, &str)> =
            errs.iter().map(|e| (e.kind, e.field.as_str())).collect();
        assert_eq!(got, expect);
    };
    check(subject_access_review(&snap, sar("u", &[], bad_selector(), None)).unwrap_err());
    let ssar = SelfSubjectAccessReview {
        spec: SelfSubjectAccessReviewSpec {
            resource_attributes: bad_selector(),
            non_resource_attributes: None,
            ..SelfSubjectAccessReviewSpec::default()
        },
        ..SelfSubjectAccessReview::default()
    };
    check(self_subject_access_review(&snap, &me, ssar).unwrap_err());
    let lsar = LocalSubjectAccessReview {
        metadata: crate::meta("ml", "", &[]),
        spec: SubjectAccessReviewSpec {
            resource_attributes: bad_selector(),
            user: "u".into(),
            ..SubjectAccessReviewSpec::default()
        },
        ..LocalSubjectAccessReview::default()
    };
    check(local_subject_access_review(&snap, "ml", lsar).unwrap_err());
}

#[test]
fn self_subject_rules_review_composes_the_resolver_chain() {
    let mut cache = realistic_cache();
    cache.upsert_role_binding(crate::rb(
        "ml",
        "broken",
        "Role",
        "missing",
        vec![rk_authz::bootstrap::user("me")],
    ));
    assert!(cache.remove_cluster_role_binding("cluster-admin").is_some());
    let snap = cache.compile();
    let me = identity("me", &["system:authenticated", "system:masters"]);
    let review = || SelfSubjectRulesReview {
        spec: SelfSubjectRulesReviewSpec {
            namespace: "ml".into(),
        },
        ..SelfSubjectRulesReview::default()
    };
    // RBAC alone: no synthetic system:masters rules; a missing role is an
    // evaluation error while the listing stays complete (upstream rbac.go).
    let rbac_only = self_subject_rules_review(&snap, &me, review()).unwrap();
    let rr = rbac_only.status.resource_rules.unwrap();
    assert!(!rr.iter().any(|r| r.resources == ["*"]));
    assert!(!rbac_only.status.incomplete);
    assert_eq!(
        rbac_only.status.evaluation_error,
        "role.rbac.authorization.k8s.io \"missing\" not found"
    );
    // Upstream chain: the privileged-group authorizer is not a rule resolver.
    let upstream = AuthorizerChain::with_privileged_group(vec![(
        "rbac".to_owned(),
        Arc::new(snap.clone()) as Arc<dyn Authorizer>,
    )])
    .unwrap();
    let out = self_subject_rules_review(&upstream, &me, review()).unwrap();
    assert_eq!(out.status.resource_rules.unwrap().len(), rr.len());
    // Opt-in privileged resolver, AlwaysAllow and an opaque (webhook-like)
    // authorizer compose like upstream `union.NewRuleResolvers`.
    struct Opaque;
    impl Authorizer for Opaque {
        fn decide(&self, _attrs: &Attributes<'_>) -> Decision {
            Decision::NoOpinion
        }
    }
    let composed = AuthorizerChain::named(vec![
        (
            "masters".to_owned(),
            Arc::new(PrivilegedGroups::system_masters().resolving_rules(true))
                as Arc<dyn Authorizer>,
        ),
        (
            "webhook".to_owned(),
            Arc::new(Opaque) as Arc<dyn Authorizer>,
        ),
        ("rbac".to_owned(), Arc::new(snap) as Arc<dyn Authorizer>),
        (
            "allow".to_owned(),
            Arc::new(AlwaysAllow) as Arc<dyn Authorizer>,
        ),
    ])
    .unwrap();
    let out = self_subject_rules_review(&composed, &me, review()).unwrap();
    let rr2 = out.status.resource_rules.unwrap();
    assert_eq!(
        rr2.len(),
        rr.len() + 2,
        "masters + AlwaysAllow wildcard rules"
    );
    assert_eq!(rr2[0].resources, ["*"]);
    assert_eq!(
        rr2.last().unwrap().verbs.as_deref(),
        Some(&["*".to_owned()][..])
    );
    assert!(
        out.status.incomplete,
        "opaque resolver marks the listing incomplete"
    );
    assert_eq!(
        out.status.evaluation_error,
        "[authorizer does not support user rule resolution, role.rbac.authorization.k8s.io \"missing\" not found]"
    );
    let allow_only = AuthorizerChain::new(vec![Arc::new(AlwaysAllow)]);
    let out = self_subject_rules_review(&allow_only, &me, review()).unwrap();
    assert_eq!(
        out.status.non_resource_rules.unwrap()[0].non_resource_urls,
        ["*"]
    );
    assert!(!out.status.incomplete && out.status.evaluation_error.is_empty());
}

#[test]
fn semantically_empty_review_metadata_is_accepted() {
    let snap = realistic_cache().compile();
    let me = identity("me", &["system:authenticated"]);
    let ssar = || SelfSubjectAccessReview {
        spec: SelfSubjectAccessReviewSpec {
            resource_attributes: resource_attrs("ns", "get", "", "pods", "", ""),
            non_resource_attributes: None,
            ..SelfSubjectAccessReviewSpec::default()
        },
        ..SelfSubjectAccessReview::default()
    };
    // Upstream `Semantic.DeepEqual`: empty == absent for maps and slices.
    let mut labels = ssar();
    labels.metadata.labels = Some(std::collections::BTreeMap::new());
    assert!(self_subject_access_review(&snap, &me, labels).is_ok());
    let mut all_empty = ssar();
    all_empty.metadata.labels = Some(std::collections::BTreeMap::new());
    all_empty.metadata.annotations = Some(std::collections::BTreeMap::new());
    all_empty.metadata.finalizers = Vec::new();
    all_empty.metadata.owner_references = Vec::new();
    all_empty.metadata.managed_fields = Vec::new();
    assert!(self_subject_access_review(&snap, &me, all_empty).is_ok());
    // SAR and LSAR share the check.
    let mut review = sar(
        "u",
        &[],
        resource_attrs("ml", "get", "", "pods", "", ""),
        None,
    );
    review.metadata.annotations = Some(std::collections::BTreeMap::new());
    assert!(subject_access_review(&snap, review).is_ok());
    let mut lsar = LocalSubjectAccessReview {
        metadata: crate::meta("ml", "", &[]),
        spec: SubjectAccessReviewSpec {
            resource_attributes: resource_attrs("ml", "get", "", "pods", "", ""),
            user: "u".into(),
            ..SubjectAccessReviewSpec::default()
        },
        ..LocalSubjectAccessReview::default()
    };
    lsar.metadata.labels = Some(std::collections::BTreeMap::new());
    assert!(local_subject_access_review(&snap, "ml", lsar).is_ok());
    // A non-empty map is still rejected.
    let mut labelled = ssar();
    labelled.metadata.labels = Some([("a".to_owned(), "b".to_owned())].into());
    let ReviewError::Invalid(errs) = self_subject_access_review(&snap, &me, labelled).unwrap_err()
    else {
        panic!("expected Invalid");
    };
    assert_eq!(errs[0].field, "metadata");
    let mut finalized = ssar();
    finalized.metadata.finalizers = vec!["x".into()];
    assert!(self_subject_access_review(&snap, &me, finalized).is_err());
}

#[test]
fn raw_selector_edge_cases_match_upstream_parsers() {
    let snap = realistic_cache().compile();
    let me = identity("me", &["system:authenticated"]);
    let review = |field: &str, label: &str| {
        let mut ra = resource_attrs("ml", "list", "", "pods", "", "").unwrap();
        ra.field_selector = Some(Box::new(FieldSelectorAttributes {
            raw_selector: field.into(),
            requirements: Vec::new(),
        }));
        ra.label_selector = Some(Box::new(LabelSelectorAttributes {
            raw_selector: label.into(),
            requirements: Vec::new(),
        }));
        SelfSubjectAccessReview {
            spec: SelfSubjectAccessReviewSpec {
                resource_attributes: Some(ra),
                non_resource_attributes: None,
                ..SelfSubjectAccessReviewSpec::default()
            },
            ..SelfSubjectAccessReview::default()
        }
    };
    let eval_error = |field: &str, label: &str| {
        self_subject_access_review(&snap, &me, review(field, label))
            .unwrap()
            .status
            .evaluation_error
    };
    // `a in ()` parses (the set `{""}`); `a=b` is a clean field selector.
    assert_eq!(eval_error("a=b", "a in ()"), "");
    assert_eq!(eval_error("a=b", "a notin ()"), "");
    // Missing comma between set values and a second operator in a field
    // value are parse errors (the selector is ignored).
    assert_eq!(
        eval_error("a=b", "a in (b c)"),
        "spec.resourceAttributes.labelSelector ignored due to parse error"
    );
    assert_eq!(
        eval_error("a=b!=c", "a in (b)"),
        "spec.resourceAttributes.fieldSelector ignored due to parse error"
    );
}

#[test]
fn authorizer_chain_rejects_empty_or_duplicate_names() {
    let allow = || Arc::new(AlwaysAllow) as Arc<dyn Authorizer>;
    assert_eq!(
        AuthorizerChain::named(vec![("a".into(), allow()), (String::new(), allow())]).unwrap_err(),
        ChainError::EmptyName { index: 1 }
    );
    let dup = AuthorizerChain::named(vec![
        ("rbac".into(), allow()),
        ("webhook".into(), allow()),
        ("rbac".into(), allow()),
    ])
    .unwrap_err();
    assert_eq!(
        dup,
        ChainError::DuplicateName {
            index: 2,
            name: "rbac".into()
        }
    );
    assert_eq!(
        dup.to_string(),
        "authorizers[2].name: Duplicate value: \"rbac\""
    );
    assert_eq!(
        ChainError::EmptyName { index: 0 }.to_string(),
        "authorizers[0].name: Required value"
    );
    // The reserved privileged-group name collides with a configured one.
    assert!(matches!(
        AuthorizerChain::with_privileged_group(vec![(
            rk_authz::sar::SYSTEM_PRIVILEGED_GROUP_AUTHORIZER.into(),
            allow()
        )]),
        Err(ChainError::DuplicateName { index: 1, .. })
    ));
    assert!(matches!(
        AuthorizerChain::with_privileged_group(vec![(String::new(), allow())]),
        Err(ChainError::EmptyName { index: 1 })
    ));
    let mut chain = AuthorizerChain::with_privileged_group(vec![("rbac".into(), allow())]).unwrap();
    assert_eq!(chain.len(), 2);
    assert!(chain.push_named("", allow()).is_err());
    assert!(chain.push_named("rbac", allow()).is_err());
    assert_eq!(chain.len(), 2, "rejected pushes leave the chain unchanged");
    chain.push_named("webhook", allow()).unwrap();
    assert_eq!(chain.len(), 3);
    // Anonymous authorizers are exempt.
    chain.push(allow());
    chain.push(allow());
    assert_eq!(chain.len(), 5);
    assert_eq!(AuthorizerChain::named(Vec::new()).unwrap().len(), 0);
}
