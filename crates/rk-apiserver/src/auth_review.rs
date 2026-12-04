//! Authentication and authorization review REST endpoints plus
//! `serviceaccounts/{name}/token` (`TokenRequest`).
//!
//! Serves:
//! * `authentication.k8s.io/v1`:
//!   - `POST /apis/authentication.k8s.io/v1/selfsubjectreviews`
//!   - `POST /apis/authentication.k8s.io/v1/tokenreviews`
//! * `authorization.k8s.io/v1`:
//!   - `POST /apis/authorization.k8s.io/v1/selfsubjectaccessreviews`
//!   - `POST /apis/authorization.k8s.io/v1/selfsubjectrulesreviews`
//!   - `POST /apis/authorization.k8s.io/v1/subjectaccessreviews`
//!   - `POST /apis/authorization.k8s.io/v1/namespaces/{ns}/localsubjectaccessreviews`
//! * `core/v1`:
//!   - `POST /api/v1/namespaces/{ns}/serviceaccounts/{name}/token`

use rk_api_authentication::{
    SelfSubjectReview, TokenRequest, TokenReview, TokenReviewStatus, UserInfo,
};
use rk_api_authorization::{
    LocalSubjectAccessReview, SelfSubjectAccessReview, SelfSubjectRulesReview, SubjectAccessReview,
};
use rk_api_core::{Node, Pod, Secret, ServiceAccount};
use rk_api_meta::TypeMeta;
use rk_api_meta::validation::{ErrorList, FieldError as MetaFieldError, FieldPath};
use rk_authn::{AuthErrorKind, BoundObjectKind, SystemClock};
use rk_authz::sar::{
    FieldErrorKind, ReviewError, local_subject_access_review, self_subject_access_review,
    self_subject_rules_review, subject_access_review,
};
use rk_store_api::KvStore;
use rk_wire::{EndpointKind, RequestInfo, Verb};

use crate::auth::{
    AuthzAttributes, AuthzBridge, BoundObjectSource, BoundObjects, bound_record, check,
    peek_bound_claims,
};
use crate::error::{ApiError, ApiResult, gr};
use crate::pipeline::ApiPipeline;
use crate::rest::{
    RestReply, RestRequest, decode_body_for_review, message_reply_for_review, negotiate_for_review,
    with_warnings_for_review,
};
use crate::ssa::check_write_options;

fn check_review_type_meta(tm: &TypeMeta, expected_av: &str, expected_kind: &str) -> ApiResult<()> {
    if !tm.api_version.is_empty() && tm.api_version != expected_av {
        return Err(ApiError::bad_request(format!(
            "the API version in the data ({}) does not match the expected API version ({expected_av})",
            tm.api_version
        )));
    }
    if !tm.kind.is_empty() && tm.kind != expected_kind {
        return Err(ApiError::bad_request(format!(
            "the kind in the data ({}) does not match the expected kind ({expected_kind})",
            tm.kind
        )));
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn review_error(kind: &str, err: &ReviewError) -> ApiError {
    match err {
        ReviewError::BadRequest(msg) => ApiError::bad_request(msg),
        ReviewError::Invalid(errs) => {
            let mut list = ErrorList::new();
            for e in errs {
                let fp = FieldPath::new(&e.field);
                let fe = match e.kind {
                    FieldErrorKind::Invalid => MetaFieldError::invalid(&fp, "", &e.detail),
                    FieldErrorKind::Required => MetaFieldError::required(&fp, &e.detail),
                    FieldErrorKind::Forbidden => MetaFieldError::forbidden(&fp, &e.detail),
                };
                list.push(fe);
            }
            ApiError::invalid("authorization.k8s.io", kind, "", &list)
        }
    }
}

#[cold]
#[inline(never)]
fn token_request_error(err: &rk_authn::AuthError) -> ApiError {
    match err.kind() {
        AuthErrorKind::InvalidArgument | AuthErrorKind::RevokedBoundObject => {
            ApiError::bad_request(err.message())
        }
        _ => ApiError::internal(err.message()),
    }
}

impl<S: KvStore> ApiPipeline<S>
where
    S::Watch: 'static,
{
    /// Serves an RBAC-guarded empty CRD list for `kubectl` v1.36/v1.37
    /// `crdfinder`, which issues an unguarded
    /// `GET /apis/apiextensions.k8s.io/v1/customresourcedefinitions` during
    /// client-side schema validation of POST-only resources and treats `404`
    /// as fatal while accepting `200` (empty list) or `403` (RBAC denial).
    /// `apiextensions.k8s.io/v1` is not advertised in discovery until Phase-2
    /// `rk-crd` lands.
    fn try_empty_crd_list(
        &self,
        info: &RequestInfo<'_>,
        req: &RestRequest<'_>,
    ) -> ApiResult<Option<RestReply>> {
        if !(info.api_group == "apiextensions.k8s.io"
            && info.api_version == "v1"
            && info.resource == "customresourcedefinitions"
            && info.verb == Verb::List
            && info.namespace.is_empty()
            && info.name.is_empty()
            && info.subresource.is_empty())
        {
            return Ok(None);
        }
        check(
            &*self.authz,
            &AuthzAttributes {
                identity: req.identity,
                verb: info.verb.as_str(),
                resource_request: true,
                api_group: "apiextensions.k8s.io",
                resource: "customresourcedefinitions",
                subresource: "",
                namespace: "",
                name: "",
                path: info.path,
            },
        )?;
        let rv = crate::pipeline::rv_string(self.store.current_revision());
        let body = serde_json::json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinitionList",
            "metadata": { "resourceVersion": rv },
            "items": []
        })
        .to_string()
        .into_bytes();
        Ok(Some(RestReply::Response(crate::rest::RestResponse {
            code: 200,
            content_type: "application/json",
            body,
            ..crate::rest::RestResponse::default()
        })))
    }

    /// Dispatches `authentication.k8s.io/v1` and `authorization.k8s.io/v1`
    /// review endpoints. Returns `Ok(None)` when `info` does not target either
    /// group.
    pub(crate) async fn try_auth_review(
        &self,
        info: &RequestInfo<'_>,
        req: &RestRequest<'_>,
    ) -> ApiResult<Option<RestReply>> {
        if let Some(reply) = self.try_empty_crd_list(info, req)? {
            return Ok(Some(reply));
        }
        let (group, namespaced) = match (info.api_group, info.api_version, info.resource) {
            ("authentication.k8s.io", "v1", "selfsubjectreviews" | "tokenreviews") => {
                ("authentication.k8s.io", false)
            }
            (
                "authorization.k8s.io",
                "v1",
                "selfsubjectaccessreviews" | "selfsubjectrulesreviews" | "subjectaccessreviews",
            ) => ("authorization.k8s.io", false),
            ("authorization.k8s.io", "v1", "localsubjectaccessreviews") => {
                ("authorization.k8s.io", true)
            }
            _ => return Ok(None),
        };
        if !info.subresource.is_empty()
            || !info.name.is_empty()
            || (namespaced && info.namespace.is_empty())
            || (!namespaced && !info.namespace.is_empty())
        {
            return Err(ApiError::route_not_found());
        }
        if info.verb != Verb::Create {
            return Err(ApiError::method_not_supported(
                gr(group, info.resource),
                info.verb.as_str(),
            ));
        }
        let ns = if namespaced { info.namespace } else { "" };
        check(
            &*self.authz,
            &AuthzAttributes {
                identity: req.identity,
                verb: info.verb.as_str(),
                resource_request: true,
                api_group: group,
                resource: info.resource,
                subresource: "",
                namespace: ns,
                name: "",
                path: info.path,
            },
        )?;
        let n = negotiate_for_review(req.accept, EndpointKind::Other)?;
        let pretty = n.pretty() || info.query.pretty();
        check_write_options("CreateOptions", info.query.field_manager)?;
        let reply = if group == "authentication.k8s.io" {
            self.handle_authn_review(info, req, n, pretty).await?
        } else {
            self.handle_authz_review(info, req, ns, n, pretty)?
        };
        Ok(Some(reply))
    }

    async fn handle_authn_review(
        &self,
        info: &RequestInfo<'_>,
        req: &RestRequest<'_>,
        n: rk_wire::Negotiated,
        pretty: bool,
    ) -> ApiResult<RestReply> {
        match info.resource {
            "selfsubjectreviews" => {
                let (mut review, warnings) =
                    decode_body_for_review::<SelfSubjectReview>(req, &info.query)?;
                check_review_type_meta(
                    &review.type_meta,
                    "authentication.k8s.io/v1",
                    "SelfSubjectReview",
                )?;
                review.type_meta = TypeMeta::new("authentication.k8s.io/v1", "SelfSubjectReview");
                review.status.user_info = rk_authn::identity_to_user_info(req.identity);
                with_warnings_for_review(
                    message_reply_for_review(n, pretty, 201, &review),
                    warnings,
                )
            }
            "tokenreviews" => {
                let (mut review, warnings) =
                    decode_body_for_review::<TokenReview>(req, &info.query)?;
                check_review_type_meta(
                    &review.type_meta,
                    "authentication.k8s.io/v1",
                    "TokenReview",
                )?;
                let mut out = if let Some(issuer) = &self.token_issuer {
                    let bearer = format!("Bearer {}", review.spec.token);
                    let bound = match peek_bound_claims(Some(&bearer)) {
                        Some(claims) => self.prefetch(&claims).await?,
                        None => BoundObjects::default(),
                    };
                    issuer.handle_token_review(&review, &bound, &SystemClock)
                } else {
                    review.status = TokenReviewStatus {
                        authenticated: false,
                        user: UserInfo::default(),
                        audiences: Vec::new(),
                        error: "token review not configured".to_owned(),
                    };
                    review
                };
                out.type_meta = TypeMeta::new("authentication.k8s.io/v1", "TokenReview");
                with_warnings_for_review(message_reply_for_review(n, pretty, 201, &out), warnings)
            }
            _ => Err(ApiError::route_not_found()),
        }
    }

    fn handle_authz_review(
        &self,
        info: &RequestInfo<'_>,
        req: &RestRequest<'_>,
        ns: &str,
        n: rk_wire::Negotiated,
        pretty: bool,
    ) -> ApiResult<RestReply> {
        match info.resource {
            "selfsubjectaccessreviews" => {
                let (review, warnings) =
                    decode_body_for_review::<SelfSubjectAccessReview>(req, &info.query)?;
                check_review_type_meta(
                    &review.type_meta,
                    "authorization.k8s.io/v1",
                    "SelfSubjectAccessReview",
                )?;
                let mut out =
                    self_subject_access_review(&AuthzBridge(&*self.authz), req.identity, review)
                        .map_err(|e| review_error("SelfSubjectAccessReview", &e))?;
                out.type_meta = TypeMeta::new("authorization.k8s.io/v1", "SelfSubjectAccessReview");
                with_warnings_for_review(message_reply_for_review(n, pretty, 201, &out), warnings)
            }
            "selfsubjectrulesreviews" => {
                let (review, warnings) =
                    decode_body_for_review::<SelfSubjectRulesReview>(req, &info.query)?;
                check_review_type_meta(
                    &review.type_meta,
                    "authorization.k8s.io/v1",
                    "SelfSubjectRulesReview",
                )?;
                let mut out =
                    self_subject_rules_review(&AuthzBridge(&*self.authz), req.identity, review)
                        .map_err(|e| review_error("SelfSubjectRulesReview", &e))?;
                out.type_meta = TypeMeta::new("authorization.k8s.io/v1", "SelfSubjectRulesReview");
                with_warnings_for_review(message_reply_for_review(n, pretty, 201, &out), warnings)
            }
            "subjectaccessreviews" => {
                let (review, warnings) =
                    decode_body_for_review::<SubjectAccessReview>(req, &info.query)?;
                check_review_type_meta(
                    &review.type_meta,
                    "authorization.k8s.io/v1",
                    "SubjectAccessReview",
                )?;
                let mut out = subject_access_review(&AuthzBridge(&*self.authz), review)
                    .map_err(|e| review_error("SubjectAccessReview", &e))?;
                out.type_meta = TypeMeta::new("authorization.k8s.io/v1", "SubjectAccessReview");
                with_warnings_for_review(message_reply_for_review(n, pretty, 201, &out), warnings)
            }
            "localsubjectaccessreviews" => {
                let (review, warnings) =
                    decode_body_for_review::<LocalSubjectAccessReview>(req, &info.query)?;
                check_review_type_meta(
                    &review.type_meta,
                    "authorization.k8s.io/v1",
                    "LocalSubjectAccessReview",
                )?;
                let mut out = local_subject_access_review(&AuthzBridge(&*self.authz), ns, review)
                    .map_err(|e| review_error("LocalSubjectAccessReview", &e))?;
                out.type_meta =
                    TypeMeta::new("authorization.k8s.io/v1", "LocalSubjectAccessReview");
                with_warnings_for_review(message_reply_for_review(n, pretty, 201, &out), warnings)
            }
            _ => Err(ApiError::route_not_found()),
        }
    }

    /// `POST /api/v1/namespaces/{ns}/serviceaccounts/{name}/token`.
    pub(crate) async fn create_sa_token_request(
        &self,
        ns: &str,
        name: &str,
        tr: &TokenRequest,
    ) -> ApiResult<TokenRequest> {
        let Some(issuer) = &self.token_issuer else {
            return Err(ApiError::route_not_found());
        };
        check_review_type_meta(&tr.type_meta, "authentication.k8s.io/v1", "TokenRequest")?;
        // Upstream returns exact 404 NotFound (`serviceaccounts "<name>" not found`)
        // when the target ServiceAccount does not exist.
        let (_, sa) = self.fetch_obj::<ServiceAccount>(ns, name).await?;
        let mut bound = BoundObjects::default();
        bound.insert(
            BoundObjectKind::ServiceAccount,
            ns,
            name,
            bound_record(&sa.metadata),
        );
        if let Some(ref b) = tr.spec.bound_object_ref {
            match b.kind.as_str() {
                "Pod" if !b.name.is_empty() => {
                    if let Some(pod) = self.lookup::<Pod>(ns, &b.name).await? {
                        let mut r = bound_record(&pod.metadata)
                            .with_service_account_name(pod.spec.service_account_name.clone());
                        if !pod.spec.node_name.is_empty() {
                            let node_uid = self
                                .lookup::<Node>("", &pod.spec.node_name)
                                .await?
                                .map(|n| n.metadata.uid);
                            r = r.with_node(pod.spec.node_name.clone(), node_uid);
                        }
                        bound.insert(BoundObjectKind::Pod, ns, &b.name, r);
                    }
                }
                "Secret" if !b.name.is_empty() => {
                    if let Some(secret) = self.lookup::<Secret>(ns, &b.name).await? {
                        bound.insert(
                            BoundObjectKind::Secret,
                            ns,
                            &b.name,
                            bound_record(&secret.metadata),
                        );
                    }
                }
                "Node" if !b.name.is_empty() => {
                    if let Some(node) = self.lookup::<Node>("", &b.name).await? {
                        bound.insert(
                            BoundObjectKind::Node,
                            "",
                            &b.name,
                            bound_record(&node.metadata),
                        );
                    }
                }
                _ => {}
            }
        }
        let mut resp = issuer
            .handle_token_request(tr, ns, name, &bound, &SystemClock)
            .map_err(|e| token_request_error(&e))?;
        resp.type_meta = TypeMeta::new("authentication.k8s.io/v1", "TokenRequest");
        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rk_api_core::{Namespace, ServiceAccount};
    use rk_api_meta::ObjectMeta;
    use rk_api_rbac::{PolicyRule, Role, RoleBinding, RoleRef, Subject};
    use rk_authn::{ServiceAccountTokenAuthenticator, SigningKey, SigningKeyRing};
    use rk_authz::{
        Attributes, Authorizer as _, AuthorizerChain, AuthorizerResult, AuthzRequest,
        Decision as RbacDecision, RbacAuthorizer, RbacObjectCache, ResourceAttrs, RuleResolution,
        SnapshotStore, Subject as AuthzSubject, Target, UserInfo as EvalUserInfo, bootstrap,
    };
    use rk_client_api::Identity;
    use rk_mvcc_cacher::MvccCacher;
    use rk_wire::Method;

    use crate::auth::{Authorizer, AuthzAttributes, Decision};
    use crate::pipeline::{ApiPipeline, WriteOpts};
    use crate::rest::RestRequest;

    struct TestRbac(AuthorizerChain);

    impl TestRbac {
        fn full<'a>(attrs: &'a AuthzAttributes<'a>) -> Attributes<'a> {
            let user = EvalUserInfo::new(&attrs.identity.username, &attrs.identity.groups);
            let target = if attrs.resource_request {
                Target::Resource(ResourceAttrs {
                    group: attrs.api_group,
                    resource: attrs.resource,
                    subresource: attrs.subresource,
                    name: attrs.name,
                })
            } else {
                Target::NonResource { path: attrs.path }
            };
            let mut full = Attributes::new(AuthzRequest {
                user,
                verb: attrs.verb,
                namespace: attrs.namespace,
                target,
            });
            full.uid = &attrs.identity.uid;
            full.extra = rk_authz::sar::Extra::Identity(&attrs.identity.extra);
            full
        }
    }

    impl Authorizer for TestRbac {
        fn authorize(&self, attrs: &AuthzAttributes<'_>) -> Decision {
            let full = Self::full(attrs);
            match self.0.decide(&full) {
                RbacDecision::Allow => Decision::Allow,
                RbacDecision::Deny | RbacDecision::NoOpinion => {
                    Decision::Deny(self.0.explain(&full).reason)
                }
            }
        }

        fn explain_authz(&self, attrs: &AuthzAttributes<'_>) -> AuthorizerResult {
            self.0.explain(&Self::full(attrs))
        }

        fn rules_for(&self, identity: &Identity, namespace: &str) -> RuleResolution {
            self.0
                .rules_for(&AuthzSubject::from_identity(identity), namespace)
        }
    }

    fn post_json<'a>(target: &'a str, body: &'a [u8], identity: &'a Identity) -> RestRequest<'a> {
        RestRequest {
            method: Method::Post,
            target,
            accept: "application/json",
            content_type: "application/json",
            body,
            identity,
            user_agent: "test",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        }
    }

    async fn build_pipeline() -> ApiPipeline<MvccCacher> {
        let store = Arc::new(SnapshotStore::new(
            RbacObjectCache::with_bootstrap_policy().compile(),
        ));
        let rbac = Arc::new(RbacAuthorizer::new(Arc::clone(&store)));
        let chain =
            AuthorizerChain::with_privileged_group(vec![("rbac".to_owned(), rbac)]).expect("chain");
        let key = SigningKey::generate().expect("key");
        let issuer = Arc::new(
            ServiceAccountTokenAuthenticator::new(
                "https://kubernetes.default.svc.cluster.local",
                Arc::new(SigningKeyRing::new(key)),
            )
            .expect("issuer"),
        );
        let pipe = ApiPipeline::new(MvccCacher::new())
            .with_authorizer(TestRbac(chain))
            .with_rbac_snapshot_store(store)
            .with_token_issuer(issuer);

        let admin = Identity::new("admin").with_group("system:masters");
        let opts = WriteOpts::new(&admin, false);
        pipe.create::<Namespace>(
            "",
            Namespace {
                metadata: ObjectMeta {
                    name: "demo".to_owned(),
                    ..ObjectMeta::default()
                },
                ..Namespace::default()
            },
            &opts,
        )
        .await
        .expect("ns");
        for cr in bootstrap::cluster_roles() {
            drop(pipe.create("", cr, &opts).await);
        }
        for crb in bootstrap::cluster_role_bindings() {
            drop(pipe.create("", crb, &opts).await);
        }
        pipe
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn auth_reviews_token_request_and_live_rbac_sync() {
        let pipe = build_pipeline().await;
        let admin = Identity::new("admin")
            .with_group("system:masters")
            .with_group("system:authenticated");
        let opts = WriteOpts::new(&admin, false);

        // Discovery advertises authentication.k8s.io/v1, authorization.k8s.io/v1, and serviceaccounts/token.
        let snap = pipe.catalog().snapshot();
        assert!(
            snap.resource("authentication.k8s.io", "v1", "selfsubjectreviews")
                .is_some()
        );
        assert!(
            snap.resource("authorization.k8s.io", "v1", "selfsubjectrulesreviews")
                .is_some()
        );
        assert!(
            snap.resource("", "v1", "serviceaccounts")
                .expect("sa")
                .subresources
                .iter()
                .any(|s| s.name == "token")
        );

        // Create SA `reader` + Role + RoleBinding (live RBAC snapshot refreshes automatically).
        let sa = pipe
            .create::<ServiceAccount>(
                "demo",
                ServiceAccount {
                    metadata: ObjectMeta {
                        name: "reader".to_owned(),
                        namespace: "demo".to_owned(),
                        ..ObjectMeta::default()
                    },
                    ..ServiceAccount::default()
                },
                &opts,
            )
            .await
            .expect("sa");
        pipe.create::<Role>(
            "demo",
            Role {
                metadata: ObjectMeta {
                    name: "cm-reader".to_owned(),
                    namespace: "demo".to_owned(),
                    ..ObjectMeta::default()
                },
                rules: Some(vec![PolicyRule {
                    verbs: Some(vec!["get".to_owned(), "list".to_owned()]),
                    api_groups: vec![String::new()],
                    resources: vec!["configmaps".to_owned()],
                    ..PolicyRule::default()
                }]),
                ..Role::default()
            },
            &opts,
        )
        .await
        .expect("role");
        pipe.create::<RoleBinding>(
            "demo",
            RoleBinding {
                metadata: ObjectMeta {
                    name: "reader-cm".to_owned(),
                    namespace: "demo".to_owned(),
                    ..ObjectMeta::default()
                },
                subjects: vec![Subject {
                    kind: "ServiceAccount".to_owned(),
                    name: "reader".to_owned(),
                    namespace: "demo".to_owned(),
                    api_group: String::new(),
                }],
                role_ref: RoleRef {
                    api_group: "rbac.authorization.k8s.io".to_owned(),
                    kind: "Role".to_owned(),
                    name: "cm-reader".to_owned(),
                },
                ..RoleBinding::default()
            },
            &opts,
        )
        .await
        .expect("rb");

        let sa_id = Identity::new("system:serviceaccount:demo:reader")
            .with_uid(sa.metadata.uid.clone())
            .with_group("system:serviceaccounts")
            .with_group("system:serviceaccounts:demo")
            .with_group("system:authenticated");

        // 1. SelfSubjectReview returns caller identity.
        let ssr_body = br#"{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}"#;
        let r = pipe
            .handle(&post_json(
                "/apis/authentication.k8s.io/v1/selfsubjectreviews",
                ssr_body,
                &sa_id,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r.code, 201);
        let v: serde_json::Value = serde_json::from_slice(&r.body).expect("json");
        assert_eq!(
            v["status"]["userInfo"]["username"],
            "system:serviceaccount:demo:reader"
        );
        assert_eq!(v["status"]["userInfo"]["uid"], sa.metadata.uid);

        // 2. SelfSubjectAccessReview reflects the live RoleBinding immediately.
        let ssar_allow = br#"{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview","spec":{"resourceAttributes":{"namespace":"demo","verb":"list","resource":"configmaps"}}}"#;
        let r = pipe
            .handle(&post_json(
                "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
                ssar_allow,
                &sa_id,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r.code, 201);
        let v: serde_json::Value = serde_json::from_slice(&r.body).expect("json");
        assert_eq!(v["status"]["allowed"], true);

        let ssar_deny = br#"{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview","spec":{"resourceAttributes":{"namespace":"demo","verb":"delete","resource":"configmaps"}}}"#;
        let r = pipe
            .handle(&post_json(
                "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
                ssar_deny,
                &sa_id,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r.code, 201);
        let v: serde_json::Value = serde_json::from_slice(&r.body).expect("json");
        assert_eq!(v["status"]["allowed"], false);

        // 3. SelfSubjectRulesReview lists the Role's configmaps rule.
        let ssrr = br#"{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectRulesReview","spec":{"namespace":"demo"}}"#;
        let r = pipe
            .handle(&post_json(
                "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
                ssrr,
                &sa_id,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r.code, 201);
        let v: serde_json::Value = serde_json::from_slice(&r.body).expect("json");
        assert_eq!(v["status"]["incomplete"], false);
        let rules = v["status"]["resourceRules"].as_array().expect("rules");
        assert!(rules.iter().any(|rule| {
            rule["resources"]
                .as_array()
                .is_some_and(|rs| rs.iter().any(|x| x == "configmaps"))
        }));

        // 4. TokenRequest mints a JWT and TokenReview verifies it; missing SA returns 404.
        let tr_body = br#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600}}"#;
        let r = pipe
            .handle(&post_json(
                "/api/v1/namespaces/demo/serviceaccounts/reader/token",
                tr_body,
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r.code, 201);
        let v: serde_json::Value = serde_json::from_slice(&r.body).expect("json");
        let token = v["status"]["token"].as_str().expect("jwt");
        assert!(token.starts_with("eyJ"));

        let rev_body = serde_json::json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": { "token": token }
        })
        .to_string();
        let r = pipe
            .handle(&post_json(
                "/apis/authentication.k8s.io/v1/tokenreviews",
                rev_body.as_bytes(),
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r.code, 201);
        let v: serde_json::Value = serde_json::from_slice(&r.body).expect("json");
        assert_eq!(v["status"]["authenticated"], true);
        assert_eq!(
            v["status"]["user"]["username"],
            "system:serviceaccount:demo:reader"
        );

        let r_miss = pipe
            .handle(&post_json(
                "/api/v1/namespaces/demo/serviceaccounts/missing/token",
                tr_body,
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_miss.code, 404);
        let miss_v: serde_json::Value = serde_json::from_slice(&r_miss.body).expect("json");
        assert_eq!(miss_v["message"], r#"serviceaccounts "missing" not found"#);

        // 5. Empty CRD list shim for kubectl v1.36/v1.37 crdfinder is RBAC-guarded
        //    and keeps non-LIST methods returning 404.
        fn list_crds(identity: &Identity) -> RestRequest<'_> {
            RestRequest {
                method: Method::Get,
                target: "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
                accept: "application/json",
                content_type: "",
                body: &[],
                identity,
                user_agent: "test",
                raw_items: false,
                if_none_match: "",
                accept_encoding: "",
            }
        }
        let r_crd_admin = pipe
            .handle(&list_crds(&admin))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_crd_admin.code, 200);
        let v: serde_json::Value = serde_json::from_slice(&r_crd_admin.body).expect("json");
        assert_eq!(v["kind"], "CustomResourceDefinitionList");
        assert_eq!(v["items"], serde_json::json!([]));

        let r_crd_sa = pipe
            .handle(&list_crds(&sa_id))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_crd_sa.code, 403);

        let r_crd_post = pipe
            .handle(&post_json(
                "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
                b"{}",
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_crd_post.code, 404);
    }
}
