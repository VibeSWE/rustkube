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
use crate::pipeline::{ApiPipeline, WriteOpts};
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
fn token_request_error(name: &str, err: &rk_authn::AuthError) -> ApiError {
    match err.kind() {
        AuthErrorKind::InvalidArgument => ApiError::bad_request(err.message()),
        AuthErrorKind::RevokedBoundObject => ApiError::not_found(gr("", "serviceaccounts"), name),
        _ => ApiError::internal(err.message()),
    }
}

#[cold]
#[inline(never)]
fn empty_token_review_error() -> ApiError {
    let mut errs = ErrorList::new();
    errs.push(MetaFieldError::required(
        &FieldPath::new("spec.token"),
        "token must not be empty",
    ));
    ApiError::invalid("authentication.k8s.io", "TokenReview", "", &errs)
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
    ///
    /// Called only as an unresolved-resource fallback AND gated off whenever a
    /// real `apiextensions.k8s.io/v1/customresourcedefinitions` resource is
    /// registered in the catalog (so Phase-2 `rk-crd` storage is never
    /// shadowed).
    pub(crate) fn try_empty_crd_list(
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
        if self
            .catalog
            .snapshot()
            .resource("apiextensions.k8s.io", "v1", "customresourcedefinitions")
            .is_some()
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
    /// review endpoints when those APIs are enabled in the served catalog.
    /// Returns `Ok(None)` when `info` does not target an enabled review
    /// endpoint.
    pub(crate) async fn try_auth_review(
        &self,
        info: &RequestInfo<'_>,
        req: &RestRequest<'_>,
    ) -> ApiResult<Option<RestReply>> {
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
        if self
            .catalog
            .snapshot()
            .resource(group, info.api_version, info.resource)
            .is_none()
        {
            return Ok(None);
        }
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
            self.handle_authz_review(info, req, ns, n, pretty).await?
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
        let w = WriteOpts::new(req.identity, info.query.dry_run());
        match info.resource {
            "selfsubjectreviews" => {
                let (mut review, warnings) =
                    decode_body_for_review::<SelfSubjectReview>(req, &info.query)?;
                check_review_type_meta(
                    &review.type_meta,
                    "authentication.k8s.io/v1",
                    "SelfSubjectReview",
                )?;
                let tm = TypeMeta::new("authentication.k8s.io/v1", "SelfSubjectReview");
                self.admit_review_create(
                    "authentication.k8s.io",
                    "selfsubjectreviews",
                    "",
                    tm.clone(),
                    &mut review.metadata,
                    &w,
                )
                .await?;
                review.type_meta = tm;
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
                let tm = TypeMeta::new("authentication.k8s.io/v1", "TokenReview");
                self.admit_review_create(
                    "authentication.k8s.io",
                    "tokenreviews",
                    "",
                    tm.clone(),
                    &mut review.metadata,
                    &w,
                )
                .await?;
                if review.spec.token.is_empty() {
                    return Err(empty_token_review_error());
                }
                let mut out = if let Some(chain) = self.token_authenticator() {
                    let bearer = format!("Bearer {}", review.spec.token);
                    let bound = match peek_bound_claims(Some(&bearer)) {
                        Some(claims) => self.prefetch(&claims).await?,
                        None => BoundObjects::default(),
                    };
                    chain.handle_token_review(&review, &bound, &SystemClock)
                } else if let Some(issuer) = &self.token_issuer {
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
                        error: "token authentication failed".to_owned(),
                    };
                    review
                };
                out.type_meta = tm;
                with_warnings_for_review(message_reply_for_review(n, pretty, 201, &out), warnings)
            }
            _ => Err(ApiError::route_not_found()),
        }
    }

    async fn handle_authz_review(
        &self,
        info: &RequestInfo<'_>,
        req: &RestRequest<'_>,
        ns: &str,
        n: rk_wire::Negotiated,
        pretty: bool,
    ) -> ApiResult<RestReply> {
        let w = WriteOpts::new(req.identity, info.query.dry_run());
        match info.resource {
            "selfsubjectaccessreviews" => {
                let (mut review, warnings) =
                    decode_body_for_review::<SelfSubjectAccessReview>(req, &info.query)?;
                check_review_type_meta(
                    &review.type_meta,
                    "authorization.k8s.io/v1",
                    "SelfSubjectAccessReview",
                )?;
                let tm = TypeMeta::new("authorization.k8s.io/v1", "SelfSubjectAccessReview");
                self.admit_review_create(
                    "authorization.k8s.io",
                    "selfsubjectaccessreviews",
                    "",
                    tm.clone(),
                    &mut review.metadata,
                    &w,
                )
                .await?;
                let mut out =
                    self_subject_access_review(&AuthzBridge(&*self.authz), req.identity, review)
                        .map_err(|e| review_error("SelfSubjectAccessReview", &e))?;
                out.type_meta = tm;
                with_warnings_for_review(message_reply_for_review(n, pretty, 201, &out), warnings)
            }
            "selfsubjectrulesreviews" => {
                let (mut review, warnings) =
                    decode_body_for_review::<SelfSubjectRulesReview>(req, &info.query)?;
                check_review_type_meta(
                    &review.type_meta,
                    "authorization.k8s.io/v1",
                    "SelfSubjectRulesReview",
                )?;
                let tm = TypeMeta::new("authorization.k8s.io/v1", "SelfSubjectRulesReview");
                self.admit_review_create(
                    "authorization.k8s.io",
                    "selfsubjectrulesreviews",
                    "",
                    tm.clone(),
                    &mut review.metadata,
                    &w,
                )
                .await?;
                let mut out =
                    self_subject_rules_review(&AuthzBridge(&*self.authz), req.identity, review)
                        .map_err(|e| review_error("SelfSubjectRulesReview", &e))?;
                out.type_meta = tm;
                with_warnings_for_review(message_reply_for_review(n, pretty, 201, &out), warnings)
            }
            "subjectaccessreviews" => {
                let (mut review, warnings) =
                    decode_body_for_review::<SubjectAccessReview>(req, &info.query)?;
                check_review_type_meta(
                    &review.type_meta,
                    "authorization.k8s.io/v1",
                    "SubjectAccessReview",
                )?;
                let tm = TypeMeta::new("authorization.k8s.io/v1", "SubjectAccessReview");
                self.admit_review_create(
                    "authorization.k8s.io",
                    "subjectaccessreviews",
                    "",
                    tm.clone(),
                    &mut review.metadata,
                    &w,
                )
                .await?;
                let mut out = subject_access_review(&AuthzBridge(&*self.authz), review)
                    .map_err(|e| review_error("SubjectAccessReview", &e))?;
                out.type_meta = tm;
                with_warnings_for_review(message_reply_for_review(n, pretty, 201, &out), warnings)
            }
            "localsubjectaccessreviews" => {
                let (mut review, warnings) =
                    decode_body_for_review::<LocalSubjectAccessReview>(req, &info.query)?;
                check_review_type_meta(
                    &review.type_meta,
                    "authorization.k8s.io/v1",
                    "LocalSubjectAccessReview",
                )?;
                let tm = TypeMeta::new("authorization.k8s.io/v1", "LocalSubjectAccessReview");
                self.admit_review_create(
                    "authorization.k8s.io",
                    "localsubjectaccessreviews",
                    ns,
                    tm.clone(),
                    &mut review.metadata,
                    &w,
                )
                .await?;
                let mut out = local_subject_access_review(&AuthzBridge(&*self.authz), ns, review)
                    .map_err(|e| review_error("LocalSubjectAccessReview", &e))?;
                out.type_meta = tm;
                with_warnings_for_review(message_reply_for_review(n, pretty, 201, &out), warnings)
            }
            _ => Err(ApiError::route_not_found()),
        }
    }

    /// Resolves `bound_object_ref` against live storage, returning typed `404`
    /// (missing object) and `409` (UID mismatch) errors.
    async fn resolve_bound_object_into(
        &self,
        ns: &str,
        b: &rk_api_authentication::BoundObjectReference,
        bound: &mut BoundObjects,
    ) -> ApiResult<()> {
        if !b.api_version.is_empty() && b.api_version != "v1" {
            return Err(ApiError::bad_request(format!(
                "unsupported boundObjectRef apiVersion {:?}",
                b.api_version
            )));
        }
        if b.name.is_empty() || b.name.chars().any(char::is_control) {
            return Err(ApiError::bad_request(
                "boundObjectRef.name must be non-empty",
            ));
        }
        match b.kind.as_str() {
            "Pod" => {
                let pod = self
                    .lookup::<Pod>(ns, &b.name)
                    .await?
                    .ok_or_else(|| ApiError::not_found(gr("", "pods"), &b.name))?;
                if !b.uid.is_empty() && b.uid != pod.metadata.uid {
                    return Err(ApiError::conflict(
                        gr("", "pods"),
                        &b.name,
                        &format!(
                            "bound Pod {ns}/{} UID {:?} does not match stored UID {:?}",
                            b.name, b.uid, pod.metadata.uid
                        ),
                    ));
                }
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
            "Secret" => {
                let secret = self
                    .lookup::<Secret>(ns, &b.name)
                    .await?
                    .ok_or_else(|| ApiError::not_found(gr("", "secrets"), &b.name))?;
                if !b.uid.is_empty() && b.uid != secret.metadata.uid {
                    return Err(ApiError::conflict(
                        gr("", "secrets"),
                        &b.name,
                        &format!(
                            "bound Secret {ns}/{} UID {:?} does not match stored UID {:?}",
                            b.name, b.uid, secret.metadata.uid
                        ),
                    ));
                }
                bound.insert(
                    BoundObjectKind::Secret,
                    ns,
                    &b.name,
                    bound_record(&secret.metadata),
                );
            }
            "Node" => {
                let node = self
                    .lookup::<Node>("", &b.name)
                    .await?
                    .ok_or_else(|| ApiError::not_found(gr("", "nodes"), &b.name))?;
                if !b.uid.is_empty() && b.uid != node.metadata.uid {
                    return Err(ApiError::conflict(
                        gr("", "nodes"),
                        &b.name,
                        &format!(
                            "bound Node {} UID {:?} does not match stored UID {:?}",
                            b.name, b.uid, node.metadata.uid
                        ),
                    ));
                }
                bound.insert(
                    BoundObjectKind::Node,
                    "",
                    &b.name,
                    bound_record(&node.metadata),
                );
            }
            other => {
                return Err(ApiError::bad_request(format!(
                    "unsupported boundObjectRef kind {other:?}: expected Pod, Secret, or Node"
                )));
            }
        }
        Ok(())
    }

    /// `POST /api/v1/namespaces/{ns}/serviceaccounts/{name}/token`.
    pub(crate) async fn create_sa_token_request(
        &self,
        ns: &str,
        name: &str,
        tr: TokenRequest,
        w: &WriteOpts<'_>,
    ) -> ApiResult<(TokenRequest, Vec<String>)> {
        let Some(issuer) = &self.token_issuer else {
            return Err(ApiError::route_not_found());
        };
        check_review_type_meta(&tr.type_meta, "authentication.k8s.io/v1", "TokenRequest")?;
        let mut tr = self.admit_sa_token_request(ns, name, tr, w).await?;
        // Upstream returns exact 404 NotFound (`serviceaccounts "<name>" not found`)
        // when the target ServiceAccount does not exist.
        let (_, sa) = self.fetch_obj::<ServiceAccount>(ns, name).await?;
        if !tr.metadata.uid.is_empty() && tr.metadata.uid != sa.metadata.uid {
            return Err(ApiError::conflict(
                gr("", "serviceaccounts"),
                name,
                &format!(
                    "TokenRequest metadata.uid {:?} does not match live ServiceAccount UID {:?}",
                    tr.metadata.uid, sa.metadata.uid
                ),
            ));
        }
        let mut bound = BoundObjects::default();
        bound.insert(
            BoundObjectKind::ServiceAccount,
            ns,
            name,
            bound_record(&sa.metadata),
        );
        if let Some(ref b) = tr.spec.bound_object_ref {
            self.resolve_bound_object_into(ns, b, &mut bound).await?;
        }
        let mut warnings = Vec::new();
        if let Some(exp) = tr.spec.expiration_seconds {
            if exp > rk_authn::MAX_TOKEN_EXPIRATION_SECS {
                tr.spec.expiration_seconds = Some(rk_authn::MAX_TOKEN_EXPIRATION_SECS);
                warnings.push(format!(
                    "requested duration of {exp}s for service account {ns}/{name} is greater than the maximum allowed of {}s; clamped to {}s",
                    rk_authn::MAX_TOKEN_EXPIRATION_SECS,
                    rk_authn::MAX_TOKEN_EXPIRATION_SECS,
                ));
            }
        }
        let mut resp = issuer
            .handle_token_request(&tr, ns, name, &bound, &SystemClock)
            .map_err(|e| token_request_error(name, &e))?;
        resp.type_meta = TypeMeta::new("authentication.k8s.io/v1", "TokenRequest");
        Ok((resp, warnings))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rk_api_core::{Namespace, Secret, ServiceAccount};
    use rk_api_meta::{DeleteOptions, ObjectMeta};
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
        Box::pin(pipe.create::<Namespace>(
            "",
            Namespace {
                metadata: ObjectMeta {
                    name: "demo".to_owned(),
                    ..ObjectMeta::default()
                },
                ..Namespace::default()
            },
            &opts,
        ))
        .await
        .expect("ns");
        for cr in bootstrap::cluster_roles() {
            drop(Box::pin(pipe.create("", cr, &opts)).await);
        }
        for crb in bootstrap::cluster_role_bindings() {
            drop(Box::pin(pipe.create("", crb, &opts)).await);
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
        let sa = Box::pin(pipe.create::<ServiceAccount>(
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
        ))
        .await
        .expect("sa");
        Box::pin(pipe.create::<Role>(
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
        ))
        .await
        .expect("role");
        Box::pin(pipe.create::<RoleBinding>(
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
        ))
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

    fn get_json<'a>(target: &'a str, identity: &'a Identity) -> RestRequest<'a> {
        RestRequest {
            method: Method::Get,
            target,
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

    async fn grant_cm_reader<S: rk_store_api::KvStore>(
        pipe: &ApiPipeline<S>,
        admin: &Identity,
    ) -> Identity {
        let opts = WriteOpts::new(admin, false);
        let sa = Box::pin(pipe.create::<ServiceAccount>(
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
        ))
        .await
        .expect("sa");
        Box::pin(pipe.create::<Role>(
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
        ))
        .await
        .expect("role");
        Box::pin(pipe.create::<RoleBinding>(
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
        ))
        .await
        .expect("rb");
        Identity::new("system:serviceaccount:demo:reader")
            .with_uid(sa.metadata.uid)
            .with_group("system:serviceaccounts")
            .with_group("system:serviceaccounts:demo")
            .with_group("system:authenticated")
    }

    // P1-1 regression: publishing an older RBAC snapshot revision after a newer
    // revocation is rejected/ignored and never restores revoked permissions.
    #[tokio::test]
    async fn rbac_snapshot_publication_is_monotonic_by_revision() {
        let pipe = build_pipeline().await;
        let admin = Identity::new("admin")
            .with_group("system:masters")
            .with_group("system:authenticated");
        let sa_id = grant_cm_reader(&pipe, &admin).await;

        // Capture pre-revocation snapshot & revision.
        let (stale_snap, stale_rev) = pipe.rbac_snapshot_with_rev().await.expect("snap");
        let r_before = pipe
            .handle(&get_json("/api/v1/namespaces/demo/configmaps", &sa_id))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_before.code, 200);

        // Revoke by deleting RoleBinding -> newer revision published.
        let opts = WriteOpts::new(&admin, false);
        pipe.delete::<RoleBinding>("demo", "reader-cm", &DeleteOptions::default(), &opts)
            .await
            .expect("delete rb");
        let r_after = pipe
            .handle(&get_json("/api/v1/namespaces/demo/configmaps", &sa_id))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_after.code, 403);

        // Attempting to publish the older pre-revocation snapshot must be rejected.
        assert!(
            !pipe.publish_rbac_snapshot(stale_snap, stale_rev),
            "stale snapshot at older revision must be rejected"
        );
        let r_still_revoked = pipe
            .handle(&get_json("/api/v1/namespaces/demo/configmaps", &sa_id))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(
            r_still_revoked.code, 403,
            "older RBAC snapshot must never restore revoked permissions"
        );
    }

    struct FaultyListStore {
        inner: MvccCacher,
        fail_lists: Arc<core::sync::atomic::AtomicBool>,
    }

    impl rk_store_api::KvStore for FaultyListStore {
        type Watch = <MvccCacher as rk_store_api::KvStore>::Watch;

        fn current_revision(&self) -> rk_store_api::Revision {
            self.inner.current_revision()
        }

        fn compacted_revision(&self) -> rk_store_api::Revision {
            self.inner.compacted_revision()
        }

        async fn read_index(&self) -> Result<rk_store_api::Revision, rk_store_api::StoreError> {
            self.inner.read_index().await
        }

        async fn get(
            &self,
            key: &[u8],
            at: Option<rk_store_api::Revision>,
        ) -> Result<(Option<rk_store_api::KvEntry>, rk_store_api::Revision), rk_store_api::StoreError>
        {
            self.inner.get(key, at).await
        }

        async fn list_page(
            &self,
            prefix: &[u8],
            start_after: Option<&[u8]>,
            limit: usize,
            at: Option<rk_store_api::Revision>,
        ) -> Result<rk_store_api::ListPage, rk_store_api::StoreError> {
            if self.fail_lists.load(core::sync::atomic::Ordering::Acquire) {
                return Err(rk_store_api::StoreError::Transient(
                    "injected transient RBAC list failure",
                ));
            }
            self.inner.list_page(prefix, start_after, limit, at).await
        }

        async fn txn(
            &self,
            req: rk_store_api::TxnRequest,
        ) -> Result<rk_store_api::TxnOutcome, rk_store_api::StoreError> {
            self.inner.txn(req).await
        }

        async fn batch_txn(
            &self,
            req: rk_store_api::BatchTxnRequest,
        ) -> Result<rk_store_api::BatchTxnResponse, rk_store_api::StoreError> {
            self.inner.batch_txn(req).await
        }

        async fn compact(
            &self,
            rev: rk_store_api::Revision,
        ) -> Result<rk_store_api::Revision, rk_store_api::StoreError> {
            self.inner.compact(rev).await
        }

        fn subscribe(
            &self,
            prefix: &[u8],
            from_rev: rk_store_api::Revision,
        ) -> Result<Self::Watch, rk_store_api::StoreError> {
            self.inner.subscribe(prefix, from_rev)
        }

        fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, rk_store_api::StoreError> {
            self.inner.watch_list(prefix)
        }
    }

    // P1-2 regression: a failed post-delete RBAC refresh marks the store dirty,
    // fails closed (503) while refresh fails, and automatically retries and
    // enforces the revocation on the next request without another RBAC write.
    #[tokio::test]
    async fn rbac_refresh_failure_fails_closed_and_retries_automatically() {
        let fail_lists = Arc::new(core::sync::atomic::AtomicBool::new(false));
        let faulty = FaultyListStore {
            inner: MvccCacher::new(),
            fail_lists: Arc::clone(&fail_lists),
        };
        let store = Arc::new(SnapshotStore::new(
            RbacObjectCache::with_bootstrap_policy().compile(),
        ));
        let rbac = Arc::new(RbacAuthorizer::new(Arc::clone(&store)));
        let chain =
            AuthorizerChain::with_privileged_group(vec![("rbac".to_owned(), rbac)]).expect("chain");
        let pipe = ApiPipeline::new(faulty)
            .with_authorizer(TestRbac(chain))
            .with_rbac_snapshot_store(store)
            .with_auth_apis();
        let admin = Identity::new("admin")
            .with_group("system:masters")
            .with_group("system:authenticated");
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
        let sa_id = grant_cm_reader(&pipe, &admin).await;

        let r_ok = pipe
            .handle(&get_json("/api/v1/namespaces/demo/configmaps", &sa_id))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_ok.code, 200);

        // Inject transient store failure right before revoking the RoleBinding.
        fail_lists.store(true, core::sync::atomic::Ordering::Release);
        let del_res = pipe
            .delete::<RoleBinding>("demo", "reader-cm", &DeleteOptions::default(), &opts)
            .await;
        assert!(del_res.is_err(), "post-commit refresh error must propagate");
        assert!(pipe.rbac_is_dirty(), "RBAC snapshot must be marked dirty");

        // While list fails, subsequent request must fail closed (503), NEVER 200!
        let r_closed = pipe
            .handle(&get_json("/api/v1/namespaces/demo/configmaps", &sa_id))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(
            r_closed.code, 503,
            "dirty RBAC store with failing refresh must fail closed with 503"
        );

        // Store recovers (NO additional RBAC write needed): next request
        // retries refresh and immediately enforces revocation with 403!
        fail_lists.store(false, core::sync::atomic::Ordering::Release);
        let r_revoked = pipe
            .handle(&get_json("/api/v1/namespaces/demo/configmaps", &sa_id))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(
            r_revoked.code, 403,
            "recovered RBAC refresh must enforce committed revocation without another write"
        );
        assert!(
            !pipe.rbac_is_dirty(),
            "RBAC dirty flag must clear once refreshed"
        );
    }

    type RecordedAdmission = (String, String, String, String, bool);

    struct RecordingDenyAdmission {
        deny: Arc<core::sync::atomic::AtomicBool>,
        seen: Arc<std::sync::Mutex<Vec<RecordedAdmission>>>,
    }

    impl crate::admission::AdmissionPlugin for RecordingDenyAdmission {
        fn validate(
            &self,
            attrs: &rk_admission::AdmissionAttributes,
            _obj: &rk_admission::AdmissionObject,
            _old: Option<&rk_admission::AdmissionObject>,
        ) -> Result<(), rk_admission::AdmissionError> {
            self.seen.lock().expect("lock").push((
                attrs.gvr.group.clone(),
                attrs.gvr.resource.clone(),
                attrs.subresource_str().to_owned(),
                attrs.identity.username.clone(),
                attrs.dry_run,
            ));
            if self.deny.load(core::sync::atomic::Ordering::Acquire) {
                return Err(rk_admission::AdmissionError::forbidden(
                    "TestDeny",
                    rk_api_meta::GroupResource::new(&attrs.gvr.group, &attrs.gvr.resource),
                    &attrs.name,
                    "blocked by test admission plugin",
                ));
            }
            Ok(())
        }
    }

    // P1-3 regression: TokenRequest and all 6 virtual auth/authz review POSTs
    // pass through configured AdmissionChain/plugins before issuing tokens or
    // evaluating reviews.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn admission_gates_token_request_and_all_auth_reviews() {
        let deny = Arc::new(core::sync::atomic::AtomicBool::new(false));
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let plugin = Arc::new(RecordingDenyAdmission {
            deny: Arc::clone(&deny),
            seen: Arc::clone(&seen),
        });
        let pipe = build_pipeline()
            .await
            .with_config(crate::pipeline::PipelineConfig {
                elide_noop_updates: true,
                admission: Some(rk_admission::AdmissionChain::new()),
            })
            .with_admission_plugin(plugin);
        let admin = Identity::new("admin")
            .with_group("system:masters")
            .with_group("system:authenticated");
        let _sa_id = grant_cm_reader(&pipe, &admin).await;
        seen.lock().expect("lock").clear();

        // Enable denial and verify TokenRequest + all 6 reviews are rejected with 403!
        deny.store(true, core::sync::atomic::Ordering::Release);
        let cases: &[(&str, &[u8], &str, &str, &str)] = &[
            (
                "/api/v1/namespaces/demo/serviceaccounts/reader/token?dryRun=All",
                br#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600}}"#,
                "",
                "serviceaccounts",
                "token",
            ),
            (
                "/apis/authentication.k8s.io/v1/selfsubjectreviews",
                br#"{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}"#,
                "authentication.k8s.io",
                "selfsubjectreviews",
                "",
            ),
            (
                "/apis/authentication.k8s.io/v1/tokenreviews",
                br#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenReview","spec":{"token":"abc.def.ghi"}}"#,
                "authentication.k8s.io",
                "tokenreviews",
                "",
            ),
            (
                "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
                br#"{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview","spec":{"resourceAttributes":{"namespace":"demo","verb":"list","resource":"configmaps"}}}"#,
                "authorization.k8s.io",
                "selfsubjectaccessreviews",
                "",
            ),
            (
                "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
                br#"{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectRulesReview","spec":{"namespace":"demo"}}"#,
                "authorization.k8s.io",
                "selfsubjectrulesreviews",
                "",
            ),
            (
                "/apis/authorization.k8s.io/v1/subjectaccessreviews",
                br#"{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","spec":{"user":"alice","resourceAttributes":{"namespace":"demo","verb":"list","resource":"configmaps"}}}"#,
                "authorization.k8s.io",
                "subjectaccessreviews",
                "",
            ),
            (
                "/apis/authorization.k8s.io/v1/namespaces/demo/localsubjectaccessreviews",
                br#"{"apiVersion":"authorization.k8s.io/v1","kind":"LocalSubjectAccessReview","metadata":{"namespace":"demo"},"spec":{"user":"alice","resourceAttributes":{"namespace":"demo","verb":"list","resource":"configmaps"}}}"#,
                "authorization.k8s.io",
                "localsubjectaccessreviews",
                "",
            ),
        ];

        for &(target, body, group, resource, sub) in cases {
            seen.lock().expect("lock").clear();
            let resp = pipe
                .handle(&post_json(target, body, &admin))
                .await
                .into_response()
                .expect("resp");
            assert_eq!(resp.code, 403, "expected admission 403 for {target}");
            let txt = String::from_utf8_lossy(&resp.body);
            assert!(
                txt.contains("blocked by test admission plugin"),
                "expected admission rejection message for {target}, got: {txt}"
            );
            assert!(
                !txt.contains("eyJ"),
                "denied TokenRequest must never emit a signed token"
            );
            let recorded = seen.lock().expect("lock").clone();
            let expect_dry_run = target.contains("dryRun=All");
            assert_eq!(
                recorded,
                vec![(
                    group.to_owned(),
                    resource.to_owned(),
                    sub.to_owned(),
                    "admin".to_owned(),
                    expect_dry_run,
                )],
                "unexpected admission attributes for {target}"
            );
        }
    }

    // P1-4 regression: TokenReview routes through the full AuthenticatorChain so
    // bootstrap bearer tokens accepted by HTTPS authenticate identically.
    #[tokio::test]
    async fn token_review_authenticates_bootstrap_bearer_tokens_via_chain() {
        let bs = rk_authn::BootstrapToken::parse("rktest.0123456789abcdef")
            .expect("bs")
            .with_usage_authentication(true);
        let bs_str = bs.as_token_str().to_owned();
        let key = SigningKey::generate().expect("key");
        let issuer = Arc::new(
            ServiceAccountTokenAuthenticator::new(
                "https://kubernetes.default.svc.cluster.local",
                Arc::new(SigningKeyRing::new(key)),
            )
            .expect("issuer"),
        );
        let chain = Arc::new(
            rk_authn::AuthenticatorChain::new()
                .with_service_account(Arc::clone(&issuer))
                .with_bootstrap(Arc::new(rk_authn::BootstrapTokenAuthenticator::new(vec![
                    bs,
                ]))),
        );
        let pipe = ApiPipeline::new(MvccCacher::new())
            .with_token_issuer(issuer)
            .with_token_authenticator(chain);
        let admin = Identity::new("admin").with_group("system:masters");

        let rev_body = serde_json::json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": { "token": bs_str }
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
        assert_eq!(v["status"]["authenticated"], true, "{v}");
        assert_eq!(v["status"]["user"]["username"], "system:bootstrap:rktest");
        let groups = v["status"]["user"]["groups"].as_array().expect("groups");
        assert!(
            groups.iter().any(|g| g == "system:bootstrappers"),
            "expected system:bootstrappers group, got: {v}"
        );
    }

    // P1-5 regression: empty CRD list shim only fires when no real CRD resource
    // is registered in the catalog, and never shadows a registered CRD handler.
    #[tokio::test]
    async fn empty_crd_list_shim_yields_when_crd_registered() {
        let pipe = build_pipeline().await;
        let admin = Identity::new("admin").with_group("system:masters");
        let req = get_json(
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
            &admin,
        );

        // Absent in catalog -> shim serves 200 empty CustomResourceDefinitionList.
        let r_absent = pipe.handle(&req).await.into_response().expect("resp");
        assert_eq!(r_absent.code, 200);

        // Install `apiextensions.k8s.io/v1/customresourcedefinitions` (simulating Phase-2 `with_crds()`).
        pipe.catalog().install(
            "apiextensions.k8s.io",
            crate::catalog::group_priority("apiextensions.k8s.io"),
            &crate::catalog::VersionInfo {
                version: "v1".to_owned(),
                resources: vec![crate::catalog::ResourceInfo {
                    resource: "customresourcedefinitions".to_owned(),
                    singular: "customresourcedefinition".to_owned(),
                    kind: "CustomResourceDefinition".to_owned(),
                    list_kind: "CustomResourceDefinitionList".to_owned(),
                    namespaced: false,
                    verbs: vec!["get".to_owned(), "list".to_owned()],
                    short_names: vec!["crd".to_owned()],
                    categories: Vec::new(),
                    storage_version_hash: String::new(),
                    subresources: Vec::new(),
                    delete_returns_object: false,
                    schema: None,
                }],
            },
        );

        // Once registered, the shim must yield (never shadow real CRD storage).
        let r_registered = pipe.handle(&req).await.into_response().expect("resp");
        assert_eq!(
            r_registered.code, 404,
            "shim must not intercept once customresourcedefinitions is registered"
        );
    }

    // P1-6 regression: HTTP ingress rejects empty or repeated Impersonate-User /
    // Impersonate-Uid headers with 400 Bad Request and NEVER proceeds as caller.
    #[tokio::test]
    async fn http_ingress_rejects_empty_and_repeated_impersonate_headers() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        struct FixedAdminAuthn;
        impl crate::auth::Authenticator for FixedAdminAuthn {
            fn authenticate<'a>(
                &'a self,
                _creds: &'a crate::auth::Credentials<'a>,
            ) -> crate::auth::AuthFuture<'a> {
                Box::pin(async {
                    Ok(Identity::new("rustkube-admin")
                        .with_group("system:masters")
                        .with_group("system:authenticated"))
                })
            }
        }

        let pipe = Arc::new(build_pipeline().await);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let handle = crate::server::ApiServer::new(pipe)
            .with_authenticator(FixedAdminAuthn)
            .serve(listener)
            .expect("serve");
        let addr = handle.local_addr();

        for raw_headers in [
            "Impersonate-User: \r\n",
            "Impersonate-User: alice\r\nImpersonate-User: \r\n",
            "Impersonate-User: alice\r\nImpersonate-User: bob\r\n",
            "Impersonate-User: alice\r\nImpersonate-Uid: u1\r\nImpersonate-Uid: u2\r\n",
        ] {
            let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
            let req = format!(
                "POST /apis/authentication.k8s.io/v1/selfsubjectreviews HTTP/1.1\r\n\
                 Host: localhost\r\n\
                 Accept: application/json\r\n\
                 Content-Type: application/json\r\n\
                 {raw_headers}\
                 Content-Length: 2\r\n\
                 Connection: close\r\n\r\n{{}}"
            );
            stream.write_all(req.as_bytes()).await.expect("write");
            let mut resp = Vec::new();
            stream.read_to_end(&mut resp).await.expect("read");
            let resp_str = String::from_utf8_lossy(&resp);
            assert!(
                resp_str.starts_with("HTTP/1.1 400 "),
                "expected 400 Bad Request for headers {raw_headers:?}, got: {resp_str}"
            );
            assert!(
                !resp_str.contains("rustkube-admin"),
                "must never fall back to original caller for headers {raw_headers:?}, got: {resp_str}"
            );
        }
        handle.shutdown().await;
    }

    // P2-1 + P2-2 + P2-3 regressions:
    // - Empty TokenReview spec.token -> 422; invalid token status.error sanitized.
    // - TokenRequest >1y expiration clamped with Warning header; missing bound
    //   object -> 404 NotFound, mismatched UID -> 409 Conflict.
    // - Auth review routes disabled when auth APIs are not enabled or withdrawn.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn token_review_validation_token_request_clamping_and_route_gating() {
        let pipe = build_pipeline().await;
        let admin = Identity::new("admin")
            .with_group("system:masters")
            .with_group("system:authenticated");
        let opts = WriteOpts::new(&admin, false);
        let sa = pipe
            .create::<ServiceAccount>(
                "demo",
                ServiceAccount {
                    metadata: ObjectMeta {
                        name: "clamped".to_owned(),
                        namespace: "demo".to_owned(),
                        ..ObjectMeta::default()
                    },
                    ..ServiceAccount::default()
                },
                &opts,
            )
            .await
            .expect("sa");
        let secret = pipe
            .create::<Secret>(
                "demo",
                Secret {
                    metadata: ObjectMeta {
                        name: "bound-sec".to_owned(),
                        namespace: "demo".to_owned(),
                        ..ObjectMeta::default()
                    },
                    ..Secret::default()
                },
                &opts,
            )
            .await
            .expect("secret");

        // P2-1: Empty spec.token rejected with 422 Invalid.
        let r_empty = pipe
            .handle(&post_json(
                "/apis/authentication.k8s.io/v1/tokenreviews",
                br#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenReview","spec":{"token":""}}"#,
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_empty.code, 422);

        // P2-1: Sanitized error on unknown kid.
        let fake_hdr = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            br#"{"alg":"ES256","kid":"secret-internal-kid-999","typ":"JWT"}"#,
        );
        let fake_tok = format!("{fake_hdr}.e30.AAAA");
        let rev_bad = serde_json::json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": { "token": fake_tok }
        })
        .to_string();
        let r_bad = pipe
            .handle(&post_json(
                "/apis/authentication.k8s.io/v1/tokenreviews",
                rev_bad.as_bytes(),
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_bad.code, 201);
        let v_bad: serde_json::Value = serde_json::from_slice(&r_bad.body).expect("json");
        assert!(!v_bad["status"]["authenticated"].as_bool().unwrap_or(false));
        assert_eq!(v_bad["status"]["error"], "token authentication failed");

        // P2-2: Expiration > 1 year is clamped to MAX_TOKEN_EXPIRATION_SECS with Warning.
        let over_max = rk_authn::MAX_TOKEN_EXPIRATION_SECS + 86_400;
        let long_tr = serde_json::json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenRequest",
            "spec": { "expirationSeconds": over_max }
        })
        .to_string();
        let r_clamped = pipe
            .handle(&post_json(
                "/api/v1/namespaces/demo/serviceaccounts/clamped/token",
                long_tr.as_bytes(),
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_clamped.code, 201);
        assert!(
            r_clamped.warnings.iter().any(|w| w.contains("clamped")),
            "expected clamping warning, got: {:?}",
            r_clamped.warnings
        );
        let v_clamped: serde_json::Value = serde_json::from_slice(&r_clamped.body).expect("json");
        assert_eq!(
            v_clamped["spec"]["expirationSeconds"],
            rk_authn::MAX_TOKEN_EXPIRATION_SECS
        );

        // P2-2: Missing bound object -> 404 NotFound (not 400).
        let miss_bound = br#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"boundObjectRef":{"apiVersion":"v1","kind":"Secret","name":"no-such-secret"}}}"#;
        let r_miss = pipe
            .handle(&post_json(
                "/api/v1/namespaces/demo/serviceaccounts/clamped/token",
                miss_bound,
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_miss.code, 404);

        // P2-2: Bound-object UID mismatch -> 409 Conflict (not 400).
        let wrong_uid = serde_json::json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenRequest",
            "spec": {
                "boundObjectRef": {
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "name": secret.metadata.name,
                    "uid": "wrong-secret-uid"
                }
            }
        })
        .to_string();
        let r_conflict = pipe
            .handle(&post_json(
                "/api/v1/namespaces/demo/serviceaccounts/clamped/token",
                wrong_uid.as_bytes(),
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_conflict.code, 409);

        // P2-2: ServiceAccount metadata.uid mismatch -> 409 Conflict.
        let wrong_sa_uid = serde_json::json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenRequest",
            "metadata": { "uid": format!("{}-wrong", sa.metadata.uid) },
            "spec": { "expirationSeconds": 600 }
        })
        .to_string();
        let r_sa_conflict = pipe
            .handle(&post_json(
                "/api/v1/namespaces/demo/serviceaccounts/clamped/token",
                wrong_sa_uid.as_bytes(),
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_sa_conflict.code, 409);

        // P2-3: Review routes return 404 when auth APIs are disabled or withdrawn.
        let disabled = ApiPipeline::new(MvccCacher::new());
        let ssr = br#"{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}"#;
        let r_off = disabled
            .handle(&post_json(
                "/apis/authentication.k8s.io/v1/selfsubjectreviews",
                ssr,
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_off.code, 404);

        assert!(pipe.catalog().set_auth_apis(false));
        let r_withdrawn = pipe
            .handle(&post_json(
                "/apis/authentication.k8s.io/v1/selfsubjectreviews",
                ssr,
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_withdrawn.code, 404);
    }
}
