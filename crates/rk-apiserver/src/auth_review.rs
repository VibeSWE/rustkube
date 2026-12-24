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

use std::sync::Arc;

use rk_admission::AdmissionObject;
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
    AuthzAttributes, AuthzBridge, BoundObjects, bound_record, check, finish_with_live_bound_objects,
};
use crate::error::{ApiError, ApiResult, gr};
use crate::pipeline::{ApiPipeline, TokenReviewer, WriteOpts};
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
        query_err: Option<&rk_wire::WireError>,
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
        let no_frag = req.target.split_once('#').map_or(req.target, |(t, _)| t);
        let (field_selector, label_selector) = crate::auth::extract_request_selectors(
            info.path,
            info.verb.as_str(),
            no_frag.split_once('?').map(|(_, q)| q),
        );
        check(
            &*self.authz,
            &AuthzAttributes {
                identity: req.identity,
                verb: info.verb.as_str(),
                resource_request: true,
                api_group: "apiextensions.k8s.io",
                api_version: info.api_version,
                resource: "customresourcedefinitions",
                subresource: "",
                namespace: "",
                name: "",
                path: info.path,
                field_selector: &field_selector,
                label_selector: &label_selector,
            },
        )?;
        if let Some(e) = query_err {
            return Err(ApiError::wire(e));
        }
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
        query_err: Option<&rk_wire::WireError>,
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
        let ns = if namespaced { info.namespace } else { "" };
        check(
            &*self.authz,
            &AuthzAttributes {
                identity: req.identity,
                verb: info.verb.as_str(),
                resource_request: true,
                api_group: group,
                api_version: info.api_version,
                resource: info.resource,
                subresource: "",
                namespace: ns,
                name: "",
                path: info.path,
                field_selector: "",
                label_selector: "",
            },
        )?;
        if info.verb != Verb::Create {
            return Err(ApiError::method_not_allowed());
        }
        if let Some(e) = query_err {
            return Err(ApiError::wire(e));
        }
        let n = negotiate_for_review(req.accept, EndpointKind::Other)?;
        let pretty = crate::rest::wants_pretty(n, &info.query, req.user_agent);
        check_write_options("CreateOptions", info.query.field_manager)?;
        let reply = if group == "authentication.k8s.io" {
            Box::pin(self.handle_authn_review(info, req, n, pretty)).await?
        } else {
            Box::pin(self.handle_authz_review(info, req, ns, n, pretty)).await?
        };
        Ok(Some(reply))
    }

    async fn admit_review_typed<T>(
        &self,
        group: &str,
        resource: &str,
        ns: &str,
        obj: AdmissionObject,
        w: &WriteOpts<'_>,
        extract: impl FnOnce(AdmissionObject) -> Option<T>,
    ) -> ApiResult<T> {
        let out = self
            .admit_review_create(group, resource, ns, obj, w)
            .await?;
        extract(out).ok_or_else(|| {
            ApiError::internal(format!("{resource} admission replaced the review object"))
        })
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
                review.type_meta = tm.clone();
                let mut review = self
                    .admit_review_typed(
                        "authentication.k8s.io",
                        "selfsubjectreviews",
                        "",
                        AdmissionObject::self_subject_review(review),
                        &w,
                        |o| match o {
                            AdmissionObject::SelfSubjectReview(r) => Some(*r),
                            _ => None,
                        },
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
                review.type_meta = tm.clone();
                let review = self
                    .admit_review_typed(
                        "authentication.k8s.io",
                        "tokenreviews",
                        "",
                        AdmissionObject::token_review(review),
                        &w,
                        |o| match o {
                            AdmissionObject::TokenReview(r) => Some(*r),
                            _ => None,
                        },
                    )
                    .await?;
                if review.spec.token.is_empty() {
                    return Err(empty_token_review_error());
                }
                // The reviewed token's authentication is isolated from this
                // (the reviewer's) request: its warnings and audit
                // annotations are discarded (F-231).
                let mut out = Box::pin(crate::auth::review_isolated(async {
                    match self.token_reviewer() {
                        TokenReviewer::Live(reviewer) => {
                            if let Some(fut) = reviewer.review_token(&review) {
                                fut.await
                            } else {
                                self.evaluate_token_review_fallback(review).await
                            }
                        }
                        TokenReviewer::Unset => self.evaluate_token_review_fallback(review).await,
                        TokenReviewer::Dropped => {
                            Err(ApiError::unavailable("token reviewer is unavailable"))
                        }
                    }
                }))
                .await?;
                out.type_meta = tm;
                with_warnings_for_review(message_reply_for_review(n, pretty, 201, &out), warnings)
            }
            _ => Err(ApiError::route_not_found()),
        }
    }

    async fn evaluate_token_review_fallback(
        &self,
        mut review: TokenReview,
    ) -> ApiResult<TokenReview> {
        // Bound objects are read only for a signature-verified token, and a
        // storage failure is reported as a generic unauthenticated review. A
        // ServiceAccount-only chain reviews exactly like
        // `ServiceAccountTokenAuthenticator::handle_token_review`.
        let chain = self.token_authenticator().or_else(|| {
            self.token_issuer.as_ref().map(|issuer| {
                Arc::new(
                    rk_authn::AuthenticatorChain::new().with_service_account(Arc::clone(issuer)),
                )
            })
        });
        if let Some(chain) = chain {
            let step = chain.token_review_begin(&review, &SystemClock);
            let result = finish_with_live_bound_objects(&chain, self, step).await;
            Ok(rk_authn::token_review_response(&review, result))
        } else {
            review.status = TokenReviewStatus {
                authenticated: false,
                user: UserInfo::default(),
                audiences: Vec::new(),
                error: "token authentication failed".to_owned(),
            };
            Ok(review)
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
        let g = "authorization.k8s.io";
        let av = "authorization.k8s.io/v1";
        match info.resource {
            "selfsubjectaccessreviews" => {
                let (mut r, warn) =
                    decode_body_for_review::<SelfSubjectAccessReview>(req, &info.query)?;
                check_review_type_meta(&r.type_meta, av, "SelfSubjectAccessReview")?;
                let tm = TypeMeta::new(av, "SelfSubjectAccessReview");
                r.type_meta = tm.clone();
                let r = self
                    .admit_review_typed(
                        g,
                        "selfsubjectaccessreviews",
                        "",
                        AdmissionObject::self_subject_access_review(r),
                        &w,
                        |o| match o {
                            AdmissionObject::SelfSubjectAccessReview(v) => Some(*v),
                            _ => None,
                        },
                    )
                    .await?;
                let mut out =
                    self_subject_access_review(&AuthzBridge(&*self.authz), req.identity, r)
                        .map_err(|e| review_error("SelfSubjectAccessReview", &e))?;
                out.type_meta = tm;
                with_warnings_for_review(message_reply_for_review(n, pretty, 201, &out), warn)
            }
            "selfsubjectrulesreviews" => {
                let (mut r, warn) =
                    decode_body_for_review::<SelfSubjectRulesReview>(req, &info.query)?;
                check_review_type_meta(&r.type_meta, av, "SelfSubjectRulesReview")?;
                let tm = TypeMeta::new(av, "SelfSubjectRulesReview");
                r.type_meta = tm.clone();
                let r = self
                    .admit_review_typed(
                        g,
                        "selfsubjectrulesreviews",
                        "",
                        AdmissionObject::self_subject_rules_review(r),
                        &w,
                        |o| match o {
                            AdmissionObject::SelfSubjectRulesReview(v) => Some(*v),
                            _ => None,
                        },
                    )
                    .await?;
                let mut out =
                    self_subject_rules_review(&AuthzBridge(&*self.authz), req.identity, r)
                        .map_err(|e| review_error("SelfSubjectRulesReview", &e))?;
                out.type_meta = tm;
                with_warnings_for_review(message_reply_for_review(n, pretty, 201, &out), warn)
            }
            "subjectaccessreviews" => {
                let (mut r, warn) =
                    decode_body_for_review::<SubjectAccessReview>(req, &info.query)?;
                check_review_type_meta(&r.type_meta, av, "SubjectAccessReview")?;
                let tm = TypeMeta::new(av, "SubjectAccessReview");
                r.type_meta = tm.clone();
                let r = self
                    .admit_review_typed(
                        g,
                        "subjectaccessreviews",
                        "",
                        AdmissionObject::subject_access_review(r),
                        &w,
                        |o| match o {
                            AdmissionObject::SubjectAccessReview(v) => Some(*v),
                            _ => None,
                        },
                    )
                    .await?;
                let mut out = subject_access_review(&AuthzBridge(&*self.authz), r)
                    .map_err(|e| review_error("SubjectAccessReview", &e))?;
                out.type_meta = tm;
                with_warnings_for_review(message_reply_for_review(n, pretty, 201, &out), warn)
            }
            "localsubjectaccessreviews" => {
                let (mut r, warn) =
                    decode_body_for_review::<LocalSubjectAccessReview>(req, &info.query)?;
                check_review_type_meta(&r.type_meta, av, "LocalSubjectAccessReview")?;
                let tm = TypeMeta::new(av, "LocalSubjectAccessReview");
                r.type_meta = tm.clone();
                let r = self
                    .admit_review_typed(
                        g,
                        "localsubjectaccessreviews",
                        ns,
                        AdmissionObject::local_subject_access_review(r),
                        &w,
                        |o| match o {
                            AdmissionObject::LocalSubjectAccessReview(v) => Some(*v),
                            _ => None,
                        },
                    )
                    .await?;
                let mut out = local_subject_access_review(&AuthzBridge(&*self.authz), ns, r)
                    .map_err(|e| review_error("LocalSubjectAccessReview", &e))?;
                out.type_meta = tm;
                with_warnings_for_review(message_reply_for_review(n, pretty, 201, &out), warn)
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
pub(crate) mod tests {
    use std::sync::Arc;

    use rk_admission::AdmissionObject;
    use rk_api_core::{Namespace, Secret, ServiceAccount};
    use rk_api_meta::{DeleteOptions, ObjectMeta};
    use rk_api_rbac::{PolicyRule, Role, RoleBinding, RoleRef, Subject};
    use rk_authn::{BoundObjectKind, ServiceAccountTokenAuthenticator, SigningKey, SigningKeyRing};
    use rk_authz::{
        Attributes, Authorizer as _, AuthorizerChain, AuthorizerResult, AuthzRequest,
        Decision as RbacDecision, RbacAuthorizer, RbacObjectCache, ResourceAttrs, RuleResolution,
        SnapshotStore, Subject as AuthzSubject, Target, UserInfo as EvalUserInfo, bootstrap,
    };
    use rk_client_api::Identity;
    use rk_mvcc_cacher::MvccCacher;
    use rk_store_api::KvStore as _;
    use rk_wire::Method;

    use crate::auth::{Authorizer, AuthzAttributes, BoundObjectSource, BoundObjects, Decision};
    use crate::pipeline::{ApiPipeline, WriteOpts};
    use crate::rest::RestRequest;

    /// The RBAC authorizer chain as a pipeline [`Authorizer`] (shared with
    /// the aggregation proxy tests).
    pub(crate) struct TestRbac(pub(crate) AuthorizerChain);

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
            full.api_version = attrs.api_version;
            full
        }
    }

    impl Authorizer for TestRbac {
        fn authorize(&self, attrs: &AuthzAttributes<'_>) -> Decision {
            let full = Self::full(attrs);
            match self.0.decide(&full) {
                RbacDecision::Allow => Decision::Allow,
                RbacDecision::Deny | RbacDecision::NoOpinion => {
                    let res = self.0.explain(&full);
                    Decision::Deny(crate::auth::format_authz_denial_reason(
                        &res.reason,
                        &res.error,
                    ))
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

    /// Edits the LIVE `demo/builder-token` Secret: a legacy token's use
    /// stamps its last-used label (F-216), so an earlier read is stale after
    /// any review.
    async fn edit_live_secret(
        p: &ApiPipeline<MvccCacher>,
        o: &WriteOpts<'_>,
        f: impl FnOnce(&mut Secret),
    ) {
        let mut s = p
            .lookup::<Secret>("demo", "builder-token")
            .await
            .expect("lookup")
            .expect("secret");
        f(&mut s);
        Box::pin(p.update::<Secret>(
            "demo",
            "builder-token",
            s,
            crate::pipeline::UpdateMode::Main,
            o,
        ))
        .await
        .expect("update");
    }

    /// Legacy Secret-based tokens review through the pipeline's own live
    /// bound-object prefetch: accepted while the Secret holds the token,
    /// rejected once it is labelled invalid, holds another token, or is
    /// deleted (upstream `legacyValidator.Validate`).
    #[tokio::test]
    async fn legacy_secret_token_follows_the_live_secret() {
        use std::collections::BTreeMap;

        use rk_api_authentication::{TokenReview, TokenReviewSpec};

        let issuer = Arc::new(
            ServiceAccountTokenAuthenticator::new(
                "https://kubernetes.default.svc.cluster.local",
                Arc::new(SigningKeyRing::new(SigningKey::generate().expect("key"))),
            )
            .expect("issuer"),
        );
        let pipe = ApiPipeline::new(MvccCacher::new()).with_token_issuer(Arc::clone(&issuer));
        let admin = Identity::new("admin").with_group("system:masters");
        let opts = WriteOpts::new(&admin, false);
        let meta = |ns: &str, name: &str| ObjectMeta {
            name: name.to_owned(),
            namespace: ns.to_owned(),
            ..ObjectMeta::default()
        };
        Box::pin(pipe.create::<Namespace>(
            "",
            Namespace {
                metadata: meta("", "demo"),
                ..Namespace::default()
            },
            &opts,
        ))
        .await
        .expect("ns");
        let sa = Box::pin(pipe.create::<ServiceAccount>(
            "demo",
            ServiceAccount {
                metadata: meta("demo", "builder"),
                ..ServiceAccount::default()
            },
            &opts,
        ))
        .await
        .expect("sa");
        let token = issuer
            .issue_legacy_token("demo", "builder", &sa.metadata.uid, "builder-token")
            .expect("token");
        let mut secret = Secret {
            metadata: meta("demo", "builder-token"),
            type_: rk_authn::SECRET_TYPE_SERVICE_ACCOUNT_TOKEN.to_owned(),
            data: Some(BTreeMap::from([(
                "token".to_owned(),
                Some(token.as_bytes().to_vec()),
            )])),
            ..Secret::default()
        };
        secret.metadata.annotations = Some(BTreeMap::from([(
            "kubernetes.io/service-account.name".to_owned(),
            "builder".to_owned(),
        )]));
        Box::pin(pipe.create::<Secret>("demo", secret, &opts))
            .await
            .expect("secret");
        let (p, o) = (&pipe, &opts);
        let review = |t: String| async move {
            let r = TokenReview {
                spec: TokenReviewSpec {
                    token: t,
                    ..TokenReviewSpec::default()
                },
                ..TokenReview::default()
            };
            p.evaluate_token_review_fallback(r)
                .await
                .expect("review")
                .status
        };
        let ok = review(token.clone()).await;
        assert!(ok.authenticated, "{}", ok.error);
        assert_eq!(ok.user.username, "system:serviceaccount:demo:builder");
        assert_eq!(ok.user.uid, sa.metadata.uid);

        let invalid_since = |v: &str| {
            Some(BTreeMap::from([(
                rk_authn::LEGACY_TOKEN_INVALID_SINCE_LABEL.to_owned(),
                v.to_owned(),
            )]))
        };
        // Upstream `legacy.go:154` invalidates only a NONEMPTY
        // invalid-since value (label absent: authenticated above).
        edit_live_secret(p, o, |s| s.metadata.labels = invalid_since("")).await;
        let r = review(token.clone()).await;
        assert!(r.authenticated, "empty invalid-since label: {}", r.error);
        edit_live_secret(p, o, |s| s.metadata.labels = invalid_since("2026-12-01")).await;
        assert!(
            !review(token.clone()).await.authenticated,
            "invalid-since label"
        );

        edit_live_secret(p, o, |s| {
            s.metadata.labels = None;
            s.data = Some(BTreeMap::from([(
                "token".to_owned(),
                Some(b"another-token".to_vec()),
            )]));
        })
        .await;
        assert!(!review(token.clone()).await.authenticated, "token mismatch");
        edit_live_secret(p, o, |s| {
            s.data = Some(BTreeMap::from([(
                "token".to_owned(),
                Some(token.as_bytes().to_vec()),
            )]));
        })
        .await;
        assert!(review(token.clone()).await.authenticated, "restored");

        Box::pin(pipe.delete::<Secret>("demo", "builder-token", &DeleteOptions::default(), &opts))
            .await
            .expect("delete");
        assert!(!review(token.clone()).await.authenticated, "secret deleted");
    }

    /// RC6-SA-USAGE: upstream `legacyValidator.Validate` +
    /// `patchSecretWithLastUsedDate` (`legacy.go:154-206`). A legacy token
    /// that authenticates stamps its Secret's `last-used` label with today's
    /// UTC date (no write while it already reads today or tomorrow) and
    /// audits whether the Secret is auto-generated (listed in the
    /// ServiceAccount's `secrets`) or manual; a token rejected only by a
    /// nonempty invalid-since label is audited as invalidated and still
    /// stamped.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn legacy_token_use_is_stamped_and_audited() {
        use std::collections::BTreeMap;

        use rk_api_authentication::{TokenReview, TokenReviewSpec};
        use rk_api_core::ObjectReference;

        use crate::pipeline::UpdateMode;

        const LAST_USED: &str = "kubernetes.io/legacy-token-last-used";
        const INVALID_SINCE: &str = "kubernetes.io/legacy-token-invalid-since";
        fn utc_date(t: std::time::SystemTime) -> String {
            let mut out = Vec::new();
            rk_api_meta::Time::from_system_time(t).write_rfc3339(&mut out);
            String::from_utf8(out).unwrap().chars().take(10).collect()
        }
        let today = || utc_date(std::time::SystemTime::now());

        let issuer = Arc::new(
            ServiceAccountTokenAuthenticator::new(
                "https://kubernetes.default.svc.cluster.local",
                Arc::new(SigningKeyRing::new(SigningKey::generate().expect("key"))),
            )
            .expect("issuer"),
        );
        let pipe = ApiPipeline::new(MvccCacher::new()).with_token_issuer(Arc::clone(&issuer));
        let admin = Identity::new("admin").with_group("system:masters");
        let opts = WriteOpts::new(&admin, false);
        let meta = |ns: &str, name: &str| ObjectMeta {
            name: name.to_owned(),
            namespace: ns.to_owned(),
            ..ObjectMeta::default()
        };
        Box::pin(pipe.create::<Namespace>(
            "",
            Namespace {
                metadata: meta("", "demo"),
                ..Namespace::default()
            },
            &opts,
        ))
        .await
        .expect("ns");
        let sa = Box::pin(pipe.create::<ServiceAccount>(
            "demo",
            ServiceAccount {
                metadata: meta("demo", "builder"),
                ..ServiceAccount::default()
            },
            &opts,
        ))
        .await
        .expect("sa");
        let token = issuer
            .issue_legacy_token("demo", "builder", &sa.metadata.uid, "builder-token")
            .expect("token");
        let mut secret_meta = meta("demo", "builder-token");
        secret_meta.annotations = Some(BTreeMap::from([(
            "kubernetes.io/service-account.name".to_owned(),
            "builder".to_owned(),
        )]));
        let secret = Secret {
            metadata: secret_meta,
            type_: rk_authn::SECRET_TYPE_SERVICE_ACCOUNT_TOKEN.to_owned(),
            data: Some(BTreeMap::from([(
                "token".to_owned(),
                Some(token.as_bytes().to_vec()),
            )])),
            ..Secret::default()
        };
        Box::pin(pipe.create::<Secret>("demo", secret, &opts))
            .await
            .expect("secret");
        let (p, o, tok) = (&pipe, &opts, &token);
        let review = || async move {
            let r = TokenReview {
                spec: TokenReviewSpec {
                    token: tok.clone(),
                    ..TokenReviewSpec::default()
                },
                ..TokenReview::default()
            };
            let (status, audit) = Box::pin(crate::scope_audit_annotations(async move {
                Box::pin(p.evaluate_token_review_fallback(r))
                    .await
                    .expect("review")
                    .status
            }))
            .await;
            (status, audit.into_iter().collect::<BTreeMap<_, _>>())
        };
        let live = || async move {
            p.lookup::<Secret>("demo", "builder-token")
                .await
                .expect("lookup")
                .expect("secret")
        };
        let label = |s: &Secret, k: &str| {
            s.metadata
                .labels
                .as_ref()
                .and_then(|l| l.get(k))
                .cloned()
                .unwrap_or_default()
        };
        let set_labels = |labels: &[(&str, &str)]| {
            let labels: BTreeMap<String, String> = labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            async move {
                let mut s = live().await;
                s.metadata.labels = Some(labels);
                Box::pin(p.update::<Secret>("demo", "builder-token", s, UpdateMode::Main, o))
                    .await
                    .expect("update secret");
            }
        };

        // Manual Secret: authenticated, audited as manual, stamped today.
        let before = today();
        let (st, audit) = Box::pin(review()).await;
        assert!(st.authenticated, "{}", st.error);
        assert_eq!(
            audit
                .get("authentication.k8s.io/legacy-token-manual-secret")
                .map(String::as_str),
            Some("builder-token"),
            "{audit:?}"
        );
        let stamped = live().await;
        let used = label(&stamped, LAST_USED);
        assert!(used == before || used == today(), "last-used {used:?}");

        // Already stamped today: no further write.
        let (st, _) = Box::pin(review()).await;
        assert!(st.authenticated);
        assert_eq!(
            live().await.metadata.resource_version,
            stamped.metadata.resource_version,
            "same-day use must not rewrite the Secret"
        );

        // A stale date is refreshed.
        set_labels(&[(LAST_USED, "2000-01-01")]).await;
        let (st, _) = Box::pin(review()).await;
        assert!(st.authenticated);
        assert_ne!(label(&live().await, LAST_USED), "2000-01-01");

        // Listed in the ServiceAccount's `secrets`: auto-generated.
        let mut sa_live = p
            .lookup::<ServiceAccount>("demo", "builder")
            .await
            .expect("lookup")
            .expect("sa");
        sa_live.secrets = vec![ObjectReference {
            name: "builder-token".to_owned(),
            ..ObjectReference::default()
        }];
        Box::pin(p.update::<ServiceAccount>("demo", "builder", sa_live, UpdateMode::Main, &opts))
            .await
            .expect("update sa");
        let (st, audit) = Box::pin(review()).await;
        assert!(st.authenticated);
        assert_eq!(
            audit
                .get("authentication.k8s.io/legacy-token-autogenerated-secret")
                .map(String::as_str),
            Some("builder-token"),
            "{audit:?}"
        );
        assert!(!audit.contains_key("authentication.k8s.io/legacy-token-manual-secret"));

        // Invalidated (nonempty invalid-since): rejected, audited, stamped.
        set_labels(&[(INVALID_SINCE, "2026-12-01"), (LAST_USED, "2000-01-01")]).await;
        let (st, audit) = Box::pin(review()).await;
        assert!(!st.authenticated);
        assert_eq!(
            audit
                .get("authentication.k8s.io/legacy-token-invalidated")
                .map(String::as_str),
            Some("builder-token/demo"),
            "{audit:?}"
        );
        assert_ne!(label(&live().await, LAST_USED), "2000-01-01");

        // A token rejected for another reason (wrong bytes) is neither
        // audited nor stamped.
        let mut other = live().await;
        other.data = Some(BTreeMap::from([(
            "token".to_owned(),
            Some(b"another-token".to_vec()),
        )]));
        other.metadata.labels = Some(BTreeMap::from([(
            LAST_USED.to_owned(),
            "2000-01-01".to_owned(),
        )]));
        Box::pin(p.update::<Secret>("demo", "builder-token", other, UpdateMode::Main, &opts))
            .await
            .expect("update secret");
        let (st, audit) = Box::pin(review()).await;
        assert!(!st.authenticated);
        assert!(
            !audit
                .keys()
                .any(|k| k.starts_with("authentication.k8s.io/legacy-token")),
            "{audit:?}"
        );
        assert_eq!(label(&live().await, LAST_USED), "2000-01-01");
    }

    /// Upstream `patchSecretWithLastUsedDate`: one stamp per UTC day
    /// (today and tomorrow both count as fresh), written only to the Secret
    /// of the recorded UID.
    #[tokio::test]
    async fn legacy_last_used_stamp_is_date_coalesced_and_uid_guarded() {
        use std::collections::BTreeMap;
        use std::time::{Duration, UNIX_EPOCH};

        use crate::auth::{LegacySecretUse, legacy_last_used_due};

        let late = UNIX_EPOCH + Duration::from_secs(1_765_065_599); // 2025-12-06T23:59:59Z
        assert_eq!(
            legacy_last_used_due("", late).as_deref(),
            Some("2025-12-06")
        );
        assert_eq!(
            legacy_last_used_due("2025-12-05", late).as_deref(),
            Some("2025-12-06")
        );
        assert_eq!(legacy_last_used_due("2025-12-06", late), None);
        assert_eq!(legacy_last_used_due("2025-12-07", late), None);
        let midnight = late + Duration::from_secs(1);
        assert_eq!(
            legacy_last_used_due("2025-12-06", midnight).as_deref(),
            Some("2025-12-07")
        );

        let pipe = ApiPipeline::new(MvccCacher::new());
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
        let s = Box::pin(pipe.create::<Secret>(
            "demo",
            Secret {
                metadata: ObjectMeta {
                    name: "tok".to_owned(),
                    namespace: "demo".to_owned(),
                    ..ObjectMeta::default()
                },
                ..Secret::default()
            },
            &opts,
        ))
        .await
        .expect("secret");
        let mut used = LegacySecretUse {
            namespace: "demo".to_owned(),
            name: "tok".to_owned(),
            uid: "a-recreated-secret".to_owned(),
            ..LegacySecretUse::default()
        };
        assert!(
            !pipe
                .mark_legacy_token_used(&used, late)
                .await
                .expect("mark")
        );
        let live = pipe.lookup::<Secret>("demo", "tok").await.unwrap().unwrap();
        assert_eq!(live.metadata.resource_version, s.metadata.resource_version);
        used.uid.clone_from(&s.metadata.uid);
        assert!(
            pipe.mark_legacy_token_used(&used, late)
                .await
                .expect("mark")
        );
        let live = pipe.lookup::<Secret>("demo", "tok").await.unwrap().unwrap();
        assert_eq!(
            live.metadata.labels,
            Some(BTreeMap::from([(
                rk_authn::LEGACY_TOKEN_LAST_USED_LABEL.to_owned(),
                "2025-12-06".to_owned()
            )]))
        );
        used.last_used = "2025-12-06".to_owned();
        assert!(
            !pipe
                .mark_legacy_token_used(&used, late)
                .await
                .expect("mark")
        );
    }

    /// F-251: a mutating admission plugin that, while `mutate` is set,
    /// adds an annotation to every Secret update it sees (`seen` counts
    /// the Secret updates).
    struct SecretMutator {
        mutate: Arc<core::sync::atomic::AtomicBool>,
        seen: Arc<core::sync::atomic::AtomicUsize>,
    }

    impl crate::admission::AdmissionPlugin for SecretMutator {
        fn admit(
            &self,
            attrs: &rk_admission::AdmissionAttributes,
            obj: &mut rk_admission::AdmissionObject,
            _old: Option<&rk_admission::AdmissionObject>,
        ) -> Result<(), rk_admission::AdmissionError> {
            let rk_admission::AdmissionObject::Secret(s) = obj else {
                return Ok(());
            };
            if attrs.operation != rk_admission::AdmissionOperation::Update {
                return Ok(());
            }
            self.seen.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
            if self.mutate.load(core::sync::atomic::Ordering::SeqCst) {
                s.metadata
                    .annotations
                    .get_or_insert_with(std::collections::BTreeMap::new)
                    .insert("example.com/injected".to_owned(), "x".to_owned());
            }
            Ok(())
        }
    }

    /// F-251: counts [`crate::auth::InternalWriteAudit::legacy_stamp_abandoned`].
    struct AbandonCount(Arc<core::sync::atomic::AtomicUsize>);

    impl crate::auth::InternalWriteAudit for AbandonCount {
        fn record(&self, _write: crate::auth::InternalWrite) {}

        fn legacy_stamp_abandoned(&self, _namespace: &str, _name: &str) {
            self.0.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        }
    }

    /// F-251 (rc7 Astra RC7-10): the last-used stamp may change its label
    /// and nothing else. A mutating admission change makes it abandon the
    /// write uncommitted (the Secret keeps its resourceVersion, gets neither
    /// the injected annotation nor the label) with the backoff kept armed;
    /// admission that changes nothing lets the stamp through.
    #[tokio::test]
    async fn legacy_stamp_is_abandoned_when_admission_changes_the_secret() {
        use std::time::{Duration, UNIX_EPOCH};

        use crate::auth::{LEGACY_STAMP_BACKOFF, LegacySecretUse};

        let mutate = Arc::new(core::sync::atomic::AtomicBool::new(true));
        let seen = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let abandoned = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let pipe = ApiPipeline::new(MvccCacher::new())
            .with_admission_plugin(Arc::new(SecretMutator {
                mutate: Arc::clone(&mutate),
                seen: Arc::clone(&seen),
            }))
            .with_internal_write_audit(Arc::new(AbandonCount(Arc::clone(&abandoned))));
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
        let s = Box::pin(pipe.create::<Secret>(
            "demo",
            Secret {
                metadata: ObjectMeta {
                    name: "tok".to_owned(),
                    namespace: "demo".to_owned(),
                    ..ObjectMeta::default()
                },
                ..Secret::default()
            },
            &opts,
        ))
        .await
        .expect("secret");
        let used = LegacySecretUse {
            namespace: "demo".to_owned(),
            name: "tok".to_owned(),
            uid: s.metadata.uid.clone(),
            ..LegacySecretUse::default()
        };
        let t0 = UNIX_EPOCH + Duration::from_secs(1_765_065_599);
        let stamped = pipe.mark_legacy_token_used(&used, t0).await;
        assert!(
            matches!(stamped, Ok(false)),
            "abandoned, not an error: {stamped:?}"
        );
        assert_eq!(seen.load(core::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            abandoned.load(core::sync::atomic::Ordering::SeqCst),
            1,
            "reported to the operator"
        );
        let live = pipe.lookup::<Secret>("demo", "tok").await.unwrap().unwrap();
        assert_eq!(
            live.metadata.resource_version, s.metadata.resource_version,
            "nothing committed"
        );
        assert_eq!(live.metadata.annotations, s.metadata.annotations);
        assert_eq!(live.metadata.labels, s.metadata.labels);
        // The backoff stays armed: no retry through the same admission.
        let again = pipe
            .mark_legacy_token_used(&used, t0 + Duration::from_secs(1))
            .await;
        assert!(matches!(again, Ok(false)), "{again:?}");
        assert_eq!(seen.load(core::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            abandoned.load(core::sync::atomic::Ordering::SeqCst),
            1,
            "once per Secret per backoff"
        );
        // Admission that changes nothing: the stamp (its label only) lands.
        mutate.store(false, core::sync::atomic::Ordering::SeqCst);
        let later = t0 + LEGACY_STAMP_BACKOFF + Duration::from_secs(1);
        assert!(
            pipe.mark_legacy_token_used(&used, later)
                .await
                .expect("mark")
        );
        let live = pipe.lookup::<Secret>("demo", "tok").await.unwrap().unwrap();
        assert!(
            live.metadata
                .labels
                .as_ref()
                .is_some_and(|l| l.contains_key(rk_authn::LEGACY_TOKEN_LAST_USED_LABEL))
        );
        assert_eq!(live.metadata.annotations, s.metadata.annotations);
    }

    /// F-225: an in-memory store whose writes (`txn` / `batch_txn`) are
    /// counted and, per `mode`, pass ([`STAMP_OK`]), fail transiently
    /// ([`STAMP_FAIL`]) or never answer ([`STAMP_HANG`]).
    struct StampFaultStore {
        inner: MvccCacher,
        mode: Arc<core::sync::atomic::AtomicU8>,
        writes: Arc<core::sync::atomic::AtomicUsize>,
    }

    const STAMP_OK: u8 = 0;
    const STAMP_FAIL: u8 = 1;
    const STAMP_HANG: u8 = 2;

    impl StampFaultStore {
        async fn write_gate(&self) -> Result<(), rk_store_api::StoreError> {
            self.writes
                .fetch_add(1, core::sync::atomic::Ordering::SeqCst);
            match self.mode.load(core::sync::atomic::Ordering::SeqCst) {
                STAMP_FAIL => Err(rk_store_api::StoreError::Transient(
                    "injected stamp write failure",
                )),
                STAMP_HANG => core::future::pending().await,
                _ => Ok(()),
            }
        }
    }

    impl rk_store_api::KvStore for StampFaultStore {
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
            self.inner.list_page(prefix, start_after, limit, at).await
        }

        async fn txn(
            &self,
            req: rk_store_api::TxnRequest,
        ) -> Result<rk_store_api::TxnOutcome, rk_store_api::StoreError> {
            self.write_gate().await?;
            self.inner.txn(req).await
        }

        async fn batch_txn(
            &self,
            req: rk_store_api::BatchTxnRequest,
        ) -> Result<rk_store_api::BatchTxnResponse, rk_store_api::StoreError> {
            self.write_gate().await?;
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

        fn subscribe_prefixes_from_or_future(
            &self,
            prefixes: &[&[u8]],
            from_rev: rk_store_api::Revision,
        ) -> Result<Self::Watch, rk_store_api::StoreError> {
            self.inner
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
        }
    }

    /// F-225: records the server's own writes.
    #[derive(Default)]
    struct RecordedWrites(std::sync::Mutex<Vec<crate::auth::InternalWrite>>);

    impl crate::auth::InternalWriteAudit for RecordedWrites {
        fn record(&self, write: crate::auth::InternalWrite) {
            self.0.lock().unwrap().push(write);
        }
    }

    impl RecordedWrites {
        fn codes(&self) -> Vec<u16> {
            self.0
                .lock()
                .unwrap()
                .iter()
                .map(|w| w.status_code)
                .collect()
        }
    }

    /// F-225 fixture: a pipeline over a [`StampFaultStore`] (writes passing)
    /// with Secret `demo/tok` and an [`RecordedWrites`] audit sink:
    /// `(pipeline, mode, write count since setup, audit, the Secret's use)`.
    async fn stamp_fault_fixture() -> (
        ApiPipeline<StampFaultStore>,
        Arc<core::sync::atomic::AtomicU8>,
        Arc<core::sync::atomic::AtomicUsize>,
        Arc<RecordedWrites>,
        crate::auth::LegacySecretUse,
    ) {
        let mode = Arc::new(core::sync::atomic::AtomicU8::new(STAMP_OK));
        let writes = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let audit = Arc::new(RecordedWrites::default());
        let pipe = ApiPipeline::new(StampFaultStore {
            inner: MvccCacher::new(),
            mode: Arc::clone(&mode),
            writes: Arc::clone(&writes),
        })
        .with_internal_write_audit(Arc::clone(&audit) as Arc<dyn crate::auth::InternalWriteAudit>);
        let admin = Identity::new("admin").with_group("system:masters");
        let opts = WriteOpts::new(&admin, false);
        let ns = Namespace {
            metadata: ObjectMeta {
                name: "demo".to_owned(),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        };
        Box::pin(pipe.create::<Namespace>("", ns, &opts))
            .await
            .expect("ns");
        let secret = Secret {
            metadata: ObjectMeta {
                name: "tok".to_owned(),
                namespace: "demo".to_owned(),
                ..ObjectMeta::default()
            },
            ..Secret::default()
        };
        let s = Box::pin(pipe.create::<Secret>("demo", secret, &opts))
            .await
            .expect("secret");
        writes.store(0, core::sync::atomic::Ordering::SeqCst);
        let used = crate::auth::LegacySecretUse {
            namespace: "demo".to_owned(),
            name: "tok".to_owned(),
            uid: s.metadata.uid,
            ..crate::auth::LegacySecretUse::default()
        };
        (pipe, mode, writes, audit, used)
    }

    /// F-225: while stamp writes keep failing (an error, or a write cut off
    /// at the caller's deadline), a Secret's legacy-token requests add at
    /// most one write attempt per [`crate::auth::LEGACY_STAMP_BACKOFF`]
    /// window instead of one (and a bounded wait) per request; a written
    /// stamp re-opens it at once.
    #[tokio::test]
    async fn legacy_stamp_backs_off_after_a_failed_or_abandoned_write() {
        use core::sync::atomic::Ordering::SeqCst;
        use std::time::{Duration, UNIX_EPOCH};

        use crate::auth::LEGACY_STAMP_BACKOFF;

        let (pipe, mode, writes, _audit, used) = Box::pin(stamp_fault_fixture()).await;
        let t0 = UNIX_EPOCH + Duration::from_secs(1_765_022_400); // 2025-12-06T12:00:00Z
        let minute = Duration::from_secs(60);

        mode.store(STAMP_FAIL, SeqCst);
        assert!(pipe.mark_legacy_token_used(&used, t0).await.is_err());
        for i in 1..=8 {
            let now = t0 + minute * i;
            let r = pipe.mark_legacy_token_used(&used, now).await;
            assert!(
                matches!(r, Ok(false)),
                "repeated requests in one window after a failed stamp must add no write \
                 attempt (request {i}: {r:?}, writes {})",
                writes.load(SeqCst)
            );
        }
        assert_eq!(
            writes.load(SeqCst),
            1,
            "repeated requests in one window after a failed stamp must add no write attempt"
        );
        let t1 = t0 + LEGACY_STAMP_BACKOFF;
        assert!(pipe.mark_legacy_token_used(&used, t1).await.is_err());
        assert_eq!(writes.load(SeqCst), 2, "one retry per elapsed window");

        // A stamp abandoned at the caller's deadline arms the backoff too.
        mode.store(STAMP_HANG, SeqCst);
        let t2 = t1 + LEGACY_STAMP_BACKOFF;
        let cut = tokio::time::timeout(
            Duration::from_millis(50),
            pipe.mark_legacy_token_used(&used, t2),
        )
        .await;
        assert!(cut.is_err(), "the hung write is cut off");
        mode.store(STAMP_OK, SeqCst);
        assert!(
            !pipe
                .mark_legacy_token_used(&used, t2 + minute)
                .await
                .expect("skipped")
        );
        assert_eq!(
            writes.load(SeqCst),
            3,
            "a write abandoned at the deadline must arm the backoff"
        );

        // After the window the stamp is written, and a written stamp leaves
        // no backoff behind.
        let t3 = t2 + LEGACY_STAMP_BACKOFF;
        assert!(pipe.mark_legacy_token_used(&used, t3).await.expect("stamp"));
        assert!(
            pipe.mark_legacy_token_used(&used, t3 + minute)
                .await
                .expect("stamp")
        );
    }

    /// F-225: the stamp is the server's own write (upstream: an audited
    /// loopback patch), so each attempt is audited with its real status:
    /// the store error, `504` when abandoned at the caller's deadline, `200`.
    #[tokio::test]
    async fn legacy_stamp_write_is_audited() {
        use core::sync::atomic::Ordering::SeqCst;
        use std::time::{Duration, UNIX_EPOCH};

        use crate::auth::LEGACY_STAMP_BACKOFF;

        let (pipe, mode, _writes, audit, used) = Box::pin(stamp_fault_fixture()).await;
        let t0 = UNIX_EPOCH + Duration::from_secs(1_765_022_400); // 2025-12-06T12:00:00Z
        assert!(
            audit.codes().is_empty(),
            "setup writes are not internal writes"
        );

        mode.store(STAMP_FAIL, SeqCst);
        let err = pipe.mark_legacy_token_used(&used, t0).await.unwrap_err();
        mode.store(STAMP_HANG, SeqCst);
        let t1 = t0 + LEGACY_STAMP_BACKOFF;
        let cut = tokio::time::timeout(
            Duration::from_millis(50),
            pipe.mark_legacy_token_used(&used, t1),
        )
        .await;
        assert!(cut.is_err(), "the hung write is cut off");
        mode.store(STAMP_OK, SeqCst);
        assert!(
            pipe.mark_legacy_token_used(&used, t1 + LEGACY_STAMP_BACKOFF)
                .await
                .expect("stamp")
        );
        assert_eq!(
            audit.codes(),
            vec![err.code(), 504, 200],
            "every internal stamp write must be audited with its status"
        );
        let writes = audit.0.lock().unwrap().clone();
        for w in &writes {
            assert_eq!(
                (w.verb, w.resource, w.namespace.as_str(), w.name.as_str()),
                ("update", "secrets", "demo", "tok")
            );
        }
        assert!(!writes[0].reason.is_empty() && writes[2].reason.is_empty());
    }

    /// A pipeline with namespace `demo`, ServiceAccount `builder` and its
    /// legacy token Secret `builder-token`: `(issuer, pipeline, token)`.
    async fn legacy_token_fixture() -> (
        Arc<ServiceAccountTokenAuthenticator>,
        ApiPipeline<MvccCacher>,
        String,
    ) {
        let issuer = Arc::new(
            ServiceAccountTokenAuthenticator::new(
                "https://kubernetes.default.svc.cluster.local",
                Arc::new(SigningKeyRing::new(SigningKey::generate().expect("key"))),
            )
            .expect("issuer"),
        );
        let pipe = ApiPipeline::new(MvccCacher::new()).with_token_issuer(Arc::clone(&issuer));
        let admin = Identity::new("admin").with_group("system:masters");
        let opts = WriteOpts::new(&admin, false);
        let meta = |ns: &str, name: &str| ObjectMeta {
            name: name.to_owned(),
            namespace: ns.to_owned(),
            ..ObjectMeta::default()
        };
        Box::pin(pipe.create::<Namespace>(
            "",
            Namespace {
                metadata: meta("", "demo"),
                ..Namespace::default()
            },
            &opts,
        ))
        .await
        .expect("ns");
        let sa = Box::pin(pipe.create::<ServiceAccount>(
            "demo",
            ServiceAccount {
                metadata: meta("demo", "builder"),
                ..ServiceAccount::default()
            },
            &opts,
        ))
        .await
        .expect("sa");
        let token = issuer
            .issue_legacy_token("demo", "builder", &sa.metadata.uid, "builder-token")
            .expect("token");
        Box::pin(pipe.create::<Secret>(
            "demo",
            Secret {
                metadata: meta("demo", "builder-token"),
                data: Some(std::collections::BTreeMap::from([(
                    "token".to_owned(),
                    Some(token.as_bytes().to_vec()),
                )])),
                ..Secret::default()
            },
            &opts,
        ))
        .await
        .expect("secret");
        (issuer, pipe, token)
    }

    /// The last-used stamp is best effort and bounded: a store write error
    /// or a stamp that never completes (a stalled commit) neither fails
    /// nor holds up authentication beyond [`crate::LEGACY_STAMP_TIMEOUT`].
    #[tokio::test]
    async fn legacy_token_stamp_failure_or_stall_never_fails_authentication() {
        use core::future::Future;
        use core::pin::Pin;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};

        use rk_api_authentication::{TokenReview, TokenReviewSpec};
        use rk_authn::KubernetesClaims;

        use crate::auth::{BoundFuture, LegacySecretUse, finish_with_live_bound_objects};
        use crate::error::{ApiError, ApiResult};

        struct Faulty<'p> {
            pipe: &'p ApiPipeline<MvccCacher>,
            hang: bool,
            calls: AtomicUsize,
        }
        impl BoundObjectSource for Faulty<'_> {
            fn prefetch<'a>(&'a self, c: &'a KubernetesClaims) -> BoundFuture<'a> {
                self.pipe.prefetch(c)
            }
            fn record_legacy_token_use<'a>(
                &'a self,
                _secret: &'a LegacySecretUse,
            ) -> Pin<Box<dyn Future<Output = ApiResult<()>> + Send + 'a>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.hang {
                    Box::pin(core::future::pending())
                } else {
                    Box::pin(core::future::ready(Err(ApiError::unavailable(
                        "store write failed",
                    ))))
                }
            }
        }

        let (issuer, pipe, token) = Box::pin(legacy_token_fixture()).await;
        let chain = rk_authn::AuthenticatorChain::new().with_service_account(Arc::clone(&issuer));
        for hang in [false, true] {
            let src = Faulty {
                pipe: &pipe,
                hang,
                calls: AtomicUsize::new(0),
            };
            let review = TokenReview {
                spec: TokenReviewSpec {
                    token: token.clone(),
                    ..TokenReviewSpec::default()
                },
                ..TokenReview::default()
            };
            let started = Instant::now();
            let step = chain.token_review_begin(&review, &rk_authn::SystemClock);
            let result = finish_with_live_bound_objects(&chain, &src, step).await;
            let out = rk_authn::token_review_response(&review, result);
            assert!(
                out.status.authenticated,
                "hang={hang}: {}",
                out.status.error
            );
            assert_eq!(
                out.status.user.username,
                "system:serviceaccount:demo:builder"
            );
            assert_eq!(
                src.calls.load(Ordering::SeqCst),
                1,
                "hang={hang}: stamp attempted"
            );
            assert!(
                started.elapsed() < crate::LEGACY_STAMP_TIMEOUT + Duration::from_secs(5),
                "hang={hang}: authentication waited {:?}",
                started.elapsed()
            );
        }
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

    // F-089 forced interleaving: a SECOND publisher of the same `SnapshotStore`
    // (the server's watch-fed RBAC syncer) that loaded its snapshot before the
    // pipeline's RBAC write and publishes after the pipeline's post-write
    // refresh must neither hide a grant nor restore a revoked one.
    #[tokio::test]
    async fn stale_second_publisher_never_regresses_pipeline_rbac_writes() {
        let pipe = build_pipeline().await;
        let store = Arc::clone(pipe.rbac_store.as_ref().expect("rbac store"));
        let admin = Identity::new("admin")
            .with_group("system:masters")
            .with_group("system:authenticated");
        let get = async |id: &Identity| {
            Box::pin(pipe.handle(&get_json("/api/v1/namespaces/demo/configmaps", id)))
                .await
                .into_response()
                .expect("resp")
                .code
        };

        // Syncer pass loaded before the grant commits...
        let (pre_grant, pre_grant_rev) = pipe.rbac_snapshot_with_rev().await.expect("snap");
        let sa_id = grant_cm_reader(&pipe, &admin).await;
        // ...and publishes after the pipeline published the grant: discarded.
        assert!(!store.store_at(Arc::new(pre_grant), pre_grant_rev.get()));
        assert_eq!(get(&sa_id).await, 200, "grant visible on the next request");

        // Same race on the security-relevant side: a revocation.
        let (pre_revoke, pre_revoke_rev) = pipe.rbac_snapshot_with_rev().await.expect("snap");
        let opts = WriteOpts::new(&admin, false);
        Box::pin(pipe.delete::<RoleBinding>("demo", "reader-cm", &DeleteOptions::default(), &opts))
            .await
            .expect("delete rb");
        assert!(!store.store_at(Arc::new(pre_revoke), pre_revoke_rev.get()));
        assert_eq!(get(&sa_id).await, 403, "revoked grant never reappears");
        assert!(store.revision() > Some(pre_revoke_rev.get()));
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
        Box::pin(pipe.delete::<RoleBinding>("demo", "reader-cm", &DeleteOptions::default(), &opts))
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

        fn subscribe_prefixes_from_or_future(
            &self,
            prefixes: &[&[u8]],
            from_rev: rk_store_api::Revision,
        ) -> Result<Self::Watch, rk_store_api::StoreError> {
            self.inner
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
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
        let sa_id = grant_cm_reader(&pipe, &admin).await;

        let r_ok = pipe
            .handle(&get_json("/api/v1/namespaces/demo/configmaps", &sa_id))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_ok.code, 200);

        // Inject transient store failure right before revoking the RoleBinding.
        fail_lists.store(true, core::sync::atomic::Ordering::Release);
        let del_res = Box::pin(pipe.delete::<RoleBinding>(
            "demo",
            "reader-cm",
            &DeleteOptions::default(),
            &opts,
        ))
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
                    json_only: false,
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

    // Upstream `constrained_impersonation.go:123-168` (`req.Header.Get`):
    // - Repeated `Impersonate-User` / `Impersonate-Uid` uses the FIRST value
    //   (no 400 error on duplicates).
    // - Empty `Impersonate-User` with no other impersonation headers is a no-op
    //   (runs as authenticated caller), while empty `Impersonate-User` combined
    //   with `Impersonate-Group` / `Impersonate-Uid` / `Impersonate-Extra-*`
    //   returns 400 Bad Request and never falls back to the caller.
    #[tokio::test]
    async fn http_ingress_impersonate_header_first_value_and_empty_user_rules() {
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

        let send = |raw_headers: &'static str| async move {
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
            String::from_utf8_lossy(&resp).into_owned()
        };

        // Empty Impersonate-User alone: `req.Header.Get` is "", no impersonation.
        let r_empty = send("Impersonate-User: \r\n").await;
        assert!(r_empty.starts_with("HTTP/1.1 201 "), "{r_empty}");
        assert!(
            r_empty.contains("\"username\":\"rustkube-admin\""),
            "{r_empty}"
        );

        // Repeated Impersonate-User: first value ("alice") wins.
        for raw_headers in [
            "Impersonate-User: alice\r\nImpersonate-User: \r\n",
            "Impersonate-User: alice\r\nImpersonate-User: bob\r\n",
        ] {
            let r = send(raw_headers).await;
            assert!(r.starts_with("HTTP/1.1 201 "), "{raw_headers:?}: {r}");
            assert!(r.contains("\"username\":\"alice\""), "{raw_headers:?}: {r}");
            assert!(!r.contains("\"bob\""), "{raw_headers:?}: {r}");
        }

        // Repeated Impersonate-Uid: first value ("u1") wins.
        let r_uid =
            send("Impersonate-User: alice\r\nImpersonate-Uid: u1\r\nImpersonate-Uid: u2\r\n").await;
        assert!(r_uid.starts_with("HTTP/1.1 201 "), "{r_uid}");
        assert!(r_uid.contains("\"username\":\"alice\""), "{r_uid}");
        assert!(r_uid.contains("\"uid\":\"u1\""), "{r_uid}");

        // Empty first Impersonate-User + Impersonate-Group -> 400, never caller.
        for raw_headers in [
            "Impersonate-User: \r\nImpersonate-Group: devs\r\n",
            "Impersonate-User: \r\nImpersonate-User: alice\r\nImpersonate-Group: devs\r\n",
        ] {
            let r = send(raw_headers).await;
            assert!(r.starts_with("HTTP/1.1 400 "), "{raw_headers:?}: {r}");
            assert!(
                !r.contains("rustkube-admin"),
                "must never fall back to caller for {raw_headers:?}: {r}"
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
        let secret = Box::pin(pipe.create::<Secret>(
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
        ))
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

    // R3 P1-1 regression: dropping/cancelling an RBAC delete future mid-await
    // (or hitting an ambiguous storage error) arms `RbacWriteGuard` before the
    // txn is awaited so subsequent `ensure_rbac_fresh()` does NOT take the
    // clean fast path, reloads RBAC from storage, and enforces the revocation.
    // A definitive CAS conflict disarms without marking dirty.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn cancelled_rbac_delete_marks_dirty_and_enforces_revocation() {
        use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::sync::Notify;

        struct AsyncCommitCancelStore {
            inner: MvccCacher,
            list_calls: Arc<AtomicUsize>,
            hang_next_delete: Arc<AtomicBool>,
            fail_next_write: Arc<AtomicBool>,
            conflict_next_write: Arc<AtomicBool>,
            delete_committed: Arc<Notify>,
            release_delete: Arc<Notify>,
        }

        impl rk_store_api::KvStore for AsyncCommitCancelStore {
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
            ) -> Result<
                (Option<rk_store_api::KvEntry>, rk_store_api::Revision),
                rk_store_api::StoreError,
            > {
                self.inner.get(key, at).await
            }

            async fn list_page(
                &self,
                prefix: &[u8],
                start_after: Option<&[u8]>,
                limit: usize,
                at: Option<rk_store_api::Revision>,
            ) -> Result<rk_store_api::ListPage, rk_store_api::StoreError> {
                self.list_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.list_page(prefix, start_after, limit, at).await
            }

            async fn txn(
                &self,
                req: rk_store_api::TxnRequest,
            ) -> Result<rk_store_api::TxnOutcome, rk_store_api::StoreError> {
                if self.conflict_next_write.swap(false, Ordering::AcqRel) {
                    return Ok(rk_store_api::TxnOutcome::Conflict {
                        rev: self.inner.current_revision(),
                        current: None,
                    });
                }
                if self.fail_next_write.swap(false, Ordering::AcqRel) {
                    return Err(rk_store_api::StoreError::Transient(
                        "ambiguous transport error after proposal",
                    ));
                }
                if self.hang_next_delete.swap(false, Ordering::AcqRel) {
                    // Commit the deletion in storage, notify the test, then
                    // pause until released so the caller cancels/drops the
                    // request future while awaiting `store.txn(req)`.
                    let outcome = self.inner.txn(req).await;
                    assert!(
                        matches!(outcome, Ok(rk_store_api::TxnOutcome::Committed { .. })),
                        "expected delete commit in backing store, got: {outcome:?}"
                    );
                    self.delete_committed.notify_one();
                    self.release_delete.notified().await;
                    return outcome;
                }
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

            fn subscribe_prefixes_from_or_future(
                &self,
                prefixes: &[&[u8]],
                from_rev: rk_store_api::Revision,
            ) -> Result<Self::Watch, rk_store_api::StoreError> {
                self.inner
                    .subscribe_prefixes_from_or_future(prefixes, from_rev)
            }
        }

        let list_calls = Arc::new(AtomicUsize::new(0));
        let hang_next_delete = Arc::new(AtomicBool::new(false));
        let fail_next_write = Arc::new(AtomicBool::new(false));
        let conflict_next_write = Arc::new(AtomicBool::new(false));
        let delete_committed = Arc::new(Notify::new());
        let release_delete = Arc::new(Notify::new());
        let backing = AsyncCommitCancelStore {
            inner: MvccCacher::new(),
            list_calls: Arc::clone(&list_calls),
            hang_next_delete: Arc::clone(&hang_next_delete),
            fail_next_write: Arc::clone(&fail_next_write),
            conflict_next_write: Arc::clone(&conflict_next_write),
            delete_committed: Arc::clone(&delete_committed),
            release_delete: Arc::clone(&release_delete),
        };
        let snap_store = Arc::new(SnapshotStore::new(
            RbacObjectCache::with_bootstrap_policy().compile(),
        ));
        let rbac = Arc::new(RbacAuthorizer::new(Arc::clone(&snap_store)));
        let chain =
            AuthorizerChain::with_privileged_group(vec![("rbac".to_owned(), rbac)]).expect("chain");
        let pipe = ApiPipeline::new(backing)
            .with_authorizer(TestRbac(chain))
            .with_rbac_snapshot_store(snap_store)
            .with_auth_apis();

        let admin = Identity::new("admin")
            .with_group("system:masters")
            .with_group("system:authenticated");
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
        let sa_id = grant_cm_reader(&pipe, &admin).await;
        assert!(!pipe.rbac_is_dirty(), "clean after grant");

        let r_before = pipe
            .handle(&get_json("/api/v1/namespaces/demo/configmaps", &sa_id))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_before.code, 200);

        // Definitive CAS conflict on an RBAC write must disarm without marking dirty.
        conflict_next_write.store(true, Ordering::Release);
        let conflict_res = pipe
            .write::<RoleBinding>(
                "reader-cm",
                "/registry/rolebindings/demo/reader-cm",
                rk_store_api::ExpectRev::Any,
                rk_store_api::WriteOp::Delete,
            )
            .await
            .expect("conflict maps to Ok(None)");
        assert!(conflict_res.is_none());
        assert!(
            !pipe.rbac_is_dirty(),
            "definitive CAS conflict must not mark RBAC dirty"
        );

        // Ambiguous storage error on an RBAC write must leave guard armed -> dirty.
        fail_next_write.store(true, Ordering::Release);
        let err_res = pipe
            .write::<RoleBinding>(
                "reader-cm",
                "/registry/rolebindings/demo/reader-cm",
                rk_store_api::ExpectRev::Any,
                rk_store_api::WriteOp::Delete,
            )
            .await;
        assert!(err_res.is_err());
        assert!(
            pipe.rbac_is_dirty(),
            "ambiguous storage error must mark RBAC dirty"
        );
        pipe.ensure_rbac_fresh().await.expect("recover dirty");
        assert!(!pipe.rbac_is_dirty(), "clean after refresh");

        // Now start deleting RoleBinding, wait for backing store commit, and
        // CANCEL/DROP the delete future mid-await so `commit(rev)` never runs!
        hang_next_delete.store(true, Ordering::Release);
        {
            let del_opts = DeleteOptions::default();
            let del_fut = pipe.delete::<RoleBinding>("demo", "reader-cm", &del_opts, &opts);
            tokio::pin!(del_fut);
            tokio::select! {
                _ = &mut del_fut => panic!("delete future should have hung until cancelled"),
                () = delete_committed.notified() => {
                    // Drop `del_fut` here while still awaiting `store.txn(req)`.
                }
            }
        }

        assert!(
            pipe.rbac_is_dirty(),
            "dropping armed RBAC write guard mid-await must mark RBAC dirty"
        );
        let lists_before = list_calls.load(Ordering::SeqCst);
        pipe.ensure_rbac_fresh()
            .await
            .expect("ensure_rbac_fresh must reload RBAC");
        assert!(
            list_calls.load(Ordering::SeqCst) > lists_before,
            "ensure_rbac_fresh must NOT take the clean fast path after cancelled RBAC write"
        );
        assert!(
            pipe.rbac_is_dirty(),
            "while spawned RBAC write task is still in flight, RBAC must stay dirty"
        );
        release_delete.notify_one();
        for _ in 0..100 {
            if pipe.rbac_in_flight_writes() == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(pipe.rbac_in_flight_writes(), 0);
        pipe.ensure_rbac_fresh()
            .await
            .expect("ensure_rbac_fresh clears dirty after in-flight task finishes");
        assert!(
            !pipe.rbac_is_dirty(),
            "dirty state must clear once in-flight task completes and fresh pinned read publishes"
        );

        let r_after = pipe
            .handle(&get_json("/api/v1/namespaces/demo/configmaps", &sa_id))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(
            r_after.code, 403,
            "committed revocation from cancelled RBAC delete must be enforced"
        );
    }

    // R4 P1-1 regression: a cancelled RBAC deletion whose commit is still
    // queued in storage when an intervening `ensure_rbac_fresh()` runs must NOT
    // let that pre-commit refresh clear dirty state. Once the queued deletion
    // later commits in the detached write task, `required_rv` is updated BEFORE
    // `in_flight_writes` drops to 0, so the very next `ensure_rbac_fresh()`
    // reloads RBAC and enforces the revocation.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn cancelled_rbac_delete_committing_after_intervening_refresh_enforces_revocation() {
        use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::sync::Notify;

        struct PausedPreCommitStore {
            inner: MvccCacher,
            list_calls: Arc<AtomicUsize>,
            pause_next_write: Arc<AtomicBool>,
            write_queued: Arc<Notify>,
            allow_commit: Arc<Notify>,
            write_committed: Arc<Notify>,
        }

        impl rk_store_api::KvStore for PausedPreCommitStore {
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
            ) -> Result<
                (Option<rk_store_api::KvEntry>, rk_store_api::Revision),
                rk_store_api::StoreError,
            > {
                self.inner.get(key, at).await
            }

            async fn list_page(
                &self,
                prefix: &[u8],
                start_after: Option<&[u8]>,
                limit: usize,
                at: Option<rk_store_api::Revision>,
            ) -> Result<rk_store_api::ListPage, rk_store_api::StoreError> {
                self.list_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.list_page(prefix, start_after, limit, at).await
            }

            async fn txn(
                &self,
                req: rk_store_api::TxnRequest,
            ) -> Result<rk_store_api::TxnOutcome, rk_store_api::StoreError> {
                if self.pause_next_write.swap(false, Ordering::AcqRel) {
                    // Pause BEFORE committing so the caller can drop its future
                    // and a concurrent refresh can read the pre-commit revision.
                    self.write_queued.notify_one();
                    self.allow_commit.notified().await;
                    let outcome = self.inner.txn(req).await;
                    self.write_committed.notify_one();
                    return outcome;
                }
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

            fn subscribe_prefixes_from_or_future(
                &self,
                prefixes: &[&[u8]],
                from_rev: rk_store_api::Revision,
            ) -> Result<Self::Watch, rk_store_api::StoreError> {
                self.inner
                    .subscribe_prefixes_from_or_future(prefixes, from_rev)
            }
        }

        let list_calls = Arc::new(AtomicUsize::new(0));
        let pause_next_write = Arc::new(AtomicBool::new(false));
        let write_queued = Arc::new(Notify::new());
        let allow_commit = Arc::new(Notify::new());
        let write_committed = Arc::new(Notify::new());
        let backing = PausedPreCommitStore {
            inner: MvccCacher::new(),
            list_calls: Arc::clone(&list_calls),
            pause_next_write: Arc::clone(&pause_next_write),
            write_queued: Arc::clone(&write_queued),
            allow_commit: Arc::clone(&allow_commit),
            write_committed: Arc::clone(&write_committed),
        };
        let snap_store = Arc::new(SnapshotStore::new(
            RbacObjectCache::with_bootstrap_policy().compile(),
        ));
        let rbac = Arc::new(RbacAuthorizer::new(Arc::clone(&snap_store)));
        let chain =
            AuthorizerChain::with_privileged_group(vec![("rbac".to_owned(), rbac)]).expect("chain");
        let pipe = ApiPipeline::new(backing)
            .with_authorizer(TestRbac(chain))
            .with_rbac_snapshot_store(snap_store)
            .with_auth_apis();

        let admin = Identity::new("admin")
            .with_group("system:masters")
            .with_group("system:authenticated");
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
        let sa_id = grant_cm_reader(&pipe, &admin).await;
        assert!(!pipe.rbac_is_dirty(), "clean after grant");

        let r_before = pipe
            .handle(&get_json("/api/v1/namespaces/demo/configmaps", &sa_id))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_before.code, 200);

        // 1. Start RBAC deletion paused BEFORE commit, then cancel/drop the
        //    caller's request future while the store write is still queued.
        pause_next_write.store(true, Ordering::Release);
        {
            let del_opts = DeleteOptions::default();
            let del_fut = pipe.delete::<RoleBinding>("demo", "reader-cm", &del_opts, &opts);
            tokio::pin!(del_fut);
            tokio::select! {
                _ = &mut del_fut => panic!("delete future should pause before commit"),
                () = write_queued.notified() => {
                    // Drop caller's future BEFORE the store commits.
                }
            }
        }
        assert_eq!(pipe.rbac_in_flight_writes(), 1);
        assert!(pipe.rbac_is_dirty());

        // 2. Run `ensure_rbac_fresh()` while the deletion is still queued
        //    (pre-commit). It must refresh from storage (not fast path) AND
        //    must NOT mark RBAC clean while the write is still in flight.
        let lists_during = list_calls.load(Ordering::SeqCst);
        pipe.ensure_rbac_fresh()
            .await
            .expect("ensure_rbac_fresh succeeds while write is queued");
        assert!(
            list_calls.load(Ordering::SeqCst) > lists_during,
            "ensure_rbac_fresh must not take clean fast path while write is in flight"
        );
        assert!(
            pipe.rbac_is_dirty(),
            "pre-commit refresh must NOT clear dirty state while write is still in flight"
        );

        // 3. Unpause and let the detached write task commit the revocation and
        //    finish (handoff from `in_flight_writes > 0` to `required_rv`).
        allow_commit.notify_one();
        write_committed.notified().await;
        for _ in 0..100 {
            if pipe.rbac_in_flight_writes() == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            pipe.rbac_in_flight_writes(),
            0,
            "detached write task should finish after commit"
        );
        assert!(
            pipe.rbac_is_dirty(),
            "committed revocation revision must keep RBAC dirty after in_flight_writes drops to 0"
        );

        // 4. The very next `ensure_rbac_fresh()` must reload RBAC and enforce
        //    the revocation (`403`).
        let lists_after = list_calls.load(Ordering::SeqCst);
        pipe.ensure_rbac_fresh()
            .await
            .expect("ensure_rbac_fresh reloads post-commit RBAC");
        assert!(
            list_calls.load(Ordering::SeqCst) > lists_after,
            "ensure_rbac_fresh must reload RBAC after delayed commit"
        );
        assert!(
            !pipe.rbac_is_dirty(),
            "clean once post-commit snapshot published"
        );

        let r_after = pipe
            .handle(&get_json("/api/v1/namespaces/demo/configmaps", &sa_id))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(
            r_after.code, 403,
            "revocation committed after intervening refresh must be enforced"
        );
    }

    // R3 P1-2 regression: `ApiPipeline::refresh_rbac_snapshot()` (used by
    // harness `POST /rbac/sync`) reads at one pinned revision and passes
    // through the monotonic `RbacSyncState` gate so an older snapshot read can
    // never overwrite a newer published revision.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn refresh_rbac_snapshot_enforces_monotonic_revision_gate() {
        use core::sync::atomic::{AtomicBool, Ordering};
        use tokio::sync::Notify;

        struct PausingListStore {
            inner: MvccCacher,
            pause_once: Arc<AtomicBool>,
            paused: Arc<Notify>,
            resume: Arc<Notify>,
        }

        impl rk_store_api::KvStore for PausingListStore {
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
            ) -> Result<
                (Option<rk_store_api::KvEntry>, rk_store_api::Revision),
                rk_store_api::StoreError,
            > {
                self.inner.get(key, at).await
            }

            async fn list_page(
                &self,
                prefix: &[u8],
                start_after: Option<&[u8]>,
                limit: usize,
                at: Option<rk_store_api::Revision>,
            ) -> Result<rk_store_api::ListPage, rk_store_api::StoreError> {
                let page = self.inner.list_page(prefix, start_after, limit, at).await?;
                if at.is_some() && self.pause_once.swap(false, Ordering::AcqRel) {
                    self.paused.notify_one();
                    self.resume.notified().await;
                }
                Ok(page)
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

            fn subscribe_prefixes_from_or_future(
                &self,
                prefixes: &[&[u8]],
                from_rev: rk_store_api::Revision,
            ) -> Result<Self::Watch, rk_store_api::StoreError> {
                self.inner
                    .subscribe_prefixes_from_or_future(prefixes, from_rev)
            }
        }

        let pause_once = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let backing = PausingListStore {
            inner: MvccCacher::new(),
            pause_once: Arc::clone(&pause_once),
            paused: Arc::clone(&paused),
            resume: Arc::clone(&resume),
        };
        let snap_store = Arc::new(SnapshotStore::new(
            RbacObjectCache::with_bootstrap_policy().compile(),
        ));
        let rbac = Arc::new(RbacAuthorizer::new(Arc::clone(&snap_store)));
        let chain =
            AuthorizerChain::with_privileged_group(vec![("rbac".to_owned(), rbac)]).expect("chain");
        let pipe = Arc::new(
            ApiPipeline::new(backing)
                .with_authorizer(TestRbac(chain))
                .with_rbac_snapshot_store(Arc::clone(&snap_store))
                .with_auth_apis(),
        );
        let admin = Identity::new("admin")
            .with_group("system:masters")
            .with_group("system:authenticated");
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
        let sa_id = grant_cm_reader(&pipe, &admin).await;

        // Start a `/rbac/sync` refresh that reads at the pre-revocation
        // revision and pauses before publishing.
        pause_once.store(true, Ordering::Release);
        let pipe_sync = Arc::clone(&pipe);
        let sync_task = tokio::spawn(async move { pipe_sync.refresh_rbac_snapshot().await });
        paused.notified().await;

        // While the older sync is paused, publish a strictly newer revoked
        // snapshot into `RbacSyncState`.
        let newer_rev = rk_store_api::Revision(pipe.store().current_revision().get() + 10);
        let revoked_snap = RbacObjectCache::with_bootstrap_policy().compile();
        assert!(pipe.publish_rbac_snapshot(revoked_snap, newer_rev));
        let gen_after_revoke = snap_store.generation();

        // Resume the older refresh -> monotonic gate must reject overwriting
        // the newer revoked snapshot!
        resume.notify_one();
        sync_task
            .await
            .expect("join")
            .expect("refresh completes cleanly");
        assert_eq!(
            snap_store.generation(),
            gen_after_revoke,
            "older refresh_rbac_snapshot must not overwrite a newer published revision"
        );
        let r_revoked =
            Box::pin(pipe.handle(&get_json("/api/v1/namespaces/demo/configmaps", &sa_id)))
                .await
                .into_response()
                .expect("resp");
        assert_eq!(
            r_revoked.code, 403,
            "revoked permission must stay denied after stale refresh_rbac_snapshot"
        );
    }

    // R3 P1-4 regression: `TokenReview` invokes
    // `ChainAuthenticator::authenticate_token_with_audiences` directly using
    // `ChainAuthenticator`'s own `BoundObjectSource` (not the serving
    // pipeline's store), so HTTPS and `TokenReview` always agree when the two
    // bound-object sources diverge.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn token_review_uses_chain_authenticator_bound_object_source() {
        use core::sync::atomic::{AtomicBool, Ordering};

        struct ToggleBoundSource {
            allow_live: Arc<AtomicBool>,
            sa_uid: String,
            secret_uid: String,
        }

        impl crate::auth::BoundObjectSource for ToggleBoundSource {
            fn prefetch<'a>(
                &'a self,
                claims: &'a rk_authn::KubernetesClaims,
            ) -> crate::auth::BoundFuture<'a> {
                Box::pin(async move {
                    let mut out = BoundObjects::default();
                    if self.allow_live.load(Ordering::Acquire) {
                        out.insert(
                            BoundObjectKind::ServiceAccount,
                            &claims.namespace,
                            &claims.serviceaccount.name,
                            rk_authn::BoundObjectRecord::new(self.sa_uid.clone()),
                        );
                        if let Some(sec) = &claims.secret {
                            out.insert(
                                BoundObjectKind::Secret,
                                &claims.namespace,
                                &sec.name,
                                rk_authn::BoundObjectRecord::new(self.secret_uid.clone()),
                            );
                        }
                    }
                    Ok(out)
                })
            }
        }

        let key = SigningKey::generate().expect("key");
        let issuer = Arc::new(
            ServiceAccountTokenAuthenticator::new(
                "https://kubernetes.default.svc.cluster.local",
                Arc::new(SigningKeyRing::new(key)),
            )
            .expect("issuer"),
        );
        let auth_chain =
            rk_authn::AuthenticatorChain::new().with_service_account(Arc::clone(&issuer));

        let pipe = ApiPipeline::new(MvccCacher::new())
            .with_token_issuer(Arc::clone(&issuer))
            .with_auth_apis();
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
        let sa = pipe
            .create::<ServiceAccount>(
                "demo",
                ServiceAccount {
                    metadata: ObjectMeta {
                        name: "bound-sa".to_owned(),
                        namespace: "demo".to_owned(),
                        ..ObjectMeta::default()
                    },
                    ..ServiceAccount::default()
                },
                &opts,
            )
            .await
            .expect("sa");
        let secret = Box::pin(pipe.create::<Secret>(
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
        ))
        .await
        .expect("secret");

        // Issue a Secret-bound token while both objects exist in `pipe`'s store.
        let tr_body = serde_json::json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenRequest",
            "spec": {
                "expirationSeconds": 600,
                "boundObjectRef": {
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "name": secret.metadata.name,
                    "uid": secret.metadata.uid
                }
            }
        })
        .to_string();
        let r_tr = pipe
            .handle(&post_json(
                "/api/v1/namespaces/demo/serviceaccounts/bound-sa/token",
                tr_body.as_bytes(),
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_tr.code, 201);
        let tr_json: serde_json::Value = serde_json::from_slice(&r_tr.body).expect("json");
        let token = tr_json["status"]["token"].as_str().expect("token");

        // Attach a `ChainAuthenticator` whose `BoundObjectSource` reports the
        // bound objects missing even though `pipe`'s own store still holds them.
        let allow_live = Arc::new(AtomicBool::new(false));
        let custom_source: Arc<dyn BoundObjectSource> = Arc::new(ToggleBoundSource {
            allow_live: Arc::clone(&allow_live),
            sa_uid: sa.metadata.uid.clone(),
            secret_uid: secret.metadata.uid.clone(),
        });
        let chain_authn = Arc::new(crate::auth::ChainAuthenticator::new(
            auth_chain,
            custom_source,
        ));
        let pipe = pipe.with_chain_authenticator(&chain_authn);

        // HTTPS rejects the token via `ChainAuthenticator`'s BoundObjectSource.
        let bearer = format!("Bearer {token}");
        let creds = crate::auth::Credentials {
            client_cert_chain: &[],
            authorization: Some(&bearer),
            x509_cache: None,
        };
        assert!(
            crate::auth::Authenticator::authenticate(chain_authn.as_ref(), &creds)
                .await
                .is_err(),
            "HTTPS authentication must reject token when ChainAuthenticator's BoundObjectSource marks it missing"
        );

        // `TokenReview` must invoke `ChainAuthenticator::authenticate_token_with_audiences`
        // directly and ALSO return `authenticated: false`!
        let rev_body = serde_json::json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": { "token": token }
        })
        .to_string();
        let r_rev_denied = pipe
            .handle(&post_json(
                "/apis/authentication.k8s.io/v1/tokenreviews",
                rev_body.as_bytes(),
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_rev_denied.code, 201);
        let v_denied: serde_json::Value = serde_json::from_slice(&r_rev_denied.body).expect("json");
        assert!(
            !v_denied["status"]["authenticated"]
                .as_bool()
                .unwrap_or(false),
            "TokenReview must consult ChainAuthenticator's BoundObjectSource, got: {v_denied}"
        );

        // Once `ChainAuthenticator`'s BoundObjectSource reports live matching
        // records, both HTTPS and TokenReview authenticate the token.
        allow_live.store(true, Ordering::Release);
        assert!(
            crate::auth::Authenticator::authenticate(chain_authn.as_ref(), &creds)
                .await
                .is_ok()
        );
        let r_rev_ok = pipe
            .handle(&post_json(
                "/apis/authentication.k8s.io/v1/tokenreviews",
                rev_body.as_bytes(),
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_rev_ok.code, 201);
        let v_ok: serde_json::Value = serde_json::from_slice(&r_rev_ok.body).expect("json");
        assert_eq!(v_ok["status"]["authenticated"], true, "{v_ok}");
        assert_eq!(
            v_ok["status"]["user"]["username"],
            "system:serviceaccount:demo:bound-sa"
        );

        // R4 P1-3 regression: `ApiPipeline` holds `ChainAuthenticator` weakly
        // so dropping the server's `Arc<ChainAuthenticator>` breaks any
        // `ApiPipeline <-> ChainAuthenticator` cycle and fails `TokenReview`
        // closed with 503 instead of leaking the pipeline.
        let weak_authn = Arc::downgrade(&chain_authn);
        drop(chain_authn);
        assert!(
            weak_authn.upgrade().is_none(),
            "ApiPipeline must not hold a strong Arc back to ChainAuthenticator"
        );
        let r_dropped = pipe
            .handle(&post_json(
                "/apis/authentication.k8s.io/v1/tokenreviews",
                rev_body.as_bytes(),
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(
            r_dropped.code, 503,
            "dropped configured token reviewer must fail TokenReview closed with 503"
        );
    }

    // R3 P1-5 regression: full decoded review objects are passed through BOTH
    // mutating and validating admission, and review handlers evaluate the
    // post-mutation admitted spec (e.g., mutated `TokenReview.spec.audiences`
    // and `SubjectAccessReview.spec.resourceAttributes`).
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn review_admission_inspects_and_mutates_full_review_specs() {
        use core::sync::atomic::{AtomicBool, Ordering};

        struct ReviewSpecAdmission {
            mutate_specs: Arc<AtomicBool>,
            seen_variants: Arc<std::sync::Mutex<Vec<&'static str>>>,
        }

        impl crate::admission::AdmissionPlugin for ReviewSpecAdmission {
            fn admit(
                &self,
                _attrs: &rk_admission::AdmissionAttributes,
                obj: &mut AdmissionObject,
                _old: Option<&AdmissionObject>,
            ) -> Result<(), rk_admission::AdmissionError> {
                if !self.mutate_specs.load(Ordering::Acquire) {
                    return Ok(());
                }
                match obj {
                    AdmissionObject::TokenReview(tr) => {
                        tr.spec.audiences = vec!["mutated-audience.example".to_owned()];
                    }
                    AdmissionObject::SubjectAccessReview(sar) => {
                        if let Some(ra) = sar.spec.resource_attributes.as_deref_mut() {
                            if ra.resource == "configmaps" {
                                ra.resource = "pods".to_owned();
                            }
                        }
                    }
                    _ => {}
                }
                Ok(())
            }

            fn validate(
                &self,
                attrs: &rk_admission::AdmissionAttributes,
                obj: &AdmissionObject,
                _old: Option<&AdmissionObject>,
            ) -> Result<(), rk_admission::AdmissionError> {
                let variant = match obj {
                    AdmissionObject::SelfSubjectReview(_) => "SelfSubjectReview",
                    AdmissionObject::TokenReview(_) => "TokenReview",
                    AdmissionObject::SelfSubjectAccessReview(_) => "SelfSubjectAccessReview",
                    AdmissionObject::SelfSubjectRulesReview(_) => "SelfSubjectRulesReview",
                    AdmissionObject::SubjectAccessReview(_) => "SubjectAccessReview",
                    AdmissionObject::LocalSubjectAccessReview(_) => "LocalSubjectAccessReview",
                    _ => "Other",
                };
                self.seen_variants.lock().expect("lock").push(variant);

                if let Some(sar) = obj.as_subject_access_review() {
                    if sar
                        .spec
                        .resource_attributes
                        .as_deref()
                        .is_some_and(|ra| ra.resource == "secrets")
                    {
                        return Err(rk_admission::AdmissionError::forbidden(
                            "ReviewSpecPolicy",
                            rk_api_meta::GroupResource::new(&attrs.gvr.group, &attrs.gvr.resource),
                            &attrs.name,
                            "SubjectAccessReview for secrets is blocked by admission",
                        ));
                    }
                }
                if let Some(tr) = obj.as_token_review() {
                    if tr.spec.audiences.iter().any(|a| a == "forbidden-aud") {
                        return Err(rk_admission::AdmissionError::forbidden(
                            "ReviewSpecPolicy",
                            rk_api_meta::GroupResource::new(&attrs.gvr.group, &attrs.gvr.resource),
                            &attrs.name,
                            "TokenReview audience forbidden-aud is blocked by admission",
                        ));
                    }
                }
                Ok(())
            }
        }

        let mutate_specs = Arc::new(AtomicBool::new(false));
        let seen_variants = Arc::new(std::sync::Mutex::new(Vec::new()));
        let plugin = Arc::new(ReviewSpecAdmission {
            mutate_specs: Arc::clone(&mutate_specs),
            seen_variants: Arc::clone(&seen_variants),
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

        // Issue a valid ServiceAccount token for `demo/reader`.
        let r_tr = pipe
            .handle(&post_json(
                "/api/v1/namespaces/demo/serviceaccounts/reader/token",
                br#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600}}"#,
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_tr.code, 201);
        let tr_json: serde_json::Value = serde_json::from_slice(&r_tr.body).expect("json");
        let token = tr_json["status"]["token"].as_str().expect("token");

        // (a) Validating plugin sees full `spec` on SubjectAccessReview & TokenReview.
        let sar_secrets = br#"{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","spec":{"user":"system:serviceaccount:demo:reader","resourceAttributes":{"namespace":"demo","verb":"list","resource":"secrets"}}}"#;
        let r_sar_blocked = pipe
            .handle(&post_json(
                "/apis/authorization.k8s.io/v1/subjectaccessreviews",
                sar_secrets,
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_sar_blocked.code, 403);
        assert!(
            String::from_utf8_lossy(&r_sar_blocked.body)
                .contains("SubjectAccessReview for secrets is blocked by admission")
        );

        let tr_forbidden_aud = serde_json::json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": { "token": token, "audiences": ["forbidden-aud"] }
        })
        .to_string();
        let r_tr_blocked = pipe
            .handle(&post_json(
                "/apis/authentication.k8s.io/v1/tokenreviews",
                tr_forbidden_aud.as_bytes(),
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_tr_blocked.code, 403);
        assert!(
            String::from_utf8_lossy(&r_tr_blocked.body)
                .contains("TokenReview audience forbidden-aud is blocked by admission")
        );

        // Baseline without mutation: SAR for `configmaps` is allowed; TokenReview succeeds.
        let sar_cm = br#"{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","spec":{"user":"system:serviceaccount:demo:reader","resourceAttributes":{"namespace":"demo","verb":"list","resource":"configmaps"}}}"#;
        let r_sar_ok = pipe
            .handle(&post_json(
                "/apis/authorization.k8s.io/v1/subjectaccessreviews",
                sar_cm,
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_sar_ok.code, 201);
        let v_sar_ok: serde_json::Value = serde_json::from_slice(&r_sar_ok.body).expect("json");
        assert_eq!(v_sar_ok["status"]["allowed"], true, "{v_sar_ok}");

        let tr_ok = serde_json::json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": { "token": token }
        })
        .to_string();
        let r_tr_ok = pipe
            .handle(&post_json(
                "/apis/authentication.k8s.io/v1/tokenreviews",
                tr_ok.as_bytes(),
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_tr_ok.code, 201);
        let v_tr_ok: serde_json::Value = serde_json::from_slice(&r_tr_ok.body).expect("json");
        assert_eq!(v_tr_ok["status"]["authenticated"], true, "{v_tr_ok}");

        // (b) Enable mutating plugin: SAR resource `configmaps` -> `pods` (denied),
        // TokenReview audiences -> `["mutated-audience.example"]` (unauthenticated).
        mutate_specs.store(true, Ordering::Release);

        let r_sar_mut = pipe
            .handle(&post_json(
                "/apis/authorization.k8s.io/v1/subjectaccessreviews",
                sar_cm,
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_sar_mut.code, 201);
        let v_sar_mut: serde_json::Value = serde_json::from_slice(&r_sar_mut.body).expect("json");
        assert_eq!(
            v_sar_mut["spec"]["resourceAttributes"]["resource"], "pods",
            "mutated SAR spec must be preserved: {v_sar_mut}"
        );
        assert_eq!(
            v_sar_mut["status"]["allowed"], false,
            "SAR handler must evaluate post-mutation resourceAttributes (pods = denied): {v_sar_mut}"
        );

        let r_tr_mut = pipe
            .handle(&post_json(
                "/apis/authentication.k8s.io/v1/tokenreviews",
                tr_ok.as_bytes(),
                &admin,
            ))
            .await
            .into_response()
            .expect("resp");
        assert_eq!(r_tr_mut.code, 201);
        let v_tr_mut: serde_json::Value = serde_json::from_slice(&r_tr_mut.body).expect("json");
        assert_eq!(
            v_tr_mut["spec"]["audiences"],
            serde_json::json!(["mutated-audience.example"]),
            "mutated TokenReview audiences must be preserved: {v_tr_mut}"
        );
        assert!(
            !v_tr_mut["status"]["authenticated"]
                .as_bool()
                .unwrap_or(false),
            "TokenReview handler must evaluate post-mutation audiences: {v_tr_mut}"
        );

        // Verify all 6 virtual review kinds arrive as full typed AdmissionObject variants.
        mutate_specs.store(false, Ordering::Release);
        seen_variants.lock().expect("lock").clear();
        for (target, body, expected_variant) in [
            (
                "/apis/authentication.k8s.io/v1/selfsubjectreviews",
                br#"{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}"#.as_slice(),
                "SelfSubjectReview",
            ),
            (
                "/apis/authentication.k8s.io/v1/tokenreviews",
                tr_ok.as_bytes(),
                "TokenReview",
            ),
            (
                "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
                br#"{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview","spec":{"resourceAttributes":{"namespace":"demo","verb":"list","resource":"configmaps"}}}"#.as_slice(),
                "SelfSubjectAccessReview",
            ),
            (
                "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
                br#"{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectRulesReview","spec":{"namespace":"demo"}}"#.as_slice(),
                "SelfSubjectRulesReview",
            ),
            (
                "/apis/authorization.k8s.io/v1/subjectaccessreviews",
                sar_cm.as_slice(),
                "SubjectAccessReview",
            ),
            (
                "/apis/authorization.k8s.io/v1/namespaces/demo/localsubjectaccessreviews",
                br#"{"apiVersion":"authorization.k8s.io/v1","kind":"LocalSubjectAccessReview","metadata":{"namespace":"demo"},"spec":{"user":"alice","resourceAttributes":{"namespace":"demo","verb":"list","resource":"configmaps"}}}"#.as_slice(),
                "LocalSubjectAccessReview",
            ),
        ] {
            let r = pipe
                .handle(&post_json(target, body, &admin))
                .await
                .into_response()
                .expect("resp");
            assert_eq!(r.code, 201, "expected 201 for {target}");
            assert_eq!(
                seen_variants.lock().expect("lock").last().copied(),
                Some(expected_variant),
                "expected typed AdmissionObject::{expected_variant} for {target}"
            );
        }
    }

    #[tokio::test]
    async fn authorize_request_preserves_namespace_for_crd_in_auth_groups() {
        let pipe = build_pipeline().await.with_crds();
        let admin = Identity::new("admin").with_group("system:masters");

        let crd_body = br#"{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"widgets.authentication.k8s.io"},"spec":{"group":"authentication.k8s.io","scope":"Namespaced","names":{"plural":"widgets","singular":"widget","kind":"Widget","listKind":"WidgetList"},"versions":[{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object","properties":{"spec":{"type":"object","x-kubernetes-preserve-unknown-fields":true}}}}}]}}"#;
        let crd_resp = pipe
            .handle(&post_json(
                "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
                crd_body,
                &admin,
            ))
            .await
            .into_response()
            .expect("create CRD resp");
        assert_eq!(
            crd_resp.code,
            201,
            "create CRD failed: {}",
            String::from_utf8_lossy(&crd_resp.body)
        );

        let role_body = br#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"widget-editor","namespace":"demo"},"rules":[{"apiGroups":["authentication.k8s.io"],"resources":["widgets"],"verbs":["get","list","create"]}]}"#;
        let role_resp = pipe
            .handle(&post_json(
                "/apis/rbac.authorization.k8s.io/v1/namespaces/demo/roles",
                role_body,
                &admin,
            ))
            .await
            .into_response()
            .expect("create Role resp");
        assert_eq!(role_resp.code, 201);

        let rb_body = br#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"widget-editor-binding","namespace":"demo"},"subjects":[{"kind":"User","name":"widget-user"}],"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"widget-editor"}}"#;
        let rb_resp = pipe
            .handle(&post_json(
                "/apis/rbac.authorization.k8s.io/v1/namespaces/demo/rolebindings",
                rb_body,
                &admin,
            ))
            .await
            .into_response()
            .expect("create RoleBinding resp");
        assert_eq!(rb_resp.code, 201);

        let widget_user = Identity::new("widget-user").with_group("system:authenticated");

        // Pre-body authorization MUST preserve namespace "demo" for the namespaced
        // CRD in `authentication.k8s.io` so the namespace RoleBinding authorizes it.
        pipe.authorize_request(
            Method::Post,
            "/apis/authentication.k8s.io/v1/namespaces/demo/widgets",
            &widget_user,
        )
        .await
        .expect(
            "pre-body authz must preserve namespace for namespaced CRD in authentication.k8s.io",
        );

        pipe.authorize_request(
            Method::Get,
            "/apis/authentication.k8s.io/v1/namespaces/demo/widgets",
            &widget_user,
        )
        .await
        .expect("pre-body authz GET must preserve namespace for namespaced CRD in authentication.k8s.io");

        // Actual dispatch creates and lists the custom resource.
        let cr_body = br#"{"apiVersion":"authentication.k8s.io/v1","kind":"Widget","metadata":{"name":"w1"}}"#;
        let cr_resp = pipe
            .handle(&post_json(
                "/apis/authentication.k8s.io/v1/namespaces/demo/widgets",
                cr_body,
                &widget_user,
            ))
            .await
            .into_response()
            .expect("create CR resp");
        assert_eq!(cr_resp.code, 201);

        // Wrong namespace and cluster-scoped built-in `tokenreviews` remain 403.
        let wrong_ns = pipe
            .authorize_request(
                Method::Get,
                "/apis/authentication.k8s.io/v1/namespaces/other/widgets",
                &widget_user,
            )
            .await
            .expect_err("wrong namespace must be denied");
        assert_eq!(wrong_ns.code(), 403);

        let tr_err = pipe
            .authorize_request(
                Method::Post,
                "/apis/authentication.k8s.io/v1/tokenreviews",
                &widget_user,
            )
            .await
            .expect_err("cluster-scoped tokenreviews must remain denied");
        assert_eq!(tr_err.code(), 403);
    }
}
