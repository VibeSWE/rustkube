//! Pluggable authentication, impersonation and authorization hooks
//! (allow-all by default).
//!
//! * [`ChainAuthenticator`] runs the [`rk_authn::AuthenticatorChain`] with a
//!   **live, UID-aware** [`BoundObjectLookup`]: only when the chain actually
//!   reaches the ServiceAccount JWT authenticator (no higher-priority X.509
//!   client certificate authenticated the request), the objects the token
//!   names (`kubernetes.io` claims: ServiceAccount, Secret, Pod, Node) are
//!   read from storage through a [`BoundObjectSource`] (the
//!   [`ApiPipeline`](crate::ApiPipeline) implements it). Deleting or
//!   recreating (new UID) any bound object therefore revokes the token on
//!   the next request, a storage error fails the token request closed
//!   instead of falling back to "allow", and an extraneous bearer header
//!   can never fail a request a client certificate already authenticated.
//! * [`impersonate`] is upstream `filters.WithImpersonation`: the original
//!   caller must be authorized for verb `impersonate` on `users` (or
//!   `serviceaccounts` in the target namespace), every `groups`, every
//!   `userextras/<key>` value and the `uids` entry **before** the identity
//!   switches; `Impersonate-Uid` / `-Group` / `-Extra-*` without a user is
//!   a `400 Bad Request` (upstream `impersonation.go`).

use core::future::Future;
use core::pin::Pin;
use std::collections::BTreeMap;
use std::sync::Arc;

use base64::Engine as _;
use rk_api_core::{Node, Pod, Secret, ServiceAccount};
use rk_authn::{
    AuthRequest, AuthenticatorChain, BoundObjectKind, BoundObjectLookup, BoundObjectRecord,
    KubernetesClaims, SystemClock,
};
use rk_client_api::Identity;
use rk_store_api::KvStore;

use crate::error::{ApiError, ApiResult, gr};
use crate::pipeline::ApiPipeline;

/// Credentials presented by one HTTP request.
#[derive(Clone, Copy, Debug, Default)]
pub struct Credentials<'a> {
    /// DER client certificate chain (leaf first) from the TLS handshake.
    pub client_cert_chain: &'a [&'a [u8]],
    /// Raw `Authorization` header.
    pub authorization: Option<&'a str>,
}

/// Boxed authentication future.
pub type AuthFuture<'a> = Pin<Box<dyn Future<Output = ApiResult<Identity>> + Send + 'a>>;

/// Boxed `TokenReview` evaluation future.
pub type TokenReviewFuture<'a> =
    Pin<Box<dyn Future<Output = ApiResult<rk_api_authentication::TokenReview>> + Send + 'a>>;

/// Request authenticator.
pub trait Authenticator: Send + Sync {
    /// Resolves the caller, or fails with `401 Unauthorized` (or the
    /// storage error that prevented bound-object validation).
    fn authenticate<'a>(&'a self, creds: &'a Credentials<'a>) -> AuthFuture<'a>;

    /// Evaluates a `authentication.k8s.io/v1` `TokenReview` directly through
    /// this authenticator's verification chain and [`BoundObjectSource`] so
    /// `TokenReview` and HTTPS bearer authentication always agree on
    /// bound-object revocation. Returns `None` when this authenticator does
    /// not evaluate bearer tokens.
    fn review_token<'a>(
        &'a self,
        review: &'a rk_api_authentication::TokenReview,
    ) -> Option<TokenReviewFuture<'a>> {
        let _ = review;
        None
    }

    /// Underlying [`AuthenticatorChain`] used for audience-aware
    /// `authentication.k8s.io/v1` `TokenReview` so `TokenReview` and HTTPS
    /// bearer authentication evaluate the exact same authenticators.
    fn token_review_chain(&self) -> Option<Arc<AuthenticatorChain>> {
        None
    }
}

/// Every request is `system:anonymous`.
#[derive(Clone, Copy, Debug, Default)]
pub struct AnonymousAuthenticator;

impl Authenticator for AnonymousAuthenticator {
    fn authenticate<'a>(&'a self, _creds: &'a Credentials<'a>) -> AuthFuture<'a> {
        Box::pin(async { Ok(Identity::anonymous()) })
    }
}

/// Prefetched, immutable bound-object records for one token validation.
#[derive(Clone, Debug, Default)]
pub struct BoundObjects {
    records: Vec<(BoundObjectKind, String, String, BoundObjectRecord)>,
}

impl BoundObjects {
    /// Records a live object.
    pub fn insert(&mut self, kind: BoundObjectKind, ns: &str, name: &str, rec: BoundObjectRecord) {
        self.records
            .push((kind, ns.to_owned(), name.to_owned(), rec));
    }

    /// Number of live records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// No live records.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

impl BoundObjectLookup for BoundObjects {
    fn get(&self, kind: BoundObjectKind, namespace: &str, name: &str) -> Option<BoundObjectRecord> {
        self.records
            .iter()
            .find(|(k, ns, n, _)| *k == kind && ns == namespace && n == name)
            .map(|(_, _, _, r)| r.clone())
    }
}

/// Boxed bound-object prefetch future.
pub type BoundFuture<'a> = Pin<Box<dyn Future<Output = ApiResult<BoundObjects>> + Send + 'a>>;

/// Live source of the objects a ServiceAccount token is bound to.
pub trait BoundObjectSource: Send + Sync {
    /// Reads the ServiceAccount, Secret, Pod (+ its Node) and Node named by
    /// `claims`. Missing objects are simply absent; any other storage error
    /// is returned (the request fails closed).
    fn prefetch<'a>(&'a self, claims: &'a KubernetesClaims) -> BoundFuture<'a>;
}

/// The `kubernetes.io` claims of an (as yet unverified) JWT bearer token;
/// `None` for anything else (x509, bootstrap tokens, malformed JWTs).
#[must_use]
pub fn peek_bound_claims(authorization: Option<&str>) -> Option<KubernetesClaims> {
    let token = rk_authn::parse_bearer_header(authorization?).ok()?;
    let mut parts = token.split('.');
    let (_, payload, _) = (parts.next()?, parts.next()?, parts.next()?);
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()?;
    let mut v: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    serde_json::from_value(v.get_mut("kubernetes.io")?.take()).ok()
}

/// [`rk_authn::AuthenticatorChain`] adapter (x509 → SA JWT → bootstrap token
/// → optional anonymous) over a live [`BoundObjectSource`].
pub struct ChainAuthenticator {
    chain: Arc<AuthenticatorChain>,
    source: Arc<dyn BoundObjectSource>,
}

impl core::fmt::Debug for ChainAuthenticator {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChainAuthenticator")
            .field("chain", &self.chain)
            .finish_non_exhaustive()
    }
}

impl ChainAuthenticator {
    /// Wraps `chain`; bound ServiceAccount tokens are validated against
    /// `source` (typically the serving [`ApiPipeline`](crate::ApiPipeline)).
    #[must_use]
    pub fn new(chain: AuthenticatorChain, source: Arc<dyn BoundObjectSource>) -> Self {
        Self {
            chain: Arc::new(chain),
            source,
        }
    }

    /// Returns the shared [`AuthenticatorChain`] backing this authenticator.
    #[must_use]
    pub fn authenticator_chain(&self) -> Arc<AuthenticatorChain> {
        Arc::clone(&self.chain)
    }

    /// Evaluates a Kubernetes `authentication.k8s.io/v1`
    /// [`TokenReview`](rk_api_authentication::TokenReview) through the full
    /// audience-aware [`AuthenticatorChain`] (ServiceAccount JWTs and
    /// bootstrap/static bearer tokens) with live bound-object lookup.
    pub async fn authenticate_token_with_audiences(
        &self,
        review: &rk_api_authentication::TokenReview,
    ) -> ApiResult<rk_api_authentication::TokenReview> {
        let bearer = format!("Bearer {}", review.spec.token);
        let bound = match peek_bound_claims(Some(&bearer)) {
            Some(claims) => self.source.prefetch(&claims).await?,
            None => BoundObjects::default(),
        };
        Ok(self.chain.handle_token_review(review, &bound, &SystemClock))
    }
}

impl Authenticator for ChainAuthenticator {
    fn authenticate<'a>(&'a self, creds: &'a Credentials<'a>) -> AuthFuture<'a> {
        Box::pin(async move {
            let req = |authorization_header| AuthRequest {
                client_cert_chain: creds.client_cert_chain,
                authorization_header,
                required_audiences: &[],
            };
            // X.509 runs first in the chain and never consults bound
            // objects: a valid client certificate authenticates without the
            // bearer header being looked at, let alone its bound objects
            // being read from storage.
            if let Some(leaf) = creds.client_cert_chain.first() {
                if let Ok(o) =
                    self.chain
                        .authenticate(&req(None), &BoundObjects::default(), &SystemClock)
                {
                    return Ok(stamp_client_cert(o.identity, Some(leaf)));
                }
            }
            // The SA JWT authenticator is next: only now is the live,
            // UID-aware bound-object lookup performed.
            let bound = match peek_bound_claims(creds.authorization) {
                Some(claims) => self.source.prefetch(&claims).await?,
                None => BoundObjects::default(),
            };
            // Upstream `DefaultUnauthorized` never leaks internal JWT/cert failure
            // details to unauthenticated callers.
            self.chain
                .authenticate(&req(creds.authorization), &bound, &SystemClock)
                .map(|o| stamp_client_cert(o.identity, None))
                .map_err(|_auth_err| ApiError::unauthorized("Unauthorized"))
        })
    }

    fn review_token<'a>(
        &'a self,
        review: &'a rk_api_authentication::TokenReview,
    ) -> Option<TokenReviewFuture<'a>> {
        Some(Box::pin(self.authenticate_token_with_audiences(review)))
    }

    fn token_review_chain(&self) -> Option<Arc<AuthenticatorChain>> {
        Some(Arc::clone(&self.chain))
    }
}

/// Server-controlled client-certificate identity: an X.509-authenticated
/// caller gets the SHA-256 of its DER `leaf` certificate in
/// `extra[`[`rk_authn::EXTRA_CLIENT_CERT_SHA256`]`]` and the SHA-256 of that
/// certificate's `SubjectPublicKeyInfo` key bytes (the canonical bytes a
/// node-identity claim's `ownerPublicKey` hex-encodes) in
/// `extra[`[`rk_authn::EXTRA_CLIENT_CERT_PUBKEY_SHA256`]`]` (copied onto a
/// CSR's `spec.extra`, they prove WHICH certificate and key pair created
/// the request); any other caller (`leaf = None`) never carries either key.
fn stamp_client_cert(mut identity: Identity, leaf: Option<&&[u8]>) -> Identity {
    identity.extra.remove(rk_authn::EXTRA_CLIENT_CERT_SHA256);
    identity
        .extra
        .remove(rk_authn::EXTRA_CLIENT_CERT_PUBKEY_SHA256);
    if let Some(der) = leaf {
        identity.extra.insert(
            rk_authn::EXTRA_CLIENT_CERT_SHA256.to_owned(),
            vec![rk_authn::sha256_hex(der)],
        );
        // The X.509 authenticator already parsed (and verified) this leaf;
        // an unparseable one simply carries no key digest (fails closed).
        if let Ok(cert) = rk_authn::parse_certificate(der) {
            identity.extra.insert(
                rk_authn::EXTRA_CLIENT_CERT_PUBKEY_SHA256.to_owned(),
                vec![rk_authn::public_key_sha256_hex(&cert.subject_public_key)],
            );
        }
    }
    identity
}

/// The `UserInfo.extra` keys only X.509 authentication may stamp.
const SERVER_STAMPED_EXTRA: [&str; 2] = [
    rk_authn::EXTRA_CLIENT_CERT_SHA256,
    rk_authn::EXTRA_CLIENT_CERT_PUBKEY_SHA256,
];

pub(crate) fn bound_record(m: &rk_api_meta::ObjectMeta) -> BoundObjectRecord {
    let mut r = BoundObjectRecord::new(m.uid.clone());
    r.deletion_timestamp = m.deletion_timestamp.map(|t| t.unix_seconds());
    r
}

impl<S: KvStore> BoundObjectSource for ApiPipeline<S> {
    fn prefetch<'a>(&'a self, c: &'a KubernetesClaims) -> BoundFuture<'a> {
        Box::pin(async move {
            let mut out = BoundObjects::default();
            let ns = c.namespace.as_str();
            let sa_name = c.serviceaccount.name.as_str();
            if let Some(sa) = self.lookup::<ServiceAccount>(ns, sa_name).await? {
                out.insert(
                    BoundObjectKind::ServiceAccount,
                    ns,
                    sa_name,
                    bound_record(&sa.metadata),
                );
            }
            if let Some(s) = &c.secret {
                if let Some(o) = self.lookup::<Secret>(ns, &s.name).await? {
                    out.insert(
                        BoundObjectKind::Secret,
                        ns,
                        &s.name,
                        bound_record(&o.metadata),
                    );
                }
            }
            if let Some(p) = &c.pod {
                if let Some(pod) = self.lookup::<Pod>(ns, &p.name).await? {
                    let mut r = bound_record(&pod.metadata)
                        .with_service_account_name(pod.spec.service_account_name.clone());
                    if !pod.spec.node_name.is_empty() {
                        let node_uid = self
                            .lookup::<Node>("", &pod.spec.node_name)
                            .await?
                            .map(|n| n.metadata.uid);
                        r = r.with_node(pod.spec.node_name.clone(), node_uid);
                    }
                    out.insert(BoundObjectKind::Pod, ns, &p.name, r);
                }
            }
            if let Some(n) = &c.node {
                if let Some(node) = self.lookup::<Node>("", &n.name).await? {
                    out.insert(
                        BoundObjectKind::Node,
                        "",
                        &n.name,
                        bound_record(&node.metadata),
                    );
                }
            }
            Ok(out)
        })
    }
}

// ---------------------------------------------------------------------------
// Impersonation
// ---------------------------------------------------------------------------

/// `Impersonate-User` header.
pub const IMPERSONATE_USER: &str = "impersonate-user";
/// `Impersonate-Uid` header.
pub const IMPERSONATE_UID: &str = "impersonate-uid";
/// `Impersonate-Group` header (repeatable).
pub const IMPERSONATE_GROUP: &str = "impersonate-group";
/// `Impersonate-Extra-<key>` header prefix (repeatable).
pub const IMPERSONATE_EXTRA_PREFIX: &str = "impersonate-extra-";

const AUTHENTICATION_GROUP: &str = "authentication.k8s.io";
const ALL_AUTHENTICATED: &str = "system:authenticated";
const ALL_UNAUTHENTICATED: &str = "system:unauthenticated";
const ANONYMOUS: &str = "system:anonymous";

/// A requested impersonation (`Impersonate-*` headers, or the Loopback
/// `RequestContext::impersonate`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImpersonationRequest {
    /// `Impersonate-User` (`""` = absent).
    pub user: String,
    /// `Impersonate-Uid`.
    pub uid: Option<String>,
    /// `Impersonate-Group`.
    pub groups: Vec<String>,
    /// `Impersonate-Extra-<key>` (keys lower-cased and percent-decoded).
    pub extra: BTreeMap<String, Vec<String>>,
}

impl ImpersonationRequest {
    /// Nothing was requested.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.user.is_empty()
            && self.uid.is_none()
            && self.groups.is_empty()
            && self.extra.is_empty()
    }

    /// From a Loopback impersonation identity (empty uid = absent).
    #[must_use]
    pub fn from_identity(id: &Identity) -> Self {
        Self {
            user: id.username.clone(),
            uid: (!id.uid.is_empty()).then(|| id.uid.clone()),
            groups: id.groups.clone(),
            extra: id.extra.clone(),
        }
    }

    /// Adds one header (`name` lower-cased). Returns `Ok(false)` for headers
    /// that are not impersonation headers, and `Err(400 Bad Request)` when a
    /// singleton impersonation header (`Impersonate-User` or
    /// `Impersonate-Uid`) is repeated or `Impersonate-User` is empty so
    /// malformed headers can never silently discard impersonation and fall
    /// back to the un-impersonated caller.
    pub fn add_header(&mut self, name: &str, value: &str) -> ApiResult<bool> {
        match name {
            IMPERSONATE_USER => {
                if !self.user.is_empty() {
                    return Err(ApiError::bad_request(
                        "multiple Impersonate-User headers are not allowed",
                    ));
                }
                if value.is_empty() {
                    return Err(ApiError::bad_request(
                        "Impersonate-User header must not be empty",
                    ));
                }
                value.clone_into(&mut self.user);
            }
            IMPERSONATE_UID => {
                if self.uid.is_some() {
                    return Err(ApiError::bad_request(
                        "multiple Impersonate-Uid headers are not allowed",
                    ));
                }
                self.uid = Some(value.to_owned());
            }
            IMPERSONATE_GROUP => self.groups.push(value.to_owned()),
            _ => {
                let Some(key) = name.strip_prefix(IMPERSONATE_EXTRA_PREFIX) else {
                    return Ok(false);
                };
                self.extra
                    .entry(percent_decode(key).to_lowercase())
                    .or_default()
                    .push(value.to_owned());
            }
        }
        Ok(true)
    }
}

/// `url.PathUnescape` (invalid escapes are kept verbatim).
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let hex = |j: usize| {
            b.get(j)
                .and_then(|h| char::from(*h).to_digit(16))
                .and_then(|d| u8::try_from(d).ok())
        };
        if c == b'%' {
            if let (Some(h), Some(l)) = (hex(i + 1), hex(i + 2)) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Upstream `WithImpersonation`: authorizes every requested attribute for
/// `caller` (verb `impersonate`) and returns the impersonated identity.
pub fn impersonate(
    authz: &dyn Authorizer,
    caller: &Identity,
    req: &ImpersonationRequest,
) -> ApiResult<Identity> {
    if req.user.is_empty() {
        // Upstream `impersonation.go`: `responsewriters.BadRequest`.
        return Err(ApiError::bad_request(
            "requested impersonation of uid, groups or extra without impersonating a user",
        ));
    }
    if let Some(key) = SERVER_STAMPED_EXTRA
        .into_iter()
        .find(|k| req.extra.contains_key(*k))
    {
        // Server-controlled: only X.509 authentication stamps them.
        return Err(ApiError::bad_request(format!(
            "user extra {key:?} is set by client-certificate authentication and cannot be \
             impersonated"
        )));
    }
    let probe = Identity {
        username: req.user.clone(),
        ..Identity::default()
    };
    let sa = probe.service_account_parts();
    let allow = |group: &str, resource: &str, sub: &str, ns: &str, name: &str| {
        check(
            authz,
            &AuthzAttributes {
                identity: caller,
                verb: "impersonate",
                resource_request: true,
                api_group: group,
                resource,
                subresource: sub,
                namespace: ns,
                name,
                path: "",
            },
        )
    };
    match sa {
        Some((ns, name)) => allow("", "serviceaccounts", "", ns, name)?,
        None => allow("", "users", "", "", &req.user)?,
    }
    for g in &req.groups {
        allow("", "groups", "", "", g)?;
    }
    for (k, vs) in &req.extra {
        for v in vs {
            allow(AUTHENTICATION_GROUP, "userextras", k, "", v)?;
        }
    }
    if let Some(uid) = &req.uid {
        allow(AUTHENTICATION_GROUP, "uids", "", "", uid)?;
    }
    let mut groups = req.groups.clone();
    if let (Some((ns, _)), true) = (sa, groups.is_empty()) {
        groups.push("system:serviceaccounts".to_owned());
        groups.push(format!("system:serviceaccounts:{ns}"));
    }
    if req.user == ANONYMOUS {
        if !groups.iter().any(|g| g == ALL_UNAUTHENTICATED) {
            groups.push(ALL_UNAUTHENTICATED.to_owned());
        }
    } else if !groups
        .iter()
        .any(|g| g == ALL_AUTHENTICATED || g == ALL_UNAUTHENTICATED)
    {
        groups.push(ALL_AUTHENTICATED.to_owned());
    }
    Ok(Identity {
        username: req.user.clone(),
        uid: req.uid.clone().unwrap_or_default(),
        groups,
        extra: req.extra.clone(),
    })
}

// ---------------------------------------------------------------------------
// Authorization
// ---------------------------------------------------------------------------

/// `authorizer.Attributes` of one request.
#[derive(Clone, Copy, Debug)]
pub struct AuthzAttributes<'a> {
    /// Caller.
    pub identity: &'a Identity,
    /// Kubernetes verb (`get`, `list`, `watch`, `create`, ...).
    pub verb: &'a str,
    /// Resource request (vs. non-resource URL).
    pub resource_request: bool,
    /// API group.
    pub api_group: &'a str,
    /// Plural resource.
    pub resource: &'a str,
    /// Subresource.
    pub subresource: &'a str,
    /// Namespace.
    pub namespace: &'a str,
    /// Object name.
    pub name: &'a str,
    /// Request path (non-resource requests).
    pub path: &'a str,
}

/// Authorization decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Allowed.
    Allow,
    /// Denied with a reason.
    Deny(String),
}

/// Request authorizer.
pub trait Authorizer: Send + Sync {
    /// Decides one request.
    fn authorize(&self, attrs: &AuthzAttributes<'_>) -> Decision;

    /// Cold-path authorization explanation used by access-review APIs
    /// (`SubjectAccessReview` / `SelfSubjectAccessReview` /
    /// `LocalSubjectAccessReview`). Defaults to delegating to [`Self::authorize`].
    fn explain_authz(&self, attrs: &AuthzAttributes<'_>) -> rk_authz::AuthorizerResult {
        match self.authorize(attrs) {
            Decision::Allow => rk_authz::AuthorizerResult::bare(rk_authz::Decision::Allow),
            Decision::Deny(reason) => rk_authz::AuthorizerResult {
                decision: rk_authz::Decision::Deny,
                reason,
                error: String::new(),
            },
        }
    }

    /// Enumerates rules granted to `identity` in `namespace` for
    /// `SelfSubjectRulesReview`. Defaults to an incomplete listing.
    fn rules_for(&self, _identity: &Identity, _namespace: &str) -> rk_authz::RuleResolution {
        rk_authz::RuleResolution {
            incomplete: true,
            error: String::from("authorizer does not support user rule resolution"),
            ..rk_authz::RuleResolution::default()
        }
    }
}

/// Allows everything.
#[derive(Clone, Copy, Debug, Default)]
pub struct AlwaysAllow;

impl Authorizer for AlwaysAllow {
    fn authorize(&self, _attrs: &AuthzAttributes<'_>) -> Decision {
        Decision::Allow
    }

    fn rules_for(&self, identity: &Identity, namespace: &str) -> rk_authz::RuleResolution {
        rk_authz::Authorizer::rules_for(
            &rk_authz::AlwaysAllow,
            &rk_authz::Subject::from_identity(identity),
            namespace,
        )
    }
}

/// Runs `authz` and maps a denial to the upstream `403 Forbidden` Status.
pub fn check(authz: &dyn Authorizer, a: &AuthzAttributes<'_>) -> Result<(), ApiError> {
    match authz.authorize(a) {
        Decision::Allow => Ok(()),
        Decision::Deny(reason) => Err(forbidden(a, &reason)),
    }
}

/// Adapts the server [`Authorizer`] to [`rk_authz::Authorizer`] (the RBAC
/// `escalate` / `bind` storage checks and `authorization.k8s.io/v1` review
/// endpoints consult the configured chain).
pub(crate) struct AuthzBridge<'a>(pub(crate) &'a dyn Authorizer);

fn identity_from_attrs(attrs: &rk_authz::Attributes<'_>) -> Identity {
    let r = &attrs.request;
    let mut extra = BTreeMap::new();
    match attrs.extra {
        rk_authz::sar::Extra::None => {}
        rk_authz::sar::Extra::Identity(m) => extra.clone_from(m),
        rk_authz::sar::Extra::Review(m) => {
            for (k, v) in m {
                extra.insert(k.clone(), v.clone().unwrap_or_default());
            }
        }
    }
    Identity {
        username: r.user.name.to_owned(),
        uid: attrs.uid.to_owned(),
        groups: r.user.groups.to_vec(),
        extra,
    }
}

fn identity_from_subject(subject: &rk_authz::Subject<'_>) -> Identity {
    let mut extra = BTreeMap::new();
    match subject.extra {
        rk_authz::sar::Extra::None => {}
        rk_authz::sar::Extra::Identity(m) => extra.clone_from(m),
        rk_authz::sar::Extra::Review(m) => {
            for (k, v) in m {
                extra.insert(k.clone(), v.clone().unwrap_or_default());
            }
        }
    }
    Identity {
        username: subject.info.name.to_owned(),
        uid: subject.uid.to_owned(),
        groups: subject.info.groups.to_vec(),
        extra,
    }
}

fn to_authz_attrs<'a>(
    attrs: &'a rk_authz::Attributes<'a>,
    identity: &'a Identity,
) -> AuthzAttributes<'a> {
    let r = &attrs.request;
    match r.target {
        rk_authz::Target::Resource(res) => AuthzAttributes {
            identity,
            verb: r.verb,
            resource_request: true,
            api_group: res.group,
            resource: res.resource,
            subresource: res.subresource,
            namespace: r.namespace,
            name: res.name,
            path: "",
        },
        rk_authz::Target::NonResource { path } => AuthzAttributes {
            identity,
            verb: r.verb,
            resource_request: false,
            api_group: "",
            resource: "",
            subresource: "",
            namespace: "",
            name: "",
            path,
        },
    }
}

impl rk_authz::Authorizer for AuthzBridge<'_> {
    fn decide(&self, attrs: &rk_authz::Attributes<'_>) -> rk_authz::Decision {
        let identity = identity_from_attrs(attrs);
        let a = to_authz_attrs(attrs, &identity);
        match self.0.authorize(&a) {
            Decision::Allow => rk_authz::Decision::Allow,
            Decision::Deny(_) => rk_authz::Decision::Deny,
        }
    }

    fn explain(&self, attrs: &rk_authz::Attributes<'_>) -> rk_authz::AuthorizerResult {
        let identity = identity_from_attrs(attrs);
        let a = to_authz_attrs(attrs, &identity);
        self.0.explain_authz(&a)
    }

    fn rules_for(&self, user: &rk_authz::Subject<'_>, namespace: &str) -> rk_authz::RuleResolution {
        let identity = identity_from_subject(user);
        self.0.rules_for(&identity, namespace)
    }
}

/// `responsewriters.Forbidden`
/// (`staging/src/k8s.io/apiserver/pkg/endpoints/handlers/responsewriters/errors.go:38-57`):
/// `errors.NewForbidden(GroupResource{group, resource}, name, msg)`, so the
/// details always exist (`{}` for a non-resource path) and name the
/// **resource without its subresource**, while the message keeps
/// `resource/subresource`.
#[cold]
#[inline(never)]
fn forbidden(a: &AuthzAttributes<'_>, reason: &str) -> ApiError {
    let user = &a.identity.username;
    if !a.resource_request {
        return ApiError::forbidden(
            gr("", ""),
            "",
            &format!(
                "User \"{user}\" cannot {} path \"{}\"{}",
                a.verb,
                a.path,
                suffix(reason)
            ),
        );
    }
    let resource = if a.subresource.is_empty() {
        a.resource.to_owned()
    } else {
        format!("{}/{}", a.resource, a.subresource)
    };
    let scope = if a.namespace.is_empty() {
        "at the cluster scope".to_owned()
    } else {
        format!("in the namespace \"{}\"", a.namespace)
    };
    let why = format!(
        "User \"{user}\" cannot {} resource \"{resource}\" in API group \"{}\" {scope}{}",
        a.verb,
        a.api_group,
        suffix(reason)
    );
    ApiError::forbidden(gr(a.api_group, a.resource), a.name, &why)
}

fn suffix(reason: &str) -> String {
    if reason.is_empty() {
        String::new()
    } else {
        format!(": {reason}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DenyAll;
    impl Authorizer for DenyAll {
        fn authorize(&self, _a: &AuthzAttributes<'_>) -> Decision {
            Decision::Deny(String::new())
        }
    }

    /// Allows impersonating everything except group `admins`.
    struct NoAdmins;
    impl Authorizer for NoAdmins {
        fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
            if a.resource == "groups" && a.name == "admins" {
                Decision::Deny(String::new())
            } else {
                Decision::Allow
            }
        }
    }

    #[test]
    fn deny_maps_to_upstream_forbidden() {
        let id = Identity::new("alice");
        let a = AuthzAttributes {
            identity: &id,
            verb: "get",
            resource_request: true,
            api_group: "",
            resource: "pods",
            subresource: "",
            namespace: "ns",
            name: "p",
            path: "/api/v1/namespaces/ns/pods/p",
        };
        assert!(check(&AlwaysAllow, &a).is_ok());
        let e = check(&DenyAll, &a).unwrap_err();
        assert_eq!(e.code(), 403);
        assert_eq!(
            e.message(),
            "pods \"p\" is forbidden: User \"alice\" cannot get resource \"pods\" in API group \"\" in the namespace \"ns\""
        );
    }

    /// EK11: a subresource keeps `resource/subresource` in the message but
    /// reports the plain resource as the `GroupResource` (message prefix and
    /// `details.kind`); a non-resource path still carries `details: {}`.
    #[test]
    fn forbidden_subresource_and_path_match_upstream() {
        let id = Identity::new("bob");
        let a = AuthzAttributes {
            identity: &id,
            verb: "get",
            resource_request: true,
            api_group: "",
            resource: "pods",
            subresource: "status",
            namespace: "ns",
            name: "p",
            path: "/api/v1/namespaces/ns/pods/p/status",
        };
        let e = check(&DenyAll, &a).unwrap_err();
        assert_eq!(
            e.message(),
            "pods \"p\" is forbidden: User \"bob\" cannot get resource \"pods/status\" in API group \"\" in the namespace \"ns\""
        );
        let d = e.status().details.as_deref().unwrap();
        assert_eq!((d.kind.as_str(), d.name.as_str()), ("pods", "p"));

        let a = AuthzAttributes {
            identity: &id,
            verb: "get",
            resource_request: false,
            api_group: "",
            resource: "",
            subresource: "",
            namespace: "",
            name: "",
            path: "/metrics",
        };
        let e = check(&DenyAll, &a).unwrap_err();
        assert_eq!(
            e.message(),
            "forbidden: User \"bob\" cannot get path \"/metrics\""
        );
        assert_eq!(
            e.status().details.as_deref(),
            Some(&rk_api_meta::StatusDetails::default())
        );
    }

    #[test]
    fn impersonation_headers_and_identity() {
        let mut r = ImpersonationRequest::default();
        assert!(
            r.add_header("impersonate-user", "system:serviceaccount:ns:sa")
                .unwrap()
        );
        assert!(r.add_header("impersonate-extra-Scopes%2Fx", "a").unwrap());
        assert!(r.add_header("impersonate-uid", "u-1").unwrap());
        assert!(!r.add_header("accept", "x").unwrap());
        assert_eq!(r.extra.get("scopes/x"), Some(&vec!["a".to_owned()]));
        let caller = Identity::new("root");
        let id = impersonate(&AlwaysAllow, &caller, &r).unwrap();
        assert_eq!(id.username, "system:serviceaccount:ns:sa");
        assert_eq!(id.uid, "u-1");
        assert_eq!(
            id.groups,
            [
                "system:serviceaccounts",
                "system:serviceaccounts:ns",
                "system:authenticated"
            ]
        );
        let e = impersonate(&DenyAll, &caller, &r).unwrap_err();
        assert_eq!(e.code(), 403);
        assert!(
            e.message()
                .contains("cannot impersonate resource \"serviceaccounts\"")
        );
    }

    #[test]
    fn impersonation_rejects_empty_and_repeated_singleton_headers() {
        // Present-but-empty Impersonate-User is a 400 Bad Request.
        let mut empty_user = ImpersonationRequest::default();
        assert_eq!(
            empty_user
                .add_header("impersonate-user", "")
                .unwrap_err()
                .code(),
            400
        );

        // Repeated Impersonate-User (including ["alice", ""] and ["alice", "bob"]) -> 400.
        let mut rep_empty = ImpersonationRequest::default();
        assert!(rep_empty.add_header("impersonate-user", "alice").unwrap());
        assert_eq!(
            rep_empty
                .add_header("impersonate-user", "")
                .unwrap_err()
                .code(),
            400
        );
        assert_eq!(rep_empty.user, "alice");

        let mut rep_bob = ImpersonationRequest::default();
        assert!(rep_bob.add_header("impersonate-user", "alice").unwrap());
        assert_eq!(
            rep_bob
                .add_header("impersonate-user", "bob")
                .unwrap_err()
                .code(),
            400
        );

        // Repeated Impersonate-Uid -> 400.
        let mut rep_uid = ImpersonationRequest::default();
        assert!(rep_uid.add_header("impersonate-uid", "u-1").unwrap());
        assert_eq!(
            rep_uid
                .add_header("impersonate-uid", "u-2")
                .unwrap_err()
                .code(),
            400
        );
    }

    #[test]
    fn default_explain_authz_maps_deny_to_denied() {
        struct ReasonDeny;
        impl Authorizer for ReasonDeny {
            fn authorize(&self, _attrs: &AuthzAttributes<'_>) -> Decision {
                Decision::Deny("explicit policy deny".to_owned())
            }
        }

        let id = Identity::new("alice");
        let a = AuthzAttributes {
            identity: &id,
            verb: "get",
            resource_request: true,
            api_group: "",
            resource: "pods",
            subresource: "",
            namespace: "ns",
            name: "p",
            path: "/api/v1/namespaces/ns/pods/p",
        };
        assert_eq!(DenyAll.explain_authz(&a).decision, rk_authz::Decision::Deny);
        let res = ReasonDeny.explain_authz(&a);
        assert_eq!(res.decision, rk_authz::Decision::Deny);
        assert_eq!(res.reason, "explicit policy deny");
    }

    #[test]
    fn impersonation_requires_user_and_every_group() {
        let caller = Identity::new("root");
        let r = ImpersonationRequest {
            groups: vec!["g".into()],
            ..ImpersonationRequest::default()
        };
        assert_eq!(
            impersonate(&AlwaysAllow, &caller, &r).unwrap_err().code(),
            400
        );
        let r = ImpersonationRequest {
            user: "bob".into(),
            groups: vec!["devs".into(), "admins".into()],
            ..ImpersonationRequest::default()
        };
        let e = impersonate(&NoAdmins, &caller, &r).unwrap_err();
        assert_eq!(e.code(), 403);
        assert!(e.message().contains("groups \"admins\""));
        let r = ImpersonationRequest {
            user: "system:anonymous".into(),
            ..ImpersonationRequest::default()
        };
        let id = impersonate(&AlwaysAllow, &caller, &r).unwrap();
        assert_eq!(id.groups, ["system:unauthenticated"]);
    }

    /// R6 P1-1: both server-stamped client-certificate extras (certificate
    /// and key digest) are 400 on impersonation, and only an X.509
    /// authenticated identity carries them.
    #[test]
    fn client_cert_extras_are_server_stamped_only() {
        let caller = Identity::new("root");
        for key in SERVER_STAMPED_EXTRA {
            let mut r = ImpersonationRequest {
                user: "system:node:n".into(),
                ..ImpersonationRequest::default()
            };
            r.extra.insert(key.to_owned(), vec!["00".repeat(32)]);
            let e = impersonate(&AlwaysAllow, &caller, &r).unwrap_err();
            assert_eq!(e.code(), 400, "{key}");
            assert!(e.message().contains(key), "{}", e.message());
        }
        let g = rk_authn::generate_node_client_csr("n").unwrap();
        let ca = rk_authn::ClusterCa::generate(
            &rk_authn::CaBootstrapConfig::default(),
            &rk_authn::SystemClock,
        )
        .unwrap();
        let spec = rk_authn::LeafCertSpec::client("system:node:n", vec!["system:nodes".into()]);
        let der = ca
            .sign_public_key(&spec, &g.public_key, &rk_authn::SystemClock)
            .unwrap()
            .cert_der;
        let mut forged = Identity::new("system:node:n");
        forged.extra.insert(
            rk_authn::EXTRA_CLIENT_CERT_PUBKEY_SHA256.to_owned(),
            vec!["x".into()],
        );
        let stamped = stamp_client_cert(forged.clone(), Some(&der.as_slice()));
        assert_eq!(
            stamped.extra[rk_authn::EXTRA_CLIENT_CERT_PUBKEY_SHA256],
            [rk_authn::public_key_sha256_hex(&g.public_key)]
        );
        assert_eq!(
            stamped.extra[rk_authn::EXTRA_CLIENT_CERT_SHA256],
            [rk_authn::sha256_hex(&der)]
        );
        let bearer = stamp_client_cert(forged, None);
        assert!(
            SERVER_STAMPED_EXTRA
                .iter()
                .all(|k| !bearer.extra.contains_key(*k))
        );
    }

    #[test]
    fn peeks_kubernetes_claims_only_from_jwts() {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            br#"{"kubernetes.io":{"namespace":"ns","serviceaccount":{"name":"sa","uid":"u"}}}"#,
        );
        let hdr = format!("Bearer aGVhZGVy.{payload}.c2ln");
        let c = peek_bound_claims(Some(&hdr)).unwrap();
        assert_eq!(c.namespace, "ns");
        assert_eq!(c.serviceaccount.uid, "u");
        assert!(peek_bound_claims(Some("Bearer abcdef.0123456789abcdef")).is_none());
        assert!(peek_bound_claims(None).is_none());
    }
}
