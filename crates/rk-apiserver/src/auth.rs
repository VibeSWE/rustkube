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
//! * [`impersonate_constrained`] is upstream
//!   `filters/impersonation.WithConstrainedImpersonation` (KEP-5284, Beta
//!   default-on since Kubernetes v1.36: `pkg/features/kube_features.go:2375-2378`,
//!   `staging/src/k8s.io/apiserver/pkg/features/kube_features.go:102,367-370`):
//!   evaluates constrained modes in order (`associated-node`, `arbitrary-node`,
//!   `serviceaccount`, `user-info`) using `impersonate-on:<mode>:<verb>` and
//!   `impersonate:<mode>` on `authentication.k8s.io`, falling back to legacy
//!   `impersonate` ([`impersonate`]); `Impersonate-Uid` / `-Group` / `-Extra-*`
//!   without a user is a `400 Bad Request`.

use core::future::Future;
use core::pin::Pin;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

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
const NODES_GROUP: &str = "system:nodes";
const NODE_USERNAME_PREFIX: &str = "system:node:";
const SERVICE_ACCOUNT_PREFIX: &str = "system:serviceaccount:";
const SYSTEM_PRIVILEGED_GROUP: &str = "system:masters";
/// Extra key passed to the authorizer during `associated-node` constrained
/// impersonation (`staging/src/k8s.io/apiserver/pkg/endpoints/filters/impersonation/mode.go:162`).
pub const ASSOCIATED_NODE_KEYS_EXTRA: &str = "authentication.kubernetes.io/associated-node-keys";
/// Upstream `manyAuthorizationChecksInLoop` (`mode.go:424`).
const MANY_AUTHZ_CHECKS_IN_LOOP: usize = 4;
/// Upstream `modeIndexCache` capacity (`cache.go:78`).
const MODE_INDEX_CACHE_CAPACITY: usize = 10_000;

/// Constraint string for associated-node constrained impersonation.
pub const CONSTRAINT_ASSOCIATED_NODE: &str = "impersonate:associated-node";
/// Constraint string for arbitrary-node constrained impersonation.
pub const CONSTRAINT_ARBITRARY_NODE: &str = "impersonate:arbitrary-node";
/// Constraint string for serviceaccount constrained impersonation.
pub const CONSTRAINT_SERVICE_ACCOUNT: &str = "impersonate:serviceaccount";
/// Constraint string for user-info constrained impersonation.
pub const CONSTRAINT_USER_INFO: &str = "impersonate:user-info";

/// Successful impersonation result carrying both the resulting [`Identity`]
/// and the KEP-5284 audit constraint (`""` for legacy `impersonate`,
/// `"impersonate:<mode>"` for constrained modes; upstream
/// `staging/src/k8s.io/apiserver/pkg/audit/context.go:149-154`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImpersonationOutcome {
    /// Impersonated identity under which the request executes.
    pub identity: Identity,
    /// Audit constraint (`""` for legacy impersonation).
    pub constraint: &'static str,
}

/// Target request attributes for KEP-5284 `impersonate-on:<mode>:<verb>`
/// authorization (`staging/src/k8s.io/apiserver/pkg/endpoints/filters/impersonation/constrained_impersonation.go:91`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImpersonationTarget {
    /// Kubernetes or HTTP verb (`get`, `list`, `watch`, `create`, `update`, ...).
    pub verb: String,
    /// `true` for API resource requests, `false` for non-resource paths.
    pub resource_request: bool,
    /// API group (`""` for core v1).
    pub api_group: String,
    /// Plural resource name (`pods`, `configmaps`, ...).
    pub resource: String,
    /// Optional subresource (`status`, `log`, ...).
    pub subresource: String,
    /// Namespace (`""` for cluster-scoped or all-namespace requests).
    pub namespace: String,
    /// Object name (`""` for collections).
    pub name: String,
    /// Request URL path.
    pub path: String,
}

/// Bounded username-to-last-successful-mode cache (upstream
/// `staging/src/k8s.io/apiserver/pkg/endpoints/filters/impersonation/cache.go:44-80`).
#[derive(Debug, Default)]
pub(crate) struct ImpersonationModeCache {
    inner: Mutex<ModeCacheInner>,
}

#[derive(Debug, Default)]
struct ModeCacheInner {
    map: HashMap<u128, usize>,
    order: VecDeque<u128>,
}

impl ImpersonationModeCache {
    fn key(username: &str) -> u128 {
        // 128-bit FNV-1a (matches upstream `modeIndexCacheKey`, `cache.go:60-71`).
        const OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
        const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
        let mut h = OFFSET;
        for &b in username.as_bytes() {
            h ^= u128::from(b);
            h = h.wrapping_mul(PRIME);
        }
        h
    }

    pub(crate) fn get(&self, username: &str) -> Option<usize> {
        let k = Self::key(username);
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .map
            .get(&k)
            .copied()
    }

    pub(crate) fn set(&self, username: &str, idx: usize) {
        let k = Self::key(username);
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if g.map.insert(k, idx).is_none() {
            if g.order.len() >= MODE_INDEX_CACHE_CAPACITY {
                if let Some(old) = g.order.pop_front() {
                    g.map.remove(&old);
                }
            }
            g.order.push_back(k);
        }
    }
}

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

/// Upstream `WithImpersonation` (legacy mode only): authorizes every requested
/// attribute for `caller` (verb `impersonate`) and returns the impersonated
/// identity. HTTP and Loopback ingress use [`ApiPipeline::impersonate_for_request`]
/// / [`impersonate_constrained`] (KEP-5284, default-on since Kubernetes v1.36).
pub fn impersonate(
    authz: &dyn Authorizer,
    caller: &Identity,
    req: &ImpersonationRequest,
) -> ApiResult<Identity> {
    validate_impersonation_preconditions(req)?;
    authorize_mode_state(authz, caller, req, "impersonate", false, "").map(|o| o.identity)
}

/// Upstream `WithConstrainedImpersonation` (KEP-5284, Beta default-on since
/// Kubernetes v1.36; `staging/src/k8s.io/apiserver/pkg/endpoints/filters/impersonation/constrained_impersonation.go`
/// and `mode.go`).
///
/// Evaluates the five impersonation modes in upstream order
/// (`associated-node`, `arbitrary-node`, `serviceaccount`, `user-info`,
/// `legacy`) and returns the impersonated identity plus its audit constraint
/// (`""` when legacy `impersonate` authorized the request).
pub fn impersonate_constrained(
    authz: &dyn Authorizer,
    caller: &Identity,
    req: &ImpersonationRequest,
    target: &ImpersonationTarget,
) -> ApiResult<ImpersonationOutcome> {
    impersonate_constrained_with_cache(authz, caller, req, target, None)
}

pub(crate) fn impersonate_constrained_with_cache(
    authz: &dyn Authorizer,
    caller: &Identity,
    req: &ImpersonationRequest,
    target: &ImpersonationTarget,
    cache: Option<&ImpersonationModeCache>,
) -> ApiResult<ImpersonationOutcome> {
    validate_impersonation_preconditions(req)?;
    const MODES: [ImpersonationMode; 5] = [
        ImpersonationMode::AssociatedNode,
        ImpersonationMode::ArbitraryNode,
        ImpersonationMode::ServiceAccount,
        ImpersonationMode::UserInfo,
        ImpersonationMode::Legacy,
    ];
    let mut first_err: Option<ApiError> = None;
    let cached_idx = cache.and_then(|c| c.get(&caller.username));
    if let Some(idx) = cached_idx {
        if let Some(&mode) = MODES.get(idx) {
            match check_impersonation_mode(mode, authz, caller, req, target) {
                Ok(Some(outcome)) => return Ok(outcome),
                Ok(None) => {}
                Err(e) => first_err = Some(e),
            }
        }
    }
    for (i, &mode) in MODES.iter().enumerate() {
        if cached_idx == Some(i) {
            continue;
        }
        match check_impersonation_mode(mode, authz, caller, req, target) {
            Ok(Some(outcome)) => {
                if let Some(c) = cache {
                    c.set(&caller.username, i);
                }
                return Ok(outcome);
            }
            Ok(None) => {}
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    Err(first_err.unwrap_or_else(|| ApiError::internal("all impersonation modes failed")))
}

/// Classifies an HTTP / Loopback `(method, target)` pair into an
/// [`ImpersonationTarget`] for KEP-5284 `impersonate-on:<mode>:<verb>` checks,
/// matching the routing and verb classification of `ApiPipeline::handle`.
#[must_use]
pub fn request_target_from_http(method: rk_wire::Method, target: &str) -> ImpersonationTarget {
    let no_frag = target.split_once('#').map_or(target, |(t, _)| t);
    let mut scratch = rk_wire::UrlScratch::new();
    let mut path_only_fallback = false;
    let parsed = match rk_wire::parse_request(method, no_frag, &mut scratch) {
        Ok(info) => Some(info),
        Err(_) => {
            let raw_path = no_frag.split_once('?').map_or(no_frag, |(p, _)| p);
            scratch.reset();
            path_only_fallback = true;
            rk_wire::parse_request(method, raw_path, &mut scratch).ok()
        }
    };
    let Some(info) = parsed else {
        let raw_path = no_frag.split_once('?').map_or(no_frag, |(p, _)| p);
        return ImpersonationTarget {
            verb: http_method_verb(method).to_owned(),
            resource_request: false,
            path: raw_path.to_owned(),
            ..ImpersonationTarget::default()
        };
    };
    let mut verb = match info.verb {
        rk_wire::Verb::Unknown => http_method_verb(method).to_owned(),
        v => v.as_str().to_owned(),
    };
    if info.is_resource_request() {
        // Mirror `named_watch_info` (`rest.rs:835-853`): a named `GET ?watch=true`
        // (and path-only fallback with a raw `watch` flag) is verb `watch`.
        if info.subresource.is_empty() && !info.name.is_empty() && info.verb == rk_wire::Verb::Get {
            if let Some((_, raw_q)) = no_frag.split_once('?') {
                let mut qbuf = Vec::new();
                if let Ok(q) = rk_wire::url::parse_query_for(raw_q, &mut qbuf, rk_wire::Verb::Watch)
                {
                    if q.watch() {
                        verb = rk_wire::Verb::Watch.as_str().to_owned();
                    }
                } else if path_only_fallback && query_has_watch_flag(raw_q) {
                    verb = rk_wire::Verb::Watch.as_str().to_owned();
                }
            }
        } else if path_only_fallback
            && info.subresource.is_empty()
            && matches!(info.verb, rk_wire::Verb::Get | rk_wire::Verb::List)
            && no_frag
                .split_once('?')
                .is_some_and(|(_, raw_q)| query_has_watch_flag(raw_q))
        {
            verb = rk_wire::Verb::Watch.as_str().to_owned();
        }
        let is_cluster_scoped =
            crate::registry::lookup(info.api_group, info.api_version, info.resource)
                .is_some_and(|def| !def.namespaced);
        let namespace = if is_cluster_scoped {
            String::new()
        } else {
            info.namespace.to_owned()
        };
        return ImpersonationTarget {
            verb,
            resource_request: true,
            api_group: info.api_group.to_owned(),
            resource: info.resource.to_owned(),
            subresource: info.subresource.to_owned(),
            namespace,
            name: info.name.as_ref().to_owned(),
            path: info.path.to_owned(),
        };
    }
    ImpersonationTarget {
        verb,
        resource_request: false,
        path: info.path.to_owned(),
        ..ImpersonationTarget::default()
    }
}

fn http_method_verb(method: rk_wire::Method) -> &'static str {
    match method {
        rk_wire::Method::Get | rk_wire::Method::Head => "get",
        rk_wire::Method::Post => "post",
        rk_wire::Method::Put => "put",
        rk_wire::Method::Patch => "patch",
        rk_wire::Method::Delete => "delete",
        rk_wire::Method::Options => "options",
        rk_wire::Method::Other => "other",
    }
}

fn query_has_watch_flag(raw_query: &str) -> bool {
    raw_query.split('&').any(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        k == "watch" && matches!(v, "1" | "t" | "T" | "true" | "TRUE" | "True")
    })
}

impl<S: KvStore> ApiPipeline<S> {
    /// Async KEP-5284 `WithConstrainedImpersonation` against this pipeline's
    /// authorizer, refreshing any dirty / in-flight RBAC state first and using
    /// the pipeline's per-requestor last-mode cache.
    pub async fn impersonate_for_request(
        &self,
        caller: &Identity,
        req: &ImpersonationRequest,
        method: rk_wire::Method,
        target: &str,
    ) -> ApiResult<ImpersonationOutcome> {
        self.ensure_rbac_fresh().await?;
        let target_attrs = request_target_from_http(method, target);
        impersonate_constrained_with_cache(
            &*self.authz,
            caller,
            req,
            &target_attrs,
            Some(&self.rbac_sync.impersonation_modes),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ImpersonationMode {
    AssociatedNode,
    ArbitraryNode,
    ServiceAccount,
    UserInfo,
    Legacy,
}

fn validate_impersonation_preconditions(req: &ImpersonationRequest) -> ApiResult<()> {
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
    Ok(())
}

/// Upstream `onlyUsernameSet` (`mode.go:635-637`).
fn only_username_set(req: &ImpersonationRequest) -> bool {
    req.uid.as_deref().is_none_or(str::is_empty) && req.groups.is_empty() && req.extra.is_empty()
}

/// Upstream `isNodeUsername` (`mode.go:604-614`): `"system:node:<dns1123>"`.
fn is_node_username(username: &str) -> Option<&str> {
    let name = username.strip_prefix(NODE_USERNAME_PREFIX)?;
    rk_api_meta::validation::name_is_dns_subdomain(name, false)
        .is_empty()
        .then_some(name)
}

/// Upstream `serviceaccount.SplitUsername` (`serviceaccount/util.go:107-124`).
fn split_service_account_username(username: &str) -> Option<(&str, &str)> {
    let rest = username.strip_prefix(SERVICE_ACCOUNT_PREFIX)?;
    let (ns, name) = rest.split_once(':')?;
    if name.contains(':') {
        return None;
    }
    if !rk_api_meta::validation::name_is_dns_label(ns, false).is_empty() {
        return None;
    }
    if !rk_api_meta::validation::name_is_dns_subdomain(name, false).is_empty() {
        return None;
    }
    Some((ns, name))
}

/// Upstream `getExtraValue` (`mode.go:627-633`): exact single-value extra.
fn get_extra_value<'a>(id: &'a Identity, key: &str) -> &'a str {
    match id.extra.get(key).map(Vec::as_slice) {
        Some([single]) => single.as_str(),
        _ => "",
    }
}

/// Upstream `requesterAssociatedWithRequestedNodeUsername` (`mode.go:616-625`).
fn requester_associated_with_node(caller: &Identity, wanted_username: &str) -> bool {
    let Some(node_name) = is_node_username(wanted_username) else {
        return false;
    };
    if split_service_account_username(&caller.username).is_none() {
        return false;
    }
    get_extra_value(caller, rk_authn::EXTRA_NODE_NAME) == node_name
}

/// Upstream `associatedNodeImpersonationRequestorUserInfo.GetExtra` (`mode.go:154-164`).
fn associated_node_caller(caller: &Identity) -> Identity {
    let mut extra = BTreeMap::new();
    extra.insert(
        ASSOCIATED_NODE_KEYS_EXTRA.to_owned(),
        caller.extra.keys().cloned().collect(),
    );
    Identity {
        username: caller.username.clone(),
        uid: caller.uid.clone(),
        groups: caller.groups.clone(),
        extra,
    }
}

fn check_impersonation_mode(
    mode: ImpersonationMode,
    authz: &dyn Authorizer,
    caller: &Identity,
    req: &ImpersonationRequest,
    target: &ImpersonationTarget,
) -> ApiResult<Option<ImpersonationOutcome>> {
    match mode {
        ImpersonationMode::AssociatedNode => {
            if !only_username_set(req) || !requester_associated_with_node(caller, &req.user) {
                return Ok(None);
            }
            let wrapped = associated_node_caller(caller);
            check_impersonate_on(authz, &wrapped, "associated-node", target)?;
            // `associatedNodeImpersonationAttributes.GetName()` overrides `Name`
            // to `"*"` for `impersonate:associated-node` (`mode.go:143-148`).
            check(
                authz,
                &AuthzAttributes {
                    identity: &wrapped,
                    verb: CONSTRAINT_ASSOCIATED_NODE,
                    resource_request: true,
                    api_group: AUTHENTICATION_GROUP,
                    resource: "nodes",
                    subresource: "",
                    namespace: "",
                    name: "*",
                    path: "",
                },
            )?;
            Ok(Some(ImpersonationOutcome {
                identity: Identity {
                    username: req.user.clone(),
                    uid: String::new(),
                    groups: vec![NODES_GROUP.to_owned(), ALL_AUTHENTICATED.to_owned()],
                    extra: BTreeMap::new(),
                },
                constraint: CONSTRAINT_ASSOCIATED_NODE,
            }))
        }
        ImpersonationMode::ArbitraryNode => {
            if !only_username_set(req) || is_node_username(&req.user).is_none() {
                return Ok(None);
            }
            check_impersonate_on(authz, caller, "arbitrary-node", target)?;
            authorize_mode_state(
                authz,
                caller,
                req,
                CONSTRAINT_ARBITRARY_NODE,
                true,
                CONSTRAINT_ARBITRARY_NODE,
            )
            .map(Some)
        }
        ImpersonationMode::ServiceAccount => {
            if !only_username_set(req) || split_service_account_username(&req.user).is_none() {
                return Ok(None);
            }
            check_impersonate_on(authz, caller, "serviceaccount", target)?;
            authorize_mode_state(
                authz,
                caller,
                req,
                CONSTRAINT_SERVICE_ACCOUNT,
                true,
                CONSTRAINT_SERVICE_ACCOUNT,
            )
            .map(Some)
        }
        ImpersonationMode::UserInfo => {
            if is_node_username(&req.user).is_some()
                || split_service_account_username(&req.user).is_some()
            {
                return Ok(None);
            }
            check_impersonate_on(authz, caller, "user-info", target)?;
            authorize_mode_state(
                authz,
                caller,
                req,
                CONSTRAINT_USER_INFO,
                true,
                CONSTRAINT_USER_INFO,
            )
            .map(Some)
        }
        ImpersonationMode::Legacy => {
            authorize_mode_state(authz, caller, req, "impersonate", false, "").map(Some)
        }
    }
}

/// Upstream `impersonateOnAttributes` (`mode.go:289-291, 548-557`).
fn check_impersonate_on(
    authz: &dyn Authorizer,
    caller: &Identity,
    mode: &str,
    target: &ImpersonationTarget,
) -> ApiResult<()> {
    let verb = format!("impersonate-on:{mode}:{}", target.verb);
    check(
        authz,
        &AuthzAttributes {
            identity: caller,
            verb: &verb,
            resource_request: target.resource_request,
            api_group: &target.api_group,
            resource: &target.resource,
            subresource: &target.subresource,
            namespace: &target.namespace,
            name: &target.name,
            path: &target.path,
        },
    )
}

/// Upstream `impersonationModeState.check` (`mode.go:339-498`).
fn authorize_mode_state(
    authz: &dyn Authorizer,
    caller: &Identity,
    req: &ImpersonationRequest,
    verb: &str,
    constrained: bool,
    constraint: &'static str,
) -> ApiResult<ImpersonationOutcome> {
    let user_and_group_group = if constrained {
        AUTHENTICATION_GROUP
    } else {
        ""
    };
    let mut groups =
        authorize_imp_username(authz, caller, req, verb, user_and_group_group, constrained)?;
    if let Some(uid) = req.uid.as_deref().filter(|u| !u.is_empty()) {
        check(
            authz,
            &AuthzAttributes {
                identity: caller,
                verb,
                resource_request: true,
                api_group: AUTHENTICATION_GROUP,
                resource: "uids",
                subresource: "",
                namespace: "",
                name: uid,
                path: "",
            },
        )?;
    }
    authorize_imp_groups(
        authz,
        caller,
        &req.groups,
        verb,
        user_and_group_group,
        constrained,
    )?;
    authorize_imp_extra(authz, caller, &req.extra, verb, constrained)?;

    // System group defaulting (`mode.go:370-374`).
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

    Ok(ImpersonationOutcome {
        identity: Identity {
            username: req.user.clone(),
            uid: req.uid.clone().unwrap_or_default(),
            groups,
            extra: req.extra.clone(),
        },
        constraint,
    })
}

/// Upstream `impersonationModeState.authorizeUsername` (`mode.go:378-412`).
fn authorize_imp_username(
    authz: &dyn Authorizer,
    caller: &Identity,
    req: &ImpersonationRequest,
    verb: &str,
    api_group: &str,
    constrained: bool,
) -> ApiResult<Vec<String>> {
    let mut groups = req.groups.clone();
    let mut user_resource = "users";
    let mut user_ns = "";
    let mut user_name = req.user.as_str();
    if constrained {
        if let Some(node_name) = is_node_username(&req.user) {
            user_resource = "nodes";
            user_name = node_name;
            if !req.groups.is_empty() {
                let attrs = AuthzAttributes {
                    identity: caller,
                    verb,
                    resource_request: true,
                    api_group,
                    resource: user_resource,
                    subresource: "",
                    namespace: "",
                    name: user_name,
                    path: "",
                };
                return Err(forbidden(
                    &attrs,
                    &format!(
                        "when impersonating a node, cannot impersonate groups {:?}",
                        req.groups
                    ),
                ));
            }
            groups = vec![NODES_GROUP.to_owned()];
        }
    }
    if let Some((sa_ns, sa_name)) = split_service_account_username(&req.user) {
        user_resource = "serviceaccounts";
        user_ns = sa_ns;
        user_name = sa_name;
        if constrained && !req.groups.is_empty() {
            let attrs = AuthzAttributes {
                identity: caller,
                verb,
                resource_request: true,
                api_group,
                resource: user_resource,
                subresource: "",
                namespace: user_ns,
                name: user_name,
                path: "",
            };
            return Err(forbidden(
                &attrs,
                &format!(
                    "when impersonating a service account, cannot impersonate groups {:?}",
                    req.groups
                ),
            ));
        }
        if req.groups.is_empty() {
            groups = vec![
                "system:serviceaccounts".to_owned(),
                format!("system:serviceaccounts:{sa_ns}"),
            ];
        }
    }
    check(
        authz,
        &AuthzAttributes {
            identity: caller,
            verb,
            resource_request: true,
            api_group,
            resource: user_resource,
            subresource: "",
            namespace: user_ns,
            name: user_name,
            path: "",
        },
    )?;
    Ok(groups)
}

/// Upstream `impersonationModeState.authorizeGroups` (`mode.go:426-461`).
fn authorize_imp_groups(
    authz: &dyn Authorizer,
    caller: &Identity,
    groups: &[String],
    verb: &str,
    api_group: &str,
    constrained: bool,
) -> ApiResult<()> {
    if groups.is_empty() {
        return Ok(());
    }
    if constrained {
        if groups.iter().any(String::is_empty) {
            let attrs = AuthzAttributes {
                identity: caller,
                verb,
                resource_request: true,
                api_group,
                resource: "groups",
                subresource: "",
                namespace: "",
                name: "",
                path: "",
            };
            return Err(forbidden(
                &attrs,
                "impersonating the empty string group is not allowed",
            ));
        }
        if groups.iter().any(|g| g == SYSTEM_PRIVILEGED_GROUP) {
            let attrs = AuthzAttributes {
                identity: caller,
                verb,
                resource_request: true,
                api_group,
                resource: "groups",
                subresource: "",
                namespace: "",
                name: SYSTEM_PRIVILEGED_GROUP,
                path: "",
            };
            return Err(forbidden(
                &attrs,
                "impersonating the system:masters group is not allowed",
            ));
        }
    }
    let wildcard_allowed = constrained
        && groups.len() >= MANY_AUTHZ_CHECKS_IN_LOOP
        && check(
            authz,
            &AuthzAttributes {
                identity: caller,
                verb,
                resource_request: true,
                api_group,
                resource: "groups",
                subresource: "",
                namespace: "",
                name: "*",
                path: "",
            },
        )
        .is_ok();
    if !wildcard_allowed {
        for g in groups {
            check(
                authz,
                &AuthzAttributes {
                    identity: caller,
                    verb,
                    resource_request: true,
                    api_group,
                    resource: "groups",
                    subresource: "",
                    namespace: "",
                    name: g,
                    path: "",
                },
            )?;
        }
    }
    Ok(())
}

/// Upstream `impersonationModeState.authorizeExtra` (`mode.go:463-498`).
fn authorize_imp_extra(
    authz: &dyn Authorizer,
    caller: &Identity,
    extra: &BTreeMap<String, Vec<String>>,
    verb: &str,
    constrained: bool,
) -> ApiResult<()> {
    if extra.is_empty() {
        return Ok(());
    }
    if constrained {
        if let Err(msg) = validate_constrained_extra(extra) {
            let attrs = AuthzAttributes {
                identity: caller,
                verb,
                resource_request: true,
                api_group: AUTHENTICATION_GROUP,
                resource: "userextras",
                subresource: "",
                namespace: "",
                name: "",
                path: "",
            };
            return Err(forbidden(&attrs, &msg));
        }
    }
    let wildcard_allowed = constrained
        && is_large_extra(extra)
        && check(
            authz,
            &AuthzAttributes {
                identity: caller,
                verb,
                resource_request: true,
                api_group: AUTHENTICATION_GROUP,
                resource: "userextras",
                subresource: "*",
                namespace: "",
                name: "*",
                path: "",
            },
        )
        .is_ok();
    if !wildcard_allowed {
        for (k, vs) in extra {
            for v in vs {
                check(
                    authz,
                    &AuthzAttributes {
                        identity: caller,
                        verb,
                        resource_request: true,
                        api_group: AUTHENTICATION_GROUP,
                        resource: "userextras",
                        subresource: k,
                        namespace: "",
                        name: v,
                        path: "",
                    },
                )?;
            }
        }
    }
    Ok(())
}

/// Upstream `validateExtra` (`mode.go:500-520`) + `IsDomainPrefixedPath`
/// (`apimachinery/pkg/util/validation/validation.go:96-118`).
fn validate_constrained_extra(extra: &BTreeMap<String, Vec<String>>) -> Result<(), String> {
    for (key, values) in extra {
        if key.is_empty() {
            return Err("impersonating the empty string key in extra is not allowed".to_owned());
        }
        validate_domain_prefixed_path(key)?;
        if key.chars().any(char::is_uppercase) {
            return Err(format!(
                "impersonating a non-lowercase key in extra is not allowed: {key:?}"
            ));
        }
        if values.is_empty() {
            return Err("impersonating empty values in extra is not allowed".to_owned());
        }
        if values.iter().any(String::is_empty) {
            return Err("impersonating the empty string value in extra is not allowed".to_owned());
        }
    }
    Ok(())
}

fn validate_domain_prefixed_path(key: &str) -> Result<(), String> {
    let Some((host, path)) = key.split_once('/') else {
        return Err(format!(
            "impersonating an invalid key in extra is not allowed: extra.key: Invalid value: \
             {key:?}: must be a domain-prefixed path (such as \"acme.io/foo\")"
        ));
    };
    if host.is_empty() || path.is_empty() {
        return Err(format!(
            "impersonating an invalid key in extra is not allowed: extra.key: Invalid value: \
             {key:?}: must be a domain-prefixed path (such as \"acme.io/foo\")"
        ));
    }
    let host_errs = rk_api_meta::validation::name_is_dns_subdomain(host, false);
    if let Some(first) = host_errs.first() {
        return Err(format!(
            "impersonating an invalid key in extra is not allowed: extra.key: Invalid value: \
             {host:?}: {first}"
        ));
    }
    if !path.bytes().all(is_http_path_byte) {
        return Err(format!(
            "impersonating an invalid key in extra is not allowed: extra.key: Invalid value: \
             {path:?}: Invalid path"
        ));
    }
    Ok(())
}

/// Upstream `httpPathFmt` (`[A-Za-z0-9/\-._~%!$&'()*+,;=:]`).
const fn is_http_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'/' | b'-'
                | b'.'
                | b'_'
                | b'~'
                | b'%'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
        )
}

/// Upstream `isLargeExtra` (`mode.go:522-534`).
fn is_large_extra(extra: &BTreeMap<String, Vec<String>>) -> bool {
    if extra.len() >= MANY_AUTHZ_CHECKS_IN_LOOP {
        return true;
    }
    let mut count = 0usize;
    for values in extra.values() {
        count = count.saturating_add(values.len());
        if count >= MANY_AUTHZ_CHECKS_IN_LOOP {
            return true;
        }
    }
    false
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

#[cold]
#[inline(never)]
fn forbidden(a: &AuthzAttributes<'_>, reason: &str) -> ApiError {
    let user = &a.identity.username;
    if !a.resource_request {
        return ApiError::from_status(rk_api_meta::Status::failure(
            403,
            "Forbidden",
            format!(
                "forbidden: User \"{user}\" cannot {} path \"{}\"{}",
                a.verb,
                a.path,
                suffix(reason)
            ),
        ));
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
    ApiError::forbidden(gr(a.api_group, &resource), a.name, &why)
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

    struct FnAuthz<F>(F);
    impl<F: Fn(&AuthzAttributes<'_>) -> Decision + Send + Sync> Authorizer for FnAuthz<F> {
        fn authorize(&self, attrs: &AuthzAttributes<'_>) -> Decision {
            (self.0)(attrs)
        }
    }

    #[test]
    fn rb4_constrained_impersonation_user_info_and_validation() {
        let list_pods =
            request_target_from_http(rk_wire::Method::Get, "/api/v1/namespaces/cimp/pods");
        assert!(list_pods.resource_request);
        assert_eq!(list_pods.verb, "list");
        assert_eq!(list_pods.api_group, "");
        assert_eq!(list_pods.resource, "pods");
        assert_eq!(list_pods.namespace, "cimp");

        let list_cms =
            request_target_from_http(rk_wire::Method::Get, "/api/v1/namespaces/cimp/configmaps");

        // 1. user-info mode (CI1 allow, CI2 missing impersonate-on, CI3 missing user).
        let authz = FnAuthz(|a: &AuthzAttributes<'_>| {
            let allow = match a.verb {
                "impersonate-on:user-info:list" => {
                    a.resource_request
                        && a.api_group.is_empty()
                        && a.resource == "pods"
                        && a.namespace == "cimp"
                }
                "impersonate:user-info" => {
                    a.api_group == AUTHENTICATION_GROUP
                        && a.resource == "users"
                        && a.name == "carol"
                }
                _ => false,
            };
            if allow {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        });
        let proxy = Identity::new("system:serviceaccount:cimp:proxy");
        let carol_req = ImpersonationRequest {
            user: "carol".into(),
            ..ImpersonationRequest::default()
        };
        let out = impersonate_constrained(&authz, &proxy, &carol_req, &list_pods).unwrap();
        assert_eq!(out.identity.username, "carol");
        assert_eq!(out.identity.groups, ["system:authenticated"]);
        assert_eq!(out.constraint, CONSTRAINT_USER_INFO);

        // CI2: no impersonate-on:user-info:list on configmaps.
        let err = impersonate_constrained(&authz, &proxy, &carol_req, &list_cms).unwrap_err();
        assert_eq!(err.code(), 403);
        assert!(
            err.message()
                .contains("cannot impersonate-on:user-info:list resource \"configmaps\""),
            "{}",
            err.message()
        );

        // CI3: dave not granted impersonate:user-info.
        let dave_req = ImpersonationRequest {
            user: "dave".into(),
            ..ImpersonationRequest::default()
        };
        let err = impersonate_constrained(&authz, &proxy, &dave_req, &list_pods).unwrap_err();
        assert_eq!(err.code(), 403);
        assert!(
            err.message().contains(
                "users.authentication.k8s.io \"dave\" is forbidden: User \"system:serviceaccount:cimp:proxy\" cannot impersonate:user-info resource \"users\" in API group \"authentication.k8s.io\""
            ),
            "{}",
            err.message()
        );

        // user-info rejects system:masters and non-domain-prefixed extra keys.
        let allow_user_info = FnAuthz(|a: &AuthzAttributes<'_>| {
            if a.verb == "impersonate-on:user-info:list" || a.verb == "impersonate:user-info" {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        });
        let masters_req = ImpersonationRequest {
            user: "carol".into(),
            groups: vec!["system:masters".into()],
            ..ImpersonationRequest::default()
        };
        let err = impersonate_constrained(&allow_user_info, &proxy, &masters_req, &list_pods)
            .unwrap_err();
        assert_eq!(err.code(), 403);
        assert!(
            err.message()
                .contains("impersonating the system:masters group is not allowed"),
            "{}",
            err.message()
        );
        let mut bad_extra_req = ImpersonationRequest {
            user: "carol".into(),
            ..ImpersonationRequest::default()
        };
        bad_extra_req
            .extra
            .insert("nodomain".into(), vec!["v".into()]);
        let err = impersonate_constrained(&allow_user_info, &proxy, &bad_extra_req, &list_pods)
            .unwrap_err();
        assert_eq!(err.code(), 403);
        assert!(
            err.message()
                .contains("impersonating an invalid key in extra is not allowed"),
            "{}",
            err.message()
        );
    }

    #[test]
    fn rb4_constrained_impersonation_node_and_sa_modes() {
        let list_pods =
            request_target_from_http(rk_wire::Method::Get, "/api/v1/namespaces/cimp/pods");
        let proxy = Identity::new("system:serviceaccount:cimp:proxy");

        // 2. serviceaccount mode.
        let sa_authz = FnAuthz(|a: &AuthzAttributes<'_>| {
            let allow = match a.verb {
                "impersonate-on:serviceaccount:list" => {
                    a.resource == "pods" && a.namespace == "cimp"
                }
                "impersonate:serviceaccount" => {
                    a.api_group == AUTHENTICATION_GROUP
                        && a.resource == "serviceaccounts"
                        && a.namespace == "cimp"
                        && a.name == "worker"
                }
                _ => false,
            };
            if allow {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        });
        let sa_req = ImpersonationRequest {
            user: "system:serviceaccount:cimp:worker".into(),
            ..ImpersonationRequest::default()
        };
        let out = impersonate_constrained(&sa_authz, &proxy, &sa_req, &list_pods).unwrap();
        assert_eq!(out.constraint, CONSTRAINT_SERVICE_ACCOUNT);
        assert_eq!(
            out.identity.groups,
            [
                "system:serviceaccounts",
                "system:serviceaccounts:cimp",
                "system:authenticated"
            ]
        );

        // 3. arbitrary-node mode.
        let arb_node_authz = FnAuthz(|a: &AuthzAttributes<'_>| {
            let allow = match a.verb {
                "impersonate-on:arbitrary-node:list" => a.resource == "pods",
                "impersonate:arbitrary-node" => {
                    a.api_group == AUTHENTICATION_GROUP && a.resource == "nodes" && a.name == "n1"
                }
                _ => false,
            };
            if allow {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        });
        let node_req = ImpersonationRequest {
            user: "system:node:n1".into(),
            ..ImpersonationRequest::default()
        };
        let out = impersonate_constrained(&arb_node_authz, &proxy, &node_req, &list_pods).unwrap();
        assert_eq!(out.constraint, CONSTRAINT_ARBITRARY_NODE);
        assert_eq!(
            out.identity.groups,
            ["system:nodes", "system:authenticated"]
        );

        // 4. associated-node mode: authorizer receives name="*" and associated-node-keys extra.
        let assoc_authz = FnAuthz(|a: &AuthzAttributes<'_>| {
            let has_keys = a
                .identity
                .extra
                .get(ASSOCIATED_NODE_KEYS_EXTRA)
                .is_some_and(|ks| ks.iter().any(|k| k == rk_authn::EXTRA_NODE_NAME));
            let allow = has_keys
                && match a.verb {
                    "impersonate-on:associated-node:list" => a.resource == "pods",
                    "impersonate:associated-node" => {
                        a.api_group == AUTHENTICATION_GROUP
                            && a.resource == "nodes"
                            && a.name == "*"
                    }
                    _ => false,
                };
            if allow {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        });
        let mut node_sa = Identity::new("system:serviceaccount:kube-system:agent");
        node_sa
            .extra
            .insert(rk_authn::EXTRA_NODE_NAME.into(), vec!["n1".into()]);
        let out = impersonate_constrained(&assoc_authz, &node_sa, &node_req, &list_pods).unwrap();
        assert_eq!(out.constraint, CONSTRAINT_ASSOCIATED_NODE);
        assert_eq!(out.identity.username, "system:node:n1");
        assert_eq!(
            out.identity.groups,
            ["system:nodes", "system:authenticated"]
        );
        // A different node (n2) does not match associated-node.
        let other_node = ImpersonationRequest {
            user: "system:node:n2".into(),
            ..ImpersonationRequest::default()
        };
        assert_eq!(
            impersonate_constrained(&assoc_authz, &node_sa, &other_node, &list_pods)
                .unwrap_err()
                .code(),
            403
        );
    }

    #[test]
    fn rb4_constrained_impersonation_legacy_fallback_and_cache() {
        let list_pods =
            request_target_from_http(rk_wire::Method::Get, "/api/v1/namespaces/cimp/pods");
        let proxy = Identity::new("system:serviceaccount:cimp:proxy");
        let carol_req = ImpersonationRequest {
            user: "carol".into(),
            ..ImpersonationRequest::default()
        };
        let dave_req = ImpersonationRequest {
            user: "dave".into(),
            ..ImpersonationRequest::default()
        };

        // 5. Legacy fallback still works with empty constraint and caches legacy mode.
        let legacy_authz = FnAuthz(|a: &AuthzAttributes<'_>| {
            if a.verb == "impersonate"
                && a.api_group.is_empty()
                && a.resource == "users"
                && a.name == "carol"
            {
                Decision::Allow
            } else {
                Decision::Deny(String::new())
            }
        });
        let cache = ImpersonationModeCache::default();
        let out = impersonate_constrained_with_cache(
            &legacy_authz,
            &proxy,
            &carol_req,
            &list_pods,
            Some(&cache),
        )
        .unwrap();
        assert_eq!(out.constraint, "");
        assert_eq!(out.identity.username, "carol");
        // Subsequent failure by same caller tries cached legacy mode first.
        let err = impersonate_constrained_with_cache(
            &legacy_authz,
            &proxy,
            &dave_req,
            &list_pods,
            Some(&cache),
        )
        .unwrap_err();
        assert_eq!(err.code(), 403);
        assert!(
            err.message()
                .contains("cannot impersonate resource \"users\""),
            "{}",
            err.message()
        );
    }
}
