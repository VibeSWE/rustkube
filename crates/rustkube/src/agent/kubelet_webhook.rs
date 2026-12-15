//! KUBELET-TOKEN-AUTHN: the agent kubelet endpoint's delegated (webhook)
//! authentication and authorization, as upstream kubelet's
//! `--authentication-token-webhook` + `--authorization-mode=Webhook`
//! (`cmd/kubelet/app/auth.go` `BuildAuthn` / `BuildAuthz`).
//!
//! * **Authentication** ([`WebhookAuthenticator`]): an X.509 client
//!   certificate chaining to the client CA first, else an
//!   `Authorization: Bearer <token>` reviewed by the API server
//!   (`TokenReview`, created by the node over its own mTLS client).
//!   Upstream `DelegatingAuthenticatorConfig` caches a review result for
//!   `CacheTTL` (kubelet default 2m) whether it authenticated or not
//!   (`cache.New(tokenAuth, false, CacheTTL, CacheTTL)`), and never caches
//!   an error (a failed request, or a review answering `status.error`):
//!   [`TOKEN_CACHE_TTL`]. Entries are keyed by a salted SHA-256 of the token
//!   (the token itself is never kept). Anonymous requests stay refused
//!   (`401`), as the upstream kubelet default (`authentication.anonymous.
//!   enabled: false`).
//! * **Authorization** ([`CachedSarAuthorizer`]): a `SubjectAccessReview` of
//!   the caller per `nodes/<subresource>` attribute set
//!   (`rk_kubelet_streaming::auth::route_permission`, upstream
//!   `pkg/kubelet/server/auth.go`), cached for [`SAR_ALLOW_TTL`] when
//!   allowed and [`SAR_DENY_TTL`] otherwise (kubelet defaults
//!   `cacheAuthorizedTTL: 5m`, `cacheUnauthorizedTTL: 30s`). A failed review
//!   denies and is not cached.
//! * **Fail closed.** A `TokenReview` / `SubjectAccessReview` that errors or
//!   times out ([`REVIEW_TIMEOUT`]) refuses the request (`401` / `403`).
//!   `[parity] P3`: upstream retries a failed review with
//!   `DefaultAuthWebhookRetryBackoff` (500ms ×1.5, 5 steps) before failing
//!   closed; RustKube fails closed on the first error.
//! * **Bounded.** Each cache holds at most [`CACHE_MAX_ENTRIES`]; when full,
//!   expired entries go first, then the one expiring soonest.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use rk_api_authentication::{TokenReview, TokenReviewSpec, TokenReviewStatus};
use rk_api_authorization::SubjectAccessReviewStatus;
use rk_client_api::{CreateOptions, GROUP_SYSTEM_AUTHENTICATED, Identity, RkClient};
use rk_client_remote::RemoteClient;
use rk_controller_manager::resource::Kube;
use rk_kubelet_streaming::auth::{
    AuthzAttrs, Credentials, KubeletAuthenticator, KubeletAuthorizer,
};
use rk_kubelet_streaming::backend::BoxFuture;

use super::enroll_ctx;
use super::kubelet_endpoint::{ClientCertAuthenticator, kubelet_sar};

/// How long a token review result is reused, authenticated or not
/// (upstream kubelet `authentication.webhook.cacheTTL` default `2m`, used
/// as both the success and the failure TTL).
pub const TOKEN_CACHE_TTL: Duration = Duration::from_secs(120);
/// How long an allowed `SubjectAccessReview` is reused (upstream kubelet
/// `authorization.webhook.cacheAuthorizedTTL` default `5m`).
pub const SAR_ALLOW_TTL: Duration = Duration::from_secs(300);
/// How long a not-allowed `SubjectAccessReview` is reused (upstream kubelet
/// `authorization.webhook.cacheUnauthorizedTTL` default `30s`).
pub const SAR_DENY_TTL: Duration = Duration::from_secs(30);
/// The most entries each cache holds.
pub const CACHE_MAX_ENTRIES: usize = 4096;
/// A review that has not answered by then fails (closed).
pub const REVIEW_TIMEOUT: Duration = Duration::from_secs(10);

/// The `401` reason of a bearer token the API server did not authenticate
/// (upstream `bearertoken` "invalid bearer token").
pub const INVALID_BEARER_TOKEN: &str = "invalid bearer token";
/// The `401` reason when the token could not be reviewed (fail closed).
pub const TOKEN_REVIEW_FAILED: &str =
    "bearer token could not be reviewed by the API server: refused";
/// The `401` reason of a request with neither credential (anonymous).
pub const CREDENTIALS_REQUIRED: &str = "a client certificate or a bearer token is required: anonymous requests are disallowed on kubelet";

/// A time-bounded cache of at most `max` entries.
struct TtlCache<K, V> {
    map: Mutex<HashMap<K, (Instant, V)>>,
    max: usize,
}

impl<K: Hash + Eq + Clone, V: Clone> TtlCache<K, V> {
    fn new(max: usize) -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
            max,
        }
    }

    /// The live value of `key` at `now` (an expired one is dropped).
    fn get(&self, key: &K, now: Instant) -> Option<V> {
        let mut map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        let live = map
            .get(key)
            .and_then(|(until, v)| (now < *until).then(|| v.clone()));
        if live.is_none() {
            map.remove(key);
        }
        live
    }

    fn put(&self, key: K, value: V, ttl: Duration, now: Instant) {
        let mut map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() >= self.max && !map.contains_key(&key) {
            map.retain(|_, (until, _)| now < *until);
        }
        while map.len() >= self.max && !map.contains_key(&key) {
            // Still full of live entries: drop the one expiring soonest.
            let Some(soonest) = map
                .iter()
                .min_by_key(|(_, (until, _))| *until)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            map.remove(&soonest);
        }
        map.insert(key, (now + ttl, value));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// What the API server answers a `TokenReview` with.
pub trait TokenReviewer: Send + Sync + 'static {
    /// The review status of `token`; `Err` when the review itself failed.
    fn review<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<TokenReviewStatus, String>>;
}

/// What the API server answers a `SubjectAccessReview` with.
pub trait SarReviewer: Send + Sync + 'static {
    /// The review status of `identity` performing `attrs`; `Err` when the
    /// review itself failed.
    fn review<'a>(
        &'a self,
        identity: &'a Identity,
        attrs: AuthzAttrs<'a>,
    ) -> BoxFuture<'a, Result<SubjectAccessReviewStatus, String>>;
}

/// Reviews over the node's own mTLS client.
#[derive(Clone)]
pub struct ApiReviewer(pub RemoteClient);

impl core::fmt::Debug for ApiReviewer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ApiReviewer")
    }
}

impl TokenReviewer for ApiReviewer {
    fn review<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<TokenReviewStatus, String>> {
        Box::pin(async move {
            // No audiences: the kubelet's delegating authenticator is not
            // audience-limited, so the API server reviews against its own.
            let review = Kube::new(TokenReview {
                spec: TokenReviewSpec {
                    token: token.to_owned(),
                    audiences: Vec::new(),
                },
                ..TokenReview::default()
            });
            let (ctx, opts) = (enroll_ctx(), CreateOptions::default());
            match tokio::time::timeout(REVIEW_TIMEOUT, self.0.create_typed(&ctx, &review, &opts))
                .await
            {
                Ok(Ok(reply)) => Ok(reply.0.status),
                Ok(Err(e)) => Err(format!("TokenReview: {e}")),
                Err(_elapsed) => Err("TokenReview timed out".to_owned()),
            }
        })
    }
}

impl SarReviewer for ApiReviewer {
    fn review<'a>(
        &'a self,
        identity: &'a Identity,
        attrs: AuthzAttrs<'a>,
    ) -> BoxFuture<'a, Result<SubjectAccessReviewStatus, String>> {
        Box::pin(async move {
            let (ctx, sar, opts) = (
                enroll_ctx(),
                Kube::new(kubelet_sar(identity, &attrs)),
                CreateOptions::default(),
            );
            match tokio::time::timeout(REVIEW_TIMEOUT, self.0.create_typed(&ctx, &sar, &opts)).await
            {
                Ok(Ok(reply)) => Ok(reply.0.status),
                Ok(Err(e)) => Err(format!("SubjectAccessReview: {e}")),
                Err(_elapsed) => Err("SubjectAccessReview timed out".to_owned()),
            }
        })
    }
}

/// The token of an `Authorization` header, as upstream
/// `request/bearertoken`: case-insensitive `Bearer`, one space, a non-empty
/// token (anything after a second space is ignored). `None`: not a bearer
/// credential at all.
#[must_use]
pub fn bearer_token(header: &str) -> Option<&str> {
    let mut parts = header.trim().splitn(3, ' ');
    let scheme = parts.next()?;
    let token = parts.next()?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

/// A cached token review: the identity, or `None` when not authenticated.
type TokenOutcome = Option<Identity>;

/// X.509 client certificates first, then bearer tokens reviewed by the API
/// server (`TokenReview`), cached (see the module docs).
pub struct WebhookAuthenticator<R = ApiReviewer> {
    x509: ClientCertAuthenticator,
    reviewer: R,
    salt: [u8; 32],
    cache: TtlCache<[u8; 32], TokenOutcome>,
}

impl<R> core::fmt::Debug for WebhookAuthenticator<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WebhookAuthenticator")
    }
}

impl<R: TokenReviewer> WebhookAuthenticator<R> {
    /// Client certificates by `x509`, tokens by `reviewer`.
    ///
    /// # Errors
    /// No system randomness for the cache salt.
    pub fn new(x509: ClientCertAuthenticator, reviewer: R) -> Result<Self, super::AgentError> {
        use ring::rand::SecureRandom as _;
        let mut salt = [0_u8; 32];
        ring::rand::SystemRandom::new()
            .fill(&mut salt)
            .map_err(|_unspecified| super::agent_err("token cache salt: no system randomness"))?;
        Ok(Self {
            x509,
            reviewer,
            salt,
            cache: TtlCache::new(CACHE_MAX_ENTRIES),
        })
    }

    fn cache_key(&self, token: &str) -> [u8; 32] {
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        ctx.update(&self.salt);
        ctx.update(token.as_bytes());
        let mut key = [0_u8; 32];
        key.copy_from_slice(ctx.finish().as_ref());
        key
    }

    /// The identity of `token` at `now` (cached, see the module docs).
    ///
    /// # Errors
    /// The `401` reason: not authenticated, or the review failed.
    pub async fn authenticate_token(&self, token: &str, now: Instant) -> Result<Identity, String> {
        let key = self.cache_key(token);
        if let Some(hit) = self.cache.get(&key, now) {
            return hit.ok_or_else(|| INVALID_BEARER_TOKEN.to_owned());
        }
        let status = self
            .reviewer
            .review(token)
            .await
            .map_err(|_review_error| TOKEN_REVIEW_FAILED.to_owned())?;
        if !status.authenticated {
            // Upstream: a review answering `status.error` is an error (never
            // cached); a plain "not authenticated" is cached.
            if status.error.is_empty() {
                self.cache.put(key, None, TOKEN_CACHE_TTL, now);
            }
            return Err(INVALID_BEARER_TOKEN.to_owned());
        }
        let identity = reviewed_identity(status);
        if identity.username.is_empty() {
            return Err(INVALID_BEARER_TOKEN.to_owned());
        }
        self.cache
            .put(key, Some(identity.clone()), TOKEN_CACHE_TTL, now);
        Ok(identity)
    }
}

/// The authenticated user of a review, with `system:authenticated` (upstream
/// `AuthenticatedGroupAdder` around the kubelet's authenticators).
fn reviewed_identity(status: TokenReviewStatus) -> Identity {
    let user = status.user;
    let extra: BTreeMap<String, Vec<String>> = user
        .extra
        .unwrap_or_default()
        .into_iter()
        .map(|(k, v)| (k, v.unwrap_or_default()))
        .collect();
    let mut identity = Identity::new(user.username).with_groups(user.groups);
    identity.uid = user.uid;
    identity.extra = extra;
    identity.with_group(GROUP_SYSTEM_AUTHENTICATED)
}

impl<R: TokenReviewer> KubeletAuthenticator for WebhookAuthenticator<R> {
    fn authenticate(&self, creds: &Credentials<'_>) -> Result<Identity, String> {
        // Only the async path can review a token.
        if creds.client_cert_chain.is_empty() {
            return Err(CREDENTIALS_REQUIRED.to_owned());
        }
        self.x509.authenticate(creds)
    }

    fn authenticate_async<'a>(
        &'a self,
        creds: &'a Credentials<'a>,
    ) -> BoxFuture<'a, Result<Identity, String>> {
        Box::pin(async move {
            let token = creds.authorization_header.and_then(bearer_token);
            // Upstream union: the first authenticator that succeeds; a failed
            // certificate still lets a valid token through.
            let cert_err = if creds.client_cert_chain.is_empty() {
                None
            } else {
                match self.x509.authenticate(creds) {
                    Ok(identity) => return Ok(identity),
                    Err(e) => Some(e),
                }
            };
            match (token, cert_err) {
                (Some(token), _) => self.authenticate_token(token, Instant::now()).await,
                (None, Some(e)) => Err(e),
                (None, None) => Err(CREDENTIALS_REQUIRED.to_owned()),
            }
        })
    }
}

/// The caller and attributes one `SubjectAccessReview` decides.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SarKey {
    user: String,
    uid: String,
    groups: Vec<String>,
    extra: BTreeMap<String, Vec<String>>,
    verb: String,
    subresource: String,
    node: String,
}

impl SarKey {
    fn of(identity: &Identity, attrs: &AuthzAttrs<'_>) -> Self {
        Self {
            user: identity.username.clone(),
            uid: identity.uid.clone(),
            groups: identity.groups.clone(),
            extra: identity.extra.clone(),
            verb: attrs.verb.to_owned(),
            subresource: attrs.subresource.to_owned(),
            node: attrs.node_name.to_owned(),
        }
    }
}

/// Authorizes each request by a `SubjectAccessReview` of the caller for
/// `nodes/<subresource>` of this node, cached (see the module docs).
pub struct CachedSarAuthorizer<R = ApiReviewer> {
    reviewer: R,
    cache: TtlCache<SarKey, bool>,
}

impl<R> core::fmt::Debug for CachedSarAuthorizer<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CachedSarAuthorizer")
    }
}

impl<R: SarReviewer> CachedSarAuthorizer<R> {
    /// Reviews by `reviewer`.
    #[must_use]
    pub fn new(reviewer: R) -> Self {
        Self {
            reviewer,
            cache: TtlCache::new(CACHE_MAX_ENTRIES),
        }
    }

    /// Whether `identity` may perform `attrs` at `now` (cached).
    pub async fn decide(&self, identity: &Identity, attrs: AuthzAttrs<'_>, now: Instant) -> bool {
        let key = SarKey::of(identity, &attrs);
        if let Some(hit) = self.cache.get(&key, now) {
            return hit;
        }
        let Ok(status) = self.reviewer.review(identity, attrs).await else {
            return false;
        };
        let allowed = status.allowed && !status.denied;
        let ttl = if allowed { SAR_ALLOW_TTL } else { SAR_DENY_TTL };
        self.cache.put(key, allowed, ttl, now);
        allowed
    }
}

impl<R: SarReviewer> KubeletAuthorizer for CachedSarAuthorizer<R> {
    fn authorize(&self, _identity: &Identity, _attrs: &AuthzAttrs<'_>) -> bool {
        // Only the async path can ask the API server; never allow blindly.
        false
    }

    fn authorize_async<'a>(
        &'a self,
        identity: &'a Identity,
        attrs: AuthzAttrs<'a>,
    ) -> BoxFuture<'a, bool> {
        Box::pin(self.decide(identity, attrs, Instant::now()))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rk_api_authentication::UserInfo;
    use rk_authn::SystemClock;

    use super::*;

    /// Answers every review with a fixed result, counting calls.
    struct Fixed<T> {
        reply: Mutex<Result<T, String>>,
        calls: Arc<AtomicUsize>,
    }

    impl<T> Fixed<T> {
        fn new(reply: Result<T, String>) -> (Self, Arc<AtomicUsize>) {
            let calls = Arc::new(AtomicUsize::new(0));
            let me = Self {
                reply: Mutex::new(reply),
                calls: Arc::clone(&calls),
            };
            (me, calls)
        }

        fn set(&self, reply: Result<T, String>) {
            *self.reply.lock().expect("lock") = reply;
        }
    }

    impl<T: Clone + Send + 'static> Fixed<T> {
        fn answer(&self) -> Result<T, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.reply.lock().expect("lock").clone()
        }
    }

    impl TokenReviewer for Fixed<TokenReviewStatus> {
        fn review<'a>(
            &'a self,
            _token: &'a str,
        ) -> BoxFuture<'a, Result<TokenReviewStatus, String>> {
            let reply = self.answer();
            Box::pin(async move { reply })
        }
    }

    impl SarReviewer for Fixed<SubjectAccessReviewStatus> {
        fn review<'a>(
            &'a self,
            _identity: &'a Identity,
            _attrs: AuthzAttrs<'a>,
        ) -> BoxFuture<'a, Result<SubjectAccessReviewStatus, String>> {
            let reply = self.answer();
            Box::pin(async move { reply })
        }
    }

    fn x509() -> ClientCertAuthenticator {
        let ca =
            rk_authn::ClusterCa::generate(&rk_authn::CaBootstrapConfig::default(), &SystemClock)
                .expect("ca");
        ClientCertAuthenticator::new(&[ca.cert_der().to_vec()]).expect("x509")
    }

    fn authenticated(user: &str) -> TokenReviewStatus {
        TokenReviewStatus {
            authenticated: true,
            user: UserInfo {
                username: user.to_owned(),
                uid: "u-1".to_owned(),
                groups: vec!["system:serviceaccounts".to_owned()],
                extra: Some(BTreeMap::from([(
                    "authentication.kubernetes.io/pod-name".to_owned(),
                    Some(vec!["p".to_owned()]),
                )])),
            },
            ..TokenReviewStatus::default()
        }
    }

    fn sar(allowed: bool, denied: bool) -> SubjectAccessReviewStatus {
        SubjectAccessReviewStatus {
            allowed,
            denied,
            ..SubjectAccessReviewStatus::default()
        }
    }

    const fn attrs(subresource: &str) -> AuthzAttrs<'_> {
        AuthzAttrs {
            verb: "get",
            subresource,
            node_name: "node-a",
        }
    }

    #[test]
    fn bearer_header_parses_like_upstream() {
        assert_eq!(bearer_token("Bearer abc"), Some("abc"));
        assert_eq!(bearer_token("  bearer abc  "), Some("abc"));
        assert_eq!(bearer_token("BEARER abc extra"), Some("abc"));
        assert_eq!(bearer_token("Bearer"), None);
        assert_eq!(bearer_token("Bearer  abc"), None, "empty token");
        assert_eq!(bearer_token("Basic abc"), None);
        assert_eq!(bearer_token(""), None);
    }

    #[tokio::test]
    async fn reviewed_token_is_cached_for_two_minutes_with_authenticated_group() {
        let (rev, calls) = Fixed::new(Ok(authenticated("system:serviceaccount:kube-system:ms")));
        let authn = WebhookAuthenticator::new(x509(), rev).expect("authn");
        let t0 = Instant::now();
        let id = authn.authenticate_token("tok", t0).await.expect("ok");
        assert_eq!(id.username, "system:serviceaccount:kube-system:ms");
        assert_eq!(id.uid, "u-1");
        assert!(id.in_group("system:serviceaccounts") && id.in_group(GROUP_SYSTEM_AUTHENTICATED));
        assert_eq!(
            id.extra.get("authentication.kubernetes.io/pod-name"),
            Some(&vec!["p".to_owned()])
        );
        let again = authn
            .authenticate_token("tok", t0 + TOKEN_CACHE_TTL - Duration::from_secs(1))
            .await
            .expect("cached");
        assert_eq!(again, id);
        assert_eq!(calls.load(Ordering::SeqCst), 1, "served from the cache");
        // Another token is reviewed on its own.
        authn.authenticate_token("tok2", t0).await.expect("ok");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // Expired: reviewed again (now revoked).
        authn.reviewer.set(Ok(TokenReviewStatus::default()));
        assert_eq!(
            authn.authenticate_token("tok", t0 + TOKEN_CACHE_TTL).await,
            Err(INVALID_BEARER_TOKEN.to_owned())
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn rejected_token_is_cached_but_review_errors_are_not() {
        let (rev, calls) = Fixed::new(Ok(TokenReviewStatus::default()));
        let authn = WebhookAuthenticator::new(x509(), rev).expect("authn");
        let t0 = Instant::now();
        for dt in [0, 60, 119] {
            assert_eq!(
                authn
                    .authenticate_token("bad", t0 + Duration::from_secs(dt))
                    .await,
                Err(INVALID_BEARER_TOKEN.to_owned())
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1, "a rejection is cached");

        // A review answering status.error is an error: refused, not cached.
        authn.reviewer.set(Ok(TokenReviewStatus {
            error: "token authentication failed".to_owned(),
            ..TokenReviewStatus::default()
        }));
        for _ in 0..2 {
            assert_eq!(
                authn.authenticate_token("other", t0).await,
                Err(INVALID_BEARER_TOKEN.to_owned())
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // The API server is unreachable: fail closed, not cached; a later
        // success is served.
        authn.reviewer.set(Err("connection refused".to_owned()));
        for _ in 0..2 {
            assert_eq!(
                authn.authenticate_token("good", t0).await,
                Err(TOKEN_REVIEW_FAILED.to_owned())
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 5);
        authn.reviewer.set(Ok(authenticated("u")));
        assert!(authn.authenticate_token("good", t0).await.is_ok());
        // An authenticated review without a user name never authenticates.
        authn.reviewer.set(Ok(authenticated("")));
        assert_eq!(
            authn.authenticate_token("nameless", t0).await,
            Err(INVALID_BEARER_TOKEN.to_owned())
        );
    }

    #[tokio::test]
    async fn requests_without_credentials_stay_anonymous_401() {
        let (rev, calls) = Fixed::new(Ok(authenticated("u")));
        let authn = WebhookAuthenticator::new(x509(), rev).expect("authn");
        for header in [None, Some("Basic dTpw"), Some("Bearer ")] {
            let creds = Credentials {
                client_cert_chain: &[],
                authorization_header: header,
                x509_cache: None,
            };
            assert_eq!(
                authn.authenticate_async(&creds).await,
                Err(CREDENTIALS_REQUIRED.to_owned()),
                "{header:?}"
            );
            assert_eq!(
                authn.authenticate(&creds),
                Err(CREDENTIALS_REQUIRED.to_owned())
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let creds = Credentials {
            client_cert_chain: &[],
            authorization_header: Some("Bearer tok"),
            x509_cache: None,
        };
        assert_eq!(
            authn.authenticate_async(&creds).await.expect("ok").username,
            "u"
        );
        // A certificate that does not verify still lets a valid token in
        // (upstream union); without a token its error is the answer.
        let junk: &[&[u8]] = &[b"not a certificate".as_slice()];
        let creds = Credentials {
            client_cert_chain: junk,
            authorization_header: Some("Bearer tok"),
            x509_cache: None,
        };
        assert_eq!(
            authn.authenticate_async(&creds).await.expect("ok").username,
            "u"
        );
        let creds = Credentials {
            client_cert_chain: junk,
            authorization_header: None,
            x509_cache: None,
        };
        let err = authn
            .authenticate_async(&creds)
            .await
            .expect_err("bad cert");
        assert_ne!(err, CREDENTIALS_REQUIRED);
    }

    #[tokio::test]
    async fn sar_caches_allowed_five_minutes_denied_thirty_seconds_errors_never() {
        let (rev, calls) = Fixed::new(Ok(sar(true, false)));
        let authz = CachedSarAuthorizer::new(rev);
        let id = Identity::new("ms").with_group(GROUP_SYSTEM_AUTHENTICATED);
        let t0 = Instant::now();
        assert!(authz.decide(&id, attrs("metrics"), t0).await);
        assert!(
            authz
                .decide(
                    &id,
                    attrs("metrics"),
                    t0 + SAR_ALLOW_TTL - Duration::from_secs(1)
                )
                .await
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // Other attributes, or another caller: their own review.
        authz.reviewer.set(Ok(sar(false, false)));
        assert!(!authz.decide(&id, attrs("stats"), t0).await);
        assert!(
            !authz
                .decide(&Identity::new("other"), attrs("metrics"), t0)
                .await
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        // Denied: cached 30s only.
        authz.reviewer.set(Ok(sar(true, false)));
        assert!(
            !authz
                .decide(
                    &id,
                    attrs("stats"),
                    t0 + SAR_DENY_TTL - Duration::from_secs(1)
                )
                .await
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert!(authz.decide(&id, attrs("stats"), t0 + SAR_DENY_TTL).await);
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        // Allowed expires after 5m.
        authz.reviewer.set(Ok(sar(false, false)));
        assert!(
            !authz
                .decide(&id, attrs("metrics"), t0 + SAR_ALLOW_TTL)
                .await
        );
        // allowed && denied denies.
        authz.reviewer.set(Ok(sar(true, true)));
        assert!(!authz.decide(&id, attrs("log"), t0).await);
        // A failed review denies and is not cached.
        authz.reviewer.set(Err("API server unavailable".to_owned()));
        let before = calls.load(Ordering::SeqCst);
        assert!(!authz.decide(&id, attrs("proxy"), t0).await);
        assert!(!authz.decide(&id, attrs("proxy"), t0).await);
        assert_eq!(calls.load(Ordering::SeqCst), before + 2);
        authz.reviewer.set(Ok(sar(true, false)));
        assert!(authz.decide(&id, attrs("proxy"), t0).await);
        // The sync path never allows.
        assert!(!authz.authorize(&id, &attrs("proxy")));
    }

    #[test]
    fn caches_stay_bounded() {
        let cache: TtlCache<u32, u32> = TtlCache::new(2);
        let t0 = Instant::now();
        cache.put(1, 1, Duration::from_secs(10), t0);
        cache.put(2, 2, Duration::from_secs(20), t0);
        cache.put(3, 3, Duration::from_secs(30), t0);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get(&1, t0), None, "the soonest-expiring entry went");
        assert_eq!(cache.get(&3, t0), Some(3));
        // Expired entries go before live ones.
        cache.put(4, 4, Duration::from_secs(40), t0 + Duration::from_secs(25));
        assert_eq!(cache.get(&2, t0), None);
        assert_eq!(cache.get(&3, t0 + Duration::from_secs(25)), Some(3));
        assert_eq!(cache.get(&4, t0 + Duration::from_secs(25)), Some(4));
        // Replacing a present key never evicts.
        cache.put(4, 5, Duration::from_secs(40), t0 + Duration::from_secs(25));
        assert_eq!(cache.len(), 2);
    }
}
