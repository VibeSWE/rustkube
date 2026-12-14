//! Authenticator chain (`X.509` -> `ServiceAccount JWT` -> constant-time `BootstrapToken`)
//! with **anonymous requests denied by default** (HTTP 401).

use core::fmt;
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use rk_api_authentication::{TokenReview, TokenReviewStatus, UserInfo};
use rk_api_meta::Time;
use rk_client_api::{GROUP_SYSTEM_AUTHENTICATED, Identity};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::error::{AuthError, AuthResult};
use crate::jwt::{
    BoundObjectLookup, ServiceAccountTokenAuthenticator, SignatureVerifiedToken,
    identity_to_user_info,
};
use crate::x509::X509Authenticator;

/// Built-in group assigned to Kubernetes bootstrap token callers.
pub const GROUP_SYSTEM_BOOTSTRAPPERS: &str = "system:bootstrappers";
/// Required prefix for all extra groups assigned to a Kubernetes bootstrap token.
pub const BOOTSTRAP_EXTRA_GROUP_PREFIX: &str = "system:bootstrappers:";
/// Username prefix for Kubernetes bootstrap token callers (`system:bootstrap:<token-id>`).
pub const BOOTSTRAP_USER_PREFIX: &str = "system:bootstrap:";
/// `UserInfo.extra` key carrying the ONE node name a node-bound bootstrap
/// token ([`BootstrapToken::with_node_binding`]) may enroll as. Stamped ONLY
/// by [`BootstrapTokenAuthenticator`] for a token that carries a binding
/// (never by X.509 / ServiceAccount authentication, never impersonable: the
/// API server reserves it), it is copied onto a CSR's `spec.extra`, so the
/// CSR approver can tell an operator-authorized re-join of an EXISTING Node
/// (e.g. a Node kept by `rustkube migrate import`) from a hijack attempt.
pub const EXTRA_BOOTSTRAP_NODE_NAME: &str = "authentication.rustkube.io/bootstrap-token-node-name";
/// Attribute of a bootstrap token spec ([`BootstrapToken::parse_spec`])
/// binding the token to exactly one node name: `<id>.<secret> node=<name>`.
pub const BOOTSTRAP_NODE_BINDING_ATTR: &str = "node=";

const BOOTSTRAP_ID_LEN: usize = 6;
const BOOTSTRAP_SECRET_LEN: usize = 16;
const BOOTSTRAP_TOTAL_LEN: usize = BOOTSTRAP_ID_LEN + 1 + BOOTSTRAP_SECRET_LEN;

/// Kubernetes bootstrap token (`<6-char-id>.<16-char-secret>`) with zeroizing secret bytes.
#[derive(Clone)]
pub struct BootstrapToken {
    id: String,
    full_token: Zeroizing<String>,
    groups: Vec<String>,
    expiration_unix: Option<i64>,
    usage_authentication: bool,
    node_binding: Option<String>,
}

impl fmt::Debug for BootstrapToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapToken")
            .field("id", &self.id)
            .field("groups", &self.groups)
            .field("expiration_unix", &self.expiration_unix)
            .field("usage_authentication", &self.usage_authentication)
            .field("node_binding", &self.node_binding)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl BootstrapToken {
    /// Creates a validated Kubernetes bootstrap token (`[a-z0-9]{6}.[a-z0-9]{16}`).
    ///
    /// Defaults to `usage_authentication = true` for builder ergonomics; use
    /// [`Self::with_usage_authentication`] or [`Self::from_secret_data`] when loading
    /// `bootstrap.kubernetes.io/token` Secrets.
    pub fn new(token_id: impl Into<String>, token_secret: impl Into<String>) -> AuthResult<Self> {
        let id = token_id.into();
        let secret = Zeroizing::new(token_secret.into());
        if id.len() != BOOTSTRAP_ID_LEN || !id.bytes().all(is_lower_alnum) {
            return Err(AuthError::invalid_argument(
                "bootstrap token id must be exactly 6 lowercase ASCII alphanumeric characters",
            ));
        }
        if secret.len() != BOOTSTRAP_SECRET_LEN || !secret.bytes().all(is_lower_alnum) {
            return Err(AuthError::invalid_argument(
                "bootstrap token secret must be exactly 16 lowercase ASCII alphanumeric characters",
            ));
        }

        let mut full = Zeroizing::new(String::with_capacity(BOOTSTRAP_TOTAL_LEN));
        full.push_str(&id);
        full.push('.');
        full.push_str(&secret);

        Ok(Self {
            id,
            full_token: full,
            groups: vec![
                GROUP_SYSTEM_BOOTSTRAPPERS.to_owned(),
                GROUP_SYSTEM_AUTHENTICATED.to_owned(),
            ],
            expiration_unix: None,
            usage_authentication: true,
            node_binding: None,
        })
    }

    /// Parses a `<token-id>.<token-secret>` bootstrap token string.
    pub fn parse(token: &str) -> AuthResult<Self> {
        let Some((id, secret)) = token.split_once('.') else {
            return Err(AuthError::invalid_argument(
                "bootstrap token must have <id>.<secret> format",
            ));
        };
        Self::new(id, secret)
    }

    /// Parses a bootstrap token SPEC: `<id>.<secret>`, optionally followed
    /// by whitespace and `node=<name>` ([`BOOTSTRAP_NODE_BINDING_ATTR`]),
    /// which binds the token to exactly that node name
    /// ([`Self::with_node_binding`]). A plain `<id>.<secret>` (the original
    /// format) stays an unbound token. Any other attribute, or a second
    /// `node=`, is rejected (fail closed: a typo never silently yields a
    /// token of other scope). Error messages never contain the secret.
    pub fn parse_spec(spec: &str) -> AuthResult<Self> {
        let mut parts = spec.split_ascii_whitespace();
        let Some(token) = parts.next() else {
            return Err(AuthError::invalid_argument("empty bootstrap token spec"));
        };
        let mut parsed = Self::parse(token)?;
        for attr in parts {
            let Some(node) = attr.strip_prefix(BOOTSTRAP_NODE_BINDING_ATTR) else {
                return Err(AuthError::invalid_argument(format!(
                    "unknown bootstrap token attribute {attr:?}: expected \
                     {BOOTSTRAP_NODE_BINDING_ATTR}<node-name>"
                )));
            };
            if parsed.node_binding.is_some() {
                return Err(AuthError::invalid_argument(
                    "a bootstrap token may be bound to at most one node name",
                ));
            }
            parsed = parsed.with_node_binding(node)?;
        }
        Ok(parsed)
    }

    /// Binds this token to exactly one node name (a DNS subdomain): its
    /// callers carry `extra[`[`EXTRA_BOOTSTRAP_NODE_NAME`]`] = [node]`, and
    /// the CSR approver lets them enroll as that node ONLY — also when a
    /// `Node` of that name already exists (re-joining an imported Node).
    pub fn with_node_binding(mut self, node: impl Into<String>) -> AuthResult<Self> {
        let node = node.into();
        if node.is_empty()
            || node.len() > 253
            || !rk_api_meta::validation::is_dns1123_subdomain(&node).is_empty()
        {
            return Err(AuthError::invalid_argument(format!(
                "bootstrap token node binding {node:?} must be a DNS subdomain node name"
            )));
        }
        self.node_binding = Some(node);
        Ok(self)
    }

    /// The node name this token is bound to ([`Self::with_node_binding`]).
    #[inline]
    #[must_use]
    pub fn node_binding(&self) -> Option<&str> {
        self.node_binding.as_deref()
    }

    /// Loads a [`BootstrapToken`] from a Kubernetes `bootstrap.kubernetes.io/token` Secret's
    /// string data fields (`token-id`, `token-secret`, `usage-bootstrap-authentication`,
    /// `auth-extra-groups`, `expiration`).
    ///
    /// Matching upstream Kubernetes, `usage-bootstrap-authentication` defaults to `false`
    /// unless explicitly set to `"true"`, and every extra group must match
    /// `system:bootstrappers:[a-z0-9:-]+`.
    pub fn from_secret_data(data: &BTreeMap<String, String>) -> AuthResult<Self> {
        let id = data
            .get("token-id")
            .ok_or_else(|| AuthError::invalid_argument("bootstrap secret missing token-id"))?;
        let secret = data
            .get("token-secret")
            .ok_or_else(|| AuthError::invalid_argument("bootstrap secret missing token-secret"))?;

        let usage_auth = match data
            .get("usage-bootstrap-authentication")
            .map(String::as_str)
        {
            Some("true") => true,
            Some("false") | None => false,
            Some(other) => {
                return Err(AuthError::invalid_argument(format!(
                    "invalid usage-bootstrap-authentication value {other:?}: expected \"true\" or \"false\""
                )));
            }
        };

        let mut token = Self::new(id, secret)?.with_usage_authentication(usage_auth);

        if let Some(extra_groups) = data.get("auth-extra-groups") {
            if !extra_groups.is_empty() {
                for raw in extra_groups.split(',') {
                    token = token.with_group(raw)?;
                }
            }
        }

        if let Some(exp_str) = data.get("expiration") {
            if !exp_str.is_empty() {
                let parsed = Time::parse(exp_str).map_err(|_err| {
                    AuthError::invalid_argument(format!(
                        "invalid bootstrap token RFC3339 expiration {exp_str:?}"
                    ))
                })?;
                token = token.with_expiration_unix(parsed.unix_seconds());
            }
        }

        Ok(token)
    }

    /// Appends a validated extra group matching `system:bootstrappers:[a-z0-9:-]+`.
    ///
    /// Rejects `system:masters` and any other group outside the `system:bootstrappers:` prefix.
    pub fn with_group(mut self, group: impl Into<String>) -> AuthResult<Self> {
        let g = group.into();
        validate_bootstrap_extra_group(&g)?;
        if !self.groups.iter().any(|existing| existing == &g) {
            self.groups.push(g);
        }
        Ok(self)
    }

    /// Configures whether this bootstrap token is enabled for bearer authentication
    /// (`usage-bootstrap-authentication`). Signing-only tokens (`false`) are refused
    /// during bearer authentication.
    #[must_use]
    pub const fn with_usage_authentication(mut self, enabled: bool) -> Self {
        self.usage_authentication = enabled;
        self
    }

    /// Returns `true` when this bootstrap token is permitted for bearer authentication.
    #[inline]
    #[must_use]
    pub const fn usage_authentication(&self) -> bool {
        self.usage_authentication
    }

    /// Sets an optional expiration timestamp (Unix seconds).
    #[must_use]
    pub const fn with_expiration_unix(mut self, exp_unix: i64) -> Self {
        self.expiration_unix = Some(exp_unix);
        self
    }

    /// Public 6-character bootstrap token ID.
    #[inline]
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Full `<id>.<secret>` token string.
    #[inline]
    #[must_use]
    pub fn as_token_str(&self) -> &str {
        &self.full_token
    }
}

fn validate_bootstrap_extra_group(group: &str) -> AuthResult<()> {
    let Some(suffix) = group.strip_prefix(BOOTSTRAP_EXTRA_GROUP_PREFIX) else {
        return Err(AuthError::invalid_argument(format!(
            "bootstrap token extra group {group:?} must start with {BOOTSTRAP_EXTRA_GROUP_PREFIX:?}"
        )));
    };
    if suffix.is_empty()
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b':' || b == b'-')
    {
        return Err(AuthError::invalid_argument(format!(
            "bootstrap token extra group {group:?} must match `system:bootstrappers:[a-z0-9:-]+`"
        )));
    }
    Ok(())
}

fn is_lower_alnum(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

/// Constant-time (`subtle::ConstantTimeEq`) Kubernetes bootstrap token authenticator.
#[derive(Debug)]
pub struct BootstrapTokenAuthenticator {
    tokens: RwLock<Arc<[BootstrapToken]>>,
}

impl Default for BootstrapTokenAuthenticator {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl BootstrapTokenAuthenticator {
    /// Creates a new [`BootstrapTokenAuthenticator`] with the given bootstrap tokens.
    #[must_use]
    pub fn new(tokens: Vec<BootstrapToken>) -> Self {
        Self {
            tokens: RwLock::new(Arc::from(tokens)),
        }
    }

    /// Atomically replaces the active set of bootstrap tokens.
    pub fn reload(&self, tokens: Vec<BootstrapToken>) {
        let next: Arc<[BootstrapToken]> = Arc::from(tokens);
        let mut guard = match self.tokens.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = next;
    }

    /// Verifies `presented_token` in constant time across all configured bootstrap tokens.
    pub fn authenticate(&self, presented_token: &str, clock: &dyn Clock) -> AuthResult<Identity> {
        let presented_bytes = presented_token.as_bytes();
        if presented_bytes.len() != BOOTSTRAP_TOTAL_LEN {
            return Err(AuthError::invalid_token("invalid bootstrap token"));
        }

        let snapshot = {
            let guard = match self.tokens.read() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            Arc::clone(&guard)
        };

        // Scan every token without short-circuiting so timing does not leak match index.
        let mut matched_idx: Option<usize> = None;
        for (idx, candidate) in snapshot.iter().enumerate() {
            let eq = presented_bytes.ct_eq(candidate.full_token.as_bytes());
            if bool::from(eq) {
                matched_idx = Some(idx);
            }
        }

        let Some(idx) = matched_idx else {
            return Err(AuthError::invalid_token("invalid bootstrap token"));
        };
        let Some(token) = snapshot.get(idx) else {
            return Err(AuthError::invalid_token("invalid bootstrap token"));
        };

        if !token.usage_authentication {
            return Err(AuthError::invalid_token(
                "bootstrap token is not enabled for authentication",
            ));
        }

        if let Some(exp) = token.expiration_unix {
            if clock.now_unix_secs() >= exp {
                return Err(AuthError::expired_token("bootstrap token has expired"));
            }
        }

        let mut username = String::with_capacity(BOOTSTRAP_USER_PREFIX.len() + token.id.len());
        username.push_str(BOOTSTRAP_USER_PREFIX);
        username.push_str(&token.id);

        let mut identity = Identity::new(username).with_groups(token.groups.clone());
        identity = identity.with_group(GROUP_SYSTEM_AUTHENTICATED);
        if let Some(node) = &token.node_binding {
            identity
                .extra
                .insert(EXTRA_BOOTSTRAP_NODE_NAME.to_owned(), vec![node.clone()]);
        }
        Ok(identity)
    }
}

/// Which authenticator in [`AuthenticatorChain`] authenticated a request.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum AuthMethod {
    /// Authenticated via X.509 client certificate.
    X509,
    /// Authenticated via bound ServiceAccount JWT bearer token.
    ServiceAccountJwt,
    /// Authenticated via constant-time Kubernetes bootstrap token.
    BootstrapToken,
    /// Explicitly permitted anonymous caller (`system:anonymous`).
    Anonymous,
}

const _: () = assert!(core::mem::size_of::<AuthMethod>() == 1);

/// Successful authentication result emitted by [`AuthenticatorChain::authenticate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthOutcome {
    /// Authenticated caller [`Identity`].
    pub identity: Identity,
    /// Authenticator that produced `identity`.
    pub method: AuthMethod,
    /// Matched audiences (populated for JWT authentication).
    pub audiences: Vec<String>,
}

/// Credentials extracted from an incoming request for [`AuthenticatorChain::authenticate`].
#[derive(Copy, Clone, Default)]
pub struct AuthRequest<'a> {
    /// Peer X.509 DER certificate chain (leaf at index 0, optional intermediates after).
    pub client_cert_chain: &'a [&'a [u8]],
    /// Raw HTTP `Authorization` header value (e.g. `"Bearer eyJ..."`).
    pub authorization_header: Option<&'a str>,
    /// Optional required audiences override (empty => authenticator's default API audiences).
    pub required_audiences: &'a [&'a str],
}

/// Result of the lookup-free first phase of chain authentication
/// ([`AuthenticatorChain::authenticate_begin`],
/// [`AuthenticatorChain::token_review_begin`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BearerStep {
    /// Authenticated without consulting bound objects (X.509, bootstrap
    /// token, permitted anonymous).
    Authenticated(AuthOutcome),
    /// A ServiceAccount JWT whose signature and standard claims verified;
    /// resolve the objects named by
    /// [`SignatureVerifiedToken::kubernetes_claims`] and finish with
    /// [`AuthenticatorChain::finish_bound`].
    NeedsBoundObjects(SignatureVerifiedToken),
}

impl fmt::Debug for AuthRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthRequest")
            .field("client_cert_chain_len", &self.client_cert_chain.len())
            .field(
                "authorization_header",
                &self.authorization_header.map(|_| "[REDACTED]"),
            )
            .field("required_audiences", &self.required_audiences)
            .finish()
    }
}

/// Ordered authentication pipeline:
/// `X.509 client cert` -> `Bearer ServiceAccount JWT` -> `BootstrapToken` -> `Anonymous (DENIED by default)`.
#[derive(Debug, Default)]
pub struct AuthenticatorChain {
    x509: Option<Arc<X509Authenticator>>,
    service_account: Option<Arc<ServiceAccountTokenAuthenticator>>,
    bootstrap: Option<Arc<BootstrapTokenAuthenticator>>,
    api_audiences: Vec<String>,
    allow_anonymous: bool,
}

impl AuthenticatorChain {
    /// Creates an empty [`AuthenticatorChain`] with **anonymous access disabled** (default-deny).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an [`X509Authenticator`] for peer client certificates.
    #[must_use]
    pub fn with_x509(mut self, x509: Arc<X509Authenticator>) -> Self {
        self.x509 = Some(x509);
        self
    }

    /// The registered [`X509Authenticator`], if any (callers holding a
    /// per-connection [`crate::X509ConnCache`] use it directly; the chain's
    /// x509-first precedence is unchanged).
    #[must_use]
    pub fn x509(&self) -> Option<&Arc<X509Authenticator>> {
        self.x509.as_ref()
    }

    /// Registers a [`ServiceAccountTokenAuthenticator`] for Bearer JWTs.
    #[must_use]
    pub fn with_service_account(mut self, sa: Arc<ServiceAccountTokenAuthenticator>) -> Self {
        self.service_account = Some(sa);
        self
    }

    /// Registers a [`BootstrapTokenAuthenticator`] for constant-time Bearer bootstrap tokens.
    #[must_use]
    pub fn with_bootstrap(mut self, bootstrap: Arc<BootstrapTokenAuthenticator>) -> Self {
        self.bootstrap = Some(bootstrap);
        self
    }

    /// Configures explicit API server audiences used for non-JWT bearer authenticators
    /// (such as [`BootstrapTokenAuthenticator`]) when `TokenReview` or requests specify
    /// required audiences. Defaults to the configured [`ServiceAccountTokenAuthenticator`]'s
    /// default audiences when present.
    pub fn with_api_audiences(mut self, audiences: Vec<String>) -> AuthResult<Self> {
        if audiences.is_empty() || audiences.iter().any(String::is_empty) {
            return Err(AuthError::invalid_argument(
                "api_audiences must be non-empty with non-empty entries",
            ));
        }
        self.api_audiences = audiences;
        Ok(self)
    }

    /// Explicitly opts in (or out) of anonymous authentication when no credentials are presented.
    ///
    /// Default is `false` (strictly fail-closed with HTTP 401). Even when `true`,
    /// malformed or invalid credentials STILL fail closed with HTTP 401.
    #[must_use]
    pub const fn with_allow_anonymous(mut self, allow: bool) -> Self {
        self.allow_anonymous = allow;
        self
    }

    /// Returns `true` if anonymous fallback is enabled for uncredentialed requests.
    #[inline]
    #[must_use]
    pub const fn allows_anonymous(&self) -> bool {
        self.allow_anonymous
    }

    /// Authenticates `req` against the configured chain.
    pub fn authenticate(
        &self,
        req: &AuthRequest<'_>,
        lookup: &dyn BoundObjectLookup,
        clock: &dyn Clock,
    ) -> AuthResult<AuthOutcome> {
        match self.authenticate_begin(req, clock)? {
            BearerStep::Authenticated(outcome) => Ok(outcome),
            BearerStep::NeedsBoundObjects(verified) => self.finish_bound(verified, lookup),
        }
    }

    /// Lookup-free first phase of [`Self::authenticate`] (identical
    /// authenticator order and error semantics): a ServiceAccount JWT is
    /// only returned as [`BearerStep::NeedsBoundObjects`] once its signature
    /// and standard claims verified, so callers that resolve bound objects
    /// asynchronously never read storage on behalf of a forged token.
    pub fn authenticate_begin(
        &self,
        req: &AuthRequest<'_>,
        clock: &dyn Clock,
    ) -> AuthResult<BearerStep> {
        let mut presented_credential = false;
        let mut last_error: Option<AuthError> = None;

        // 1. X.509 client certificate authentication.
        if let Some((&leaf, intermediates)) = req.client_cert_chain.split_first() {
            presented_credential = true;
            if let Some(x509) = &self.x509 {
                match x509.authenticate_der(leaf, intermediates, clock) {
                    Ok(identity) => {
                        return Ok(BearerStep::Authenticated(AuthOutcome {
                            identity,
                            method: AuthMethod::X509,
                            audiences: Vec::new(),
                        }));
                    }
                    Err(err) => last_error = Some(err),
                }
            } else {
                last_error = Some(AuthError::invalid_certificate(
                    "client certificate authentication is not configured",
                ));
            }
        }

        // 2. HTTP `Authorization: Bearer <token>` authentication (SA JWT -> BootstrapToken).
        if let Some(header) = req.authorization_header {
            presented_credential = true;
            let token = parse_bearer_header(header)?;
            match self.begin_bearer(token, req.required_audiences, clock) {
                Ok(step) => return Ok(step),
                Err(err) => last_error = Some(err),
            }
        }

        // Never downgrade presented invalid credentials to anonymous.
        if presented_credential {
            return Err(last_error.unwrap_or_else(|| {
                AuthError::unauthenticated("presented credentials failed authentication")
            }));
        }

        // 3. Uncredentialed request: anonymous is DENIED by default.
        if self.allow_anonymous {
            Ok(BearerStep::Authenticated(AuthOutcome {
                identity: Identity::anonymous(),
                method: AuthMethod::Anonymous,
                audiences: Vec::new(),
            }))
        } else {
            Err(AuthError::unauthenticated(
                "unauthenticated request denied (anonymous authentication is disabled)",
            ))
        }
    }

    /// Handles a Kubernetes `authentication.k8s.io/v1` [`TokenReview`] across all
    /// configured bearer authenticators (`ServiceAccount JWT` and `BootstrapToken`),
    /// enforcing exact audience intersection.
    #[must_use]
    pub fn handle_token_review(
        &self,
        review: &TokenReview,
        lookup: &dyn BoundObjectLookup,
        clock: &dyn Clock,
    ) -> TokenReview {
        let result = match self.token_review_begin(review, clock) {
            Ok(BearerStep::Authenticated(outcome)) => Ok(outcome),
            Ok(BearerStep::NeedsBoundObjects(verified)) => self.finish_bound(verified, lookup),
            Err(err) => Err(err),
        };
        token_review_response(review, result)
    }

    /// Lookup-free first phase of [`Self::handle_token_review`] (see
    /// [`Self::authenticate_begin`]); render the final result with
    /// [`token_review_response`].
    pub fn token_review_begin(
        &self,
        review: &TokenReview,
        clock: &dyn Clock,
    ) -> AuthResult<BearerStep> {
        let req_auds: Vec<&str> = review.spec.audiences.iter().map(String::as_str).collect();
        self.begin_bearer(&review.spec.token, &req_auds, clock)
    }

    /// Second phase: checks the bound objects of a signature-verified
    /// ServiceAccount JWT against `lookup`.
    pub fn finish_bound(
        &self,
        verified: SignatureVerifiedToken,
        lookup: &dyn BoundObjectLookup,
    ) -> AuthResult<AuthOutcome> {
        let Some(sa) = &self.service_account else {
            return Err(AuthError::invalid_token(
                "no ServiceAccount token authenticator is configured",
            ));
        };
        let verified = sa.verify_bound_objects(verified, lookup)?;
        Ok(AuthOutcome {
            identity: verified.identity,
            method: AuthMethod::ServiceAccountJwt,
            audiences: verified.matched_audiences,
        })
    }

    fn match_bootstrap_audiences(&self, required_audiences: &[&str]) -> AuthResult<Vec<String>> {
        let api_auds: &[String] = if !self.api_audiences.is_empty() {
            &self.api_audiences
        } else if let Some(sa) = &self.service_account {
            sa.default_audiences()
        } else {
            &[]
        };
        if required_audiences.is_empty() {
            return Ok(api_auds.to_vec());
        }
        let mut matched = Vec::new();
        for &req in required_audiences {
            if api_auds.iter().any(|a| a == req) && !matched.iter().any(|m| m == req) {
                matched.push(req.to_owned());
            }
        }
        if matched.is_empty() {
            return Err(AuthError::invalid_audience(
                "bootstrap token audience does not match any required audience",
            ));
        }
        Ok(matched)
    }

    fn begin_bearer(
        &self,
        token: &str,
        required_audiences: &[&str],
        clock: &dyn Clock,
    ) -> AuthResult<BearerStep> {
        let dot_count = token.bytes().filter(|&b| b == b'.').count();

        // Dispatch bootstrap-shaped tokens (`<id>.<secret>`, 1 dot) directly to BootstrapTokenAuthenticator
        // when configured, while JWTs (2 dots) go to ServiceAccountTokenAuthenticator so exact error kinds
        // (ExpiredToken, InvalidAudience, RevokedBoundObject, etc.) are preserved.
        if dot_count == 1 {
            if let Some(bootstrap) = &self.bootstrap {
                let identity = bootstrap.authenticate(token, clock)?;
                let audiences = self.match_bootstrap_audiences(required_audiences)?;
                return Ok(BearerStep::Authenticated(AuthOutcome {
                    identity,
                    method: AuthMethod::BootstrapToken,
                    audiences,
                }));
            }
        }

        // Bound objects are resolved only after this lookup-free signature
        // + claims verification succeeded (`finish_bound`). A verified token
        // always has exactly three segments, so the bootstrap fallback below
        // (non-JWT shapes only) can never apply to a bound-object failure.
        if let Some(sa) = &self.service_account {
            match sa.verify_signed_claims(token, required_audiences, clock) {
                Ok(verified) => return Ok(BearerStep::NeedsBoundObjects(verified)),
                Err(sa_err) => {
                    if dot_count != 2 {
                        if let Some(bootstrap) = &self.bootstrap {
                            if let Ok(identity) = bootstrap.authenticate(token, clock) {
                                let audiences =
                                    self.match_bootstrap_audiences(required_audiences)?;
                                return Ok(BearerStep::Authenticated(AuthOutcome {
                                    identity,
                                    method: AuthMethod::BootstrapToken,
                                    audiences,
                                }));
                            }
                        }
                    }
                    return Err(sa_err);
                }
            }
        }

        if let Some(bootstrap) = &self.bootstrap {
            let identity = bootstrap.authenticate(token, clock)?;
            let audiences = self.match_bootstrap_audiences(required_audiences)?;
            return Ok(BearerStep::Authenticated(AuthOutcome {
                identity,
                method: AuthMethod::BootstrapToken,
                audiences,
            }));
        }

        Err(AuthError::invalid_token(
            "no bearer token authenticator is configured",
        ))
    }
}

/// Renders a `TokenReview` response for `result`: failures carry only the
/// generic [`AuthErrorKind::public_token_review_message`](crate::AuthErrorKind::public_token_review_message),
/// never internal verifier or storage diagnostics.
///
/// F-079 (WON'T FIX, intentional divergence): upstream's TokenReview REST
/// handler copies the authenticator chain's `err.Error()` into
/// `status.error`, which can carry storage and verifier internals. RustKube
/// keeps the generic per-kind text on purpose; `authenticated` and the HTTP
/// status are upstream-identical, and clients do not parse the text.
#[must_use]
pub fn token_review_response(review: &TokenReview, result: AuthResult<AuthOutcome>) -> TokenReview {
    let mut resp = review.clone();
    resp.status = match result {
        Ok(outcome) => TokenReviewStatus {
            authenticated: true,
            user: identity_to_user_info(&outcome.identity),
            audiences: outcome.audiences,
            error: String::new(),
        },
        Err(err) => TokenReviewStatus {
            authenticated: false,
            user: UserInfo::default(),
            audiences: Vec::new(),
            error: err.kind().public_token_review_message().to_owned(),
        },
    };
    resp
}

/// Strictly parses an HTTP `Authorization: Bearer <token>` header value.
pub fn parse_bearer_header(header: &str) -> AuthResult<&str> {
    let trimmed = header.trim();
    let Some((scheme, rest)) = trimmed.split_once(' ') else {
        return Err(AuthError::invalid_token(
            "Authorization header must use Bearer <token> scheme",
        ));
    };
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Err(AuthError::invalid_token(
            "unsupported Authorization scheme; expected Bearer",
        ));
    }
    let token = rest.trim();
    if token.is_empty()
        || token
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(AuthError::invalid_token(
            "Bearer token is empty or contains whitespace/control characters",
        ));
    }
    Ok(token)
}
