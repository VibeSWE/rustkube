//! Authenticator chain (`X.509` -> `ServiceAccount JWT` -> constant-time `BootstrapToken`)
//! with **anonymous requests denied by default** (HTTP 401).

use core::fmt;
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, RwLock};

use ring::digest::{SHA256, digest};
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
use crate::oidc_auth::OidcAuthenticatorChain;
use crate::x509::X509Authenticator;

/// Built-in group assigned to Kubernetes bootstrap token callers.
pub const GROUP_SYSTEM_BOOTSTRAPPERS: &str = "system:bootstrappers";
/// Required prefix for all extra groups assigned to a Kubernetes bootstrap token.
pub const BOOTSTRAP_EXTRA_GROUP_PREFIX: &str = "system:bootstrappers:";
/// Username prefix for Kubernetes bootstrap token callers (`system:bootstrap:<token-id>`).
pub const BOOTSTRAP_USER_PREFIX: &str = "system:bootstrap:";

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
}

impl fmt::Debug for BootstrapToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapToken")
            .field("id", &self.id)
            .field("groups", &self.groups)
            .field("expiration_unix", &self.expiration_unix)
            .field("usage_authentication", &self.usage_authentication)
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
        Ok(identity)
    }
}

/// Maximum number of static bearer token entries loaded from `--token-auth-file`.
const MAX_STATIC_TOKENS: usize = 10_000;

/// One static bearer token entry loaded from a Kubernetes `--token-auth-file` CSV
/// (`token,user,uid[,"group1,group2"]`).
///
/// Only the 32-byte SHA-256 digest of the secret token is retained in memory
/// (wrapped in [`Zeroizing`]), eliminating both plaintext-secret retention and
/// variable-length timing leaks during constant-time comparison.
#[derive(Clone)]
pub struct StaticToken {
    token_sha256: Zeroizing<[u8; 32]>,
    username: String,
    uid: String,
    groups: Vec<String>,
}

impl fmt::Debug for StaticToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticToken")
            .field("username", &self.username)
            .field("uid", &self.uid)
            .field("groups", &self.groups)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl StaticToken {
    /// Creates a validated static bearer token entry.
    pub fn new(
        token: &str,
        username: impl Into<String>,
        uid: impl Into<String>,
        groups: Vec<String>,
    ) -> AuthResult<Self> {
        if token.is_empty()
            || token
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(AuthError::invalid_argument(
                "static token must be non-empty and contain no whitespace or control characters",
            ));
        }
        let username = username.into();
        if username.is_empty() {
            return Err(AuthError::invalid_argument(
                "static token username must not be empty",
            ));
        }
        let uid = uid.into();
        let mut dedup_groups = Vec::with_capacity(groups.len() + 1);
        for g in groups {
            if !g.is_empty() && !dedup_groups.iter().any(|existing| existing == &g) {
                dedup_groups.push(g);
            }
        }
        if !dedup_groups.iter().any(|g| g == GROUP_SYSTEM_AUTHENTICATED) {
            dedup_groups.push(GROUP_SYSTEM_AUTHENTICATED.to_owned());
        }
        Ok(Self {
            token_sha256: Zeroizing::new(sha256_bytes(token.as_bytes())),
            username,
            uid,
            groups: dedup_groups,
        })
    }

    /// Username authenticated by this static token.
    #[inline]
    #[must_use]
    pub fn username(&self) -> &str {
        &self.username
    }

    /// UID authenticated by this static token.
    #[inline]
    #[must_use]
    pub fn uid(&self) -> &str {
        &self.uid
    }

    /// Groups assigned to this static token (always includes `system:authenticated`).
    #[inline]
    #[must_use]
    pub fn groups(&self) -> &[String] {
        &self.groups
    }
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, input);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Constant-time (`subtle::ConstantTimeEq` over SHA-256 digests) static bearer
/// token authenticator for upstream Kubernetes `--token-auth-file`.
#[derive(Debug)]
pub struct StaticTokenAuthenticator {
    tokens: Arc<[StaticToken]>,
}

impl StaticTokenAuthenticator {
    /// Builds a [`StaticTokenAuthenticator`] from pre-validated [`StaticToken`]s,
    /// rejecting duplicate tokens.
    pub fn new(tokens: Vec<StaticToken>) -> AuthResult<Self> {
        if tokens.len() > MAX_STATIC_TOKENS {
            return Err(AuthError::invalid_argument(format!(
                "static token file exceeds maximum of {MAX_STATIC_TOKENS} entries"
            )));
        }
        let mut seen = HashSet::with_capacity(tokens.len());
        for entry in &tokens {
            if !seen.insert(*entry.token_sha256) {
                return Err(AuthError::invalid_argument(
                    "duplicate token in static token file",
                ));
            }
        }
        Ok(Self {
            tokens: Arc::from(tokens),
        })
    }

    /// Parses Kubernetes `--token-auth-file` CSV (`token,user,uid[,"g1,g2"]`).
    ///
    /// Empty lines and `#`-prefixed comment lines are ignored; malformed CSV
    /// lines, missing required columns, empty tokens/usernames, or duplicate
    /// tokens fail closed.
    pub fn from_csv(csv: &str) -> AuthResult<Self> {
        let mut tokens = Vec::new();
        for (idx, raw_line) in csv.lines().enumerate() {
            let line_no = idx + 1;
            let line = raw_line.trim_end_matches('\r');
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            let fields = parse_csv_record(line, line_no)?;
            if fields.len() < 3 || fields.len() > 4 {
                return Err(AuthError::invalid_argument(format!(
                    "token-auth-file line {line_no}: expected 3 or 4 CSV fields, got {}",
                    fields.len()
                )));
            }
            let (Some(tok), Some(user), Some(uid)) = (fields.first(), fields.get(1), fields.get(2))
            else {
                return Err(AuthError::invalid_argument(format!(
                    "token-auth-file line {line_no}: missing required fields"
                )));
            };
            let groups = match fields.get(3) {
                Some(raw_groups) if !raw_groups.is_empty() => raw_groups
                    .split(',')
                    .filter(|g| !g.is_empty())
                    .map(str::to_owned)
                    .collect(),
                _ => Vec::new(),
            };
            let entry = StaticToken::new(tok, user.clone(), uid.clone(), groups).map_err(|e| {
                AuthError::invalid_argument(format!("token-auth-file line {line_no}: {e}"))
            })?;
            tokens.push(entry);
            if tokens.len() > MAX_STATIC_TOKENS {
                return Err(AuthError::invalid_argument(format!(
                    "static token file exceeds maximum of {MAX_STATIC_TOKENS} entries"
                )));
            }
        }
        Self::new(tokens)
    }

    /// Number of configured static tokens.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    /// Returns `true` when no static tokens are loaded.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Verifies `presented_token` in constant time across all configured static tokens.
    pub fn authenticate(&self, presented_token: &str) -> AuthResult<Identity> {
        if presented_token.is_empty() || self.tokens.is_empty() {
            return Err(AuthError::invalid_token("invalid bearer token"));
        }
        let presented_digest = Zeroizing::new(sha256_bytes(presented_token.as_bytes()));
        let mut matched_idx: Option<usize> = None;
        for (idx, candidate) in self.tokens.iter().enumerate() {
            let eq = presented_digest
                .as_ref()
                .ct_eq(candidate.token_sha256.as_ref());
            if bool::from(eq) {
                matched_idx = Some(idx);
            }
        }
        let Some(entry) = matched_idx.and_then(|i| self.tokens.get(i)) else {
            return Err(AuthError::invalid_token("invalid bearer token"));
        };
        let mut identity = Identity::new(entry.username.clone()).with_groups(entry.groups.clone());
        if !entry.uid.is_empty() {
            identity = identity.with_uid(entry.uid.clone());
        }
        Ok(identity)
    }
}

/// Parses a single RFC 4180 CSV line without external dependencies.
fn parse_csv_record(line: &str, line_no: usize) -> AuthResult<Vec<String>> {
    let bytes = line.as_bytes();
    let mut fields = Vec::with_capacity(4);
    let mut pos = 0usize;
    loop {
        if bytes.get(pos) == Some(&b'"') {
            pos += 1;
            let mut val = String::new();
            let mut closed = false;
            while let Some(&b) = bytes.get(pos) {
                if b == b'"' {
                    if bytes.get(pos + 1) == Some(&b'"') {
                        val.push('"');
                        pos += 2;
                    } else {
                        pos += 1;
                        closed = true;
                        break;
                    }
                } else {
                    let start = pos;
                    while let Some(&c) = bytes.get(pos) {
                        if c == b'"' {
                            break;
                        }
                        pos += 1;
                    }
                    if let Some(chunk) = line.get(start..pos) {
                        val.push_str(chunk);
                    }
                }
            }
            if !closed {
                return Err(AuthError::invalid_argument(format!(
                    "token-auth-file line {line_no}: unclosed quoted CSV field"
                )));
            }
            fields.push(val);
            match bytes.get(pos) {
                None => break,
                Some(&b',') => {
                    pos += 1;
                    continue;
                }
                Some(_) => {
                    return Err(AuthError::invalid_argument(format!(
                        "token-auth-file line {line_no}: unexpected character after closing quote"
                    )));
                }
            }
        } else {
            let start = pos;
            while let Some(&b) = bytes.get(pos) {
                if b == b',' {
                    break;
                }
                if b == b'"' {
                    return Err(AuthError::invalid_argument(format!(
                        "token-auth-file line {line_no}: bare quote in unquoted CSV field"
                    )));
                }
                pos += 1;
            }
            let chunk = line.get(start..pos).unwrap_or("");
            fields.push(chunk.to_owned());
            if bytes.get(pos) == Some(&b',') {
                pos += 1;
                continue;
            }
            break;
        }
    }
    Ok(fields)
}

/// Which authenticator in [`AuthenticatorChain`] authenticated a request.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum AuthMethod {
    /// Authenticated via X.509 client certificate.
    X509,
    /// Authenticated via bound ServiceAccount JWT bearer token.
    ServiceAccountJwt,
    /// Authenticated via external OIDC JWT bearer token (`AuthenticationConfiguration`).
    OidcJwt,
    /// Authenticated via constant-time Kubernetes bootstrap token.
    BootstrapToken,
    /// Authenticated via constant-time static bearer token (`--token-auth-file`).
    StaticToken,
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
    static_tokens: Option<Arc<StaticTokenAuthenticator>>,
    service_account: Option<Arc<ServiceAccountTokenAuthenticator>>,
    oidc: Option<Arc<OidcAuthenticatorChain>>,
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

    /// Registers a [`StaticTokenAuthenticator`] for constant-time `--token-auth-file`
    /// Bearer authentication.
    #[must_use]
    pub fn with_static_tokens(mut self, static_tokens: Arc<StaticTokenAuthenticator>) -> Self {
        self.static_tokens = Some(static_tokens);
        self
    }

    /// Registers a [`ServiceAccountTokenAuthenticator`] for Bearer JWTs.
    #[must_use]
    pub fn with_service_account(mut self, sa: Arc<ServiceAccountTokenAuthenticator>) -> Self {
        self.service_account = Some(sa);
        self
    }

    /// Registers an [`OidcAuthenticatorChain`] for external OIDC JWTs
    /// (`--authentication-config`).
    #[must_use]
    pub fn with_oidc(mut self, oidc: Arc<OidcAuthenticatorChain>) -> Self {
        self.oidc = Some(oidc);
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

    /// Returns `true` if a ServiceAccount JWT authenticator is configured.
    #[inline]
    #[must_use]
    pub fn has_service_account(&self) -> bool {
        self.service_account.is_some()
    }

    /// Returns the ServiceAccount signing key ring's retirement generation, or
    /// `0` when no ServiceAccount authenticator is configured.
    #[inline]
    #[must_use]
    pub fn sa_key_retirement_generation(&self) -> u64 {
        self.service_account.as_deref().map_or(
            0,
            ServiceAccountTokenAuthenticator::key_retirement_generation,
        )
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
        // Check static bearer tokens (`--token-auth-file`) first when configured,
        // matching upstream `authenticator/token/union` precedence. A miss falls
        // through so ServiceAccount JWTs and bootstrap tokens keep working.
        if let Some(static_tokens) = &self.static_tokens {
            if let Ok(identity) = static_tokens.authenticate(token) {
                let audiences = self.match_bootstrap_audiences(required_audiences)?;
                return Ok(BearerStep::Authenticated(AuthOutcome {
                    identity,
                    method: AuthMethod::StaticToken,
                    audiences,
                }));
            }
        }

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
                    if dot_count == 2 {
                        if let Some(oidc) = &self.oidc {
                            if let Ok(verified) =
                                oidc.authenticate(token, required_audiences, clock)
                            {
                                return Ok(BearerStep::Authenticated(AuthOutcome {
                                    identity: verified.identity,
                                    method: AuthMethod::OidcJwt,
                                    audiences: verified.matched_audiences,
                                }));
                            }
                        }
                    } else if let Some(bootstrap) = &self.bootstrap {
                        if let Ok(identity) = bootstrap.authenticate(token, clock) {
                            let audiences = self.match_bootstrap_audiences(required_audiences)?;
                            return Ok(BearerStep::Authenticated(AuthOutcome {
                                identity,
                                method: AuthMethod::BootstrapToken,
                                audiences,
                            }));
                        }
                    }
                    return Err(sa_err);
                }
            }
        }

        if dot_count == 2 {
            if let Some(oidc) = &self.oidc {
                let verified = oidc.authenticate(token, required_audiences, clock)?;
                return Ok(BearerStep::Authenticated(AuthOutcome {
                    identity: verified.identity,
                    method: AuthMethod::OidcJwt,
                    audiences: verified.matched_audiences,
                }));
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

#[cfg(test)]
mod static_token_tests {
    use super::*;
    use crate::clock::FixedClock;
    use crate::jwt::AllowAllBoundObjects;

    #[test]
    fn static_token_csv_parses_authenticates_and_redacts() {
        let csv = concat!(
            "# upstream test-cmd format\n",
            "\n",
            "admin-token,admin,admin,\"system:masters\"\n",
            "dev-token,alice,uid-42,\"dev,ops\"\n",
            "bare-token,bob,uid-99\n",
        );
        let auth = StaticTokenAuthenticator::from_csv(csv).expect("parse csv");
        assert_eq!(auth.len(), 3);
        assert!(!auth.is_empty());

        let admin = auth.authenticate("admin-token").expect("admin");
        assert_eq!(admin.username, "admin");
        assert_eq!(admin.uid, "admin");
        assert!(admin.groups.iter().any(|g| g == "system:masters"));
        assert!(admin.groups.iter().any(|g| g == GROUP_SYSTEM_AUTHENTICATED));

        let alice = auth.authenticate("dev-token").expect("alice");
        assert_eq!(alice.username, "alice");
        assert_eq!(alice.uid, "uid-42");
        assert_eq!(alice.groups, vec!["dev", "ops", GROUP_SYSTEM_AUTHENTICATED]);

        let bob = auth.authenticate("bare-token").expect("bob");
        assert_eq!(bob.username, "bob");
        assert_eq!(bob.groups, vec![GROUP_SYSTEM_AUTHENTICATED]);

        assert!(auth.authenticate("wrong-token").is_err());
        assert!(auth.authenticate("").is_err());

        // Debug must redact the secret.
        let dbg = format!("{auth:?}");
        assert!(
            !dbg.contains("admin-token"),
            "leaked secret in Debug: {dbg}"
        );
        assert!(dbg.contains("[REDACTED]"));

        // Chain integration + TokenReview.
        let chain = AuthenticatorChain::new().with_static_tokens(Arc::new(auth));
        let req = AuthRequest {
            authorization_header: Some("Bearer admin-token"),
            ..AuthRequest::default()
        };
        let out = chain
            .authenticate(&req, &AllowAllBoundObjects, &FixedClock::new(1_700_000_000))
            .expect("chain auth");
        assert_eq!(out.method, AuthMethod::StaticToken);
        assert_eq!(out.identity.username, "admin");
    }

    #[test]
    fn static_token_csv_fails_closed_on_malformed_or_duplicate_entries() {
        assert!(StaticTokenAuthenticator::from_csv("only,two").is_err());
        assert!(StaticTokenAuthenticator::from_csv("a,b,c,d,e").is_err());
        assert!(StaticTokenAuthenticator::from_csv(",user,uid").is_err());
        assert!(StaticTokenAuthenticator::from_csv("tok,,uid").is_err());
        assert!(StaticTokenAuthenticator::from_csv("bad tok,user,uid").is_err());
        assert!(StaticTokenAuthenticator::from_csv("tok,u,id,\"unclosed").is_err());
        assert!(StaticTokenAuthenticator::from_csv("dup,u1,1\ndup,u2,2\n").is_err());
    }
}
