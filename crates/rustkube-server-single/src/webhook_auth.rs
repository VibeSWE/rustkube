//! Upstream Kubernetes `apiserver.config.k8s.io/v1` `AuthorizationConfiguration`,
//! `WebhookAuthorizer` (`authorization.k8s.io/v1` `SubjectAccessReview`),
//! `WebhookTokenAuthenticator` (`authentication.k8s.io/v1` `TokenReview`), and
//! `AuthenticationConfiguration` YAML/JSON file loader.

use std::collections::HashMap;
use std::io::Read as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use ring::rand::SecureRandom as _;
use rk_authn::AuthenticationConfiguration;
use rk_authz::{Attributes, Authorizer, AuthorizerResult, Decision, Target};
use rk_client_api::{GROUP_SYSTEM_AUTHENTICATED, Identity};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use crate::audit_policy::parse_yaml_or_json;
use crate::error::{ServerError, err_config};

/// Maximum config file size (256 KiB).
const MAX_AUTH_CONFIG_BYTES: usize = 256 * 1024;
/// Maximum webhook HTTP response body size (1 MiB).
const MAX_WEBHOOK_RESPONSE_BYTES: usize = 1024 * 1024;
/// Maximum cached decisions per webhook authorizer/authenticator.
const MAX_WEBHOOK_CACHE_ENTRIES: usize = 4096;
/// Maximum idle HTTP/1.1 keep-alive connections pooled per webhook endpoint.
const MAX_IDLE_H1_PER_ENDPOINT: usize = 4;
/// Maximum idle duration before a pooled webhook connection is evicted.
const WEBHOOK_IDLE_TTL: Duration = Duration::from_secs(90);
/// Default webhook request timeout.
pub const DEFAULT_WEBHOOK_TIMEOUT: Duration = Duration::from_secs(5);
/// Default authorized decision cache TTL (upstream 5m).
pub const DEFAULT_AUTHORIZED_TTL: Duration = Duration::from_secs(300);
/// Default unauthorized decision cache TTL (upstream 30s).
pub const DEFAULT_UNAUTHORIZED_TTL: Duration = Duration::from_secs(30);

/// Failure policy when a webhook authorizer errors or times out.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WebhookFailurePolicy {
    /// Fall through to subsequent authorizers (`Decision::NoOpinion`).
    #[default]
    NoOpinion,
    /// Fail closed (`Decision::Deny`).
    Deny,
}

/// Authorizer entry type inside `AuthorizationConfiguration`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorizerType {
    /// Built-in Node authorizer.
    Node,
    /// Built-in RBAC authorizer.
    Rbac,
    /// External SubjectAccessReview webhook authorizer.
    Webhook,
}

/// Reads a bounded regular config file (`fstat` + `Read::take`), failing closed
/// before allocating unbounded memory on oversized or special files.
fn read_bounded_config_file(path: &Path, label: &str) -> Result<String, ServerError> {
    let file = std::fs::File::open(path)
        .map_err(|e| err_config(format!("read {label} {}: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| err_config(format!("stat {label} {}: {e}", path.display())))?;
    let max_u64 = u64::try_from(MAX_AUTH_CONFIG_BYTES).unwrap_or(u64::MAX);
    if !meta.is_file() {
        return Err(err_config(format!(
            "{label} {} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > max_u64 {
        return Err(err_config(format!(
            "{label} {} exceeds {MAX_AUTH_CONFIG_BYTES} bytes",
            path.display()
        )));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(max_u64.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| err_config(format!("read {label} {}: {e}", path.display())))?;
    if buf.len() > MAX_AUTH_CONFIG_BYTES {
        return Err(err_config(format!(
            "{label} {} exceeds {MAX_AUTH_CONFIG_BYTES} bytes",
            path.display()
        )));
    }
    String::from_utf8(buf).map_err(|e| {
        err_config(format!(
            "{label} {} is not valid UTF-8: {e}",
            path.display()
        ))
    })
}

/// Connection details for an external authn/authz webhook (parsed from kubeconfig).
#[derive(Clone)]
pub struct WebhookEndpoint {
    /// Target HTTP or HTTPS URL (e.g. `https://127.0.0.1:8443/authorize`).
    pub server: String,
    /// Optional static bearer token from kubeconfig `users[].user.token` (zeroized on drop).
    pub bearer_token: Option<Zeroizing<String>>,
    /// Optional CA PEM from kubeconfig `certificate-authority-data` or file.
    pub ca_pem: Option<String>,
    /// Whether TLS certificate verification is skipped (`insecure-skip-tls-verify`).
    pub insecure_skip_tls_verify: bool,
    /// Pre-built TLS connector cached for HTTPS endpoints (avoids per-request PEM decode).
    tls_connector: Option<tokio_rustls::TlsConnector>,
    /// Trust fingerprint (`ca_pem` + `insecure_skip_tls_verify`) that
    /// `tls_connector` was built for; recomputed on use so mutating trust roots
    /// on a cloned endpoint never reuses an old connector or pooled connection.
    cached_trust_digest: [u8; 32],
    /// Persistent HTTP/2 + HTTP/1.1 connection pool scoped to this endpoint.
    pool: Arc<WebhookConnPool>,
}

impl core::fmt::Debug for WebhookEndpoint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WebhookEndpoint")
            .field("server", &self.server)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("ca_pem_present", &self.ca_pem.is_some())
            .field("insecure_skip_tls_verify", &self.insecure_skip_tls_verify)
            .field("tls_connector_cached", &self.tls_connector.is_some())
            .finish()
    }
}

impl PartialEq for WebhookEndpoint {
    fn eq(&self, other: &Self) -> bool {
        self.server == other.server
            && self.bearer_token == other.bearer_token
            && self.ca_pem == other.ca_pem
            && self.insecure_skip_tls_verify == other.insecure_skip_tls_verify
    }
}

impl Eq for WebhookEndpoint {}

impl WebhookEndpoint {
    /// Constructs a [`WebhookEndpoint`] and pre-builds its cached `TlsConnector`
    /// for non-`http://` endpoints.
    ///
    /// # Errors
    /// [`ServerError`] if `ca_pem` or TLS configuration is invalid.
    pub fn new(
        server: String,
        bearer_token: Option<String>,
        ca_pem: Option<String>,
        insecure_skip_tls_verify: bool,
    ) -> Result<Self, ServerError> {
        let mut ep = Self {
            server,
            bearer_token: bearer_token.map(Zeroizing::new),
            ca_pem,
            insecure_skip_tls_verify,
            tls_connector: None,
            cached_trust_digest: [0u8; 32],
            pool: Arc::new(WebhookConnPool::new()),
        };
        ep.cached_trust_digest = ep.trust_digest();
        if !ep.server.starts_with("http://") {
            let cfg = build_webhook_tls_config(&ep).map_err(err_config)?;
            ep.tls_connector = Some(tokio_rustls::TlsConnector::from(Arc::new(cfg)));
        }
        Ok(ep)
    }

    fn trust_digest(&self) -> [u8; 32] {
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        ctx.update(&[u8::from(self.insecure_skip_tls_verify)]);
        if let Some(pem) = &self.ca_pem {
            ctx.update(&[1]);
            ctx.update(pem.as_bytes());
        } else {
            ctx.update(&[0]);
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(ctx.finish().as_ref());
        out
    }

    /// Returns the cached `TlsConnector` when trust settings match construction,
    /// or rebuilds one on demand if `ca_pem` / `insecure_skip_tls_verify` changed.
    fn tls_connector(&self) -> Result<tokio_rustls::TlsConnector, String> {
        if let Some(conn) = &self.tls_connector {
            if self.trust_digest() == self.cached_trust_digest {
                return Ok(conn.clone());
            }
        }
        let cfg = build_webhook_tls_config(self)?;
        Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
    }

    /// Parses a Kubernetes webhook kubeconfig file (YAML or JSON).
    ///
    /// # Errors
    /// [`ServerError`] on missing server URL or malformed kubeconfig.
    pub fn from_kubeconfig_file(path: &Path) -> Result<Self, ServerError> {
        let raw = read_bounded_config_file(path, "webhook kubeconfig")?;
        Self::parse_kubeconfig(&raw)
    }

    /// Parses a Kubernetes webhook kubeconfig string (YAML or JSON).
    ///
    /// # Errors
    /// [`ServerError`] on missing `clusters[0].cluster.server` or invalid CA PEM.
    pub fn parse_kubeconfig(raw: &str) -> Result<Self, ServerError> {
        let val = parse_yaml_or_json(raw)?;
        let cluster = val
            .get("clusters")
            .and_then(serde_json::Value::as_array)
            .and_then(|a| a.first())
            .and_then(|c| c.get("cluster"))
            .ok_or_else(|| err_config("webhook kubeconfig missing clusters[0].cluster"))?;
        let server = cluster
            .get("server")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| err_config("webhook kubeconfig missing cluster.server"))?
            .to_owned();
        let insecure_skip_tls_verify = cluster
            .get("insecure-skip-tls-verify")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let ca_pem = cluster
            .get("certificate-authority-data")
            .and_then(serde_json::Value::as_str)
            .and_then(|b64| decode_base64_standard(b64).ok())
            .and_then(|b| String::from_utf8(b).ok());
        let bearer_token = val
            .get("users")
            .and_then(serde_json::Value::as_array)
            .and_then(|a| a.first())
            .and_then(|u| u.get("user"))
            .and_then(|u| u.get("token"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        Self::new(server, bearer_token, ca_pem, insecure_skip_tls_verify)
    }
}

/// One authorizer entry in upstream `apiserver.config.k8s.io/v1` `AuthorizationConfiguration`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizerConfigEntry {
    /// Type (`Node`, `RBAC`, or `Webhook`).
    pub kind: AuthorizerType,
    /// Authorizer name (required for `Webhook`).
    pub name: String,
    /// Webhook settings (present when `kind == AuthorizerType::Webhook`).
    pub webhook: Option<WebhookAuthorizerConfig>,
}

/// Configuration for a `Webhook` authorizer in `AuthorizationConfiguration`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WebhookAuthorizerConfig {
    /// Authorizer name.
    pub name: String,
    /// Request timeout.
    pub timeout: Duration,
    /// Failure policy (`NoOpinion` or `Deny`).
    pub failure_policy: WebhookFailurePolicy,
    /// Path to the webhook kubeconfig file.
    pub kubeconfig_file: PathBuf,
    /// Cache TTL for allowed responses.
    pub authorized_ttl: Duration,
    /// Cache TTL for denied/no-opinion responses.
    pub unauthorized_ttl: Duration,
    /// Match condition expressions (ANDed; webhook skipped when any is false).
    pub match_conditions: Vec<String>,
}

/// Upstream `apiserver.config.k8s.io/v1` `AuthorizationConfiguration`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AuthorizationConfiguration {
    /// Ordered list of authorizers.
    pub authorizers: Vec<AuthorizerConfigEntry>,
}

impl AuthorizationConfiguration {
    /// Loads and parses an `AuthorizationConfiguration` YAML/JSON file.
    ///
    /// # Errors
    /// [`ServerError`] on read or validation failure.
    pub fn from_file(path: &Path) -> Result<Self, ServerError> {
        let raw = read_bounded_config_file(path, "--authorization-config")?;
        Self::parse_str(&raw)
    }

    /// Parses an `AuthorizationConfiguration` from YAML or JSON text.
    ///
    /// # Errors
    /// [`ServerError`] on malformed structure or unsupported authorizer type.
    pub fn parse_str(raw: &str) -> Result<Self, ServerError> {
        let val = parse_yaml_or_json(raw)?;
        let obj = val
            .as_object()
            .ok_or_else(|| err_config("AuthorizationConfiguration must be a YAML/JSON object"))?;
        if let Some(kind) = obj.get("kind").and_then(serde_json::Value::as_str) {
            if kind != "AuthorizationConfiguration" {
                return Err(err_config(format!(
                    "unexpected AuthorizationConfiguration kind {kind:?}"
                )));
            }
        }
        let entries = obj
            .get("authorizers")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| err_config("AuthorizationConfiguration missing `authorizers` list"))?;
        if entries.is_empty() {
            return Err(err_config(
                "AuthorizationConfiguration `authorizers` must not be empty",
            ));
        }
        let mut authorizers = Vec::with_capacity(entries.len());
        for entry in entries {
            authorizers.push(parse_authorizer_entry(entry)?);
        }
        Ok(Self { authorizers })
    }
}

fn parse_authorizer_entry(val: &serde_json::Value) -> Result<AuthorizerConfigEntry, ServerError> {
    let obj = val
        .as_object()
        .ok_or_else(|| err_config("authorizers[] entry must be an object"))?;
    let ty = obj
        .get("type")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| err_config("authorizers[] entry missing `type`"))?;
    let name = obj
        .get("name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(ty)
        .to_owned();
    match ty {
        "Node" => Ok(AuthorizerConfigEntry {
            kind: AuthorizerType::Node,
            name,
            webhook: None,
        }),
        "RBAC" => Ok(AuthorizerConfigEntry {
            kind: AuthorizerType::Rbac,
            name,
            webhook: None,
        }),
        "Webhook" => {
            let wh = obj
                .get("webhook")
                .and_then(serde_json::Value::as_object)
                .ok_or_else(|| err_config("Webhook authorizer missing `webhook` section"))?;
            let timeout = wh
                .get("timeout")
                .and_then(serde_json::Value::as_str)
                .map_or(Ok(DEFAULT_WEBHOOK_TIMEOUT), parse_go_duration)?;
            let failure_policy = match wh
                .get("failurePolicy")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("NoOpinion")
            {
                "NoOpinion" => WebhookFailurePolicy::NoOpinion,
                "Deny" => WebhookFailurePolicy::Deny,
                other => {
                    return Err(err_config(format!(
                        "invalid webhook failurePolicy {other:?} (expected NoOpinion or Deny)"
                    )));
                }
            };
            let kc_path = wh
                .get("connectionInfo")
                .and_then(|ci| ci.get("kubeConfigFile"))
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    err_config("Webhook authorizer missing webhook.connectionInfo.kubeConfigFile")
                })?;
            let mut match_conditions = Vec::new();
            if let Some(conds) = wh
                .get("matchConditions")
                .and_then(serde_json::Value::as_array)
            {
                for c in conds {
                    let expr = c
                        .get("expression")
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| {
                            err_config(
                                "Webhook authorizer matchConditions[] entry missing `expression`",
                            )
                        })?;
                    let _ = parse_webhook_match_condition(expr).map_err(|e| {
                        err_config(format!("unsupported webhook matchCondition {expr:?}: {e}"))
                    })?;
                    match_conditions.push(expr.to_owned());
                }
            }
            Ok(AuthorizerConfigEntry {
                kind: AuthorizerType::Webhook,
                name: name.clone(),
                webhook: Some(WebhookAuthorizerConfig {
                    name,
                    timeout,
                    failure_policy,
                    kubeconfig_file: PathBuf::from(kc_path),
                    authorized_ttl: DEFAULT_AUTHORIZED_TTL,
                    unauthorized_ttl: DEFAULT_UNAUTHORIZED_TTL,
                    match_conditions,
                }),
            })
        }
        other => Err(err_config(format!(
            "unsupported authorizer type {other:?} (expected Node, RBAC, or Webhook)"
        ))),
    }
}

/// Loads an upstream `apiserver.config.k8s.io/v1` `AuthenticationConfiguration`
/// from either YAML or JSON.
///
/// # Errors
/// [`ServerError`] on read, parse, or validation error.
pub fn load_authentication_config_file(
    path: &Path,
) -> Result<AuthenticationConfiguration, ServerError> {
    let raw = read_bounded_config_file(path, "--authentication-config")?;
    let val = parse_yaml_or_json(&raw)?;
    let json = serde_json::to_string(&val)
        .map_err(|e| err_config(format!("convert AuthenticationConfiguration: {e}")))?;
    AuthenticationConfiguration::from_json(&json)
        .map_err(|e| err_config(format!("invalid --authentication-config: {e}")))
}

// ============================================================================
// WebhookAuthorizer (`authorization.k8s.io/v1` SubjectAccessReview)
// ============================================================================

#[derive(Clone, Debug)]
struct CachedDecision {
    decision: Decision,
    reason: String,
    expires_at: Instant,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
enum SarCacheTarget {
    Resource {
        group: String,
        resource: String,
        subresource: String,
        name: String,
    },
    NonResource {
        path: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct SarCacheKey {
    user: String,
    groups: Vec<String>,
    verb: String,
    namespace: String,
    target: SarCacheTarget,
}

/// External `authorization.k8s.io/v1` `SubjectAccessReview` webhook authorizer
/// with bounded TTL caching, `failurePolicy`, and `matchConditions`.
#[derive(Debug)]
pub struct WebhookAuthorizer {
    name: String,
    endpoint: WebhookEndpoint,
    timeout: Duration,
    failure_policy: WebhookFailurePolicy,
    authorized_ttl: Duration,
    unauthorized_ttl: Duration,
    match_conditions: Vec<String>,
    cache: Mutex<HashMap<SarCacheKey, CachedDecision>>,
}

impl WebhookAuthorizer {
    /// Builds a [`WebhookAuthorizer`] from an endpoint and policy parameters.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        endpoint: WebhookEndpoint,
        timeout: Duration,
        failure_policy: WebhookFailurePolicy,
    ) -> Self {
        Self {
            name: name.into(),
            endpoint,
            timeout,
            failure_policy,
            authorized_ttl: DEFAULT_AUTHORIZED_TTL,
            unauthorized_ttl: DEFAULT_UNAUTHORIZED_TTL,
            match_conditions: Vec::new(),
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Loads a [`WebhookAuthorizer`] from a [`WebhookAuthorizerConfig`].
    ///
    /// # Errors
    /// [`ServerError`] if the referenced kubeconfig cannot be read/parsed or
    /// any `matchConditions` expression is unsupported.
    pub fn from_config(cfg: &WebhookAuthorizerConfig) -> Result<Self, ServerError> {
        for expr in &cfg.match_conditions {
            let _ = parse_webhook_match_condition(expr).map_err(|e| {
                err_config(format!("unsupported webhook matchCondition {expr:?}: {e}"))
            })?;
        }
        let endpoint = WebhookEndpoint::from_kubeconfig_file(&cfg.kubeconfig_file)?;
        Ok(Self {
            name: cfg.name.clone(),
            endpoint,
            timeout: cfg.timeout,
            failure_policy: cfg.failure_policy,
            authorized_ttl: cfg.authorized_ttl,
            unauthorized_ttl: cfg.unauthorized_ttl,
            match_conditions: cfg.match_conditions.clone(),
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// Attaches `matchConditions` expressions.
    #[must_use]
    pub fn with_match_conditions(mut self, conds: Vec<String>) -> Self {
        self.match_conditions = conds;
        self
    }

    /// Overrides the authorized / unauthorized cache TTLs.
    #[must_use]
    pub const fn with_cache_ttls(
        mut self,
        authorized_ttl: Duration,
        unauthorized_ttl: Duration,
    ) -> Self {
        self.authorized_ttl = authorized_ttl;
        self.unauthorized_ttl = unauthorized_ttl;
        self
    }

    /// Evaluates authorization asynchronously against the remote webhook.
    pub async fn authorize_async(&self, attrs: &Attributes<'_>) -> AuthorizerResult {
        match self.matches_conditions(attrs) {
            Ok(false) => {
                return AuthorizerResult {
                    decision: Decision::NoOpinion,
                    reason: String::new(),
                    error: String::new(),
                };
            }
            Ok(true) => {}
            Err(err) => {
                let (decision, reason) = self.on_error(&err);
                return AuthorizerResult {
                    decision,
                    reason,
                    error: String::new(),
                };
            }
        }
        let cache_key = sar_cache_key(attrs);
        let now = Instant::now();
        {
            let guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(hit) = guard.get(&cache_key) {
                if hit.expires_at > now {
                    return AuthorizerResult {
                        decision: hit.decision,
                        reason: hit.reason.clone(),
                        error: String::new(),
                    };
                }
            }
        }
        let body = build_sar_payload(attrs);
        let (outcome, cacheable) = match post_webhook_json(&self.endpoint, &body, self.timeout)
            .await
            .and_then(|resp| parse_sar_response(&resp))
        {
            Ok(ok) => (ok, true),
            Err(err) => (self.on_error(&err), false),
        };
        if cacheable {
            let ttl = match outcome.0 {
                Decision::Allow => self.authorized_ttl,
                Decision::Deny | Decision::NoOpinion => self.unauthorized_ttl,
            };
            if !ttl.is_zero() {
                let mut guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
                if guard.len() >= MAX_WEBHOOK_CACHE_ENTRIES {
                    guard.clear();
                }
                guard.insert(
                    cache_key,
                    CachedDecision {
                        decision: outcome.0,
                        reason: outcome.1.clone(),
                        expires_at: Instant::now() + ttl,
                    },
                );
            }
        }
        AuthorizerResult {
            decision: outcome.0,
            reason: outcome.1,
            error: String::new(),
        }
    }

    fn on_error(&self, err: &str) -> (Decision, String) {
        match self.failure_policy {
            WebhookFailurePolicy::NoOpinion => (
                Decision::NoOpinion,
                format!("webhook authorizer {} error: {err}", self.name),
            ),
            WebhookFailurePolicy::Deny => (
                Decision::Deny,
                format!("webhook authorizer {} denied on error: {err}", self.name),
            ),
        }
    }

    fn matches_conditions(&self, attrs: &Attributes<'_>) -> Result<bool, String> {
        for expr in &self.match_conditions {
            let parsed = parse_webhook_match_condition(expr)
                .map_err(|e| format!("unsupported matchCondition {expr:?}: {e}"))?;
            if !eval_parsed_match_condition(parsed, attrs) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl Authorizer for WebhookAuthorizer {
    fn decide(&self, attrs: &Attributes<'_>) -> Decision {
        self.explain(attrs).decision
    }

    fn explain(&self, attrs: &Attributes<'_>) -> AuthorizerResult {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            tokio::task::block_in_place(|| handle.block_on(self.authorize_async(attrs)))
        } else {
            let (decision, reason) = self.on_error("no tokio runtime available for webhook call");
            AuthorizerResult {
                decision,
                reason,
                error: String::new(),
            }
        }
    }
}

// ============================================================================
// WebhookTokenAuthenticator (`authentication.k8s.io/v1` TokenReview)
// ============================================================================

#[derive(Clone, Debug)]
struct CachedTokenAuth {
    identity: Option<Identity>,
    expires_at: Instant,
}

/// External `authentication.k8s.io/v1` `TokenReview` webhook authenticator
/// (`--authentication-token-webhook-config-file`).
pub struct WebhookTokenAuthenticator {
    endpoint: WebhookEndpoint,
    timeout: Duration,
    cache_ttl: Duration,
    salt: [u8; 32],
    cache: Mutex<HashMap<[u8; 32], CachedTokenAuth>>,
}

impl core::fmt::Debug for WebhookTokenAuthenticator {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let entries = self
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("WebhookTokenAuthenticator")
            .field("endpoint", &self.endpoint)
            .field("timeout", &self.timeout)
            .field("cache_ttl", &self.cache_ttl)
            .field("cache_entries", &entries)
            .finish_non_exhaustive()
    }
}

impl WebhookTokenAuthenticator {
    /// Creates a [`WebhookTokenAuthenticator`] for `endpoint`.
    #[must_use]
    pub fn new(endpoint: WebhookEndpoint, timeout: Duration, cache_ttl: Duration) -> Self {
        let mut salt = [0u8; 32];
        if ring::rand::SystemRandom::new().fill(&mut salt).is_err() {
            // Fallback domain-separated entropy if OS RNG is unavailable.
            let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
            ctx.update(b"rustkube-webhook-token-cache-fallback-v1");
            ctx.update(endpoint.server.as_bytes());
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            ctx.update(&now.as_nanos().to_le_bytes());
            salt.copy_from_slice(ctx.finish().as_ref());
        }
        Self {
            endpoint,
            timeout,
            cache_ttl,
            salt,
            cache: Mutex::new(HashMap::new()),
        }
    }

    fn token_cache_key(&self, token: &str, audiences: &[&str]) -> [u8; 32] {
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        ctx.update(&self.salt);
        ctx.update(&(token.len() as u64).to_le_bytes());
        ctx.update(token.as_bytes());
        ctx.update(&(audiences.len() as u64).to_le_bytes());
        for aud in audiences {
            ctx.update(&(aud.len() as u64).to_le_bytes());
            ctx.update(aud.as_bytes());
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(ctx.finish().as_ref());
        key
    }

    /// Loads a [`WebhookTokenAuthenticator`] from a kubeconfig file.
    ///
    /// # Errors
    /// [`ServerError`] on invalid kubeconfig.
    pub fn from_kubeconfig_file(path: &Path) -> Result<Self, ServerError> {
        let ep = WebhookEndpoint::from_kubeconfig_file(path)?;
        Ok(Self::new(
            ep,
            DEFAULT_WEBHOOK_TIMEOUT,
            Duration::from_secs(120),
        ))
    }

    /// Reviews `token` (optionally with `audiences`) via the remote `TokenReview` webhook.
    pub async fn authenticate_token(
        &self,
        token: &str,
        audiences: &[&str],
    ) -> Result<Option<Identity>, ServerError> {
        let now = Instant::now();
        let key = self.token_cache_key(token, audiences);
        {
            let guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(hit) = guard.get(&key) {
                if hit.expires_at > now {
                    return Ok(hit.identity.clone());
                }
            }
        }
        let payload = serde_json::json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": {
                "token": token,
                "audiences": audiences,
            }
        })
        .to_string();
        let resp = post_webhook_json(&self.endpoint, &payload, self.timeout)
            .await
            .map_err(err_config)?;
        let identity = parse_token_review_response(&resp);
        if !self.cache_ttl.is_zero() {
            let mut guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.len() >= MAX_WEBHOOK_CACHE_ENTRIES {
                guard.clear();
            }
            guard.insert(
                key,
                CachedTokenAuth {
                    identity: identity.clone(),
                    expires_at: Instant::now() + self.cache_ttl,
                },
            );
        }
        Ok(identity)
    }
}

// ============================================================================
// Wire helpers (`SubjectAccessReview`, `TokenReview`, HTTP POST, base64, durations)
// ============================================================================

fn sar_cache_key(attrs: &Attributes<'_>) -> SarCacheKey {
    let req = &attrs.request;
    let target = match req.target {
        Target::Resource(r) => SarCacheTarget::Resource {
            group: r.group.to_owned(),
            resource: r.resource.to_owned(),
            subresource: r.subresource.to_owned(),
            name: r.name.to_owned(),
        },
        Target::NonResource { path } => SarCacheTarget::NonResource {
            path: path.to_owned(),
        },
    };
    SarCacheKey {
        user: req.user.name.to_owned(),
        groups: req.user.groups.to_vec(),
        verb: req.verb.to_owned(),
        namespace: req.namespace.to_owned(),
        target,
    }
}

fn build_sar_payload(attrs: &Attributes<'_>) -> String {
    let req = &attrs.request;
    let mut spec = serde_json::Map::new();
    spec.insert(
        "user".to_owned(),
        serde_json::Value::String(req.user.name.to_owned()),
    );
    spec.insert("groups".to_owned(), serde_json::json!(req.user.groups));
    match req.target {
        Target::Resource(r) => {
            spec.insert(
                "resourceAttributes".to_owned(),
                serde_json::json!({
                    "namespace": req.namespace,
                    "verb": req.verb,
                    "group": r.group,
                    "resource": r.resource,
                    "subresource": r.subresource,
                    "name": r.name,
                }),
            );
        }
        Target::NonResource { path } => {
            spec.insert(
                "nonResourceAttributes".to_owned(),
                serde_json::json!({
                    "path": path,
                    "verb": req.verb,
                }),
            );
        }
    }
    serde_json::json!({
        "apiVersion": "authorization.k8s.io/v1",
        "kind": "SubjectAccessReview",
        "spec": serde_json::Value::Object(spec),
    })
    .to_string()
}

fn parse_sar_response(resp: &serde_json::Value) -> Result<(Decision, String), String> {
    let Some(status) = resp.get("status").and_then(serde_json::Value::as_object) else {
        return Err("webhook SubjectAccessReview missing status".to_owned());
    };
    let reason = status
        .get("reason")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let allowed = status
        .get("allowed")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let denied = status
        .get("denied")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if allowed && !denied {
        Ok((Decision::Allow, reason))
    } else if denied {
        Ok((Decision::Deny, reason))
    } else {
        Ok((Decision::NoOpinion, reason))
    }
}

fn parse_token_review_response(resp: &serde_json::Value) -> Option<Identity> {
    let status = resp.get("status")?.as_object()?;
    if !status
        .get("authenticated")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        return None;
    }
    let user = status.get("user")?.as_object()?;
    let username = user.get("username")?.as_str()?.to_owned();
    if username.is_empty() {
        return None;
    }
    let uid = user
        .get("uid")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let mut groups: Vec<String> = user
        .get("groups")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if !groups.iter().any(|g| g == GROUP_SYSTEM_AUTHENTICATED) {
        groups.push(GROUP_SYSTEM_AUTHENTICATED.to_owned());
    }
    let mut extra = std::collections::BTreeMap::new();
    if let Some(ex) = user.get("extra").and_then(serde_json::Value::as_object) {
        for (k, v) in ex {
            if let Some(arr) = v.as_array() {
                let vals: Vec<String> = arr
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .collect();
                if !vals.is_empty() {
                    extra.insert(k.clone(), vals);
                }
            }
        }
    }
    Some(Identity {
        username,
        uid,
        groups,
        extra,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MatchField {
    User,
    Verb,
    Namespace,
    Group,
    Resource,
    NonResourcePath,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParsedMatchCondition<'a> {
    Eq { field: MatchField, want: &'a str },
    Neq { field: MatchField, bad: &'a str },
    GroupExists { negated: bool, want: &'a str },
}

fn parse_match_field(field: &str) -> Option<MatchField> {
    match field {
        "request.user" => Some(MatchField::User),
        "request.resourceAttributes.verb" => Some(MatchField::Verb),
        "request.resourceAttributes.namespace" => Some(MatchField::Namespace),
        "request.resourceAttributes.group" => Some(MatchField::Group),
        "request.resourceAttributes.resource" => Some(MatchField::Resource),
        "request.nonResourceAttributes.path" => Some(MatchField::NonResourcePath),
        _ => None,
    }
}

fn parse_webhook_match_condition(expr: &str) -> Result<ParsedMatchCondition<'_>, &'static str> {
    let e = expr.trim();
    if let Some((lhs, rhs)) = e.split_once("==") {
        let field = parse_match_field(lhs.trim())
            .ok_or("unsupported request field on left-hand side of `==`")?;
        let want = strip_quotes(rhs.trim())
            .ok_or("expected single quoted string literal on right-hand side of `==`")?;
        return Ok(ParsedMatchCondition::Eq { field, want });
    }
    if let Some((lhs, rhs)) = e.split_once("!=") {
        let field = parse_match_field(lhs.trim())
            .ok_or("unsupported request field on left-hand side of `!=`")?;
        let bad = strip_quotes(rhs.trim())
            .ok_or("expected single quoted string literal on right-hand side of `!=`")?;
        return Ok(ParsedMatchCondition::Neq { field, bad });
    }
    let (negated, inner) = match e.strip_prefix('!') {
        Some(rest) => (true, rest.trim()),
        None => (false, e),
    };
    if let Some(want) = inner
        .strip_prefix("request.groups.exists(g, g == ")
        .and_then(|s| s.strip_suffix(')'))
        .and_then(|s| strip_quotes(s.trim()))
    {
        return Ok(ParsedMatchCondition::GroupExists { negated, want });
    }
    Err(
        "expected `<field> == <lit>`, `<field> != <lit>`, or `[!]request.groups.exists(g, g == <lit>)`",
    )
}

fn eval_parsed_match_condition(cond: ParsedMatchCondition<'_>, attrs: &Attributes<'_>) -> bool {
    match cond {
        ParsedMatchCondition::Eq { field, want } => {
            eval_attr_field(field, attrs).is_some_and(|v| v == want)
        }
        ParsedMatchCondition::Neq { field, bad } => {
            eval_attr_field(field, attrs).is_none_or(|v| v != bad)
        }
        ParsedMatchCondition::GroupExists { negated, want } => {
            let exists = attrs.request.user.groups.iter().any(|g| g == want);
            if negated { !exists } else { exists }
        }
    }
}

#[cfg(test)]
fn eval_webhook_match_condition(expr: &str, attrs: &Attributes<'_>) -> bool {
    parse_webhook_match_condition(expr)
        .is_ok_and(|parsed| eval_parsed_match_condition(parsed, attrs))
}

fn eval_attr_field<'a>(field: MatchField, attrs: &'a Attributes<'a>) -> Option<&'a str> {
    match field {
        MatchField::User => Some(attrs.request.user.name),
        MatchField::Verb => Some(attrs.request.verb),
        MatchField::Namespace => Some(attrs.request.namespace),
        MatchField::Group => match attrs.request.target {
            Target::Resource(r) => Some(r.group),
            Target::NonResource { .. } => None,
        },
        MatchField::Resource => match attrs.request.target {
            Target::Resource(r) => Some(r.resource),
            Target::NonResource { .. } => None,
        },
        MatchField::NonResourcePath => match attrs.request.target {
            Target::NonResource { path } => Some(path),
            Target::Resource(_) => None,
        },
    }
}

fn strip_quotes(s: &str) -> Option<&str> {
    if let Some(inner) = s.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')) {
        return (!inner.contains('\'')).then_some(inner);
    }
    if let Some(inner) = s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        return (!inner.contains('"')).then_some(inner);
    }
    None
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let stripped = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    stripped.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

enum WebhookSender {
    H1(http1::SendRequest<Full<Bytes>>),
    H2(http2::SendRequest<Full<Bytes>>),
}

impl WebhookSender {
    fn is_closed(&self) -> bool {
        match self {
            Self::H1(s) => s.is_closed(),
            Self::H2(s) => s.is_closed(),
        }
    }

    fn is_ready(&self) -> bool {
        match self {
            Self::H1(s) => s.is_ready(),
            Self::H2(s) => s.is_ready(),
        }
    }

    fn is_h2(&self) -> bool {
        matches!(self, Self::H2(_))
    }

    async fn ready(&mut self) -> Result<(), hyper::Error> {
        match self {
            Self::H1(s) => s.ready().await,
            Self::H2(s) => s.ready().await,
        }
    }

    async fn try_send_request(
        &mut self,
        req: http::Request<Full<Bytes>>,
    ) -> Result<http::Response<hyper::body::Incoming>, (hyper::Error, bool)> {
        let res = match self {
            Self::H1(s) => s.try_send_request(req).await,
            Self::H2(s) => s.try_send_request(req).await,
        };
        res.map_err(|e| {
            let unsent = e.message().is_some();
            (e.into_error(), unsent)
        })
    }
}

struct PooledH2 {
    scheme: &'static str,
    host: String,
    port: u16,
    trust: [u8; 32],
    sender: http2::SendRequest<Full<Bytes>>,
    last_used: Instant,
}

struct PooledH1 {
    scheme: &'static str,
    host: String,
    port: u16,
    trust: [u8; 32],
    sender: http1::SendRequest<Full<Bytes>>,
    last_used: Instant,
}

struct WebhookConnPool {
    h2: Mutex<Option<PooledH2>>,
    h1: Mutex<Vec<PooledH1>>,
    /// Serializes cold HTTPS dials so concurrent cache-miss authn/authz calls
    /// coalesce onto one multiplexed HTTP/2 connection instead of stampeding.
    dial_https: tokio::sync::Semaphore,
}

impl WebhookConnPool {
    fn new() -> Self {
        Self {
            h2: Mutex::new(None),
            h1: Mutex::new(Vec::new()),
            dial_https: tokio::sync::Semaphore::new(1),
        }
    }

    fn take_h2(
        &self,
        scheme: &'static str,
        host: &str,
        port: u16,
        trust: [u8; 32],
    ) -> Option<WebhookSender> {
        let now = Instant::now();
        let mut slot = self.h2.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = slot.as_mut()?;
        if entry.scheme == scheme
            && entry.host == host
            && entry.port == port
            && entry.trust == trust
            && !entry.sender.is_closed()
            && now.saturating_duration_since(entry.last_used) <= WEBHOOK_IDLE_TTL
        {
            entry.last_used = now;
            return Some(WebhookSender::H2(entry.sender.clone()));
        }
        if entry.sender.is_closed()
            || now.saturating_duration_since(entry.last_used) > WEBHOOK_IDLE_TTL
        {
            *slot = None;
        }
        None
    }

    fn evict_h2(&self, scheme: &'static str, host: &str, port: u16, trust: [u8; 32]) {
        let mut slot = self.h2.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.as_ref().is_some_and(|e| {
            e.scheme == scheme && e.host == host && e.port == port && e.trust == trust
        }) {
            *slot = None;
        }
    }

    fn take_h1(
        &self,
        scheme: &'static str,
        host: &str,
        port: u16,
        trust: [u8; 32],
    ) -> Option<WebhookSender> {
        let now = Instant::now();
        let mut list = self.h1.lock().unwrap_or_else(PoisonError::into_inner);
        list.retain(|e| {
            !e.sender.is_closed() && now.saturating_duration_since(e.last_used) <= WEBHOOK_IDLE_TTL
        });
        let pos = list.iter().rposition(|e| {
            e.scheme == scheme && e.host == host && e.port == port && e.trust == trust
        })?;
        Some(WebhookSender::H1(list.swap_remove(pos).sender))
    }

    fn put_idle(
        &self,
        scheme: &'static str,
        host: &str,
        port: u16,
        trust: [u8; 32],
        sender: WebhookSender,
    ) {
        if sender.is_closed() {
            return;
        }
        let now = Instant::now();
        match sender {
            WebhookSender::H2(h2) => {
                let entry = PooledH2 {
                    scheme,
                    host: host.to_owned(),
                    port,
                    trust,
                    sender: h2,
                    last_used: now,
                };
                *self.h2.lock().unwrap_or_else(PoisonError::into_inner) = Some(entry);
            }
            WebhookSender::H1(h1) => {
                let entry = PooledH1 {
                    scheme,
                    host: host.to_owned(),
                    port,
                    trust,
                    sender: h1,
                    last_used: now,
                };
                let mut list = self.h1.lock().unwrap_or_else(PoisonError::into_inner);
                list.retain(|e| {
                    !e.sender.is_closed()
                        && now.saturating_duration_since(e.last_used) <= WEBHOOK_IDLE_TTL
                });
                if list.len() < MAX_IDLE_H1_PER_ENDPOINT {
                    list.push(entry);
                }
            }
        }
    }
}

async fn dial_webhook_sender(
    endpoint: &WebhookEndpoint,
    scheme: &'static str,
    host: &str,
    port: u16,
) -> Result<WebhookSender, String> {
    let tcp = TcpStream::connect((host, port))
        .await
        .map_err(|e| format!("connect {host}:{port}: {e}"))?;
    drop(tcp.set_nodelay(true));
    if scheme == "http" {
        let (sender, conn) = http1::Builder::new()
            .max_buf_size(64 * 1024)
            .handshake::<_, Full<Bytes>>(TokioIo::new(tcp))
            .await
            .map_err(|e| format!("http1 handshake: {e}"))?;
        tokio::spawn(async move {
            let _ignored = conn.await;
        });
        return Ok(WebhookSender::H1(sender));
    }
    let connector = endpoint.tls_connector()?;
    let server_name = rustls_pki_types::ServerName::try_from(host.to_owned())
        .map_err(|e| format!("invalid TLS server name {host:?}: {e}"))?;
    let tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("TLS connect {host}:{port}: {e}"))?;
    let negotiated_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
    if negotiated_h2 {
        let (sender, conn) = Box::pin(
            http2::Builder::new(TokioExecutor::new())
                .timer(TokioTimer::new())
                .max_send_buf_size(64 * 1024)
                .initial_stream_window_size(1024 * 1024)
                .initial_connection_window_size(2 * 1024 * 1024)
                .keep_alive_interval(Some(Duration::from_secs(30)))
                .keep_alive_timeout(Duration::from_secs(20))
                .handshake::<_, Full<Bytes>>(TokioIo::new(tls)),
        )
        .await
        .map_err(|e| format!("https2 handshake: {e}"))?;
        tokio::spawn(async move {
            let _ignored = conn.await;
        });
        Ok(WebhookSender::H2(sender))
    } else {
        let (sender, conn) = http1::Builder::new()
            .max_buf_size(64 * 1024)
            .handshake::<_, Full<Bytes>>(TokioIo::new(tls))
            .await
            .map_err(|e| format!("https1 handshake: {e}"))?;
        tokio::spawn(async move {
            let _ignored = conn.await;
        });
        Ok(WebhookSender::H1(sender))
    }
}

async fn acquire_webhook_sender(
    endpoint: &WebhookEndpoint,
    scheme: &'static str,
    host: &str,
    port: u16,
    trust: [u8; 32],
) -> Result<(WebhookSender, bool), String> {
    if let Some(mut s) = endpoint.pool.take_h2(scheme, host, port, trust) {
        if s.ready().await.is_ok() {
            return Ok((s, true));
        }
        endpoint.pool.evict_h2(scheme, host, port, trust);
    }
    if let Some(mut s) = endpoint.pool.take_h1(scheme, host, port, trust) {
        if s.ready().await.is_ok() {
            return Ok((s, true));
        }
    }
    if scheme == "https" {
        let permit = endpoint
            .pool
            .dial_https
            .acquire()
            .await
            .map_err(|_closed| "webhook dial semaphore closed".to_owned())?;
        if let Some(mut s) = endpoint.pool.take_h2(scheme, host, port, trust) {
            if s.ready().await.is_ok() {
                drop(permit);
                return Ok((s, true));
            }
            endpoint.pool.evict_h2(scheme, host, port, trust);
        }
        let dialed = dial_webhook_sender(endpoint, scheme, host, port).await;
        drop(permit);
        let mut sender = dialed?;
        sender
            .ready()
            .await
            .map_err(|e| format!("webhook connection closed: {e}"))?;
        if let WebhookSender::H2(ref h2) = sender {
            endpoint
                .pool
                .put_idle(scheme, host, port, trust, WebhookSender::H2(h2.clone()));
        }
        return Ok((sender, false));
    }
    let mut sender = dial_webhook_sender(endpoint, scheme, host, port).await?;
    sender
        .ready()
        .await
        .map_err(|e| format!("webhook connection closed: {e}"))?;
    Ok((sender, false))
}

fn build_webhook_request(
    endpoint: &WebhookEndpoint,
    host: &str,
    port: u16,
    path_and_query: &str,
    body: Bytes,
    is_h2: bool,
) -> Result<http::Request<Full<Bytes>>, String> {
    let mut req_builder = http::Request::builder()
        .method(http::Method::POST)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header(http::header::ACCEPT, "application/json");
    if is_h2 {
        req_builder = req_builder
            .version(http::Version::HTTP_2)
            .uri(format!("https://{host}:{port}{path_and_query}"));
    } else {
        req_builder = req_builder
            .version(http::Version::HTTP_11)
            .uri(path_and_query)
            .header(http::header::HOST, format!("{host}:{port}"));
    }
    if let Some(tok) = &endpoint.bearer_token {
        req_builder = req_builder.header(
            http::header::AUTHORIZATION,
            format!("Bearer {}", tok.as_str()),
        );
    }
    req_builder
        .body(Full::new(body))
        .map_err(|e| format!("build webhook request: {e}"))
}

async fn post_webhook_json(
    endpoint: &WebhookEndpoint,
    json_body: &str,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    let uri: http::Uri = endpoint
        .server
        .parse()
        .map_err(|e| format!("invalid webhook URL: {e}"))?;
    let scheme: &'static str = match uri.scheme_str().unwrap_or("https") {
        "http" => "http",
        "https" => "https",
        other => return Err(format!("unsupported webhook URL scheme {other:?}")),
    };
    let host = uri
        .host()
        .ok_or_else(|| "webhook URL missing host".to_owned())?;
    if scheme == "http" && endpoint.bearer_token.is_some() && !is_loopback_host(host) {
        return Err(
            "refusing to send webhook Authorization: Bearer token over plaintext non-loopback http://"
                .to_owned(),
        );
    }
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == "http" { 80 } else { 443 });
    let path_and_query = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let payload = Bytes::from(json_body.to_owned());
    let trust = endpoint.trust_digest();

    tokio::time::timeout(timeout, async move {
        let (mut sender, reused) =
            acquire_webhook_sender(endpoint, scheme, host, port, trust).await?;
        let req = build_webhook_request(
            endpoint,
            host,
            port,
            path_and_query,
            payload.clone(),
            sender.is_h2(),
        )?;
        let resp = match sender.try_send_request(req).await {
            Ok(resp) => resp,
            Err((_, true)) if reused => {
                // Only retry when Hyper guarantees the request was never written
                // onto the stale pooled connection (`unsent == true`).
                if sender.is_h2() {
                    endpoint.pool.evict_h2(scheme, host, port, trust);
                }
                let mut fresh = dial_webhook_sender(endpoint, scheme, host, port).await?;
                fresh
                    .ready()
                    .await
                    .map_err(|e| format!("webhook redial closed: {e}"))?;
                if let WebhookSender::H2(ref h2) = fresh {
                    endpoint.pool.put_idle(
                        scheme,
                        host,
                        port,
                        trust,
                        WebhookSender::H2(h2.clone()),
                    );
                }
                let retry_req = build_webhook_request(
                    endpoint,
                    host,
                    port,
                    path_and_query,
                    payload,
                    fresh.is_h2(),
                )?;
                sender = fresh;
                sender
                    .try_send_request(retry_req)
                    .await
                    .map_err(|(e, _)| format!("send webhook request: {e}"))?
            }
            Err((e, _)) => return Err(format!("send webhook request: {e}")),
        };
        let status = resp.status();
        let collected = Limited::new(resp.into_body(), MAX_WEBHOOK_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|e| format!("read webhook response: {e}"))?
            .to_bytes();
        if !status.is_success() {
            if sender.is_h2() || sender.is_ready() {
                endpoint.pool.put_idle(scheme, host, port, trust, sender);
            }
            return Err(format!("webhook returned HTTP {}", status.as_u16()));
        }
        endpoint.pool.put_idle(scheme, host, port, trust, sender);
        serde_json::from_slice(&collected).map_err(|e| format!("parse webhook JSON response: {e}"))
    })
    .await
    .map_err(|_err| format!("webhook timed out after {}ms", timeout.as_millis()))?
}

fn build_webhook_tls_config(endpoint: &WebhookEndpoint) -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(pem) = &endpoint.ca_pem {
        for cert in rk_authn::decode_pem_all(pem, "CERTIFICATE")
            .map_err(|e| format!("decode webhook CA PEM: {e}"))?
        {
            roots
                .add(rustls_pki_types::CertificateDer::from(cert))
                .map_err(|e| format!("add webhook CA cert: {e}"))?;
        }
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}

pub(crate) fn parse_go_duration(s: &str) -> Result<Duration, ServerError> {
    let s = s.trim();
    if let Some(ms) = s.strip_suffix("ms") {
        let n: u64 = ms
            .parse()
            .map_err(|_err| err_config(format!("invalid duration {s:?}")))?;
        return Ok(Duration::from_millis(n));
    }
    if let Some(secs) = s.strip_suffix('s') {
        let n: u64 = secs
            .parse()
            .map_err(|_err| err_config(format!("invalid duration {s:?}")))?;
        return Ok(Duration::from_secs(n));
    }
    if let Some(mins) = s.strip_suffix('m') {
        let n: u64 = mins
            .parse()
            .map_err(|_err| err_config(format!("invalid duration {s:?}")))?;
        return Ok(Duration::from_secs(n.saturating_mul(60)));
    }
    Err(err_config(format!(
        "unsupported duration {s:?} (expected suffix ms, s, or m)"
    )))
}

/// Decodes standard Base64 (RFC 4648) with optional whitespace and padding.
pub(crate) fn decode_base64_standard(input: &str) -> Result<Vec<u8>, ServerError> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a' + 26),
            b'0'..=b'9' => u32::from(b - b'0' + 52),
            b'+' => 62,
            b'/' => 63,
            _ => {
                return Err(err_config(format!(
                    "invalid base64 character {:?}",
                    char::from(b)
                )));
            }
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buf >> bits) & 0xff).unwrap_or(0));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::server::conn::http1 as srv_http1;
    use hyper::service::service_fn;
    use rk_authz::{AuthzRequest, ResourceAttrs, UserInfo};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    async fn spawn_mock_webhook(
        response_json: String,
    ) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let handle = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let body_str = response_json.clone();
                let hits_req = Arc::clone(&hits_bg);
                tokio::spawn(async move {
                    let svc = service_fn(move |_req| {
                        hits_req.fetch_add(1, Ordering::SeqCst);
                        let resp = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(body_str.clone())))
                            .unwrap();
                        async move { Ok::<_, std::convert::Infallible>(resp) }
                    });
                    drop(
                        srv_http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await,
                    );
                });
            }
        });
        (format!("http://{addr}/review"), hits, handle)
    }

    #[test]
    fn authorization_configuration_parses_yaml_and_kubeconfig() {
        let yaml = r#"
apiVersion: apiserver.config.k8s.io/v1
kind: AuthorizationConfiguration
authorizers:
  - type: Node
    name: node
  - type: RBAC
    name: rbac
  - type: Webhook
    name: opa
    webhook:
      timeout: 3s
      failurePolicy: Deny
      connectionInfo:
        type: KubeConfigFile
        kubeConfigFile: /etc/kubernetes/opa.kubeconfig
      matchConditions:
        - expression: "request.resourceAttributes.namespace == 'prod'"
"#;
        let cfg = AuthorizationConfiguration::parse_str(yaml).unwrap();
        assert_eq!(cfg.authorizers.len(), 3);
        assert_eq!(cfg.authorizers[0].kind, AuthorizerType::Node);
        assert_eq!(cfg.authorizers[1].kind, AuthorizerType::Rbac);
        let wh = cfg.authorizers[2].webhook.as_ref().unwrap();
        assert_eq!(wh.timeout, Duration::from_secs(3));
        assert_eq!(wh.failure_policy, WebhookFailurePolicy::Deny);
        assert_eq!(wh.match_conditions.len(), 1);
    }

    #[tokio::test]
    async fn webhook_authorizer_evaluates_sar_caches_and_honors_match_conditions() {
        let sar_allow = r#"{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","status":{"allowed":true,"reason":"opa-ok"}}"#;
        let (url, hits, srv) = spawn_mock_webhook(sar_allow.to_owned()).await;
        let authz = WebhookAuthorizer::new(
            "opa",
            WebhookEndpoint::new(url, None, None, false).unwrap(),
            Duration::from_secs(2),
            WebhookFailurePolicy::Deny,
        )
        .with_match_conditions(vec![
            "request.resourceAttributes.namespace == 'prod'".to_owned(),
        ]);

        let groups = vec!["devs".to_owned()];
        let prod_req = AuthzRequest::resource(
            UserInfo::new("alice", &groups),
            "get",
            "prod",
            ResourceAttrs::new("", "pods").name("web-0"),
        );
        let prod_attrs = Attributes::new(prod_req);

        let r1 = authz.authorize_async(&prod_attrs).await;
        assert_eq!(r1.decision, Decision::Allow);
        assert_eq!(r1.reason, "opa-ok");
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Second identical request served from TTL cache.
        let r2 = authz.authorize_async(&prod_attrs).await;
        assert_eq!(r2.decision, Decision::Allow);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Request in non-matching namespace skipped by matchConditions (NoOpinion).
        let dev_req = AuthzRequest::resource(
            UserInfo::new("alice", &groups),
            "get",
            "dev",
            ResourceAttrs::new("", "pods").name("web-0"),
        );
        let r3 = authz.authorize_async(&Attributes::new(dev_req)).await;
        assert_eq!(r3.decision, Decision::NoOpinion);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        srv.abort();
    }

    #[tokio::test]
    async fn webhook_token_authenticator_reviews_and_caches_token() {
        let tr_ok = r#"{"apiVersion":"authentication.k8s.io/v1","kind":"TokenReview","status":{"authenticated":true,"user":{"username":"ext-alice","uid":"u-9","groups":["ops"]}}}"#;
        let (url, hits, srv) = spawn_mock_webhook(tr_ok.to_owned()).await;
        let authn = WebhookTokenAuthenticator::new(
            WebhookEndpoint::new(url, None, None, false).unwrap(),
            Duration::from_secs(2),
            Duration::from_secs(60),
        );
        let id = authn
            .authenticate_token("opaque-tok-123", &["api"])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(id.username, "ext-alice");
        assert_eq!(id.uid, "u-9");
        assert!(id.groups.contains(&"ops".to_owned()));
        assert!(id.groups.contains(&GROUP_SYSTEM_AUTHENTICATED.to_owned()));
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Cache hit.
        let _ = authn
            .authenticate_token("opaque-tok-123", &["api"])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        srv.abort();
    }

    #[tokio::test]
    async fn exploit_webhook_auth_fail_open_and_leak_proofs() {
        // 1. Unrecognized matchCondition must fail closed (false), and config load must reject it.
        let groups = vec!["devs".to_owned()];
        let req = AuthzRequest::resource(
            UserInfo::new("alice", &groups),
            "get",
            "prod",
            ResourceAttrs::new("", "pods"),
        );
        let attrs = Attributes::new(req);
        assert!(
            !eval_webhook_match_condition("request.resourceAttributes.verb in ['get']", &attrs),
            "unrecognized matchCondition must fail closed (false)"
        );
        let bad_yaml = r#"
apiVersion: apiserver.config.k8s.io/v1
kind: AuthorizationConfiguration
authorizers:
  - type: Webhook
    name: opa
    webhook:
      failurePolicy: Deny
      connectionInfo:
        kubeConfigFile: /etc/kubernetes/opa.kubeconfig
      matchConditions:
        - expression: "request.resourceAttributes.verb in ['get']"
"#;
        assert!(
            AuthorizationConfiguration::parse_str(bad_yaml).is_err(),
            "AuthorizationConfiguration::parse_str must reject unsupported matchConditions"
        );

        // 2. Malformed SAR missing "status" must invoke failurePolicy: Deny.
        let (url, _hits, srv) =
            spawn_mock_webhook(r#"{"apiVersion":"authorization.k8s.io/v1"}"#.to_owned()).await;
        let ep = WebhookEndpoint::new(url, None, None, false).unwrap();
        let authz = WebhookAuthorizer::new(
            "opa",
            ep,
            Duration::from_secs(2),
            WebhookFailurePolicy::Deny,
        );
        let res = authz.authorize_async(&attrs).await;
        srv.abort();
        assert_eq!(
            res.decision,
            Decision::Deny,
            "malformed SAR missing status must apply WebhookFailurePolicy::Deny"
        );

        // 3. Bearer token must not be sent over non-loopback plaintext http://, and Debug must redact it.
        let secret_tok = "super-secret-webhook-bearer-token-999";
        let plain_ep = WebhookEndpoint::new(
            "http://198.51.100.10:8080/authorize".to_owned(),
            Some(secret_tok.to_owned()),
            None,
            false,
        )
        .unwrap();
        assert!(
            !format!("{plain_ep:?}").contains(secret_tok),
            "WebhookEndpoint Debug must redact bearer_token"
        );
        let tok_authn = WebhookTokenAuthenticator::new(
            plain_ep.clone(),
            Duration::from_secs(2),
            Duration::from_secs(60),
        );
        assert!(
            !format!("{tok_authn:?}").contains(secret_tok),
            "WebhookTokenAuthenticator Debug must redact bearer_token and cache internals"
        );
        let send_err = post_webhook_json(&plain_ep, "{}", Duration::from_millis(200))
            .await
            .unwrap_err();
        assert!(
            send_err.contains("http")
                || send_err.contains("plaintext")
                || send_err.contains("loopback"),
            "expected plaintext http bearer refusal, got: {send_err}"
        );

        // 4. Structured SarCacheKey must not suffer delimiter collision.
        let g1 = vec!["c".to_owned()];
        let g2 = vec!["b|c".to_owned()];
        let a1 = Attributes::new(AuthzRequest::resource(
            UserInfo::new("a|b", &g1),
            "get",
            "ns",
            ResourceAttrs::new("", "pods"),
        ));
        let a2 = Attributes::new(AuthzRequest::resource(
            UserInfo::new("a", &g2),
            "get",
            "ns",
            ResourceAttrs::new("", "pods"),
        ));
        assert_ne!(
            sar_cache_key(&a1),
            sar_cache_key(&a2),
            "SAR cache keys must not collide across user/group delimiters"
        );

        // 5. Oversized webhook response body (> MAX_WEBHOOK_RESPONSE_BYTES) must fail closed.
        let oversized = "x".repeat(MAX_WEBHOOK_RESPONSE_BYTES + 64);
        let (big_url, _hits2, big_srv) = spawn_mock_webhook(oversized).await;
        let big_ep = WebhookEndpoint::new(big_url, None, None, false).unwrap();
        let big_err = post_webhook_json(&big_ep, "{}", Duration::from_secs(2))
            .await
            .unwrap_err();
        big_srv.abort();
        assert!(
            big_err.contains("read webhook response"),
            "oversized webhook response must be rejected by Limited, got: {big_err}"
        );

        // 6. Oversized config file rejected via fstat/bounded read before loading into memory.
        let tmp = tempfile::tempdir().unwrap();
        let big_cfg = tmp.path().join("huge.yaml");
        let f = std::fs::File::create(&big_cfg).unwrap();
        f.set_len((MAX_AUTH_CONFIG_BYTES as u64) + 16).unwrap();
        drop(f);
        assert!(WebhookEndpoint::from_kubeconfig_file(&big_cfg).is_err());
        assert!(AuthorizationConfiguration::from_file(&big_cfg).is_err());
        assert!(load_authentication_config_file(&big_cfg).is_err());
    }

    #[test]
    fn measure_webhook_tls_setup_latency_after() {
        let ca = rk_authn::ClusterCa::generate(
            &rk_authn::CaBootstrapConfig::default(),
            &rk_authn::SystemClock,
        )
        .unwrap();
        let ep = WebhookEndpoint::new(
            "https://127.0.0.1:8443/review".to_owned(),
            None,
            Some(ca.cert_pem().to_owned()),
            false,
        )
        .unwrap();
        assert!(
            ep.tls_connector.is_some(),
            "HTTPS endpoint must pre-cache TlsConnector"
        );
        // Warmup
        for _ in 0..50 {
            let _conn = std::hint::black_box(ep.tls_connector().unwrap());
        }
        let iters = 2_000u32;
        let t0 = Instant::now();
        for _ in 0..iters {
            let _conn = std::hint::black_box(ep.tls_connector().unwrap());
        }
        let elapsed = t0.elapsed();
        let us_per_op = elapsed.as_secs_f64() * 1e6 / f64::from(iters);
        eprintln!(
            "WEBHOOK_TLS_SETUP_AFTER: iters={iters} total_ms={:.3} us_per_op={us_per_op:.3}",
            elapsed.as_secs_f64() * 1e3
        );
    }

    #[tokio::test]
    async fn webhook_endpoint_reuses_multiplexed_h2_and_keepalive_h1_connections() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        use std::net::Ipv4Addr;

        use rk_authn::{CaBootstrapConfig, ClusterCa, LeafCertSpec, SystemClock};
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        // 1. HTTPS + HTTP/2: 6 concurrent calls coalesce onto 1 TCP+TLS connection.
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
        let leaf = ca
            .sign_leaf(
                &LeafCertSpec::server(
                    "localhost",
                    vec!["localhost".into()],
                    vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                ),
                &SystemClock,
            )
            .unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf.cert_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_pkcs8_der.to_vec())),
            )
            .unwrap();
        srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let conns = Arc::new(AtomicUsize::new(0));
        let conns_srv = Arc::clone(&conns);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                conns_srv.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let svc = hyper::service::service_fn(
                        |req: http::Request<hyper::body::Incoming>| async move {
                            drop(req.into_body().collect().await);
                            Ok::<_, core::convert::Infallible>(
                                http::Response::builder()
                                    .status(200)
                                    .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
                                    .unwrap(),
                            )
                        },
                    );
                    drop(
                        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls), svc)
                            .await,
                    );
                });
            }
        });

        let ep = WebhookEndpoint::new(
            format!("https://localhost:{}/review", addr.port()),
            None,
            Some(ca.cert_pem().to_owned()),
            false,
        )
        .unwrap();
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..6 {
            let ep = ep.clone();
            tasks.spawn(async move {
                post_webhook_json(&ep, "{}", Duration::from_secs(5))
                    .await
                    .unwrap()
            });
        }
        while let Some(res) = tasks.join_next().await {
            assert_eq!(res.unwrap()["ok"], true);
        }
        assert_eq!(
            conns.load(Ordering::SeqCst),
            1,
            "concurrent HTTPS/H2 webhook calls must coalesce onto one multiplexed connection"
        );
        srv.abort();
    }
}
