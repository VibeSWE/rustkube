//! Upstream Kubernetes `apiserver.config.k8s.io/v1` `AuthorizationConfiguration`,
//! `WebhookAuthorizer` (`authorization.k8s.io/v1` `SubjectAccessReview`),
//! `WebhookTokenAuthenticator` (`authentication.k8s.io/v1` `TokenReview`), and
//! `AuthenticationConfiguration` YAML/JSON file loader.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rk_authn::AuthenticationConfiguration;
use rk_authz::{Attributes, Authorizer, AuthorizerResult, Decision, Target};
use rk_client_api::{GROUP_SYSTEM_AUTHENTICATED, Identity};
use tokio::net::TcpStream;

use crate::audit_policy::parse_yaml_or_json;
use crate::error::{ServerError, err_config};

/// Maximum config file size (256 KiB).
const MAX_AUTH_CONFIG_BYTES: usize = 256 * 1024;
/// Maximum cached decisions per webhook authorizer/authenticator.
const MAX_WEBHOOK_CACHE_ENTRIES: usize = 4096;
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

/// Connection details for an external authn/authz webhook (parsed from kubeconfig).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WebhookEndpoint {
    /// Target HTTP or HTTPS URL (e.g. `http://127.0.0.1:8080/authorize`).
    pub server: String,
    /// Optional static bearer token from kubeconfig `users[].user.token`.
    pub bearer_token: Option<String>,
    /// Optional CA PEM from kubeconfig `certificate-authority-data` or file.
    pub ca_pem: Option<String>,
    /// Whether TLS certificate verification is skipped (`insecure-skip-tls-verify`).
    pub insecure_skip_tls_verify: bool,
}

impl WebhookEndpoint {
    /// Parses a Kubernetes webhook kubeconfig file (YAML or JSON).
    ///
    /// # Errors
    /// [`ServerError`] on missing server URL or malformed kubeconfig.
    pub fn from_kubeconfig_file(path: &Path) -> Result<Self, ServerError> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| err_config(format!("read webhook kubeconfig {}: {e}", path.display())))?;
        if raw.len() > MAX_AUTH_CONFIG_BYTES {
            return Err(err_config(format!(
                "webhook kubeconfig {} exceeds {MAX_AUTH_CONFIG_BYTES} bytes",
                path.display()
            )));
        }
        Self::parse_kubeconfig(&raw)
    }

    /// Parses a Kubernetes webhook kubeconfig string (YAML or JSON).
    ///
    /// # Errors
    /// [`ServerError`] on missing `clusters[0].cluster.server`.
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
        Ok(Self {
            server,
            bearer_token,
            ca_pem,
            insecure_skip_tls_verify,
        })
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
        let raw = std::fs::read_to_string(path).map_err(|e| {
            err_config(format!(
                "read --authorization-config {}: {e}",
                path.display()
            ))
        })?;
        if raw.len() > MAX_AUTH_CONFIG_BYTES {
            return Err(err_config(format!(
                "--authorization-config {} exceeds {MAX_AUTH_CONFIG_BYTES} bytes",
                path.display()
            )));
        }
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
                    if let Some(expr) = c.get("expression").and_then(serde_json::Value::as_str) {
                        match_conditions.push(expr.to_owned());
                    }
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
    let raw = std::fs::read_to_string(path).map_err(|e| {
        err_config(format!(
            "read --authentication-config {}: {e}",
            path.display()
        ))
    })?;
    if raw.len() > MAX_AUTH_CONFIG_BYTES {
        return Err(err_config(format!(
            "--authentication-config {} exceeds {MAX_AUTH_CONFIG_BYTES} bytes",
            path.display()
        )));
    }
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
    cache: Mutex<HashMap<String, CachedDecision>>,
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
    /// [`ServerError`] if the referenced kubeconfig cannot be read or parsed.
    pub fn from_config(cfg: &WebhookAuthorizerConfig) -> Result<Self, ServerError> {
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
        if !self.matches_conditions(attrs) {
            return AuthorizerResult {
                decision: Decision::NoOpinion,
                reason: String::new(),
                error: String::new(),
            };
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
        let outcome = match post_webhook_json(&self.endpoint, &body, self.timeout).await {
            Ok(resp) => parse_sar_response(&resp),
            Err(err) => self.on_error(&err),
        };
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

    fn matches_conditions(&self, attrs: &Attributes<'_>) -> bool {
        self.match_conditions
            .iter()
            .all(|expr| eval_webhook_match_condition(expr, attrs))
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
#[derive(Debug)]
pub struct WebhookTokenAuthenticator {
    endpoint: WebhookEndpoint,
    timeout: Duration,
    cache_ttl: Duration,
    cache: Mutex<HashMap<String, CachedTokenAuth>>,
}

impl WebhookTokenAuthenticator {
    /// Creates a [`WebhookTokenAuthenticator`] for `endpoint`.
    #[must_use]
    pub fn new(endpoint: WebhookEndpoint, timeout: Duration, cache_ttl: Duration) -> Self {
        Self {
            endpoint,
            timeout,
            cache_ttl,
            cache: Mutex::new(HashMap::new()),
        }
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
        let key = format!("{token}|{}", audiences.join(","));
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

fn sar_cache_key(attrs: &Attributes<'_>) -> String {
    let req = &attrs.request;
    let target = match req.target {
        Target::Resource(r) => format!("R:{}:{}:{}:{}", r.group, r.resource, r.subresource, r.name),
        Target::NonResource { path } => format!("N:{path}"),
    };
    format!(
        "{}|{}|{}|{}|{}",
        req.user.name,
        req.user.groups.join(","),
        req.verb,
        req.namespace,
        target
    )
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

fn parse_sar_response(resp: &serde_json::Value) -> (Decision, String) {
    let Some(status) = resp.get("status").and_then(serde_json::Value::as_object) else {
        return (
            Decision::NoOpinion,
            "webhook SubjectAccessReview missing status".to_owned(),
        );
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
        (Decision::Allow, reason)
    } else if denied {
        (Decision::Deny, reason)
    } else {
        (Decision::NoOpinion, reason)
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

fn eval_webhook_match_condition(expr: &str, attrs: &Attributes<'_>) -> bool {
    let e = expr.trim();
    if let Some((lhs, rhs)) = e.split_once("==") {
        return eval_attr_value(lhs.trim(), attrs)
            .is_some_and(|v| strip_quotes(rhs.trim()).is_some_and(|w| v == w));
    }
    if let Some((lhs, rhs)) = e.split_once("!=") {
        return eval_attr_value(lhs.trim(), attrs)
            .is_none_or(|v| strip_quotes(rhs.trim()).is_some_and(|w| v != w));
    }
    if let Some(arg) = e
        .strip_prefix("request.groups.exists(g, g == ")
        .and_then(|s| s.strip_suffix(')'))
        .and_then(|s| strip_quotes(s.trim()))
    {
        return attrs.request.user.groups.iter().any(|g| g == arg);
    }
    true
}

fn eval_attr_value<'a>(field: &str, attrs: &'a Attributes<'a>) -> Option<&'a str> {
    match field {
        "request.user" => Some(attrs.request.user.name),
        "request.resourceAttributes.verb" => Some(attrs.request.verb),
        "request.resourceAttributes.namespace" => Some(attrs.request.namespace),
        "request.resourceAttributes.group" => match attrs.request.target {
            Target::Resource(r) => Some(r.group),
            Target::NonResource { .. } => None,
        },
        "request.resourceAttributes.resource" => match attrs.request.target {
            Target::Resource(r) => Some(r.resource),
            Target::NonResource { .. } => None,
        },
        "request.nonResourceAttributes.path" => match attrs.request.target {
            Target::NonResource { path } => Some(path),
            Target::Resource(_) => None,
        },
        _ => None,
    }
}

fn strip_quotes(s: &str) -> Option<&str> {
    s.strip_prefix('\'')
        .and_then(|r| r.strip_suffix('\''))
        .or_else(|| s.strip_prefix('"').and_then(|r| r.strip_suffix('"')))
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
    let scheme = uri.scheme_str().unwrap_or("https");
    let host = uri
        .host()
        .ok_or_else(|| "webhook URL missing host".to_owned())?;
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == "http" { 80 } else { 443 });
    let path_and_query = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);

    let mut req_builder = http::Request::builder()
        .method(http::Method::POST)
        .uri(path_and_query)
        .header(http::header::HOST, format!("{host}:{port}"))
        .header(http::header::CONTENT_TYPE, "application/json")
        .header(http::header::ACCEPT, "application/json");
    if let Some(tok) = &endpoint.bearer_token {
        req_builder = req_builder.header(http::header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let request = req_builder
        .body(Full::new(Bytes::from(json_body.to_owned())))
        .map_err(|e| format!("build webhook request: {e}"))?;

    tokio::time::timeout(timeout, async move {
        let tcp = TcpStream::connect((host, port))
            .await
            .map_err(|e| format!("connect {host}:{port}: {e}"))?;
        let resp = if scheme == "http" {
            let (mut sender, conn) = http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|e| format!("http1 handshake: {e}"))?;
            tokio::spawn(async move {
                let _ignored = conn.await;
            });
            sender
                .send_request(request)
                .await
                .map_err(|e| format!("send webhook request: {e}"))?
        } else {
            let tls_cfg = build_webhook_tls_config(endpoint)?;
            let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
            let server_name = rustls_pki_types::ServerName::try_from(host.to_owned())
                .map_err(|e| format!("invalid TLS server name {host:?}: {e}"))?;
            let tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| format!("TLS connect {host}:{port}: {e}"))?;
            let (mut sender, conn) = http1::handshake(TokioIo::new(tls))
                .await
                .map_err(|e| format!("https1 handshake: {e}"))?;
            tokio::spawn(async move {
                let _ignored = conn.await;
            });
            sender
                .send_request(request)
                .await
                .map_err(|e| format!("send https webhook request: {e}"))?
        };
        if !resp.status().is_success() {
            return Err(format!("webhook returned HTTP {}", resp.status().as_u16()));
        }
        let collected = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("read webhook response: {e}"))?
            .to_bytes();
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
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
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
            WebhookEndpoint {
                server: url,
                bearer_token: None,
                ca_pem: None,
                insecure_skip_tls_verify: false,
            },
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
            WebhookEndpoint {
                server: url,
                bearer_token: None,
                ca_pem: None,
                insecure_skip_tls_verify: false,
            },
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
}
