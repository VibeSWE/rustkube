//! External authentication and audit webhook wiring:
//! - [`ExternalAuthenticator`] (`--authentication-token-webhook-config-file`)
//! - [`refresh_oidc_authenticator`] / [`spawn_oidc_jwks_refreshers`] (`--authentication-config`)
//! - [`is_anonymous_path_allowed`] (`AuthenticationConfiguration.anonymous.conditions`)
//! - [`spawn_audit_webhook_sender`] (`--audit-webhook-config-file`)

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rk_authn::{
    AuthError, AuthMethod, AuthOutcome, EXTRA_CLIENT_CERT_PUBKEY_SHA256, EXTRA_CLIENT_CERT_SHA256,
    OidcAuthenticatorChain, OidcJwksDocument, OidcJwtAuthenticator, parse_bearer_header,
    token_review_response,
};
use rk_client_api::Identity;
use tokio::sync::mpsc;

use crate::audit::AuditSink;
use crate::config::ServerConfig;
use crate::error::{ServerError, err_config};
use crate::webhook_auth::{
    DEFAULT_WEBHOOK_TIMEOUT, WebhookEndpoint, WebhookTokenAuthenticator, read_bounded_config_file,
    send_webhook_request,
};

/// Default OIDC JWKS discovery/refresh interval when healthy.
const OIDC_REFRESH_INTERVAL: Duration = Duration::from_secs(300);
/// Initial OIDC JWKS discovery/refresh retry backoff after failure.
const OIDC_RETRY_INITIAL: Duration = Duration::from_secs(5);
/// Default bounded queue capacity for async audit webhook delivery.
pub const AUDIT_WEBHOOK_QUEUE_CAPACITY: usize = 4096;
/// Maximum `audit.k8s.io/v1` events sent in one `EventList` webhook batch.
const AUDIT_WEBHOOK_MAX_BATCH: usize = 64;
/// Maximum delay before flushing a non-empty audit webhook batch.
const AUDIT_WEBHOOK_FLUSH_INTERVAL: Duration = Duration::from_millis(250);
/// Final drain timeout when shutting down the audit webhook sender.
const AUDIT_WEBHOOK_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Result of applying `--authentication-config` and
/// `--authentication-token-webhook-config-file` to an [`rk_authn::AuthenticatorChain`].
pub(crate) struct ExternalAuthSetup {
    pub(crate) authn_chain: rk_authn::AuthenticatorChain,
    pub(crate) oidc_chain: Option<Arc<OidcAuthenticatorChain>>,
    pub(crate) token_webhook: Option<Arc<WebhookTokenAuthenticator>>,
    pub(crate) anonymous_conditions: Option<Arc<[String]>>,
}

/// Validated audit webhook endpoint + bounded event channel awaiting background task spawn.
pub(crate) type PendingAuditWebhook = (WebhookEndpoint, mpsc::Receiver<String>);

/// Builds the [`AuditSink`] from `--audit-log`, `--audit-policy-file`, and
/// `--audit-webhook-config-file` (failing closed on unreadable or malformed files).
pub(crate) fn build_audit_sink_with_webhook(
    config: &ServerConfig,
) -> Result<(Arc<AuditSink>, Option<PendingAuditWebhook>), ServerError> {
    let mut sink = AuditSink::new(
        config.audit_ring_capacity(),
        config.audit_log_path.as_deref(),
    )?;
    if let Some(policy_path) = config.auth_audit_files.audit_policy_file.as_deref() {
        let policy = crate::audit_policy::AuditPolicy::from_file(policy_path)?;
        sink = sink.with_policy(Arc::new(policy));
    }
    let pending_webhook =
        if let Some(wh_path) = config.auth_audit_files.audit_webhook_config_file.as_deref() {
            let endpoint = WebhookEndpoint::from_kubeconfig_file(wh_path)?;
            let (tx, rx) = mpsc::channel(AUDIT_WEBHOOK_QUEUE_CAPACITY);
            sink = sink.with_webhook(tx);
            Some((endpoint, rx))
        } else {
            None
        };
    Ok((Arc::new(sink), pending_webhook))
}

/// Loads an upstream `apiserver.config.k8s.io/v1` `AuthenticationConfiguration`
/// file (YAML or JSON, bounded to 256 KiB) and validates every entry.
///
/// # Errors
/// [`ServerError`] on read, parse, or validation error.
pub fn load_authentication_config_file(
    path: &std::path::Path,
) -> Result<rk_authn::AuthenticationConfiguration, ServerError> {
    let raw = read_bounded_config_file(path, "--authentication-config")?;
    let val = crate::audit_policy::parse_yaml_or_json(&raw)?;
    let json = serde_json::to_string(&val)
        .map_err(|e| err_config(format!("convert AuthenticationConfiguration: {e}")))?;
    rk_authn::AuthenticationConfiguration::from_json(&json)
        .map_err(|e| err_config(format!("invalid --authentication-config: {e}")))
}

/// Loads `--authentication-config` and `--authentication-token-webhook-config-file`
/// and attaches OIDC issuers and anonymous settings to `authn_chain`.
pub(crate) fn apply_external_auth_config(
    config: &ServerConfig,
    mut authn_chain: rk_authn::AuthenticatorChain,
) -> Result<ExternalAuthSetup, ServerError> {
    let mut oidc_chain = None;
    let mut anonymous_conditions = None;
    if let Some(cfg_path) = config.auth_audit_files.authentication_config.as_deref() {
        let auth_cfg = load_authentication_config_file(cfg_path)?;
        if let Some(anon) = auth_cfg.anonymous {
            if config.auth_audit_files.anonymous_auth_explicit {
                return Err(err_config(
                    "--anonymous-auth cannot be combined with `anonymous` in --authentication-config",
                ));
            }
            authn_chain = authn_chain.with_allow_anonymous(anon.enabled);
            for cond in &anon.conditions {
                validate_anonymous_condition_path(&cond.path)?;
            }
            if anon.enabled && !anon.conditions.is_empty() {
                let paths: Arc<[String]> = anon
                    .conditions
                    .into_iter()
                    .map(|c| c.path)
                    .collect::<Vec<_>>()
                    .into();
                anonymous_conditions = Some(paths);
            }
        }
        if !auth_cfg.jwt.is_empty() {
            let mut auths = Vec::with_capacity(auth_cfg.jwt.len());
            for jwt_cfg in auth_cfg.jwt {
                let auth = OidcJwtAuthenticator::new(jwt_cfg, Vec::new())
                    .map_err(|e| err_config(format!("invalid --authentication-config jwt: {e}")))?;
                auths.push(Arc::new(auth));
            }
            let chain = Arc::new(OidcAuthenticatorChain::new(auths));
            authn_chain = authn_chain.with_oidc(Arc::clone(&chain));
            oidc_chain = Some(chain);
        }
    }
    let token_webhook = if let Some(wh_path) = config
        .auth_audit_files
        .authentication_token_webhook_config_file
        .as_deref()
    {
        Some(Arc::new(WebhookTokenAuthenticator::from_kubeconfig_file(
            wh_path,
        )?))
    } else {
        None
    };
    Ok(ExternalAuthSetup {
        authn_chain,
        oidc_chain,
        token_webhook,
        anonymous_conditions,
    })
}

/// Wraps `chain_authn` with `token_webhook` when configured, returning it directly otherwise.
pub(crate) fn wrap_authenticator(
    chain_authn: Arc<rk_apiserver::ChainAuthenticator>,
    token_webhook: Option<Arc<WebhookTokenAuthenticator>>,
) -> Arc<dyn rk_apiserver::Authenticator> {
    match token_webhook {
        Some(wh) => Arc::new(ExternalAuthenticator::new(chain_authn, wh)),
        None => chain_authn,
    }
}

/// Appends the audit webhook batch sender and OIDC JWKS refresher tasks (when configured).
pub(crate) fn spawn_background_tasks(
    bg_tasks: &mut Vec<tokio::task::JoinHandle<()>>,
    audit_webhook: Option<PendingAuditWebhook>,
    oidc_chain: Option<Arc<OidcAuthenticatorChain>>,
    shutdown: &rk_informer::ShutdownController,
) {
    if let Some((endpoint, rx)) = audit_webhook {
        bg_tasks.push(spawn_audit_webhook_sender(endpoint, rx, shutdown.signal()));
    }
    if let Some(oidc) = oidc_chain {
        bg_tasks.extend(spawn_oidc_jwks_refreshers(&oidc, &shutdown.signal()));
    }
}

/// Formats file and webhook audit JSON strings for one record.
pub(crate) fn format_audit_outputs(
    rec: &crate::audit::AuditRecord,
    policy: Option<&crate::audit_policy::AuditPolicy>,
    has_webhook: bool,
) -> (Option<String>, Option<String>) {
    if let Some(policy) = policy {
        let formatted = policy
            .evaluate(rec)
            .map(|lvl| crate::audit_policy::format_k8s_audit_event(rec, lvl));
        let wh = has_webhook.then(|| formatted.clone()).flatten();
        (formatted, wh)
    } else {
        let wh = has_webhook.then(|| {
            crate::audit_policy::format_k8s_audit_event(
                rec,
                crate::audit_policy::AuditLevel::Metadata,
            )
        });
        (Some(rec.to_json_line()), wh)
    }
}

/// Enqueues one encoded `audit.k8s.io/v1` event on a bounded webhook channel without blocking.
pub(crate) fn enqueue_audit_webhook(
    tx: &mpsc::Sender<String>,
    dropped: &std::sync::atomic::AtomicU64,
    event_json: String,
) {
    if tx.try_send(event_json).is_err() {
        let count = dropped.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;
        if count == 1 || count.is_power_of_two() {
            crate::log::warn("audit", "webhook_queue_dropped", format!("dropped={count}"));
        }
    }
}

/// Wraps a primary [`rk_apiserver::ChainAuthenticator`] with an external
/// [`WebhookTokenAuthenticator`] (`--authentication-token-webhook-config-file`)
/// so bearer tokens not recognized by X.509 / static / SA JWT / OIDC / bootstrap
/// fall through to the remote `TokenReview` webhook before failing closed.
#[derive(Debug)]
pub struct ExternalAuthenticator {
    inner: Arc<rk_apiserver::ChainAuthenticator>,
    webhook: Arc<WebhookTokenAuthenticator>,
}

fn strip_client_cert_provenance(mut identity: Identity) -> Identity {
    identity.extra.remove(EXTRA_CLIENT_CERT_SHA256);
    identity.extra.remove(EXTRA_CLIENT_CERT_PUBKEY_SHA256);
    identity
}

impl ExternalAuthenticator {
    /// Creates an [`ExternalAuthenticator`] delegating to `inner` first, then `webhook`.
    #[must_use]
    pub fn new(
        inner: Arc<rk_apiserver::ChainAuthenticator>,
        webhook: Arc<WebhookTokenAuthenticator>,
    ) -> Self {
        Self { inner, webhook }
    }

    async fn try_webhook(&self, authorization: Option<&str>) -> Option<Identity> {
        let token = parse_bearer_header(authorization?).ok()?;
        match self.webhook.authenticate_token(token, &[]).await {
            Ok(Some(identity)) => Some(strip_client_cert_provenance(identity)),
            Ok(None) => None,
            Err(err) => {
                crate::log::warn(
                    "authn",
                    "token_webhook_failed",
                    format!("error={}", crate::log::quote_value(&err.to_string())),
                );
                None
            }
        }
    }
}

impl rk_apiserver::Authenticator for ExternalAuthenticator {
    fn authenticate<'a>(
        &'a self,
        creds: &'a rk_apiserver::Credentials<'a>,
    ) -> rk_apiserver::auth::AuthFuture<'a> {
        Box::pin(async move {
            match self.inner.authenticate(creds).await {
                Ok(identity) => Ok(identity),
                Err(err) => {
                    if let Some(identity) = self.try_webhook(creds.authorization).await {
                        Ok(identity)
                    } else {
                        Err(err)
                    }
                }
            }
        })
    }

    fn authenticate_arc<'a>(
        &'a self,
        peer: &'a rk_apiserver::ConnPeer,
        authorization: Option<&'a str>,
    ) -> rk_apiserver::auth::ArcAuthFuture<'a> {
        Box::pin(async move {
            match self.inner.authenticate_arc(peer, authorization).await {
                Ok(identity) => Ok(identity),
                Err(err) => {
                    if let Some(identity) = self.try_webhook(authorization).await {
                        Ok(Arc::new(identity))
                    } else {
                        Err(err)
                    }
                }
            }
        })
    }

    fn review_token<'a>(
        &'a self,
        review: &'a rk_api_authentication::TokenReview,
    ) -> Option<rk_apiserver::auth::TokenReviewFuture<'a>> {
        Some(Box::pin(async move {
            if let Some(fut) = self.inner.review_token(review) {
                let resp = fut.await?;
                if resp.status.authenticated {
                    return Ok(resp);
                }
            }
            let audiences: Vec<&str> = review.spec.audiences.iter().map(String::as_str).collect();
            let result = match self
                .webhook
                .authenticate_token(&review.spec.token, &audiences)
                .await
            {
                Ok(Some(identity)) => Ok(AuthOutcome {
                    identity: strip_client_cert_provenance(identity),
                    method: AuthMethod::StaticToken,
                    audiences: review.spec.audiences.clone(),
                }),
                Ok(None) => Err(AuthError::invalid_token(
                    "token webhook returned unauthenticated",
                )),
                Err(err) => {
                    crate::log::warn(
                        "authn",
                        "token_webhook_review_failed",
                        format!("error={}", crate::log::quote_value(&err.to_string())),
                    );
                    Err(AuthError::invalid_token("token webhook request failed"))
                }
            };
            Ok(token_review_response(review, result))
        }))
    }

    fn token_review_chain(&self) -> Option<Arc<rk_authn::AuthenticatorChain>> {
        self.inner.token_review_chain()
    }
}

/// Returns `true` when `path` is normalized enough for safe prefix matching:
/// starts with `/`, has no `//`, `.` or `..` segments, `\0`, `\`, or
/// percent-encoded `.` / `/` / `\` (`%2e`, `%2f`, `%5c`).
fn is_safe_match_path(path: &str) -> bool {
    if !path.starts_with('/') || path.contains('\0') || path.contains('\\') || path.contains("//") {
        return false;
    }
    if path.split('/').any(|seg| seg == "." || seg == "..") {
        return false;
    }
    let b = path.as_bytes();
    let mut i = 0;
    while let Some([c0, c1, c2]) = b.get(i..i + 3) {
        if *c0 == b'%' {
            let h1 = c1.to_ascii_lowercase();
            let h2 = c2.to_ascii_lowercase();
            if matches!((h1, h2), (b'2', b'e' | b'f') | (b'5', b'c')) {
                return false;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    true
}

/// Validates a single `AuthenticationConfiguration.anonymous.conditions[].path` entry.
///
/// # Errors
/// [`ServerError`] if the path is empty, relative, contains traversal/encoded
/// delimiters, query/fragment markers, whitespace, or control characters.
pub fn validate_anonymous_condition_path(path: &str) -> Result<(), ServerError> {
    if path.is_empty()
        || !is_safe_match_path(path)
        || path.contains('?')
        || path.contains('#')
        || path.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(err_config(format!(
            "invalid anonymous.conditions[].path {path:?}: must be a clean absolute path without traversal, query, fragment, or whitespace"
        )));
    }
    Ok(())
}

/// Returns `true` when `request_path` matches at least one upstream
/// `AuthenticationConfiguration.anonymous.conditions[].path` entry.
///
/// An empty condition list permits anonymous access on all paths. When
/// conditions are present, unnormalized or traversal-bearing paths (`..`, `.`,
/// `//`, `\`, `\0`, `%2e`, `%2f`, `%5c`) are always rejected.
#[must_use]
pub fn is_anonymous_path_allowed(request_path: &str, conditions: &[String]) -> bool {
    if conditions.is_empty() {
        return true;
    }
    if !is_safe_match_path(request_path) {
        return false;
    }
    conditions.iter().any(|cond| {
        if !is_safe_match_path(cond) {
            return false;
        }
        if cond == "/" {
            return true;
        }
        let prefix = cond.trim_end_matches('/');
        if prefix.is_empty() {
            return true;
        }
        request_path == prefix
            || request_path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Rejects `system:anonymous` callers with `401 Unauthorized` when `conditions`
/// excludes `path`.
pub(crate) fn guard_anonymous(
    caller: Arc<Identity>,
    path: &str,
    conditions: Option<&[String]>,
) -> rk_apiserver::error::ApiResult<Arc<Identity>> {
    if caller.is_anonymous() && conditions.is_some_and(|c| !is_anonymous_path_allowed(path, c)) {
        Err(rk_apiserver::error::ApiError::unauthorized("Unauthorized"))
    } else {
        Ok(caller)
    }
}

fn system_ca_pem() -> Option<String> {
    if let Ok(path) = std::env::var("SSL_CERT_FILE") {
        if !path.is_empty() {
            if let Ok(pem) = std::fs::read_to_string(&path) {
                if !pem.is_empty() {
                    return Some(pem);
                }
            }
        }
    }
    for path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ] {
        if let Ok(pem) = std::fs::read_to_string(path) {
            if !pem.is_empty() {
                return Some(pem);
            }
        }
    }
    None
}

/// Performs one OIDC discovery + JWKS fetch for `auth` and atomically replaces
/// its verification keys on success.
///
/// # Errors
/// Returns a descriptive error string on transport, TLS, discovery, or JWKS failure.
pub async fn refresh_oidc_authenticator(
    auth: &OidcJwtAuthenticator,
    timeout: Duration,
) -> Result<(), String> {
    let issuer = &auth.config().issuer;
    let base = issuer
        .discovery_url
        .as_deref()
        .unwrap_or(&issuer.url)
        .trim_end_matches('/');
    let discovery_url = format!("{base}/.well-known/openid-configuration");
    let ca_pem = issuer
        .certificate_authority
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(system_ca_pem);
    let disc_ep = WebhookEndpoint::new(discovery_url, None, ca_pem.clone(), false)
        .map_err(|e| format!("OIDC discovery endpoint: {e}"))?;
    let disc_bytes = send_webhook_request(&disc_ep, http::Method::GET, Bytes::new(), timeout)
        .await
        .map_err(|e| format!("OIDC discovery fetch: {e}"))?;
    let disc: serde_json::Value = serde_json::from_slice(&disc_bytes)
        .map_err(|e| format!("parse OIDC discovery JSON: {e}"))?;
    let reported_issuer = disc
        .get("issuer")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "OIDC discovery document missing `issuer`".to_owned())?;
    if reported_issuer != issuer.url {
        return Err(format!(
            "OIDC discovery issuer mismatch: got {reported_issuer:?}, expected {:?}",
            issuer.url
        ));
    }
    let jwks_uri = disc
        .get("jwks_uri")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "OIDC discovery document missing `jwks_uri`".to_owned())?;
    if !jwks_uri.starts_with("https://") {
        return Err(format!(
            "OIDC discovery jwks_uri must use https:// (got {jwks_uri:?})"
        ));
    }
    let jwks_ep = WebhookEndpoint::new(jwks_uri.to_owned(), None, ca_pem, false)
        .map_err(|e| format!("OIDC JWKS endpoint: {e}"))?;
    let jwks_bytes = send_webhook_request(&jwks_ep, http::Method::GET, Bytes::new(), timeout)
        .await
        .map_err(|e| format!("OIDC JWKS fetch: {e}"))?;
    let jwks_str = core::str::from_utf8(&jwks_bytes)
        .map_err(|e| format!("OIDC JWKS is not valid UTF-8: {e}"))?;
    let doc = OidcJwksDocument::from_json(jwks_str).map_err(|e| format!("parse OIDC JWKS: {e}"))?;
    let keys = doc.to_verification_keys();
    if keys.is_empty() {
        return Err("OIDC JWKS document contains no supported verification keys".to_owned());
    }
    auth.set_keys(keys);
    Ok(())
}

/// Spawns one background JWKS refresh task per configured [`OidcJwtAuthenticator`].
pub fn spawn_oidc_jwks_refreshers(
    chain: &OidcAuthenticatorChain,
    shutdown: &rk_informer::ShutdownSignal,
) -> Vec<tokio::task::JoinHandle<()>> {
    chain
        .authenticators()
        .iter()
        .cloned()
        .map(|auth| {
            let mut sig = shutdown.clone();
            tokio::spawn(async move {
                let mut failures: u64 = 0;
                let mut backoff = OIDC_RETRY_INITIAL;
                loop {
                    let wait =
                        match refresh_oidc_authenticator(&auth, DEFAULT_WEBHOOK_TIMEOUT).await {
                            Ok(()) => {
                                if failures > 0 {
                                    crate::log::info(
                                        "authn",
                                        "oidc_jwks_refreshed",
                                        format!(
                                            "issuer={}",
                                            crate::log::quote_value(&auth.config().issuer.url)
                                        ),
                                    );
                                }
                                failures = 0;
                                backoff = OIDC_RETRY_INITIAL;
                                OIDC_REFRESH_INTERVAL
                            }
                            Err(err) => {
                                failures = failures.saturating_add(1);
                                if failures == 1 || failures.is_power_of_two() {
                                    crate::log::warn(
                                        "authn",
                                        "oidc_jwks_refresh_failed",
                                        format!(
                                            "issuer={} failures={failures} error={}",
                                            crate::log::quote_value(&auth.config().issuer.url),
                                            crate::log::quote_value(&err)
                                        ),
                                    );
                                }
                                let delay = backoff;
                                backoff = backoff.saturating_mul(2).min(OIDC_REFRESH_INTERVAL);
                                delay
                            }
                        };
                    tokio::select! {
                        biased;
                        () = sig.cancelled() => break,
                        () = tokio::time::sleep(wait) => {}
                    }
                }
            })
        })
        .collect()
}

fn format_audit_event_list(items: &[String]) -> String {
    const PREFIX: &str =
        r#"{"kind":"EventList","apiVersion":"audit.k8s.io/v1","metadata":{},"items":["#;
    let body_len: usize = items.iter().map(String::len).sum::<usize>() + items.len();
    let mut out = String::with_capacity(PREFIX.len() + body_len + 2);
    out.push_str(PREFIX);
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(item);
    }
    out.push_str("]}");
    out
}

async fn flush_audit_batch(
    batch: &mut Vec<String>,
    endpoint: &WebhookEndpoint,
    prev_failures: u64,
    timeout: Duration,
) -> u64 {
    let payload = format_audit_event_list(batch);
    let count = batch.len();
    batch.clear();
    match send_webhook_request(endpoint, http::Method::POST, Bytes::from(payload), timeout).await {
        Ok(_) => 0,
        Err(err) => {
            let next = prev_failures.saturating_add(1);
            if next == 1 || next.is_power_of_two() {
                crate::log::warn(
                    "audit",
                    "webhook_send_failed",
                    format!(
                        "events={count} failures={next} error={}",
                        crate::log::quote_value(&err)
                    ),
                );
            }
            next
        }
    }
}

/// Spawns the background batching sender for `--audit-webhook-config-file`.
pub fn spawn_audit_webhook_sender(
    endpoint: WebhookEndpoint,
    mut rx: mpsc::Receiver<String>,
    mut shutdown: rk_informer::ShutdownSignal,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut batch: Vec<String> = Vec::with_capacity(AUDIT_WEBHOOK_MAX_BATCH);
        let mut failures: u64 = 0;

        loop {
            if batch.is_empty() {
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    maybe = rx.recv() => match maybe {
                        Some(ev) => batch.push(ev),
                        None => break,
                    },
                }
            } else {
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    () = tokio::time::sleep(AUDIT_WEBHOOK_FLUSH_INTERVAL) => {
                        failures = flush_audit_batch(&mut batch, &endpoint, failures, DEFAULT_WEBHOOK_TIMEOUT).await;
                        continue;
                    }
                    maybe = rx.recv() => match maybe {
                        Some(ev) => batch.push(ev),
                        None => break,
                    },
                }
            }

            while batch.len() < AUDIT_WEBHOOK_MAX_BATCH {
                match rx.try_recv() {
                    Ok(ev) => batch.push(ev),
                    Err(_) => break,
                }
            }
            if batch.len() >= AUDIT_WEBHOOK_MAX_BATCH {
                failures =
                    flush_audit_batch(&mut batch, &endpoint, failures, DEFAULT_WEBHOOK_TIMEOUT)
                        .await;
            }
        }

        rx.close();
        let deadline = Instant::now() + AUDIT_WEBHOOK_SHUTDOWN_TIMEOUT;
        while let Some(ev) = rx.recv().await {
            batch.push(ev);
            if batch.len() >= AUDIT_WEBHOOK_MAX_BATCH {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                failures = flush_audit_batch(&mut batch, &endpoint, failures, remaining).await;
            }
        }
        if !batch.is_empty() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if !remaining.is_zero() {
                let _ = flush_audit_batch(&mut batch, &endpoint, failures, remaining).await;
            }
        }
    })
}

#[cfg(test)]
mod tests;
