//! Registry challenge handling and credential-scoped Bearer exchange.

use std::sync::Arc;

use bytes::Bytes;
use http::header::WWW_AUTHENTICATE;
use http::{Method, StatusCode};

use super::{
    ParsedUrl, PooledResponse, RedirectResponse, RegistryClient, SendAttemptErr, read_bounded_body,
    response_status_error, safe_timeout_duration,
};
use crate::auth::{
    AuthChallenge, CachedToken, CredentialSource, PullAuthOutcome, RegistryCredentials,
    TokenCacheKey, TokenResponse, select_www_authenticate_challenge,
};
use crate::error::{Error, Result};
use crate::pull::Singleflight;
use crate::reference::DOCKER_HUB_REGISTRY;

/// OAuth2 client identifier for Docker Registry Token Auth v2 `refresh_token` grants.
const OAUTH_CLIENT_ID: &str = "rustkube-oci";
/// Well-known Docker Hub Bearer token realm host.
const DOCKER_HUB_AUTH_HOST: &str = "auth.docker.io";

/// A credential selected for a request, with the store it came from.
type SelectedCreds<'a> = Option<(&'a RegistryCredentials, CredentialSource)>;

struct RequestAuth {
    header: String,
    outcome: PullAuthOutcome,
    bearer: Option<Arc<CachedToken>>,
    cached: bool,
}

impl RequestAuth {
    fn bearer(token: Arc<CachedToken>, outcome: PullAuthOutcome, cached: bool) -> Self {
        Self {
            header: format!("Bearer {}", token.token),
            outcome,
            bearer: Some(token),
            cached,
        }
    }
}

pub(super) type TokenFlight = Singleflight<Arc<TokenCacheKey>, (Arc<CachedToken>, bool)>;

impl RegistryClient {
    fn is_trusted_auth_realm(&self, registry: &str, realm: &ParsedUrl) -> bool {
        let registry_origin_url = self.registry_url(registry, "/");
        if let Ok(reg_origin) = ParsedUrl::parse(&registry_origin_url) {
            if realm.same_origin(&reg_origin) {
                return true;
            }
        }
        // Docker Hub (`registry-1.docker.io`) delegates token auth to `https://auth.docker.io`.
        if registry.eq_ignore_ascii_case(DOCKER_HUB_REGISTRY)
            && realm.is_https
            && realm.host == DOCKER_HUB_AUTH_HOST
            && realm.port == 443
        {
            return true;
        }
        self.config.is_explicitly_trusted_realm(realm)
    }

    pub(super) async fn request_with_auth_and_redirects(
        &self,
        method: Method,
        url: &str,
        registry: &str,
        repository: &str,
        accept: Option<&str>,
    ) -> Result<(PooledResponse, PullAuthOutcome)> {
        let err_timeout = safe_timeout_duration(self.config.request_timeout);

        // Only the original registry URL is eligible. Redirects never consult
        // this index and permanently strip Authorization on an origin change.
        let selected = self.bearer_credentials(registry, repository);
        let selected_outcome = PullAuthOutcome::from_selected(selected);
        let fingerprint = match selected_outcome {
            PullAuthOutcome::Anonymous => None,
            PullAuthOutcome::NodeAuth(fp) | PullAuthOutcome::PodSecret(fp) => Some(fp),
        };
        let mut auth = self
            .token_cache
            .preemptive(registry, repository, fingerprint)
            .map(|token| RequestAuth::bearer(token, selected_outcome, true));

        // At most three requests, including either a cached-token refresh or
        // anonymous rediscovery after a challenge-less preemptive rejection.
        for attempt in 0..=2 {
            let RedirectResponse {
                pooled,
                crossed_origin,
            } = self
                .send_following_redirects_with_retry(
                    method.clone(),
                    url,
                    accept,
                    auth.as_ref().map(|a| a.header.as_str()),
                )
                .await?;
            if pooled.response.status().is_success() {
                if let Some(auth) = auth {
                    if attempt > 0 {
                        if let Some(token) = &auth.bearer {
                            self.token_cache.remember(repository, token);
                        }
                    }
                    return Ok((pooled, auth.outcome));
                }
                return Ok((pooled, PullAuthOutcome::Anonymous));
            }
            let status = pooled.response.status();
            let preemptive = attempt == 0 && auth.is_some() && !crossed_origin;
            if status == StatusCode::UNAUTHORIZED || (preemptive && status == StatusCode::FORBIDDEN)
            {
                if let Some(token) = auth.as_ref().and_then(|a| a.bearer.as_ref()) {
                    self.token_cache.reject(token);
                }
            }
            if status != StatusCode::UNAUTHORIZED {
                return Err(response_status_error(pooled.response, url, err_timeout).await);
            }
            let has_challenge = pooled.response.headers().contains_key(WWW_AUTHENTICATE);
            if preemptive && !has_challenge {
                // Some registries only advertise the challenge to anonymous callers.
                pooled.drain_and_recycle(&self.conn_pool).await;
                auth = None;
                continue;
            }
            if attempt == 2 || auth.as_ref().is_some_and(|a| !a.cached) || !has_challenge {
                return Err(response_status_error(pooled.response, url, err_timeout).await);
            }
            let challenge = select_www_authenticate_challenge(
                pooled
                    .response
                    .headers()
                    .get_all(WWW_AUTHENTICATE)
                    .iter()
                    .filter_map(|v| v.to_str().ok()),
            )?;
            pooled.drain_and_recycle(&self.conn_pool).await;
            auth = Some(match challenge {
                AuthChallenge::Bearer(bearer) => {
                    let (realm, trusted) = self.bearer_realm(&bearer, registry, !crossed_origin)?;
                    let (creds, cred_fp, outcome) = if trusted {
                        (selected.map(|(c, _)| c), fingerprint, selected_outcome)
                    } else {
                        (None, None, PullAuthOutcome::Anonymous)
                    };
                    let key = Arc::new(TokenCacheKey::new(registry, cred_fp, bearer));
                    let (token, cached) =
                        Box::pin(self.fetch_bearer_token(key, &realm, creds, !crossed_origin))
                            .await?;
                    RequestAuth::bearer(token, outcome, cached)
                }
                AuthChallenge::Basic { .. } => {
                    let (header, outcome) =
                        self.basic_challenge_header(registry, repository, !crossed_origin)?;
                    RequestAuth {
                        header,
                        outcome,
                        bearer: None,
                        cached: false,
                    }
                }
            });
        }
        Err(Error::invalid_auth(
            "registry authentication attempts exhausted",
        ))
    }

    fn bearer_credentials(&self, registry: &str, repository: &str) -> SelectedCreds<'_> {
        self.config
            .select_credentials(registry, repository)
            .filter(|(c, _)| c.has_basic_credentials() || c.non_empty_identity_token().is_some())
    }

    /// `Authorization: Basic …` for a Basic challenge, with the outcome
    /// crediting the selected credential.
    fn basic_challenge_header(
        &self,
        registry: &str,
        repository: &str,
        allow_credentials: bool,
    ) -> Result<(String, PullAuthOutcome)> {
        if !allow_credentials {
            return Err(Error::invalid_auth(
                "refusing to send registry Basic credentials to cross-origin redirect target",
            ));
        }
        let (creds, source) = self
            .config
            .select_credentials(registry, repository)
            .ok_or_else(|| {
                Error::invalid_auth(format!(
                    "registry `{registry}` requires Basic auth, but no credentials configured"
                ))
            })?;
        let basic = creds.try_basic_authorization_header().ok_or_else(|| {
            Error::invalid_auth(format!(
                "registry `{registry}` requires Basic auth, but configured credentials only contain an identitytoken"
            ))
        })?;
        Ok((basic, PullAuthOutcome::from_selected(Some((creds, source)))))
    }

    fn bearer_realm(
        &self,
        bearer: &crate::auth::BearerChallenge,
        registry: &str,
        allow_credentials: bool,
    ) -> Result<(ParsedUrl, bool)> {
        let realm_parsed = ParsedUrl::parse(&bearer.realm)?;
        let registry_is_insecure = self.config.is_insecure(registry);
        if !realm_parsed.is_https && !registry_is_insecure {
            return Err(Error::invalid_auth(format!(
                "refusing insecure http:// Bearer token realm `{}` for HTTPS registry `{registry}`",
                bearer.realm
            )));
        }
        let realm_trusted_for_creds = allow_credentials
            && (realm_parsed.is_https || registry_is_insecure)
            && self.is_trusted_auth_realm(registry, &realm_parsed);
        Ok((realm_parsed, realm_trusted_for_creds))
    }

    async fn fetch_bearer_token(
        &self,
        key: Arc<TokenCacheKey>,
        realm: &ParsedUrl,
        creds: Option<&RegistryCredentials>,
        cacheable: bool,
    ) -> Result<(Arc<CachedToken>, bool)> {
        // A redirected challenge cannot read, join or populate registry state.
        if !cacheable {
            return Ok((self.exchange_token(key, realm, None).await?, false));
        }
        if let Some(token) = self.token_cache.lookup(&key) {
            return Ok((token, true));
        }
        self.token_flight
            .do_work(Arc::clone(&key), || async move {
                // Close the race between the first miss and leader election.
                if let Some(token) = self.token_cache.lookup(&key) {
                    return Ok((token, true));
                }
                let token = self.exchange_token(key, realm, creds).await?;
                self.token_cache.store(Arc::clone(&token));
                Ok((token, false))
            })
            .await
    }

    async fn exchange_token(
        &self,
        key: Arc<TokenCacheKey>,
        realm_parsed: &ParsedUrl,
        creds: Option<&RegistryCredentials>,
    ) -> Result<Arc<CachedToken>> {
        let challenge = &key.challenge;
        let req_timeout = safe_timeout_duration(self.config.request_timeout);
        let token_url = challenge.token_url();

        let pooled = if let Some(creds) = creds {
            if let Some(basic_auth) = creds.try_basic_authorization_header() {
                self.send_following_redirects_with_retry(
                    Method::GET,
                    &token_url,
                    Some("application/json"),
                    Some(&basic_auth),
                )
                .await?
                .pooled
            } else if let Some(refresh_tok) = creds.non_empty_identity_token() {
                // OAuth2 `refresh_token` POST exchange (Docker Registry Token Auth v2).
                let form_body = challenge.oauth_refresh_form_body(OAUTH_CLIENT_ID, refresh_tok);
                self.send_single_request_pooled(
                    Method::POST,
                    realm_parsed,
                    Some("application/json"),
                    None,
                    Some(("application/x-www-form-urlencoded", Bytes::from(form_body))),
                )
                .await
                .map_err(SendAttemptErr::into_error)?
            } else {
                self.send_following_redirects_with_retry(
                    Method::GET,
                    &token_url,
                    Some("application/json"),
                    None,
                )
                .await?
                .pooled
            }
        } else {
            self.send_following_redirects_with_retry(
                Method::GET,
                &token_url,
                Some("application/json"),
                None,
            )
            .await?
            .pooled
        };

        let (resp, return_conn) = pooled.into_parts();
        if !resp.status().is_success() {
            return Err(response_status_error(resp, &token_url, req_timeout).await);
        }
        let body = read_bounded_body(
            resp.into_body(),
            1024 * 1024,
            "registry token response",
            req_timeout,
            req_timeout,
        )
        .await?;
        self.recycle_conn(return_conn);
        let parsed: TokenResponse = serde_json::from_slice(&body).map_err(|err| {
            Error::invalid_auth(format!("failed to parse token server JSON: {err}"))
        })?;
        let (token, ttl) = parsed.into_token_and_ttl()?;
        Ok(CachedToken::new(key, token, ttl))
    }
}
