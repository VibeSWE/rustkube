//! OCI Registry authentication: Kubernetes `imagePullSecrets` (`.dockerconfigjson` /
//! `.dockercfg`), `WWW-Authenticate` Bearer/Basic challenge parsing (including
//! multi-scheme headers), path-scoped credential lookup, and bounded
//! `(registry, credential-fingerprint, challenge)`-scoped token caching.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::Deserialize;

use crate::digest::{Digest, Sha256Hasher};
use crate::error::{Error, Result};
use crate::reference::{DOCKER_HUB_REGISTRY, is_docker_hub_alias};

/// Default Bearer token lifetime when the token server omits `expires_in`
/// (Docker Registry Token Authentication Specification v2).
pub const DEFAULT_TOKEN_TTL_SECS: u64 = 60;
/// Upper bound on Bearer token TTL accepted from untrusted token servers (24 hours).
///
/// Prevents remote `expires_in: u64::MAX` payloads from overflowing `Instant`
/// arithmetic and panicking under `panic = "abort"`.
pub const MAX_TOKEN_TTL_SECS: u64 = 24 * 60 * 60;
/// Maximum [`Duration`] permitted for cached Bearer tokens.
pub const MAX_TOKEN_TTL: Duration = Duration::from_secs(MAX_TOKEN_TTL_SECS);
/// Safety margin subtracted from cached token expiry to avoid edge-of-expiry 401s.
const TOKEN_EXPIRY_SAFETY_MARGIN_SECS: u64 = 15;
/// Maximum cached tokens kept in memory (bounds RSS under many scopes).
const MAX_CACHED_TOKENS: usize = 256;

/// Zeroizes a heap `String`'s backing bytes before freeing them (compiler
/// fence + opaque barrier prevent dead-store elimination under `forbid(unsafe_code)`).
fn zeroize_string(s: &mut String) {
    let mut bytes = core::mem::take(s).into_bytes();
    bytes.fill(0);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    core::hint::black_box(&bytes);
}

/// Registry credentials resolved from `.dockerconfigjson` / `.dockercfg` or explicit config.
#[derive(Clone, Eq, PartialEq)]
pub struct RegistryCredentials {
    /// Registry username (may be empty for identity-token-only configs).
    pub username: String,
    /// Registry password or access secret.
    pub password: String,
    /// Optional OAuth identity/refresh token (`identitytoken`).
    pub identity_token: Option<String>,
}

impl Drop for RegistryCredentials {
    fn drop(&mut self) {
        zeroize_string(&mut self.password);
        if let Some(tok) = self.identity_token.as_mut() {
            zeroize_string(tok);
        }
    }
}

impl core::fmt::Debug for RegistryCredentials {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RegistryCredentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field(
                "identity_token",
                &self.identity_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl RegistryCredentials {
    /// Creates username/password credentials.
    #[must_use]
    pub fn basic(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            identity_token: None,
        }
    }

    /// Creates OAuth `identitytoken`-only credentials (used for Bearer OAuth2
    /// `refresh_token` grants, never for HTTP Basic authentication).
    #[must_use]
    pub fn identity_token(token: impl Into<String>) -> Self {
        Self {
            username: String::new(),
            password: String::new(),
            identity_token: Some(token.into()),
        }
    }

    /// Returns `true` if a non-empty username or password is present for HTTP Basic auth.
    #[must_use]
    pub fn has_basic_credentials(&self) -> bool {
        !self.username.is_empty() || !self.password.is_empty()
    }

    /// Returns the non-empty OAuth `identitytoken`, if configured.
    #[must_use]
    pub fn non_empty_identity_token(&self) -> Option<&str> {
        self.identity_token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
    }

    /// Formats the HTTP `Authorization: Basic <base64(user:pass)>` header value
    /// when non-empty username/password credentials are present.
    ///
    /// Returns `None` for `identitytoken`-only entries so the client never sends
    /// empty `Basic Og==` (`":"`) headers.
    #[must_use]
    pub fn try_basic_authorization_header(&self) -> Option<String> {
        if !self.has_basic_credentials() {
            return None;
        }
        Some(self.basic_authorization_header())
    }

    /// Formats the HTTP `Authorization: Basic <base64(user:pass)>` header value.
    #[must_use]
    pub fn basic_authorization_header(&self) -> String {
        let mut raw = String::with_capacity(self.username.len() + 1 + self.password.len());
        raw.push_str(&self.username);
        raw.push(':');
        raw.push_str(&self.password);
        let encoded = BASE64_STANDARD.encode(raw.as_bytes());
        format!("Basic {encoded}")
    }

    /// Computes a domain-separated SHA-256 fingerprint of these credentials so
    /// [`TokenCache`] can isolate cached Bearer tokens per credential identity
    /// without storing plaintext secrets inside cache keys.
    #[must_use]
    pub fn cache_fingerprint(&self) -> Digest {
        let mut hasher = Sha256Hasher::new();
        hasher.update(b"rustkube-oci-cred-v1\0");
        hasher.update(&(self.username.len() as u64).to_le_bytes());
        hasher.update(self.username.as_bytes());
        hasher.update(&(self.password.len() as u64).to_le_bytes());
        hasher.update(self.password.as_bytes());
        match self.non_empty_identity_token() {
            Some(tok) => {
                hasher.update(&[1u8]);
                hasher.update(&(tok.len() as u64).to_le_bytes());
                hasher.update(tok.as_bytes());
            }
            None => {
                hasher.update(&[0u8]);
            }
        }
        hasher.finalize()
    }
}

/// Which credential store supplied the credential a registry request
/// authenticated with.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CredentialSource {
    /// Node-wide credentials ([`crate::RegistryConfig::auth`]).
    Node,
    /// Pod `imagePullSecrets` ([`crate::RegistryConfig::pod_auth`]).
    PodSecret,
}

/// The authentication that **actually** satisfied a registry pull, as
/// observed on the wire by [`crate::RegistryClient`] (never recomputed from
/// the configured Secrets): which single credential — if any — the registry
/// required across **every** request of the pull (manifests, config blob and
/// every layer blob; blobs served from the local cache are re-verified
/// against the registry before a pull is reported anonymous).
///
/// Ordering for aggregation: pod Secret > node credential > anonymous
/// ([`PullAuthOutcome::strongest`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum PullAuthOutcome {
    /// The registry served the content without any credential being sent
    /// (no challenge, or an anonymous Bearer token).
    Anonymous,
    /// A node-wide credential (fingerprint
    /// [`RegistryCredentials::cache_fingerprint`]) authenticated the pull.
    NodeAuth(Digest),
    /// A pod `imagePullSecrets` credential (fingerprint) authenticated the pull.
    PodSecret(Digest),
}

impl PullAuthOutcome {
    /// Builds the outcome for a credential selected from `source`
    /// (`None` = anonymous).
    #[must_use]
    pub fn from_selected(selected: Option<(&RegistryCredentials, CredentialSource)>) -> Self {
        match selected {
            None => Self::Anonymous,
            Some((c, CredentialSource::Node)) => Self::NodeAuth(c.cache_fingerprint()),
            Some((c, CredentialSource::PodSecret)) => Self::PodSecret(c.cache_fingerprint()),
        }
    }

    /// `true` when no credential was sent.
    #[must_use]
    pub const fn is_anonymous(&self) -> bool {
        matches!(self, Self::Anonymous)
    }

    /// Strength of the credential the registry required:
    /// [`Self::PodSecret`] (`2`) > [`Self::NodeAuth`] (`1`) >
    /// [`Self::Anonymous`] (`0`).
    #[must_use]
    pub const fn rank(&self) -> u8 {
        match self {
            Self::Anonymous => 0,
            Self::NodeAuth(_) => 1,
            Self::PodSecret(_) => 2,
        }
    }

    /// Aggregates two request outcomes of one pull (manifests, config and
    /// every layer blob): the image is only as public as its most
    /// restricted request, so the stronger credential wins
    /// ([`Self::rank`]: pod Secret > node credential > anonymous); on a
    /// tie the later outcome wins.
    #[must_use]
    pub const fn strongest(self, later: Self) -> Self {
        if later.rank() >= self.rank() {
            later
        } else {
            self
        }
    }
}

/// Collection of per-registry and path-scoped credentials loaded from Kubernetes
/// `imagePullSecrets` (`.dockerconfigjson`, `~/.docker/config.json`, or legacy `.dockercfg`).
#[derive(Clone, Debug, Default)]
pub struct AuthStore {
    /// Normalized registry or `registry/repo-prefix` key -> credentials.
    entries: BTreeMap<String, RegistryCredentials>,
}

#[derive(Deserialize)]
struct DockerConfigJson {
    #[serde(default)]
    auths: BTreeMap<String, DockerAuthEntry>,
}

#[derive(Deserialize)]
struct DockerAuthEntry {
    #[serde(default)]
    auth: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default, rename = "identitytoken")]
    identity_token: Option<String>,
}

impl AuthStore {
    /// Creates an empty credential store (anonymous pulls only).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts credentials for a registry or repository-scoped key
    /// (normalizing scheme, Docker Hub aliases, and optional repository prefix).
    pub fn insert(&mut self, registry_or_scope: &str, creds: RegistryCredentials) {
        if let Some(norm) = normalize_auth_scope_key(registry_or_scope) {
            self.entries.insert(norm, creds);
        }
    }

    /// Merges all credentials from `other` into `self` (later entries override earlier ones).
    pub fn merge(&mut self, other: Self) {
        self.entries.extend(other.entries);
    }

    /// Parses a `.dockerconfigjson` / `~/.docker/config.json` payload.
    pub fn from_docker_config_json(bytes: &[u8]) -> Result<Self> {
        let parsed: DockerConfigJson = serde_json::from_slice(bytes).map_err(|err| {
            Error::invalid_auth(format!("failed to parse .dockerconfigjson: {err}"))
        })?;
        let mut store = Self::new();
        for (raw_key, entry) in parsed.auths {
            if let Some(creds) = decode_auth_entry(&raw_key, entry)? {
                store.insert(&raw_key, creds);
            }
        }
        Ok(store)
    }

    /// Parses a legacy Kubernetes `.dockercfg` flat JSON map (`{ "<registry>": { ... } }`).
    pub fn from_dockercfg_json(bytes: &[u8]) -> Result<Self> {
        let parsed: BTreeMap<String, DockerAuthEntry> = serde_json::from_slice(bytes)
            .map_err(|err| Error::invalid_auth(format!("failed to parse .dockercfg: {err}")))?;
        let mut store = Self::new();
        for (raw_key, entry) in parsed {
            if let Some(creds) = decode_auth_entry(&raw_key, entry)? {
                store.insert(&raw_key, creds);
            }
        }
        Ok(store)
    }

    /// Auto-detects `.dockerconfigjson` (contains top-level `"auths"` object) vs
    /// legacy `.dockercfg` format and parses it cleanly.
    pub fn from_image_pull_secret_json(bytes: &[u8]) -> Result<Self> {
        let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|err| {
            Error::invalid_auth(format!("failed to parse imagePullSecret JSON: {err}"))
        })?;
        let Some(obj) = value.as_object() else {
            return Err(Error::invalid_auth(
                "imagePullSecret JSON must be a JSON object",
            ));
        };
        if obj.contains_key("auths") {
            Self::from_docker_config_json(bytes)
        } else {
            Self::from_dockercfg_json(bytes)
        }
    }

    /// Looks up host-level (or exact scope-key) credentials for a registry
    /// (with Docker Hub alias normalization).
    #[must_use]
    pub fn get(&self, registry_or_scope: &str) -> Option<&RegistryCredentials> {
        let norm = normalize_auth_scope_key(registry_or_scope)?;
        self.entries.get(&norm)
    }

    /// Looks up credentials for `(registry, repository)` using longest
    /// segment-boundary repository prefix matching before falling back to the
    /// host-level registry entry.
    ///
    /// For example, for `("ghcr.io", "org/team/app")`, checks in order:
    /// 1. `ghcr.io/org/team/app`
    /// 2. `ghcr.io/org/team`
    /// 3. `ghcr.io/org`
    /// 4. `ghcr.io`
    #[must_use]
    pub fn get_for_repository(
        &self,
        registry: &str,
        repository: &str,
    ) -> Option<&RegistryCredentials> {
        self.get_for_repository_scoped(registry, repository)
            .map(|(_, creds)| creds)
    }

    /// Like [`Self::get_for_repository`], but also returns the byte length
    /// of the matched normalized scope key, so lookups across two stores
    /// (node vs. pod credentials) can pick the **most specific** scope.
    #[must_use]
    pub fn get_for_repository_scoped(
        &self,
        registry: &str,
        repository: &str,
    ) -> Option<(usize, &RegistryCredentials)> {
        let norm_reg = normalize_auth_registry_key(registry)?;
        let repo_clean = repository.trim().trim_matches('/');

        if !repo_clean.is_empty() {
            let mut candidate = String::with_capacity(norm_reg.len() + 1 + repo_clean.len());
            candidate.push_str(&norm_reg);
            candidate.push('/');
            candidate.push_str(repo_clean);

            loop {
                if let Some(creds) = self.entries.get(&candidate) {
                    return Some((candidate.len(), creds));
                }
                let Some(last_slash) = candidate.rfind('/') else {
                    break;
                };
                if last_slash <= norm_reg.len() {
                    break;
                }
                candidate.truncate(last_slash);
            }
        }

        self.entries
            .get(&norm_reg)
            .map(|creds| (norm_reg.len(), creds))
    }

    /// Number of stored registry credential entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no credentials are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn decode_auth_entry(raw_key: &str, entry: DockerAuthEntry) -> Result<Option<RegistryCredentials>> {
    let mut username = entry.username.unwrap_or_default();
    let mut password = entry.password.unwrap_or_default();
    let identity_token = entry
        .identity_token
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty());

    if let Some(b64) = entry.auth {
        let trimmed = b64.trim();
        if !trimmed.is_empty() {
            let decoded = BASE64_STANDARD.decode(trimmed).map_err(|err| {
                Error::invalid_auth(format!(
                    "invalid base64 `auth` field for `{raw_key}`: {err}"
                ))
            })?;
            let decoded_str = String::from_utf8(decoded).map_err(|err| {
                Error::invalid_auth(format!(
                    "decoded `auth` field for `{raw_key}` is not UTF-8: {err}"
                ))
            })?;
            let Some((u, p)) = decoded_str.split_once(':') else {
                return Err(Error::invalid_auth(format!(
                    "decoded `auth` field for `{raw_key}` missing `:` separator"
                )));
            };
            if username.is_empty() {
                u.clone_into(&mut username);
            }
            if password.is_empty() {
                p.clone_into(&mut password);
            }
        }
    }

    if username.is_empty() && password.is_empty() && identity_token.is_none() {
        return Ok(None);
    }

    Ok(Some(RegistryCredentials {
        username,
        password,
        identity_token,
    }))
}

/// Normalizes a Docker config auth key such as `https://index.docker.io/v1/` or
/// `https://ghcr.io/org/repo` into a canonical lowercase registry host[:port] key.
#[must_use]
pub fn normalize_auth_registry_key(raw: &str) -> Option<String> {
    let (host, _) = split_normalized_auth_key(raw)?;
    Some(host)
}

/// Normalizes a `.dockerconfigjson` auth key, preserving repository-path scopes
/// (e.g. `https://ghcr.io/org/repo/` -> `ghcr.io/org/repo`) while collapsing
/// legacy Docker Hub endpoint paths (`https://index.docker.io/v1/` -> `registry-1.docker.io`).
#[must_use]
pub fn normalize_auth_scope_key(raw: &str) -> Option<String> {
    let (host, repo_prefix) = split_normalized_auth_key(raw)?;
    match repo_prefix {
        Some(prefix) => Some(format!("{host}/{prefix}")),
        None => Some(host),
    }
}

fn split_normalized_auth_key(raw: &str) -> Option<(String, Option<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let (host_raw, rest_opt) = match without_scheme.split_once('/') {
        Some((h, r)) => (h.trim(), Some(r)),
        None => (without_scheme.trim(), None),
    };
    if host_raw.is_empty() {
        return None;
    }
    let lower_host = host_raw.to_ascii_lowercase();
    let is_hub = is_docker_hub_alias(&lower_host);
    let canonical_host = if is_hub {
        DOCKER_HUB_REGISTRY.to_owned()
    } else {
        lower_host
    };

    let repo_prefix = rest_opt.and_then(|rest| {
        let cleaned = rest.trim().trim_matches('/');
        if cleaned.is_empty() {
            return None;
        }
        // Only exact legacy bare Docker Hub endpoint paths (`index.docker.io/v1/`,
        // `index.docker.io/v1`, `registry-1.docker.io/v2/`, `registry-1.docker.io/v2`
        // with NO repository subpath) normalize to host-wide `registry-1.docker.io`.
        // Repository-scoped keys like `registry-1.docker.io/v1/myrepo` MUST stay
        // scoped to that repository.
        if is_hub && (cleaned == "v1" || cleaned == "v2") {
            return None;
        }
        // Normalize redundant slashes inside path-scoped keys cleanly.
        let segments: Vec<&str> = cleaned.split('/').filter(|s| !s.is_empty()).collect();
        if segments.is_empty() {
            None
        } else {
            Some(segments.join("/"))
        }
    });

    Some((canonical_host, repo_prefix))
}

/// Parsed `WWW-Authenticate` HTTP authentication challenge.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthChallenge {
    /// `Bearer realm="...",service="...",scope="..."`
    Bearer(BearerChallenge),
    /// `Basic realm="..."`
    Basic {
        /// Optional Basic auth realm.
        realm: Option<String>,
    },
}

/// Parameters of an OCI Distribution `WWW-Authenticate: Bearer ...` challenge.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct BearerChallenge {
    /// Token server URL (`realm`).
    pub realm: String,
    /// Optional registry service name (`service`).
    pub service: Option<String>,
    /// Optional repository action scope (`scope`), e.g. `repository:library/busybox:pull`.
    pub scope: Option<String>,
}

impl BearerChallenge {
    /// Builds the token endpoint request URL with percent-encoded `service` and `scope` query params.
    #[must_use]
    pub fn token_url(&self) -> String {
        let mut url = self.realm.clone();
        let mut has_query = url.contains('?');
        if let Some(ref svc) = self.service {
            url.push(if has_query { '&' } else { '?' });
            has_query = true;
            url.push_str("service=");
            percent_encode_query_value(svc, &mut url);
        }
        if let Some(ref scope) = self.scope {
            url.push(if has_query { '&' } else { '?' });
            url.push_str("scope=");
            percent_encode_query_value(scope, &mut url);
        }
        url
    }

    /// Builds an OAuth2 `application/x-www-form-urlencoded` POST body for
    /// Docker Registry Token Auth v2 `refresh_token` (`identitytoken`) exchange.
    #[must_use]
    pub fn oauth_refresh_form_body(&self, client_id: &str, refresh_token: &str) -> String {
        let mut body = String::from("grant_type=refresh_token&client_id=");
        percent_encode_query_value(client_id, &mut body);
        body.push_str("&refresh_token=");
        percent_encode_query_value(refresh_token, &mut body);
        if let Some(ref svc) = self.service {
            body.push_str("&service=");
            percent_encode_query_value(svc, &mut body);
        }
        if let Some(ref scope) = self.scope {
            body.push_str("&scope=");
            percent_encode_query_value(scope, &mut body);
        }
        body
    }
}

/// Parses an HTTP `WWW-Authenticate` header value (possibly containing multiple
/// comma-separated schemes such as `Basic realm="r", Bearer realm="https://..."`)
/// and selects the preferred challenge (`Bearer` preferred over `Basic`).
///
/// Supports case-insensitive scheme and parameter keys, quoted values with `\"`
/// escapes, and unquoted tokens. Never panics on arbitrary input.
pub fn parse_www_authenticate(header: &str) -> Result<AuthChallenge> {
    select_www_authenticate_challenge([header])
}

/// Parses all supported authentication challenges from a single (possibly
/// multi-scheme) `WWW-Authenticate` header value.
pub fn parse_www_authenticate_all(header: &str) -> Result<Vec<AuthChallenge>> {
    let trimmed = header.trim();
    if trimmed.is_empty() {
        return Err(Error::invalid_auth("empty WWW-Authenticate header"));
    }

    let raw_challenges = split_and_parse_challenges(trimmed)?;
    let mut supported = Vec::new();
    let mut unsupported_schemes = Vec::new();

    for (scheme, params) in raw_challenges {
        if scheme.eq_ignore_ascii_case("bearer") {
            let Some(realm) = params.get("realm").filter(|r| !r.is_empty()).cloned() else {
                return Err(Error::invalid_auth(
                    "Bearer WWW-Authenticate challenge missing `realm`",
                ));
            };
            if !realm.starts_with("https://") && !realm.starts_with("http://") {
                return Err(Error::invalid_auth(
                    "Bearer challenge `realm` must use http:// or https://",
                ));
            }
            supported.push(AuthChallenge::Bearer(BearerChallenge {
                realm,
                service: params.get("service").cloned(),
                scope: params.get("scope").cloned(),
            }));
        } else if scheme.eq_ignore_ascii_case("basic") {
            supported.push(AuthChallenge::Basic {
                realm: params.get("realm").cloned(),
            });
        } else {
            unsupported_schemes.push(scheme);
        }
    }

    if supported.is_empty() {
        let first = unsupported_schemes
            .first()
            .map_or("unknown", String::as_str);
        return Err(Error::invalid_auth(format!(
            "unsupported WWW-Authenticate scheme `{first}`"
        )));
    }

    Ok(supported)
}

/// Selects the best supported challenge across one or more `WWW-Authenticate`
/// header values (preferring `Bearer` over `Basic`, even if `Basic` appears first
/// in the same header or in an earlier header line).
pub fn select_www_authenticate_challenge<'a>(
    headers: impl IntoIterator<Item = &'a str>,
) -> Result<AuthChallenge> {
    let mut first_basic: Option<AuthChallenge> = None;
    let mut last_err: Option<Error> = None;

    for raw in headers {
        match parse_www_authenticate_all(raw) {
            Ok(challenges) => {
                for challenge in challenges {
                    match challenge {
                        AuthChallenge::Bearer(_) => return Ok(challenge),
                        AuthChallenge::Basic { .. } => {
                            if first_basic.is_none() {
                                first_basic = Some(challenge);
                            }
                        }
                    }
                }
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    if let Some(basic) = first_basic {
        return Ok(basic);
    }
    Err(last_err
        .unwrap_or_else(|| Error::invalid_auth("missing or unsupported WWW-Authenticate header")))
}

fn split_and_parse_challenges(input: &str) -> Result<Vec<(String, BTreeMap<String, String>)>> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut challenges: Vec<(String, BTreeMap<String, String>)> = Vec::new();

    while i < bytes.len() {
        // Skip leading whitespace and commas between challenges.
        while bytes
            .get(i)
            .is_some_and(|b| b.is_ascii_whitespace() || *b == b',')
        {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        // Parse scheme token.
        let scheme_start = i;
        while bytes
            .get(i)
            .is_some_and(|b| !b.is_ascii_whitespace() && *b != b',' && *b != b'=')
        {
            i += 1;
        }
        let Some(scheme) = input.get(scheme_start..i) else {
            return Err(Error::invalid_auth("malformed WWW-Authenticate scheme"));
        };
        if scheme.is_empty() {
            return Err(Error::invalid_auth("empty WWW-Authenticate scheme"));
        }

        // Skip whitespace after scheme.
        while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }

        let mut params = BTreeMap::new();
        // Parse zero or more `key=value` parameters belonging to this scheme until
        // end-of-input or a comma followed by a new scheme token.
        while i < bytes.len() {
            let mut saw_comma = false;
            while bytes
                .get(i)
                .is_some_and(|b| b.is_ascii_whitespace() || *b == b',')
            {
                if bytes.get(i) == Some(&b',') {
                    saw_comma = true;
                }
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }

            // Look ahead at the next token to see whether it is `key=value` or a new scheme.
            let tok_start = i;
            let mut scan = i;
            while bytes
                .get(scan)
                .is_some_and(|b| !matches!(*b, b'=' | b',' | b' ' | b'\t'))
            {
                scan += 1;
            }
            let Some(tok_raw) = input.get(tok_start..scan) else {
                return Err(Error::invalid_auth("malformed auth parameter key"));
            };
            if tok_raw.is_empty() {
                return Err(Error::invalid_auth("empty auth parameter key"));
            }

            let mut after_tok = scan;
            while bytes.get(after_tok).is_some_and(u8::is_ascii_whitespace) {
                after_tok += 1;
            }

            if bytes.get(after_tok) != Some(&b'=') {
                // If we passed a comma (e.g. `Basic realm="x", Bearer realm="..."` or
                // `Basic, Bearer realm="..."`), `tok_raw` begins the next challenge scheme!
                if saw_comma {
                    break;
                }
                return Err(Error::invalid_auth(format!(
                    "expected `=` after auth parameter `{tok_raw}`"
                )));
            }

            // Consume `key=` and parse its value.
            let key = tok_raw.to_ascii_lowercase();
            i = after_tok + 1;
            while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
                i += 1;
            }
            let value = parse_auth_param_value(input, &mut i)?;
            params.insert(key, value);
        }

        challenges.push((scheme.to_owned(), params));
    }

    Ok(challenges)
}

fn parse_auth_param_value(input: &str, i: &mut usize) -> Result<String> {
    let bytes = input.as_bytes();
    if bytes.get(*i) == Some(&b'"') {
        *i += 1;
        let mut val = String::new();
        let mut closed = false;
        while *i < bytes.len() {
            let Some(&ch) = bytes.get(*i) else {
                break;
            };
            if ch == b'\\' {
                *i += 1;
                let Some(&escaped) = bytes.get(*i) else {
                    return Err(Error::invalid_auth("unterminated escape in auth parameter"));
                };
                val.push(char::from(escaped));
                *i += 1;
            } else if ch == b'"' {
                *i += 1;
                closed = true;
                break;
            } else {
                let Some(rest) = input.get(*i..) else {
                    break;
                };
                let Some(c) = rest.chars().next() else {
                    break;
                };
                val.push(c);
                *i += c.len_utf8();
            }
        }
        if !closed {
            return Err(Error::invalid_auth(
                "unterminated quoted string in WWW-Authenticate header",
            ));
        }
        Ok(val)
    } else {
        let val_start = *i;
        while bytes
            .get(*i)
            .is_some_and(|b| !matches!(*b, b',' | b' ' | b'\t'))
        {
            *i += 1;
        }
        Ok(input.get(val_start..*i).unwrap_or("").to_owned())
    }
}

/// JSON payload returned by a Docker/OCI Bearer token server.
#[derive(Clone, Deserialize)]
pub struct TokenResponse {
    /// Preferred token field (`token`).
    #[serde(default)]
    pub token: Option<String>,
    /// Legacy OAuth2 alias (`access_token`).
    #[serde(default)]
    pub access_token: Option<String>,
    /// Lifetime in seconds (defaults to [`DEFAULT_TOKEN_TTL_SECS`] if absent or 0,
    /// clamped to [`MAX_TOKEN_TTL_SECS`]).
    #[serde(default)]
    pub expires_in: Option<u64>,
}

impl core::fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TokenResponse")
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

impl Drop for TokenResponse {
    fn drop(&mut self) {
        if let Some(t) = self.token.as_mut() {
            zeroize_string(t);
        }
        if let Some(t) = self.access_token.as_mut() {
            zeroize_string(t);
        }
    }
}

impl TokenResponse {
    /// Extracts the bearer token string and effective TTL duration (clamped to
    /// [`MAX_TOKEN_TTL`]).
    pub fn into_token_and_ttl(mut self) -> Result<(String, Duration)> {
        let token = self
            .token
            .take()
            .filter(|t| !t.is_empty())
            .or_else(|| self.access_token.take().filter(|t| !t.is_empty()))
            .ok_or_else(|| {
                Error::invalid_auth("token server JSON missing non-empty `token` or `access_token`")
            })?;
        let ttl_secs = self
            .expires_in
            .filter(|&s| s > 0)
            .unwrap_or(DEFAULT_TOKEN_TTL_SECS)
            .min(MAX_TOKEN_TTL_SECS);
        Ok((token, Duration::from_secs(ttl_secs)))
    }
}

#[derive(Clone, Eq, PartialEq, Hash)]
pub(crate) struct TokenCacheKey {
    registry: String,
    cred_fingerprint: Option<Digest>,
    pub(crate) challenge: BearerChallenge,
}

impl TokenCacheKey {
    pub(crate) fn new(
        registry: &str,
        cred_fingerprint: Option<Digest>,
        challenge: BearerChallenge,
    ) -> Self {
        let norm_reg = normalize_auth_registry_key(registry)
            .unwrap_or_else(|| registry.trim().to_ascii_lowercase());
        Self {
            registry: norm_reg,
            cred_fingerprint,
            challenge,
        }
    }
}

pub(crate) struct CachedToken {
    key: Arc<TokenCacheKey>,
    pub(crate) token: String,
    expires_at: Instant,
}

impl CachedToken {
    pub(crate) fn new(key: Arc<TokenCacheKey>, token: String, ttl: Duration) -> Arc<Self> {
        let now = Instant::now();
        let clamped = ttl.min(MAX_TOKEN_TTL);
        let margin = Duration::from_secs(TOKEN_EXPIRY_SAFETY_MARGIN_SECS);
        let effective = if clamped > margin.saturating_mul(2) {
            clamped.saturating_sub(margin)
        } else {
            clamped / 2
        };
        Arc::new(Self {
            key,
            token,
            expires_at: now.checked_add(effective).unwrap_or(now),
        })
    }
}

impl Drop for CachedToken {
    fn drop(&mut self) {
        zeroize_string(&mut self.token);
    }
}

/// Only successful challenges may seed a repository's first request. The
/// index points into the TTL cache and never retains another copy of a token.
#[derive(Eq, Hash, PartialEq)]
struct RepositoryKey {
    registry: String,
    repository: String,
    cred_fingerprint: Option<Digest>,
}

struct TokenEntries {
    tokens: HashMap<Arc<TokenCacheKey>, Arc<CachedToken>>,
    repositories: HashMap<Arc<RepositoryKey>, Arc<TokenCacheKey>>,
}

impl TokenEntries {
    fn remove(&mut self, key: &TokenCacheKey) {
        if self.tokens.remove(key).is_some() {
            self.repositories.retain(|_, value| value.as_ref() != key);
        }
    }
}

/// Thread-safe, bounded `(registry, cred_fingerprint, BearerChallenge)`-scoped
/// Bearer token cache.
///
/// Keying by the normalized registry host, the SHA-256 fingerprint of the
/// selected repository credential (`None` for anonymous), and the challenge
/// prevents both distinct registries AND distinct repositories with different
/// credentials returning an identical challenge from ever sharing cached tokens.
pub struct TokenCache {
    entries: Mutex<TokenEntries>,
}

impl Default for TokenCache {
    fn default() -> Self {
        Self {
            entries: Mutex::new(TokenEntries {
                tokens: HashMap::with_capacity(MAX_CACHED_TOKENS),
                repositories: HashMap::with_capacity(MAX_CACHED_TOKENS),
            }),
        }
    }
}

impl core::fmt::Debug for TokenCache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TokenCache").finish_non_exhaustive()
    }
}

impl TokenCache {
    /// Creates an empty token cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a non-expired cached token for `(registry, cred_fingerprint, challenge)`,
    /// if present.
    #[must_use]
    pub fn get(
        &self,
        registry: &str,
        cred_fingerprint: Option<Digest>,
        challenge: &BearerChallenge,
    ) -> Option<String> {
        let key = TokenCacheKey::new(registry, cred_fingerprint, challenge.clone());
        self.lookup(&key).map(|entry| entry.token.clone())
    }

    pub(crate) fn lookup(&self, key: &TokenCacheKey) -> Option<Arc<CachedToken>> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let token = entries.tokens.get(key)?;
        if token.expires_at > Instant::now() {
            return Some(Arc::clone(token));
        }
        entries.remove(key);
        None
    }

    pub(crate) fn preemptive(
        &self,
        registry: &str,
        repository: &str,
        cred_fingerprint: Option<Digest>,
    ) -> Option<Arc<CachedToken>> {
        let scope = RepositoryKey {
            registry: registry.to_owned(),
            repository: repository.to_owned(),
            cred_fingerprint,
        };
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let key = entries.repositories.get(&scope)?;
        let token = entries.tokens.get(key)?;
        (token.expires_at > Instant::now()).then(|| Arc::clone(token))
    }

    pub(crate) fn remember(&self, repository: &str, token: &Arc<CachedToken>) {
        let scope = Arc::new(RepositoryKey {
            registry: token.key.registry.clone(),
            repository: repository.to_owned(),
            cred_fingerprint: token.key.cred_fingerprint,
        });
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if !entries
            .tokens
            .get(&token.key)
            .is_some_and(|current| Arc::ptr_eq(current, token))
        {
            return;
        }
        if entries.repositories.len() >= MAX_CACHED_TOKENS
            && !entries.repositories.contains_key(&scope)
        {
            if let Some(victim) = entries.repositories.keys().next().cloned() {
                entries.repositories.remove(&victim);
            }
        }
        entries.repositories.insert(scope, Arc::clone(&token.key));
    }

    /// A late 401 must never evict a concurrent worker's refreshed token.
    pub(crate) fn reject(&self, token: &Arc<CachedToken>) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries
            .tokens
            .get(&token.key)
            .is_some_and(|current| Arc::ptr_eq(current, token))
        {
            entries.remove(&token.key);
        }
    }

    /// Inserts a token for `(registry, cred_fingerprint, challenge)` with
    /// lifetime `ttl`, clamping `ttl` to [`MAX_TOKEN_TTL`], applying a safety
    /// margin, and using checked `Instant` arithmetic so malicious `u64::MAX` /
    /// `Duration::MAX` lifetimes can never panic.
    pub fn insert(
        &self,
        registry: &str,
        cred_fingerprint: Option<Digest>,
        challenge: BearerChallenge,
        token: String,
        ttl: Duration,
    ) {
        let key = Arc::new(TokenCacheKey::new(registry, cred_fingerprint, challenge));
        self.store(CachedToken::new(key, token, ttl));
    }

    pub(crate) fn store(&self, token: Arc<CachedToken>) {
        if token.expires_at <= Instant::now() {
            return;
        }
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        // Do not let a new token inherit an older token's successful hints.
        entries.remove(&token.key);
        if entries.tokens.len() >= MAX_CACHED_TOKENS {
            if let Some(oldest) = entries
                .tokens
                .values()
                .min_by_key(|v| v.expires_at)
                .map(|v| Arc::clone(&v.key))
            {
                entries.remove(&oldest);
            }
        }
        entries.tokens.insert(Arc::clone(&token.key), token);
    }

    /// Removes a cached token for `(registry, cred_fingerprint, challenge)`
    /// (e.g., if the registry rejected it with 401 before expiry).
    pub fn invalidate(
        &self,
        registry: &str,
        cred_fingerprint: Option<Digest>,
        challenge: &BearerChallenge,
    ) {
        let key = TokenCacheKey::new(registry, cred_fingerprint, challenge.clone());
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key);
    }
}

fn percent_encode_query_value(value: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in value.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(
                HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'),
            ));
            out.push(char::from(
                HEX.get(usize::from(b & 0x0f)).copied().unwrap_or(b'0'),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repository_hints_obey_expiry_and_ignore_late_rejections() {
        let cache = TokenCache::new();
        let registry = "registry.example";
        let fp = Some(Digest::sha256(b"credential"));
        let key = Arc::new(TokenCacheKey::new(
            registry,
            fp,
            BearerChallenge {
                realm: "https://registry.example/token".to_owned(),
                service: None,
                scope: None,
            },
        ));
        let old = CachedToken::new(Arc::clone(&key), "old".to_owned(), MAX_TOKEN_TTL);
        cache.store(Arc::clone(&old));
        assert!(cache.preemptive(registry, "app", fp).is_none());
        cache.remember("app", &old);
        assert!(cache.preemptive(registry, "other", fp).is_none());
        assert!(cache.preemptive("other.example", "app", fp).is_none());
        assert!(cache.preemptive(registry, "app", None).is_none());
        let new = CachedToken::new(Arc::clone(&key), "new".to_owned(), MAX_TOKEN_TTL);
        cache.store(Arc::clone(&new));
        cache.remember("app", &new);
        cache.reject(&old);
        assert!(Arc::ptr_eq(
            &cache.preemptive(registry, "app", fp).unwrap(),
            &new
        ));
        let expired = CachedToken::new(Arc::clone(&key), "expired".to_owned(), Duration::ZERO);
        cache
            .entries
            .lock()
            .unwrap()
            .tokens
            .insert(Arc::clone(&key), expired);
        assert!(cache.preemptive(registry, "app", fp).is_none());
        assert!(cache.lookup(&key).is_none());
    }

    #[test]
    fn token_response_debug_redacts_tokens() {
        let resp = TokenResponse {
            token: Some("tok-secret-123".to_owned()),
            access_token: Some("access-secret-456".to_owned()),
            expires_in: Some(300),
        };
        let dbg = format!("{resp:?}");
        assert!(!dbg.contains("tok-secret-123"), "{dbg}");
        assert!(!dbg.contains("access-secret-456"), "{dbg}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
    }
}
