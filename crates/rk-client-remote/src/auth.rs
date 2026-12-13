//! Bearer token credential provider (with live file rotation) and Kubernetes
//! HTTP request header construction (impersonation, audit, trace, user-agent).

use core::fmt;
use core::time::Duration;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::Instant;

use http::HeaderMap;
use http::header::{ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, HeaderName, HeaderValue, USER_AGENT};
use rk_client_api::{ClientError, Identity, RequestContext};
use zeroize::Zeroizing;

use crate::config::{
    ClientAuth, MAX_TOKEN_FILE_BYTES, TokenSource, read_file_bounded_async,
    read_file_bounded_zeroizing,
};
use crate::url::encode_query_component;

/// Pre-built sensitive `Authorization: Bearer <token>` header for a loaded
/// token file. Requests clone it (a `Bytes` refcount bump), so the steady
/// state builds no per-request `"Bearer "` buffer or `HeaderValue` copy.
#[derive(Clone)]
pub(crate) struct CachedToken {
    header: HeaderValue,
    loaded_at: Instant,
}

/// Thread-safe bearer token provider supporting static secrets and TTL-cached
/// periodic reloading from disk (e.g. projected ServiceAccount token files).
///
/// Both variants hold the fully built sensitive `Authorization` header value
/// (built once per token load) rather than the raw token.
pub(crate) enum TokenProvider {
    None,
    Static(HeaderValue),
    File {
        path: PathBuf,
        reload_interval: Duration,
        cache: RwLock<Option<CachedToken>>,
        refresh_lock: tokio::sync::Mutex<()>,
    },
}

impl fmt::Debug for TokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("TokenProvider::None"),
            Self::Static(_) => f.write_str("TokenProvider::Static([REDACTED])"),
            Self::File {
                path,
                reload_interval,
                ..
            } => f
                .debug_struct("TokenProvider::File")
                .field("path", path)
                .field("reload_interval", reload_interval)
                .field("cached", &"[REDACTED]")
                .finish(),
        }
    }
}

impl TokenProvider {
    /// Builds a [`TokenProvider`] from [`ClientAuth`], validating any static or
    /// initial file token immediately (never leaking token contents in errors).
    pub(crate) fn from_auth(auth: &ClientAuth) -> Result<Self, ClientError> {
        let source = match auth {
            ClientAuth::None | ClientAuth::Mtls(_) => return Ok(Self::None),
            ClientAuth::Bearer(src) | ClientAuth::MtlsAndBearer { bearer: src, .. } => src,
        };
        match source {
            TokenSource::Static(raw) => {
                // `sanitize_token` only admits bytes `0x21..=0x7e` and
                // `>= 0x80`, all valid in a `HeaderValue`, so building the
                // header here can never fail where a request could not.
                let clean = sanitize_token(raw)?;
                Ok(Self::Static(build_bearer_header(&clean)?))
            }
            TokenSource::File {
                path,
                reload_interval,
            } => {
                let initial = read_token_file_sync(path)?;
                let cached = CachedToken {
                    header: build_bearer_header(&initial)?,
                    loaded_at: Instant::now(),
                };
                Ok(Self::File {
                    path: path.clone(),
                    reload_interval: *reload_interval,
                    cache: RwLock::new(Some(cached)),
                    refresh_lock: tokio::sync::Mutex::new(()),
                })
            }
        }
    }

    /// Returns a sensitive `Authorization: Bearer <token>` header value,
    /// reloading the token file asynchronously when its cache TTL expires.
    pub(crate) async fn authorization_header(&self) -> Result<Option<HeaderValue>, ClientError> {
        match self {
            Self::None => Ok(None),
            Self::Static(header) => Ok(Some(header.clone())),
            Self::File {
                path,
                reload_interval,
                cache,
                refresh_lock,
            } => {
                if let Some(header) = read_fresh_cached_header(cache, *reload_interval) {
                    return Ok(Some(header));
                }

                // Serialize concurrent disk reloads so stale reads can never
                // overwrite fresher credentials.
                let _refresh_guard = refresh_lock.lock().await;
                if let Some(header) = read_fresh_cached_header(cache, *reload_interval) {
                    return Ok(Some(header));
                }

                // Perform async disk read strictly outside the sync RwLock.
                let reloaded = read_token_file_async(path).await?;
                let header = build_bearer_header(&reloaded)?;
                drop(reloaded);
                {
                    let mut guard = cache
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *guard = Some(CachedToken {
                        header: header.clone(),
                        loaded_at: Instant::now(),
                    });
                }
                Ok(Some(header))
            }
        }
    }
}

fn read_fresh_cached_header(
    cache: &RwLock<Option<CachedToken>>,
    reload_interval: Duration,
) -> Option<HeaderValue> {
    if reload_interval.is_zero() {
        return None;
    }
    let now = Instant::now();
    let guard = cache
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.as_ref().and_then(|entry| {
        let age = now.saturating_duration_since(entry.loaded_at);
        (age < reload_interval).then(|| entry.header.clone())
    })
}

fn sanitize_token(raw: &str) -> Result<Zeroizing<String>, ClientError> {
    let trimmed = raw.trim_matches(|c| matches!(c, '\r' | '\n' | ' ' | '\t'));
    if trimmed.is_empty() {
        return Err(ClientError::invalid_argument(
            "bearer token must not be empty",
        ));
    }
    if trimmed.bytes().any(|b| b < 0x21 || b == 0x7f) {
        return Err(ClientError::invalid_argument(
            "bearer token contains invalid HTTP header bytes",
        ));
    }
    Ok(Zeroizing::new(trimmed.to_owned()))
}

fn read_token_file_sync(path: &Path) -> Result<Zeroizing<String>, ClientError> {
    let bytes = read_file_bounded_zeroizing(path, MAX_TOKEN_FILE_BYTES, "token file", true)?;
    let raw = Zeroizing::new(String::from_utf8(bytes.to_vec()).map_err(|_e| {
        ClientError::invalid_argument(format!("token file {} is not valid UTF-8", path.display()))
    })?);
    sanitize_token(&raw)
}

async fn read_token_file_async(path: &Path) -> Result<Zeroizing<String>, ClientError> {
    let bytes = read_file_bounded_async(path, MAX_TOKEN_FILE_BYTES, "token file").await?;
    let raw = Zeroizing::new(String::from_utf8(bytes.to_vec()).map_err(|_e| {
        ClientError::invalid_argument(format!("token file {} is not valid UTF-8", path.display()))
    })?);
    sanitize_token(&raw)
}

fn build_bearer_header(token: &str) -> Result<HeaderValue, ClientError> {
    let mut buf = Zeroizing::new(Vec::with_capacity("Bearer ".len() + token.len()));
    buf.extend_from_slice(b"Bearer ");
    buf.extend_from_slice(token.as_bytes());
    let mut val = HeaderValue::from_bytes(&buf).map_err(|_e| {
        ClientError::invalid_argument(
            "bearer token could not be encoded as HTTP Authorization header",
        )
    })?;
    val.set_sensitive(true);
    Ok(val)
}

/// Client-wide default `User-Agent` (used when `RequestContext::user_agent`
/// is empty), with its `HeaderValue` built once at client construction.
///
/// `header` is `None` when the default is empty or not a valid header value;
/// such requests take the per-request path, which yields the identical
/// (absent header or `invalid User-Agent header ...`) outcome as before.
pub(crate) struct DefaultUserAgent {
    raw: String,
    header: Option<HeaderValue>,
}

impl DefaultUserAgent {
    pub(crate) fn new(raw: String) -> Self {
        let header = if raw.is_empty() {
            None
        } else {
            HeaderValue::from_str(&raw).ok()
        };
        Self { raw, header }
    }
}

fn insert_user_agent(headers: &mut HeaderMap, ua: &str) -> Result<(), ClientError> {
    if !ua.is_empty() {
        let val = HeaderValue::from_str(ua).map_err(|e| {
            ClientError::invalid_argument(format!("invalid User-Agent header {ua:?}: {e}"))
        })?;
        headers.insert(USER_AGENT, val);
    }
    Ok(())
}

/// Applies Kubernetes standard request headers (`Accept`, `Accept-Encoding`,
/// `User-Agent`, `Audit-ID`, `traceparent`, `Authorization`, and
/// `Impersonate-*`).
pub(crate) fn apply_request_headers(
    headers: &mut HeaderMap,
    accept: &'static str,
    default_user_agent: &DefaultUserAgent,
    default_impersonate: Option<&Identity>,
    ctx: &RequestContext,
    auth_header: Option<HeaderValue>,
) -> Result<(), ClientError> {
    headers.insert(ACCEPT, HeaderValue::from_static(accept));
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("zstd, gzip"));

    if !ctx.user_agent.is_empty() {
        insert_user_agent(headers, &ctx.user_agent)?;
    } else if let Some(cached) = default_user_agent.header.as_ref() {
        // Refcount clone of the header built once at construction.
        headers.insert(USER_AGENT, cached.clone());
    } else {
        insert_user_agent(headers, &default_user_agent.raw)?;
    }

    if let Some(auth) = auth_header {
        headers.insert(AUTHORIZATION, auth);
    }

    if let Some(audit_id) = ctx.audit_id.as_ref().filter(|id| !id.is_empty()) {
        let val = HeaderValue::from_str(audit_id.as_str())
            .map_err(|e| ClientError::invalid_argument(format!("invalid Audit-ID header: {e}")))?;
        headers.insert(HeaderName::from_static("audit-id"), val);
    }

    if let Some(trace) = ctx.trace.as_ref().filter(|t| !t.is_empty()) {
        let flags = if trace.sampled { "01" } else { "00" };
        let tp = format!("00-{}-{}-{flags}", trace.trace_id, trace.span_id);
        let val = HeaderValue::from_str(&tp).map_err(|e| {
            ClientError::invalid_argument(format!("invalid traceparent header: {e}"))
        })?;
        headers.insert(HeaderName::from_static("traceparent"), val);
    }

    if let Some(impersonate) = ctx.requested_impersonation().or(default_impersonate) {
        apply_impersonation_headers(headers, impersonate)?;
    }

    Ok(())
}

/// Writes `Impersonate-User`, `Impersonate-Uid`, `Impersonate-Group`, and
/// `Impersonate-Extra-*` headers per upstream Kubernetes `client-go` conventions.
pub(crate) fn apply_impersonation_headers(
    headers: &mut HeaderMap,
    identity: &Identity,
) -> Result<(), ClientError> {
    if identity.username.is_empty() {
        return Err(ClientError::invalid_argument(
            "impersonation requires a non-empty username",
        ));
    }

    let user_val = HeaderValue::from_str(&identity.username).map_err(|e| {
        ClientError::invalid_argument(format!("invalid Impersonate-User header value: {e}"))
    })?;
    headers.insert(HeaderName::from_static("impersonate-user"), user_val);

    if !identity.uid.is_empty() {
        let uid_val = HeaderValue::from_str(&identity.uid).map_err(|e| {
            ClientError::invalid_argument(format!("invalid Impersonate-Uid header value: {e}"))
        })?;
        headers.insert(HeaderName::from_static("impersonate-uid"), uid_val);
    }

    let group_header = HeaderName::from_static("impersonate-group");
    for group in &identity.groups {
        let val = HeaderValue::from_str(group).map_err(|e| {
            ClientError::invalid_argument(format!("invalid Impersonate-Group header value: {e}"))
        })?;
        headers.append(group_header.clone(), val);
    }

    for (key, values) in &identity.extra {
        if key.is_empty() {
            return Err(ClientError::invalid_argument(
                "Impersonate-Extra key must not be empty",
            ));
        }
        let mut header_name_str = String::with_capacity("impersonate-extra-".len() + key.len() * 2);
        header_name_str.push_str("impersonate-extra-");
        encode_query_component(key, &mut header_name_str);
        // HeaderName::from_bytes requires lowercase ASCII; hex digits from
        // percent-encoding are lowercased cleanly.
        header_name_str.make_ascii_lowercase();
        let name = HeaderName::from_bytes(header_name_str.as_bytes()).map_err(|e| {
            ClientError::invalid_argument(format!(
                "invalid Impersonate-Extra header key {key:?}: {e}"
            ))
        })?;
        for v in values {
            let val = HeaderValue::from_str(v).map_err(|e| {
                ClientError::invalid_argument(format!(
                    "invalid Impersonate-Extra value for key {key:?}: {e}"
                ))
            })?;
            headers.append(name.clone(), val);
        }
    }

    Ok(())
}
