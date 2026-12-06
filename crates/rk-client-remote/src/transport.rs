//! HTTP/2 mTLS + bearer-token [`RemoteClient`] implementing
//! [`rk_client_api::RkClient`].

use core::fmt;
use core::time::Duration;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use bytes::Bytes;
use http::header::{CONTENT_TYPE, HeaderValue};
use http::{HeaderMap, Method, Request, StatusCode, Uri};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::client::legacy::Client as HyperLegacyClient;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteCollectionOptions,
    DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody, GetOptions, Identity,
    ListOptions, ListResult, MappedWatchStream, NamespaceScope, ObjectRef, PatchBody, PatchOptions,
    RawObject, RequestContext, ResourceObject, RkClient, Subresource, UpdateOptions, WatchOptions,
    watch_typed_mapped,
};

use rustls::pki_types::ServerName;

use crate::auth::{TokenProvider, apply_request_headers};
use crate::codec::{
    decode_delete_collection_response, decode_delete_response, decode_error_response,
    decode_list_response, encode_delete_options_body, make_raw_object, read_body_bounded,
    resolve_success_format,
};
use crate::config::{
    CaTrust, ClientAuth, ClientCertSource, ClientCertValidator, RemoteClientConfig, TimeoutConfig,
    WirePreference, is_loopback_host, sanitize_url_for_display,
};
use crate::tls::{
    CertFingerprint, HttpsConnector, LoadedClientCert, build_tls_client_config,
    build_tls_client_config_async, load_client_cert_sync, parse_client_cert_pair,
    read_client_cert_files_async, read_client_cert_files_sync,
};
use crate::url::{
    build_create_uri, build_delete_collection_uri, build_delete_uri, build_get_uri, build_list_uri,
    build_patch_uri, build_raw_path_uri, build_update_uri, build_watch_uri,
};
use crate::watch::RemoteWatch;

type HyperClient = HyperLegacyClient<HttpsConnector, Full<Bytes>>;

struct CertFileWatch {
    cert_path: PathBuf,
    key_path: PathBuf,
    reload_interval: Duration,
    private: bool,
}

struct ActivePool {
    client: HyperClient,
    fingerprint: Option<CertFingerprint>,
    generation: u64,
    checked_at: Instant,
}

struct RemoteClientInner {
    base_url: String,
    ca_trust: CaTrust,
    tls_server_name: Option<ServerName<'static>>,
    allow_plaintext: bool,
    cert_files: Option<CertFileWatch>,
    cert_validator: Option<ClientCertValidator>,
    wire_format: WirePreference,
    default_impersonate: Option<Identity>,
    default_user_agent: String,
    timeouts: TimeoutConfig,
    max_response_bytes: usize,
    max_watch_frame_bytes: usize,
    tokens: TokenProvider,
    pool: RwLock<ActivePool>,
    pool_refresh_lock: tokio::sync::Mutex<()>,
}

/// Remote HTTP/2 mTLS + bearer-token Kubernetes client speaking `k8s\0`
/// Protobuf and JSON over `rk-wire`.
///
/// Cheaply clonable (`Arc`-backed) and directly compatible with
/// [`rk_client_api::TransportClient`] and `rk-informer`.
#[derive(Clone)]
pub struct RemoteClient {
    inner: Arc<RemoteClientInner>,
}

impl fmt::Debug for RemoteClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteClient")
            .field("base_url", &sanitize_url_for_display(&self.inner.base_url))
            .field("ca_trust", &self.inner.ca_trust)
            .field("tls_server_name", &self.inner.tls_server_name)
            .field("wire_format", &self.inner.wire_format)
            .field("tokens", &self.inner.tokens)
            .field("has_mtls_file_watch", &self.inner.cert_files.is_some())
            .field("timeouts", &self.inner.timeouts)
            .finish()
    }
}

impl RemoteClient {
    /// Builds a [`RemoteClient`] from a validated [`RemoteClientConfig`].
    pub fn from_config(config: RemoteClientConfig) -> Result<Self, ClientError> {
        let base_url = crate::config::normalize_server_url(&config.server_url)?;
        let parsed_uri: Uri = base_url.parse().map_err(|e| {
            let safe = sanitize_url_for_display(&base_url);
            ClientError::invalid_argument(format!("invalid Kubernetes server URL {safe:?}: {e}"))
        })?;
        let is_http = parsed_uri.scheme_str() == Some("http");
        let host = parsed_uri.host().unwrap_or("");

        // Enforce TLS transport security invariants:
        // 1. Mutual TLS (`ClientAuth::Mtls` / `MtlsAndBearer`) is ALWAYS
        //    rejected over plaintext `http://`.
        // 2. Bearer tokens over `http://` are rejected unless targeting a
        //    strict loopback host (`localhost`, `127.0.0.1`, `[::1]`) or an
        //    explicit test/dev opt-in is enabled.
        if is_http {
            match &config.auth {
                ClientAuth::Mtls(_) | ClientAuth::MtlsAndBearer { .. } => {
                    return Err(ClientError::invalid_argument(
                        "mTLS client certificate authentication requires an https:// server URL",
                    ));
                }
                ClientAuth::Bearer(_) => {
                    if !is_loopback_host(host) && !config.allow_insecure_http_bearer {
                        return Err(ClientError::invalid_argument(
                            "bearer token authentication over cleartext http:// is forbidden for non-loopback hosts",
                        ));
                    }
                }
                ClientAuth::None => {}
            }
        }

        let tls_server_name = match config.tls_server_name.as_deref() {
            Some(name) if !name.is_empty() => {
                let sn = ServerName::try_from(name.to_owned()).map_err(|e| {
                    ClientError::invalid_argument(format!("invalid tls-server-name {name:?}: {e}"))
                })?;
                Some(sn)
            }
            _ => None,
        };

        let tokens = TokenProvider::from_auth(&config.auth)?;
        if let Some(imp) = config.default_impersonate.as_ref() {
            if imp.username.is_empty() {
                return Err(ClientError::invalid_argument(
                    "default impersonation requires a non-empty username",
                ));
            }
        }

        let cert_source = match &config.auth {
            ClientAuth::Mtls(src) | ClientAuth::MtlsAndBearer { mtls: src, .. } => Some(src),
            ClientAuth::None | ClientAuth::Bearer(_) => None,
        };
        let allow_plaintext = is_http && cert_source.is_none();

        let cert_files = match cert_source {
            Some(ClientCertSource::Files {
                cert_path,
                key_path,
                reload_interval,
                private,
            }) => Some(CertFileWatch {
                cert_path: cert_path.clone(),
                key_path: key_path.clone(),
                reload_interval: *reload_interval,
                private: *private,
            }),
            _ => None,
        };

        let loaded_cert = match cert_source {
            Some(src) => Some(load_validated_client_cert(
                src,
                config.client_cert_validator.as_ref(),
            )?),
            None => None,
        };
        let fingerprint = loaded_cert.as_ref().and_then(|c| c.fingerprint.clone());
        let tls_cfg = build_tls_client_config(&config.ca_trust, loaded_cert)?;
        let client = build_hyper_client(
            tls_cfg,
            config.timeouts,
            tls_server_name.clone(),
            allow_plaintext,
        );

        Ok(Self {
            inner: Arc::new(RemoteClientInner {
                base_url,
                ca_trust: config.ca_trust,
                tls_server_name,
                allow_plaintext,
                cert_files,
                cert_validator: config.client_cert_validator,
                wire_format: config.wire_format,
                default_impersonate: config.default_impersonate,
                default_user_agent: config.default_user_agent,
                timeouts: config.timeouts,
                max_response_bytes: config.max_response_bytes,
                max_watch_frame_bytes: config.max_watch_frame_bytes,
                tokens,
                pool: RwLock::new(ActivePool {
                    client,
                    fingerprint,
                    generation: 0,
                    checked_at: Instant::now(),
                }),
                pool_refresh_lock: tokio::sync::Mutex::new(()),
            }),
        })
    }

    /// Constructs a [`RemoteClient`] directly from a kubeconfig YAML string.
    pub fn from_kubeconfig_yaml(yaml: &str) -> Result<Self, ClientError> {
        Self::from_config(RemoteClientConfig::from_kubeconfig_yaml(yaml)?)
    }

    /// Constructs a [`RemoteClient`] directly from a kubeconfig file on disk.
    pub fn from_kubeconfig_file(path: impl AsRef<Path>) -> Result<Self, ClientError> {
        Self::from_config(RemoteClientConfig::from_kubeconfig_file(path)?)
    }

    /// Constructs a [`RemoteClient`] from in-cluster ServiceAccount credentials.
    pub fn in_cluster() -> Result<Self, ClientError> {
        Self::from_config(RemoteClientConfig::in_cluster()?)
    }

    /// Returns the normalized base server URL.
    #[inline]
    #[must_use]
    pub fn server_url(&self) -> &str {
        &self.inner.base_url
    }

    /// Returns the configured wire format preference.
    #[inline]
    #[must_use]
    pub fn wire_preference(&self) -> WirePreference {
        self.inner.wire_format
    }

    /// Issues a strict HTTP `GET` request against a validated server path such
    /// as `/api`, `/api/v1`, `/apis`, or `/apis/<group>/<version>`.
    pub async fn get_path(
        &self,
        ctx: &RequestContext,
        api_path: &str,
    ) -> Result<(ContentFormat, Bytes), ClientError> {
        let uri = build_raw_path_uri(&self.inner.base_url, api_path)?;
        self.send_unary(Method::GET, uri, None, Bytes::new(), ctx)
            .await
    }

    /// Lists a collection requesting `PartialObjectMetadataList` (metadata
    /// only, falling back to full JSON when the server does not negotiate
    /// metadata-only encoding).
    pub async fn list_metadata(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        const METADATA_ACCEPT: &str = "application/json;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io,application/json;q=0.5";
        let uri = build_list_uri(&self.inner.base_url, collection, opts)?;
        let (fmt, bytes) = self
            .send_unary_with_accept(
                Method::GET,
                uri,
                None,
                Some(METADATA_ACCEPT),
                Bytes::new(),
                ctx,
            )
            .await?;
        decode_list_response(fmt, &bytes)
    }

    /// Returns the active pooled `hyper` client, transparently rebuilding the
    /// TLS connector and connection pool when watched mTLS client certificate
    /// or private key files rotate on disk.
    async fn active_http_client(&self) -> Result<HyperClient, ClientError> {
        let Some(watch) = self.inner.cert_files.as_ref() else {
            let guard = self
                .inner
                .pool
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            return Ok(guard.client.clone());
        };

        if let Some(client) = self.read_fresh_pool_client(watch.reload_interval) {
            return Ok(client);
        }

        // Serialize concurrent refresh attempts so stale file reads can never
        // overwrite a newer TLS pool.
        let _refresh_guard = self.inner.pool_refresh_lock.lock().await;
        if let Some(client) = self.read_fresh_pool_client(watch.reload_interval) {
            return Ok(client);
        }

        let (observed_gen, existing_fp) = {
            let guard = self
                .inner
                .pool
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (guard.generation, guard.fingerprint.clone())
        };

        // Perform async file reads strictly outside the sync RwLock.
        let (cert_raw, key_raw) =
            read_client_cert_files_async(&watch.cert_path, &watch.key_path, watch.private).await?;
        let candidate_fp = CertFingerprint::new(cert_raw.clone(), key_raw.clone());
        if existing_fp.as_ref() == Some(&candidate_fp) {
            let mut guard = self
                .inner
                .pool
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.generation == observed_gen {
                guard.checked_at = Instant::now();
            }
            return Ok(guard.client.clone());
        }

        // Credentials changed on disk: validate the EXACT bytes that will be
        // presented (a rotated pair failing the caller's identity check is
        // never installed: fail closed, keep re-checking on later requests),
        // then parse and rebuild TLS config & a fresh HTTP/2 pool.
        if let Some(validate) = self.inner.cert_validator.as_ref() {
            validate(cert_raw.as_slice()).map_err(|e| rotated_cert_rejected(&e))?;
        }
        let loaded = parse_client_cert_pair(cert_raw, key_raw)?;
        let new_fp = loaded.fingerprint.clone();
        let tls_cfg = build_tls_client_config_async(&self.inner.ca_trust, Some(loaded)).await?;
        let new_client = build_hyper_client(
            tls_cfg,
            self.inner.timeouts,
            self.inner.tls_server_name.clone(),
            self.inner.allow_plaintext,
        );

        let mut guard = self
            .inner
            .pool
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.generation != observed_gen || guard.fingerprint == new_fp {
            return Ok(guard.client.clone());
        }
        guard.client = new_client.clone();
        guard.fingerprint = new_fp;
        guard.generation = guard.generation.wrapping_add(1);
        guard.checked_at = Instant::now();
        Ok(new_client)
    }

    fn read_fresh_pool_client(&self, reload_interval: Duration) -> Option<HyperClient> {
        if reload_interval.is_zero() {
            return None;
        }
        let now = Instant::now();
        let guard = self
            .inner
            .pool
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let age = now.saturating_duration_since(guard.checked_at);
        (age < reload_interval).then(|| guard.client.clone())
    }

    #[allow(clippy::too_many_arguments)]
    fn build_request(
        &self,
        method: Method,
        uri: Uri,
        content_type: Option<&'static str>,
        accept_override: Option<&'static str>,
        body: Bytes,
        ctx: &RequestContext,
        auth_header: Option<HeaderValue>,
    ) -> Result<Request<Full<Bytes>>, ClientError> {
        let mut builder = Request::builder().method(method).uri(uri);
        let headers = builder
            .headers_mut()
            .ok_or_else(|| ClientError::invalid_argument("failed to construct HTTP headers"))?;
        let accept = accept_override.unwrap_or_else(|| self.inner.wire_format.accept_header());
        apply_request_headers(
            headers,
            accept,
            &self.inner.default_user_agent,
            self.inner.default_impersonate.as_ref(),
            ctx,
            auth_header,
        )?;
        if let Some(ct) = content_type {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static(ct));
        }
        builder.body(Full::new(body)).map_err(|e| {
            ClientError::invalid_argument(format!("failed to build HTTP request: {e}"))
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_raw(
        &self,
        method: Method,
        uri: Uri,
        content_type: Option<&'static str>,
        accept_override: Option<&'static str>,
        body: Bytes,
        ctx: &RequestContext,
        deadline: Instant,
        total_timeout: Duration,
    ) -> Result<(StatusCode, HeaderMap, Incoming), ClientError> {
        let rem_tok = remaining_budget(deadline, total_timeout, "token load")?;
        let auth_header = tokio::time::timeout(rem_tok, self.inner.tokens.authorization_header())
            .await
            .map_err(|_elapsed| {
                ClientError::timeout(format!(
                    "request timed out loading bearer token after {total_timeout:?}"
                ))
            })??;
        let req = self.build_request(
            method,
            uri,
            content_type,
            accept_override,
            body,
            ctx,
            auth_header,
        )?;

        let rem_tls = remaining_budget(deadline, total_timeout, "TLS credential load")?;
        let client = tokio::time::timeout(rem_tls, self.active_http_client())
            .await
            .map_err(|_elapsed| {
                ClientError::timeout(format!(
                    "request timed out loading TLS credentials after {total_timeout:?}"
                ))
            })??;

        let rem_req = remaining_budget(deadline, total_timeout, "request")?;
        let resp = tokio::time::timeout(rem_req, client.request(req))
            .await
            .map_err(|_elapsed| {
                ClientError::timeout(format!("request timed out after {total_timeout:?}"))
            })?
            .map_err(|e| ClientError::transport(format!("HTTP request failed: {e}")))?;

        let (parts, incoming) = resp.into_parts();
        Ok((parts.status, parts.headers, incoming))
    }

    async fn send_unary(
        &self,
        method: Method,
        uri: Uri,
        content_type: Option<&'static str>,
        body: Bytes,
        ctx: &RequestContext,
    ) -> Result<(ContentFormat, Bytes), ClientError> {
        self.send_unary_with_accept(method, uri, content_type, None, body, ctx)
            .await
    }

    async fn send_unary_with_accept(
        &self,
        method: Method,
        uri: Uri,
        content_type: Option<&'static str>,
        accept_override: Option<&'static str>,
        body: Bytes,
        ctx: &RequestContext,
    ) -> Result<(ContentFormat, Bytes), ClientError> {
        let total_timeout = ctx.timeout.unwrap_or(self.inner.timeouts.request_timeout);
        let deadline = Instant::now() + total_timeout;
        let (status, headers, incoming) = self
            .send_raw(
                method,
                uri,
                content_type,
                accept_override,
                body,
                ctx,
                deadline,
                total_timeout,
            )
            .await?;

        let remaining = remaining_budget(deadline, total_timeout, "response body")?;
        let resp_bytes = tokio::time::timeout(
            remaining,
            read_body_bounded(incoming, self.inner.max_response_bytes),
        )
        .await
        .map_err(|_elapsed| {
            ClientError::timeout(format!(
                "timed out reading response body after {total_timeout:?}"
            ))
        })??;

        if !status.is_success() {
            return Err(decode_error_response(status, &headers, &resp_bytes));
        }

        let fmt = resolve_success_format(&headers, &resp_bytes)?;
        Ok((fmt, resp_bytes))
    }
}

/// Loads the initial client credential of `src`, running `validator` (if
/// any) on the EXACT certificate bytes that are then parsed and presented
/// (a file source is read once: no check-then-reopen race).
fn load_validated_client_cert(
    src: &ClientCertSource,
    validator: Option<&ClientCertValidator>,
) -> Result<LoadedClientCert, ClientError> {
    let Some(validate) = validator else {
        return load_client_cert_sync(src);
    };
    let rejected = |e: String| {
        ClientError::invalid_argument(format!("client certificate rejected by validator: {e}"))
    };
    match src {
        ClientCertSource::Files {
            cert_path,
            key_path,
            private,
            ..
        } => {
            let (cert_raw, key_raw) = read_client_cert_files_sync(cert_path, key_path, *private)?;
            validate(cert_raw.as_slice()).map_err(rejected)?;
            parse_client_cert_pair(cert_raw, key_raw)
        }
        ClientCertSource::InlinePem { cert_pem, .. } => {
            validate(cert_pem.as_slice()).map_err(rejected)?;
            load_client_cert_sync(src)
        }
        ClientCertSource::InlineDer { cert_chain_der, .. } => {
            let leaf = cert_chain_der.first().ok_or_else(|| {
                ClientError::invalid_argument("mTLS client DER certificate chain must not be empty")
            })?;
            validate(leaf.as_slice()).map_err(rejected)?;
            load_client_cert_sync(src)
        }
    }
}

#[cold]
#[inline(never)]
fn rotated_cert_rejected(e: &str) -> ClientError {
    ClientError::invalid_argument(format!(
        "refusing rotated client certificate: rejected by validator: {e}"
    ))
}

fn remaining_budget(
    deadline: Instant,
    total_timeout: Duration,
    phase: &str,
) -> Result<Duration, ClientError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(ClientError::timeout(format!(
            "request timed out during {phase} after {total_timeout:?}"
        )));
    }
    Ok(deadline.saturating_duration_since(now))
}

fn build_hyper_client(
    tls_cfg: Arc<rustls::ClientConfig>,
    timeouts: TimeoutConfig,
    tls_server_name: Option<ServerName<'static>>,
    allow_plaintext: bool,
) -> HyperClient {
    let connector = HttpsConnector::new(
        tls_cfg,
        timeouts.connect_timeout,
        tls_server_name,
        allow_plaintext,
    );
    let mut builder = HyperLegacyClient::builder(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(timeouts.pool_idle_timeout)
        .http2_adaptive_window(true)
        .http2_keep_alive_timeout(timeouts.http2_keep_alive_timeout)
        .http2_keep_alive_while_idle(true);
    if let Some(interval) = timeouts.http2_keep_alive_interval {
        builder.http2_keep_alive_interval(interval);
    }
    builder.build(connector)
}

impl RkClient for RemoteClient {
    type Watch = RemoteWatch;
    type TypedWatch<T: ResourceObject> = MappedWatchStream<RemoteWatch, T>;

    #[inline]
    fn preferred_format(&self) -> ContentFormat {
        self.inner.wire_format.preferred_content_format()
    }

    async fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        let uri = build_get_uri(&self.inner.base_url, target, None, opts)?;
        let (fmt, bytes) = self
            .send_unary(Method::GET, uri, None, Bytes::new(), ctx)
            .await?;
        Ok(make_raw_object(fmt, bytes))
    }

    async fn list(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        let uri = build_list_uri(&self.inner.base_url, collection, opts)?;
        let (fmt, bytes) = self
            .send_unary(Method::GET, uri, None, Bytes::new(), ctx)
            .await?;
        decode_list_response(fmt, &bytes)
    }

    async fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        let path = collection.api_path()?;
        let uri = build_create_uri(&self.inner.base_url, &path, opts)?;
        let (fmt, bytes) = self
            .send_unary(
                Method::POST,
                uri,
                Some(body.format.content_type()),
                body.bytes,
                ctx,
            )
            .await?;
        Ok(make_raw_object(fmt, bytes))
    }

    async fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        let uri = build_update_uri(&self.inner.base_url, target, None, opts)?;
        let (fmt, bytes) = self
            .send_unary(
                Method::PUT,
                uri,
                Some(body.format.content_type()),
                body.bytes,
                ctx,
            )
            .await?;
        Ok(make_raw_object(fmt, bytes))
    }

    async fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        let uri = build_patch_uri(&self.inner.base_url, target, None, opts)?;
        let (fmt, bytes) = self
            .send_unary(
                Method::PATCH,
                uri,
                Some(patch.patch_type.content_type()),
                patch.bytes,
                ctx,
            )
            .await?;
        Ok(make_raw_object(fmt, bytes))
    }

    async fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ClientError> {
        let uri = build_delete_uri(&self.inner.base_url, target, opts)?;
        let encoded = encode_delete_options_body(opts, self.preferred_format())?;
        let (ct, body) = match encoded {
            Some(eb) => (Some(eb.format.content_type()), eb.bytes),
            None => (None, Bytes::new()),
        };
        let (fmt, bytes) = self.send_unary(Method::DELETE, uri, ct, body, ctx).await?;
        decode_delete_response(fmt, bytes)
    }

    async fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> Result<DeleteCollectionResult, ClientError> {
        let uri = build_delete_collection_uri(&self.inner.base_url, collection, opts)?;
        let encoded = encode_delete_options_body(&opts.delete, self.preferred_format())?;
        let (ct, body) = match encoded {
            Some(eb) => (Some(eb.format.content_type()), eb.bytes),
            None => (None, Bytes::new()),
        };
        let (fmt, bytes) = self.send_unary(Method::DELETE, uri, ct, body, ctx).await?;
        decode_delete_collection_response(fmt, bytes)
    }

    async fn watch(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> Result<Self::Watch, ClientError> {
        let uri = build_watch_uri(&self.inner.base_url, collection, opts)?;
        let total_timeout = ctx.timeout.unwrap_or(self.inner.timeouts.request_timeout);
        let deadline = Instant::now() + total_timeout;
        let (status, headers, incoming) = self
            .send_raw(
                Method::GET,
                uri,
                None,
                None,
                Bytes::new(),
                ctx,
                deadline,
                total_timeout,
            )
            .await?;
        if !status.is_success() {
            let err_remaining = remaining_budget(deadline, total_timeout, "watch error body")?;
            let err_bytes = tokio::time::timeout(
                err_remaining,
                read_body_bounded(incoming, self.inner.max_response_bytes),
            )
            .await
            .map_err(|_elapsed| {
                ClientError::timeout("timed out reading watch error response body")
            })??;
            return Err(decode_error_response(status, &headers, &err_bytes));
        }
        let format = crate::codec::parse_response_content_type(&headers)?
            .unwrap_or_else(|| self.preferred_format());
        RemoteWatch::new(
            incoming,
            format,
            self.inner.max_watch_frame_bytes,
            self.inner.timeouts.watch_idle_timeout,
        )
    }

    async fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        let uri = build_get_uri(&self.inner.base_url, target, Some(subresource), opts)?;
        let (fmt, bytes) = self
            .send_unary(Method::GET, uri, None, Bytes::new(), ctx)
            .await?;
        Ok(make_raw_object(fmt, bytes))
    }

    async fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        let uri = build_update_uri(&self.inner.base_url, target, Some(subresource), opts)?;
        let (fmt, bytes) = self
            .send_unary(
                Method::PUT,
                uri,
                Some(body.format.content_type()),
                body.bytes,
                ctx,
            )
            .await?;
        Ok(make_raw_object(fmt, bytes))
    }

    async fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        let uri = build_patch_uri(&self.inner.base_url, target, Some(subresource), opts)?;
        let (fmt, bytes) = self
            .send_unary(
                Method::PATCH,
                uri,
                Some(patch.patch_type.content_type()),
                patch.bytes,
                ctx,
            )
            .await?;
        Ok(make_raw_object(fmt, bytes))
    }

    async fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        let path = target.subresource_path(subresource)?;
        let uri = build_create_uri(&self.inner.base_url, &path, opts)?;
        let (fmt, bytes) = self
            .send_unary(
                Method::POST,
                uri,
                Some(body.format.content_type()),
                body.bytes,
                ctx,
            )
            .await?;
        Ok(make_raw_object(fmt, bytes))
    }

    fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl core::future::Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        watch_typed_mapped(self, ctx, namespace, opts)
    }
}
