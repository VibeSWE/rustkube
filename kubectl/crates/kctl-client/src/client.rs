//! Pooled HTTP/2 Kubernetes API client with kubeconfig auth, wire negotiation, and pagination.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use flate2::read::GzDecoder;
use http::header::{
    ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE, IF_NONE_MATCH, RETRY_AFTER, USER_AGENT,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::client::legacy::Client as LegacyClient;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use kctl_dyndoc::{DynDoc, ParseLimits, ScratchBuf, encode_node_json, parse_json};
use kctl_kubeconfig::{ClusterConfig, ExecAuth, ResolvedClientConfig, encode_base64};
use kctl_wire::{
    K8S_MAGIC, MIME_APPLY_YAML, MIME_JSON, MIME_JSON_PATCH, MIME_MERGE_PATCH,
    MIME_STRATEGIC_MERGE_PATCH, Status, WireFormat, decode_table_json, select_response_format,
};

use crate::error::{ClientError, ClientErrorKind, err_cold};
use crate::tls::HttpsConnector;
use crate::url::{self, Gvr};
use crate::watch::{WatchOptions, WatchStream};

/// Default maximum collected response body size (64 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// Default maximum streaming watch frame size (16 MiB).
pub const DEFAULT_MAX_WATCH_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Default bounded concurrency for batch operations.
pub const DEFAULT_BATCH_CONCURRENCY: usize = 8;
/// Accept header preferring Kubernetes protobuf with a JSON quality fallback.
pub const ACCEPT_PROTOBUF_OR_JSON: &str =
    "application/vnd.kubernetes.protobuf,application/json;q=0.9";
/// Match kubectl: prefer v1 Tables, then v1beta1 Tables, then plain JSON.
pub const ACCEPT_TABLE_OR_JSON: &str = "application/json;as=Table;v=v1;g=meta.k8s.io,application/json;as=Table;v=v1beta1;g=meta.k8s.io,application/json";

/// Preferred response wire format for normal GET/LIST requests.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub enum WirePreference {
    /// Prefer `k8s\0` protobuf with JSON fallback (`Client` default).
    #[default]
    ProtobufOrJson,
    /// Request JSON only.
    JsonOnly,
}

/// Options configuring a [`KubeClient`].
#[derive(Clone, Debug)]
pub struct ClientOptions {
    /// `User-Agent` header value.
    pub user_agent: String,
    /// Overall request timeout including response body collection.
    pub request_timeout: Duration,
    /// TCP/TLS/proxy connection setup timeout.
    pub connect_timeout: Duration,
    /// Maximum collected response body size in bytes.
    pub max_response_bytes: usize,
    /// Maximum streaming watch frame size in bytes.
    pub max_watch_frame_bytes: usize,
    /// Preferred response wire format for normal GET/LIST operations.
    pub wire_preference: WirePreference,
    /// Default bounded concurrency for batch apply/delete operations.
    pub batch_concurrency: usize,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            user_agent: concat!("kctl-client/", env!("CARGO_PKG_VERSION")).to_owned(),
            request_timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(10),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_watch_frame_bytes: DEFAULT_MAX_WATCH_FRAME_BYTES,
            wire_preference: WirePreference::default(),
            batch_concurrency: DEFAULT_BATCH_CONCURRENCY,
        }
    }
}

/// Patch serialization/content type.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub enum PatchType {
    /// RFC 6902 JSON Patch (`application/json-patch+json`).
    Json,
    /// RFC 7386 JSON Merge Patch (`application/merge-patch+json`).
    Merge,
    /// Kubernetes strategic merge patch (`application/strategic-merge-patch+json`).
    #[default]
    StrategicMerge,
    /// Server-side apply (`application/apply-patch+yaml`).
    Apply,
}

impl PatchType {
    /// Returns the request `Content-Type` for this patch strategy.
    #[must_use]
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Json => MIME_JSON_PATCH,
            Self::Merge => MIME_MERGE_PATCH,
            Self::StrategicMerge => MIME_STRATEGIC_MERGE_PATCH,
            Self::Apply => MIME_APPLY_YAML,
        }
    }
}

/// Options for [`KubeClient::get`].
#[derive(Clone, Debug, Default)]
pub struct GetOptions {
    /// Optional subresource segment (`status`, `scale`, `log`, ...).
    pub subresource: Option<String>,
    /// Request pretty-printed JSON (`pretty=true`).
    pub pretty: bool,
    /// Dry-run mode (`dryRun=...`).
    pub dry_run: Option<String>,
    /// Request a `meta.k8s.io/v1` `Table` response.
    pub as_table: bool,
    /// Override the `Accept` header.
    pub accept: Option<String>,
    /// Additional raw query parameters.
    pub extra_query: Vec<(String, String)>,
}

/// Options for [`KubeClient::list`], [`KubeClient::list_all_pages`], and
/// [`KubeClient::list_all_pages_with_meta`].
#[derive(Clone, Debug, Default)]
pub struct ListOptions {
    /// Label selector expression (`labelSelector`).
    pub label_selector: Option<String>,
    /// Field selector expression (`fieldSelector`).
    pub field_selector: Option<String>,
    /// Starting resource version (`resourceVersion`).
    pub resource_version: Option<String>,
    /// Resource version match policy (`resourceVersionMatch`).
    pub resource_version_match: Option<String>,
    /// Maximum items to return (`limit`).
    pub limit: Option<u32>,
    /// Alias for `limit` used by kubectl `--chunk-size` pagination.
    pub chunk_size: Option<u32>,
    /// Continue token from a previous page (`continue`).
    pub continue_token: Option<String>,
    /// Object inclusion policy for `Table` responses (`includeObject`).
    pub include_object: Option<String>,
    /// Append `watch=true`.
    pub watch: bool,
    /// Append `allowWatchBookmarks=true`.
    pub allow_watch_bookmarks: bool,
    /// Append `sendInitialEvents=true`.
    pub send_initial_events: bool,
    /// Watch timeout in seconds (`timeoutSeconds`).
    pub timeout_seconds: Option<u32>,
    /// Request pretty-printed JSON.
    pub pretty: bool,
    /// Request a `meta.k8s.io/v1` `Table` response.
    pub as_table: bool,
    /// Override the `Accept` header.
    pub accept: Option<String>,
    /// Additional raw query parameters.
    pub extra_query: Vec<(String, String)>,
}

/// Aggregated result of listing every page of a Kubernetes collection.
#[derive(Debug)]
pub struct ListAllPages {
    /// All decoded item documents across every fetched page.
    pub items: Vec<DynDoc>,
    /// Collection `metadata.resourceVersion` when consistent across every fetched page.
    pub resource_version: Option<String>,
}

/// Common watch starting point for pages of a list or server-side Table.
/// Missing or inconsistent versions prevent claiming a single snapshot.
#[derive(Debug, Default)]
pub struct PageResourceVersion {
    seen: bool,
    version: Option<String>,
}

impl PageResourceVersion {
    /// Account for one page, including empty pages.
    pub fn observe(&mut self, rv: Option<&str>) {
        let rv = rv.filter(|value| !value.is_empty());
        if !self.seen {
            self.version = rv.map(str::to_owned);
            self.seen = true;
        } else if self.version.as_deref() != rv {
            self.version = None;
        }
    }

    /// Return a version only if all pages reported the same nonempty value.
    #[must_use]
    pub fn into_option(self) -> Option<String> {
        self.version
    }
}

/// Options for [`KubeClient::create`].
#[derive(Clone, Debug, Default)]
pub struct CreateOptions {
    /// Dry-run mode.
    pub dry_run: Option<String>,
    /// Field manager (`fieldManager`).
    pub field_manager: Option<String>,
    /// Field validation mode (`fieldValidation`).
    pub field_validation: Option<String>,
    /// Request pretty-printed JSON.
    pub pretty: bool,
    /// Override request `Content-Type`.
    pub content_type: Option<String>,
    /// Override the `Accept` header.
    pub accept: Option<String>,
    /// Additional raw query parameters.
    pub extra_query: Vec<(String, String)>,
}

/// Options for [`KubeClient::update`].
#[derive(Clone, Debug, Default)]
pub struct UpdateOptions {
    /// Optional subresource segment (`status`, `scale`, ...).
    pub subresource: Option<String>,
    /// Dry-run mode.
    pub dry_run: Option<String>,
    /// Field manager (`fieldManager`).
    pub field_manager: Option<String>,
    /// Field validation mode (`fieldValidation`).
    pub field_validation: Option<String>,
    /// Request pretty-printed JSON.
    pub pretty: bool,
    /// Override request `Content-Type`.
    pub content_type: Option<String>,
    /// Override the `Accept` header.
    pub accept: Option<String>,
    /// Additional raw query parameters.
    pub extra_query: Vec<(String, String)>,
}

/// Options for [`KubeClient::patch`].
#[derive(Clone, Debug, Default)]
pub struct PatchOptions {
    /// Optional subresource segment (`status`, `scale`, ...).
    pub subresource: Option<String>,
    /// Patch content type/strategy.
    pub patch_type: PatchType,
    /// Dry-run mode (`dryRun`).
    pub dry_run: Option<String>,
    /// Field manager (`fieldManager`), required by server-side apply.
    pub field_manager: Option<String>,
    /// Field validation mode (`fieldValidation`).
    pub field_validation: Option<String>,
    /// Force ownership conflicts for server-side apply (`force=true`).
    pub force: bool,
    /// Request pretty-printed JSON.
    pub pretty: bool,
    /// Override the `Accept` header.
    pub accept: Option<String>,
    /// Additional raw query parameters.
    pub extra_query: Vec<(String, String)>,
}

/// Options for [`KubeClient::delete`].
#[derive(Clone, Debug, Default)]
pub struct DeleteOptions {
    /// Dry-run mode.
    pub dry_run: Option<String>,
    /// Grace period in seconds (`gracePeriodSeconds`).
    pub grace_period_seconds: Option<i64>,
    /// Propagation policy (`propagationPolicy`).
    pub propagation_policy: Option<String>,
    /// Field validation mode (`fieldValidation`).
    pub field_validation: Option<String>,
    /// Request pretty-printed JSON.
    pub pretty: bool,
    /// Override the `Accept` header.
    pub accept: Option<String>,
    /// Additional raw query parameters.
    pub extra_query: Vec<(String, String)>,
}

/// Options for [`KubeClient::delete_collection`].
#[derive(Clone, Debug, Default)]
pub struct DeleteCollectionOptions {
    /// Label selector expression (`labelSelector`).
    pub label_selector: Option<String>,
    /// Field selector expression (`fieldSelector`).
    pub field_selector: Option<String>,
    /// Starting resource version (`resourceVersion`).
    pub resource_version: Option<String>,
    /// Maximum items to delete (`limit`).
    pub limit: Option<u32>,
    /// Continue token (`continue`).
    pub continue_token: Option<String>,
    /// Dry-run mode.
    pub dry_run: Option<String>,
    /// Grace period in seconds (`gracePeriodSeconds`).
    pub grace_period_seconds: Option<i64>,
    /// Propagation policy (`propagationPolicy`).
    pub propagation_policy: Option<String>,
    /// Field validation mode (`fieldValidation`).
    pub field_validation: Option<String>,
    /// Request pretty-printed JSON.
    pub pretty: bool,
    /// Override the `Accept` header.
    pub accept: Option<String>,
    /// Additional raw query parameters.
    pub extra_query: Vec<(String, String)>,
}

/// Collected HTTP response returned by client operations.
#[derive(Clone, Debug)]
pub struct RawResponse {
    /// HTTP status code.
    pub status: StatusCode,
    /// Response headers.
    pub headers: HeaderMap,
    /// Decoded (and gzip-decompressed) response body bytes.
    pub body: Bytes,
    /// Selected response wire format.
    pub format: WireFormat,
}

impl RawResponse {
    /// Returns the numeric HTTP status code.
    #[must_use]
    pub fn status_code(&self) -> u16 {
        self.status.as_u16()
    }

    /// Returns `true` for HTTP 304 Not Modified.
    #[must_use]
    pub fn is_not_modified(&self) -> bool {
        self.status == StatusCode::NOT_MODIFIED
    }

    /// Returns the raw response body bytes.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Consumes the response and returns its body bytes.
    #[must_use]
    pub fn into_body(self) -> Bytes {
        self.body
    }

    /// Returns a response header value as UTF-8 text.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    /// Returns the response `ETag` header, when present.
    #[must_use]
    pub fn etag(&self) -> Option<&str> {
        self.header("etag")
    }

    /// Decodes the response body as a Kubernetes `Status` object.
    ///
    /// # Errors
    /// Returns a [`ClientError`] when the body is not a valid `Status`.
    pub fn decode_status(&self) -> Result<Status, ClientError> {
        kctl_wire::decode_status(&self.body, self.format).map_err(ClientError::from)
    }

    /// Decodes a `meta.k8s.io/v1` `Table` JSON response.
    ///
    /// # Errors
    /// Returns a [`ClientError`] for protobuf responses or malformed table JSON.
    pub fn decode_table(&self) -> Result<kctl_wire::Table, ClientError> {
        if self.format != WireFormat::Json {
            return Err(ClientError::decode(
                "Table responses must be decoded from JSON",
            ));
        }
        decode_table_json(&self.body).map_err(ClientError::from)
    }

    /// Decodes the response payload as JSON.
    ///
    /// For protobuf envelopes, the embedded `raw` payload is parsed as JSON when applicable.
    ///
    /// # Errors
    /// Returns a [`ClientError`] when JSON parsing or envelope decoding fails.
    pub fn json_doc(&self) -> Result<DynDoc, ClientError> {
        match self.format {
            WireFormat::Json => {
                parse_json(&self.body, ParseLimits::default()).map_err(ClientError::from)
            }
            WireFormat::Protobuf => {
                let envelope = kctl_wire::decode_k8s_envelope(&self.body)?;
                parse_json(envelope.raw, ParseLimits::default()).map_err(ClientError::from)
            }
        }
    }

    /// Decodes a `k8s\0` protobuf envelope from the response body.
    ///
    /// # Errors
    /// Returns a [`ClientError`] when the body is not a valid protobuf envelope.
    pub fn envelope(&self) -> Result<kctl_wire::K8sEnvelope<'_>, ClientError> {
        kctl_wire::decode_k8s_envelope(&self.body).map_err(ClientError::from)
    }
}

struct AuthSnapshot {
    headers: Vec<(HeaderName, HeaderValue)>,
    secrets: Vec<String>,
}

struct ClientInner {
    config: ResolvedClientConfig,
    base_url: String,
    options: ClientOptions,
    http: LegacyClient<HttpsConnector, Full<Bytes>>,
    exec_auth: tokio::sync::Mutex<ExecAuth>,
    exec_cluster: ClusterConfig,
    warning_count: AtomicUsize,
    seen_warnings: Mutex<Vec<String>>,
}

/// Pooled HTTP/2 Kubernetes API client.
#[derive(Clone)]
pub struct KubeClient {
    inner: Arc<ClientInner>,
    verbosity: u8,
}

impl std::fmt::Debug for KubeClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KubeClient")
            .field("namespace", &self.inner.config.namespace)
            .field("wire_preference", &self.inner.options.wire_preference)
            .field("verbosity", &self.verbosity)
            .finish()
    }
}

struct RequestSpec {
    method: Method,
    path_and_query: String,
    body: Option<Bytes>,
    content_type: Option<String>,
    accept: Option<String>,
    if_none_match: Option<String>,
    allow_gzip: bool,
    allow_406_fallback: bool,
}

impl KubeClient {
    /// Builds a pooled client from a resolved kubeconfig configuration.
    ///
    /// # Errors
    /// Returns a [`ClientError`] when the server URL, TLS configuration, proxy configuration,
    /// or exec credential initial resolution fails.
    pub fn from_config(
        mut config: ResolvedClientConfig,
        options: ClientOptions,
    ) -> Result<Self, ClientError> {
        let base_url = normalize_base_url(&config.server)?;
        let connector = HttpsConnector::from_config(&config, options.connect_timeout)?;
        let http = LegacyClient::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(16)
            .http2_keep_alive_interval(Duration::from_secs(30))
            .http2_keep_alive_timeout(Duration::from_secs(20))
            .http2_keep_alive_while_idle(true)
            .timer(TokioTimer::new())
            .build::<_, Full<Bytes>>(connector);
        let resolved_stdin_reason = config.stdin_unavailable_reason.clone();
        if let Some(exec) = config.exec.as_mut() {
            if exec.stdin_unavailable_reason.is_none() {
                exec.stdin_unavailable_reason = resolved_stdin_reason;
            }
        }
        let exec_cluster = cluster_from_resolved(&config);
        let mut exec_auth = ExecAuth::new();
        if !has_static_credentials(&config) {
            if let Some(exec) = &config.exec {
                if config.token.is_none()
                    && config
                        .exec_credential
                        .as_ref()
                        .and_then(|credential| credential.token.as_ref())
                        .is_none()
                {
                    let _ = exec_auth.credential(exec, Some(&exec_cluster))?;
                }
            }
        }
        Ok(Self {
            inner: Arc::new(ClientInner {
                config,
                base_url,
                options,
                http,
                exec_auth: tokio::sync::Mutex::new(exec_auth),
                exec_cluster,
                warning_count: AtomicUsize::new(0),
                seen_warnings: Mutex::new(Vec::new()),
            }),
            verbosity: 0,
        })
    }

    /// Returns the resolved kubeconfig/CLI client configuration used by this client.
    #[must_use]
    pub fn resolved_config(&self) -> &ResolvedClientConfig {
        &self.inner.config
    }

    /// Sets the request logging verbosity (`-v`/`--v`).
    ///
    /// Levels of `6` or higher log each HTTP request to stderr without credentials.
    pub fn set_verbosity(&mut self, level: u8) {
        self.verbosity = level;
    }

    /// Returns a copy of this client with the given request logging verbosity.
    #[must_use]
    pub fn with_verbosity(mut self, level: u8) -> Self {
        self.verbosity = level;
        self
    }

    /// Returns the configured request logging verbosity.
    #[must_use]
    pub fn verbosity(&self) -> u8 {
        self.verbosity
    }

    /// Returns the total number of HTTP `Warning` headers processed by this client.
    #[must_use]
    pub fn warning_count(&self) -> usize {
        self.inner.warning_count.load(Ordering::Acquire)
    }

    /// Returns the default namespace from the resolved kubeconfig context.
    #[must_use]
    pub fn default_namespace(&self) -> &str {
        &self.inner.config.namespace
    }

    /// Returns the client options in effect.
    #[must_use]
    pub fn options(&self) -> &ClientOptions {
        &self.inner.options
    }

    /// Returns the normalized API server base URL (without trailing slash).
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.inner.base_url
    }

    /// Performs a raw authenticated GET request for a path (with optional query string).
    ///
    /// HTTP `304 Not Modified` is returned as a successful [`RawResponse`] with an empty body.
    ///
    /// # Errors
    /// Returns a [`ClientError`] for invalid paths, transport failures, or non-2xx responses.
    pub async fn raw_get(
        &self,
        path: &str,
        accept: &str,
        if_none_match: Option<&str>,
    ) -> Result<RawResponse, ClientError> {
        if !path.starts_with('/') {
            return Err(ClientError::invalid_url(
                "raw request path must start with `/`",
            ));
        }
        let spec = RequestSpec {
            method: Method::GET,
            path_and_query: path.to_owned(),
            body: None,
            content_type: None,
            accept: Some(accept.to_owned()),
            if_none_match: if_none_match.map(str::to_owned),
            allow_gzip: true,
            allow_406_fallback: false,
        };
        self.send_spec(&spec).await
    }

    /// Performs a raw authenticated GET for an arbitrary API path and query string.
    ///
    /// Sends `Accept: */*` so `/version`, discovery documents, logs, and other raw endpoints
    /// are returned without content negotiation rewriting the payload.
    ///
    /// # Errors
    /// Returns a [`ClientError`] for invalid paths, transport failures, or non-2xx responses.
    pub async fn get_raw(&self, path_and_query: &str) -> Result<RawResponse, ClientError> {
        self.raw_get(path_and_query, "*/*", None).await
    }

    /// Performs a raw authenticated `POST` request for an arbitrary API path and query string.
    ///
    /// Sends `Content-Type: application/json` and `Accept: */*` so the response body can be
    /// consumed verbatim by `create --raw`.
    ///
    /// # Errors
    /// Returns a [`ClientError`] for invalid paths, transport failures, or non-2xx responses.
    pub async fn post_raw(
        &self,
        path_and_query: &str,
        body: Vec<u8>,
    ) -> Result<RawResponse, ClientError> {
        self.raw_write(Method::POST, path_and_query, body).await
    }

    /// Performs a raw authenticated `PUT` request for an arbitrary API path and query string.
    ///
    /// Sends `Content-Type: application/json` and `Accept: */*` so the response body can be
    /// consumed verbatim by `replace --raw`.
    ///
    /// # Errors
    /// Returns a [`ClientError`] for invalid paths, transport failures, or non-2xx responses.
    pub async fn put_raw(
        &self,
        path_and_query: &str,
        body: Vec<u8>,
    ) -> Result<RawResponse, ClientError> {
        self.raw_write(Method::PUT, path_and_query, body).await
    }

    /// Performs a raw authenticated `DELETE` request for an arbitrary API path and query string.
    ///
    /// Sends `Accept: */*` so the response body can be consumed verbatim by `delete --raw`.
    ///
    /// # Errors
    /// Returns a [`ClientError`] for invalid paths, transport failures, or non-2xx responses.
    pub async fn delete_raw(&self, path_and_query: &str) -> Result<RawResponse, ClientError> {
        if !path_and_query.starts_with('/') {
            return Err(ClientError::invalid_url(
                "raw request path must start with `/`",
            ));
        }
        let spec = RequestSpec {
            method: Method::DELETE,
            path_and_query: path_and_query.to_owned(),
            body: None,
            content_type: None,
            accept: Some("*/*".to_owned()),
            if_none_match: None,
            allow_gzip: true,
            allow_406_fallback: false,
        };
        self.send_spec(&spec).await
    }

    async fn raw_write(
        &self,
        method: Method,
        path_and_query: &str,
        body: Vec<u8>,
    ) -> Result<RawResponse, ClientError> {
        if !path_and_query.starts_with('/') {
            return Err(ClientError::invalid_url(
                "raw request path must start with `/`",
            ));
        }
        let spec = RequestSpec {
            method,
            path_and_query: path_and_query.to_owned(),
            body: Some(Bytes::from(body)),
            content_type: Some(MIME_JSON.to_owned()),
            accept: Some("*/*".to_owned()),
            if_none_match: None,
            allow_gzip: true,
            allow_406_fallback: false,
        };
        self.send_spec(&spec).await
    }

    /// Fetches a single object.
    ///
    /// # Errors
    /// Returns a [`ClientError`] for transport, API status, or decoding failures.
    pub async fn get(
        &self,
        gvr: &Gvr,
        ns: Option<&str>,
        name: &str,
        opts: &GetOptions,
    ) -> Result<RawResponse, ClientError> {
        let path = url::resource_path(gvr, ns, Some(name), opts.subresource.as_deref())?;
        let mut pairs: Vec<(&str, String)> = Vec::new();
        if opts.pretty {
            pairs.push(("pretty", "true".to_owned()));
        }
        url::push_query_param(&mut pairs, "dryRun", opts.dry_run.as_deref());
        push_extra(&mut pairs, &opts.extra_query);
        pairs.sort_by(|left, right| left.0.cmp(right.0));
        let path_and_query = url::join_path_query(&path, &url::encode_query(&pairs));
        let accept = self.select_accept(opts.accept.as_deref(), opts.as_table);
        let spec = RequestSpec {
            method: Method::GET,
            path_and_query,
            body: None,
            content_type: None,
            accept: Some(accept),
            if_none_match: None,
            allow_gzip: true,
            allow_406_fallback: true,
        };
        self.send_spec(&spec).await
    }

    /// Lists objects in a collection.
    ///
    /// # Errors
    /// Returns a [`ClientError`] for transport, API status, or decoding failures.
    pub async fn list(
        &self,
        gvr: &Gvr,
        ns: Option<&str>,
        opts: &ListOptions,
    ) -> Result<RawResponse, ClientError> {
        let accept = self.select_accept(opts.accept.as_deref(), opts.as_table);
        let spec = self.list_spec(gvr, ns, opts, Some(accept))?;
        self.send_spec(&spec).await
    }

    fn list_spec(
        &self,
        gvr: &Gvr,
        ns: Option<&str>,
        opts: &ListOptions,
        accept: Option<String>,
    ) -> Result<RequestSpec, ClientError> {
        let path = url::collection_path(gvr, ns)?;
        let mut pairs: Vec<(&str, String)> = Vec::new();
        url::push_query_param(&mut pairs, "labelSelector", opts.label_selector.as_deref());
        url::push_query_param(&mut pairs, "fieldSelector", opts.field_selector.as_deref());
        url::push_query_param(
            &mut pairs,
            "resourceVersion",
            opts.resource_version.as_deref(),
        );
        url::push_query_param(
            &mut pairs,
            "resourceVersionMatch",
            opts.resource_version_match.as_deref(),
        );
        if !opts.watch {
            url::push_query_param(&mut pairs, "continue", opts.continue_token.as_deref());
            if let Some(limit) = opts.limit.or(opts.chunk_size).filter(|&value| value > 0) {
                pairs.push(("limit", limit.to_string()));
            }
        }
        url::push_query_param(&mut pairs, "includeObject", opts.include_object.as_deref());
        if opts.watch {
            pairs.push(("watch", "true".to_owned()));
        }
        if opts.allow_watch_bookmarks {
            pairs.push(("allowWatchBookmarks", "true".to_owned()));
        }
        if opts.send_initial_events {
            pairs.push(("sendInitialEvents", "true".to_owned()));
        }
        if let Some(timeout) = opts.timeout_seconds {
            pairs.push(("timeoutSeconds", timeout.to_string()));
        }
        if opts.pretty {
            pairs.push(("pretty", "true".to_owned()));
        }
        push_extra(&mut pairs, &opts.extra_query);
        pairs.sort_by(|left, right| left.0.cmp(right.0));
        let path_and_query = url::join_path_query(&path, &url::encode_query(&pairs));
        Ok(RequestSpec {
            method: Method::GET,
            path_and_query,
            body: None,
            content_type: None,
            accept,
            if_none_match: None,
            allow_gzip: true,
            allow_406_fallback: true,
        })
    }

    /// Lists every page and returns all items as decoded [`DynDoc`] values.
    ///
    /// Pagination follows `metadata.continue` automatically using `limit` (or `chunk_size`).
    /// Pagination always requests JSON so arbitrary item schemas can be decoded generically.
    ///
    /// # Errors
    /// Returns a [`ClientError`] for transport, API status, or page decoding failures.
    pub async fn list_all_pages(
        &self,
        gvr: &Gvr,
        ns: Option<&str>,
        opts: &ListOptions,
    ) -> Result<Vec<DynDoc>, ClientError> {
        self.list_all_pages_with_meta(gvr, ns, opts)
            .await
            .map(|result| result.items)
    }

    /// Lists every page and returns all decoded [`DynDoc`] items along with the collection's
    /// `metadata.resourceVersion` when every page reported the same version.
    ///
    /// Pagination follows `metadata.continue` automatically using `limit` (or `chunk_size`).
    /// Pagination always requests JSON so arbitrary item schemas can be decoded generically.
    ///
    /// # Errors
    /// Returns a [`ClientError`] for transport, API status, or page decoding failures.
    pub async fn list_all_pages_with_meta(
        &self,
        gvr: &Gvr,
        ns: Option<&str>,
        opts: &ListOptions,
    ) -> Result<ListAllPages, ClientError> {
        let mut current = opts.clone();
        let mut items = Vec::new();
        let mut rv_state = PageResourceVersion::default();
        for _page in 0..100_000usize {
            let spec = self.list_spec(gvr, ns, &current, Some(MIME_JSON.to_owned()))?;
            let response = self.send_spec(&spec).await?;
            let page = decode_list_page(&response)?;
            rv_state.observe(page.resource_version.as_deref());
            items.extend(page.items);
            match page.next {
                Some(token) => {
                    current.continue_token = Some(token);
                    current.resource_version = None;
                    current.resource_version_match = None;
                }
                None => {
                    return Ok(ListAllPages {
                        items,
                        resource_version: rv_state.into_option(),
                    });
                }
            }
        }
        Err(ClientError::decode(
            "list pagination exceeded maximum page count",
        ))
    }

    /// Creates an object with `POST` to the collection path.
    ///
    /// # Errors
    /// Returns a [`ClientError`] for transport, API status, or decoding failures.
    pub async fn create(
        &self,
        gvr: &Gvr,
        ns: Option<&str>,
        body: &[u8],
        opts: &CreateOptions,
    ) -> Result<RawResponse, ClientError> {
        let path = url::collection_path(gvr, ns)?;
        let mut pairs: Vec<(&str, String)> = Vec::new();
        url::push_query_param(&mut pairs, "dryRun", opts.dry_run.as_deref());
        url::push_query_param(&mut pairs, "fieldManager", opts.field_manager.as_deref());
        url::push_query_param(
            &mut pairs,
            "fieldValidation",
            opts.field_validation.as_deref(),
        );
        if opts.pretty {
            pairs.push(("pretty", "true".to_owned()));
        }
        push_extra(&mut pairs, &opts.extra_query);
        let spec = RequestSpec {
            method: Method::POST,
            path_and_query: url::join_path_query(&path, &url::encode_query(&pairs)),
            body: Some(Bytes::copy_from_slice(body)),
            content_type: Some(
                opts.content_type
                    .clone()
                    .unwrap_or_else(|| MIME_JSON.to_owned()),
            ),
            accept: Some(self.select_accept(opts.accept.as_deref(), false)),
            if_none_match: None,
            allow_gzip: true,
            allow_406_fallback: true,
        };
        self.send_spec(&spec).await
    }

    /// Replaces an object with `PUT` to the item path.
    ///
    /// # Errors
    /// Returns a [`ClientError`] for transport, API status, or decoding failures.
    pub async fn update(
        &self,
        gvr: &Gvr,
        ns: Option<&str>,
        name: &str,
        body: &[u8],
        opts: &UpdateOptions,
    ) -> Result<RawResponse, ClientError> {
        let path = url::resource_path(gvr, ns, Some(name), opts.subresource.as_deref())?;
        let mut pairs: Vec<(&str, String)> = Vec::new();
        url::push_query_param(&mut pairs, "dryRun", opts.dry_run.as_deref());
        url::push_query_param(&mut pairs, "fieldManager", opts.field_manager.as_deref());
        url::push_query_param(
            &mut pairs,
            "fieldValidation",
            opts.field_validation.as_deref(),
        );
        if opts.pretty {
            pairs.push(("pretty", "true".to_owned()));
        }
        push_extra(&mut pairs, &opts.extra_query);
        let spec = RequestSpec {
            method: Method::PUT,
            path_and_query: url::join_path_query(&path, &url::encode_query(&pairs)),
            body: Some(Bytes::copy_from_slice(body)),
            content_type: Some(
                opts.content_type
                    .clone()
                    .unwrap_or_else(|| MIME_JSON.to_owned()),
            ),
            accept: Some(self.select_accept(opts.accept.as_deref(), false)),
            if_none_match: None,
            allow_gzip: true,
            allow_406_fallback: true,
        };
        self.send_spec(&spec).await
    }

    /// Patches an object with `PATCH` using the configured patch media type.
    ///
    /// # Errors
    /// Returns a [`ClientError`] for transport, API status, or decoding failures.
    pub async fn patch(
        &self,
        gvr: &Gvr,
        ns: Option<&str>,
        name: &str,
        body: &[u8],
        opts: &PatchOptions,
    ) -> Result<RawResponse, ClientError> {
        let path = url::resource_path(gvr, ns, Some(name), opts.subresource.as_deref())?;
        let mut pairs: Vec<(&str, String)> = Vec::new();
        url::push_query_param(&mut pairs, "dryRun", opts.dry_run.as_deref());
        url::push_query_param(&mut pairs, "fieldManager", opts.field_manager.as_deref());
        url::push_query_param(
            &mut pairs,
            "fieldValidation",
            opts.field_validation.as_deref(),
        );
        if opts.force {
            pairs.push(("force", "true".to_owned()));
        }
        if opts.pretty {
            pairs.push(("pretty", "true".to_owned()));
        }
        push_extra(&mut pairs, &opts.extra_query);
        let spec = RequestSpec {
            method: Method::PATCH,
            path_and_query: url::join_path_query(&path, &url::encode_query(&pairs)),
            body: Some(Bytes::copy_from_slice(body)),
            content_type: Some(opts.patch_type.content_type().to_owned()),
            accept: Some(self.select_accept(opts.accept.as_deref(), false)),
            if_none_match: None,
            allow_gzip: true,
            allow_406_fallback: true,
        };
        self.send_spec(&spec).await
    }

    /// Deletes a single object with `DELETE`.
    ///
    /// # Errors
    /// Returns a [`ClientError`] for transport, API status, or decoding failures.
    pub async fn delete(
        &self,
        gvr: &Gvr,
        ns: Option<&str>,
        name: &str,
        opts: &DeleteOptions,
    ) -> Result<RawResponse, ClientError> {
        let path = url::item_path(gvr, ns, name)?;
        let mut pairs: Vec<(&str, String)> = Vec::new();
        url::push_query_param(&mut pairs, "dryRun", opts.dry_run.as_deref());
        if let Some(grace) = opts.grace_period_seconds {
            pairs.push(("gracePeriodSeconds", grace.to_string()));
        }
        url::push_query_param(
            &mut pairs,
            "propagationPolicy",
            opts.propagation_policy.as_deref(),
        );
        url::push_query_param(
            &mut pairs,
            "fieldValidation",
            opts.field_validation.as_deref(),
        );
        if opts.pretty {
            pairs.push(("pretty", "true".to_owned()));
        }
        push_extra(&mut pairs, &opts.extra_query);
        let spec = RequestSpec {
            method: Method::DELETE,
            path_and_query: url::join_path_query(&path, &url::encode_query(&pairs)),
            body: None,
            content_type: None,
            accept: Some(self.select_accept(opts.accept.as_deref(), false)),
            if_none_match: None,
            allow_gzip: true,
            allow_406_fallback: true,
        };
        self.send_spec(&spec).await
    }

    /// Deletes all objects in a collection with `DELETE`.
    ///
    /// # Errors
    /// Returns a [`ClientError`] for transport, API status, or decoding failures.
    pub async fn delete_collection(
        &self,
        gvr: &Gvr,
        ns: Option<&str>,
        opts: &DeleteCollectionOptions,
    ) -> Result<RawResponse, ClientError> {
        let path = url::collection_path(gvr, ns)?;
        let mut pairs: Vec<(&str, String)> = Vec::new();
        url::push_query_param(&mut pairs, "labelSelector", opts.label_selector.as_deref());
        url::push_query_param(&mut pairs, "fieldSelector", opts.field_selector.as_deref());
        url::push_query_param(
            &mut pairs,
            "resourceVersion",
            opts.resource_version.as_deref(),
        );
        url::push_query_param(&mut pairs, "continue", opts.continue_token.as_deref());
        if let Some(limit) = opts.limit.filter(|&value| value > 0) {
            pairs.push(("limit", limit.to_string()));
        }
        url::push_query_param(&mut pairs, "dryRun", opts.dry_run.as_deref());
        if let Some(grace) = opts.grace_period_seconds {
            pairs.push(("gracePeriodSeconds", grace.to_string()));
        }
        url::push_query_param(
            &mut pairs,
            "propagationPolicy",
            opts.propagation_policy.as_deref(),
        );
        url::push_query_param(
            &mut pairs,
            "fieldValidation",
            opts.field_validation.as_deref(),
        );
        if opts.pretty {
            pairs.push(("pretty", "true".to_owned()));
        }
        push_extra(&mut pairs, &opts.extra_query);
        let spec = RequestSpec {
            method: Method::DELETE,
            path_and_query: url::join_path_query(&path, &url::encode_query(&pairs)),
            body: None,
            content_type: None,
            accept: Some(self.select_accept(opts.accept.as_deref(), false)),
            if_none_match: None,
            allow_gzip: true,
            allow_406_fallback: true,
        };
        self.send_spec(&spec).await
    }

    /// Opens a streaming watch for a resource collection.
    ///
    /// Supports NDJSON and length-prefixed protobuf watch frames, KEP-3157 WatchList
    /// (`sendInitialEvents=true`) with bookmark detection, automatic JSON fallback on
    /// `406 Not Acceptable`, and clean EOF / `410 Gone` reporting.
    ///
    /// # Errors
    /// Returns a [`ClientError`] for transport errors, non-2xx API responses (including 410
    /// Gone), or invalid stream setup.
    pub async fn watch(
        &self,
        gvr: &Gvr,
        ns: Option<&str>,
        opts: &WatchOptions,
    ) -> Result<WatchStream, ClientError> {
        let path = url::collection_path(gvr, ns)?;
        let mut pairs: Vec<(&str, String)> = Vec::new();
        pairs.push(("watch", "true".to_owned()));
        url::push_query_param(&mut pairs, "labelSelector", opts.label_selector.as_deref());
        url::push_query_param(&mut pairs, "fieldSelector", opts.field_selector.as_deref());
        url::push_query_param(
            &mut pairs,
            "resourceVersion",
            opts.resource_version.as_deref(),
        );
        if opts.allow_watch_bookmarks {
            pairs.push(("allowWatchBookmarks", "true".to_owned()));
        }
        if opts.send_initial_events {
            pairs.push(("sendInitialEvents", "true".to_owned()));
        }
        if let Some(timeout) = opts.timeout_seconds {
            pairs.push(("timeoutSeconds", timeout.to_string()));
        }
        if opts.pretty {
            pairs.push(("pretty", "true".to_owned()));
        }
        push_extra(&mut pairs, &opts.extra_query);
        let accept = match opts
            .accept
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(value) => value.to_owned(),
            None if opts.as_table => ACCEPT_TABLE_OR_JSON.to_owned(),
            // Generic kubectl watch events decode JSON objects; typed protobuf watch
            // payloads cannot be decoded without an object schema.
            None => MIME_JSON.to_owned(),
        };
        let spec = RequestSpec {
            method: Method::GET,
            path_and_query: url::join_path_query(&path, &url::encode_query(&pairs)),
            body: None,
            content_type: None,
            accept: Some(accept.clone()),
            if_none_match: None,
            allow_gzip: false,
            allow_406_fallback: true,
        };
        match self.open_watch_once(&spec, None).await {
            Ok(stream) => Ok(stream),
            Err(err) if err.status_code() == Some(406) && !is_plain_json_accept(&accept) => {
                self.open_watch_once(&spec, Some(MIME_JSON)).await
            }
            Err(err) => Err(err),
        }
    }

    fn select_accept(&self, explicit: Option<&str>, as_table: bool) -> String {
        if let Some(value) = explicit {
            if !value.trim().is_empty() {
                return value.to_owned();
            }
        }
        if as_table {
            return ACCEPT_TABLE_OR_JSON.to_owned();
        }
        match self.inner.options.wire_preference {
            WirePreference::ProtobufOrJson => ACCEPT_PROTOBUF_OR_JSON.to_owned(),
            WirePreference::JsonOnly => MIME_JSON.to_owned(),
        }
    }

    async fn auth_snapshot(&self) -> Result<AuthSnapshot, ClientError> {
        let mut token = self
            .inner
            .config
            .token
            .clone()
            .filter(|value| !value.is_empty());
        if !has_static_credentials(&self.inner.config) {
            if let Some(exec) = &self.inner.config.exec {
                let credential = {
                    let mut guard = self.inner.exec_auth.lock().await;
                    guard.credential(exec, Some(&self.inner.exec_cluster))?
                };
                if let Some(exec_token) = credential.token {
                    token = Some(exec_token);
                } else if token.is_none() {
                    if let Some(pre) = &self.inner.config.exec_credential {
                        if let Some(exec_token) = &pre.token {
                            if !exec_token.is_empty() {
                                token = Some(exec_token.clone());
                            }
                        }
                    }
                }
            }
        }
        let mut headers: Vec<(HeaderName, HeaderValue)> = Vec::new();
        let mut secrets: Vec<String> = Vec::new();
        if let Some(token) = &token {
            let raw = token.expose_secret();
            let bearer = format!("Bearer {raw}");
            headers.push((
                HeaderName::from_static("authorization"),
                header_value(&bearer, "authorization")?,
            ));
            if !raw.is_empty() {
                secrets.push(raw.to_owned());
            }
        } else if let (Some(username), Some(password)) = (
            self.inner.config.username.as_deref(),
            self.inner.config.password.as_ref(),
        ) {
            if !username.is_empty() && !password.is_empty() {
                let raw_password = password.expose_secret();
                let credentials = format!("{username}:{raw_password}");
                let encoded = encode_base64(credentials.as_bytes());
                let basic = format!("Basic {encoded}");
                headers.push((
                    HeaderName::from_static("authorization"),
                    header_value(&basic, "authorization")?,
                ));
                if !raw_password.is_empty() {
                    secrets.push(raw_password.to_owned());
                }
                secrets.push(encoded);
            }
        }
        if let Some(user) = self
            .inner
            .config
            .impersonate
            .as_deref()
            .filter(|value| !value.is_empty())
        {
            headers.push((
                HeaderName::from_static("impersonate-user"),
                header_value(user, "impersonate-user")?,
            ));
        }
        if let Some(uid) = self
            .inner
            .config
            .impersonate_uid
            .as_deref()
            .filter(|value| !value.is_empty())
        {
            headers.push((
                HeaderName::from_static("impersonate-uid"),
                header_value(uid, "impersonate-uid")?,
            ));
        }
        for group in &self.inner.config.impersonate_groups {
            if !group.is_empty() {
                headers.push((
                    HeaderName::from_static("impersonate-group"),
                    header_value(group, "impersonate-group")?,
                ));
            }
        }
        for (key, value) in &self.inner.config.impersonate_user_extra {
            let header_name = format!("impersonate-extra-{}", encode_extra_key(key));
            let name = HeaderName::from_bytes(header_name.as_bytes()).map_err(|_err| {
                ClientError::invalid_config(format!(
                    "invalid impersonate-extra header name for key `{key}`"
                ))
            })?;
            headers.push((name, header_value(value, "impersonate-extra")?));
        }
        if let Some(proxy) = self.inner.config.proxy_url.as_deref() {
            if let Ok(proxy_url) = kctl_kubeconfig::ProxyUrl::from_url(proxy) {
                if let Some(password) = &proxy_url.password {
                    let raw = password.expose_secret();
                    if !raw.is_empty() {
                        secrets.push(raw.to_owned());
                    }
                }
            }
        }
        Ok(AuthSnapshot { headers, secrets })
    }

    fn build_request(
        &self,
        spec: &RequestSpec,
        accept_override: Option<&str>,
        auth: &AuthSnapshot,
    ) -> Result<Request<Full<Bytes>>, ClientError> {
        let uri = self.join_url(&spec.path_and_query)?;
        let mut builder = Request::builder().method(spec.method.clone()).uri(uri);
        builder = builder.header(
            USER_AGENT,
            header_value(&self.inner.options.user_agent, "user-agent")?,
        );
        if let Some(accept) = accept_override.or(spec.accept.as_deref()) {
            builder = builder.header(ACCEPT, header_value(accept, "accept")?);
        }
        if spec.allow_gzip && !self.inner.config.disable_compression {
            builder = builder.header(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        }
        if let Some(content_type) = &spec.content_type {
            builder = builder.header(CONTENT_TYPE, header_value(content_type, "content-type")?);
        }
        if let Some(etag) = &spec.if_none_match {
            builder = builder.header(IF_NONE_MATCH, header_value(etag, "if-none-match")?);
        }
        for (name, value) in &auth.headers {
            builder = builder.header(name.clone(), value.clone());
        }
        let body = spec.body.clone().unwrap_or_default();
        builder
            .body(Full::new(body))
            .map_err(|_err| ClientError::invalid_url("failed to build HTTP request"))
    }

    fn join_url(&self, path_and_query: &str) -> Result<Uri, ClientError> {
        let combined = format!("{}{}", self.inner.base_url, path_and_query);
        combined
            .parse()
            .map_err(|_err| ClientError::invalid_url("request URL is malformed"))
    }

    async fn send_spec(&self, spec: &RequestSpec) -> Result<RawResponse, ClientError> {
        let attempt_accept = spec.accept.clone();
        match self.execute_once(spec, None).await {
            Ok(response) => Ok(response),
            Err(err)
                if spec.allow_406_fallback
                    && err.status_code() == Some(406)
                    && attempt_accept
                        .as_deref()
                        .is_none_or(|value| !is_plain_json_accept(value)) =>
            {
                self.execute_once(spec, Some(MIME_JSON)).await
            }
            Err(err) => Err(err),
        }
    }

    async fn execute_once(
        &self,
        spec: &RequestSpec,
        accept_override: Option<&str>,
    ) -> Result<RawResponse, ClientError> {
        let auth = self.auth_snapshot().await?;
        let request = self.build_request(spec, accept_override, &auth)?;
        let method = request.method().clone();
        let full_url = request.uri().to_string();
        let timeout = self.inner.options.request_timeout;
        let max_bytes = self.inner.options.max_response_bytes;
        let verbosity = self.verbosity;
        log_request_headers(verbosity, request.headers());
        let started = std::time::Instant::now();
        let future = async {
            let response = self.inner.http.request(request).await.map_err(|err| {
                err_cold(ClientErrorKind::Http, format!("HTTP request failed: {err}"))
            })?;
            let status = response.status();
            log_request(verbosity, &method, &full_url, status, started.elapsed());
            let headers = response.headers().clone();
            log_response_headers(verbosity, &headers);
            self.record_response_warnings(&headers);
            let encoded = collect_body(response.into_body(), max_bytes).await?;
            let body = maybe_decompress(encoded, &headers, max_bytes)?;
            if status == StatusCode::NOT_MODIFIED {
                return Ok(RawResponse {
                    status,
                    headers,
                    body: Bytes::new(),
                    format: WireFormat::Json,
                });
            }
            if !status.is_success() {
                return Err(build_status_error(
                    &headers,
                    &body,
                    status.as_u16(),
                    &auth.secrets,
                ));
            }
            let format = detect_response_format(&headers, &body);
            Ok(RawResponse {
                status,
                headers,
                body,
                format,
            })
        };
        match tokio::time::timeout(timeout, future).await {
            Ok(result) => result,
            Err(_) => Err(ClientError::timeout(format!(
                "request timed out after {timeout:?}"
            ))),
        }
    }

    async fn open_watch_once(
        &self,
        spec: &RequestSpec,
        accept_override: Option<&str>,
    ) -> Result<WatchStream, ClientError> {
        let auth = self.auth_snapshot().await?;
        let request = self.build_request(spec, accept_override, &auth)?;
        let method = request.method().clone();
        let full_url = request.uri().to_string();
        let timeout = self.inner.options.request_timeout;
        let verbosity = self.verbosity;
        log_request_headers(verbosity, request.headers());
        let started = std::time::Instant::now();
        let response: Response<Incoming> =
            match tokio::time::timeout(timeout, self.inner.http.request(request)).await {
                Ok(Ok(response)) => response,
                Ok(Err(err)) => {
                    return Err(err_cold(
                        ClientErrorKind::Http,
                        format!("HTTP watch request failed: {err}"),
                    ));
                }
                Err(_) => {
                    return Err(ClientError::timeout(format!(
                        "watch request timed out after {timeout:?}"
                    )));
                }
            };
        let status = response.status();
        log_request(verbosity, &method, &full_url, status, started.elapsed());
        let headers = response.headers().clone();
        log_response_headers(verbosity, &headers);
        self.record_response_warnings(&headers);
        if !status.is_success() {
            let max_bytes = self.inner.options.max_response_bytes;
            let encoded = collect_body(response.into_body(), max_bytes).await?;
            let body = maybe_decompress(encoded, &headers, max_bytes)?;
            return Err(build_status_error(
                &headers,
                &body,
                status.as_u16(),
                &auth.secrets,
            ));
        }
        let format = detect_stream_format(&headers);
        Ok(WatchStream::new(
            response.into_body(),
            format,
            self.inner.options.max_watch_frame_bytes,
        ))
    }

    #[allow(clippy::print_stderr)]
    fn record_response_warnings(&self, headers: &HeaderMap) {
        let mut seen = match self.inner.seen_warnings.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        for warning in parse_warning_headers(headers) {
            if seen.contains(&warning) {
                continue;
            }
            seen.push(warning.clone());
            let _previous = self.inner.warning_count.fetch_add(1, Ordering::AcqRel);
            eprintln!("Warning: {warning}");
        }
    }
}

fn split_warning_segments(header: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (index, ch) in header.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                if let Some(segment) = header.get(start..index) {
                    segments.push(segment);
                }
                start = index.saturating_add(ch.len_utf8());
            }
            _ => {}
        }
    }
    if let Some(segment) = header.get(start..) {
        segments.push(segment);
    }
    segments
}

fn parse_warning_segment(segment: &str) -> Option<String> {
    let trimmed = segment.trim();
    let mut parts = trimmed.splitn(3, ' ');
    let code = parts.next()?;
    let agent = parts.next()?;
    let rest = parts.next()?.trim_start();
    if code.len() != 3 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if code.parse::<u16>().ok() != Some(299) || agent.is_empty() {
        return None;
    }
    let mut chars = rest.strip_prefix('"')?.chars();
    let mut text = String::new();
    let mut escaped = false;
    let mut closed = false;
    for ch in chars.by_ref() {
        if escaped {
            text.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            closed = true;
            break;
        } else {
            text.push(ch);
        }
    }
    if !closed || text.is_empty() {
        return None;
    }
    Some(text)
}

fn parse_warning_headers(headers: &HeaderMap) -> Vec<String> {
    let mut warnings: Vec<String> = Vec::new();
    for value in headers.get_all("warning") {
        let Ok(text) = value.to_str() else {
            continue;
        };
        for segment in split_warning_segments(text) {
            if let Some(warning) = parse_warning_segment(segment) {
                if !warnings.contains(&warning) {
                    warnings.push(warning);
                }
            }
        }
    }
    warnings
}

fn format_response_log(
    method: &Method,
    url: &str,
    status: StatusCode,
    elapsed: Duration,
) -> String {
    let status_text = match status.canonical_reason() {
        Some(reason) => format!("{} {reason}", status.as_u16()),
        None => status.as_u16().to_string(),
    };
    format!(
        "I0000 00:00:00.000000       1 round_trippers.go:553] \"Response\" verb=\"{method}\" url=\"{url}\" status=\"{status_text}\" milliseconds={}",
        elapsed.as_millis()
    )
}

#[allow(clippy::print_stderr)]
fn log_request(verbosity: u8, method: &Method, url: &str, status: StatusCode, elapsed: Duration) {
    if verbosity >= 6 {
        eprintln!("{}", format_response_log(method, url, status, elapsed));
    }
}

const SENSITIVE_HEADERS: [&str; 4] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
];

fn canonical_header_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for (index, segment) in name.split('-').enumerate() {
        if index > 0 {
            out.push('-');
        }
        let mut chars = segment.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.push_str(chars.as_str());
        }
    }
    out
}

fn format_headers(label: &str, headers: &HeaderMap) -> String {
    const PREFIX: &str = "I0000 00:00:00.000000       1 round_trippers.go:553]";
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut keys: Vec<&HeaderName> = headers.keys().collect();
    keys.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    for name in keys {
        if SENSITIVE_HEADERS.contains(&name.as_str()) {
            continue;
        }
        let canonical = canonical_header_name(name.as_str());
        for value in headers.get_all(name) {
            entries.push((
                canonical.clone(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            ));
        }
    }
    let mut output = format!("{PREFIX} {label}:");
    for (name, value) in entries {
        output.push('\n');
        output.push_str(PREFIX);
        output.push_str("     ");
        output.push_str(&name);
        output.push_str(": ");
        output.push_str(&value);
    }
    output
}

fn format_response_headers(headers: &HeaderMap) -> String {
    format_headers("Response Headers", headers)
}

#[allow(clippy::print_stderr)]
fn log_response_headers(verbosity: u8, headers: &HeaderMap) {
    if verbosity >= 8 {
        eprintln!("{}", format_response_headers(headers));
    }
}

#[allow(clippy::print_stderr)]
fn log_request_headers(verbosity: u8, headers: &HeaderMap) {
    if verbosity >= 8 {
        eprintln!("{}", format_headers("Request Headers", headers));
    }
}

fn has_static_credentials(config: &ResolvedClientConfig) -> bool {
    let token = config.token.as_ref().is_some_and(|value| !value.is_empty());
    let basic = config
        .username
        .as_deref()
        .is_some_and(|value| !value.is_empty())
        && config
            .password
            .as_ref()
            .is_some_and(|value| !value.is_empty());
    let client_certificate = config
        .client_certificate_data
        .as_ref()
        .is_some_and(|value| !value.is_empty())
        || config
            .client_certificate_path
            .as_deref()
            .is_some_and(|value| !value.is_empty());
    let client_key = config
        .client_key_data
        .as_ref()
        .is_some_and(|value| !value.is_empty())
        || config
            .client_key_path
            .as_deref()
            .is_some_and(|value| !value.is_empty());
    token || basic || client_certificate || client_key
}

/// Fetches an arbitrary `http://` or `https://` URL using the client TLS stack.
///
/// # Errors
/// Returns a [`ClientError`] for invalid URLs, TLS or transport failures, timeouts,
/// oversized bodies, or non-2xx HTTP responses.
pub async fn fetch_url_bytes(url: &str) -> Result<Bytes, ClientError> {
    let trimmed = url.trim();
    let uri: Uri = trimmed
        .parse()
        .map_err(|_err| ClientError::invalid_url("URL is malformed"))?;
    let scheme = uri.scheme_str().unwrap_or("").to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(ClientError::invalid_url("URL scheme must be http or https"));
    }
    if uri.host().is_none() {
        return Err(ClientError::invalid_url("URL is missing host"));
    }
    let config = ResolvedClientConfig {
        server: trimmed.to_owned(),
        ..ResolvedClientConfig::default()
    };
    let connector = HttpsConnector::from_config(&config, Duration::from_secs(10))?;
    let http = LegacyClient::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(2)
        .timer(TokioTimer::new())
        .build::<_, Full<Bytes>>(connector);
    let request = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(ACCEPT, "*/*")
        .header(
            USER_AGENT,
            header_value(
                concat!("kctl-client/", env!("CARGO_PKG_VERSION")),
                "user-agent",
            )?,
        )
        .body(Full::new(Bytes::new()))
        .map_err(|_err| ClientError::invalid_url("failed to build HTTP request"))?;
    let timeout = Duration::from_secs(30);
    let max_bytes = DEFAULT_MAX_RESPONSE_BYTES;
    let future = async {
        let response = http.request(request).await.map_err(|err| {
            err_cold(ClientErrorKind::Http, format!("HTTP request failed: {err}"))
        })?;
        let status = response.status();
        let body = collect_body(response.into_body(), max_bytes).await?;
        if !status.is_success() {
            let code = status.as_u16();
            return Err(ClientError::http_status(
                status_code_kind(code),
                code,
                None,
                None,
                format!("failed to fetch URL: HTTP {code}"),
            ));
        }
        Ok(body)
    };
    match tokio::time::timeout(timeout, future).await {
        Ok(result) => result,
        Err(_) => Err(ClientError::timeout(format!(
            "request timed out after {timeout:?}"
        ))),
    }
}

/// Blocking wrapper around [`fetch_url_bytes`] safe to call inside a Tokio runtime.
///
/// # Errors
/// Returns a [`ClientError`] when the fetch or its dedicated runtime fails.
pub fn fetch_url_bytes_blocking(url: &str) -> Result<Bytes, ClientError> {
    let url = url.to_owned();
    let handle = std::thread::Builder::new()
        .name("kctl-url-fetch".to_owned())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| {
                    ClientError::connect(format!("failed to start URL fetch runtime: {err}"))
                })?;
            runtime.block_on(fetch_url_bytes(&url))
        })
        .map_err(|err| ClientError::connect(format!("failed to start URL fetch thread: {err}")))?;
    handle
        .join()
        .map_err(|_err| ClientError::connect("URL fetch thread panicked"))?
}

fn cluster_from_resolved(config: &ResolvedClientConfig) -> ClusterConfig {
    ClusterConfig {
        server: config.server.clone(),
        certificate_authority: config.certificate_authority_path.clone(),
        certificate_authority_data: config.certificate_authority_data.clone(),
        insecure_skip_tls_verify: Some(config.insecure_skip_tls_verify),
        tls_server_name: config.tls_server_name.clone(),
        proxy_url: config.proxy_url.clone(),
        disable_compression: Some(config.disable_compression),
    }
}

fn normalize_base_url(server: &str) -> Result<String, ClientError> {
    let trimmed = server.trim();
    if trimmed.is_empty() {
        return Err(ClientError::invalid_config("server URL is empty"));
    }
    let uri: Uri = trimmed
        .parse()
        .map_err(|_err| ClientError::invalid_url("server URL is malformed"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| ClientError::invalid_url("server URL is missing scheme"))?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(ClientError::invalid_url(
            "server URL scheme must be http or https",
        ));
    }
    let authority = uri
        .authority()
        .ok_or_else(|| ClientError::invalid_url("server URL is missing authority"))?;
    let path = uri.path().trim_end_matches('/');
    Ok(format!(
        "{}://{}{}",
        scheme.to_ascii_lowercase(),
        authority.as_str(),
        path
    ))
}

fn header_value(value: &str, what: &str) -> Result<HeaderValue, ClientError> {
    HeaderValue::from_str(value)
        .map_err(|_err| ClientError::invalid_config(format!("invalid {what} header value")))
}

fn encode_extra_key(key: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(key.len());
    for &byte in key.as_bytes() {
        let allowed = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if allowed {
            out.push(char::from(byte.to_ascii_lowercase()));
        } else {
            out.push('%');
            if let (Some(high), Some(low)) = (
                HEX.get(usize::from(byte >> 4)),
                HEX.get(usize::from(byte & 0x0f)),
            ) {
                out.push(char::from(*high));
                out.push(char::from(*low));
            }
        }
    }
    out
}

fn is_plain_json_accept(value: &str) -> bool {
    value.trim().eq_ignore_ascii_case(MIME_JSON)
}

fn push_extra<'a>(pairs: &mut Vec<(&'a str, String)>, extra: &'a [(String, String)]) {
    for (key, value) in extra {
        if !key.is_empty() {
            pairs.push((key.as_str(), value.clone()));
        }
    }
}

async fn collect_body(mut body: Incoming, max_bytes: usize) -> Result<Bytes, ClientError> {
    let mut output: Vec<u8> = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|err| {
            err_cold(
                ClientErrorKind::Http,
                format!("response body read failed: {err}"),
            )
        })?;
        if let Ok(data) = frame.into_data() {
            let next_len = output
                .len()
                .checked_add(data.len())
                .ok_or_else(|| ClientError::body_too_large(max_bytes))?;
            if next_len > max_bytes {
                return Err(ClientError::body_too_large(max_bytes));
            }
            output.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(output))
}

fn maybe_decompress(
    encoded: Bytes,
    headers: &HeaderMap,
    max_bytes: usize,
) -> Result<Bytes, ClientError> {
    let is_gzip = headers
        .get(CONTENT_ENCODING)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("gzip"))
        });
    if !is_gzip {
        return Ok(encoded);
    }
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let decoder = GzDecoder::new(encoded.as_ref());
    let mut limited = std::io::Read::take(decoder, limit);
    let mut output = Vec::new();
    std::io::Read::read_to_end(&mut limited, &mut output)
        .map_err(|err| ClientError::gzip(format!("gzip response decompression failed: {err}")))?;
    if output.len() > max_bytes {
        return Err(ClientError::body_too_large(max_bytes));
    }
    Ok(Bytes::from(output))
}

fn detect_response_format(headers: &HeaderMap, body: &[u8]) -> WireFormat {
    if body.is_empty() {
        return WireFormat::Json;
    }
    if let Some(content_type) = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
    {
        if let Ok(format) = select_response_format(content_type) {
            return format;
        }
    }
    if body.starts_with(K8S_MAGIC) {
        WireFormat::Protobuf
    } else {
        WireFormat::Json
    }
}

fn detect_stream_format(headers: &HeaderMap) -> WireFormat {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|content_type| select_response_format(content_type).ok())
        .unwrap_or(WireFormat::Json)
}

fn parse_retry_after_header(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.trim().parse::<u64>().ok())
}

fn status_code_kind(code: u16) -> ClientErrorKind {
    match code {
        400 => ClientErrorKind::BadRequest,
        401 => ClientErrorKind::Unauthorized,
        403 => ClientErrorKind::Forbidden,
        404 => ClientErrorKind::NotFound,
        405 => ClientErrorKind::MethodNotAllowed,
        406 => ClientErrorKind::NotAcceptable,
        409 => ClientErrorKind::Conflict,
        410 => ClientErrorKind::Gone,
        412 => ClientErrorKind::PreconditionFailed,
        422 => ClientErrorKind::Invalid,
        429 => ClientErrorKind::TooManyRequests,
        500..=599 => ClientErrorKind::Server,
        _ => ClientErrorKind::HttpStatus,
    }
}

fn build_status_error(
    headers: &HeaderMap,
    body: &[u8],
    http_code: u16,
    secrets: &[String],
) -> ClientError {
    let format = detect_response_format(headers, body);
    let status = if body.is_empty() {
        None
    } else {
        match format {
            WireFormat::Json => Status::from_json(body).ok(),
            WireFormat::Protobuf => Status::from_protobuf(body).ok(),
        }
    };
    let retry_after = parse_retry_after_header(headers).or_else(|| {
        status
            .as_ref()
            .and_then(|value| value.retry_after_seconds)
            .and_then(|value| u64::try_from(value).ok())
            .filter(|value| *value > 0)
    });
    let detail = status
        .as_ref()
        .and_then(|value| {
            if !value.message.is_empty() {
                Some(value.message.clone())
            } else if !value.reason.is_empty() {
                Some(value.reason.clone())
            } else {
                None
            }
        })
        .unwrap_or_else(|| format!("API server returned HTTP {http_code}"));
    ClientError::http_status(
        status_code_kind(http_code),
        http_code,
        status,
        retry_after,
        detail,
    )
    .redact(secrets)
}

struct DecodedListPage {
    items: Vec<DynDoc>,
    next: Option<String>,
    resource_version: Option<String>,
}

fn decode_list_page(response: &RawResponse) -> Result<DecodedListPage, ClientError> {
    if response.format != WireFormat::Json {
        return Err(ClientError::decode(
            "paginated list decoding requires a JSON response",
        ));
    }
    let doc = parse_json(&response.body, ParseLimits::default())?;
    let root = doc.root();
    let mut items = Vec::new();
    if let Some(items_id) = doc.get_field(root, "items") {
        let array = doc
            .array(items_id)
            .ok_or_else(|| ClientError::decode("list response `items` field is not an array"))?;
        items.reserve(array.len());
        for &item_id in array {
            let mut scratch = ScratchBuf::with_capacity(256);
            encode_node_json(&doc, item_id, &mut scratch)?;
            items.push(parse_json(scratch.as_slice(), ParseLimits::default())?);
        }
    }
    let metadata = doc.get_field(root, "metadata");
    let next = metadata
        .and_then(|meta| doc.get_field(meta, "continue"))
        .or_else(|| doc.get_field(root, "continue"))
        .and_then(|value| doc.as_str(value))
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let resource_version = metadata
        .and_then(|meta| doc.get_field(meta, "resourceVersion"))
        .or_else(|| doc.get_field(root, "resourceVersion"))
        .and_then(|value| doc.as_str(value))
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    Ok(DecodedListPage {
        items,
        next,
        resource_version,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        Duration, HeaderMap, HeaderValue, Method, StatusCode, format_headers,
        format_response_headers, format_response_log,
    };

    #[test]
    fn response_log_uses_structured_klog_format_and_preserves_query() {
        let log = format_response_log(
            &Method::GET,
            "http://127.0.0.1:6443/api/v1/namespaces/default/pods?limit=500",
            StatusCode::OK,
            Duration::from_millis(12),
        );
        assert_eq!(
            log,
            "I0000 00:00:00.000000       1 round_trippers.go:553] \"Response\" verb=\"GET\" url=\"http://127.0.0.1:6443/api/v1/namespaces/default/pods?limit=500\" status=\"200 OK\" milliseconds=12"
        );
    }

    #[test]
    fn response_log_omits_reason_phrase_for_unknown_status() {
        let status = StatusCode::from_u16(599).expect("valid status code");
        let log = format_response_log(
            &Method::POST,
            "http://127.0.0.1:6443/api/v1/namespaces",
            status,
            Duration::from_millis(7),
        );
        assert_eq!(
            log,
            "I0000 00:00:00.000000       1 round_trippers.go:553] \"Response\" verb=\"POST\" url=\"http://127.0.0.1:6443/api/v1/namespaces\" status=\"599\" milliseconds=7"
        );
    }

    #[test]
    fn response_headers_use_canonical_title_case_and_deterministic_order() {
        let mut headers = HeaderMap::new();
        headers.insert("vary", HeaderValue::from_static("Accept-Encoding"));
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        assert_eq!(
            format_response_headers(&headers),
            "I0000 00:00:00.000000       1 round_trippers.go:553] Response Headers:\n\
             I0000 00:00:00.000000       1 round_trippers.go:553]     Content-Type: application/json\n\
             I0000 00:00:00.000000       1 round_trippers.go:553]     Vary: Accept-Encoding"
        );
    }

    #[test]
    fn response_headers_omit_sensitive_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_static("Bearer top-secret"),
        );
        headers.insert(
            "proxy-authorization",
            HeaderValue::from_static("Basic secret"),
        );
        headers.insert("cookie", HeaderValue::from_static("session=secret"));
        headers.insert("set-cookie", HeaderValue::from_static("sid=secret"));
        headers.insert("vary", HeaderValue::from_static("Accept-Encoding"));
        let log = format_response_headers(&headers);
        assert_eq!(
            log,
            "I0000 00:00:00.000000       1 round_trippers.go:553] Response Headers:\n\
             I0000 00:00:00.000000       1 round_trippers.go:553]     Vary: Accept-Encoding"
        );
        assert!(!log.contains("Authorization"));
        assert!(!log.contains("Cookie"));
        assert!(!log.contains("secret"));
    }

    #[test]
    fn request_headers_use_canonical_title_case_and_include_table_accept() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "accept",
            HeaderValue::from_static(super::ACCEPT_TABLE_OR_JSON),
        );
        headers.insert("accept-encoding", HeaderValue::from_static("gzip"));
        headers.insert(
            "authorization",
            HeaderValue::from_static("Bearer top-secret"),
        );
        headers.insert("user-agent", HeaderValue::from_static("kctl-client/0.1.0"));
        let log = format_headers("Request Headers", &headers);
        assert_eq!(
            log,
            "I0000 00:00:00.000000       1 round_trippers.go:553] Request Headers:\n\
             I0000 00:00:00.000000       1 round_trippers.go:553]     Accept: application/json;as=Table;v=v1;g=meta.k8s.io,application/json;as=Table;v=v1beta1;g=meta.k8s.io,application/json\n\
             I0000 00:00:00.000000       1 round_trippers.go:553]     Accept-Encoding: gzip\n\
             I0000 00:00:00.000000       1 round_trippers.go:553]     User-Agent: kctl-client/0.1.0"
        );
        assert!(!log.contains("Authorization"));
        assert!(!log.contains("authorization"));
        assert!(!log.contains("top-secret"));
    }
}
