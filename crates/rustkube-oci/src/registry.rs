//! Streaming OCI Distribution v1.1 HTTP/HTTPS registry client built on bare
//! `hyper` 1.x + `rustls` (`ring` crypto provider + `webpki-roots`).
//!
//! ## Security & Memory Properties
//! * **Cross-origin redirect credential stripping & downgrade refusal:** Following
//!   `301`/`302`/`303`/`307`/`308` redirects (used by `registry.k8s.io`, `ghcr.io`,
//!   Docker Hub CDN blob stores) compares `(scheme, host, port)` strictly, strips
//!   `Authorization` whenever the origin changes, and refuses `https://` -> `http://`
//!   downgrades unless the original registry is explicitly listed in
//!   `insecure_registries`.
//! * **Challenge origin binding & HTTPS token realm policy:** Basic credentials
//!   and OAuth `identitytoken` refresh grants are NEVER sent to a token realm
//!   returned by a cross-origin redirected `401`, NEVER sent to an insecure
//!   `http://` realm for an HTTPS registry, and NEVER sent to an unrelated
//!   third-party realm outside same-origin, `auth.docker.io` (for Docker Hub),
//!   or an explicit `trusted_auth_realms` allowlist.
//! * **Slowloris & transfer timeout protection:** Every HTTP handshake, header
//!   wait, and body frame read (manifest, token, error, and streaming blob) is
//!   bounded by both an idle frame timeout (`request_timeout`) and a total
//!   transfer deadline (`max_transfer_timeout`), with safe clamped duration math.
//! * **Constant-memory streaming blob downloads:** Response body frames stream
//!   through a bounded `tokio::sync::mpsc::channel(8)` into a `spawn_blocking`
//!   writer that hashes SHA-256 on the fly, enforces `max_layer_bytes` and
//!   `expected_size`, `sync_data()`s to a private `0o600` temp file, and verifies
//!   exact SHA-256 BEFORE the caller commits to `blobs/sha256/<hex>`.
//! * **Zero blocking I/O on Tokio worker threads:** All filesystem writes and
//!   `fsync` calls execute inside `tokio::task::spawn_blocking`.

use std::collections::{HashMap, VecDeque};
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{
    ACCEPT, AUTHORIZATION, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, LOCATION, USER_AGENT,
    WWW_AUTHENTICATE,
};
use http::{Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

use crate::auth::{
    AuthChallenge, AuthStore, CredentialSource, PullAuthOutcome, RegistryCredentials, TokenCache,
    TokenResponse, select_www_authenticate_challenge,
};
use crate::digest::{Digest, Sha256Hasher};
use crate::error::{Error, Result};
use crate::manifest::{MANIFEST_ACCEPT_HEADER, ManifestDocument, parse_manifest_document};
use crate::reference::{DOCKER_HUB_REGISTRY, ImageReference};
use crate::store::{ImageStore, TempFileGuard};

/// Default maximum manifest JSON size (4 MiB).
pub const DEFAULT_MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
/// Default maximum image config JSON size (4 MiB).
pub const DEFAULT_MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
/// Default maximum compressed layer blob size (4 GiB).
pub const DEFAULT_MAX_LAYER_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Default maximum HTTP redirects followed per request.
pub const DEFAULT_MAX_REDIRECTS: usize = 10;
/// Default TCP + TLS connect timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Default HTTP request header and per-frame idle body timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Default total transfer deadline for streaming blob downloads (30 minutes).
pub const DEFAULT_MAX_TRANSFER_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Upper bound on any single timeout duration to prevent `Instant` addition overflow.
const MAX_SAFE_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
/// Bounded channel capacity between async HTTP frame reader and `spawn_blocking` disk writer.
const STREAM_CHANNEL_CAPACITY: usize = 8;
/// Maximum idle keep-alive HTTP/1.1 connections retained per origin.
const MAX_IDLE_CONNS_PER_ORIGIN: usize = 4;
/// Maximum distinct origins tracked in the keep-alive connection pool.
const MAX_POOLED_ORIGINS: usize = 32;
/// Maximum idle time before a pooled keep-alive connection is discarded.
const IDLE_CONN_TTL: Duration = Duration::from_secs(60);
/// Maximum bytes drained from small redirect/401 bodies to allow keep-alive reuse.
const MAX_DRAIN_FOR_REUSE: usize = 8 * 1024;
/// HTTP User-Agent string sent to OCI registries.
const OCI_USER_AGENT: &str = "rustkube-oci/0.1";
/// OAuth2 client identifier for Docker Registry Token Auth v2 `refresh_token` grants.
const OAUTH_CLIENT_ID: &str = "rustkube-oci";
/// Well-known Docker Hub Bearer token realm host.
const DOCKER_HUB_AUTH_HOST: &str = "auth.docker.io";

/// Configuration for [`RegistryClient`].
#[derive(Clone, Debug)]
pub struct RegistryConfig {
    /// Node-wide registry credentials (kubelet / Docker config).
    pub auth: AuthStore,
    /// Per-pod `imagePullSecrets` credentials layered over [`Self::auth`]:
    /// the most specific scope across both stores wins, and on an identical
    /// scope the pod Secret wins (same as `auth.merge(pod_auth)`). Kept
    /// separate so the client can report **which** store's credential
    /// actually authenticated a pull ([`PullAuthOutcome`]).
    pub pod_auth: AuthStore,
    /// Registry `host[:port]` entries allowed to use plaintext HTTP instead of HTTPS
    /// (for local/air-gapped/test registries, e.g. `127.0.0.1:5000`, `localhost:5000`).
    pub insecure_registries: Vec<String>,
    /// Additional explicitly trusted token-server `host[:port]` entries permitted
    /// to receive Basic credentials or OAuth `identitytoken` refresh grants when
    /// challenged by a registry.
    pub trusted_auth_realms: Vec<String>,
    /// Optional additional DER-encoded root CA certificates for private registries.
    pub extra_root_certs_der: Vec<Vec<u8>>,
    /// TCP/TLS connect timeout (clamped to a safe upper bound).
    pub connect_timeout: Duration,
    /// Per-request response header and per-frame idle body read timeout (clamped).
    pub request_timeout: Duration,
    /// Maximum total wall-clock time allowed for streaming a single blob (clamped).
    pub max_transfer_timeout: Duration,
    /// Maximum redirects followed per request.
    pub max_redirects: usize,
    /// Maximum manifest JSON bytes.
    pub max_manifest_bytes: u64,
    /// Maximum image config JSON bytes.
    pub max_config_bytes: u64,
    /// Maximum single layer blob bytes.
    pub max_layer_bytes: u64,
}

impl Default for RegistryConfig {
    fn default() -> Self {
        Self {
            auth: AuthStore::new(),
            pod_auth: AuthStore::new(),
            insecure_registries: Vec::new(),
            trusted_auth_realms: Vec::new(),
            extra_root_certs_der: Vec::new(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_transfer_timeout: DEFAULT_MAX_TRANSFER_TIMEOUT,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
            max_config_bytes: DEFAULT_MAX_CONFIG_BYTES,
            max_layer_bytes: DEFAULT_MAX_LAYER_BYTES,
        }
    }
}

impl RegistryConfig {
    /// Marks a registry host (e.g. `127.0.0.1:5000` or `localhost:5000`) as plaintext HTTP.
    #[must_use]
    pub fn with_insecure_registry(mut self, registry: impl Into<String>) -> Self {
        self.insecure_registries
            .push(registry.into().to_ascii_lowercase());
        self
    }

    /// Explicitly allowlists a token-server `host` or `host:port` to receive
    /// registry credentials during Bearer token exchange.
    #[must_use]
    pub fn with_trusted_auth_realm(mut self, realm_host: impl Into<String>) -> Self {
        self.trusted_auth_realms
            .push(realm_host.into().to_ascii_lowercase());
        self
    }

    /// Sets the credential [`AuthStore`].
    #[must_use]
    pub fn with_auth_store(mut self, auth: AuthStore) -> Self {
        self.auth = auth;
        self
    }

    /// Sets the per-pod `imagePullSecrets` [`AuthStore`] ([`Self::pod_auth`]).
    #[must_use]
    pub fn with_pod_auth(mut self, pod_auth: AuthStore) -> Self {
        self.pod_auth = pod_auth;
        self
    }

    /// The single credential (and its source store) the client would send
    /// for `(registry, repository)` when challenged: longest scope across
    /// node and pod stores; a pod Secret wins an exact scope tie.
    #[must_use]
    pub fn select_credentials(
        &self,
        registry: &str,
        repository: &str,
    ) -> Option<(&RegistryCredentials, CredentialSource)> {
        let node = self.auth.get_for_repository_scoped(registry, repository);
        let pod = self
            .pod_auth
            .get_for_repository_scoped(registry, repository);
        match (node, pod) {
            (Some((nl, n)), Some((pl, _))) if nl > pl => Some((n, CredentialSource::Node)),
            (_, Some((_, p))) => Some((p, CredentialSource::PodSecret)),
            (Some((_, n)), None) => Some((n, CredentialSource::Node)),
            (None, None) => None,
        }
    }

    fn is_insecure(&self, registry: &str) -> bool {
        self.insecure_registries
            .iter()
            .any(|r| r.eq_ignore_ascii_case(registry))
    }

    fn is_explicitly_trusted_realm(&self, realm: &ParsedUrl) -> bool {
        let host_hdr = realm.host_header();
        let host_port = format!("{}:{}", realm.host, realm.port);
        let default_port = if realm.is_https { 443 } else { 80 };
        self.trusted_auth_realms.iter().any(|entry| {
            entry.eq_ignore_ascii_case(&host_hdr)
                || entry.eq_ignore_ascii_case(&host_port)
                || (realm.port == default_port && entry.eq_ignore_ascii_case(&realm.host))
        })
    }
}

/// Fetched OCI manifest or index along with its verified SHA-256 digest and raw bytes.
#[derive(Clone, Debug)]
pub struct FetchedManifest {
    /// Parsed manifest or multi-arch index.
    pub document: ManifestDocument,
    /// Exact SHA-256 digest of `raw_bytes`.
    pub digest: Digest,
    /// Raw manifest JSON payload.
    pub raw_bytes: Vec<u8>,
    /// The authentication the registry actually accepted for this manifest
    /// request (observed on the wire, not inferred from configuration).
    pub auth: PullAuthOutcome,
}

/// A credential selected for a request, with the store it came from.
type SelectedCreds<'a> = Option<(&'a RegistryCredentials, CredentialSource)>;

struct RedirectResponse {
    response: http::Response<Incoming>,
    returner: ConnReturner,
    crossed_origin: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct PoolKey {
    is_https: bool,
    host: String,
    port: u16,
}

impl PoolKey {
    fn of(target: &ParsedUrl) -> Self {
        Self {
            is_https: target.is_https,
            host: target.host.clone(),
            port: target.port,
        }
    }
}

struct PooledConn {
    sender: http1::SendRequest<Full<Bytes>>,
    returned_at: Instant,
}

#[derive(Default)]
struct ConnPool {
    idle: Mutex<HashMap<PoolKey, VecDeque<PooledConn>>>,
}

impl core::fmt::Debug for ConnPool {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let count: usize = self
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .map(VecDeque::len)
            .sum();
        f.debug_struct("ConnPool")
            .field("idle_conns", &count)
            .finish()
    }
}

impl ConnPool {
    fn sweep_expired(map: &mut HashMap<PoolKey, VecDeque<PooledConn>>) {
        map.retain(|_, queue| {
            queue.retain(|c| c.returned_at.elapsed() < IDLE_CONN_TTL && !c.sender.is_closed());
            !queue.is_empty()
        });
    }

    fn checkout(&self, key: &PoolKey) -> Option<http1::SendRequest<Full<Bytes>>> {
        let mut map = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        Self::sweep_expired(&mut map);
        let queue = map.get_mut(key)?;
        while let Some(conn) = queue.pop_back() {
            if conn.returned_at.elapsed() < IDLE_CONN_TTL && !conn.sender.is_closed() {
                if queue.is_empty() {
                    map.remove(key);
                }
                return Some(conn.sender);
            }
        }
        map.remove(key);
        None
    }

    fn checkin(&self, key: PoolKey, sender: http1::SendRequest<Full<Bytes>>) {
        if sender.is_closed() {
            return;
        }
        let mut map = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        Self::sweep_expired(&mut map);
        if !map.contains_key(&key) && map.len() >= MAX_POOLED_ORIGINS {
            // Evict the origin whose newest idle connection is oldest.
            let oldest = map
                .iter()
                .filter_map(|(k, q)| q.back().map(|c| (k.clone(), c.returned_at)))
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| k);
            if let Some(evict) = oldest {
                map.remove(&evict);
            }
        }
        let queue = map.entry(key).or_default();
        while queue.len() >= MAX_IDLE_CONNS_PER_ORIGIN {
            queue.pop_front();
        }
        queue.push_back(PooledConn {
            sender,
            returned_at: Instant::now(),
        });
    }
}

/// Holds a keep-alive HTTP/1.1 `SendRequest` until the response body has been
/// cleanly drained to EOF (or has no body, e.g. `HEAD`). Dropping without
/// calling [`Self::release`] discards the connection safely.
struct ConnReturner {
    pool: Arc<ConnPool>,
    key: PoolKey,
    sender: Option<http1::SendRequest<Full<Bytes>>>,
    keep_alive: bool,
}

impl ConnReturner {
    fn new(
        pool: Arc<ConnPool>,
        key: PoolKey,
        sender: http1::SendRequest<Full<Bytes>>,
        headers: &http::HeaderMap,
    ) -> Self {
        let wants_close = headers.get_all(CONNECTION).iter().any(|v| {
            v.to_str()
                .ok()
                .is_some_and(|s| s.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")))
        });
        Self {
            pool,
            key,
            sender: Some(sender),
            keep_alive: !wants_close,
        }
    }

    fn release(mut self) {
        if self.keep_alive {
            if let Some(sender) = self.sender.take() {
                self.pool.checkin(self.key, sender);
            }
        }
    }
}

/// Streaming OCI Distribution v1.1 HTTP/HTTPS client.
#[derive(Clone, Debug)]
pub struct RegistryClient {
    config: Arc<RegistryConfig>,
    tls_config: Arc<ClientConfig>,
    token_cache: Arc<TokenCache>,
    conn_pool: Arc<ConnPool>,
}

impl RegistryClient {
    /// Creates a new [`RegistryClient`] initialized with the `ring` TLS crypto
    /// provider and Mozilla `webpki-roots` trust anchors.
    pub fn new(config: RegistryConfig) -> Result<Self> {
        let mut root_store =
            RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for der in &config.extra_root_certs_der {
            root_store
                .add(CertificateDer::from(der.clone()))
                .map_err(|err| Error::http("add extra root CA cert", err.to_string()))?;
        }
        // ADR-020 mandates the single `ring` crypto backend (`aws-lc-rs` is banned outside `fips`).
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| Error::http("configure TLS protocol versions", err.to_string()))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        Ok(Self {
            config: Arc::new(config),
            tls_config: Arc::new(tls_cfg),
            token_cache: Arc::new(TokenCache::new()),
            conn_pool: Arc::new(ConnPool::default()),
        })
    }

    /// Returns a reference to the client's [`RegistryConfig`].
    #[must_use]
    pub fn config(&self) -> &RegistryConfig {
        &self.config
    }

    /// Fetches and validates an OCI Image Index or Image Manifest for `image`.
    ///
    /// If `reference_override` is `Some(digest_str)` (e.g. when fetching a child
    /// platform manifest selected from an Image Index), verifies that the
    /// downloaded manifest's SHA-256 matches that digest!
    pub async fn fetch_manifest(
        &self,
        image: &ImageReference,
        reference_override: Option<Digest>,
    ) -> Result<FetchedManifest> {
        let ref_seg = match reference_override {
            Some(d) => d.as_canonical_string(),
            None => image.manifest_reference(),
        };
        let expected_digest = reference_override.or_else(|| image.digest());
        let url = self.registry_url(
            image.registry(),
            &format!("/v2/{}/manifests/{ref_seg}", image.repository()),
        );

        let (resp, returner, auth) = self
            .request_with_auth_and_redirects(
                Method::GET,
                &url,
                image.registry(),
                image.repository(),
                Some(MANIFEST_ACCEPT_HEADER),
            )
            .await?;

        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);

        let req_timeout = safe_timeout_duration(self.config.request_timeout);
        let raw_bytes = read_bounded_body(
            resp.into_body(),
            self.config.max_manifest_bytes,
            "OCI manifest",
            req_timeout,
            req_timeout,
        )
        .await?;
        returner.release();

        let actual_digest = Digest::sha256(&raw_bytes);
        if let Some(expected) = expected_digest {
            if actual_digest != expected {
                return Err(Error::digest_mismatch(
                    expected.as_canonical_string(),
                    actual_digest.as_canonical_string(),
                ));
            }
        }

        let document = parse_manifest_document(content_type.as_deref(), &raw_bytes)?;
        Ok(FetchedManifest {
            document,
            digest: actual_digest,
            raw_bytes,
            auth,
        })
    }

    /// Streams a blob (`/v2/<repo>/blobs/<digest>`) directly into a staged temp
    /// file in `store`, verifying exact SHA-256 and optional `expected_size`
    /// before committing atomically to `blobs/sha256/<hex>`.
    ///
    /// Never buffers large layers in RAM and never leaves partial/corrupt files
    /// in the store if verification or timeout fails.
    pub async fn fetch_blob_to_store(
        &self,
        image: &ImageReference,
        digest: Digest,
        expected_size: Option<u64>,
        max_bytes: u64,
        store: &ImageStore,
    ) -> Result<PathBuf> {
        self.fetch_blob_to_store_with_auth(image, digest, expected_size, max_bytes, store)
            .await
            .map(|(path, _)| path)
    }

    /// Proves that the registry serves blob `digest` of `image` to this
    /// client **without downloading it**: the request is authenticated
    /// exactly like a real blob fetch (anonymous first, then the selected
    /// credential on a challenge) and the response body is dropped unread
    /// once the success status arrived.
    ///
    /// Used for blobs a pull satisfied from the local content store: a warm
    /// cache is no evidence that the registry allows anonymous access to
    /// them, so their access is re-verified before a pull is reported as
    /// [`PullAuthOutcome::Anonymous`].
    ///
    /// # Errors
    /// The registry refused the blob (e.g. `401` with no usable credential)
    /// or the request failed.
    pub async fn verify_blob_access(
        &self,
        image: &ImageReference,
        digest: Digest,
    ) -> Result<PullAuthOutcome> {
        let url = self.registry_url(
            image.registry(),
            &format!("/v2/{}/blobs/{digest}", image.repository()),
        );
        // Always verify using GET (not HEAD): registries may allow anonymous
        // metadata HEAD requests while requiring credentials for actual blob
        // downloads. Drop `_returner` without releasing so the connection with
        // an unread body is closed cleanly rather than returned to the pool.
        let (resp, _returner, auth) = self
            .request_with_auth_and_redirects(
                Method::GET,
                &url,
                image.registry(),
                image.repository(),
                None,
            )
            .await?;
        drop(resp);
        Ok(auth)
    }

    /// [`Self::fetch_blob_to_store`] plus the [`PullAuthOutcome`] the
    /// registry accepted for the blob request (observed on the wire).
    pub async fn fetch_blob_to_store_with_auth(
        &self,
        image: &ImageReference,
        digest: Digest,
        expected_size: Option<u64>,
        max_bytes: u64,
        store: &ImageStore,
    ) -> Result<(PathBuf, PullAuthOutcome)> {
        if let Some(sz) = expected_size {
            if sz > max_bytes {
                return Err(Error::size_limit_exceeded(
                    format!("blob {digest}"),
                    max_bytes,
                    sz,
                ));
            }
        }

        let url = self.registry_url(
            image.registry(),
            &format!("/v2/{}/blobs/{digest}", image.repository()),
        );
        let (resp, returner, auth) = self
            .request_with_auth_and_redirects(
                Method::GET,
                &url,
                image.registry(),
                image.repository(),
                None,
            )
            .await?;

        let (tx, rx) = mpsc::channel::<Bytes>(STREAM_CHANNEL_CAPACITY);
        let store_clone = store.clone();
        let writer_handle = tokio::task::spawn_blocking(move || {
            write_and_verify_blob_blocking(&store_clone, digest, expected_size, max_bytes, rx)
        });

        let idle_timeout = safe_timeout_duration(self.config.request_timeout);
        let total_timeout = safe_timeout_duration(self.config.max_transfer_timeout);
        let deadline = safe_deadline(Instant::now(), total_timeout);

        let mut body = resp.into_body();
        let mut stream_err: Option<Error> = None;
        let mut body_eof = false;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                stream_err = Some(Error::http(
                    format!("stream blob {digest}"),
                    "total blob transfer timeout exceeded",
                ));
                break;
            }
            let wait = idle_timeout.min(remaining);
            let Ok(frame_opt) = tokio::time::timeout(wait, body.frame()).await else {
                stream_err = Some(Error::http(
                    format!("stream blob {digest}"),
                    "timed out waiting for blob body frame",
                ));
                break;
            };
            let Some(frame_res) = frame_opt else {
                body_eof = true;
                break;
            };
            match frame_res {
                Ok(frame) => {
                    if let Ok(data) = frame.into_data() {
                        if !data.is_empty() && tx.send(data).await.is_err() {
                            // Writer already terminated (e.g. size cap hit or disk error).
                            break;
                        }
                    }
                }
                Err(err) => {
                    stream_err = Some(Error::http(
                        format!("stream blob {digest}"),
                        err.to_string(),
                    ));
                    break;
                }
            }
        }
        drop(body);
        if body_eof && stream_err.is_none() {
            returner.release();
        }
        // Drop `tx` immediately so the `spawn_blocking` writer exits and cleans up
        // its `TempFileGuard` promptly on both EOF and timeout/error!
        drop(tx);

        let writer_result = writer_handle.await.map_err(|err| {
            Error::http(format!("blob writer task join ({digest})"), err.to_string())
        })?;

        if let Some(err) = stream_err {
            return Err(err);
        }
        let (tmp_guard, _written_bytes) = writer_result?;

        let store_commit = store.clone();
        let path = tokio::task::spawn_blocking(move || store_commit.commit_blob(tmp_guard, digest))
            .await
            .map_err(|err| {
                Error::http(format!("blob commit task join ({digest})"), err.to_string())
            })??;
        Ok((path, auth))
    }

    fn registry_url(&self, registry: &str, path: &str) -> String {
        let scheme = if self.config.is_insecure(registry) {
            "http"
        } else {
            "https"
        };
        format!("{scheme}://{registry}{path}")
    }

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

    async fn request_with_auth_and_redirects(
        &self,
        method: Method,
        url: &str,
        registry: &str,
        repository: &str,
        accept: Option<&str>,
    ) -> Result<(http::Response<Incoming>, ConnReturner, PullAuthOutcome)> {
        let allow_insecure_downgrade = self.config.is_insecure(registry);
        let err_timeout = safe_timeout_duration(self.config.request_timeout);

        // Attempt 1: send without auth (or challenge-response on 401).
        let first = self
            .send_following_redirects(method.clone(), url, accept, None, allow_insecure_downgrade)
            .await?;

        if first.response.status().is_success() {
            // Served without any credential being sent.
            return Ok((first.response, first.returner, PullAuthOutcome::Anonymous));
        }
        if first.response.status() != StatusCode::UNAUTHORIZED {
            return Err(response_status_error(first.response, url, err_timeout).await);
        }

        let www_auth_headers: Vec<String> = first
            .response
            .headers()
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
            .collect();
        if www_auth_headers.is_empty() {
            return Err(response_status_error(first.response, url, err_timeout).await);
        }
        let crossed_origin = first.crossed_origin;
        drain_for_reuse(method == Method::HEAD, first.response, first.returner).await;

        let challenge =
            select_www_authenticate_challenge(www_auth_headers.iter().map(String::as_str))?;

        // SECURITY INVARIANT: Never send original registry credentials in response
        // to a 401 returned after a cross-origin redirect!
        let allow_credentials = !crossed_origin;

        let (auth_header, used_bearer_cache, outcome) = match &challenge {
            AuthChallenge::Bearer(bearer) => {
                // Select the repository credential FIRST and include its SHA-256
                // fingerprint in the TokenCache key so two repositories with
                // different credentials receiving an identical Bearer challenge
                // NEVER share a cached Bearer token.
                let (realm_parsed, selected, cred_fp) =
                    self.resolve_bearer_creds(bearer, registry, repository, allow_credentials)?;
                // No credential selected ⇒ an anonymous Bearer token.
                let outcome = PullAuthOutcome::from_selected(selected);
                let selected_creds = selected.map(|(c, _)| c);
                if allow_credentials {
                    if let Some(cached) = self.token_cache.get(registry, cred_fp, bearer) {
                        (
                            format!("Bearer {cached}"),
                            Some((bearer.clone(), cred_fp)),
                            outcome,
                        )
                    } else {
                        let token = self
                            .fetch_bearer_token(
                                bearer,
                                &realm_parsed,
                                registry,
                                selected_creds,
                                cred_fp,
                                true,
                            )
                            .await?;
                        (format!("Bearer {token}"), None, outcome)
                    }
                } else {
                    let token = self
                        .fetch_bearer_token(bearer, &realm_parsed, registry, None, None, false)
                        .await?;
                    (format!("Bearer {token}"), None, PullAuthOutcome::Anonymous)
                }
            }
            AuthChallenge::Basic { .. } => {
                let (basic, outcome) =
                    self.basic_challenge_header(registry, repository, allow_credentials)?;
                (basic, None, outcome)
            }
        };

        let second = self
            .send_following_redirects(
                method.clone(),
                url,
                accept,
                Some(&auth_header),
                allow_insecure_downgrade,
            )
            .await?;
        if second.response.status().is_success() {
            return Ok((second.response, second.returner, outcome));
        }

        // If a cached Bearer token was rejected with 401, invalidate and refresh once.
        if second.response.status() == StatusCode::UNAUTHORIZED {
            if let Some((bearer, cred_fp)) = used_bearer_cache {
                drain_for_reuse(method == Method::HEAD, second.response, second.returner).await;
                self.token_cache.invalidate(registry, cred_fp, &bearer);
                let (realm_parsed, selected, _) =
                    self.resolve_bearer_creds(&bearer, registry, repository, allow_credentials)?;
                let selected_creds = selected.map(|(c, _)| c);
                let fresh = self
                    .fetch_bearer_token(
                        &bearer,
                        &realm_parsed,
                        registry,
                        selected_creds,
                        cred_fp,
                        allow_credentials,
                    )
                    .await?;
                let retry_auth = format!("Bearer {fresh}");
                let third = self
                    .send_following_redirects(
                        method,
                        url,
                        accept,
                        Some(&retry_auth),
                        allow_insecure_downgrade,
                    )
                    .await?;
                if third.response.status().is_success() {
                    return Ok((third.response, third.returner, outcome));
                }
                return Err(response_status_error(third.response, url, err_timeout).await);
            }
        }

        Err(response_status_error(second.response, url, err_timeout).await)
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

    fn resolve_bearer_creds<'a>(
        &'a self,
        bearer: &crate::auth::BearerChallenge,
        registry: &str,
        repository: &str,
        allow_credentials: bool,
    ) -> Result<(ParsedUrl, SelectedCreds<'a>, Option<Digest>)> {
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
        let selected = if realm_trusted_for_creds {
            self.config.select_credentials(registry, repository)
        } else {
            None
        };
        let cred_fp = selected.map(|(c, _)| c.cache_fingerprint());
        Ok((realm_parsed, selected, cred_fp))
    }

    async fn fetch_bearer_token(
        &self,
        challenge: &crate::auth::BearerChallenge,
        realm_parsed: &ParsedUrl,
        registry: &str,
        creds: Option<&RegistryCredentials>,
        cred_fp: Option<Digest>,
        cache_result: bool,
    ) -> Result<String> {
        let registry_is_insecure = self.config.is_insecure(registry);
        let req_timeout = safe_timeout_duration(self.config.request_timeout);
        let token_url = challenge.token_url();

        let (resp, returner) = if let Some(creds) = creds {
            if let Some(basic_auth) = creds.try_basic_authorization_header() {
                let r = self
                    .send_following_redirects(
                        Method::GET,
                        &token_url,
                        Some("application/json"),
                        Some(&basic_auth),
                        registry_is_insecure,
                    )
                    .await?;
                (r.response, r.returner)
            } else if let Some(refresh_tok) = creds.non_empty_identity_token() {
                // OAuth2 `refresh_token` POST exchange (Docker Registry Token Auth v2).
                let form_body = challenge.oauth_refresh_form_body(OAUTH_CLIENT_ID, refresh_tok);
                self.send_single_request(
                    Method::POST,
                    realm_parsed,
                    Some("application/json"),
                    None,
                    Some(("application/x-www-form-urlencoded", Bytes::from(form_body))),
                )
                .await?
            } else {
                let r = self
                    .send_following_redirects(
                        Method::GET,
                        &token_url,
                        Some("application/json"),
                        None,
                        registry_is_insecure,
                    )
                    .await?;
                (r.response, r.returner)
            }
        } else {
            let r = self
                .send_following_redirects(
                    Method::GET,
                    &token_url,
                    Some("application/json"),
                    None,
                    registry_is_insecure,
                )
                .await?;
            (r.response, r.returner)
        };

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
        returner.release();
        let parsed: TokenResponse = serde_json::from_slice(&body).map_err(|err| {
            Error::invalid_auth(format!("failed to parse token server JSON: {err}"))
        })?;
        let (token, ttl) = parsed.into_token_and_ttl()?;
        if cache_result {
            self.token_cache
                .insert(registry, cred_fp, challenge.clone(), token.clone(), ttl);
        }
        Ok(token)
    }

    async fn send_following_redirects(
        &self,
        method: Method,
        initial_url: &str,
        accept: Option<&str>,
        initial_auth: Option<&str>,
        allow_insecure_downgrade: bool,
    ) -> Result<RedirectResponse> {
        let initial_parsed = ParsedUrl::parse(initial_url)?;
        let mut current_parsed = initial_parsed.clone();
        let mut current_auth = initial_auth.map(ToOwned::to_owned);
        let mut crossed_origin = false;

        for hop in 0..=self.config.max_redirects {
            let (resp, returner) = self
                .send_single_request(
                    method.clone(),
                    &current_parsed,
                    accept,
                    current_auth.as_deref(),
                    None,
                )
                .await?;

            if is_redirect_status(resp.status()) {
                if hop == self.config.max_redirects {
                    return Err(Error::http(
                        "follow redirect",
                        format!("exceeded max redirects ({})", self.config.max_redirects),
                    ));
                }
                let Some(loc_raw) = resp
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned)
                else {
                    return Err(Error::http(
                        "follow redirect",
                        "redirect response missing valid `Location` header",
                    ));
                };
                drain_for_reuse(method == Method::HEAD, resp, returner).await;

                let next_url = resolve_redirect_url(&current_parsed, &loc_raw)?;
                let next_parsed = ParsedUrl::parse(&next_url)?;

                // SECURITY INVARIANT: Refuse HTTPS -> HTTP redirect downgrade unless
                // the original registry is explicitly listed in `insecure_registries`.
                if current_parsed.is_https && !next_parsed.is_https && !allow_insecure_downgrade {
                    return Err(Error::http(
                        "follow redirect",
                        format!(
                            "refusing HTTPS->HTTP redirect downgrade from `{}` to `{}`",
                            current_parsed.host_header(),
                            next_parsed.host_header()
                        ),
                    ));
                }

                // SECURITY INVARIANT: Strip `Authorization` on ANY cross-origin redirect
                // (scheme, host, or port differs)!
                if !current_parsed.same_origin(&next_parsed)
                    || !initial_parsed.same_origin(&next_parsed)
                {
                    current_auth = None;
                    crossed_origin = true;
                }
                current_parsed = next_parsed;
                continue;
            }

            return Ok(RedirectResponse {
                response: resp,
                returner,
                crossed_origin,
            });
        }

        Err(Error::http("follow redirect", "redirect loop exhausted"))
    }

    async fn send_single_request(
        &self,
        method: Method,
        target: &ParsedUrl,
        accept: Option<&str>,
        authorization: Option<&str>,
        body_payload: Option<(&str, Bytes)>,
    ) -> Result<(http::Response<Incoming>, ConnReturner)> {
        let request_timeout = safe_timeout_duration(self.config.request_timeout);
        let pool_key = PoolKey::of(target);
        let can_reuse_pool = matches!(method, Method::GET | Method::HEAD) && body_payload.is_none();

        if can_reuse_pool {
            while let Some(mut sender) = self.conn_pool.checkout(&pool_key) {
                let ready = tokio::time::timeout(Duration::from_millis(250), sender.ready()).await;
                if !matches!(ready, Ok(Ok(()))) {
                    continue;
                }
                let req = build_http_request(&method, target, accept, authorization, None)?;
                match tokio::time::timeout(request_timeout, sender.send_request(req)).await {
                    Ok(Ok(resp)) => {
                        let returner = ConnReturner::new(
                            Arc::clone(&self.conn_pool),
                            pool_key,
                            sender,
                            resp.headers(),
                        );
                        return Ok((resp, returner));
                    }
                    // Stale idle keep-alive socket closed by server: retry cleanly on a fresh dial.
                    Ok(Err(_)) => break,
                    Err(elapsed) => {
                        return Err(Error::http(
                            "HTTP request",
                            format!("timed out waiting for response headers: {elapsed}"),
                        ));
                    }
                }
            }
        }

        let req = build_http_request(&method, target, accept, authorization, body_payload)?;
        let mut sender = Box::pin(self.dial_http1(target, request_timeout)).await?;
        let resp = tokio::time::timeout(request_timeout, sender.send_request(req))
            .await
            .map_err(|elapsed| {
                Error::http(
                    "HTTP request",
                    format!("timed out waiting for response headers: {elapsed}"),
                )
            })?
            .map_err(|err| Error::http("HTTP send_request", err.to_string()))?;
        let returner = ConnReturner::new(
            Arc::clone(&self.conn_pool),
            pool_key,
            sender,
            resp.headers(),
        );
        Ok((resp, returner))
    }

    async fn dial_http1(
        &self,
        target: &ParsedUrl,
        request_timeout: Duration,
    ) -> Result<http1::SendRequest<Full<Bytes>>> {
        let connect_timeout = safe_timeout_duration(self.config.connect_timeout);
        let connect_addr = format!("{}:{}", target.connect_host(), target.port);
        let tcp = tokio::time::timeout(connect_timeout, TcpStream::connect(&connect_addr))
            .await
            .map_err(|elapsed| {
                Error::http(
                    "TCP connect",
                    format!("timed out connecting to {connect_addr}: {elapsed}"),
                )
            })?
            .map_err(|err| {
                Error::http(format!("TCP connect to {connect_addr}"), err.to_string())
            })?;
        // Best-effort latency optimization; HTTP/1.1 I/O works even if TCP_NODELAY fails.
        drop(tcp.set_nodelay(true));

        if target.is_https {
            let server_name = ServerName::try_from(target.tls_server_name().to_owned())
                .map_err(|err| Error::http("TLS server name", err.to_string()))?;
            let connector = TlsConnector::from(Arc::clone(&self.tls_config));
            let tls_stream = Box::pin(tokio::time::timeout(
                connect_timeout,
                connector.connect(server_name, tcp),
            ))
            .await
            .map_err(|elapsed| {
                Error::http(
                    "TLS handshake",
                    format!("timed out on {}: {elapsed}", target.host),
                )
            })?
            .map_err(|err| {
                Error::http(
                    format!("TLS handshake with {}", target.host),
                    err.to_string(),
                )
            })?;

            handshake_http1(TokioIo::new(tls_stream), request_timeout).await
        } else {
            handshake_http1(TokioIo::new(tcp), request_timeout).await
        }
    }
}

fn build_http_request(
    method: &Method,
    target: &ParsedUrl,
    accept: Option<&str>,
    authorization: Option<&str>,
    body_payload: Option<(&str, Bytes)>,
) -> Result<Request<Full<Bytes>>> {
    let host_header = target.host_header();
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(&target.path_and_query)
        .header(HOST, host_header)
        .header(USER_AGENT, OCI_USER_AGENT);
    if let Some(acc) = accept {
        builder = builder.header(ACCEPT, acc);
    }
    if let Some(auth) = authorization {
        builder = builder.header(AUTHORIZATION, auth);
    }
    let body = if let Some((content_type, bytes)) = body_payload {
        builder = builder
            .header(CONTENT_TYPE, content_type)
            .header(CONTENT_LENGTH, bytes.len());
        Full::new(bytes)
    } else {
        Full::new(Bytes::new())
    };
    builder
        .body(body)
        .map_err(|err| Error::http("build HTTP request", err.to_string()))
}

async fn drain_for_reuse(is_head: bool, resp: http::Response<Incoming>, returner: ConnReturner) {
    if is_head {
        drop(resp);
        returner.release();
        return;
    }
    let mut body = resp.into_body();
    let mut drained = 0usize;
    let deadline = Duration::from_millis(250);
    let eof = tokio::time::timeout(deadline, async {
        while let Some(frame_res) = body.frame().await {
            let Ok(frame) = frame_res else {
                return false;
            };
            if let Ok(data) = frame.into_data() {
                drained = drained.saturating_add(data.len());
                if drained > MAX_DRAIN_FOR_REUSE {
                    return false;
                }
            }
        }
        true
    })
    .await
    .unwrap_or(false);
    drop(body);
    if eof {
        returner.release();
    }
}

fn safe_timeout_duration(d: Duration) -> Duration {
    d.min(MAX_SAFE_TIMEOUT)
}

fn safe_deadline(now: Instant, d: Duration) -> Instant {
    let clamped = safe_timeout_duration(d);
    now.checked_add(clamped)
        .or_else(|| now.checked_add(Duration::from_secs(60)))
        .unwrap_or(now)
}

async fn handshake_http1<IO>(io: IO, timeout: Duration) -> Result<http1::SendRequest<Full<Bytes>>>
where
    IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let safe_to = safe_timeout_duration(timeout);
    let (sender, conn) = tokio::time::timeout(safe_to, http1::handshake(io))
        .await
        .map_err(|elapsed| {
            Error::http(
                "HTTP/1.1 handshake",
                format!("timed out during HTTP/1.1 handshake: {elapsed}"),
            )
        })?
        .map_err(|err| Error::http("HTTP/1.1 handshake", err.to_string()))?;
    tokio::spawn(async move {
        // Connection I/O failures surface through `sender.send_request` and body reads.
        drop(conn.await);
    });
    Ok(sender)
}

fn write_and_verify_blob_blocking(
    store: &ImageStore,
    expected_digest: Digest,
    expected_size: Option<u64>,
    max_bytes: u64,
    mut rx: mpsc::Receiver<Bytes>,
) -> Result<(TempFileGuard, u64)> {
    let (tmp_guard, mut file) = store.create_temp_file("blob")?;
    let mut hasher = Sha256Hasher::new();

    while let Some(chunk) = rx.blocking_recv() {
        let next_total = hasher.bytes_hashed().saturating_add(chunk.len() as u64);
        if next_total > max_bytes {
            return Err(Error::size_limit_exceeded(
                format!("blob {expected_digest}"),
                max_bytes,
                next_total,
            ));
        }
        if let Some(exp) = expected_size {
            if next_total > exp {
                return Err(Error::size_limit_exceeded(
                    format!("blob {expected_digest} declared descriptor size"),
                    exp,
                    next_total,
                ));
            }
        }
        hasher.update(&chunk);
        file.write_all(&chunk).map_err(|err| {
            Error::io(
                format!("write temp blob {}", tmp_guard.path().display()),
                err,
            )
        })?;
    }

    let written = hasher.bytes_hashed();
    if let Some(exp) = expected_size {
        if written != exp {
            return Err(Error::size_limit_exceeded(
                format!("blob {expected_digest} size mismatch"),
                exp,
                written,
            ));
        }
    }

    let actual_digest = hasher.finalize();
    if actual_digest != expected_digest {
        return Err(Error::digest_mismatch(
            expected_digest.as_canonical_string(),
            actual_digest.as_canonical_string(),
        ));
    }

    file.sync_data().map_err(|err| {
        Error::io(
            format!("fsync temp blob {}", tmp_guard.path().display()),
            err,
        )
    })?;
    drop(file);
    Ok((tmp_guard, written))
}

async fn read_bounded_body(
    mut body: Incoming,
    max_bytes: u64,
    label: &str,
    idle_timeout: Duration,
    total_timeout: Duration,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let idle = safe_timeout_duration(idle_timeout);
    let deadline = safe_deadline(Instant::now(), total_timeout);

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::http(
                format!("read {label}"),
                "total response body transfer timeout exceeded",
            ));
        }
        let wait = idle.min(remaining);
        let frame_opt = tokio::time::timeout(wait, body.frame())
            .await
            .map_err(|elapsed| {
                Error::http(
                    format!("read {label}"),
                    format!("timed out waiting for response body frame: {elapsed}"),
                )
            })?;
        let Some(frame_res) = frame_opt else {
            break;
        };
        let frame =
            frame_res.map_err(|err| Error::http(format!("read {label}"), err.to_string()))?;
        if let Ok(data) = frame.into_data() {
            let next_len = (out.len() as u64).saturating_add(data.len() as u64);
            if next_len > max_bytes {
                return Err(Error::size_limit_exceeded(label, max_bytes, next_len));
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

async fn response_status_error(
    resp: http::Response<Incoming>,
    url: &str,
    request_timeout: Duration,
) -> Error {
    let status = resp.status().as_u16();
    let redacted = redact_url_query(url);
    let err_timeout = safe_timeout_duration(request_timeout).min(Duration::from_secs(5));
    let snippet = match read_bounded_body(
        resp.into_body(),
        4096,
        "error response",
        err_timeout,
        err_timeout,
    )
    .await
    {
        Ok(b) => String::from_utf8_lossy(&b).trim().to_owned(),
        Err(_) => String::new(),
    };
    Error::registry_status(status, redacted, snippet)
}

fn redact_url_query(url: &str) -> String {
    match url.split_once('?') {
        Some((base, _)) => format!("{base}?<redacted>"),
        None => url.to_owned(),
    }
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

/// Parsed HTTP/HTTPS URL with strict origin comparison for redirect security.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ParsedUrl {
    pub(crate) is_https: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) explicit_port: bool,
    pub(crate) path_and_query: String,
}

impl ParsedUrl {
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        let uri: Uri = raw
            .parse()
            .map_err(|err| Error::http("parse URL", format!("invalid URL `{raw}`: {err}")))?;
        let scheme = uri
            .scheme_str()
            .ok_or_else(|| Error::http("parse URL", format!("URL `{raw}` missing scheme")))?;
        let is_https = if scheme.eq_ignore_ascii_case("https") {
            true
        } else if scheme.eq_ignore_ascii_case("http") {
            false
        } else {
            return Err(Error::http(
                "parse URL",
                format!("unsupported URL scheme `{scheme}`"),
            ));
        };
        let authority = uri.authority().ok_or_else(|| {
            Error::http("parse URL", format!("URL `{raw}` missing host authority"))
        })?;
        if authority.as_str().contains('@') {
            return Err(Error::http(
                "parse URL",
                "URL userinfo (`user:pass@`) is not permitted",
            ));
        }

        // Reject malformed or out-of-range ports (e.g. `:99999`, `:0`, or empty `:`).
        if authority.port().is_some() && authority.port_u16().is_none() {
            return Err(Error::http(
                "parse URL",
                format!("invalid port in URL `{raw}`"),
            ));
        }
        let auth_str = authority.as_str();
        let after_host = if auth_str.starts_with('[') {
            let Some((_, rest)) = auth_str.split_once(']') else {
                return Err(Error::http(
                    "parse URL",
                    format!("unterminated IPv6 host in URL `{raw}`"),
                ));
            };
            rest
        } else {
            auth_str.strip_prefix(authority.host()).unwrap_or("")
        };
        if let Some(port_raw) = after_host.strip_prefix(':') {
            let parsed_port: u16 = port_raw.parse().map_err(|err| {
                Error::http(
                    "parse URL",
                    format!("invalid port `:{port_raw}` in URL `{raw}`: {err}"),
                )
            })?;
            if parsed_port == 0 {
                return Err(Error::http(
                    "parse URL",
                    format!("port 0 is invalid in URL `{raw}`"),
                ));
            }
        } else if !after_host.is_empty() {
            return Err(Error::http(
                "parse URL",
                format!("malformed authority `{auth_str}` in URL `{raw}`"),
            ));
        }

        let host = authority.host().to_ascii_lowercase();
        let default_port = if is_https { 443 } else { 80 };
        let (port, explicit_port) = match authority.port_u16() {
            Some(0) => {
                return Err(Error::http(
                    "parse URL",
                    format!("port 0 is invalid in URL `{raw}`"),
                ));
            }
            Some(p) => (p, true),
            None => (default_port, false),
        };
        let path_and_query = uri
            .path_and_query()
            .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned());
        Ok(Self {
            is_https,
            host,
            port,
            explicit_port,
            path_and_query,
        })
    }

    pub(crate) fn same_origin(&self, other: &Self) -> bool {
        self.is_https == other.is_https && self.host == other.host && self.port == other.port
    }

    fn connect_host(&self) -> &str {
        self.host.as_str()
    }

    fn tls_server_name(&self) -> &str {
        self.host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&self.host)
    }

    fn host_header(&self) -> String {
        let default_port = if self.is_https { 443 } else { 80 };
        if self.explicit_port && self.port != default_port {
            format!("{}:{}", self.host, self.port)
        } else {
            self.host.clone()
        }
    }

    fn scheme_str(&self) -> &'static str {
        if self.is_https { "https" } else { "http" }
    }
}

pub(crate) fn resolve_redirect_url(base: &ParsedUrl, location: &str) -> Result<String> {
    let loc_no_frag = location.trim().split('#').next().unwrap_or("").trim();
    if loc_no_frag.is_empty() {
        return Err(Error::http("resolve redirect", "empty Location header"));
    }
    if loc_no_frag.starts_with("http://") || loc_no_frag.starts_with("https://") {
        return Ok(loc_no_frag.to_owned());
    }
    if loc_no_frag.starts_with("//") {
        return Ok(format!("{}:{loc_no_frag}", base.scheme_str()));
    }
    let origin = format!("{}://{}", base.scheme_str(), base.host_header());
    if loc_no_frag.starts_with('/') {
        return Ok(format!("{origin}{loc_no_frag}"));
    }
    let base_path = base.path_and_query.split('?').next().unwrap_or("/");
    // RFC 3986 §5.2.2: `?query`-only relative reference replaces only the query
    // against the full `base_path` (NOT its parent directory!).
    if loc_no_frag.starts_with('?') {
        return Ok(format!("{origin}{base_path}{loc_no_frag}"));
    }
    // Relative path against base directory.
    let dir = match base_path.rfind('/') {
        Some(idx) => base_path.get(..=idx).unwrap_or("/"),
        None => "/",
    };
    Ok(format!("{origin}{dir}{loc_no_frag}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsed_url_rejects_invalid_ports_and_handles_query_relative_redirect() {
        assert!(ParsedUrl::parse("https://example.com:99999/v2/").is_err());
        assert!(ParsedUrl::parse("https://example.com:0/v2/").is_err());
        assert!(ParsedUrl::parse("https://example.com:/v2/").is_err());

        let base =
            ParsedUrl::parse("https://registry.example.com/v2/org/app/blobs/sha256:abc?old=1")
                .unwrap();
        let resolved = resolve_redirect_url(&base, "?token=xyz&sig=123").unwrap();
        assert_eq!(
            resolved,
            "https://registry.example.com/v2/org/app/blobs/sha256:abc?token=xyz&sig=123"
        );
    }

    #[test]
    fn safe_timeout_clamps_duration_max_without_panicking() {
        let clamped = safe_timeout_duration(Duration::MAX);
        assert_eq!(clamped, MAX_SAFE_TIMEOUT);
        let now = Instant::now();
        let dl = safe_deadline(now, Duration::MAX);
        assert!(dl >= now);
    }

    #[tokio::test]
    async fn http1_pool_reuses_connections_and_retries_stale_socket() {
        use std::convert::Infallible;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let close_next = Arc::new(AtomicBool::new(false));
        let accepts_srv = Arc::clone(&accepts);
        let close_srv = Arc::clone(&close_next);

        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                let close_flag = Arc::clone(&close_srv);
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |_req: Request<Incoming>| {
                        let drop_after = close_flag.swap(false, Ordering::SeqCst);
                        async move {
                            let mut builder = http::Response::builder().status(StatusCode::OK);
                            if drop_after {
                                builder = builder.header(CONNECTION, "close");
                            }
                            Ok::<_, Infallible>(
                                builder
                                    .body(Full::new(Bytes::from_static(b"ok")))
                                    .expect("resp"),
                            )
                        }
                    });
                    drop(
                        hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await,
                    );
                });
            }
        });

        let client =
            RegistryClient::new(RegistryConfig::default().with_insecure_registry(addr.to_string()))
                .expect("client");
        let target = ParsedUrl::parse(&format!("http://{addr}/v2/")).expect("url");

        // 3 sequential GETs should reuse a single TCP connection.
        for _ in 0..3 {
            let (resp, ret) = client
                .send_single_request(Method::GET, &target, None, None, None)
                .await
                .expect("get");
            assert_eq!(resp.status(), StatusCode::OK);
            let body = read_bounded_body(
                resp.into_body(),
                1024,
                "test",
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .await
            .expect("body");
            assert_eq!(body, b"ok");
            ret.release();
        }
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "all 3 keep-alive GETs should reuse 1 TCP connection"
        );

        // Next response sends Connection: close, so the subsequent GET dials a fresh connection.
        close_next.store(true, Ordering::SeqCst);
        let (resp, ret) = client
            .send_single_request(Method::GET, &target, None, None, None)
            .await
            .expect("get close");
        let _ = read_bounded_body(
            resp.into_body(),
            1024,
            "test",
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        .expect("body");
        ret.release();

        let (resp, ret) = client
            .send_single_request(Method::GET, &target, None, None, None)
            .await
            .expect("get after close");
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = read_bounded_body(
            resp.into_body(),
            1024,
            "test",
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        .expect("body");
        ret.release();
        assert_eq!(accepts.load(Ordering::SeqCst), 2);
        srv.abort();
    }
}
