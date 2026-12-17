//! Streaming OCI Distribution v1.1 HTTP/HTTPS registry client built on bare
//! `hyper` 1.x + `rustls` (`ring` crypto provider + `webpki-roots`).
//!
//! ## Security & Memory Properties
//! * **Cross-origin redirect credential stripping & downgrade refusal:** Following
//!   `301`/`302`/`303`/`307`/`308` redirects (used by `registry.k8s.io`, `ghcr.io`,
//!   Docker Hub CDN blob stores) compares `(scheme, host, port)` strictly, strips
//!   `Authorization` whenever the origin changes, and refuses `https://` -> `http://`
//!   downgrades at every hop, including token requests. Explicit loopback HTTP
//!   opt-ins permit initial HTTP requests and HTTP-to-HTTP redirects only to
//!   listed destinations. They never permit leaving HTTPS for HTTP.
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
use std::io::{BufWriter, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{
    ACCEPT, AUTHORIZATION, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, LOCATION, RETRY_AFTER,
    USER_AGENT, WWW_AUTHENTICATE,
};
use http::{Method, Request, StatusCode, Uri, Version};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body as _, Incoming};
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
/// Default maximum transient retry attempts for retryable HTTP/transport errors.
pub const DEFAULT_MAX_RETRIES: usize = 3;
/// Default initial backoff delay before the first transient retry.
pub const DEFAULT_RETRY_BASE_DELAY: Duration = Duration::from_millis(100);
/// Default maximum backoff delay between transient retries (also caps `Retry-After`).
pub const DEFAULT_RETRY_MAX_DELAY: Duration = Duration::from_secs(2);
/// Upper bound on any single timeout duration to prevent `Instant` addition overflow.
const MAX_SAFE_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
/// Bounded channel capacity between async HTTP frame reader and `spawn_blocking` disk writer.
///
/// Sized for 32 TLS-record (~16 KiB) chunks (~512 KiB in-flight) so async reads
/// and blocking SHA-256 + buffered disk writes overlap cleanly while staying
/// strictly memory-bounded.
const STREAM_CHANNEL_CAPACITY: usize = 32;
/// Buffered writer capacity for streaming blob writes to staging files (256 KiB).
const BLOB_WRITE_BUFFER_BYTES: usize = 256 * 1024;
/// Maximum idle keep-alive HTTP/1.1 connections cached per `(scheme, host, port)` origin.
const MAX_IDLE_CONNS_PER_ORIGIN: usize = 8;
/// Maximum total idle keep-alive HTTP/1.1 connections cached across all origins.
const MAX_TOTAL_IDLE_CONNS: usize = 32;
/// Maximum age of an idle pooled keep-alive connection before eviction.
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Monotonic counter mixed into retry jitter so concurrent retries desynchronize.
static RETRY_JITTER_SEQ: AtomicU64 = AtomicU64::new(1);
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
    /// Exact `host:port` entries allowed to use plaintext HTTP. By default only
    /// loopback entries are accepted unless [`Self::allow_non_loopback_insecure`]
    /// is explicitly enabled. Each HTTP redirect or token endpoint must also be
    /// explicitly listed.
    pub insecure_registries: Vec<String>,
    /// Allow non-loopback `host:port` entries in [`Self::insecure_registries`]
    /// (for private LAN registries such as `10.0.0.5:5000` or
    /// `registry.internal:5000`). Defaults to `false` (loopback-only).
    pub allow_non_loopback_insecure: bool,
    /// Treat loopback registry authorities (`localhost`, `127.0.0.0/8`,
    /// `[::1]`, with or without an explicit port) as plaintext HTTP without
    /// listing them in [`Self::insecure_registries`]. Defaults to `false`;
    /// kubelet/agent configurations enable it to match upstream CRI behavior.
    pub allow_loopback_http_by_default: bool,
    /// Load host-trusted CA certificates from standard OS PEM bundles (e.g.
    /// `/etc/ssl/certs/ca-certificates.crt`, `SSL_CERT_FILE`) in addition to
    /// Mozilla `webpki-roots` and [`Self::extra_root_certs_der`]. Defaults to `true`.
    pub load_host_root_certs: bool,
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
    /// Maximum retry attempts for transient registry errors (`429`, `502`, `503`, `504`,
    /// or transient TCP connection errors on idempotent `GET`/`HEAD` requests).
    pub max_retries: usize,
    /// Base delay for exponential backoff on transient registry retries.
    pub retry_base_delay: Duration,
    /// Maximum delay between transient registry retries (and cap for `Retry-After`).
    pub retry_max_delay: Duration,
}

impl Default for RegistryConfig {
    fn default() -> Self {
        Self {
            auth: AuthStore::new(),
            pod_auth: AuthStore::new(),
            insecure_registries: Vec::new(),
            allow_non_loopback_insecure: false,
            allow_loopback_http_by_default: false,
            load_host_root_certs: true,
            trusted_auth_realms: Vec::new(),
            extra_root_certs_der: Vec::new(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_transfer_timeout: DEFAULT_MAX_TRANSFER_TIMEOUT,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
            max_config_bytes: DEFAULT_MAX_CONFIG_BYTES,
            max_layer_bytes: DEFAULT_MAX_LAYER_BYTES,
            max_retries: DEFAULT_MAX_RETRIES,
            retry_base_delay: DEFAULT_RETRY_BASE_DELAY,
            retry_max_delay: DEFAULT_RETRY_MAX_DELAY,
        }
    }
}

/// Parse without DNS, including for localhost. Never echo invalid input because
/// a mistakenly pasted URL may contain credentials.
fn loopback_addresses(authority: &str) -> Result<Vec<SocketAddr>> {
    let invalid = || {
        Error::http(
            "registry configuration",
            "--insecure-registry requires a loopback HOST:PORT (localhost, 127.0.0.0/8 or [::1], port 1 to 65535)",
        )
    };
    let (host, port) = authority.rsplit_once(':').ok_or_else(invalid)?;
    if port.starts_with('0') || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let port = port.parse::<u16>().map_err(|_err| invalid())?;
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(vec![
            (Ipv4Addr::LOCALHOST, port).into(),
            (Ipv6Addr::LOCALHOST, port).into(),
        ]);
    }
    if host == "[::1]" {
        return Ok(vec![(Ipv6Addr::LOCALHOST, port).into()]);
    }
    let ip = host
        .parse::<Ipv4Addr>()
        .ok()
        .filter(Ipv4Addr::is_loopback)
        .ok_or_else(invalid)?;
    Ok(vec![(ip, port).into()])
}

/// `true` when `authority` names a loopback host (`localhost`, an IPv4
/// address in `127.0.0.0/8` or `[::1]`), with an optional numeric port.
fn is_loopback_authority(authority: &str) -> bool {
    let lower = authority.to_ascii_lowercase();
    let host = if let Some(rest) = lower.strip_prefix('[') {
        let Some((inner, after)) = rest.split_once(']') else {
            return false;
        };
        if !after.is_empty() {
            let Some(port) = after.strip_prefix(':') else {
                return false;
            };
            if port.is_empty()
                || port.starts_with('0')
                || !port.bytes().all(|b| b.is_ascii_digit())
                || port.parse::<u16>().ok().is_none_or(|p| p == 0)
            {
                return false;
            }
        }
        return inner == "::1";
    } else if let Some((host, port)) = lower.rsplit_once(':') {
        if host.contains(':')
            || port.is_empty()
            || port.starts_with('0')
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().ok().is_none_or(|p| p == 0)
        {
            return false;
        }
        host
    } else {
        lower.as_str()
    };
    host == "localhost" || host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
}

/// Validates an explicit `HOST:PORT` authority for an opt-in non-loopback
/// insecure HTTP registry without performing DNS resolution.
fn validate_insecure_authority(authority: &str) -> Result<()> {
    let invalid = || {
        Error::http(
            "registry configuration",
            "insecure registry requires an explicit HOST:PORT (port 1 to 65535)",
        )
    };
    let (host, port) = authority.rsplit_once(':').ok_or_else(invalid)?;
    if host.is_empty()
        || host.contains('/')
        || host.contains('@')
        || host.chars().any(char::is_whitespace)
    {
        return Err(invalid());
    }
    if port.starts_with('0') || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let _port = port.parse::<u16>().map_err(|_err| invalid())?;
    Ok(())
}

/// Standard OS CA bundle paths consulted when [`RegistryConfig::load_host_root_certs`]
/// is enabled (matching Go's `crypto/x509/root_linux.go`).
const HOST_CA_BUNDLE_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// Parses all `-----BEGIN CERTIFICATE-----` PEM blocks from `pem` into DER blobs.
pub fn parse_pem_certificates(pem: &str) -> Vec<Vec<u8>> {
    use base64::Engine as _;
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after_begin = &rest[start + BEGIN.len()..];
        let Some(end) = after_begin.find(END) else {
            break;
        };
        let b64: String = after_begin[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(b64) {
            if !der.is_empty() {
                certs.push(der);
            }
        }
        rest = &after_begin[end + END.len()..];
    }
    certs
}

/// Loads PEM root CA certificates from `SSL_CERT_FILE` (if set) and the first
/// readable standard Linux host CA bundle. Best-effort: unreadable/missing
/// paths are ignored so minimal/containerized hosts still use `webpki-roots`.
fn load_host_root_certs_into(root_store: &mut RootCertStore) {
    let mut paths: Vec<PathBuf> = Vec::new();
    if let Ok(env_path) = std::env::var("SSL_CERT_FILE") {
        if !env_path.is_empty() {
            paths.push(PathBuf::from(env_path));
        }
    }
    for &p in HOST_CA_BUNDLE_PATHS {
        paths.push(PathBuf::from(p));
    }
    for path in paths {
        let Ok(pem) = std::fs::read_to_string(&path) else {
            continue;
        };
        let ders = parse_pem_certificates(&pem);
        if ders.is_empty() {
            continue;
        }
        let _ = root_store.add_parsable_certificates(ders.into_iter().map(CertificateDer::from));
        // Stop after the first populated bundle unless SSL_CERT_FILE was loaded first.
        if HOST_CA_BUNDLE_PATHS
            .iter()
            .any(|&p| std::path::Path::new(p) == path)
        {
            break;
        }
    }
}

impl RegistryConfig {
    /// Build a node's HTTPS-default registry configuration. Only exact loopback
    /// authorities with an explicit port may opt into HTTP.
    pub fn for_loopback_http(registries: &[String]) -> Result<Self> {
        let mut config = Self::default();
        for registry in registries {
            loopback_addresses(registry)?;
            let registry = registry.to_ascii_lowercase();
            if !config.insecure_registries.contains(&registry) {
                config.insecure_registries.push(registry);
            }
        }
        Ok(config)
    }

    /// Build a registry configuration allowing explicit HTTP `HOST:PORT`
    /// registries (both loopback and private LAN registries).
    pub fn for_insecure_http(registries: &[String]) -> Result<Self> {
        let mut config = Self {
            allow_non_loopback_insecure: true,
            ..Self::default()
        };
        for registry in registries {
            validate_insecure_authority(registry)?;
            let registry = registry.to_ascii_lowercase();
            if !config.insecure_registries.contains(&registry) {
                config.insecure_registries.push(registry);
            }
        }
        Ok(config)
    }

    /// Marks a registry host (e.g. `127.0.0.1:5000` or `localhost:5000`) as plaintext HTTP.
    #[must_use]
    pub fn with_insecure_registry(mut self, registry: impl Into<String>) -> Self {
        self.insecure_registries
            .push(registry.into().to_ascii_lowercase());
        self
    }

    /// Marks a LAN / non-loopback `HOST:PORT` registry as plaintext HTTP.
    #[must_use]
    pub fn with_lan_insecure_registry(mut self, registry: impl Into<String>) -> Self {
        self.allow_non_loopback_insecure = true;
        self.insecure_registries
            .push(registry.into().to_ascii_lowercase());
        self
    }

    /// Enables plaintext HTTP for loopback registry authorities by default.
    #[must_use]
    pub const fn with_loopback_http_by_default(mut self) -> Self {
        self.allow_loopback_http_by_default = true;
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

    /// Configures maximum transient retry attempts (`0` disables retries).
    #[must_use]
    pub const fn with_max_retries(mut self, max_retries: usize) -> Self {
        self.max_retries = max_retries;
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
            || (self.allow_loopback_http_by_default && is_loopback_authority(registry))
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

/// Origin key `(is_https, host, port)` for per-origin HTTP/1.1 keep-alive pooling.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct PoolKey {
    is_https: bool,
    host: String,
    port: u16,
}

impl PoolKey {
    fn from_url(url: &ParsedUrl) -> Self {
        Self {
            is_https: url.is_https,
            host: url.host.clone(),
            port: url.port,
        }
    }
}

struct PooledConn {
    sender: http1::SendRequest<Full<Bytes>>,
    returned_at: Instant,
}

#[derive(Default)]
struct PoolInner {
    origins: HashMap<PoolKey, VecDeque<PooledConn>>,
    total_idle: usize,
}

impl PoolInner {
    fn prune_expired(&mut self, now: Instant) {
        let mut removed = 0usize;
        self.origins.retain(|_, queue| {
            queue.retain(|entry| {
                let keep = now.saturating_duration_since(entry.returned_at) < POOL_IDLE_TIMEOUT
                    && !entry.sender.is_closed();
                if !keep {
                    removed += 1;
                }
                keep
            });
            !queue.is_empty()
        });
        self.total_idle = self.total_idle.saturating_sub(removed);
    }

    fn evict_oldest_one(&mut self) {
        let mut oldest_key: Option<PoolKey> = None;
        let mut oldest_time: Option<Instant> = None;
        for (key, queue) in &self.origins {
            if let Some(front) = queue.front() {
                if oldest_time.is_none_or(|t| front.returned_at < t) {
                    oldest_time = Some(front.returned_at);
                    oldest_key = Some(key.clone());
                }
            }
        }
        if let Some(key) = oldest_key {
            let remove_bucket = if let Some(queue) = self.origins.get_mut(&key) {
                if queue.pop_front().is_some() {
                    self.total_idle = self.total_idle.saturating_sub(1);
                }
                queue.is_empty()
            } else {
                false
            };
            if remove_bucket {
                self.origins.remove(&key);
            }
        }
    }
}

/// Bounded per-origin HTTP/1.1 keep-alive connection pool.
#[derive(Default)]
struct ConnPool {
    inner: Mutex<PoolInner>,
}

impl core::fmt::Debug for ConnPool {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let idle = self
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .total_idle;
        f.debug_struct("ConnPool")
            .field("total_idle", &idle)
            .finish()
    }
}

impl ConnPool {
    fn take(&self, key: &PoolKey) -> Option<http1::SendRequest<Full<Bytes>>> {
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut popped = None;
        let mut popped_count = 0usize;
        let mut remove_bucket = false;
        if let Some(queue) = guard.origins.get_mut(key) {
            while let Some(entry) = queue.pop_back() {
                popped_count += 1;
                if now.saturating_duration_since(entry.returned_at) < POOL_IDLE_TIMEOUT
                    && !entry.sender.is_closed()
                {
                    popped = Some(entry.sender);
                    break;
                }
            }
            remove_bucket = queue.is_empty();
        }
        guard.total_idle = guard.total_idle.saturating_sub(popped_count);
        if remove_bucket {
            guard.origins.remove(key);
        }
        popped
    }

    fn put(&self, key: PoolKey, sender: http1::SendRequest<Full<Bytes>>) {
        if sender.is_closed() {
            return;
        }
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.total_idle >= MAX_TOTAL_IDLE_CONNS {
            guard.prune_expired(now);
        }
        let bucket_len = guard.origins.get(&key).map_or(0, VecDeque::len);
        if bucket_len >= MAX_IDLE_CONNS_PER_ORIGIN {
            return;
        }
        if guard.total_idle >= MAX_TOTAL_IDLE_CONNS {
            guard.evict_oldest_one();
        }
        guard.origins.entry(key).or_default().push_back(PooledConn {
            sender,
            returned_at: now,
        });
        guard.total_idle += 1;
    }
}

type ReturnConn = (PoolKey, http1::SendRequest<Full<Bytes>>);

struct PooledResponse {
    response: http::Response<Incoming>,
    return_conn: Option<ReturnConn>,
}

impl PooledResponse {
    fn into_parts(self) -> (http::Response<Incoming>, Option<ReturnConn>) {
        (self.response, self.return_conn)
    }

    fn recycle_if_drained(self, pool: &ConnPool) {
        let drained = self.response.body().is_end_stream();
        drop(self.response);
        if drained {
            if let Some((key, sender)) = self.return_conn {
                pool.put(key, sender);
            }
        }
    }
}

struct RedirectResponse {
    pooled: PooledResponse,
    crossed_origin: bool,
}

enum SendAttemptErr {
    Retryable(Error),
    Fatal(Error),
}

impl SendAttemptErr {
    fn into_error(self) -> Error {
        match self {
            Self::Retryable(err) | Self::Fatal(err) => err,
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
        // Public fields and the builder also allow callers to supply entries directly.
        for registry in &config.insecure_registries {
            if config.allow_non_loopback_insecure {
                validate_insecure_authority(registry)?;
            } else {
                loopback_addresses(registry)?;
            }
        }
        let mut root_store =
            RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if config.load_host_root_certs {
            load_host_root_certs_into(&mut root_store);
        }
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

    fn recycle_conn(&self, conn: Option<ReturnConn>) {
        if let Some((key, sender)) = conn {
            self.conn_pool.put(key, sender);
        }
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

        let (pooled, auth) = self
            .request_with_auth_and_redirects(
                Method::GET,
                &url,
                image.registry(),
                image.repository(),
                Some(MANIFEST_ACCEPT_HEADER),
            )
            .await?;
        let (resp, return_conn) = pooled.into_parts();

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
        self.recycle_conn(return_conn);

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
    /// client **without downloading it**: sends an OCI Distribution `HEAD`
    /// request (falling back to `GET` only on `405 Method Not Allowed` /
    /// `501 Not Implemented`), authenticated identically to a real blob fetch
    /// (anonymous first, then the selected credential on a challenge).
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
        match self
            .request_with_auth_and_redirects(
                Method::HEAD,
                &url,
                image.registry(),
                image.repository(),
                None,
            )
            .await
        {
            Ok((pooled, auth)) => {
                // RFC 9112: HEAD responses carry no body; drop response then reuse connection.
                let (resp, return_conn) = pooled.into_parts();
                drop(resp);
                self.recycle_conn(return_conn);
                Ok(auth)
            }
            Err(err)
                if matches!(
                    err.kind(),
                    crate::error::ErrorKind::RegistryStatus {
                        status: 405 | 501,
                        ..
                    }
                ) =>
            {
                let (pooled, auth) = self
                    .request_with_auth_and_redirects(
                        Method::GET,
                        &url,
                        image.registry(),
                        image.repository(),
                        None,
                    )
                    .await?;
                pooled.recycle_if_drained(&self.conn_pool);
                Ok(auth)
            }
            Err(err) => Err(err),
        }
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
        let (pooled, auth) = self
            .request_with_auth_and_redirects(
                Method::GET,
                &url,
                image.registry(),
                image.repository(),
                None,
            )
            .await?;
        let (resp, return_conn) = pooled.into_parts();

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
        let mut reached_eof = false;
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
                reached_eof = true;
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
        // Drop `body` before returning the HTTP/1.1 connection to the pool so
        // hyper observes body completion cleanly; recycle ONLY on clean EOF.
        drop(body);
        if reached_eof && stream_err.is_none() {
            self.recycle_conn(return_conn);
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
    ) -> Result<(PooledResponse, PullAuthOutcome)> {
        let err_timeout = safe_timeout_duration(self.config.request_timeout);

        // Attempt 1: send without auth (or challenge-response on 401).
        let first = self
            .send_following_redirects_with_retry(method.clone(), url, accept, None)
            .await?;

        if first.pooled.response.status().is_success() {
            // Served without any credential being sent.
            return Ok((first.pooled, PullAuthOutcome::Anonymous));
        }
        if first.pooled.response.status() != StatusCode::UNAUTHORIZED {
            return Err(response_status_error(first.pooled.response, url, err_timeout).await);
        }

        let www_auth_headers: Vec<String> = first
            .pooled
            .response
            .headers()
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
            .collect();
        if www_auth_headers.is_empty() {
            return Err(response_status_error(first.pooled.response, url, err_timeout).await);
        }
        let crossed_origin = first.crossed_origin;
        first.pooled.recycle_if_drained(&self.conn_pool);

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
            .send_following_redirects_with_retry(method.clone(), url, accept, Some(&auth_header))
            .await?;
        if second.pooled.response.status().is_success() {
            return Ok((second.pooled, outcome));
        }

        // If a cached Bearer token was rejected with 401, invalidate and refresh once.
        if second.pooled.response.status() == StatusCode::UNAUTHORIZED {
            if let Some((bearer, cred_fp)) = used_bearer_cache {
                second.pooled.recycle_if_drained(&self.conn_pool);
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
                    .send_following_redirects_with_retry(method, url, accept, Some(&retry_auth))
                    .await?;
                if third.pooled.response.status().is_success() {
                    return Ok((third.pooled, outcome));
                }
                return Err(response_status_error(third.pooled.response, url, err_timeout).await);
            }
        }

        Err(response_status_error(second.pooled.response, url, err_timeout).await)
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
        if cache_result {
            self.token_cache
                .insert(registry, cred_fp, challenge.clone(), token.clone(), ttl);
        }
        Ok(token)
    }

    async fn send_following_redirects_with_retry(
        &self,
        method: Method,
        initial_url: &str,
        accept: Option<&str>,
        initial_auth: Option<&str>,
    ) -> Result<RedirectResponse> {
        let max_retries = if is_idempotent_method(&method) {
            self.config.max_retries
        } else {
            0
        };
        let base_delay = safe_timeout_duration(self.config.retry_base_delay);
        let max_delay = safe_timeout_duration(self.config.retry_max_delay);

        for attempt in 0..=max_retries {
            match self
                .send_following_redirects_once(method.clone(), initial_url, accept, initial_auth)
                .await
            {
                Ok(rr) => {
                    let status = rr.pooled.response.status();
                    if is_retryable_status(status) && attempt < max_retries {
                        let delay = retry_after_delay(&rr.pooled.response, max_delay)
                            .unwrap_or_else(|| retry_backoff_delay(attempt, base_delay, max_delay));
                        // Drop the error response before backing off; never pool non-2xx sockets.
                        drop(rr);
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Ok(rr);
                }
                Err(SendAttemptErr::Retryable(_)) if attempt < max_retries => {
                    let delay = retry_backoff_delay(attempt, base_delay, max_delay);
                    tokio::time::sleep(delay).await;
                }
                Err(err) => return Err(err.into_error()),
            }
        }

        Err(Error::http("retry loop", "retry attempts exhausted"))
    }

    async fn send_following_redirects_once(
        &self,
        method: Method,
        initial_url: &str,
        accept: Option<&str>,
        initial_auth: Option<&str>,
    ) -> core::result::Result<RedirectResponse, SendAttemptErr> {
        let initial_parsed = ParsedUrl::parse(initial_url).map_err(SendAttemptErr::Fatal)?;
        let mut current_parsed = initial_parsed.clone();
        let mut current_auth = initial_auth.map(ToOwned::to_owned);
        let mut crossed_origin = false;

        for hop in 0..=self.config.max_redirects {
            let pooled = self
                .send_single_request_pooled(
                    method.clone(),
                    &current_parsed,
                    accept,
                    current_auth.as_deref(),
                    None,
                )
                .await?;

            if is_redirect_status(pooled.response.status()) {
                if hop == self.config.max_redirects {
                    return Err(SendAttemptErr::Fatal(Error::http(
                        "follow redirect",
                        format!("exceeded max redirects ({})", self.config.max_redirects),
                    )));
                }
                let Some(loc_raw) = pooled
                    .response
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned)
                else {
                    return Err(SendAttemptErr::Fatal(Error::http(
                        "follow redirect",
                        "redirect response missing valid `Location` header",
                    )));
                };
                pooled.recycle_if_drained(&self.conn_pool);

                let next_url = resolve_redirect_url(&current_parsed, &loc_raw)
                    .map_err(SendAttemptErr::Fatal)?;
                let next_parsed = ParsedUrl::parse(&next_url).map_err(SendAttemptErr::Fatal)?;

                // Once a redirect chain reaches HTTPS, even an explicitly
                // listed loopback HTTP destination would be a downgrade.
                if current_parsed.is_https && !next_parsed.is_https {
                    return Err(SendAttemptErr::Fatal(Error::http(
                        "follow redirect",
                        format!(
                            "refusing HTTPS->HTTP redirect downgrade from `{}` to `{}`",
                            current_parsed.host_header(),
                            next_parsed.host_header()
                        ),
                    )));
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
                pooled,
                crossed_origin,
            });
        }

        Err(SendAttemptErr::Fatal(Error::http(
            "follow redirect",
            "redirect loop exhausted",
        )))
    }

    async fn send_single_request_pooled(
        &self,
        method: Method,
        target: &ParsedUrl,
        accept: Option<&str>,
        authorization: Option<&str>,
        body_payload: Option<(&str, Bytes)>,
    ) -> core::result::Result<PooledResponse, SendAttemptErr> {
        let connect_timeout = safe_timeout_duration(self.config.connect_timeout);
        let request_timeout = safe_timeout_duration(self.config.request_timeout);
        let pool_key = PoolKey::from_url(target);

        let connect_addr = format!("{}:{}", target.host, target.port);
        // Check every plaintext hop, including redirects, token requests, and pooled reuse.
        // Keep the requested Host header but bypass name resolution for HTTP.
        let addresses = if target.is_https {
            None
        } else {
            let loopback_default =
                self.config.allow_loopback_http_by_default && is_loopback_authority(&connect_addr);
            if (!target.explicit_port && !loopback_default)
                || !self.config.is_insecure(&connect_addr)
            {
                return Err(SendAttemptErr::Fatal(Error::http(
                    "registry request",
                    "HTTP destination is not explicitly allowed by --insecure-registry",
                )));
            }
            if self.config.allow_non_loopback_insecure {
                if let Ok(addrs) = loopback_addresses(&connect_addr) {
                    Some(addrs)
                } else {
                    validate_insecure_authority(&connect_addr).map_err(SendAttemptErr::Fatal)?;
                    None
                }
            } else {
                Some(loopback_addresses(&connect_addr).map_err(SendAttemptErr::Fatal)?)
            }
        };

        // Reuse an idle keep-alive connection for idempotent requests when one is ready.
        // If a pooled connection was closed by the server while idle, discard it and
        // transparently fall through to dialing a fresh connection once.
        if is_idempotent_method(&method) {
            while let Some(mut sender) = self.conn_pool.take(&pool_key) {
                if !matches!(
                    tokio::time::timeout(request_timeout, sender.ready()).await,
                    Ok(Ok(()))
                ) {
                    continue;
                }
                let req = build_http_request(
                    method.clone(),
                    target,
                    accept,
                    authorization,
                    body_payload.as_ref().map(|(ct, b)| (*ct, b.clone())),
                )
                .map_err(SendAttemptErr::Fatal)?;
                match tokio::time::timeout(request_timeout, sender.send_request(req)).await {
                    Ok(Ok(response)) => {
                        let return_conn =
                            response_allows_keep_alive(&response).then_some((pool_key, sender));
                        return Ok(PooledResponse {
                            response,
                            return_conn,
                        });
                    }
                    // Stale keep-alive connection closed mid-write: redial a fresh socket.
                    Ok(Err(_)) => break,
                    Err(elapsed) => {
                        return Err(SendAttemptErr::Fatal(Error::http(
                            "HTTP request",
                            format!("timed out waiting for response headers: {elapsed}"),
                        )));
                    }
                }
            }
        }

        let req = build_http_request(method, target, accept, authorization, body_payload)
            .map_err(SendAttemptErr::Fatal)?;
        let mut sender = Box::pin(self.dial_http1_sender(
            target,
            &connect_addr,
            addresses.as_deref(),
            connect_timeout,
            request_timeout,
        ))
        .await?;
        let response = tokio::time::timeout(request_timeout, sender.send_request(req))
            .await
            .map_err(|elapsed| {
                SendAttemptErr::Fatal(Error::http(
                    "HTTP request",
                    format!("timed out waiting for response headers: {elapsed}"),
                ))
            })?
            .map_err(|err| classify_hyper_send_error("HTTP send_request", &err))?;
        let return_conn = response_allows_keep_alive(&response).then_some((pool_key, sender));
        Ok(PooledResponse {
            response,
            return_conn,
        })
    }

    async fn dial_http1_sender(
        &self,
        target: &ParsedUrl,
        connect_addr: &str,
        addresses: Option<&[SocketAddr]>,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> core::result::Result<http1::SendRequest<Full<Bytes>>, SendAttemptErr> {
        let connect = async {
            match addresses {
                Some(loopback) => TcpStream::connect(loopback).await,
                None => TcpStream::connect(connect_addr).await,
            }
        };
        let tcp = tokio::time::timeout(connect_timeout, connect)
            .await
            .map_err(|elapsed| {
                SendAttemptErr::Fatal(Error::http(
                    "TCP connect",
                    format!("timed out connecting to {connect_addr}: {elapsed}"),
                ))
            })?
            .map_err(|err| {
                let retryable = is_retryable_io_error(&err);
                let http_err =
                    Error::http(format!("TCP connect to {connect_addr}"), err.to_string());
                if retryable {
                    SendAttemptErr::Retryable(http_err)
                } else {
                    SendAttemptErr::Fatal(http_err)
                }
            })?;
        // Best-effort latency optimization; HTTP/1.1 I/O works even if TCP_NODELAY fails.
        drop(tcp.set_nodelay(true));

        if target.is_https {
            let server_name =
                ServerName::try_from(target.tls_server_name().to_owned()).map_err(|err| {
                    SendAttemptErr::Fatal(Error::http("TLS server name", err.to_string()))
                })?;
            let connector = TlsConnector::from(Arc::clone(&self.tls_config));
            let tls_stream = Box::pin(tokio::time::timeout(
                connect_timeout,
                connector.connect(server_name, tcp),
            ))
            .await
            .map_err(|elapsed| {
                SendAttemptErr::Fatal(Error::http(
                    "TLS handshake",
                    format!("timed out on {}: {elapsed}", target.host),
                ))
            })?
            .map_err(|err| {
                SendAttemptErr::Fatal(Error::http(
                    format!("TLS handshake with {}", target.host),
                    err.to_string(),
                ))
            })?;

            Box::pin(handshake_http1(TokioIo::new(tls_stream), request_timeout)).await
        } else {
            Box::pin(handshake_http1(TokioIo::new(tcp), request_timeout)).await
        }
    }
}

fn build_http_request(
    method: Method,
    target: &ParsedUrl,
    accept: Option<&str>,
    authorization: Option<&str>,
    body_payload: Option<(&str, Bytes)>,
) -> Result<Request<Full<Bytes>>> {
    let host_header = target.host_header();
    let mut builder = Request::builder()
        .method(method)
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

fn is_idempotent_method(method: &Method) -> bool {
    *method == Method::GET || *method == Method::HEAD
}

fn is_retryable_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::TOO_MANY_REQUESTS
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
    )
}

fn is_retryable_io_error(err: &std::io::Error) -> bool {
    use std::io::ErrorKind as IoKind;
    matches!(
        err.kind(),
        IoKind::ConnectionRefused
            | IoKind::ConnectionReset
            | IoKind::ConnectionAborted
            | IoKind::BrokenPipe
            | IoKind::UnexpectedEof
            | IoKind::Interrupted
    )
}

fn classify_hyper_send_error(context: &str, err: &hyper::Error) -> SendAttemptErr {
    let http_err = Error::http(context, err.to_string());
    if err.is_closed() || err.is_incomplete_message() {
        SendAttemptErr::Retryable(http_err)
    } else {
        SendAttemptErr::Fatal(http_err)
    }
}

fn response_allows_keep_alive(resp: &http::Response<Incoming>) -> bool {
    let mut saw_keep_alive = false;
    for val in resp.headers().get_all(CONNECTION) {
        let Ok(s) = val.to_str() else {
            return false;
        };
        for token in s.split(',').map(str::trim) {
            if token.eq_ignore_ascii_case("close") {
                return false;
            }
            if token.eq_ignore_ascii_case("keep-alive") {
                saw_keep_alive = true;
            }
        }
    }
    resp.version() == Version::HTTP_11 || saw_keep_alive
}

fn retry_after_delay(resp: &http::Response<Incoming>, max_delay: Duration) -> Option<Duration> {
    let raw = resp.headers().get(RETRY_AFTER)?.to_str().ok()?.trim();
    let secs: u64 = raw.parse().ok()?;
    Some(Duration::from_secs(secs).min(max_delay))
}

fn retry_backoff_delay(attempt: usize, base: Duration, max: Duration) -> Duration {
    if base.is_zero() || max.is_zero() {
        return Duration::ZERO;
    }
    let shift = u32::try_from(attempt.min(10)).unwrap_or(10);
    let factor = 1u32 << shift;
    let exp = base.saturating_mul(factor).min(max);
    // Apply lightweight ±25% jitter using monotonic counter + subsec nanos (zero extra deps).
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0u64, |d| u64::from(d.subsec_nanos()));
    let seq = RETRY_JITTER_SEQ.fetch_add(1, Ordering::Relaxed);
    let mix = nanos
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(seq.wrapping_mul(1_442_695_040_888_963_407));
    // Map to [75%, 125%] of `exp`, clamped to `max`.
    let pct = 75 + (mix % 51);
    let exp_ms = u64::try_from(exp.as_millis()).unwrap_or(u64::MAX);
    let jittered_ms = exp_ms.saturating_mul(pct) / 100;
    Duration::from_millis(jittered_ms).min(max)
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

async fn handshake_http1<IO>(
    io: IO,
    timeout: Duration,
) -> core::result::Result<http1::SendRequest<Full<Bytes>>, SendAttemptErr>
where
    IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let safe_to = safe_timeout_duration(timeout);
    let (sender, conn) = tokio::time::timeout(safe_to, http1::handshake(io))
        .await
        .map_err(|elapsed| {
            SendAttemptErr::Fatal(Error::http(
                "HTTP/1.1 handshake",
                format!("timed out during HTTP/1.1 handshake: {elapsed}"),
            ))
        })?
        .map_err(|err| classify_hyper_send_error("HTTP/1.1 handshake", &err))?;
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
    let (tmp_guard, file) = store.create_temp_file("blob")?;
    let mut writer = BufWriter::with_capacity(BLOB_WRITE_BUFFER_BYTES, file);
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
        writer.write_all(&chunk).map_err(|err| {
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

    let file = writer.into_inner().map_err(|err| {
        Error::io(
            format!("flush temp blob {}", tmp_guard.path().display()),
            err.into_error(),
        )
    })?;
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

    fn tls_server_name(&self) -> &str {
        self.host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&self.host)
    }

    fn host_header(&self) -> String {
        let default_port = if self.is_https { 443 } else { 80 };
        if self.explicit_port && (!self.is_https || self.port != default_port) {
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
    fn plaintext_registry_targets_are_numeric_loopback_only() {
        assert_eq!(
            loopback_addresses("localhost:80").unwrap(),
            [
                SocketAddr::from((Ipv4Addr::LOCALHOST, 80)),
                SocketAddr::from((Ipv6Addr::LOCALHOST, 80))
            ]
        );
        for host in ["127.1.2.3:1234", "[::1]:65535"] {
            assert_eq!(
                loopback_addresses(host).unwrap(),
                [host.parse::<SocketAddr>().unwrap()]
            );
        }
        for bad in [
            "registry.example:80",
            "localhost",
            "[::]:80",
            "localhost:0",
            "127.0.0.1:+2",
            "localhost:00080",
        ] {
            assert!(
                RegistryClient::new(RegistryConfig::default().with_insecure_registry(bad)).is_err()
            );
        }
    }

    #[test]
    fn loopback_http_default_recognizes_only_loopback_authorities() {
        for ok in [
            "localhost",
            "localhost:5000",
            "127.0.0.1",
            "127.1.2.3:1234",
            "[::1]",
            "[::1]:65535",
        ] {
            assert!(is_loopback_authority(ok), "{ok}");
        }
        for bad in [
            "",
            "registry.example:80",
            "10.0.0.1:5000",
            "localhost:",
            "localhost:0",
            "localhost:00080",
            "[::]:80",
            "[::1]:",
        ] {
            assert!(!is_loopback_authority(bad), "{bad}");
        }
        assert!(!RegistryConfig::default().is_insecure("localhost:5000"));
        let cfg = RegistryConfig::default().with_loopback_http_by_default();
        assert!(RegistryClient::new(cfg.clone()).is_ok());
        assert!(cfg.is_insecure("localhost:5000"));
        assert!(cfg.is_insecure("[::1]:5000"));
        assert!(cfg.is_insecure("127.0.0.1:5000"));
        assert!(!cfg.is_insecure("registry.example:5000"));
    }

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

    #[test]
    fn lan_insecure_registry_opt_in_and_pem_ca_parser() {
        let cfg = RegistryConfig::for_insecure_http(&["10.0.0.5:5000".to_owned()]).unwrap();
        assert!(cfg.allow_non_loopback_insecure);
        assert!(RegistryClient::new(cfg).is_ok());

        let cfg2 = RegistryConfig::default().with_lan_insecure_registry("registry.internal:5000");
        assert!(RegistryClient::new(cfg2).is_ok());

        assert!(RegistryConfig::for_insecure_http(&["registry.internal".to_owned()]).is_err());

        let pem = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n\
                   -----BEGIN CERTIFICATE-----\nBAUG\n-----END CERTIFICATE-----\n";
        assert_eq!(
            parse_pem_certificates(pem),
            vec![vec![1, 2, 3], vec![4, 5, 6]]
        );
    }
}
