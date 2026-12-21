//! Remote Kubernetes client configuration, kubeconfig YAML loading, and
//! in-cluster ServiceAccount discovery.

use core::fmt;
use core::time::Duration;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use rk_client_api::{ClientError, ContentFormat, Identity};
use tokio::io::AsyncReadExt as _;
use zeroize::Zeroizing;

/// Default directory holding mounted in-cluster ServiceAccount credentials.
pub const DEFAULT_SERVICE_ACCOUNT_DIR: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
/// Default HTTP `User-Agent` sent when `RequestContext::user_agent` is empty.
pub const DEFAULT_USER_AGENT: &str = "rustkube-client/0.0.1";
/// Default HTTP/2 initial per-stream flow-control window (`1 MiB`).
pub const DEFAULT_HTTP2_INITIAL_STREAM_WINDOW_SIZE: u32 = 1024 * 1024;
/// Default HTTP/2 initial connection flow-control window (`4 MiB`).
pub const DEFAULT_HTTP2_INITIAL_CONNECTION_WINDOW_SIZE: u32 = 4 * 1024 * 1024;
/// Default maximum unary response body size (64 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// Default maximum single watch frame size (16 MiB, matching `rk-wire`).
pub const DEFAULT_MAX_WATCH_FRAME_BYTES: usize = rk_wire::watch::DEFAULT_MAX_FRAME;
/// Default reload TTL for bearer token files (60 seconds).
pub const DEFAULT_TOKEN_RELOAD_INTERVAL: Duration = Duration::from_secs(60);
/// Default reload check interval for mTLS client certificate/key files (5 seconds).
pub const DEFAULT_CERT_RELOAD_INTERVAL: Duration = Duration::from_secs(5);
/// Maximum accepted bearer token file size (64 KiB).
pub(crate) const MAX_TOKEN_FILE_BYTES: usize = 64 * 1024;
/// Maximum accepted PEM/DER certificate or private-key file size (512 KiB).
pub(crate) const MAX_CERT_MATERIAL_BYTES: usize = 512 * 1024;
/// Maximum accepted in-cluster namespace file size (4 KiB).
const MAX_NAMESPACE_FILE_BYTES: usize = 4 * 1024;
/// Maximum kubeconfig YAML document size (4 MiB).
const MAX_KUBECONFIG_BYTES: usize = 4 * 1024 * 1024;

/// Preferred wire encoding negotiated with the remote Kubernetes API server.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum WirePreference {
    /// Prefer native Kubernetes `k8s\0` Protobuf with JSON fallback
    /// (`Accept: application/vnd.kubernetes.protobuf,application/json;q=0.9`).
    #[default]
    ProtobufPreferred,
    /// Strictly speak JSON (`Accept: application/json`), e.g. for CRDs or JSON-only servers.
    JsonOnly,
}

const _: () = assert!(core::mem::size_of::<WirePreference>() == 1);

impl WirePreference {
    /// `Accept` header value for unary and watch requests.
    #[inline]
    #[must_use]
    pub const fn accept_header(self) -> &'static str {
        match self {
            Self::ProtobufPreferred => "application/vnd.kubernetes.protobuf,application/json;q=0.9",
            Self::JsonOnly => rk_client_api::MEDIA_TYPE_JSON,
        }
    }

    /// Preferred [`ContentFormat`] for encoding outgoing typed objects.
    #[inline]
    #[must_use]
    pub const fn preferred_content_format(self) -> ContentFormat {
        match self {
            Self::ProtobufPreferred => ContentFormat::Protobuf,
            Self::JsonOnly => ContentFormat::Json,
        }
    }
}

/// Server TLS certificate verification trust anchor configuration.
#[derive(Clone, Default)]
pub enum CaTrust {
    /// Verify the API server certificate against Mozilla WebPKI root certificates.
    #[default]
    WebPkiRoots,
    /// Verify against an inline PEM-encoded CA certificate bundle.
    Pem(Vec<u8>),
    /// Verify against one or more inline DER-encoded CA certificates.
    Der(Vec<Vec<u8>>),
    /// Load a PEM or DER CA bundle from disk.
    File(PathBuf),
    /// Disable TLS server certificate verification (**unsafe; tests/dev only**).
    InsecureSkipVerify,
}

impl fmt::Debug for CaTrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WebPkiRoots => f.write_str("CaTrust::WebPkiRoots"),
            Self::Pem(b) => f
                .debug_tuple("CaTrust::Pem")
                .field(&format_args!("{} bytes", b.len()))
                .finish(),
            Self::Der(certs) => f
                .debug_tuple("CaTrust::Der")
                .field(&format_args!("{} cert(s)", certs.len()))
                .finish(),
            Self::File(path) => f.debug_tuple("CaTrust::File").field(path).finish(),
            Self::InsecureSkipVerify => f.write_str("CaTrust::InsecureSkipVerify"),
        }
    }
}

/// Caller-supplied check of the exact client-certificate material the
/// transport is about to present (see
/// [`RemoteClientConfig::with_client_cert_validator`]).
///
/// It receives the certificate bytes exactly as read: the PEM (or raw DER)
/// file contents for [`ClientCertSource::Files`] /
/// [`ClientCertSource::InlinePem`], or the leaf DER for
/// [`ClientCertSource::InlineDer`]. An `Err` refuses that credential: the
/// client is never built with it, and a rotated credential that fails is
/// never installed (requests fail closed until a passing credential is on
/// disk again).
pub type ClientCertValidator = Arc<dyn Fn(&[u8]) -> Result<(), String> + Send + Sync>;

/// Client X.509 certificate and private key source for mTLS authentication.
#[derive(Clone)]
pub enum ClientCertSource {
    /// Inline PEM-encoded client certificate chain and private key.
    InlinePem {
        /// PEM-encoded client certificate chain.
        cert_pem: Vec<u8>,
        /// PEM-encoded private key (PKCS#8, SEC1 EC, or PKCS#1 RSA; zeroized on drop).
        key_pem: Zeroizing<Vec<u8>>,
    },
    /// Inline DER-encoded client certificate chain and private key.
    InlineDer {
        /// DER-encoded client certificates (leaf first).
        cert_chain_der: Vec<Vec<u8>>,
        /// DER-encoded PKCS#8 private key (zeroized on drop).
        key_der: Zeroizing<Vec<u8>>,
    },
    /// File paths on disk checked periodically and hot-reloaded on rotation.
    Files {
        /// Path to the client certificate PEM/DER file.
        cert_path: PathBuf,
        /// Path to the client private key PEM/DER file.
        key_path: PathBuf,
        /// Minimum interval between disk checks for rotated credentials.
        reload_interval: Duration,
        /// Private credential files (e.g. a node agent's own key): EVERY
        /// read and reload refuses a symlink (`O_NOFOLLOW`), anything but a
        /// regular file, and any group/other permission bit
        /// ([`ClientCertSource::Files`] built by
        /// [`RemoteClientConfig::with_private_client_cert_files`]).
        private: bool,
    },
}

impl fmt::Debug for ClientCertSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InlinePem { cert_pem, .. } => f
                .debug_struct("ClientCertSource::InlinePem")
                .field("cert_pem_bytes", &cert_pem.len())
                .field("key_pem", &"[REDACTED]")
                .finish(),
            Self::InlineDer { cert_chain_der, .. } => f
                .debug_struct("ClientCertSource::InlineDer")
                .field("cert_count", &cert_chain_der.len())
                .field("key_der", &"[REDACTED]")
                .finish(),
            Self::Files {
                cert_path,
                key_path,
                reload_interval,
                private,
            } => f
                .debug_struct("ClientCertSource::Files")
                .field("cert_path", cert_path)
                .field("key_path", key_path)
                .field("reload_interval", reload_interval)
                .field("private", private)
                .finish(),
        }
    }
}

/// Bearer token credential source (static secret or auto-reloading file).
#[derive(Clone)]
pub enum TokenSource {
    /// Static bearer token held in zeroizing memory.
    Static(Zeroizing<String>),
    /// Token file (e.g. `/var/run/secrets/kubernetes.io/serviceaccount/token`)
    /// reloaded automatically whenever `reload_interval` expires.
    File {
        /// Path to the UTF-8 bearer token file.
        path: PathBuf,
        /// Cache TTL before re-reading the file from disk.
        reload_interval: Duration,
    },
}

impl fmt::Debug for TokenSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Static(_) => f
                .debug_tuple("TokenSource::Static")
                .field(&"[REDACTED]")
                .finish(),
            Self::File {
                path,
                reload_interval,
            } => f
                .debug_struct("TokenSource::File")
                .field("path", path)
                .field("reload_interval", reload_interval)
                .finish(),
        }
    }
}

/// Client authentication strategy presented to the API server.
#[derive(Clone, Debug, Default)]
pub enum ClientAuth {
    /// Unauthenticated (anonymous) requests.
    #[default]
    None,
    /// HTTP `Authorization: Bearer <token>` authentication.
    Bearer(TokenSource),
    /// Mutual TLS client certificate authentication.
    Mtls(ClientCertSource),
    /// Both mutual TLS client certificate and HTTP bearer token authentication.
    MtlsAndBearer {
        /// Client certificate and key for TLS handshake.
        mtls: ClientCertSource,
        /// Bearer token for `Authorization` header.
        bearer: TokenSource,
    },
}

/// Distinct timeout and HTTP/2 keepalive settings for unary RPCs vs watch streams.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct TimeoutConfig {
    /// TCP + TLS handshake timeout.
    pub connect_timeout: Duration,
    /// End-to-end timeout for unary requests (`get`, `list`, `create`, `update`,
    /// `patch`, `delete`, subresources) and initial watch response headers.
    pub request_timeout: Duration,
    /// Idle read timeout between consecutive chunks/frames on an open watch stream.
    pub watch_idle_timeout: Option<Duration>,
    /// HTTP/2 PING keepalive interval.
    pub http2_keep_alive_interval: Option<Duration>,
    /// HTTP/2 PING keepalive response timeout.
    pub http2_keep_alive_timeout: Duration,
    /// Idle connection pool eviction timeout.
    pub pool_idle_timeout: Duration,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            watch_idle_timeout: Some(Duration::from_secs(330)),
            http2_keep_alive_interval: Some(Duration::from_secs(30)),
            http2_keep_alive_timeout: Duration::from_secs(20),
            pool_idle_timeout: Duration::from_secs(90),
        }
    }
}

/// Configuration for [`crate::RemoteClient`].
#[derive(Clone)]
pub struct RemoteClientConfig {
    /// Base API server URL (`https://...` or `http://...` for local tests).
    pub server_url: String,
    /// Server TLS certificate trust anchor.
    pub ca_trust: CaTrust,
    /// Optional TLS SNI / server-name verification override (`cluster.tls-server-name`).
    pub tls_server_name: Option<String>,
    /// Explicit test/dev opt-in allowing bearer tokens over non-loopback `http://`.
    ///
    /// Defaults to `false`; mTLS over `http://` is always forbidden regardless of this flag.
    pub allow_insecure_http_bearer: bool,
    /// Client authentication credentials (mTLS and/or bearer token).
    pub auth: ClientAuth,
    /// Wire encoding preference (`ProtobufPreferred` by default).
    pub wire_format: WirePreference,
    /// Optional default impersonation identity (overridden by `RequestContext::impersonate`).
    pub default_impersonate: Option<Identity>,
    /// Default HTTP `User-Agent` header when `RequestContext::user_agent` is empty.
    pub default_user_agent: String,
    /// Optional default namespace extracted from kubeconfig context.
    pub default_namespace: Option<String>,
    /// Connection, unary request, watch idle, and HTTP/2 keepalive timeouts.
    pub timeouts: TimeoutConfig,
    /// Maximum buffered unary response body size in bytes (DoS protection).
    pub max_response_bytes: usize,
    /// Maximum watch frame size in bytes (DoS protection).
    pub max_watch_frame_bytes: usize,
    /// Optional check of the client certificate run on the initial load AND
    /// on EVERY hot reload of rotated [`ClientCertSource::Files`], before the
    /// replacement TLS pool is built (e.g. a node agent pinning its
    /// `system:node:<name>` identity so a rotated admin pair is refused).
    pub client_cert_validator: Option<ClientCertValidator>,
    /// Opt-in outbound `Content-Encoding: zstd` compression for request bodies
    /// (disabled by default for stock Kubernetes apiserver compatibility;
    /// enable for RustKube-to-RustKube connections).
    pub request_zstd: bool,
    /// HTTP/2 initial per-stream flow-control window in bytes.
    pub http2_initial_stream_window_size: u32,
    /// HTTP/2 initial connection flow-control window in bytes.
    pub http2_initial_connection_window_size: u32,
}

impl fmt::Debug for RemoteClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteClientConfig")
            .field("server_url", &sanitize_url_for_display(&self.server_url))
            .field("ca_trust", &self.ca_trust)
            .field("tls_server_name", &self.tls_server_name)
            .field(
                "allow_insecure_http_bearer",
                &self.allow_insecure_http_bearer,
            )
            .field("auth", &self.auth)
            .field("wire_format", &self.wire_format)
            .field("default_impersonate", &self.default_impersonate)
            .field("default_user_agent", &self.default_user_agent)
            .field("default_namespace", &self.default_namespace)
            .field("timeouts", &self.timeouts)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("max_watch_frame_bytes", &self.max_watch_frame_bytes)
            .field(
                "client_cert_validator",
                &self.client_cert_validator.is_some(),
            )
            .field("request_zstd", &self.request_zstd)
            .finish()
    }
}

impl RemoteClientConfig {
    /// Creates a new configuration targeting `server_url` (`https://` or `http://`).
    pub fn new(server_url: impl Into<String>) -> Result<Self, ClientError> {
        let server_url = normalize_server_url(&server_url.into())?;
        Ok(Self {
            server_url,
            ca_trust: CaTrust::WebPkiRoots,
            tls_server_name: None,
            allow_insecure_http_bearer: false,
            auth: ClientAuth::None,
            wire_format: WirePreference::ProtobufPreferred,
            default_impersonate: None,
            default_user_agent: DEFAULT_USER_AGENT.to_owned(),
            default_namespace: None,
            timeouts: TimeoutConfig::default(),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_watch_frame_bytes: DEFAULT_MAX_WATCH_FRAME_BYTES,
            client_cert_validator: None,
            request_zstd: false,
            http2_initial_stream_window_size: DEFAULT_HTTP2_INITIAL_STREAM_WINDOW_SIZE,
            http2_initial_connection_window_size: DEFAULT_HTTP2_INITIAL_CONNECTION_WINDOW_SIZE,
        })
    }

    /// Overrides the HTTP/2 initial stream and connection flow-control window sizes.
    #[must_use]
    pub fn with_http2_windows(mut self, stream_window: u32, conn_window: u32) -> Self {
        self.http2_initial_stream_window_size = stream_window.max(65_535);
        self.http2_initial_connection_window_size =
            conn_window.max(self.http2_initial_stream_window_size);
        self
    }

    /// Configures an inline PEM CA certificate bundle.
    #[must_use]
    pub fn with_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.ca_trust = CaTrust::Pem(pem.into());
        self
    }

    /// Configures inline DER CA certificates.
    #[must_use]
    pub fn with_ca_der(mut self, certs_der: Vec<Vec<u8>>) -> Self {
        self.ca_trust = CaTrust::Der(certs_der);
        self
    }

    /// Configures a CA bundle file path.
    #[must_use]
    pub fn with_ca_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.ca_trust = CaTrust::File(path.into());
        self
    }

    /// Overrides the TLS SNI and server certificate verification name
    /// (equivalent to kubeconfig `cluster.tls-server-name`).
    #[must_use]
    pub fn with_tls_server_name(mut self, server_name: impl Into<String>) -> Self {
        let name = server_name.into();
        self.tls_server_name = (!name.is_empty()).then_some(name);
        self
    }

    /// Explicitly opts into allowing bearer tokens over non-loopback `http://`
    /// URLs (**unsafe; tests/dev only**).
    ///
    /// Mutual TLS (`ClientAuth::Mtls` / `MtlsAndBearer`) is always rejected on
    /// plaintext `http://` regardless of this flag.
    #[must_use]
    pub fn with_allow_insecure_http_bearer(mut self, allow: bool) -> Self {
        self.allow_insecure_http_bearer = allow;
        self
    }

    /// Explicitly opts into skipping TLS server certificate verification (tests/dev only).
    ///
    /// Passing `false` when currently set to [`CaTrust::InsecureSkipVerify`]
    /// restores [`CaTrust::WebPkiRoots`].
    #[must_use]
    pub fn with_insecure_skip_tls_verify(mut self, insecure: bool) -> Self {
        if insecure {
            self.ca_trust = CaTrust::InsecureSkipVerify;
        } else if matches!(self.ca_trust, CaTrust::InsecureSkipVerify) {
            self.ca_trust = CaTrust::WebPkiRoots;
        }
        self
    }

    /// Enables or disables opt-in outbound `Content-Encoding: zstd` compression
    /// on request bodies (disabled by default for stock Kubernetes apiserver
    /// compatibility).
    #[must_use]
    pub const fn with_request_zstd(mut self, enabled: bool) -> Self {
        self.request_zstd = enabled;
        self
    }

    /// Configures a static bearer token (wrapped in `Zeroizing`).
    #[must_use]
    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        let src = TokenSource::Static(Zeroizing::new(token.into()));
        self.auth = combine_bearer(self.auth, src);
        self
    }

    /// Configures a live-reloading bearer token file.
    #[must_use]
    pub fn with_bearer_token_file(
        mut self,
        path: impl Into<PathBuf>,
        reload_interval: Duration,
    ) -> Self {
        let src = TokenSource::File {
            path: path.into(),
            reload_interval,
        };
        self.auth = combine_bearer(self.auth, src);
        self
    }

    /// Configures inline PEM mTLS client certificate and private key.
    #[must_use]
    pub fn with_client_cert_pem(
        mut self,
        cert_pem: impl Into<Vec<u8>>,
        key_pem: impl Into<Vec<u8>>,
    ) -> Self {
        let src = ClientCertSource::InlinePem {
            cert_pem: cert_pem.into(),
            key_pem: Zeroizing::new(key_pem.into()),
        };
        self.auth = combine_mtls(self.auth, src);
        self
    }

    /// Configures inline DER mTLS client certificate chain and PKCS#8 private key.
    #[must_use]
    pub fn with_client_cert_der(
        mut self,
        cert_chain_der: Vec<Vec<u8>>,
        key_der: impl Into<Vec<u8>>,
    ) -> Self {
        let src = ClientCertSource::InlineDer {
            cert_chain_der,
            key_der: Zeroizing::new(key_der.into()),
        };
        self.auth = combine_mtls(self.auth, src);
        self
    }

    /// Configures live-reloading mTLS client certificate and private key files.
    #[must_use]
    pub fn with_client_cert_files(
        mut self,
        cert_path: impl Into<PathBuf>,
        key_path: impl Into<PathBuf>,
        reload_interval: Duration,
    ) -> Self {
        let src = ClientCertSource::Files {
            cert_path: cert_path.into(),
            key_path: key_path.into(),
            reload_interval,
            private: false,
        };
        self.auth = combine_mtls(self.auth, src);
        self
    }

    /// Like [`Self::with_client_cert_files`] for PRIVATE credential files
    /// owned by this process: the initial load and EVERY reload open them
    /// `O_NOFOLLOW` and refuse anything but a regular file without
    /// group/other permission bits (a credential swapped to a symlink or
    /// made world-readable is rejected, never trusted).
    #[must_use]
    pub fn with_private_client_cert_files(
        mut self,
        cert_path: impl Into<PathBuf>,
        key_path: impl Into<PathBuf>,
        reload_interval: Duration,
    ) -> Self {
        let src = ClientCertSource::Files {
            cert_path: cert_path.into(),
            key_path: key_path.into(),
            reload_interval,
            private: true,
        };
        self.auth = combine_mtls(self.auth, src);
        self
    }

    /// Replaces the client authentication configuration directly.
    #[must_use]
    pub fn with_auth(mut self, auth: ClientAuth) -> Self {
        self.auth = auth;
        self
    }

    /// Sets the preferred wire format (`ProtobufPreferred` or `JsonOnly`).
    #[must_use]
    pub fn with_wire_format(mut self, wire_format: WirePreference) -> Self {
        self.wire_format = wire_format;
        self
    }

    /// Sets default impersonation identity applied when `RequestContext::impersonate` is unset.
    #[must_use]
    pub fn with_default_impersonate(mut self, identity: Identity) -> Self {
        self.default_impersonate = Some(identity);
        self
    }

    /// Sets the default `User-Agent` header.
    #[must_use]
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.default_user_agent = user_agent.into();
        self
    }

    /// Installs a [`ClientCertValidator`] run on the exact client
    /// certificate bytes of the initial load and of EVERY reload of rotated
    /// certificate files, before a TLS pool is built with them. A failing
    /// initial credential fails [`crate::RemoteClient::from_config`]; a
    /// failing rotated credential is never installed and requests fail
    /// closed (nothing is sent) until a passing credential is on disk.
    #[must_use]
    pub fn with_client_cert_validator(mut self, validator: ClientCertValidator) -> Self {
        self.client_cert_validator = Some(validator);
        self
    }

    /// Sets connection, request, watch idle, and keepalive timeouts.
    #[must_use]
    pub fn with_timeouts(mut self, timeouts: TimeoutConfig) -> Self {
        self.timeouts = timeouts;
        self
    }

    /// Sets the maximum unary response body cap in bytes.
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Sets the maximum single watch frame size in bytes.
    #[must_use]
    pub fn with_max_watch_frame_bytes(mut self, max_bytes: usize) -> Self {
        self.max_watch_frame_bytes = max_bytes;
        self
    }

    /// Loads configuration from a Kubernetes kubeconfig YAML document using its `current-context`.
    pub fn from_kubeconfig_yaml(yaml: &str) -> Result<Self, ClientError> {
        Self::from_kubeconfig_yaml_with_options(yaml, None, None)
    }

    /// Loads configuration from a Kubernetes kubeconfig YAML document, resolving
    /// relative file paths against `base_dir` and optionally selecting `context_override`.
    pub fn from_kubeconfig_yaml_with_options(
        yaml: &str,
        base_dir: Option<&Path>,
        context_override: Option<&str>,
    ) -> Result<Self, ClientError> {
        parse_kubeconfig_yaml(yaml, base_dir, context_override)
    }

    /// Reads and parses a kubeconfig YAML file, resolving relative paths against its directory.
    pub fn from_kubeconfig_file(path: impl AsRef<Path>) -> Result<Self, ClientError> {
        let path = path.as_ref();
        let yaml = read_bounded_text(path, MAX_KUBECONFIG_BYTES, "kubeconfig")?;
        Self::from_kubeconfig_yaml_with_options(&yaml, path.parent(), None)
    }

    /// Reads and parses a kubeconfig YAML file using an explicit context name.
    pub fn from_kubeconfig_file_with_context(
        path: impl AsRef<Path>,
        context: &str,
    ) -> Result<Self, ClientError> {
        let path = path.as_ref();
        let yaml = read_bounded_text(path, MAX_KUBECONFIG_BYTES, "kubeconfig")?;
        Self::from_kubeconfig_yaml_with_options(&yaml, path.parent(), Some(context))
    }

    /// Discovers in-cluster configuration from `KUBERNETES_SERVICE_HOST`,
    /// `KUBERNETES_SERVICE_PORT`, and `/var/run/secrets/kubernetes.io/serviceaccount/{ca.crt,token}`.
    pub fn in_cluster() -> Result<Self, ClientError> {
        let host = std::env::var("KUBERNETES_SERVICE_HOST").map_err(|_e| {
            ClientError::invalid_argument(
                "in-cluster config requires KUBERNETES_SERVICE_HOST environment variable",
            )
        })?;
        let port = std::env::var("KUBERNETES_SERVICE_PORT").map_err(|_e| {
            ClientError::invalid_argument(
                "in-cluster config requires KUBERNETES_SERVICE_PORT environment variable",
            )
        })?;
        Self::in_cluster_from(&host, &port, Path::new(DEFAULT_SERVICE_ACCOUNT_DIR))
    }

    /// Deterministic in-cluster configuration loader with explicit host, port,
    /// and service-account secrets directory (for unit and integration testing).
    pub fn in_cluster_from(
        host: &str,
        port: &str,
        service_account_dir: &Path,
    ) -> Result<Self, ClientError> {
        let host = host.trim();
        let port = port.trim();
        if host.is_empty() || port.is_empty() {
            return Err(ClientError::invalid_argument(
                "in-cluster KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT must be non-empty",
            ));
        }
        let port_num: u16 = port.parse().map_err(|_e| {
            ClientError::invalid_argument(format!("invalid KUBERNETES_SERVICE_PORT {port:?}"))
        })?;
        if port_num == 0 {
            return Err(ClientError::invalid_argument(
                "KUBERNETES_SERVICE_PORT must be > 0",
            ));
        }

        let server_url = if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
            format!("https://[{host}]:{port_num}")
        } else {
            format!("https://{host}:{port_num}")
        };

        let ca_path = service_account_dir.join("ca.crt");
        let token_path = service_account_dir.join("token");
        let namespace_path = service_account_dir.join("namespace");

        let ca_pem = read_file_bounded(&ca_path, MAX_CERT_MATERIAL_BYTES, "in-cluster CA bundle")?;
        if ca_pem.is_empty() {
            return Err(ClientError::invalid_argument(format!(
                "in-cluster CA bundle {} is empty",
                ca_path.display()
            )));
        }
        // Validate token file is readable, bounded, and non-empty at config load time;
        // TokenProvider continues reloading it live on disk rotation.
        let initial_token_bytes = read_file_bounded_zeroizing(
            &token_path,
            MAX_TOKEN_FILE_BYTES,
            "in-cluster token file",
            false,
        )?;
        let initial_token = Zeroizing::new(
            String::from_utf8(initial_token_bytes.to_vec()).map_err(|_e| {
                ClientError::invalid_argument(format!(
                    "in-cluster token file {} is not valid UTF-8",
                    token_path.display()
                ))
            })?,
        );
        if initial_token.trim().is_empty() {
            return Err(ClientError::invalid_argument(format!(
                "in-cluster token file {} is empty",
                token_path.display()
            )));
        }

        let default_namespace = read_file_bounded(
            &namespace_path,
            MAX_NAMESPACE_FILE_BYTES,
            "in-cluster namespace",
        )
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

        let mut cfg = Self::new(server_url)?
            .with_ca_pem(ca_pem)
            .with_bearer_token_file(token_path, DEFAULT_TOKEN_RELOAD_INTERVAL);
        cfg.default_namespace = default_namespace;
        Ok(cfg)
    }
}

fn combine_bearer(existing: ClientAuth, bearer: TokenSource) -> ClientAuth {
    match existing {
        ClientAuth::None | ClientAuth::Bearer(_) => ClientAuth::Bearer(bearer),
        ClientAuth::Mtls(mtls) | ClientAuth::MtlsAndBearer { mtls, .. } => {
            ClientAuth::MtlsAndBearer { mtls, bearer }
        }
    }
}

fn combine_mtls(existing: ClientAuth, mtls: ClientCertSource) -> ClientAuth {
    match existing {
        ClientAuth::None | ClientAuth::Mtls(_) => ClientAuth::Mtls(mtls),
        ClientAuth::Bearer(bearer) | ClientAuth::MtlsAndBearer { bearer, .. } => {
            ClientAuth::MtlsAndBearer { mtls, bearer }
        }
    }
}

/// Reads at most `max_bytes` from `path` using `File::open` + `Read::take(max_bytes + 1)`
/// (no TOCTOU `stat`-then-`read` race and safe against FIFOs / growing files).
pub(crate) fn read_file_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, ClientError> {
    let file = fs::File::open(path).map_err(|e| {
        ClientError::invalid_argument(format!("failed to open {label} {}: {e}", path.display()))
    })?;
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf).map_err(|e| {
        ClientError::invalid_argument(format!("failed to read {label} {}: {e}", path.display()))
    })?;
    if buf.len() > max_bytes {
        return Err(ClientError::invalid_argument(format!(
            "{label} {} exceeds size limit (>{max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(buf)
}

/// Zeroizing variant of [`read_file_bounded`] for secrets (tokens, private keys, kubeconfigs),
/// returning the opened descriptor's metadata (`fstat`) alongside the bytes.
pub(crate) fn read_file_bounded_zeroizing_with_meta(
    path: &Path,
    max_bytes: usize,
    label: &str,
    as_transport: bool,
) -> Result<(Zeroizing<Vec<u8>>, Option<fs::Metadata>), ClientError> {
    let make_err = |msg: String| {
        if as_transport {
            ClientError::transport(msg)
        } else {
            ClientError::invalid_argument(msg)
        }
    };
    let file = fs::File::open(path)
        .map_err(|e| make_err(format!("failed to open {label} {}: {e}", path.display())))?;
    let meta = file.metadata().ok();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Zeroizing::new(Vec::new());
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| make_err(format!("failed to read {label} {}: {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(ClientError::invalid_argument(format!(
            "{label} {} exceeds size limit (>{max_bytes} bytes)",
            path.display()
        )));
    }
    Ok((buf, meta))
}

/// Zeroizing variant of [`read_file_bounded`] for secrets (tokens, private keys, kubeconfigs).
pub(crate) fn read_file_bounded_zeroizing(
    path: &Path,
    max_bytes: usize,
    label: &str,
    as_transport: bool,
) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    read_file_bounded_zeroizing_with_meta(path, max_bytes, label, as_transport).map(|(b, _)| b)
}

/// Opens a PRIVATE credential file without following symlinks:
/// - On Unix (Linux & macOS): `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, then
///   `fstat` on the opened descriptor requiring a regular file with no
///   group/other permission bits (`mode & 0o077 == 0`).
/// - On Windows: `FILE_FLAG_OPEN_REPARSE_POINT` (safe `OpenOptionsExt`),
///   then rejects reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`, covering
///   symlinks and junctions) and non-regular files on the opened handle.
#[cfg(unix)]
pub(crate) fn open_private_file(
    path: &Path,
    label: &str,
) -> Result<(fs::File, fs::Metadata), ClientError> {
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::fs::MetadataExt as _;

    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        ClientError::transport(format!(
            "refusing {label} {}: open (must not be a symlink): {e}",
            path.display()
        ))
    })?;
    let file = fs::File::from(fd);
    let st = file.metadata().map_err(|e| {
        ClientError::transport(format!("failed to stat {label} {}: {e}", path.display()))
    })?;
    if !st.file_type().is_file() || st.mode() & 0o077 != 0 {
        return Err(ClientError::transport(format!(
            "refusing {label} {}: must be a regular file without group/other permissions \
             (mode {:o})",
            path.display(),
            st.mode() & 0o7777
        )));
    }
    Ok((file, st))
}

#[cfg(windows)]
pub(crate) fn open_private_file(
    path: &Path,
    label: &str,
) -> Result<(fs::File, fs::Metadata), ClientError> {
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| {
            ClientError::transport(format!(
                "refusing {label} {}: open (must not be a symlink): {e}",
                path.display()
            ))
        })?;
    let st = file.metadata().map_err(|e| {
        ClientError::transport(format!("failed to stat {label} {}: {e}", path.display()))
    })?;
    let is_reparse = (st.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    if is_reparse || st.file_type().is_symlink() || !st.file_type().is_file() {
        return Err(ClientError::transport(format!(
            "refusing {label} {}: must be a regular file (not a symlink or reparse point)",
            path.display()
        )));
    }
    Ok((file, st))
}

/// Bounded, zeroizing read of a PRIVATE credential file
/// ([`open_private_file`]), returning the verified `fstat` metadata.
pub(crate) fn read_private_file_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<(Zeroizing<Vec<u8>>, fs::Metadata), ClientError> {
    let (file, meta) = open_private_file(path, label)?;
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Zeroizing::new(Vec::new());
    file.take(limit).read_to_end(&mut buf).map_err(|e| {
        ClientError::transport(format!("failed to read {label} {}: {e}", path.display()))
    })?;
    if buf.len() > max_bytes {
        return Err(ClientError::invalid_argument(format!(
            "{label} {} exceeds size limit (>{max_bytes} bytes)",
            path.display()
        )));
    }
    Ok((buf, meta))
}

/// Async [`read_private_file_bounded`] (the open, `fstat` and read run on
/// the blocking pool).
pub(crate) async fn read_private_file_bounded_async(
    path: &Path,
    max_bytes: usize,
    label: &'static str,
) -> Result<(Zeroizing<Vec<u8>>, fs::Metadata), ClientError> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || read_private_file_bounded(&path, max_bytes, label))
        .await
        .map_err(|e| ClientError::transport(format!("{label} read task: {e}")))?
}

/// Async bounded reader using `tokio::fs::File::open` + `AsyncReadExt::take(max_bytes + 1)`,
/// returning the opened descriptor's `fstat` metadata alongside the bytes.
pub(crate) async fn read_file_bounded_async_with_meta(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<(Zeroizing<Vec<u8>>, Option<fs::Metadata>), ClientError> {
    let file = tokio::fs::File::open(path).await.map_err(|e| {
        ClientError::transport(format!("failed to open {label} {}: {e}", path.display()))
    })?;
    let meta = file.metadata().await.ok();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Zeroizing::new(Vec::new());
    file.take(limit).read_to_end(&mut buf).await.map_err(|e| {
        ClientError::transport(format!("failed to read {label} {}: {e}", path.display()))
    })?;
    if buf.len() > max_bytes {
        return Err(ClientError::invalid_argument(format!(
            "{label} {} exceeds size limit (>{max_bytes} bytes)",
            path.display()
        )));
    }
    Ok((buf, meta))
}

/// Async bounded reader using `tokio::fs::File::open` + `AsyncReadExt::take(max_bytes + 1)`.
pub(crate) async fn read_file_bounded_async(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    read_file_bounded_async_with_meta(path, max_bytes, label)
        .await
        .map(|(b, _)| b)
}

fn read_bounded_text(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Zeroizing<String>, ClientError> {
    let bytes = read_file_bounded_zeroizing(path, max_bytes, label, false)?;
    let raw = String::from_utf8(bytes.to_vec()).map_err(|_e| {
        ClientError::invalid_argument(format!("{label} {} is not valid UTF-8", path.display()))
    })?;
    Ok(Zeroizing::new(raw))
}

/// Strips any `user[:pass]@` userinfo, `?query`, and `#fragment` from a URL
/// before echoing it in `Debug` output or error messages.
pub(crate) fn sanitize_url_for_display(raw: &str) -> String {
    let trimmed = raw.trim();
    let no_frag = trimmed.split('#').next().unwrap_or("");
    let no_query = no_frag.split('?').next().unwrap_or("");
    if let Some(scheme_end) = no_query.find("://") {
        let prefix = no_query.get(..scheme_end + 3).unwrap_or("");
        let rest = no_query.get(scheme_end + 3..).unwrap_or("");
        let (authority, path) = match rest.find('/') {
            Some(idx) => (rest.get(..idx).unwrap_or(""), rest.get(idx..).unwrap_or("")),
            None => (rest, ""),
        };
        let host_port = match authority.rfind('@') {
            Some(at) => authority.get(at + 1..).unwrap_or(""),
            None => authority,
        };
        let mut out = String::with_capacity(prefix.len() + host_port.len() + path.len());
        out.push_str(prefix);
        out.push_str(host_port);
        out.push_str(path);
        return out;
    }
    match no_query.rfind('@') {
        Some(at) => no_query.get(at + 1..).unwrap_or("").to_owned(),
        None => no_query.to_owned(),
    }
}

/// Returns `true` strictly for loopback hosts (`localhost`, `127.0.0.1`, `[::1]`).
pub(crate) fn is_loopback_host(host: &str) -> bool {
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    unbracketed.eq_ignore_ascii_case("localhost")
        || unbracketed == "127.0.0.1"
        || unbracketed == "::1"
}

/// Validates and normalizes an API server base URL (`https://` or `http://`).
pub(crate) fn normalize_server_url(raw: &str) -> Result<String, ClientError> {
    let trimmed = raw.trim();
    let safe = sanitize_url_for_display(trimmed);
    let is_https = trimmed.starts_with("https://");
    let is_http = trimmed.starts_with("http://");
    if (!is_https && !is_http)
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '#' | '?'))
    {
        return Err(ClientError::invalid_argument(format!(
            "invalid Kubernetes server URL {safe:?}: must be an https:// or http:// URL without query/fragment"
        )));
    }
    let after_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or("");
    let raw_authority = after_scheme.split('/').next().unwrap_or("");
    if raw_authority.contains('@') {
        return Err(ClientError::invalid_argument(format!(
            "invalid Kubernetes server URL {safe:?}: userinfo is not allowed in server URL"
        )));
    }
    let uri: http::Uri = trimmed.parse().map_err(|e| {
        ClientError::invalid_argument(format!("invalid Kubernetes server URL {safe:?}: {e}"))
    })?;
    let Some(authority) = uri.authority() else {
        return Err(ClientError::invalid_argument(format!(
            "invalid Kubernetes server URL {safe:?}: missing host"
        )));
    };
    if authority.as_str().contains('@') {
        return Err(ClientError::invalid_argument(format!(
            "invalid Kubernetes server URL {safe:?}: userinfo is not allowed in server URL"
        )));
    }
    if uri.host().is_none_or(str::is_empty) {
        return Err(ClientError::invalid_argument(format!(
            "invalid Kubernetes server URL {safe:?}: missing host"
        )));
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

// ============================================================================
// Kubeconfig YAML Parser (zero external YAML crate, handles files + inline + multi-context)
// ============================================================================

#[derive(Copy, Clone, Eq, PartialEq)]
enum Section {
    Root,
    Clusters,
    Contexts,
    Users,
    Other,
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum EntrySubBlock {
    Entry,
    Payload {
        header_indent: usize,
        child_indent: Option<usize>,
    },
    ImpersonateGroups {
        header_indent: usize,
        parent_header_indent: usize,
        parent_child_indent: Option<usize>,
    },
    ImpersonateExtra {
        header_indent: usize,
        current_key: Option<usize>,
        parent_header_indent: usize,
        parent_child_indent: Option<usize>,
    },
    Ignored {
        key_indent: usize,
        return_to: IgnoredReturn,
    },
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum IgnoredReturn {
    Entry,
    Payload {
        header_indent: usize,
        child_indent: Option<usize>,
    },
}

#[derive(Default)]
struct ClusterEntry {
    name: Option<String>,
    server: Option<String>,
    ca_file: Option<String>,
    ca_b64: Option<String>,
    tls_server_name: Option<String>,
    insecure_skip_tls_verify: bool,
    unsupported_fields: Vec<String>,
}

#[derive(Default)]
struct ContextEntry {
    name: Option<String>,
    cluster: Option<String>,
    user: Option<String>,
    namespace: Option<String>,
}

#[derive(Default)]
struct UserEntry {
    name: Option<String>,
    cert_file: Option<String>,
    cert_b64: Option<String>,
    key_file: Option<String>,
    key_b64: Option<Zeroizing<String>>,
    token: Option<Zeroizing<String>>,
    token_file: Option<String>,
    impersonate: Option<String>,
    impersonate_uid: Option<String>,
    impersonate_groups: Vec<String>,
    impersonate_extra: Vec<(String, Vec<String>)>,
    unsupported_fields: Vec<String>,
}

#[derive(Default)]
struct RawKubeconfigDoc {
    api_version: Option<String>,
    kind: Option<String>,
    current_context: Option<String>,
    clusters: Vec<ClusterEntry>,
    contexts: Vec<ContextEntry>,
    users: Vec<UserEntry>,
}

struct KubeconfigScanner {
    section: Section,
    item_indent: Option<usize>,
    entry_child_indent: Option<usize>,
    sub_block: EntrySubBlock,
    doc: RawKubeconfigDoc,
}

impl KubeconfigScanner {
    fn new() -> Self {
        Self {
            section: Section::Root,
            item_indent: None,
            entry_child_indent: None,
            sub_block: EntrySubBlock::Entry,
            doc: RawKubeconfigDoc::default(),
        }
    }

    fn scan_line(&mut self, raw_line: &str) -> Result<(), ClientError> {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Ok(());
        }
        if raw_line
            .bytes()
            .take_while(|&b| b == b' ' || b == b'\t')
            .any(|b| b == b'\t')
        {
            return Err(ClientError::invalid_argument(
                "tab indentation is not supported in kubeconfig YAML",
            ));
        }
        let indent = raw_line.bytes().take_while(|&b| b == b' ').count();
        let is_list_item = trimmed == "-" || trimmed.starts_with("- ");
        if indent == 0 && (trimmed == "---" || trimmed == "...") {
            return Ok(());
        }
        if indent == 0 && !is_list_item {
            return self.handle_root_line(trimmed);
        }
        if matches!(self.section, Section::Root | Section::Other) {
            return Ok(());
        }
        if self.try_handle_impersonate_subblock(trimmed, indent, is_list_item)? {
            return Ok(());
        }
        let Some((key_col, kv_line)) =
            self.advance_entry_state(raw_line, trimmed, indent, is_list_item)?
        else {
            return Ok(());
        };
        self.apply_entry_kv(key_col, kv_line)
    }

    fn handle_root_line(&mut self, trimmed: &str) -> Result<(), ClientError> {
        self.item_indent = None;
        self.entry_child_indent = None;
        self.sub_block = EntrySubBlock::Entry;
        let Some((k, v)) = split_yaml_kv(trimmed)? else {
            return Err(ClientError::invalid_argument(
                "malformed root entry in kubeconfig YAML",
            ));
        };
        let key_raw = k.trim();
        let val_trimmed = strip_yaml_inline_comment(v.trim());
        reject_unsupported_yaml_syntax(key_raw, "root key")?;
        reject_unsupported_yaml_syntax(val_trimmed, "root value")?;
        let key = unquote_yaml(key_raw)?;
        match key.as_str() {
            "clusters" => self.section = Section::Clusters,
            "contexts" => self.section = Section::Contexts,
            "users" => self.section = Section::Users,
            "apiVersion" | "kind" | "current-context" => {
                self.section = Section::Root;
                if !val_trimmed.is_empty() {
                    let val = unquote_yaml(val_trimmed)?;
                    if !val.is_empty() {
                        match key.as_str() {
                            "apiVersion" => self.doc.api_version = Some(val),
                            "kind" => self.doc.kind = Some(val),
                            "current-context" => self.doc.current_context = Some(val),
                            _ => {}
                        }
                    }
                }
            }
            _ => self.section = Section::Other,
        }
        Ok(())
    }

    fn try_handle_impersonate_subblock(
        &mut self,
        trimmed: &str,
        indent: usize,
        is_list_item: bool,
    ) -> Result<bool, ClientError> {
        match self.sub_block {
            EntrySubBlock::ImpersonateGroups {
                header_indent,
                parent_header_indent,
                parent_child_indent,
            } => {
                let inside_entry = self.item_indent.is_none_or(|ii| indent > ii);
                if indent >= header_indent && is_list_item && inside_entry {
                    let Some(item_str) = trimmed.strip_prefix("- ") else {
                        return Err(ClientError::invalid_argument(
                            "empty list item in kubeconfig as-groups",
                        ));
                    };
                    let item_clean = strip_yaml_inline_comment(item_str.trim());
                    reject_unsupported_yaml_syntax(item_clean, "as-groups item")?;
                    let val = unquote_yaml(item_clean)?;
                    if let Some(u) = self.doc.users.last_mut() {
                        u.impersonate_groups.push(val);
                    }
                    return Ok(true);
                }
                if indent > header_indent {
                    return Err(ClientError::invalid_argument(
                        "expected YAML sequence item under kubeconfig as-groups",
                    ));
                }
                self.sub_block = EntrySubBlock::Payload {
                    header_indent: parent_header_indent,
                    child_indent: parent_child_indent,
                };
                Ok(false)
            }
            EntrySubBlock::ImpersonateExtra {
                header_indent,
                current_key,
                parent_header_indent,
                parent_child_indent,
            } => {
                if indent <= header_indent {
                    self.sub_block = EntrySubBlock::Payload {
                        header_indent: parent_header_indent,
                        child_indent: parent_child_indent,
                    };
                    return Ok(false);
                }
                if is_list_item {
                    let Some(idx) = current_key else {
                        return Err(ClientError::invalid_argument(
                            "sequence item in kubeconfig as-user-extra without preceding key",
                        ));
                    };
                    let Some(item_str) = trimmed.strip_prefix("- ") else {
                        return Err(ClientError::invalid_argument(
                            "empty list item in kubeconfig as-user-extra",
                        ));
                    };
                    let item_clean = strip_yaml_inline_comment(item_str.trim());
                    reject_unsupported_yaml_syntax(item_clean, "as-user-extra item")?;
                    let val = unquote_yaml(item_clean)?;
                    if let Some(u) = self.doc.users.last_mut() {
                        if let Some(slot) = u.impersonate_extra.get_mut(idx) {
                            slot.1.push(val);
                        }
                    }
                    return Ok(true);
                }
                let Some((k, v)) = split_yaml_kv(trimmed)? else {
                    return Err(ClientError::invalid_argument(
                        "malformed entry inside kubeconfig as-user-extra",
                    ));
                };
                let k_trim = k.trim();
                let v_clean = strip_yaml_inline_comment(v.trim());
                reject_unsupported_yaml_syntax(k_trim, "as-user-extra key")?;
                reject_unsupported_yaml_syntax(v_clean, "as-user-extra value")?;
                let key = unquote_yaml(k_trim)?;
                let inline_vals = parse_inline_yaml_list(v_clean)?;
                if let Some(u) = self.doc.users.last_mut() {
                    u.impersonate_extra.push((key, inline_vals));
                    let idx = u.impersonate_extra.len().saturating_sub(1);
                    self.sub_block = EntrySubBlock::ImpersonateExtra {
                        header_indent,
                        current_key: Some(idx),
                        parent_header_indent,
                        parent_child_indent,
                    };
                }
                Ok(true)
            }
            EntrySubBlock::Entry
            | EntrySubBlock::Payload { .. }
            | EntrySubBlock::Ignored { .. } => Ok(false),
        }
    }

    fn advance_entry_state<'a>(
        &mut self,
        raw_line: &str,
        trimmed: &'a str,
        indent: usize,
        is_list_item: bool,
    ) -> Result<Option<(usize, &'a str)>, ClientError> {
        if let EntrySubBlock::Ignored {
            key_indent,
            return_to,
        } = self.sub_block
        {
            if indent > key_indent {
                return Ok(None);
            }
            self.sub_block = match return_to {
                IgnoredReturn::Payload {
                    header_indent,
                    child_indent,
                } => EntrySubBlock::Payload {
                    header_indent,
                    child_indent,
                },
                IgnoredReturn::Entry => EntrySubBlock::Entry,
            };
        }

        if is_list_item {
            let expected_indent = *self.item_indent.get_or_insert(indent);
            if indent != expected_indent {
                return Err(ClientError::invalid_argument(
                    "unexpected YAML sequence item inside kubeconfig mapping",
                ));
            }
            match self.section {
                Section::Clusters => self.doc.clusters.push(ClusterEntry::default()),
                Section::Contexts => self.doc.contexts.push(ContextEntry::default()),
                Section::Users => self.doc.users.push(UserEntry::default()),
                Section::Root | Section::Other => {}
            }
            self.entry_child_indent = None;
            self.sub_block = EntrySubBlock::Entry;
            if trimmed == "-" {
                return Ok(None);
            }
            let rest = trimmed.strip_prefix("- ").unwrap_or("").trim_start();
            reject_unsupported_yaml_syntax(rest, "list entry")?;
            let after_dash = raw_line.get(indent.saturating_add(1)..).unwrap_or("");
            let spaces_after_dash = after_dash.bytes().take_while(|&b| b == b' ').count();
            let col = indent.saturating_add(1).saturating_add(spaces_after_dash);
            return Ok(Some((col, rest)));
        }

        if let EntrySubBlock::Payload { header_indent, .. } = self.sub_block {
            if indent <= header_indent {
                self.sub_block = EntrySubBlock::Entry;
            }
        }
        Ok(Some((indent, trimmed)))
    }

    fn apply_entry_kv(&mut self, key_col: usize, kv_line: &str) -> Result<(), ClientError> {
        let Some((k, v)) = split_yaml_kv(kv_line)? else {
            return Err(ClientError::invalid_argument(
                "malformed YAML mapping entry in kubeconfig",
            ));
        };
        match &mut self.sub_block {
            EntrySubBlock::Entry => {
                let expected = *self.entry_child_indent.get_or_insert(key_col);
                if key_col != expected {
                    return Err(ClientError::invalid_argument(
                        "unexpected indentation in kubeconfig entry",
                    ));
                }
            }
            EntrySubBlock::Payload { child_indent, .. } => {
                let expected = *child_indent.get_or_insert(key_col);
                if key_col != expected {
                    return Err(ClientError::invalid_argument(
                        "unexpected indentation in kubeconfig nested mapping",
                    ));
                }
            }
            EntrySubBlock::Ignored { .. }
            | EntrySubBlock::ImpersonateGroups { .. }
            | EntrySubBlock::ImpersonateExtra { .. } => return Ok(()),
        }
        let key_raw = k.trim();
        let val_trimmed = strip_yaml_inline_comment(v.trim());
        reject_unsupported_yaml_syntax(key_raw, "mapping key")?;
        reject_unsupported_yaml_syntax(val_trimmed, "mapping value")?;
        let key = unquote_yaml(key_raw)?;

        if self.sub_block == EntrySubBlock::Entry
            && matches!(
                (self.section, key.as_str()),
                (Section::Clusters, "cluster")
                    | (Section::Contexts, "context")
                    | (Section::Users, "user")
            )
        {
            if val_trimmed.is_empty() {
                self.enter_nested_block(key_col, key.as_str());
                return Ok(());
            }
            if matches!(val_trimmed, "{}" | "null" | "~") {
                return Ok(());
            }
            // `context: {cluster: x, user: y}` — a single-line YAML flow
            // mapping, as `kubectl` accepts. Parsed from the raw value: a
            // ` #` inside a quoted flow scalar is not a comment.
            let raw = v.trim();
            if raw.starts_with('{') {
                return self.apply_flow_payload(key_col, key.as_str(), raw);
            }
            return Err(ClientError::invalid_argument(format!(
                "unsupported or malformed inline kubeconfig {key} mapping"
            )));
        }

        if val_trimmed.is_empty() {
            self.enter_nested_block(key_col, key.as_str());
            return Ok(());
        }
        if self.section == Section::Users && matches!(self.sub_block, EntrySubBlock::Payload { .. })
        {
            if key == "as-groups" {
                if !matches!(val_trimmed, "null" | "~") {
                    let vals = parse_inline_yaml_list(val_trimmed)?;
                    if let Some(u) = self.doc.users.last_mut() {
                        u.impersonate_groups.extend(vals);
                    }
                }
                return Ok(());
            }
            if key == "as-user-extra" {
                if matches!(val_trimmed, "{}" | "null" | "~") {
                    return Ok(());
                }
                return Err(ClientError::invalid_argument(
                    "unsupported inline kubeconfig as-user-extra mapping",
                ));
            }
        }
        let val = unquote_yaml(val_trimmed)?;
        self.assign_entry_field(key.as_str(), val)
    }

    /// Applies a `cluster:` / `context:` / `user:` payload given as a
    /// single-line YAML flow mapping (`{key: val, "key2": 'val2'}`): every
    /// pair is applied exactly like the same key on its own line of the
    /// equivalent block mapping, so both spellings yield the same entry and
    /// the same unsupported-field refusals. A malformed flow mapping is
    /// rejected whole (nothing of it is applied).
    fn apply_flow_payload(
        &mut self,
        key_col: usize,
        payload_key: &str,
        raw: &str,
    ) -> Result<(), ClientError> {
        let pairs = parse_inline_yaml_map(raw).map_err(|e| {
            ClientError::invalid_argument(format!(
                "unsupported or malformed inline kubeconfig {payload_key} mapping: {}",
                e.message()
            ))
        })?;
        let entry = self.sub_block;
        self.sub_block = EntrySubBlock::Payload {
            header_indent: key_col,
            child_indent: None,
        };
        let applied = pairs
            .into_iter()
            .try_for_each(|(key, val)| self.apply_flow_payload_pair(&key, val));
        self.sub_block = entry;
        applied
    }

    /// One `key: val` pair of [`Self::apply_flow_payload`] (the flow
    /// counterpart of the block-mapping tail of [`Self::apply_entry_kv`]).
    fn apply_flow_payload_pair(
        &mut self,
        key: &str,
        val: FlowValue<'_>,
    ) -> Result<(), ClientError> {
        let users = self.section == Section::Users;
        match val {
            // `key:` with no value: YAML `null`, i.e. an unset field.
            FlowValue::Null => self.assign_entry_field(key, String::new()),
            FlowValue::Scalar(raw) => {
                if users && matches!(key, "as-groups" | "as-user-extra") {
                    if matches!(raw, "null" | "~") {
                        return Ok(());
                    }
                    if key == "as-user-extra" {
                        return Err(ClientError::invalid_argument(
                            "unsupported inline kubeconfig as-user-extra mapping",
                        ));
                    }
                    // A scalar is not a sequence: rejected like the block form.
                    return Err(ClientError::invalid_argument(format!(
                        "expected inline YAML list [...], got {raw:?}"
                    )));
                }
                let val = unquote_yaml(raw)?;
                self.assign_entry_field(key, val)
            }
            FlowValue::Collection(raw) => {
                if users && key == "as-groups" {
                    let vals = parse_inline_yaml_list(raw)?;
                    if let Some(u) = self.doc.users.last_mut() {
                        u.impersonate_groups.extend(vals);
                    }
                    return Ok(());
                }
                if users && key == "as-user-extra" {
                    if is_empty_flow_collection(raw) {
                        return Ok(());
                    }
                    return Err(ClientError::invalid_argument(
                        "unsupported inline kubeconfig as-user-extra mapping",
                    ));
                }
                // Any other nested value is what the block form treats as a
                // nested block: an unsupported cluster / user field (refused
                // when the entry is resolved), ignored under a context.
                match self.section {
                    Section::Clusters => {
                        if let Some(c) = self.doc.clusters.last_mut() {
                            c.unsupported_fields.push(key.to_owned());
                        }
                    }
                    Section::Users => {
                        if let Some(u) = self.doc.users.last_mut() {
                            u.unsupported_fields.push(key.to_owned());
                        }
                    }
                    Section::Root | Section::Contexts | Section::Other => {}
                }
                Ok(())
            }
        }
    }

    fn enter_nested_block(&mut self, key_col: usize, key: &str) {
        match self.sub_block {
            EntrySubBlock::Entry => {
                let is_payload = matches!(
                    (self.section, key),
                    (Section::Clusters, "cluster")
                        | (Section::Contexts, "context")
                        | (Section::Users, "user")
                );
                self.sub_block = if is_payload {
                    EntrySubBlock::Payload {
                        header_indent: key_col,
                        child_indent: None,
                    }
                } else {
                    EntrySubBlock::Ignored {
                        key_indent: key_col,
                        return_to: IgnoredReturn::Entry,
                    }
                };
            }
            EntrySubBlock::Payload {
                header_indent,
                child_indent,
            } => {
                if self.section == Section::Users && key == "as-groups" {
                    self.sub_block = EntrySubBlock::ImpersonateGroups {
                        header_indent: key_col,
                        parent_header_indent: header_indent,
                        parent_child_indent: child_indent,
                    };
                } else if self.section == Section::Users && key == "as-user-extra" {
                    self.sub_block = EntrySubBlock::ImpersonateExtra {
                        header_indent: key_col,
                        current_key: None,
                        parent_header_indent: header_indent,
                        parent_child_indent: child_indent,
                    };
                } else {
                    if self.section == Section::Clusters {
                        if let Some(c) = self.doc.clusters.last_mut() {
                            c.unsupported_fields.push(key.to_owned());
                        }
                    } else if self.section == Section::Users {
                        if let Some(u) = self.doc.users.last_mut() {
                            u.unsupported_fields.push(key.to_owned());
                        }
                    }
                    self.sub_block = EntrySubBlock::Ignored {
                        key_indent: key_col,
                        return_to: IgnoredReturn::Payload {
                            header_indent,
                            child_indent,
                        },
                    };
                }
            }
            EntrySubBlock::Ignored { .. }
            | EntrySubBlock::ImpersonateGroups { .. }
            | EntrySubBlock::ImpersonateExtra { .. } => {}
        }
    }

    fn assign_entry_field(&mut self, key: &str, val: String) -> Result<(), ClientError> {
        let is_entry = matches!(self.sub_block, EntrySubBlock::Entry);
        let is_payload = matches!(self.sub_block, EntrySubBlock::Payload { .. });
        match self.section {
            Section::Clusters => self.assign_cluster_field(is_entry, is_payload, key, val),
            Section::Contexts => {
                self.assign_context_field(is_entry, is_payload, key, val);
                Ok(())
            }
            Section::Users => {
                self.assign_user_field(is_entry, is_payload, key, val);
                Ok(())
            }
            Section::Root | Section::Other => Ok(()),
        }
    }

    fn assign_cluster_field(
        &mut self,
        is_entry: bool,
        is_payload: bool,
        key: &str,
        val: String,
    ) -> Result<(), ClientError> {
        let Some(e) = self.doc.clusters.last_mut() else {
            return Ok(());
        };
        if is_entry && key == "name" {
            if !val.is_empty() {
                e.name = Some(val);
            }
            return Ok(());
        }
        if !is_payload {
            return Ok(());
        }
        match key {
            "server" if !val.is_empty() => e.server = Some(val),
            "certificate-authority" if !val.is_empty() => e.ca_file = Some(val),
            "certificate-authority-data" if !val.is_empty() => e.ca_b64 = Some(val),
            "tls-server-name" if !val.is_empty() => e.tls_server_name = Some(val),
            "insecure-skip-tls-verify" if !val.is_empty() => {
                e.insecure_skip_tls_verify = parse_yaml_bool(&val)?;
            }
            "server"
            | "certificate-authority"
            | "certificate-authority-data"
            | "tls-server-name"
            | "insecure-skip-tls-verify" => {}
            unknown => e.unsupported_fields.push(unknown.to_owned()),
        }
        Ok(())
    }

    fn assign_context_field(&mut self, is_entry: bool, is_payload: bool, key: &str, val: String) {
        if val.is_empty() {
            return;
        }
        let Some(e) = self.doc.contexts.last_mut() else {
            return;
        };
        if is_entry && key == "name" {
            e.name = Some(val);
            return;
        }
        if !is_payload {
            return;
        }
        match key {
            "cluster" => e.cluster = Some(val),
            "user" => e.user = Some(val),
            "namespace" => e.namespace = Some(val),
            _ => {}
        }
    }

    fn assign_user_field(&mut self, is_entry: bool, is_payload: bool, key: &str, val: String) {
        let Some(e) = self.doc.users.last_mut() else {
            return;
        };
        if is_entry && key == "name" {
            if !val.is_empty() {
                e.name = Some(val);
            }
            return;
        }
        if !is_payload {
            return;
        }
        match key {
            "client-certificate" if !val.is_empty() => e.cert_file = Some(val),
            "client-certificate-data" if !val.is_empty() => e.cert_b64 = Some(val),
            "client-key" if !val.is_empty() => e.key_file = Some(val),
            "client-key-data" if !val.is_empty() => e.key_b64 = Some(Zeroizing::new(val)),
            "token" if !val.is_empty() => e.token = Some(Zeroizing::new(val)),
            "tokenFile" if !val.is_empty() => e.token_file = Some(val),
            "as" => e.impersonate = Some(val),
            "as-uid" if !val.is_empty() => e.impersonate_uid = Some(val),
            "client-certificate"
            | "client-certificate-data"
            | "client-key"
            | "client-key-data"
            | "token"
            | "tokenFile"
            | "as-uid" => {}
            unknown => e.unsupported_fields.push(unknown.to_owned()),
        }
    }
}

fn parse_kubeconfig_yaml(
    yaml: &str,
    base_dir: Option<&Path>,
    context_override: Option<&str>,
) -> Result<RemoteClientConfig, ClientError> {
    if yaml.len() > MAX_KUBECONFIG_BYTES {
        return Err(ClientError::invalid_argument(
            "kubeconfig YAML exceeds maximum allowed size",
        ));
    }
    let mut scanner = KubeconfigScanner::new();
    for line in yaml.lines() {
        scanner.scan_line(line)?;
    }
    let doc = scanner.doc;

    if let Some(av) = doc.api_version.as_deref() {
        if av != "v1" {
            return Err(ClientError::invalid_argument(format!(
                "unsupported kubeconfig apiVersion {av:?}: expected \"v1\""
            )));
        }
    }
    if let Some(kind) = doc.kind.as_deref() {
        if kind != "Config" {
            return Err(ClientError::invalid_argument(format!(
                "unsupported kubeconfig kind {kind:?}: expected \"Config\""
            )));
        }
    }

    let ctx_name = context_override
        .map(str::to_owned)
        .or(doc.current_context)
        .ok_or_else(|| ClientError::invalid_argument("kubeconfig missing current-context"))?;

    let ctx = doc
        .contexts
        .iter()
        .find(|c| c.name.as_deref() == Some(ctx_name.as_str()))
        .ok_or_else(|| {
            ClientError::invalid_argument(format!(
                "kubeconfig context {ctx_name:?} not found in contexts"
            ))
        })?;

    let cluster_name = ctx.cluster.as_deref().ok_or_else(|| {
        ClientError::invalid_argument("active kubeconfig context missing cluster")
    })?;
    let cluster = doc
        .clusters
        .iter()
        .find(|c| c.name.as_deref() == Some(cluster_name))
        .ok_or_else(|| {
            ClientError::invalid_argument(format!(
                "kubeconfig cluster {cluster_name:?} not found in clusters"
            ))
        })?;

    let server_url = cluster
        .server
        .as_deref()
        .ok_or_else(|| ClientError::invalid_argument("kubeconfig cluster missing server URL"))?;
    let mut config = RemoteClientConfig::new(server_url)?;
    config.default_namespace.clone_from(&ctx.namespace);
    config.ca_trust = resolve_cluster_ca(cluster, base_dir)?;
    config.tls_server_name.clone_from(&cluster.tls_server_name);

    if let Some(user_name) = ctx.user.as_deref().filter(|u| !u.is_empty()) {
        let user = doc
            .users
            .iter()
            .find(|u| u.name.as_deref() == Some(user_name))
            .ok_or_else(|| {
                ClientError::invalid_argument(format!(
                    "kubeconfig user {user_name:?} not found in users"
                ))
            })?;
        config.auth = resolve_user_auth(user, base_dir)?;
        config.default_impersonate = resolve_user_impersonation(user)?;
    }

    Ok(config)
}

fn resolve_cluster_ca(
    cluster: &ClusterEntry,
    base_dir: Option<&Path>,
) -> Result<CaTrust, ClientError> {
    if !cluster.unsupported_fields.is_empty() {
        return Err(ClientError::invalid_argument(format!(
            "unsupported kubeconfig cluster field(s): {}",
            cluster.unsupported_fields.join(", ")
        )));
    }
    let has_ca = cluster.ca_b64.is_some() || cluster.ca_file.is_some();
    if cluster.insecure_skip_tls_verify && has_ca {
        return Err(ClientError::invalid_argument(
            "kubeconfig cluster cannot set both insecure-skip-tls-verify and certificate-authority",
        ));
    }
    if cluster.insecure_skip_tls_verify {
        return Ok(CaTrust::InsecureSkipVerify);
    }
    if let Some(b64) = cluster.ca_b64.as_deref() {
        let bytes = decode_base64_field(b64, "certificate-authority-data")?;
        return Ok(CaTrust::Pem(bytes));
    }
    if let Some(file) = cluster.ca_file.as_deref() {
        return Ok(CaTrust::File(resolve_kubeconfig_path(file, base_dir)));
    }
    Ok(CaTrust::WebPkiRoots)
}

fn resolve_user_auth(user: &UserEntry, base_dir: Option<&Path>) -> Result<ClientAuth, ClientError> {
    if !user.unsupported_fields.is_empty() {
        return Err(ClientError::invalid_argument(format!(
            "unsupported kubeconfig user field(s): {}",
            user.unsupported_fields.join(", ")
        )));
    }
    let mtls = resolve_user_mtls(user, base_dir)?;
    let bearer = resolve_user_bearer(user, base_dir);
    Ok(match (mtls, bearer) {
        (Some(m), Some(b)) => ClientAuth::MtlsAndBearer { mtls: m, bearer: b },
        (Some(m), None) => ClientAuth::Mtls(m),
        (None, Some(b)) => ClientAuth::Bearer(b),
        (None, None) => ClientAuth::None,
    })
}

fn resolve_user_mtls(
    user: &UserEntry,
    base_dir: Option<&Path>,
) -> Result<Option<ClientCertSource>, ClientError> {
    let has_cert = user.cert_b64.is_some() || user.cert_file.is_some();
    let has_key = user.key_b64.is_some() || user.key_file.is_some();
    if has_cert != has_key {
        return Err(ClientError::invalid_argument(
            "kubeconfig user must specify both client-certificate(-data) and client-key(-data)",
        ));
    }
    if !has_cert {
        return Ok(None);
    }

    if let (Some(cert_file), Some(key_file)) = (user.cert_file.as_deref(), user.key_file.as_deref())
    {
        if user.cert_b64.is_none() && user.key_b64.is_none() {
            return Ok(Some(ClientCertSource::Files {
                cert_path: resolve_kubeconfig_path(cert_file, base_dir),
                key_path: resolve_kubeconfig_path(key_file, base_dir),
                reload_interval: DEFAULT_CERT_RELOAD_INTERVAL,
                private: false,
            }));
        }
    }

    // Inline base64 (or mixed inline + file): resolve into inline PEM bytes.
    let cert_pem = if let Some(b64) = user.cert_b64.as_deref() {
        decode_base64_field(b64, "client-certificate-data")?
    } else if let Some(file) = user.cert_file.as_deref() {
        let p = resolve_kubeconfig_path(file, base_dir);
        read_file_bounded(&p, MAX_CERT_MATERIAL_BYTES, "client-certificate")?
    } else {
        return Err(ClientError::invalid_argument("missing client certificate"));
    };

    let key_pem = if let Some(b64) = user.key_b64.as_ref() {
        Zeroizing::new(decode_base64_field(b64, "client-key-data")?)
    } else if let Some(file) = user.key_file.as_deref() {
        let p = resolve_kubeconfig_path(file, base_dir);
        read_file_bounded_zeroizing(&p, MAX_CERT_MATERIAL_BYTES, "client-key", false)?
    } else {
        return Err(ClientError::invalid_argument("missing client key"));
    };

    Ok(Some(ClientCertSource::InlinePem { cert_pem, key_pem }))
}

fn resolve_user_bearer(user: &UserEntry, base_dir: Option<&Path>) -> Option<TokenSource> {
    // Per Kubernetes v1 kubeconfig contract (`client-go/tools/clientcmd`),
    // prefer live-reloading `tokenFile` over static `token` when both are set.
    if let Some(file) = user.token_file.as_deref() {
        return Some(TokenSource::File {
            path: resolve_kubeconfig_path(file, base_dir),
            reload_interval: DEFAULT_TOKEN_RELOAD_INTERVAL,
        });
    }
    user.token
        .as_ref()
        .map(|token| TokenSource::Static(token.clone()))
}

fn resolve_user_impersonation(user: &UserEntry) -> Result<Option<Identity>, ClientError> {
    let has_any = user.impersonate.is_some()
        || user.impersonate_uid.is_some()
        || !user.impersonate_groups.is_empty()
        || !user.impersonate_extra.is_empty();
    if !has_any {
        return Ok(None);
    }
    let Some(username) = user.impersonate.as_ref() else {
        return Err(ClientError::invalid_argument(
            "kubeconfig as-groups/as-uid/as-user-extra requires `as` username",
        ));
    };
    let mut extra: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in &user.impersonate_extra {
        extra
            .entry(k.clone())
            .or_default()
            .extend(v.iter().cloned());
    }
    Ok(Some(Identity {
        username: username.clone(),
        uid: user.impersonate_uid.clone().unwrap_or_default(),
        groups: user.impersonate_groups.clone(),
        extra,
    }))
}

fn resolve_kubeconfig_path(raw: &str, base_dir: Option<&Path>) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(dir) = base_dir.filter(|d| !d.as_os_str().is_empty()) {
        dir.join(p)
    } else {
        p.to_path_buf()
    }
}

fn decode_base64_field(b64: &str, field: &str) -> Result<Vec<u8>, ClientError> {
    B64_STANDARD.decode(b64.as_bytes()).map_err(|_e| {
        ClientError::invalid_argument(format!("invalid base64 in kubeconfig {field}"))
    })
}

fn parse_yaml_bool(val: &str) -> Result<bool, ClientError> {
    match val {
        "true" | "True" | "TRUE" => Ok(true),
        "false" | "False" | "FALSE" => Ok(false),
        other => Err(ClientError::invalid_argument(format!(
            "invalid boolean value {other:?} in kubeconfig"
        ))),
    }
}

/// Splits a YAML mapping line into `(raw_key, raw_value)` while respecting
/// single-quoted and double-quoted mapping keys (including `:` inside quotes).
fn split_yaml_kv(line: &str) -> Result<Option<(&str, &str)>, ClientError> {
    if line.starts_with('"') {
        let end = find_double_quoted_end(line).ok_or_else(|| {
            ClientError::invalid_argument("unterminated double-quoted YAML key in kubeconfig")
        })?;
        let key = line.get(..=end).unwrap_or("");
        let rest = line.get(end + 1..).unwrap_or("").trim_start_matches(' ');
        let Some(val) = rest.strip_prefix(':') else {
            return Err(ClientError::invalid_argument(
                "malformed quoted YAML mapping key in kubeconfig",
            ));
        };
        return Ok(Some((key, val)));
    }
    if line.starts_with('\'') {
        let end = find_single_quoted_end(line).ok_or_else(|| {
            ClientError::invalid_argument("unterminated single-quoted YAML key in kubeconfig")
        })?;
        let key = line.get(..=end).unwrap_or("");
        let rest = line.get(end + 1..).unwrap_or("").trim_start_matches(' ');
        let Some(val) = rest.strip_prefix(':') else {
            return Err(ClientError::invalid_argument(
                "malformed quoted YAML mapping key in kubeconfig",
            ));
        };
        return Ok(Some((key, val)));
    }
    Ok(split_plain_yaml_kv(line))
}

/// Splits an unquoted/plain YAML block-mapping entry into `(key, value)`,
/// recognizing `:` as a mapping delimiter only when followed by `' '`, `'\t'`,
/// or end-of-line (per YAML 1.2 block-mapping rules).
fn split_plain_yaml_kv(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b':' && matches!(bytes.get(idx + 1).copied(), None | Some(b' ' | b'\t')) {
            let key = line.get(..idx)?;
            let val = line.get(idx + 1..)?;
            return Some((key, val));
        }
    }
    None
}

fn find_double_quoted_end(s: &str) -> Option<usize> {
    let mut escaped = false;
    for (idx, ch) in s.char_indices().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(idx);
        }
    }
    None
}

fn find_single_quoted_end(s: &str) -> Option<usize> {
    let mut chars = s.char_indices().skip(1).peekable();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\'' {
            if matches!(chars.peek(), Some((_, '\''))) {
                let _ = chars.next();
            } else {
                return Some(idx);
            }
        }
    }
    None
}

fn strip_yaml_inline_comment(s: &str) -> &str {
    if s.starts_with('"') {
        if let Some(end) = find_double_quoted_end(s) {
            let rest = s.get(end + 1..).unwrap_or("");
            if rest.starts_with(' ') && rest.trim_start_matches(' ').starts_with('#') {
                return s.get(..=end).unwrap_or(s);
            }
        }
        return s;
    }
    if s.starts_with('\'') {
        if let Some(end) = find_single_quoted_end(s) {
            let rest = s.get(end + 1..).unwrap_or("");
            if rest.starts_with(' ') && rest.trim_start_matches(' ').starts_with('#') {
                return s.get(..=end).unwrap_or(s);
            }
        }
        return s;
    }
    match s.find(" #") {
        Some(idx) => s.get(..idx).unwrap_or(s).trim_end(),
        None if s.starts_with('#') => "",
        None => s,
    }
}

fn reject_unsupported_yaml_syntax(token: &str, context: &str) -> Result<(), ClientError> {
    let t = token.trim();
    if t.is_empty() || t.starts_with('"') || t.starts_with('\'') {
        return Ok(());
    }
    if t.starts_with('&') || t.starts_with('*') || t.starts_with('!') || t == "<<" {
        return Err(ClientError::invalid_argument(format!(
            "unsupported YAML anchor/alias/tag syntax in kubeconfig {context}"
        )));
    }
    Ok(())
}

fn parse_inline_yaml_list(s: &str) -> Result<Vec<String>, ClientError> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let Some(inner) = trimmed.strip_prefix('[').and_then(|t| t.strip_suffix(']')) else {
        return Err(ClientError::invalid_argument(format!(
            "expected inline YAML list [...], got {trimmed:?}"
        )));
    };
    let mut out = Vec::new();
    for part in inner.split(',') {
        let p = part.trim();
        if !p.is_empty() {
            reject_unsupported_yaml_syntax(p, "inline list item")?;
            out.push(unquote_yaml(p)?);
        }
    }
    Ok(out)
}

/// One value of a single-line YAML flow mapping ([`parse_inline_yaml_map`]).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum FlowValue<'a> {
    /// A plain or quoted scalar, raw (quotes intact; [`unquote_yaml`] it).
    Scalar(&'a str),
    /// A nested flow collection, raw including its `{...}` / `[...]`.
    Collection(&'a str),
    /// `key:` followed directly by `,` or `}`: YAML `null`.
    Null,
}

/// Byte cursor over one flow mapping (no indexing; every read is checked).
struct FlowCursor<'a> {
    s: &'a str,
    pos: usize,
}

impl<'a> FlowCursor<'a> {
    fn rest(&self) -> &'a str {
        self.s.get(self.pos..).unwrap_or("")
    }

    fn peek(&self) -> Option<u8> {
        self.s.as_bytes().get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos = self.pos.saturating_add(1);
        }
    }

    /// Consumes the next `len` bytes and returns them.
    fn take(&mut self, len: usize) -> &'a str {
        let end = self.pos.saturating_add(len).min(self.s.len());
        let out = self.s.get(self.pos..end).unwrap_or("");
        self.pos = end;
        out
    }

    /// A quoted scalar starting at the cursor, consumed whole (quotes kept).
    fn take_quoted(&mut self) -> Result<&'a str, ClientError> {
        let rest = self.rest();
        let end = if rest.starts_with('"') {
            find_double_quoted_end(rest)
        } else {
            find_single_quoted_end(rest)
        };
        let end = end.ok_or_else(|| flow_error("unterminated quoted scalar"))?;
        Ok(self.take(end.saturating_add(1)))
    }
}

#[cold]
#[inline(never)]
fn flow_error(what: &str) -> ClientError {
    ClientError::invalid_argument(format!("malformed YAML flow mapping: {what}"))
}

/// Byte length of the balanced flow collection (`{...}` or `[...]`, nesting
/// and quoted scalars respected) that `s` starts with; `None` when it is not
/// closed on this line.
fn flow_collection_len(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut stack: Vec<u8> = Vec::new();
    // The previous byte (whitespace as `' '`): a quote opens a quoted scalar
    // only where a flow scalar may start (`a'b` is a plain scalar in YAML).
    let mut prev = b' ';
    let mut idx = 0_usize;
    while let Some(&b) = bytes.get(idx) {
        match b {
            b'"' | b'\'' if matches!(prev, b'{' | b'[' | b',' | b':' | b' ') => {
                let tail = s.get(idx..)?;
                let end = if b == b'"' {
                    find_double_quoted_end(tail)?
                } else {
                    find_single_quoted_end(tail)?
                };
                // Continue after the closing quote.
                idx = idx.saturating_add(end);
            }
            b'{' => stack.push(b'}'),
            b'[' => stack.push(b']'),
            b'}' | b']' => {
                if stack.pop() != Some(b) {
                    return None;
                }
                if stack.is_empty() {
                    return Some(idx.saturating_add(1));
                }
            }
            // A comment runs to the end of the line: the collection is open.
            b'#' if prev == b' ' => return None,
            _ => {}
        }
        prev = if b == b'\t' { b' ' } else { b };
        idx = idx.saturating_add(1);
    }
    None
}

/// Byte length of the plain key at the start of `rest` (before its `:`): a
/// plain key ends at the first `:` followed by whitespace, `,`, `}` or the
/// end of the line (`a:b` is one plain scalar in YAML).
fn plain_flow_key_len(rest: &str) -> Result<usize, ClientError> {
    let bytes = rest.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        let next = bytes.get(idx.saturating_add(1)).copied();
        match b {
            b':' if matches!(next, None | Some(b' ' | b'\t' | b',' | b'}')) => return Ok(idx),
            b',' | b'}' => return Err(flow_error("entry is not a 'key: value' pair")),
            b'{' | b'[' | b']' | b'#' => {
                return Err(flow_error("unsupported character in a flow mapping key"));
            }
            _ => {}
        }
    }
    Err(flow_error("entry is not a 'key: value' pair"))
}

/// Byte length of the plain scalar at the start of `rest` (up to the `,` or
/// `}` that ends it).
fn plain_flow_scalar_len(rest: &str) -> Result<usize, ClientError> {
    let bytes = rest.as_bytes();
    let mut prev = b' ';
    for (idx, &b) in bytes.iter().enumerate() {
        let next = bytes.get(idx.saturating_add(1)).copied();
        match b {
            b',' | b'}' => return Ok(idx),
            b'{' | b'[' | b']' => {
                return Err(flow_error("unsupported character in a flow scalar"));
            }
            // `{cluster: a user: b}`: a second `key: ` inside one scalar is
            // a missing `,`, never part of the value.
            b':' if matches!(next, Some(b' ' | b'\t')) => {
                return Err(flow_error("expected ',' between flow mapping entries"));
            }
            // A comment runs to the end of the line, taking the `}` with it.
            b'#' if matches!(prev, b' ' | b'\t') => return Err(flow_error("unclosed '{'")),
            _ => {}
        }
        prev = b;
    }
    Err(flow_error("unclosed '{'"))
}

/// `true` for `{}` / `[]` (inner whitespace allowed).
fn is_empty_flow_collection(raw: &str) -> bool {
    let inner = raw
        .strip_prefix('{')
        .and_then(|r| r.strip_suffix('}'))
        .or_else(|| raw.strip_prefix('[').and_then(|r| r.strip_suffix(']')));
    inner.is_some_and(|i| i.trim().is_empty())
}

/// Parses ONE single-line YAML flow mapping — `{cluster: x, user: "y"}` — as
/// `kubectl` accepts it for a kubeconfig `cluster:` / `context:` / `user:`
/// payload: plain, single- or double-quoted keys and scalars, whitespace
/// variations, an empty `{}`, a trailing `,`, `key:` without a value (null),
/// nested `{...}` / `[...]` values (returned raw) and a trailing `# comment`.
///
/// Rejected (nothing is returned): an unclosed or unbalanced `{`, an entry
/// that is not a `key: value` pair, an empty or duplicate key, anchors /
/// aliases / tags (as everywhere in this parser), and anything after the
/// closing `}` other than a comment. A flow mapping spanning several lines is
/// not supported (it is reported unclosed).
fn parse_inline_yaml_map(s: &str) -> Result<Vec<(String, FlowValue<'_>)>, ClientError> {
    let s = s.trim();
    if !s.starts_with('{') {
        return Err(flow_error("expected '{'"));
    }
    let mut cur = FlowCursor { s, pos: 1 };
    let mut pairs: Vec<(String, FlowValue<'_>)> = Vec::new();
    loop {
        cur.skip_ws();
        match cur.peek() {
            None => return Err(flow_error("unclosed '{'")),
            Some(b'}') => {
                cur.pos = cur.pos.saturating_add(1);
                break;
            }
            Some(b',') => return Err(flow_error("empty entry")),
            Some(_) => {}
        }
        let key = parse_flow_key(&mut cur)?;
        if pairs.iter().any(|(k, _)| *k == key) {
            return Err(flow_error(&format!("duplicate key {key:?}")));
        }
        let val = parse_flow_value(&mut cur)?;
        pairs.push((key, val));
        cur.skip_ws();
        match cur.peek() {
            Some(b',') => cur.pos = cur.pos.saturating_add(1),
            Some(b'}') => {
                cur.pos = cur.pos.saturating_add(1);
                break;
            }
            None => return Err(flow_error("unclosed '{'")),
            Some(_) => return Err(flow_error("expected ',' or '}' after a value")),
        }
    }
    let tail = cur.rest();
    let comment = tail.starts_with([' ', '\t']) && tail.trim_start().starts_with('#');
    if !tail.trim().is_empty() && !comment {
        return Err(flow_error("trailing characters after the closing '}'"));
    }
    Ok(pairs)
}

/// The key of one flow-mapping entry and its `:` separator.
fn parse_flow_key(cur: &mut FlowCursor<'_>) -> Result<String, ClientError> {
    let raw = if matches!(cur.peek(), Some(b'"' | b'\'')) {
        let raw = cur.take_quoted()?;
        cur.skip_ws();
        raw
    } else {
        let len = plain_flow_key_len(cur.rest())?;
        cur.take(len).trim_end()
    };
    if cur.peek() != Some(b':') {
        return Err(flow_error("entry is not a 'key: value' pair"));
    }
    cur.pos = cur.pos.saturating_add(1);
    reject_unsupported_yaml_syntax(raw, "flow mapping key")?;
    let key = unquote_yaml(raw)?;
    if key.is_empty() {
        return Err(flow_error("empty key"));
    }
    Ok(key)
}

/// The value of one flow-mapping entry (the cursor stops before `,` / `}`).
fn parse_flow_value<'a>(cur: &mut FlowCursor<'a>) -> Result<FlowValue<'a>, ClientError> {
    cur.skip_ws();
    match cur.peek() {
        None => Err(flow_error("unclosed '{'")),
        Some(b',' | b'}') => Ok(FlowValue::Null),
        Some(b'"' | b'\'') => Ok(FlowValue::Scalar(cur.take_quoted()?)),
        Some(b'{' | b'[') => {
            let len = flow_collection_len(cur.rest())
                .ok_or_else(|| flow_error("unclosed or unbalanced nested collection"))?;
            Ok(FlowValue::Collection(cur.take(len)))
        }
        Some(_) => {
            let len = plain_flow_scalar_len(cur.rest())?;
            let raw = cur.take(len).trim_end();
            reject_unsupported_yaml_syntax(raw, "flow mapping value")?;
            Ok(FlowValue::Scalar(raw))
        }
    }
}

fn parse_yaml_hex_escape(
    chars: &mut core::str::Chars<'_>,
    digits: usize,
) -> Result<char, ClientError> {
    let mut val = 0_u32;
    for _ in 0..digits {
        let Some(ch) = chars.next() else {
            return Err(ClientError::invalid_argument(
                "truncated hex escape in double-quoted YAML scalar",
            ));
        };
        let Some(d) = ch.to_digit(16) else {
            return Err(ClientError::invalid_argument(
                "invalid hex digit in double-quoted YAML escape",
            ));
        };
        val = (val << 4) | d;
    }
    char::from_u32(val).ok_or_else(|| {
        ClientError::invalid_argument("invalid Unicode scalar value in double-quoted YAML escape")
    })
}

fn unquote_yaml(s: &str) -> Result<String, ClientError> {
    if let Some(after_open) = s.strip_prefix('"') {
        if find_double_quoted_end(s) != Some(s.len().saturating_sub(1)) {
            return Err(ClientError::invalid_argument(
                "unterminated or malformed double-quoted YAML scalar in kubeconfig",
            ));
        }
        let Some(inner) = after_open.strip_suffix('"') else {
            return Err(ClientError::invalid_argument(
                "unterminated double-quoted YAML scalar in kubeconfig",
            ));
        };
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some('/') => out.push('/'),
                    Some(' ') => out.push(' '),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('x') => out.push(parse_yaml_hex_escape(&mut chars, 2)?),
                    Some('u') => out.push(parse_yaml_hex_escape(&mut chars, 4)?),
                    Some(other) => {
                        return Err(ClientError::invalid_argument(format!(
                            "unsupported YAML escape \\{other} in kubeconfig"
                        )));
                    }
                    None => {
                        return Err(ClientError::invalid_argument(
                            "trailing backslash in double-quoted YAML scalar",
                        ));
                    }
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }
    if let Some(after_open) = s.strip_prefix('\'') {
        if find_single_quoted_end(s) != Some(s.len().saturating_sub(1)) {
            return Err(ClientError::invalid_argument(
                "unterminated or malformed single-quoted YAML scalar in kubeconfig",
            ));
        }
        let Some(inner) = after_open.strip_suffix('\'') else {
            return Err(ClientError::invalid_argument(
                "unterminated single-quoted YAML scalar in kubeconfig",
            ));
        };
        return Ok(inner.replace("''", "'"));
    }
    Ok(s.to_owned())
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
mod kubeconfig_flow_tests {
    use rk_client_api::ClientErrorKind;

    use super::{
        CaTrust, ClientAuth, FlowValue, RemoteClientConfig, TokenSource, parse_inline_yaml_map,
    };

    const SERVER: &str = "{server: https://10.0.0.1:6443, insecure-skip-tls-verify: true}";

    /// The block-style spelling of `kubeconfig(SERVER, "{cluster: cl, user:
    /// u, namespace: kube-system}", "{token: s3cr3t}")`.
    const BLOCK: &str = "apiVersion: v1
kind: Config
current-context: c
clusters:
- name: cl
  cluster:
    server: https://10.0.0.1:6443
    insecure-skip-tls-verify: true
contexts:
- name: c
  context:
    cluster: cl
    user: u
    namespace: kube-system
users:
- name: u
  user:
    token: s3cr3t
";

    /// One cluster `cl`, one context `c` (a list item whose `name` follows
    /// its payload) and one user `u`, each payload on its key's line.
    fn kubeconfig(cluster: &str, context: &str, user: &str) -> String {
        let mut yaml = String::from("apiVersion: v1\nkind: Config\ncurrent-context: c\n");
        for (head, payload) in [
            ("clusters:\n- name: cl\n  cluster: ", cluster),
            ("\ncontexts:\n- context: ", context),
            ("\n  name: c\nusers:\n- name: u\n  user: ", user),
        ] {
            yaml.push_str(head);
            yaml.push_str(payload);
        }
        yaml.push('\n');
        yaml
    }

    fn parse(yaml: &str) -> RemoteClientConfig {
        RemoteClientConfig::from_kubeconfig_yaml(yaml).unwrap_or_else(|e| panic!("{e}\n{yaml}"))
    }

    /// `yaml` must be refused as invalid, with a message naming `needle`.
    fn assert_rejected(yaml: &str, needle: &str) {
        let err = RemoteClientConfig::from_kubeconfig_yaml(yaml)
            .err()
            .unwrap_or_else(|| panic!("accepted:\n{yaml}"));
        assert_eq!(err.kind(), ClientErrorKind::InvalidArgument, "{err}");
        assert!(err.message().contains(needle), "{err}\n{yaml}");
    }

    fn static_token(cfg: &RemoteClientConfig) -> &str {
        match &cfg.auth {
            ClientAuth::Bearer(TokenSource::Static(token)) => token.as_str(),
            other => panic!("expected a static bearer token, got {other:?}"),
        }
    }

    #[test]
    fn flow_style_payloads_parse_like_block_style() {
        let yaml = kubeconfig(
            SERVER,
            "{cluster: cl, user: u, namespace: kube-system}",
            "{token: s3cr3t}",
        );
        let flow = parse(&yaml);
        let block = parse(BLOCK);
        let server = RemoteClientConfig::new("https://10.0.0.1:6443").unwrap();
        for cfg in [&flow, &block] {
            assert_eq!(cfg.server_url, server.server_url);
            assert!(matches!(cfg.ca_trust, CaTrust::InsecureSkipVerify));
            assert_eq!(cfg.default_namespace.as_deref(), Some("kube-system"));
            assert_eq!(static_token(cfg), "s3cr3t");
        }
    }

    #[test]
    fn flow_mappings_accept_quotes_spacing_comments_and_empty() {
        let yaml = kubeconfig(
            r#"{ "server" : "https://10.0.0.1:6443" , 'insecure-skip-tls-verify':true, }"#,
            r#"{cluster: "cl", user: 'u'}   # flow-style context"#,
            r#"{token: "a #b, c}", as: 'it''s', as-groups: [devs, "ops"]}"#,
        );
        let cfg = parse(&yaml);
        assert_eq!(static_token(&cfg), "a #b, c}");
        let who = cfg.default_impersonate.as_ref().expect("impersonation");
        assert_eq!(who.username, "it's");
        assert_eq!(who.groups, ["devs", "ops"]);
        assert_eq!(cfg.default_namespace, None);

        // `{ }` is an empty user; `namespace:` without a value is null.
        let yaml = kubeconfig(SERVER, "{cluster: cl, user: u, namespace: }", "{ }");
        let anon = parse(&yaml);
        assert!(matches!(anon.auth, ClientAuth::None));
        assert_eq!(anon.default_namespace, None);
    }

    #[test]
    fn flow_mapping_nested_values_follow_block_rules() {
        // Context extensions are ignored, as in block form.
        let yaml = kubeconfig(
            SERVER,
            "{cluster: cl, user: u, extensions: [{name: x, extension: {a: b}}]}",
            "{}",
        );
        assert!(matches!(parse(&yaml).auth, ClientAuth::None));
        // An exec plugin or an unknown cluster field is refused, as in block
        // form — never silently dropped.
        let exec = kubeconfig(SERVER, "{cluster: cl, user: u}", "{exec: {command: aws}}");
        assert_rejected(&exec, "unsupported kubeconfig user field(s): exec");
        let proxy = kubeconfig(
            "{server: https://10.0.0.1:6443, proxy-url: http://proxy:3128}",
            "{cluster: cl, user: u}",
            "{}",
        );
        assert_rejected(&proxy, "cluster field(s): proxy-url");
        // `as-user-extra` is unsupported inline in both forms.
        let extra = kubeconfig(
            SERVER,
            "{cluster: cl, user: u}",
            "{as: b, as-user-extra: {k: [v]}}",
        );
        assert_rejected(&extra, "as-user-extra mapping");
    }

    /// Unclosed / unbalanced brackets, entries that are not `key: value`
    /// pairs, a missing `,`, duplicate or empty keys, trailing garbage, a
    /// comment swallowing the `}`, unterminated quotes, anchors, aliases and
    /// tags: each is refused naming the payload key.
    #[test]
    fn malformed_flow_mappings_are_rejected() {
        let needle = "unsupported or malformed inline kubeconfig context mapping";
        for bad in [
            "{cluster: cl, user: u",
            "{cluster: cl, user: u}}",
            "{not-a-pair}",
            "{cluster cl}",
            "{cluster: cl user: u}",
            "{cluster: cl, cluster: other, user: u}",
            "{cluster: cl, user: u} trailing",
            "{cluster: cl, user: u}# glued",
            "{, cluster: cl}",
            "{cluster: cl,, user: u}",
            "{: cl, user: u}",
            "{\"cluster: cl, user: u}",
            "{cluster: \"cl, user: u}",
            "{cluster: cl # comment}",
            "{cluster: [cl, user: u}",
            "{cluster: c]l, user: u}",
            "{cluster: *anchor, user: u}",
            "{cluster: !!str cl, user: u}",
            "{&a cluster: cl}",
        ] {
            assert_rejected(&kubeconfig(SERVER, bad, "{}"), needle);
        }
        let cluster = kubeconfig("{server: https://10.0.0.1:6443", "{cluster: cl}", "{}");
        assert_rejected(&cluster, "inline kubeconfig cluster mapping");
        let user = kubeconfig(SERVER, "{cluster: cl, user: u}", "{token: t, token: u}");
        assert_rejected(&user, "inline kubeconfig user mapping");
        // A non-mapping scalar payload is still refused.
        let scalar = kubeconfig(SERVER, "cl", "{}");
        assert_rejected(&scalar, "inline kubeconfig context mapping");
    }

    #[test]
    fn inline_yaml_map_returns_raw_pairs() {
        let src = r#"{ a: b, "c": 'd' , e: , f: [1, "2,]"], g: {h: {i: j}}, }"#;
        let pairs = parse_inline_yaml_map(src).unwrap();
        assert_eq!(
            pairs,
            vec![
                ("a".to_owned(), FlowValue::Scalar("b")),
                ("c".to_owned(), FlowValue::Scalar("'d'")),
                ("e".to_owned(), FlowValue::Null),
                ("f".to_owned(), FlowValue::Collection(r#"[1, "2,]"]"#)),
                ("g".to_owned(), FlowValue::Collection("{h: {i: j}}")),
            ]
        );
        assert!(parse_inline_yaml_map("{}").unwrap().is_empty());
        assert!(parse_inline_yaml_map("{ }  # nothing").unwrap().is_empty());
        assert!(parse_inline_yaml_map("{a: b").is_err());
        assert!(parse_inline_yaml_map("cluster: x").is_err());
    }
}
