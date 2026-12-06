//! Upstream TLS material: the kubelet client (`KubeletClientConfig`,
//! verified serving certificate + mTLS client certificate) and the TLS client
//! for `https:` pod / service / non-kubelet node-port proxy backends.
//!
//! Kubelet serving certificates are **always** strictly verified against the
//! configured kubelet CA bundle (an empty kubelet CA bundle is a configuration
//! error). For `https:` proxy backends (`pods|services|nodes/proxy` on
//! non-kubelet ports), callers may supply an explicit `backend_ca` bundle or
//! opt into `insecure_skip_tls_verify_backend` to match upstream
//! `pkg/controlplane/apiserver/config.go:433-442` (`CreateProxyTransport`:
//! `&tls.Config{InsecureSkipVerify: true}`, since pod/service proxying is
//! IP-based). Without either, `https:` backends are refused (`502`).

use std::sync::Arc;
use std::time::Duration;

use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::aggregation::IdentityHeaders;
use crate::error::ApiError;

/// Default kubelet port (`--kubelet-port`, `10250`).
pub const DEFAULT_KUBELET_PORT: u16 = 10250;

/// Upstream default `--kubelet-preferred-address-types`.
pub const DEFAULT_PREFERRED_ADDRESS_TYPES: [&str; 5] = [
    "Hostname",
    "InternalDNS",
    "InternalIP",
    "ExternalDNS",
    "ExternalIP",
];

/// How the API server reaches and authenticates to kubelets
/// (upstream `KubeletClientConfig`).
pub struct KubeletClientConfig {
    /// CA bundle the kubelet serving certificates must chain to
    /// (`--kubelet-certificate-authority`). Required (non-empty).
    pub ca: Vec<CertificateDer<'static>>,
    /// Client certificate chain presented to kubelets
    /// (`--kubelet-client-certificate`, leaf first). Empty = no client
    /// certificate (kubelets then reject the API server with `401`).
    pub client_cert_chain: Vec<CertificateDer<'static>>,
    /// Client key (`--kubelet-client-key`); required with a client chain.
    pub client_key: Option<PrivateKeyDer<'static>>,
    /// Port used when a Node reports no `daemonEndpoints.kubeletEndpoint`.
    pub default_port: u16,
    /// `status.addresses[].type` preference order.
    pub preferred_address_types: Vec<String>,
}

impl Default for KubeletClientConfig {
    fn default() -> Self {
        Self {
            ca: Vec::new(),
            client_cert_chain: Vec::new(),
            client_key: None,
            default_port: DEFAULT_KUBELET_PORT,
            preferred_address_types: DEFAULT_PREFERRED_ADDRESS_TYPES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }
}

impl core::fmt::Debug for KubeletClientConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KubeletClientConfig")
            .field("ca_certs", &self.ca.len())
            .field("client_cert_chain", &self.client_cert_chain.len())
            .field(
                "client_key",
                &self.client_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("default_port", &self.default_port)
            .field("preferred_address_types", &self.preferred_address_types)
            .finish()
    }
}

/// Node-proxy configuration.
#[derive(Debug)]
pub struct NodeProxyConfig {
    /// Kubelet client.
    pub kubelet: KubeletClientConfig,
    /// CA bundle for `https:` pod / service / non-kubelet node-port
    /// backends. When non-empty, backend serving certificates are verified
    /// against this bundle; when empty, `https:` backends are refused unless
    /// [`Self::insecure_skip_tls_verify_backend`] is set.
    pub backend_ca: Vec<CertificateDer<'static>>,
    /// Skip CA / hostname / expiry verification for `https:` pod, service, and
    /// non-kubelet node-port proxy backends when [`Self::backend_ca`] is empty,
    /// matching upstream `pkg/controlplane/apiserver/config.go:433-442`
    /// (`CreateProxyTransport`: `&tls.Config{InsecureSkipVerify: true}`, used
    /// by `pkg/registry/core/pod/rest/subresources.go:81`,
    /// `pkg/registry/core/service/proxy.go:71`, and
    /// `pkg/registry/core/node/rest/proxy.go:75`).
    ///
    /// Never affects kubelet connections (`Via::Kubelet`), which always verify
    /// against `kubelet.ca` and the node address SAN.
    pub insecure_skip_tls_verify_backend: bool,
    /// Bound on TCP connect + TLS handshake to any upstream.
    pub dial_timeout: Duration,
    /// Bound on waiting for the upstream response head, counted from the
    /// moment the request body has been fully uploaded (at once for
    /// bodiless requests).
    pub response_header_timeout: Duration,
    /// Longest time a proxied request body upload may make no progress —
    /// neither a body frame read from the client nor a byte written to the
    /// upstream socket — before the request fails (`504` when the backend
    /// stopped reading and the upload is stuck on TCP / TLS backpressure,
    /// `502` when the client stopped sending) instead of pinning the
    /// upstream connection.
    pub upload_idle_timeout: Duration,
    /// Upgraded tunnels (exec / attach / port-forward / proxied upgrades,
    /// spliced or translated) without a single byte in either direction for
    /// this long are torn down (kubelet `--streaming-connection-idle-timeout`
    /// default: 4h).
    pub tunnel_idle_timeout: Duration,
    /// Translated exec / attach: once the kubelet finished and every queued
    /// stdout / stderr / exit-status frame **and** the final WebSocket Close
    /// have been flushed to the client, how long the client gets to answer
    /// the Close before the connection is dropped. Draining the queued
    /// frames themselves is bounded only by `tunnel_idle_timeout` (it resets
    /// on every byte written), never by this grace.
    pub stream_close_grace: Duration,
    /// Most response header fields accepted from an upstream.
    pub max_response_headers: usize,
    /// Largest upstream response head (bytes).
    pub max_response_head_bytes: usize,
    /// Allow proxying (`pods|services|nodes/proxy`) to non-global-unicast
    /// addresses (loopback, link-local, …). Refused by default (`address not
    /// allowed`); only single-host development and test clusters should set this.
    pub allow_non_global_unicast: bool,
    /// Optional custom front-proxy request-header names and extra prefixes to
    /// clear before proxying (in addition to standard `X-Remote-User`,
    /// `X-Remote-Uid`, `X-Remote-Group`, `X-Remote-Extra-*` and any
    /// `AggregationState` headers), matching upstream
    /// `pkg/endpoints/filters/authentication.go:93-110`.
    pub request_header_identity: Option<IdentityHeaders>,
}

impl Default for NodeProxyConfig {
    fn default() -> Self {
        Self {
            kubelet: KubeletClientConfig::default(),
            backend_ca: Vec::new(),
            insecure_skip_tls_verify_backend: false,
            dial_timeout: Duration::from_secs(10),
            response_header_timeout: Duration::from_secs(60),
            upload_idle_timeout: Duration::from_secs(120),
            tunnel_idle_timeout: Duration::from_secs(4 * 60 * 60),
            stream_close_grace: Duration::from_secs(5),
            max_response_headers: 100,
            max_response_head_bytes: 64 * 1024,
            allow_non_global_unicast: false,
            request_header_identity: None,
        }
    }
}

#[cold]
#[inline(never)]
fn tls_err(what: &str, e: &dyn core::fmt::Display) -> ApiError {
    ApiError::internal(format!("node proxy {what}: {e}"))
}

fn roots(
    certs: Vec<CertificateDer<'static>>,
    what: &str,
) -> Result<rustls::RootCertStore, ApiError> {
    let mut store = rustls::RootCertStore::empty();
    for c in certs {
        store.add(c).map_err(|e| tls_err(what, &e))?;
    }
    Ok(store)
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    // The ring provider is the workspace TLS backend (no aws-lc / PQ KEMs).
    #[allow(deprecated)]
    let p = rustls::crypto::ring::default_provider();
    Arc::new(p)
}

/// The verified-kubelet rustls client (`http/1.1` ALPN: upgrades).
pub(crate) fn kubelet_client(
    cfg: KubeletClientConfig,
) -> Result<Arc<rustls::ClientConfig>, ApiError> {
    if cfg.ca.is_empty() {
        return Err(ApiError::internal(
            "node proxy: a kubelet CA bundle is required (kubelet serving certificates are always verified)",
        ));
    }
    let builder = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| tls_err("kubelet tls", &e))?
        .with_root_certificates(roots(cfg.ca, "kubelet CA")?);
    let mut c = match (cfg.client_cert_chain.is_empty(), cfg.client_key) {
        (true, None) => builder.with_no_client_auth(),
        (false, Some(key)) => builder
            .with_client_auth_cert(cfg.client_cert_chain, key)
            .map_err(|e| tls_err("kubelet client certificate", &e))?,
        _ => {
            return Err(ApiError::internal(
                "node proxy: kubelet client certificate and key must be configured together",
            ));
        }
    };
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(c))
}

/// TLS verifier for IP-based `https:` pod / service / non-kubelet node proxy
/// backends when `insecure_skip_tls_verify_backend` is enabled, matching
/// upstream `pkg/controlplane/apiserver/config.go:433-442`
/// (`CreateProxyTransport`: `&tls.Config{InsecureSkipVerify: true}`).
///
/// Still rejects malformed leaf DER and enforces TLS 1.2 / 1.3 handshake
/// proof-of-possession signatures (`verify_tls12_signature`,
/// `verify_tls13_signature`), while skipping CA chain, IP/DNS SAN, and
/// validity-window checks.
#[derive(Debug)]
struct InsecureBackendCertVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for InsecureBackendCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        rk_authn::parse_certificate(end_entity.as_ref()).map_err(|_parse_err| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The `https:` proxy-backend client: verified against `ca` when non-empty,
/// unverified (`InsecureSkipVerify`, matching upstream `CreateProxyTransport`)
/// when `insecure_skip_verify` is `true`, or `None` when neither is configured.
pub(crate) fn backend_client(
    ca: Vec<CertificateDer<'static>>,
    insecure_skip_verify: bool,
) -> Result<Option<Arc<rustls::ClientConfig>>, ApiError> {
    if !ca.is_empty() {
        let mut c = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| tls_err("backend tls", &e))?
            .with_root_certificates(roots(ca, "backend CA")?)
            .with_no_client_auth();
        c.alpn_protocols = vec![b"http/1.1".to_vec()];
        return Ok(Some(Arc::new(c)));
    }
    if !insecure_skip_verify {
        return Ok(None);
    }
    let crypto = provider();
    let verifier = Arc::new(InsecureBackendCertVerifier {
        provider: Arc::clone(&crypto),
    });
    let mut c = rustls::ClientConfig::builder_with_provider(crypto)
        .with_safe_default_protocol_versions()
        .map_err(|e| tls_err("backend tls", &e))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Some(Arc::new(c)))
}
