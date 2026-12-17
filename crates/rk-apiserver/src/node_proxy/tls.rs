//! Upstream TLS material: the kubelet client (`KubeletClientConfig`,
//! verified serving certificate + mTLS client certificate), the optional CA
//! bundle for `https:` non-kubelet node-port backends, and the `https:` pod /
//! service endpoint client ([`EndpointTls`]).
//!
//! Kubelets are **always** verified: an empty kubelet CA bundle is a
//! configuration error. An `https:` node-port backend without a configured
//! backend CA bundle is refused (`502`) instead of being dialed unverified.
//! `https:` pod / service endpoints follow upstream kube-apiserver
//! (`CreateProxyTransport`: `InsecureSkipVerify: true`) unless
//! [`EndpointTls::Verified`] is configured; no client certificate is ever
//! presented to them either way.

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

/// How `https:` **pod / service** proxy backends (`pods|services/proxy`)
/// authenticate their serving certificate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EndpointTls {
    /// Upstream kube-apiserver `CreateProxyTransport`
    /// (`InsecureSkipVerify: true`): pods and services are proxied by IP and
    /// their serving certificates (e.g. agnhost `porter`'s self-signed
    /// `localhost` one, exercised by conformance `Proxy version v1 should
    /// proxy through a service and a pod`) neither chain to a CA the API
    /// server knows nor name the pod IP. The handshake signature is still
    /// verified, **no client certificate is presented**, and the address
    /// guards (global-unicast destinations only, no `hostNetwork` pods unless
    /// [`NodeProxyConfig::allow_non_global_unicast`]) are unchanged. Kubelets
    /// and `https:` node-port backends are never affected.
    #[default]
    Unverified,
    /// Verify against [`NodeProxyConfig::backend_ca`] (chain + IP SAN), like
    /// `https:` node-port backends; an empty bundle refuses every `https:`
    /// pod / service backend (`502`).
    Verified,
}

/// Node-proxy configuration.
#[derive(Debug)]
pub struct NodeProxyConfig {
    /// Kubelet client.
    pub kubelet: KubeletClientConfig,
    /// CA bundle for `https:` non-kubelet node-port backends (and pod /
    /// service backends under [`EndpointTls::Verified`]). Empty = those
    /// `https:` backends are refused.
    pub backend_ca: Vec<CertificateDer<'static>>,
    /// `https:` pod / service backend verification (default: upstream's
    /// [`EndpointTls::Unverified`]).
    pub endpoint_tls: EndpointTls,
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
    /// addresses (loopback, link-local, …) and to `spec.hostNetwork` pods
    /// (whose "pod IP" is a node address). Both are refused by default
    /// (`address not allowed`); only single-host development and test
    /// clusters should set this.
    pub allow_non_global_unicast: bool,
    /// Allow `pods/proxy` and `services/proxy` to reach `spec.hostNetwork`
    /// pods (whose address is the node's) while still refusing loopback and
    /// link-local destinations. The embedded server enables this for upstream
    /// parity: host-network pods expose advertised container ports through
    /// the pod proxy, while non-global-unicast addresses remain refused.
    pub allow_host_network_pods: bool,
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
            endpoint_tls: EndpointTls::default(),
            dial_timeout: Duration::from_secs(10),
            response_header_timeout: Duration::from_secs(60),
            upload_idle_timeout: Duration::from_secs(120),
            tunnel_idle_timeout: Duration::from_secs(4 * 60 * 60),
            stream_close_grace: Duration::from_secs(5),
            max_response_headers: 100,
            max_response_head_bytes: 64 * 1024,
            allow_non_global_unicast: false,
            allow_host_network_pods: false,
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

/// Maximum distinct node names whose [`KubeletNodeCertVerifier`] TLS connector
/// is cached (still with session resumption disabled so every handshake runs
/// `verify_server_cert`).
const MAX_CACHED_KUBELET_CONNECTORS: usize = 512;

/// Per-node kubelet TLS connector cache: shares the pre-validated cluster CA
/// verifier and client-cert resolver while binding each node's
/// `ServerCertVerifier` to its Kubernetes node name, so an impostor kubelet
/// certificate (valid for another node on the same cluster CA) is rejected
/// **during** the TLS handshake before the API server presents its mTLS client
/// certificate or completes `Finished`.
pub(crate) struct KubeletTls {
    provider: Arc<rustls::crypto::CryptoProvider>,
    verifier: Arc<rustls::client::WebPkiServerVerifier>,
    client_auth: Arc<dyn rustls::client::ResolvesClientCert>,
    connectors: std::sync::Mutex<std::collections::HashMap<String, tokio_rustls::TlsConnector>>,
}

impl KubeletTls {
    /// Returns a cached `TlsConnector` (building on first use for `node`) whose
    /// server-certificate verifier requires the peer leaf to chain to the
    /// cluster CA, match the dialed IP/DNS SAN, AND identify `node`.
    pub(crate) fn connector_for(&self, node: &str) -> Result<tokio_rustls::TlsConnector, ApiError> {
        if let Some(cached) = self
            .connectors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(node)
            .cloned()
        {
            return Ok(cached);
        }
        let mut c = rustls::ClientConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| tls_err("kubelet tls", &e))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(KubeletNodeCertVerifier {
                inner: Arc::clone(&self.verifier),
                node: node.to_owned(),
            }))
            .with_client_cert_resolver(Arc::clone(&self.client_auth));
        c.alpn_protocols = vec![b"http/1.1".to_vec()];
        // Security invariant: never bypass `verify_server_cert` via TLS session
        // resumption on kubelet dials.
        c.resumption = rustls::client::Resumption::disabled();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(c));
        let key = node.to_owned();
        let mut map = self
            .connectors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= MAX_CACHED_KUBELET_CONNECTORS && !map.contains_key(&key) {
            map.clear();
        }
        Ok(map.entry(key).or_insert(connector).clone())
    }
}

struct NodeIdentityError {
    node: String,
    why: String,
}

impl core::fmt::Debug for NodeIdentityError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(self, f)
    }
}

impl core::fmt::Display for NodeIdentityError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "kubelet serving certificate does not identify node {:?}: {}",
            self.node, self.why
        )
    }
}

impl std::error::Error for NodeIdentityError {}

#[derive(Debug)]
struct KubeletNodeCertVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    node: String,
}

impl rustls::client::danger::ServerCertVerifier for KubeletNodeCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &rustls_pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        super::transport::kubelet_leaf_identifies(Some(end_entity.as_ref()), &self.node).map_err(
            |why| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::Other(
                    rustls::OtherError(Arc::new(NodeIdentityError {
                        node: self.node.clone(),
                        why,
                    })),
                ))
            },
        )?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// The verified-kubelet rustls client factory (`http/1.1` ALPN: upgrades).
pub(crate) fn kubelet_client(cfg: KubeletClientConfig) -> Result<KubeletTls, ApiError> {
    if cfg.ca.is_empty() {
        return Err(ApiError::internal(
            "node proxy: a kubelet CA bundle is required (kubelet serving certificates are always verified)",
        ));
    }
    let root_store = Arc::new(roots(cfg.ca, "kubelet CA")?);
    let p = provider();
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::clone(&root_store),
        Arc::clone(&p),
    )
    .build()
    .map_err(|e| tls_err("kubelet verifier", &e))?;
    let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&p))
        .with_safe_default_protocol_versions()
        .map_err(|e| tls_err("kubelet tls", &e))?
        .with_root_certificates(root_store);
    let base = match (cfg.client_cert_chain.is_empty(), cfg.client_key) {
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
    Ok(KubeletTls {
        provider: p,
        verifier,
        client_auth: base.client_auth_cert_resolver,
        connectors: std::sync::Mutex::new(std::collections::HashMap::new()),
    })
}

/// The upstream `CreateProxyTransport` client for `https:` pod / service
/// endpoints ([`EndpointTls::Unverified`]): any serving certificate is
/// accepted (its handshake signature is still checked), no client
/// certificate is ever presented, `http/1.1` ALPN (upgrades).
pub(crate) fn endpoint_client() -> Result<Arc<rustls::ClientConfig>, ApiError> {
    let p = provider();
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::clone(&p))
        .with_safe_default_protocol_versions()
        .map_err(|e| tls_err("endpoint tls", &e))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(crate::aggregation::tls::SkipVerify(p)))
        .with_no_client_auth();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(c))
}

/// The verified `https:` backend client, if a backend CA is configured.
pub(crate) fn backend_client(
    ca: Vec<CertificateDer<'static>>,
) -> Result<Option<Arc<rustls::ClientConfig>>, ApiError> {
    if ca.is_empty() {
        return Ok(None);
    }
    let mut c = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| tls_err("backend tls", &e))?
        .with_root_certificates(roots(ca, "backend CA")?)
        .with_no_client_auth();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Some(Arc::new(c)))
}
