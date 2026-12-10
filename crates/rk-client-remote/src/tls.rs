//! Pure-Rust PEM/DER certificate loading, `rustls` (`ring`) TLS configuration,
//! HTTP/2 ALPN connector, and live mTLS client certificate rotation.

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::io;
use std::path::Path;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use hyper::rt::{Read, ReadBufCursor, Write};
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::TokioIo;
use rk_client_api::ClientError;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    ServerName, UnixTime,
};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tower_service::Service;
use zeroize::Zeroizing;

use crate::config::{
    CaTrust, ClientCertSource, MAX_CERT_MATERIAL_BYTES, read_file_bounded, read_file_bounded_async,
    read_file_bounded_zeroizing, read_private_file_bounded, read_private_file_bounded_async,
};

/// Parsed client certificate chain and private key ready for `rustls`.
pub(crate) struct LoadedClientCert {
    pub(crate) chain: Vec<CertificateDer<'static>>,
    pub(crate) key: PrivateKeyDer<'static>,
    /// Raw `(cert_bytes, key_bytes)` snapshot used to detect file rotation on disk.
    pub(crate) fingerprint: Option<CertFingerprint>,
}

/// Redacted raw credential bytes snapshot for change detection on disk.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct CertFingerprint {
    cert_raw: Vec<u8>,
    key_raw: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for CertFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertFingerprint")
            .field("cert_bytes", &self.cert_raw.len())
            .field("key_bytes", &"[REDACTED]")
            .finish()
    }
}

impl CertFingerprint {
    pub(crate) fn new(cert_raw: Vec<u8>, key_raw: Zeroizing<Vec<u8>>) -> Self {
        Self { cert_raw, key_raw }
    }
}

/// Builds a `rustls::ClientConfig` backed strictly by the `ring` crypto provider
/// (ADR-020), negotiating ALPN `h2` with `http/1.1` fallback.
pub(crate) fn build_tls_client_config(
    ca_trust: &CaTrust,
    client_cert: Option<LoadedClientCert>,
) -> Result<Arc<ClientConfig>, ClientError> {
    // ADR-020 mandates the single `ring` crypto stack (no `aws-lc-rs` unless `fips`).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| ClientError::transport(format!("failed to initialize TLS versions: {e}")))?;

    let with_verifier = match ca_trust {
        CaTrust::InsecureSkipVerify => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureServerCertVerifier { provider })),
        other => {
            let roots = build_root_cert_store(other)?;
            builder.with_root_certificates(roots)
        }
    };

    let mut tls_cfg = match client_cert {
        Some(loaded) => with_verifier
            .with_client_auth_cert(loaded.chain, loaded.key)
            .map_err(|e| {
                ClientError::invalid_argument(format!(
                    "failed to configure mTLS client certificate: {e}"
                ))
            })?,
        None => with_verifier.with_no_client_auth(),
    };

    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(tls_cfg))
}

/// Asynchronously builds a `rustls::ClientConfig`, loading any file-backed CA
/// bundle via `tokio::fs` so live mTLS rotation inside `active_http_client()`
/// never blocks a Tokio worker thread and remains governed by request deadlines.
pub(crate) async fn build_tls_client_config_async(
    ca_trust: &CaTrust,
    client_cert: Option<LoadedClientCert>,
) -> Result<Arc<ClientConfig>, ClientError> {
    match ca_trust {
        CaTrust::File(path) => {
            let bytes = read_file_bounded_async(path, MAX_CERT_MATERIAL_BYTES, "CA bundle").await?;
            let loaded_ca = CaTrust::Pem(bytes.to_vec());
            build_tls_client_config(&loaded_ca, client_cert)
        }
        other => build_tls_client_config(other, client_cert),
    }
}

fn build_root_cert_store(ca_trust: &CaTrust) -> Result<RootCertStore, ClientError> {
    let mut store = RootCertStore::empty();
    match ca_trust {
        CaTrust::WebPkiRoots => {
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        CaTrust::Pem(bytes) => {
            let certs = decode_certs(bytes)?;
            add_certs_to_store(&mut store, certs)?;
        }
        CaTrust::Der(ders) => {
            if ders.is_empty() {
                return Err(ClientError::invalid_argument(
                    "CA DER certificate list must not be empty",
                ));
            }
            let certs = ders
                .iter()
                .map(|d| CertificateDer::from(d.clone()))
                .collect();
            add_certs_to_store(&mut store, certs)?;
        }
        CaTrust::File(path) => {
            let bytes = read_file_bounded(path, MAX_CERT_MATERIAL_BYTES, "CA bundle")?;
            let certs = decode_certs(&bytes)?;
            add_certs_to_store(&mut store, certs)?;
        }
        CaTrust::InsecureSkipVerify => {}
    }
    Ok(store)
}

fn add_certs_to_store(
    store: &mut RootCertStore,
    certs: Vec<CertificateDer<'static>>,
) -> Result<(), ClientError> {
    if certs.is_empty() {
        return Err(ClientError::invalid_argument(
            "CA bundle did not contain any valid X.509 certificates",
        ));
    }
    for (idx, cert) in certs.into_iter().enumerate() {
        store.add(cert).map_err(|e| {
            ClientError::invalid_argument(format!(
                "CA bundle certificate #{idx} is invalid X.509: {e}"
            ))
        })?;
    }
    Ok(())
}

/// Synchronously loads the initial client certificate and key from [`ClientCertSource`].
pub(crate) fn load_client_cert_sync(
    source: &ClientCertSource,
) -> Result<LoadedClientCert, ClientError> {
    match source {
        ClientCertSource::InlinePem { cert_pem, key_pem } => {
            let chain = decode_certs(cert_pem)?;
            let key = decode_private_key(key_pem)?;
            Ok(LoadedClientCert {
                chain,
                key,
                fingerprint: None,
            })
        }
        ClientCertSource::InlineDer {
            cert_chain_der,
            key_der,
        } => {
            if cert_chain_der.is_empty() {
                return Err(ClientError::invalid_argument(
                    "mTLS client DER certificate chain must not be empty",
                ));
            }
            let chain = cert_chain_der
                .iter()
                .map(|d| CertificateDer::from(d.clone()))
                .collect();
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec()));
            Ok(LoadedClientCert {
                chain,
                key,
                fingerprint: None,
            })
        }
        ClientCertSource::Files {
            cert_path,
            key_path,
            private,
            ..
        } => {
            let (cert_raw, key_raw) = read_client_cert_files_sync(cert_path, key_path, *private)?;
            parse_client_cert_pair(cert_raw, key_raw)
        }
    }
}

/// Synchronously reads client cert and key files (the initial load of a
/// [`ClientCertSource::Files`]); same combined-file and `private` rules as
/// [`read_client_cert_files_async`].
pub(crate) fn read_client_cert_files_sync(
    cert_path: &Path,
    key_path: &Path,
    private: bool,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), ClientError> {
    if private {
        if cert_path == key_path {
            let raw = read_private_file_bounded(
                cert_path,
                MAX_CERT_MATERIAL_BYTES,
                "client certificate",
            )?;
            return Ok((raw.to_vec(), raw));
        }
        let cert_raw =
            read_private_file_bounded(cert_path, MAX_CERT_MATERIAL_BYTES, "client certificate")?
                .to_vec();
        let key_raw =
            read_private_file_bounded(key_path, MAX_CERT_MATERIAL_BYTES, "client private key")?;
        return Ok((cert_raw, key_raw));
    }
    if cert_path == key_path {
        // One combined cert + key PEM: read it ONCE so a concurrent atomic
        // rotation can never pair a new cert with an old key.
        let raw = read_file_bounded_zeroizing(
            cert_path,
            MAX_CERT_MATERIAL_BYTES,
            "client certificate",
            false,
        )?;
        return Ok((raw.to_vec(), raw));
    }
    let cert_raw = read_file_bounded(cert_path, MAX_CERT_MATERIAL_BYTES, "client certificate")?;
    let key_raw = read_file_bounded_zeroizing(
        key_path,
        MAX_CERT_MATERIAL_BYTES,
        "client private key",
        false,
    )?;
    Ok((cert_raw, key_raw))
}

/// Asynchronously reads client cert and key files from disk for live rotation checks.
///
/// When `cert_path == key_path` (one combined `CERTIFICATE` + `PRIVATE KEY`
/// PEM, as written by an atomically-renaming certificate rotator) the file
/// is read ONCE, so a rotation between two reads can never pair a new
/// certificate with an old key. `private` files are re-checked on EVERY
/// reload ([`read_private_file_bounded_async`]: `O_NOFOLLOW`, regular file,
/// no group/other permissions).
pub(crate) async fn read_client_cert_files_async(
    cert_path: &Path,
    key_path: &Path,
    private: bool,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), ClientError> {
    if private {
        if cert_path == key_path {
            let raw = read_private_file_bounded_async(
                cert_path,
                MAX_CERT_MATERIAL_BYTES,
                "client certificate",
            )
            .await?;
            return Ok((raw.to_vec(), raw));
        }
        let cert_raw = read_private_file_bounded_async(
            cert_path,
            MAX_CERT_MATERIAL_BYTES,
            "client certificate",
        )
        .await?
        .to_vec();
        let key_raw = read_private_file_bounded_async(
            key_path,
            MAX_CERT_MATERIAL_BYTES,
            "client private key",
        )
        .await?;
        return Ok((cert_raw, key_raw));
    }
    if cert_path == key_path {
        let raw = read_file_bounded_async(cert_path, MAX_CERT_MATERIAL_BYTES, "client certificate")
            .await?;
        return Ok((raw.to_vec(), raw));
    }
    let cert_raw =
        read_file_bounded_async(cert_path, MAX_CERT_MATERIAL_BYTES, "client certificate")
            .await?
            .to_vec();
    let key_raw =
        read_file_bounded_async(key_path, MAX_CERT_MATERIAL_BYTES, "client private key").await?;
    Ok((cert_raw, key_raw))
}

/// Parses raw cert/key file contents (PEM or DER) into [`LoadedClientCert`] with fingerprint.
pub(crate) fn parse_client_cert_pair(
    cert_raw: Vec<u8>,
    key_raw: Zeroizing<Vec<u8>>,
) -> Result<LoadedClientCert, ClientError> {
    let chain = decode_certs(&cert_raw)?;
    let key = decode_private_key(&key_raw)?;
    let fingerprint = CertFingerprint::new(cert_raw, key_raw);
    Ok(LoadedClientCert {
        chain,
        key,
        fingerprint: Some(fingerprint),
    })
}

// ============================================================================
// Pure-Rust PEM / DER Decoders (zero unsafe, zero private-key leakage)
// ============================================================================

/// Decodes one or more X.509 certificates from PEM or a single raw DER blob.
pub(crate) fn decode_certs(raw: &[u8]) -> Result<Vec<CertificateDer<'static>>, ClientError> {
    if raw.is_empty() || raw.len() > MAX_CERT_MATERIAL_BYTES {
        return Err(ClientError::invalid_argument(
            "certificate payload is empty or exceeds size limit",
        ));
    }
    if looks_like_pem(raw) {
        let text = core::str::from_utf8(raw).map_err(|_e| {
            ClientError::invalid_argument("PEM certificate bundle is not valid UTF-8")
        })?;
        let blocks = decode_pem_blocks(text, &["CERTIFICATE"])?;
        if blocks.is_empty() {
            return Err(ClientError::invalid_argument(
                "PEM bundle contains no CERTIFICATE blocks",
            ));
        }
        return Ok(blocks
            .into_iter()
            .map(|(_, der)| CertificateDer::from(der))
            .collect());
    }
    if raw.first() == Some(&0x30) {
        return Ok(vec![CertificateDer::from(raw.to_vec())]);
    }
    Err(ClientError::invalid_argument(
        "unrecognized certificate format (expected PEM or ASN.1 DER)",
    ))
}

/// Decodes a client private key from PEM (`PRIVATE KEY`, `EC PRIVATE KEY`,
/// `RSA PRIVATE KEY`) or raw PKCS#8 DER.
pub(crate) fn decode_private_key(raw: &[u8]) -> Result<PrivateKeyDer<'static>, ClientError> {
    if raw.is_empty() || raw.len() > MAX_CERT_MATERIAL_BYTES {
        return Err(ClientError::invalid_argument(
            "client private key payload is empty or exceeds size limit",
        ));
    }
    if looks_like_pem(raw) {
        let text = core::str::from_utf8(raw)
            .map_err(|_e| ClientError::invalid_argument("PEM private key is not valid UTF-8"))?;
        let blocks =
            decode_pem_blocks(text, &["PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY"])?;
        let Some((label, der)) = blocks.into_iter().next() else {
            return Err(ClientError::invalid_argument(
                "PEM private key contains no PRIVATE KEY, EC PRIVATE KEY, or RSA PRIVATE KEY block",
            ));
        };
        return match label {
            "PRIVATE KEY" => Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))),
            "EC PRIVATE KEY" => Ok(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der))),
            "RSA PRIVATE KEY" => Ok(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der))),
            _ => Err(ClientError::invalid_argument("unsupported PEM key block")),
        };
    }
    if raw.first() == Some(&0x30) {
        return Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(raw.to_vec())));
    }
    Err(ClientError::invalid_argument(
        "unrecognized client private key format (expected PEM or PKCS#8 DER)",
    ))
}

fn looks_like_pem(raw: &[u8]) -> bool {
    raw.windows(b"-----BEGIN ".len())
        .any(|w| w == b"-----BEGIN ")
}

fn decode_pem_blocks<'a>(
    pem: &str,
    allowed_labels: &[&'a str],
) -> Result<Vec<(&'a str, Vec<u8>)>, ClientError> {
    let mut out = Vec::new();
    let mut active_label: Option<&'a str> = None;
    let mut b64 = Zeroizing::new(String::new());

    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if let Some(label) = active_label {
            if let Some(end_label) = line
                .strip_prefix("-----END ")
                .and_then(|s| s.strip_suffix("-----"))
            {
                if end_label != label {
                    return Err(ClientError::invalid_argument("mismatched PEM END label"));
                }
                let decoded = B64_STANDARD.decode(b64.as_bytes()).map_err(|_e| {
                    ClientError::invalid_argument("invalid base64 inside PEM block")
                })?;
                if decoded.is_empty() {
                    return Err(ClientError::invalid_argument("empty PEM block"));
                }
                out.push((label, decoded));
                b64.clear();
                active_label = None;
            } else if !line.is_empty() {
                b64.push_str(line);
            }
        } else if let Some(begin_label) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|s| s.strip_suffix("-----"))
        {
            if let Some(&matched) = allowed_labels.iter().find(|&&l| l == begin_label) {
                active_label = Some(matched);
                b64.clear();
            }
        }
    }

    if active_label.is_some() {
        return Err(ClientError::invalid_argument("unterminated PEM block"));
    }
    Ok(out)
}

// ============================================================================
// Explicit Opt-In Insecure Server Verifier (Tests / Development Only)
// ============================================================================

#[derive(Debug)]
struct InsecureServerCertVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for InsecureServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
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
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ============================================================================
// Hyper Legacy Connector (`https://` TLS + ALPN h2, `http://` loopback)
// ============================================================================

/// Stream produced by [`HttpsConnector`], supporting both TLS (with ALPN `h2`)
/// and plaintext TCP (for local `http://` test servers).
pub(crate) enum MaybeTlsStream {
    Plain(TokioIo<TcpStream>),
    Tls(Box<TokioIo<TlsStream<TcpStream>>>),
}

impl Connection for MaybeTlsStream {
    fn connected(&self) -> Connected {
        match self {
            Self::Plain(_) => Connected::new(),
            Self::Tls(tls) => {
                let (_, session) = tls.inner().get_ref();
                if session.alpn_protocol() == Some(b"h2") {
                    Connected::new().negotiated_h2()
                } else {
                    Connected::new()
                }
            }
        }
    }
}

impl Read for MaybeTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl Write for MaybeTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(s) => s.is_write_vectored(),
            Self::Tls(s) => s.is_write_vectored(),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Tls(s) => Pin::new(&mut **s).poll_write_vectored(cx, bufs),
        }
    }
}

/// Custom `hyper_util` connector dialing TCP + `tokio-rustls` with ALPN `h2`
/// and bounded connect timeout.
#[derive(Clone)]
pub(crate) struct HttpsConnector {
    tls: TlsConnector,
    connect_timeout: Duration,
    tls_server_name: Option<ServerName<'static>>,
    allow_plaintext: bool,
}

impl HttpsConnector {
    pub(crate) fn new(
        tls_config: Arc<ClientConfig>,
        connect_timeout: Duration,
        tls_server_name: Option<ServerName<'static>>,
        allow_plaintext: bool,
    ) -> Self {
        Self {
            tls: TlsConnector::from(tls_config),
            connect_timeout,
            tls_server_name,
            allow_plaintext,
        }
    }
}

/// Boxed future returned by [`HttpsConnector`].
pub(crate) type ConnectFuture =
    Pin<Box<dyn Future<Output = Result<MaybeTlsStream, io::Error>> + Send>>;

impl Service<http::Uri> for HttpsConnector {
    type Response = MaybeTlsStream;
    type Error = io::Error;
    type Future = ConnectFuture;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: http::Uri) -> Self::Future {
        let tls = self.tls.clone();
        let timeout = self.connect_timeout;
        let tls_server_name = self.tls_server_name.clone();
        let allow_plaintext = self.allow_plaintext;
        Box::pin(
            async move { connect_uri(uri, tls, timeout, tls_server_name, allow_plaintext).await },
        )
    }
}

async fn connect_uri(
    uri: http::Uri,
    tls: TlsConnector,
    connect_timeout: Duration,
    tls_server_name: Option<ServerName<'static>>,
    allow_plaintext: bool,
) -> Result<MaybeTlsStream, io::Error> {
    let is_https = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => {
            if !allow_plaintext {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "plaintext http:// transport is disabled for this client configuration",
                ));
            }
            false
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported URI scheme {other:?}"),
            ));
        }
    };
    let raw_host = uri
        .host()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "URI missing host"))?;
    let host = raw_host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(raw_host)
        .to_owned();
    let port = uri.port_u16().unwrap_or(if is_https { 443 } else { 80 });

    let fut = async move {
        let tcp = TcpStream::connect((host.as_str(), port)).await?;
        drop(tcp.set_nodelay(true));
        if !is_https {
            return Ok(MaybeTlsStream::Plain(TokioIo::new(tcp)));
        }
        let server_name = match tls_server_name {
            Some(override_name) => override_name,
            None => ServerName::try_from(host).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid TLS server name: {e}"),
                )
            })?,
        };
        let tls_stream = tls.connect(server_name, tcp).await?;
        Ok(MaybeTlsStream::Tls(Box::new(TokioIo::new(tls_stream))))
    };

    tokio::time::timeout(connect_timeout, fut)
        .await
        .map_err(|_elapsed| io::Error::new(io::ErrorKind::TimedOut, "TCP/TLS connect timed out"))?
}
