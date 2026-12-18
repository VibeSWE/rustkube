//! Pure-Rust TLS connector, custom CA/client certificate loading, and HTTP CONNECT proxying.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http::Uri;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::TokioIo;
use kctl_kubeconfig::{
    ClusterConfig, ProxyScheme, ResolvedClientConfig, encode_base64, resolve_proxy,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tower_service::Service;

use crate::error::ClientError;

const PROXY_CONNECT_MAX_HEADER_BYTES: usize = 16 * 1024;

/// Type-erased async byte stream used for plain, TLS, and proxied transports.
trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIo for T {}

/// Transport stream returned by [`HttpsConnector`] to hyper.
pub struct Transport {
    inner: Box<dyn AsyncIo>,
    negotiated_h2: bool,
}

impl Transport {
    fn new(inner: impl AsyncIo + 'static, negotiated_h2: bool) -> Self {
        Self {
            inner: Box::new(inner),
            negotiated_h2,
        }
    }
}

impl std::fmt::Debug for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transport")
            .field("negotiated_h2", &self.negotiated_h2)
            .finish()
    }
}

impl AsyncRead for Transport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        AsyncRead::poll_read(Pin::new(&mut *this.inner), cx, buf)
    }
}

impl AsyncWrite for Transport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        AsyncWrite::poll_write(Pin::new(&mut *this.inner), cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        AsyncWrite::poll_flush(Pin::new(&mut *this.inner), cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        AsyncWrite::poll_shutdown(Pin::new(&mut *this.inner), cx)
    }
}

impl Connection for Transport {
    fn connected(&self) -> Connected {
        let connected = Connected::new();
        if self.negotiated_h2 {
            connected.negotiated_h2()
        } else {
            connected
        }
    }
}

#[derive(Debug)]
struct InsecureServerVerifier {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for InsecureServerVerifier {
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
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

struct ProxyEndpoint {
    scheme: ProxyScheme,
    host: String,
    port: u16,
    authorization: Option<String>,
}

impl Clone for ProxyEndpoint {
    fn clone(&self) -> Self {
        Self {
            scheme: self.scheme,
            host: self.host.clone(),
            port: self.port,
            authorization: self.authorization.clone(),
        }
    }
}

/// Hyper connector supporting HTTP, HTTPS via rustls, and HTTP CONNECT proxies.
#[derive(Clone)]
pub struct HttpsConnector {
    tls: Option<TlsConnector>,
    proxy: Option<ProxyEndpoint>,
    proxy_tls: Option<TlsConnector>,
    sni_override: Option<Arc<str>>,
    connect_timeout: Duration,
}

impl std::fmt::Debug for HttpsConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpsConnector")
            .field("tls", &self.tls.is_some())
            .field("proxy", &self.proxy.is_some())
            .field("connect_timeout", &self.connect_timeout)
            .finish()
    }
}

impl HttpsConnector {
    /// Builds a connector from resolved kubeconfig settings (ALPN `h2`, `http/1.1`).
    ///
    /// # Errors
    /// Returns a [`ClientError`] when TLS materials, proxy configuration, or URLs are invalid.
    pub fn from_config(
        config: &ResolvedClientConfig,
        connect_timeout: Duration,
    ) -> Result<Self, ClientError> {
        Self::from_config_with_alpn(
            config,
            connect_timeout,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        )
    }

    /// Builds a connector restricted to HTTP/1.1 ALPN for protocol upgrades (WebSocket, SPDY/3.1).
    ///
    /// # Errors
    /// Returns a [`ClientError`] when TLS materials, proxy configuration, or URLs are invalid.
    pub fn from_config_http1(
        config: &ResolvedClientConfig,
        connect_timeout: Duration,
    ) -> Result<Self, ClientError> {
        Self::from_config_with_alpn(config, connect_timeout, vec![b"http/1.1".to_vec()])
    }

    fn from_config_with_alpn(
        config: &ResolvedClientConfig,
        connect_timeout: Duration,
        alpn: Vec<Vec<u8>>,
    ) -> Result<Self, ClientError> {
        let server_uri = parse_server_uri(&config.server)?;
        let server_scheme = server_uri.scheme_str().unwrap_or("").to_ascii_lowercase();
        if server_scheme != "http" && server_scheme != "https" {
            return Err(ClientError::invalid_url(
                "server URL scheme must be http or https",
            ));
        }

        let cluster = ClusterConfig {
            server: config.server.clone(),
            certificate_authority: config.certificate_authority_path.clone(),
            certificate_authority_data: config.certificate_authority_data.clone(),
            insecure_skip_tls_verify: Some(config.insecure_skip_tls_verify),
            tls_server_name: config.tls_server_name.clone(),
            proxy_url: config.proxy_url.clone(),
            disable_compression: Some(config.disable_compression),
        };
        let proxy_url = resolve_proxy(&cluster)?;
        let proxy = match proxy_url {
            Some(proxy) => {
                let authorization = proxy.username.as_ref().map(|username| {
                    let password = proxy
                        .password
                        .as_ref()
                        .map_or("", kctl_kubeconfig::SecretString::expose_secret);
                    let credentials = format!("{username}:{password}");
                    format!("Basic {}", encode_base64(credentials.as_bytes()))
                });
                Some(ProxyEndpoint {
                    scheme: proxy.scheme,
                    host: proxy.host,
                    port: proxy.port,
                    authorization,
                })
            }
            None => None,
        };
        if let Some(endpoint) = &proxy {
            if endpoint.scheme == ProxyScheme::Socks5 {
                return Err(ClientError::invalid_config(
                    "SOCKS5 proxy scheme is not supported by the HTTP CONNECT connector",
                ));
            }
        }

        let target_tls = if server_scheme == "https" {
            let tls_config = build_target_tls_config(config, alpn)?;
            Some(TlsConnector::from(Arc::new(tls_config)))
        } else {
            None
        };
        let proxy_tls = if proxy
            .as_ref()
            .is_some_and(|endpoint| endpoint.scheme == ProxyScheme::Https)
        {
            let tls_config = build_default_tls_config(&[b"http/1.1".to_vec()])?;
            Some(TlsConnector::from(Arc::new(tls_config)))
        } else {
            None
        };
        let sni_override = config
            .tls_server_name
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(Arc::from);
        Ok(Self {
            tls: target_tls,
            proxy,
            proxy_tls,
            sni_override,
            connect_timeout,
        })
    }

    async fn connect_uri(&self, uri: &Uri) -> Result<TokioIo<Transport>, ClientError> {
        let scheme = uri.scheme_str().unwrap_or("").to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(ClientError::invalid_url(
                "request URI scheme must be http or https",
            ));
        }
        let host = uri
            .host()
            .ok_or_else(|| ClientError::invalid_url("request URI is missing host"))?
            .to_owned();
        let port = uri
            .port_u16()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let bare_host = strip_brackets(&host).to_owned();

        if let Some(proxy) = &self.proxy {
            let mut stream = self.connect_proxy(proxy, &host, port, &scheme).await?;
            if scheme == "https" {
                stream = self.handshake_target_tls(stream, &bare_host).await?;
            }
            return Ok(TokioIo::new(stream));
        }

        let tcp = connect_tcp(&bare_host, port).await?;
        let transport = if scheme == "https" {
            self.handshake_target_tls(Transport::new(tcp, false), &bare_host)
                .await?
        } else {
            Transport::new(tcp, false)
        };
        Ok(TokioIo::new(transport))
    }

    async fn connect_proxy(
        &self,
        proxy: &ProxyEndpoint,
        target_host: &str,
        target_port: u16,
        target_scheme: &str,
    ) -> Result<Transport, ClientError> {
        let tcp = connect_tcp(&proxy.host, proxy.port).await?;
        let mut stream =
            if proxy.scheme == ProxyScheme::Https {
                let connector = self.proxy_tls.as_ref().ok_or_else(|| {
                    ClientError::tls("HTTPS proxy TLS connector is not configured")
                })?;
                let server_name = ServerName::try_from(proxy.host.clone())
                    .map_err(|_err| ClientError::invalid_config("invalid proxy TLS server name"))?;
                let tls = connector.connect(server_name, tcp).await.map_err(|err| {
                    ClientError::tls(format!("proxy TLS handshake failed: {err}"))
                })?;
                Transport::new(tls, false)
            } else {
                Transport::new(tcp, false)
            };

        let authority = authority_for(target_host, target_port);
        let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if let Some(authorization) = &proxy.authorization {
            request.push_str("Proxy-Authorization: ");
            request.push_str(authorization);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        stream.write_all(request.as_bytes()).await.map_err(|err| {
            ClientError::connect(format!("failed writing proxy CONNECT request: {err}"))
        })?;
        stream.flush().await.map_err(|err| {
            ClientError::connect(format!("failed flushing proxy CONNECT request: {err}"))
        })?;

        let mut header = Vec::new();
        loop {
            if header.len() >= PROXY_CONNECT_MAX_HEADER_BYTES {
                return Err(ClientError::connect(
                    "proxy CONNECT response header exceeded limit",
                ));
            }
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).await.map_err(|err| {
                ClientError::connect(format!("failed reading proxy CONNECT response: {err}"))
            })?;
            if let Some(&value) = byte.first() {
                header.push(value);
            }
            if header.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let status_line = header
            .split(|byte| *byte == b'\n')
            .next()
            .map(|line| String::from_utf8_lossy(line).trim().to_owned())
            .unwrap_or_default();
        let code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or(0);
        if code != 200 {
            return Err(ClientError::connect(format!(
                "proxy CONNECT for {target_scheme}://{target_host}:{target_port} failed with HTTP {code}"
            )));
        }
        Ok(stream)
    }

    async fn handshake_target_tls(
        &self,
        stream: Transport,
        host: &str,
    ) -> Result<Transport, ClientError> {
        let connector = self
            .tls
            .as_ref()
            .ok_or_else(|| ClientError::tls("TLS connector is not configured"))?;
        let name_source = self.sni_override.as_deref().unwrap_or(host).to_owned();
        let server_name = ServerName::try_from(name_source)
            .map_err(|_err| ClientError::invalid_config("invalid TLS server name"))?;
        let tls = connector
            .connect(server_name, stream)
            .await
            .map_err(|err| ClientError::tls(format!("TLS handshake failed: {err}")))?;
        let negotiated_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
        Ok(Transport::new(tls, negotiated_h2))
    }
}

impl Service<Uri> for HttpsConnector {
    type Response = TokioIo<Transport>;
    type Error = ClientError;
    type Future =
        Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send + 'static>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        let connector = self.clone();
        Box::pin(async move {
            match tokio::time::timeout(connector.connect_timeout, connector.connect_uri(&dst)).await
            {
                Ok(result) => result,
                Err(_) => Err(ClientError::timeout("connection setup timed out")),
            }
        })
    }
}

fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host)
}

fn authority_for(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn parse_server_uri(server: &str) -> Result<Uri, ClientError> {
    let trimmed = server.trim();
    if trimmed.is_empty() {
        return Err(ClientError::invalid_config("server URL is empty"));
    }
    let uri: Uri = trimmed
        .parse()
        .map_err(|_err| ClientError::invalid_url("server URL is malformed"))?;
    if uri.host().is_none() {
        return Err(ClientError::invalid_url("server URL is missing host"));
    }
    Ok(uri)
}

async fn connect_tcp(host: &str, port: u16) -> Result<TcpStream, ClientError> {
    let stream = TcpStream::connect((host, port)).await.map_err(|err| {
        ClientError::connect(format!("failed to connect to {host}:{port}: {err}"))
    })?;
    let _nodelay = stream.set_nodelay(true);
    Ok(stream)
}

fn secret_bytes_or_file(
    data: Option<&kctl_kubeconfig::SecretBytes>,
    path: Option<&str>,
    what: &str,
) -> Result<Option<Vec<u8>>, ClientError> {
    if let Some(data) = data {
        if !data.is_empty() {
            return Ok(Some(data.expose_secret().to_vec()));
        }
    }
    let Some(path) = path.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    std::fs::read(path).map(Some).map_err(|err| {
        ClientError::invalid_config(format!("failed to read {what} `{path}`: {}", err.kind()))
    })
}

fn build_root_store(config: &ResolvedClientConfig) -> Result<RootCertStore, ClientError> {
    let ca_bytes = secret_bytes_or_file(
        config.certificate_authority_data.as_ref(),
        config.certificate_authority_path.as_deref(),
        "certificate authority",
    )?;
    let Some(ca_bytes) = ca_bytes else {
        let mut roots = RootCertStore::empty();
        roots
            .roots
            .extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        return Ok(roots);
    };
    let mut roots = RootCertStore::empty();
    let mut valid = 0usize;
    for cert in CertificateDer::pem_slice_iter(&ca_bytes) {
        let cert = cert.map_err(|_err| {
            ClientError::invalid_config("certificate authority PEM data is malformed")
        })?;
        if roots.add(cert).is_ok() {
            valid += 1;
        }
    }
    if valid == 0 {
        return Err(ClientError::invalid_config(
            "certificate authority contains no valid PEM certificates",
        ));
    }
    Ok(roots)
}

fn load_client_identity(
    config: &ResolvedClientConfig,
) -> Result<Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>, ClientError> {
    let cert_bytes = secret_bytes_or_file(
        config.client_certificate_data.as_ref(),
        config.client_certificate_path.as_deref(),
        "client certificate",
    )?;
    let key_bytes = secret_bytes_or_file(
        config.client_key_data.as_ref(),
        config.client_key_path.as_deref(),
        "client key",
    )?;
    match (cert_bytes, key_bytes) {
        (None, None) => Ok(None),
        (Some(_), None) | (None, Some(_)) => Err(ClientError::invalid_config(
            "client certificate and client key must be configured together",
        )),
        (Some(cert_bytes), Some(key_bytes)) => {
            let mut certs = Vec::new();
            for cert in CertificateDer::pem_slice_iter(&cert_bytes) {
                let cert = cert.map_err(|_err| {
                    ClientError::invalid_config("client certificate PEM data is malformed")
                })?;
                certs.push(cert);
            }
            if certs.is_empty() {
                return Err(ClientError::invalid_config(
                    "client certificate contains no valid PEM certificates",
                ));
            }
            let key = PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|_err| {
                ClientError::invalid_config("client key PEM data is malformed or unsupported")
            })?;
            Ok(Some((certs, key)))
        }
    }
}

fn finish_client_config(
    builder: rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>,
    config: &ResolvedClientConfig,
    alpn: Vec<Vec<u8>>,
) -> Result<ClientConfig, ClientError> {
    let identity = load_client_identity(config)?;
    let mut client_config = match identity {
        Some((certs, key)) => builder.with_client_auth_cert(certs, key).map_err(|err| {
            ClientError::tls(format!("failed to configure client certificate: {err}"))
        })?,
        None => builder.with_no_client_auth(),
    };
    client_config.alpn_protocols = alpn;
    Ok(client_config)
}

#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn build_target_tls_config(
    config: &ResolvedClientConfig,
    alpn: Vec<Vec<u8>>,
) -> Result<ClientConfig, ClientError> {
    let provider = ring_provider();
    let algorithms = provider.signature_verification_algorithms;
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| ClientError::tls(format!("failed to configure TLS versions: {err}")))?;
    let builder = if config.insecure_skip_tls_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureServerVerifier { algorithms }))
    } else {
        let roots = build_root_store(config)?;
        builder.with_root_certificates(roots)
    };
    finish_client_config(builder, config, alpn)
}

fn build_default_tls_config(alpn: &[Vec<u8>]) -> Result<ClientConfig, ClientError> {
    let provider = ring_provider();
    let mut roots = RootCertStore::empty();
    roots
        .roots
        .extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| ClientError::tls(format!("failed to configure TLS versions: {err}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.to_vec();
    Ok(config)
}
