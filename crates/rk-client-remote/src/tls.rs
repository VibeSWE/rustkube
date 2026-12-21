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
    read_file_bounded_async_with_meta, read_file_bounded_zeroizing_with_meta,
    read_private_file_bounded, read_private_file_bounded_async,
};

/// Parsed client certificate chain and private key ready for `rustls`.
pub(crate) struct LoadedClientCert {
    pub(crate) chain: Vec<CertificateDer<'static>>,
    pub(crate) key: PrivateKeyDer<'static>,
    /// Compact SHA-256 + `stat` snapshot used to detect file rotation on disk.
    pub(crate) fingerprint: Option<CertFingerprint>,
}

/// Compact file identity (`stat`) used as a zero-read fast path on poll ticks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FileStat {
    dev: u64,
    ino: u64,
    len: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    mode: u32,
}

impl FileStat {
    #[cfg(unix)]
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            mode: meta.mode(),
        }
    }

    #[cfg(windows)]
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        use std::os::windows::fs::MetadataExt as _;
        let (mtime_sec, mtime_nsec) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or((0, 0), |d| {
                (
                    i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
                    i64::from(d.subsec_nanos()),
                )
            });
        Self {
            dev: 0,
            ino: 0,
            len: meta.len(),
            mtime_sec,
            mtime_nsec,
            mode: meta.file_attributes(),
        }
    }
}

/// Computes SHA-256 via the `ring` crypto provider bundled with `rustls`.
fn sha256(bytes: &[u8]) -> [u8; 32] {
    #[allow(deprecated)]
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;
    let rustls::SupportedCipherSuite::Tls13(tls13) = suite else {
        return [0_u8; 32];
    };
    let digest = tls13.common.hash_provider.hash(bytes);
    let mut out = [0_u8; 32];
    if let Some(src) = digest.as_ref().get(..32) {
        out.copy_from_slice(src);
    }
    out
}

/// Compact, zero-heap credential fingerprint (SHA-256 digests + `stat` fast path)
/// for change detection on disk without retaining raw PEM/key bytes in RAM.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct CertFingerprint {
    cert_sha256: [u8; 32],
    key_sha256: [u8; 32],
    cert_stat: Option<FileStat>,
    key_stat: Option<FileStat>,
}

impl fmt::Debug for CertFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertFingerprint")
            .field("cert_sha256_prefix", &self.cert_sha256.get(..4))
            .field("key_sha256", &"[REDACTED]")
            .field("cert_stat", &self.cert_stat)
            .field("key_stat", &self.key_stat)
            .finish()
    }
}

impl CertFingerprint {
    /// Returns `true` when both files' current `stat` snapshots match the
    /// previously loaded files (skipping disk reads and PEM allocations).
    pub(crate) fn matches_stat(&self, cert_stat: FileStat, key_stat: FileStat) -> bool {
        self.cert_stat == Some(cert_stat) && self.key_stat == Some(key_stat)
    }

    /// Returns `true` when the SHA-256 digests of both certificate and key
    /// match (even if the files were rewritten to new inodes with identical bytes).
    pub(crate) fn matches_digest(&self, other: &Self) -> bool {
        self.cert_sha256 == other.cert_sha256 && self.key_sha256 == other.key_sha256
    }
}

/// Raw client credential bytes read from disk.
///
/// When `cert_path == key_path` (combined PEM), the file is read ONCE into a
/// single `Zeroizing<Vec<u8>>` without duplicating private key material into a
/// separate non-zeroized `Vec<u8>`.
pub(crate) enum RawClientCertFiles {
    Combined {
        pem: Zeroizing<Vec<u8>>,
        stat: Option<FileStat>,
    },
    Separate {
        cert: Zeroizing<Vec<u8>>,
        key: Zeroizing<Vec<u8>>,
        cert_stat: Option<FileStat>,
        key_stat: Option<FileStat>,
    },
}

impl RawClientCertFiles {
    pub(crate) fn cert_bytes(&self) -> &[u8] {
        match self {
            Self::Combined { pem, .. } => pem.as_slice(),
            Self::Separate { cert, .. } => cert.as_slice(),
        }
    }

    pub(crate) fn key_bytes(&self) -> &[u8] {
        match self {
            Self::Combined { pem, .. } => pem.as_slice(),
            Self::Separate { key, .. } => key.as_slice(),
        }
    }

    pub(crate) fn fingerprint(&self) -> CertFingerprint {
        match self {
            Self::Combined { pem, stat } => {
                let digest = sha256(pem.as_slice());
                CertFingerprint {
                    cert_sha256: digest,
                    key_sha256: digest,
                    cert_stat: *stat,
                    key_stat: *stat,
                }
            }
            Self::Separate {
                cert,
                key,
                cert_stat,
                key_stat,
            } => CertFingerprint {
                cert_sha256: sha256(cert.as_slice()),
                key_sha256: sha256(key.as_slice()),
                cert_stat: *cert_stat,
                key_stat: *key_stat,
            },
        }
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
            let raw = read_client_cert_files_sync(cert_path, key_path, *private)?;
            parse_client_cert_files(&raw)
        }
    }
}

/// Lightweight async `stat` probe used as a fast path before reading PEM bytes
/// from disk on rotation poll ticks.
///
/// For `private` files this uses `symlink_metadata` (`lstat`) and returns
/// `None` if a path is no longer a regular file without group/other permission
/// bits, forcing a fall-through to [`read_client_cert_files_async`] (which
/// opens `O_NOFOLLOW` and returns the canonical refusal error).
pub(crate) async fn stat_client_cert_files_async(
    cert_path: &Path,
    key_path: &Path,
    private: bool,
) -> Option<(FileStat, FileStat)> {
    let cert_stat = stat_one_async(cert_path, private).await?;
    if cert_path == key_path {
        return Some((cert_stat, cert_stat));
    }
    let key_stat = stat_one_async(key_path, private).await?;
    Some((cert_stat, key_stat))
}

async fn stat_one_async(path: &Path, private: bool) -> Option<FileStat> {
    let meta = if private {
        tokio::fs::symlink_metadata(path).await.ok()?
    } else {
        tokio::fs::metadata(path).await.ok()?
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if private && (!meta.file_type().is_file() || meta.mode() & 0o077 != 0) {
            return None;
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        let is_reparse = (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        if private && (is_reparse || meta.file_type().is_symlink() || !meta.file_type().is_file()) {
            return None;
        }
    }
    Some(FileStat::from_metadata(&meta))
}

/// Synchronously reads client cert and key files (the initial load of a
/// [`ClientCertSource::Files`]); same combined-file and `private` rules as
/// [`read_client_cert_files_async`].
pub(crate) fn read_client_cert_files_sync(
    cert_path: &Path,
    key_path: &Path,
    private: bool,
) -> Result<RawClientCertFiles, ClientError> {
    if private {
        if cert_path == key_path {
            let (pem, meta) = read_private_file_bounded(
                cert_path,
                MAX_CERT_MATERIAL_BYTES,
                "client certificate",
            )?;
            return Ok(RawClientCertFiles::Combined {
                pem,
                stat: Some(FileStat::from_metadata(&meta)),
            });
        }
        let (cert, cert_meta) =
            read_private_file_bounded(cert_path, MAX_CERT_MATERIAL_BYTES, "client certificate")?;
        let (key, key_meta) =
            read_private_file_bounded(key_path, MAX_CERT_MATERIAL_BYTES, "client private key")?;
        return Ok(RawClientCertFiles::Separate {
            cert,
            key,
            cert_stat: Some(FileStat::from_metadata(&cert_meta)),
            key_stat: Some(FileStat::from_metadata(&key_meta)),
        });
    }
    if cert_path == key_path {
        // One combined cert + key PEM: read it ONCE so a concurrent atomic
        // rotation can never pair a new cert with an old key, and never copy
        // private key bytes into a second non-zeroized buffer.
        let (pem, meta) = read_file_bounded_zeroizing_with_meta(
            cert_path,
            MAX_CERT_MATERIAL_BYTES,
            "client certificate",
            false,
        )?;
        return Ok(RawClientCertFiles::Combined {
            pem,
            stat: meta.as_ref().map(FileStat::from_metadata),
        });
    }
    let (cert, cert_meta) = read_file_bounded_zeroizing_with_meta(
        cert_path,
        MAX_CERT_MATERIAL_BYTES,
        "client certificate",
        false,
    )?;
    let (key, key_meta) = read_file_bounded_zeroizing_with_meta(
        key_path,
        MAX_CERT_MATERIAL_BYTES,
        "client private key",
        false,
    )?;
    Ok(RawClientCertFiles::Separate {
        cert,
        key,
        cert_stat: cert_meta.as_ref().map(FileStat::from_metadata),
        key_stat: key_meta.as_ref().map(FileStat::from_metadata),
    })
}

/// Asynchronously reads client cert and key files from disk for live rotation checks.
///
/// When `cert_path == key_path` (one combined `CERTIFICATE` + `PRIVATE KEY`
/// PEM, as written by an atomically-renaming certificate rotator) the file
/// is read ONCE into a single `Zeroizing<Vec<u8>>`, so a rotation between two
/// reads can never pair a new certificate with an old key and no non-zeroized
/// copy of the private key is ever created. `private` files are re-checked on
/// EVERY reload ([`read_private_file_bounded_async`]: `O_NOFOLLOW`, regular
/// file, no group/other permissions).
pub(crate) async fn read_client_cert_files_async(
    cert_path: &Path,
    key_path: &Path,
    private: bool,
) -> Result<RawClientCertFiles, ClientError> {
    if private {
        if cert_path == key_path {
            let (pem, meta) = read_private_file_bounded_async(
                cert_path,
                MAX_CERT_MATERIAL_BYTES,
                "client certificate",
            )
            .await?;
            return Ok(RawClientCertFiles::Combined {
                pem,
                stat: Some(FileStat::from_metadata(&meta)),
            });
        }
        let (cert, cert_meta) = read_private_file_bounded_async(
            cert_path,
            MAX_CERT_MATERIAL_BYTES,
            "client certificate",
        )
        .await?;
        let (key, key_meta) = read_private_file_bounded_async(
            key_path,
            MAX_CERT_MATERIAL_BYTES,
            "client private key",
        )
        .await?;
        return Ok(RawClientCertFiles::Separate {
            cert,
            key,
            cert_stat: Some(FileStat::from_metadata(&cert_meta)),
            key_stat: Some(FileStat::from_metadata(&key_meta)),
        });
    }
    if cert_path == key_path {
        let (pem, meta) = read_file_bounded_async_with_meta(
            cert_path,
            MAX_CERT_MATERIAL_BYTES,
            "client certificate",
        )
        .await?;
        return Ok(RawClientCertFiles::Combined {
            pem,
            stat: meta.as_ref().map(FileStat::from_metadata),
        });
    }
    let (cert, cert_meta) =
        read_file_bounded_async_with_meta(cert_path, MAX_CERT_MATERIAL_BYTES, "client certificate")
            .await?;
    let (key, key_meta) =
        read_file_bounded_async_with_meta(key_path, MAX_CERT_MATERIAL_BYTES, "client private key")
            .await?;
    Ok(RawClientCertFiles::Separate {
        cert,
        key,
        cert_stat: cert_meta.as_ref().map(FileStat::from_metadata),
        key_stat: key_meta.as_ref().map(FileStat::from_metadata),
    })
}

/// Parses raw cert/key file contents (PEM or DER) into [`LoadedClientCert`] with fingerprint.
pub(crate) fn parse_client_cert_files(
    raw: &RawClientCertFiles,
) -> Result<LoadedClientCert, ClientError> {
    let chain = decode_certs(raw.cert_bytes())?;
    let key = decode_private_key(raw.key_bytes())?;
    let fingerprint = raw.fingerprint();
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[tokio::test]
    async fn cert_fingerprint_stat_fast_path_and_digest_detection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_path = dir.path().join("client.crt");
        let key_path = dir.path().join("client.key");
        fs::write(&cert_path, b"cert-v1").expect("write cert");
        fs::write(&key_path, b"key-v1").expect("write key");

        let raw1 = read_client_cert_files_sync(&cert_path, &key_path, false).expect("read v1");
        assert!(matches!(raw1, RawClientCertFiles::Separate { .. }));
        let fp1 = raw1.fingerprint();

        // Unchanged files on disk: stat fast-path matches without reading bytes.
        let (cs, ks) = stat_client_cert_files_async(&cert_path, &key_path, false)
            .await
            .expect("stat v1");
        assert!(fp1.matches_stat(cs, ks));

        // Atomic rename with IDENTICAL bytes: stat fast-path misses (new inode),
        // digest comparison still recognizes bytes as unchanged.
        let cert_same = dir.path().join("client.crt.same");
        fs::write(&cert_same, b"cert-v1").expect("write same");
        fs::rename(&cert_same, &cert_path).expect("rename same");
        let (cs_same, ks_same) = stat_client_cert_files_async(&cert_path, &key_path, false)
            .await
            .expect("stat same");
        assert!(!fp1.matches_stat(cs_same, ks_same));
        let raw_same = read_client_cert_files_async(&cert_path, &key_path, false)
            .await
            .expect("read same");
        let fp_same = raw_same.fingerprint();
        assert!(fp1.matches_digest(&fp_same));

        // Atomic rename with ROTATED bytes: both stat and SHA-256 digest differ.
        let cert_v2 = dir.path().join("client.crt.v2");
        fs::write(&cert_v2, b"cert-v2").expect("write v2");
        fs::rename(&cert_v2, &cert_path).expect("rename v2");
        let raw2 = read_client_cert_files_async(&cert_path, &key_path, false)
            .await
            .expect("read v2");
        let fp2 = raw2.fingerprint();
        assert!(!fp_same.matches_digest(&fp2));
    }

    #[tokio::test]
    async fn combined_pem_reads_once_and_private_stat_rejects_chmod_and_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let combined = dir.path().join("combined.pem");
        fs::write(&combined, b"combined-cert-and-key").expect("write combined");
        fs::set_permissions(&combined, fs::Permissions::from_mode(0o600)).expect("chmod 600");

        let raw = read_client_cert_files_async(&combined, &combined, true)
            .await
            .expect("read combined");
        assert!(matches!(raw, RawClientCertFiles::Combined { .. }));
        assert_eq!(raw.cert_bytes().as_ptr(), raw.key_bytes().as_ptr());
        let fp = raw.fingerprint();

        // Unchanged private file hits stat fast-path.
        let (cs, ks) = stat_client_cert_files_async(&combined, &combined, true)
            .await
            .expect("stat private");
        assert!(fp.matches_stat(cs, ks));

        // Loosening permissions to 0644 forces a fast-path miss (so reload refuses it).
        fs::set_permissions(&combined, fs::Permissions::from_mode(0o644)).expect("chmod 644");
        assert!(
            stat_client_cert_files_async(&combined, &combined, true)
                .await
                .is_none()
        );
        assert!(
            read_client_cert_files_async(&combined, &combined, true)
                .await
                .is_err()
        );

        // Replacing with a symlink to a 0600 file also misses stat fast-path.
        let target = dir.path().join("target.pem");
        fs::write(&target, b"combined-cert-and-key").expect("write target");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).expect("chmod target");
        fs::remove_file(&combined).expect("remove combined");
        std::os::unix::fs::symlink(&target, &combined).expect("symlink");
        assert!(
            stat_client_cert_files_async(&combined, &combined, true)
                .await
                .is_none()
        );
    }
}
