//! TLS to extension API servers.
//!
//! * The aggregator always presents the **front-proxy client certificate**
//!   ([`super::AggregationConfig::proxy_client_cert_chain`], signed by the
//!   `requestheader-client-ca-file` CA): extension servers only trust the
//!   `X-Remote-*` identity headers on connections authenticated with it.
//! * The extension's serving certificate is verified against the
//!   `APIService`'s `spec.caBundle` for the Service DNS name
//!   `<name>.<namespace>.svc` (upstream `kube-aggregator`), as Go's
//!   `crypto/x509` does ([`crate::server_trust::BundleVerifier`]: a served
//!   certificate that is itself in the bundle is its own chain). Only an
//!   `APIService` that explicitly sets `insecureSkipTLSVerify: true` skips
//!   verification (signatures are still checked) — and only while the
//!   server allows it ([`super::AggregationConfig::allow_insecure_skip_tls_verify`],
//!   upstream default `true`; `rustkube-server-single` defaults to `false`
//!   behind `--allow-insecure-apiservice-tls`): otherwise no client config
//!   is built at all, so the front-proxy client certificate is never
//!   presented over an unverified connection. An empty or unparsable
//!   `caBundle` — or one where ANY certificate fails to parse as a trust
//!   anchor (a mixed bundle never keeps its partial roots) — trusts
//!   nothing, so the handshake fails closed and the availability check
//!   reports `FailedDiscoveryCheck` without dialing.

use std::sync::Arc;

use rk_api_apiregistration::APIServiceSpec;
use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};

use crate::error::ApiError;

/// ALPN offered for ordinary requests (HTTP/2 preferred).
pub(crate) const ALPN_H2_H1: [&[u8]; 2] = [b"h2", b"http/1.1"];
/// ALPN offered for upgrade requests (HTTP/1.1 only).
pub(crate) const ALPN_H1: [&[u8]; 1] = [b"http/1.1"];

pub(crate) fn provider() -> Arc<CryptoProvider> {
    // The ring provider is the workspace TLS backend (no aws-lc / PQ KEMs).
    #[allow(deprecated)]
    let p = rustls::crypto::ring::default_provider();
    Arc::new(p)
}

#[cold]
#[inline(never)]
fn tls_err(what: &str, e: &dyn core::fmt::Display) -> ApiError {
    ApiError::internal(format!("aggregator {what}: {e}"))
}

/// Accepts any server certificate (signatures are still verified):
/// `insecureSkipTLSVerify: true` only.
/// Also the upstream `CreateProxyTransport` verifier of `https:` pod /
/// service proxy backends ([`crate::node_proxy::tls::EndpointTls`]).
#[derive(Debug)]
pub(crate) struct SkipVerify(pub(crate) Arc<CryptoProvider>);

impl ServerCertVerifier for SkipVerify {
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
            &self.0.signature_verification_algorithms,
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
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The certificates of a PEM `caBundle` (`Err`: not PEM / no certificate).
pub(crate) fn ca_bundle_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, String> {
    let s = core::str::from_utf8(pem).map_err(|_utf8| "caBundle is not PEM text".to_owned())?;
    let ders = rk_authn::decode_pem_all(s, "CERTIFICATE").map_err(|e| e.to_string())?;
    if ders.is_empty() {
        return Err("caBundle holds no certificate".to_owned());
    }
    Ok(ders.into_iter().map(CertificateDer::from).collect())
}

/// The trust anchors of a PEM `caBundle`: all or nothing — a single
/// certificate that is not a valid trust anchor rejects the whole bundle.
pub(crate) fn ca_roots(pem: &[u8]) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    for (i, c) in ca_bundle_certs(pem)?.into_iter().enumerate() {
        roots
            .add(c)
            .map_err(|e| format!("invalid caBundle certificate #{}: {e}", i + 1))?;
    }
    Ok(roots)
}

/// The client configs (`h2`+`http/1.1`, `http/1.1`-only) for one remote
/// `APIService`, plus a `caBundle` problem when the bundle trusts nothing.
pub(crate) struct ClientTls {
    /// Ordinary requests.
    pub(crate) any: Arc<rustls::ClientConfig>,
    /// Upgrade requests.
    pub(crate) h1: Arc<rustls::ClientConfig>,
    /// `caBundle` decoding problem (verification then fails closed).
    pub(crate) ca_error: Option<String>,
}

impl core::fmt::Debug for ClientTls {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientTls")
            .field("ca_error", &self.ca_error)
            .finish_non_exhaustive()
    }
}

/// Message of an `insecureSkipTLSVerify: true` `APIService` refused by the
/// server's TLS policy.
pub(crate) const INSECURE_REFUSED: &str = "insecureSkipTLSVerify: true is refused by this API server's aggregation TLS policy (the front-proxy client certificate is never presented over unverified TLS): set spec.caBundle instead";

/// Builds the client configs of `spec` presenting the front-proxy client
/// certificate `chain` / `key`. An `insecureSkipTLSVerify: true` spec is
/// refused (no config built, nothing ever dialed with it) unless
/// `allow_insecure`.
pub(crate) fn client_tls(
    spec: &APIServiceSpec,
    chain: &[CertificateDer<'static>],
    key: &PrivateKeyDer<'static>,
    allow_insecure: bool,
) -> Result<ClientTls, ApiError> {
    if spec.insecure_skip_tls_verify && !allow_insecure {
        return Err(insecure_refused());
    }
    let mut ca_error = None;
    let build = |alpn: &[&[u8]], ca_error: &mut Option<String>| {
        let p = provider();
        let b = rustls::ClientConfig::builder_with_provider(Arc::clone(&p))
            .with_safe_default_protocol_versions()
            .map_err(|e| tls_err("tls", &e))?;
        let b = if spec.insecure_skip_tls_verify {
            b.dangerous()
                .with_custom_certificate_verifier(Arc::new(SkipVerify(p)))
        } else {
            let pem = spec.ca_bundle.as_deref().unwrap_or_default();
            let verifier = ca_roots(pem)
                .and_then(|_all_anchors| ca_bundle_certs(pem))
                .and_then(|certs| crate::server_trust::BundleVerifier::new(certs, Arc::clone(&p)));
            match verifier {
                Ok(v) => b.dangerous().with_custom_certificate_verifier(v),
                Err(e) => {
                    *ca_error = Some(e);
                    b.with_root_certificates(rustls::RootCertStore::empty())
                }
            }
        };
        let mut c = b
            .with_client_auth_cert(chain.to_vec(), key.clone_key())
            .map_err(|e| tls_err("front-proxy client certificate", &e))?;
        c.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
        Ok::<_, ApiError>(Arc::new(c))
    };
    let any = build(&ALPN_H2_H1, &mut ca_error)?;
    let h1 = build(&ALPN_H1, &mut None)?;
    Ok(ClientTls { any, h1, ca_error })
}

#[cold]
#[inline(never)]
fn insecure_refused() -> ApiError {
    ApiError::unavailable(INSECURE_REFUSED)
}

/// The TLS server name of a Service reference (`<name>.<namespace>.svc`).
pub(crate) fn service_server_name(
    namespace: &str,
    name: &str,
) -> Result<ServerName<'static>, String> {
    ServerName::try_from(format!("{name}.{namespace}.svc"))
        .map_err(|e| format!("invalid service DNS name: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_ca_bundles_are_rejected_whole() {
        let ca = rk_authn::ClusterCa::generate(
            &rk_authn::CaBootstrapConfig {
                common_name: "ext-ca".to_owned(),
                ..rk_authn::CaBootstrapConfig::default()
            },
            &rk_authn::SystemClock,
        )
        .unwrap();
        let good = ca.cert_pem();
        assert_eq!(ca_roots(good.as_bytes()).unwrap().len(), 1);
        // A valid CA followed by a PEM block that is not a certificate.
        let junk = "-----BEGIN CERTIFICATE-----\nMIIBAAAA\n-----END CERTIFICATE-----\n";
        let mixed = format!("{good}{junk}");
        assert!(ca_roots(mixed.as_bytes()).is_err());
        assert!(ca_roots(b"").is_err());
        assert!(ca_roots(b"\xff\xfe").is_err());
        let spec = APIServiceSpec {
            ca_bundle: Some(mixed.into_bytes()),
            ..APIServiceSpec::default()
        };
        let cfg = crate::aggregation::AggregationConfig::generate("").unwrap();
        let t = client_tls(
            &spec,
            &cfg.proxy_client_cert_chain,
            &cfg.proxy_client_key,
            true,
        )
        .unwrap();
        assert!(t.ca_error.is_some());
    }

    /// Astra R1 P1-6: with insecure TLS disallowed, an
    /// `insecureSkipTLSVerify: true` spec gets no client config at all
    /// (nothing can dial with it); allowed, it builds (upstream default).
    #[test]
    fn insecure_skip_tls_verify_is_refused_unless_allowed() {
        let cfg = crate::aggregation::AggregationConfig::generate("").unwrap();
        let spec = APIServiceSpec {
            insecure_skip_tls_verify: true,
            ..APIServiceSpec::default()
        };
        let (chain, key) = (&cfg.proxy_client_cert_chain, &cfg.proxy_client_key);
        let e = client_tls(&spec, chain, key, false).unwrap_err();
        assert_eq!(e.message(), INSECURE_REFUSED);
        let t = client_tls(&spec, chain, key, true).unwrap();
        assert!(t.ca_error.is_none());
        // A verified spec is unaffected by the policy.
        let verified = APIServiceSpec::default();
        assert!(client_tls(&verified, chain, key, false).is_ok());
        assert!(
            cfg.allow_insecure_skip_tls_verify,
            "library default follows upstream"
        );
    }
}
