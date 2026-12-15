//! Server-certificate verification against a `caBundle`, as Go's
//! `crypto/x509` `Certificate.Verify` does it for the API server's
//! outbound clients (admission and conversion webhooks, aggregated
//! `APIService` backends).
//!
//! rustls' WebPKI verifier is the base. It refuses a certificate whose
//! `basicConstraints` say `cA: TRUE` as an end entity
//! (`CaUsedAsEndEntity`), which Go does not: `Verify` takes a leaf that is
//! itself in the roots pool (`CertPool.contains`, byte equality) as a
//! complete one-certificate chain (`x509/verify.go`, `Verify`:
//! `opts.Roots.contains(c)`). That is the certificate `openssl req -x509`
//! makes by default, served directly with itself as the `caBundle`, which
//! upstream calls. Go then still checks, on that one certificate:
//!
//! * its validity window at the verification time (`isValid`:
//!   `notBefore <= now <= notAfter`);
//! * the server name (`VerifyHostname`: DNS names against the DNS SANs,
//!   IP addresses against the IP SANs, no Common Name fallback);
//! * its extended key usage (`checkChainForKeyUsage`: none listed,
//!   `anyExtendedKeyUsage`, or `serverAuth`).
//!
//! [`BundleVerifier`] accepts exactly that case and nothing else: only on
//! `CaUsedAsEndEntity`, only for a certificate byte-equal to one of the
//! bundle's, and only when the three checks pass (else their error:
//! `NotValidYet` / `Expired`, `NotValidForName`, `InvalidPurpose`). Every
//! other outcome of the WebPKI verifier stands. The handshake signature is verified by the
//! WebPKI verifier's own path (it proves the server holds the key).

use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::{CertificateError, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

/// The `caBundle` server-certificate verifier (see the module docs).
#[derive(Debug)]
pub(crate) struct BundleVerifier {
    inner: Arc<WebPkiServerVerifier>,
    /// The bundle's certificates, for Go's `CertPool.contains`.
    bundle: Vec<CertificateDer<'static>>,
}

impl BundleVerifier {
    /// A verifier trusting exactly `bundle` (already validated as trust
    /// anchors).
    ///
    /// # Errors
    /// The WebPKI verifier refuses the roots (e.g. none).
    pub(crate) fn new(
        bundle: Vec<CertificateDer<'static>>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Arc<Self>, String> {
        let mut roots = RootCertStore::empty();
        for c in &bundle {
            roots
                .add(c.clone())
                .map_err(|e| format!("invalid caBundle certificate: {e}"))?;
        }
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|e| format!("caBundle verifier: {e}"))?;
        Ok(Arc::new(Self { inner, bundle }))
    }

    /// Go's one-certificate chain for an `end_entity` byte-equal to a
    /// bundle certificate: `None` when it is not one (the WebPKI refusal
    /// stands), else Go's checks in Go's order (`Verify`: `isValid`, then
    /// `VerifyHostname`, then `checkChainForKeyUsage`).
    fn as_its_own_root(
        &self,
        end_entity: &CertificateDer<'_>,
        server_name: &ServerName<'_>,
        now: UnixTime,
    ) -> Option<Result<ServerCertVerified, Error>> {
        if !self
            .bundle
            .iter()
            .any(|c| c.as_ref() == end_entity.as_ref())
        {
            return None;
        }
        Some(go_single_chain(end_entity, server_name, now))
    }
}

/// [`BundleVerifier::as_its_own_root`]'s checks.
fn go_single_chain(
    end_entity: &CertificateDer<'_>,
    server_name: &ServerName<'_>,
    now: UnixTime,
) -> Result<ServerCertVerified, Error> {
    let parsed = rk_authn::der::parse_certificate(end_entity.as_ref())
        .map_err(|_bad| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
    if now < parsed.not_before_unix {
        return Err(Error::InvalidCertificate(CertificateError::NotValidYet));
    }
    if now > parsed.not_after_unix {
        return Err(Error::InvalidCertificate(CertificateError::Expired));
    }
    let cert = rustls::server::ParsedCertificate::try_from(end_entity)?;
    rustls::client::verify_server_name(&cert, server_name)?;
    if !parsed.allows_server_auth() {
        return Err(Error::InvalidCertificate(CertificateError::InvalidPurpose));
    }
    Ok(ServerCertVerified::assertion())
}

/// Whether the WebPKI verifier refused a CA certificate as the end entity.
fn ca_used_as_end_entity(e: &Error) -> bool {
    let Error::InvalidCertificate(CertificateError::Other(other)) = e else {
        return false;
    };
    matches!(
        other.0.downcast_ref::<webpki::Error>(),
        Some(webpki::Error::CaUsedAsEndEntity)
    )
}

impl ServerCertVerifier for BundleVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Err(e) if ca_used_as_end_entity(&e) => self
                .as_its_own_root(end_entity, server_name, now)
                .unwrap_or(Err(e)),
            r => r,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[rustls::DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}
