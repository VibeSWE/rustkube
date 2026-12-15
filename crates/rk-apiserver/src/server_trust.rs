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
//! * the server name (`VerifyHostname`, ported rule for rule:
//!   [`go_verify_hostname`]);
//! * its extended key usage (`checkChainForKeyUsage`: none listed,
//!   `anyExtendedKeyUsage`, or `serverAuth`).
//!
//! [`BundleVerifier`] accepts exactly that case and nothing else: only on
//! `CaUsedAsEndEntity`, only for a certificate byte-equal to one of the
//! bundle's, and only when the three checks pass (else their error:
//! `NotValidYet` / `Expired`, `NotValidForName`, `InvalidPurpose`). Every
//! other outcome of the WebPKI verifier stands. The handshake signature is verified by the
//! WebPKI verifier's own path (it proves the server holds the key).
//!
//! [parity] The ordinary chain path (a leaf the bundle's CA issued) is the
//! WebPKI verifier's, unchanged, and keeps its pre-existing hostname
//! differences from Go: a leftmost wildcard needs at least two labels
//! after it (`*.internal` does not match `hooks.internal`), and an IP
//! SAN matches only an address of the same length (a 16-byte
//! `::ffff:192.0.2.7` SAN does not match `192.0.2.7`). Its refusals of an
//! unrelated self-signed CA and of a CA-marked certificate the root issued
//! are WebPKI outcomes too (Go reports an unknown authority for the first
//! and can chain the second).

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
    go_verify_hostname(&parsed.dns_names, &parsed.ip_addresses, server_name)?;
    if !parsed.allows_server_auth() {
        return Err(Error::InvalidCertificate(CertificateError::InvalidPurpose));
    }
    Ok(ServerCertVerified::assertion())
}

/// Go's `Certificate.VerifyHostname` (`crypto/x509/verify.go`) of a
/// certificate with these SANs, for `server_name`; `NotValidForName` is
/// Go's `HostnameError`.
///
/// * A host that parses as an IP address (optionally in `[ ]`) matches only
///   an IP SAN, by `net.IP.Equal`: an IPv4 address equals its
///   `::ffff:`-mapped 16-byte form. It never matches a DNS SAN.
/// * Otherwise the host is lowercased (ASCII). When it is a valid hostname
///   and the SAN a valid pattern, they match label by label after one
///   trailing dot is removed from the host, a leftmost `*` label matching
///   any one label (`matchHostnames`); else only an exact, case-insensitive
///   match counts (`matchExactly`).
/// * The Common Name is never used.
fn go_verify_hostname(
    dns_names: &[String],
    ip_addresses: &[std::net::IpAddr],
    server_name: &ServerName<'_>,
) -> Result<(), Error> {
    let matched = match server_name {
        ServerName::IpAddress(ip) => go_ip_matches(ip_addresses, std::net::IpAddr::from(*ip)),
        ServerName::DnsName(dns) => {
            let h = dns.as_ref();
            let candidate_ip = h
                .strip_prefix('[')
                .and_then(|x| x.strip_suffix(']'))
                .unwrap_or(h);
            match candidate_ip.parse::<std::net::IpAddr>() {
                Ok(ip) => go_ip_matches(ip_addresses, ip),
                Err(_) => go_dns_matches(dns_names, h),
            }
        }
        _ => false,
    };
    if matched {
        Ok(())
    } else {
        Err(Error::InvalidCertificate(CertificateError::NotValidForName))
    }
}

/// `VerifyHostname`'s IP arm: some IP SAN `net.IP.Equal` to `ip`.
fn go_ip_matches(sans: &[std::net::IpAddr], ip: std::net::IpAddr) -> bool {
    let as16 = |ip: std::net::IpAddr| match ip {
        std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        std::net::IpAddr::V6(v6) => v6.octets(),
    };
    sans.iter().any(|&san| as16(san) == as16(ip))
}

/// `VerifyHostname`'s DNS arm.
fn go_dns_matches(sans: &[String], host: &str) -> bool {
    let candidate = host.to_ascii_lowercase();
    let valid_candidate = go_valid_hostname(&candidate, false);
    sans.iter().any(|pattern| {
        if valid_candidate && go_valid_hostname(pattern, true) {
            go_match_hostnames(pattern, &candidate)
        } else {
            go_match_exactly(pattern, &candidate)
        }
    })
}

/// Go's `matchExactly`.
fn go_match_exactly(a: &str, b: &str) -> bool {
    if a.is_empty() || a == "." || b.is_empty() || b == "." {
        return false;
    }
    a.eq_ignore_ascii_case(b)
}

/// Go's `matchHostnames`: equal label counts, a leftmost `*` matching any
/// one label.
fn go_match_hostnames(pattern: &str, host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    if pattern.is_empty() || host.is_empty() {
        return false;
    }
    if pattern.split('.').count() != host.split('.').count() {
        return false;
    }
    pattern
        .split('.')
        .zip(host.split('.'))
        .enumerate()
        .all(|(i, (p, h))| (i == 0 && p == "*") || p.eq_ignore_ascii_case(h))
}

/// Go's `validHostname` (`validHostnamePattern` when `is_pattern`, else
/// `validHostnameInput`).
fn go_valid_hostname(host: &str, is_pattern: bool) -> bool {
    let host = if is_pattern {
        host
    } else {
        host.strip_suffix('.').unwrap_or(host)
    };
    if host.is_empty() || host == "*" {
        return false;
    }
    host.split('.').enumerate().all(|(i, part)| {
        if part.is_empty() {
            return false;
        }
        if is_pattern && i == 0 && part == "*" {
            return true;
        }
        part.char_indices()
            .all(|(j, c)| c.is_ascii_alphanumeric() || (c == '-' && j != 0) || c == '_')
    })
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
