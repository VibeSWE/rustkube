//! OIDC Discovery (`/.well-known/openid-configuration`) and JWKS (`/openid/v1/jwks`)
//! documents matching upstream `kube-apiserver`.

use core::str::FromStr as _;
use std::net::{Ipv4Addr, Ipv6Addr};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use serde::{Deserialize, Serialize};

use crate::error::{AuthError, AuthResult};
use crate::jwt::{SigningKeyRing, VerificationKey};

/// Standard OIDC discovery HTTP path.
pub const OIDC_DISCOVERY_PATH: &str = "/.well-known/openid-configuration";
/// Standard Kubernetes JWKS HTTP path.
pub const OIDC_JWKS_PATH: &str = "/openid/v1/jwks";

/// OpenID Connect Discovery metadata served at `/.well-known/openid-configuration`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OidcDiscoveryDocument {
    /// ServiceAccount token issuer URI.
    pub issuer: String,
    /// JWKS endpoint URL (`<issuer>/openid/v1/jwks`).
    pub jwks_uri: String,
    /// Supported response types (`["id_token"]`).
    pub response_types_supported: Vec<String>,
    /// Supported subject identifier types (`["public"]`).
    pub subject_types_supported: Vec<String>,
    /// Supported JWS signing algorithms (`["ES256"]`).
    pub id_token_signing_alg_values_supported: Vec<String>,
}

impl OidcDiscoveryDocument {
    /// Builds the standard Kubernetes OIDC discovery document for `issuer`,
    /// optionally overriding `jwks_uri`.
    ///
    /// Enforces that `issuer` is a valid `https://` URI with a non-empty host
    /// and no query (`?`) or fragment (`#`). When `jwks_uri` is `None`, the
    /// JWKS endpoint is cleanly derived from the issuer's serving origin
    /// (`https://<authority>/openid/v1/jwks`) without mangling path-prefixed issuers.
    pub fn new(issuer: &str, jwks_uri: Option<&str>) -> AuthResult<Self> {
        let origin = validate_oidc_issuer_url(issuer)?;
        let resolved_jwks_uri = match jwks_uri {
            Some(explicit) => {
                validate_jwks_uri(explicit)?;
                explicit.to_owned()
            }
            None => format!("{origin}{OIDC_JWKS_PATH}"),
        };
        Ok(Self {
            issuer: issuer.to_owned(),
            jwks_uri: resolved_jwks_uri,
            response_types_supported: vec!["id_token".to_owned()],
            subject_types_supported: vec!["public".to_owned()],
            id_token_signing_alg_values_supported: vec!["ES256".to_owned()],
        })
    }

    /// Builds the standard Kubernetes OIDC discovery document for `issuer`,
    /// deriving `jwks_uri` from the issuer's serving origin.
    pub fn for_issuer(issuer: &str) -> AuthResult<Self> {
        Self::new(issuer, None)
    }

    /// Builds the standard Kubernetes OIDC discovery document for `issuer`
    /// with an explicit `jwks_uri`.
    pub fn for_issuer_with_jwks_uri(issuer: &str, jwks_uri: &str) -> AuthResult<Self> {
        Self::new(issuer, Some(jwks_uri))
    }

    /// Serializes this discovery document to JSON.
    pub fn to_json(&self) -> AuthResult<String> {
        serde_json::to_string(self)
            .map_err(|e| AuthError::crypto(format!("failed to serialize OIDC discovery: {e}")))
    }

    /// Parses an OIDC discovery document from JSON.
    pub fn from_json(json: &str) -> AuthResult<Self> {
        serde_json::from_str(json)
            .map_err(|e| AuthError::invalid_argument(format!("invalid OIDC discovery JSON: {e}")))
    }
}

/// Validates an OIDC issuer URI (`https://<authority>[/path]`, no query/fragment/userinfo)
/// and returns its serving origin (`https://<authority>`).
pub(crate) fn validate_oidc_issuer_url(issuer: &str) -> AuthResult<String> {
    let Some(rest) = issuer.strip_prefix("https://") else {
        return Err(AuthError::invalid_argument(
            "OIDC issuer URL must start with https://",
        ));
    };
    if issuer
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '?' | '#'))
    {
        return Err(AuthError::invalid_argument(
            "OIDC issuer URL must not contain whitespace, control characters, query, or fragment",
        ));
    }
    let authority = rest.split('/').next().unwrap_or("");
    validate_https_authority("OIDC issuer", authority)?;
    Ok(format!("https://{authority}"))
}

/// Validates an explicit OIDC `jwks_uri` (`https://<authority>...`, no fragment/whitespace).
pub(crate) fn validate_jwks_uri(jwks_uri: &str) -> AuthResult<()> {
    let Some(rest) = jwks_uri.strip_prefix("https://") else {
        return Err(AuthError::invalid_argument(
            "OIDC jwks_uri must start with https://",
        ));
    };
    if jwks_uri
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '#')
    {
        return Err(AuthError::invalid_argument(
            "OIDC jwks_uri must not contain whitespace, control characters, or fragment",
        ));
    }
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    validate_https_authority("OIDC jwks_uri", authority)
}

fn validate_https_authority(label: &str, authority: &str) -> AuthResult<()> {
    if authority.is_empty() || authority.contains('@') {
        return Err(AuthError::invalid_argument(format!(
            "{label} must have a non-empty host authority without userinfo"
        )));
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_host, tail)) = after_open.split_once(']') else {
            return Err(AuthError::invalid_argument(format!(
                "{label} has an unclosed IPv6 host bracket"
            )));
        };
        if Ipv6Addr::from_str(ipv6_host).is_err() {
            return Err(AuthError::invalid_argument(format!(
                "{label} has an invalid IPv6 host literal {ipv6_host:?}"
            )));
        }
        if !tail.is_empty() {
            validate_port(label, tail)?;
        }
        return Ok(());
    }
    let host = if let Some((h, port_str)) = authority.split_once(':') {
        validate_port(label, &format!(":{port_str}"))?;
        h
    } else {
        authority
    };
    validate_hostname(label, host)
}

fn validate_hostname(label: &str, host: &str) -> AuthResult<()> {
    if host.is_empty() || host.len() > 253 {
        return Err(AuthError::invalid_argument(format!(
            "{label} must contain a valid non-empty host"
        )));
    }
    if Ipv4Addr::from_str(host).is_ok() {
        return Ok(());
    }
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() {
        return Err(AuthError::invalid_argument(format!(
            "{label} must contain a valid non-empty host"
        )));
    }
    let mut last_label = "";
    for dns_label in trimmed.split('.') {
        if dns_label.is_empty()
            || dns_label.len() > 63
            || dns_label.starts_with('-')
            || dns_label.ends_with('-')
            || !dns_label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(AuthError::invalid_argument(format!(
                "{label} contains an invalid hostname {host:?}"
            )));
        }
        last_label = dns_label;
    }
    // RFC 1123 / RFC 3696 / WHATWG URL: a DNS TLD (or final label when not a valid IPv4
    // literal) must not consist solely of ASCII digits, rejecting malformed numeric IPv4
    // literals such as `999.1.2.3`, `1.2.3.4.5`, `127.0.0.256`, `127.1`, or `2130706433`.
    if last_label.is_empty() || last_label.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AuthError::invalid_argument(format!(
            "{label} contains an invalid numeric host {host:?}"
        )));
    }
    Ok(())
}

fn validate_port(label: &str, colon_port: &str) -> AuthResult<()> {
    let Some(port_digits) = colon_port.strip_prefix(':') else {
        return Err(AuthError::invalid_argument(format!(
            "{label} has an invalid authority suffix"
        )));
    };
    if port_digits.is_empty()
        || !port_digits.bytes().all(|b| b.is_ascii_digit())
        || !matches!(port_digits.parse::<u16>(), Ok(1..=65535))
    {
        return Err(AuthError::invalid_argument(format!(
            "{label} has an invalid port"
        )));
    }
    Ok(())
}

/// Public EC P-256 JSON Web Key (RFC 7517 / RFC 7518) exposed in `/openid/v1/jwks`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Jwk {
    /// Key type (`"EC"`).
    pub kty: String,
    /// Curve name (`"P-256"`).
    pub crv: String,
    /// Public key use (`"sig"`).
    #[serde(rename = "use")]
    pub key_use: String,
    /// Signing algorithm (`"ES256"`).
    pub alg: String,
    /// Key identifier (`kid`).
    pub kid: String,
    /// Base64url-encoded 32-byte affine X coordinate.
    pub x: String,
    /// Base64url-encoded 32-byte affine Y coordinate.
    pub y: String,
}

impl Jwk {
    /// Validates and converts this public JWK into a [`VerificationKey`].
    pub fn to_verification_key(&self) -> AuthResult<VerificationKey> {
        if self.kty != "EC" || self.crv != "P-256" {
            return Err(AuthError::invalid_algorithm(format!(
                "unsupported JWK kty/crv: {}/{}",
                self.kty, self.crv
            )));
        }
        if !self.alg.is_empty() && self.alg != "ES256" {
            return Err(AuthError::invalid_algorithm(format!(
                "unsupported JWK alg {:?}",
                self.alg
            )));
        }
        if !self.key_use.is_empty() && self.key_use != "sig" {
            return Err(AuthError::invalid_argument(format!(
                "unsupported JWK use {:?}",
                self.key_use
            )));
        }
        let x_bytes = B64URL
            .decode(self.x.as_bytes())
            .map_err(|_err| AuthError::invalid_argument("invalid base64url in JWK x"))?;
        let y_bytes = B64URL
            .decode(self.y.as_bytes())
            .map_err(|_err| AuthError::invalid_argument("invalid base64url in JWK y"))?;
        let x: [u8; 32] = x_bytes.try_into().map_err(|_err| {
            AuthError::invalid_argument("JWK P-256 x coordinate must be 32 bytes")
        })?;
        let y: [u8; 32] = y_bytes.try_into().map_err(|_err| {
            AuthError::invalid_argument("JWK P-256 y coordinate must be 32 bytes")
        })?;
        VerificationKey::from_p256_coordinates(self.kid.clone(), x, y)
    }
}

/// JSON Web Key Set served at `/openid/v1/jwks`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct JwksDocument {
    /// Active and retained verification public keys.
    pub keys: Vec<Jwk>,
}

impl JwksDocument {
    /// Builds a [`JwksDocument`] from all trusted keys in `key_ring`.
    #[must_use]
    pub fn from_key_ring(key_ring: &SigningKeyRing) -> Self {
        key_ring.jwks_document()
    }

    /// Serializes this JWKS document to JSON.
    pub fn to_json(&self) -> AuthResult<String> {
        serde_json::to_string(self)
            .map_err(|e| AuthError::crypto(format!("failed to serialize JWKS: {e}")))
    }

    /// Parses a JWKS document from JSON.
    pub fn from_json(json: &str) -> AuthResult<Self> {
        serde_json::from_str(json)
            .map_err(|e| AuthError::invalid_argument(format!("invalid JWKS JSON: {e}")))
    }

    /// Converts all keys in this JWKS document into [`VerificationKey`]s.
    pub fn to_verification_keys(&self) -> AuthResult<Vec<VerificationKey>> {
        self.keys.iter().map(Jwk::to_verification_key).collect()
    }
}
