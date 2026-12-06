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

/// Validates a `--service-account-issuer` string matching upstream
/// `BuiltInAuthenticationOptions.Validate`
/// (`pkg/kubeapiserver/options/authentication.go:257-276`):
///
/// * Must be non-empty.
/// * If it contains `':'`, it must parse as a valid URL (Go `net/url.Parse`
///   rules: no ASCII control characters, valid scheme before `':'`, valid
///   authority/port when `//` is present, valid `%XX` hex percent-escapes).
/// * Non-URL strings without `':'` (e.g. `"legacy-cluster"`) are accepted so
///   token issuance and verification still work; OIDC discovery then stays
///   uninstalled (404) because [`validate_oidc_issuer_url`] requires `https://`.
pub fn validate_service_account_issuer(issuer: &str) -> AuthResult<()> {
    if issuer.is_empty() {
        return Err(AuthError::invalid_argument(
            "service-account-issuer should not be an empty string",
        ));
    }
    if issuer.contains(':') {
        validate_go_url(issuer).map_err(|reason| {
            AuthError::invalid_argument(format!(
                "service-account-issuer {issuer:?} contained a ':' but was not a valid URL: {reason}"
            ))
        })?;
    }
    Ok(())
}

/// Validates an OIDC issuer URI (`https://<authority>[/path]`, no query/fragment/userinfo)
/// and returns its serving origin (`https://<authority>`), matching upstream
/// `NewOpenIDMetadataProvider` (`pkg/serviceaccount/openidmetadata.go:127-139`).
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
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => (rest, ""),
    };
    validate_https_authority("OIDC issuer", authority)?;
    if !has_valid_percent_escapes(path) {
        return Err(AuthError::invalid_argument(
            "OIDC issuer URL contains an invalid percent-escape",
        ));
    }
    Ok(format!("https://{authority}"))
}

/// Validates an explicit OIDC `jwks_uri` (`https://<authority>...`, fragment
/// allowed, no whitespace/control chars), matching upstream
/// `BuiltInAuthenticationOptions.Validate` (`pkg/kubeapiserver/options/authentication.go:288-294`)
/// and `NewOpenIDMetadataProvider` (`pkg/serviceaccount/openidmetadata.go:176-182`).
pub fn validate_jwks_uri(jwks_uri: &str) -> AuthResult<()> {
    let Some(rest) = jwks_uri.strip_prefix("https://") else {
        return Err(AuthError::invalid_argument(
            "OIDC jwks_uri must start with https://",
        ));
    };
    if jwks_uri
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(AuthError::invalid_argument(
            "OIDC jwks_uri must not contain whitespace or control characters",
        ));
    }
    let (before_frag, frag) = match rest.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (rest, None),
    };
    if frag.is_some_and(|f| !has_valid_percent_escapes(f)) {
        return Err(AuthError::invalid_argument(
            "OIDC jwks_uri fragment contains an invalid percent-escape",
        ));
    }
    let before_query = before_frag.split_once('?').map_or(before_frag, |(b, _)| b);
    let (authority, path) = match before_query.split_once('/') {
        Some((a, p)) => (a, p),
        None => (before_query, ""),
    };
    validate_https_authority("OIDC jwks_uri", authority)?;
    if !has_valid_percent_escapes(path) {
        return Err(AuthError::invalid_argument(
            "OIDC jwks_uri path contains an invalid percent-escape",
        ));
    }
    Ok(())
}

/// Returns `true` iff every `%` in `s` is followed by two ASCII hex digits
/// (RFC 3986 / Go `net/url.unescape`).
fn has_valid_percent_escapes(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                return false;
            };
            if !h1.is_ascii_hexdigit() || !h2.is_ascii_hexdigit() {
                return false;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    true
}

/// Validates a URL string containing `':'` using Go `net/url.Parse` rules
/// (rejecting control characters, missing/invalid scheme when a colon appears
/// in the first path segment, malformed host/port, and invalid `%XX` escapes).
fn validate_go_url(raw: &str) -> Result<(), &'static str> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("invalid control character in URL");
    }
    let (before_frag, frag) = match raw.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (raw, None),
    };
    if frag.is_some_and(|f| !has_valid_percent_escapes(f)) {
        return Err("invalid URL escape in fragment");
    }
    let before_query = before_frag.split_once('?').map_or(before_frag, |(b, _)| b);

    // Go `net/url.getScheme`: scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ).
    let mut scheme_end = None;
    for (idx, b) in before_query.bytes().enumerate() {
        if b.is_ascii_alphabetic() {
            continue;
        }
        if idx > 0 && (b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.')) {
            continue;
        }
        if b == b':' {
            if idx == 0 {
                return Err("missing protocol scheme");
            }
            scheme_end = Some(idx);
        }
        break;
    }

    let rest = if let Some(idx) = scheme_end {
        before_query.get(idx + 1..).unwrap_or("")
    } else {
        // Without a valid scheme, a ':' in the first path segment is rejected
        // by Go `net/url.Parse` ("first path segment in URL cannot contain colon").
        let first_seg = before_query
            .split_once('/')
            .map_or(before_query, |(seg, _)| seg);
        if first_seg.contains(':') {
            return Err("first path segment in URL cannot contain colon");
        }
        before_query
    };

    if let Some(after_slashes) = rest.strip_prefix("//") {
        let (authority, path) = match after_slashes.split_once('/') {
            Some((a, p)) => (a, p),
            None => (after_slashes, ""),
        };
        if !has_valid_percent_escapes(path) {
            return Err("invalid URL escape in path");
        }
        let hostport = match authority.rsplit_once('@') {
            Some((userinfo, hp)) => {
                if !has_valid_percent_escapes(userinfo) {
                    return Err("invalid URL escape in userinfo");
                }
                hp
            }
            None => authority,
        };
        if let Some(after_open) = hostport.strip_prefix('[') {
            let Some((inside, tail)) = after_open.split_once(']') else {
                return Err("missing ']' in host");
            };
            if inside.contains(['[', ']']) || !has_valid_percent_escapes(inside) {
                return Err("invalid IPv6 host literal");
            }
            if !tail.is_empty() {
                let Some(port) = tail.strip_prefix(':') else {
                    return Err("invalid suffix after ']' in host");
                };
                if !port.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("invalid port after host");
                }
            }
        } else {
            if hostport.contains(['[', ']']) {
                return Err("unexpected bracket in host");
            }
            let host = match hostport.rsplit_once(':') {
                Some((h, port)) => {
                    if !port.bytes().all(|b| b.is_ascii_digit()) {
                        return Err("invalid port after host");
                    }
                    if h.contains(':') {
                        return Err("too many colons in host");
                    }
                    h
                }
                None => hostport,
            };
            if host.bytes().any(|b| b == b' ') || !has_valid_percent_escapes(host) {
                return Err("invalid character or escape in host");
            }
        }
    } else if !has_valid_percent_escapes(rest) {
        return Err("invalid URL escape");
    }
    Ok(())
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
///
/// Members serialize in go-jose's `rawJSONWebKey` order (`use`, `kty`, `kid`,
/// `crv`, `alg`, `x`, `y`), byte-for-byte like upstream's keyset JSON
/// (`pkg/serviceaccount/openidmetadata.go:239`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Jwk {
    /// Public key use (`"sig"`).
    #[serde(rename = "use")]
    pub key_use: String,
    /// Key type (`"EC"`).
    pub kty: String,
    /// Key identifier (`kid`): upstream `keyIDFromPublicKey`
    /// ([`crate::jwt::key_id_from_spki_der`]).
    pub kid: String,
    /// Curve name (`"P-256"`).
    pub crv: String,
    /// Signing algorithm (`"ES256"`).
    pub alg: String,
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
