//! External OIDC JWT authentication and upstream `apiserver.config.k8s.io/v1`
//! `AuthenticationConfiguration` support (zero async, `ring`-backed RS256/384/512
//! and ES256/384 verification).

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, RsaPublicKeyComponents,
    UnparsedPublicKey,
};
use rk_client_api::{GROUP_SYSTEM_AUTHENTICATED, Identity};
use serde::{Deserialize, Serialize};

use crate::clock::Clock;
use crate::error::{AuthError, AuthResult};
use crate::oidc::validate_oidc_issuer_url;

/// Expected `apiVersion` for upstream `AuthenticationConfiguration`.
pub const AUTHENTICATION_CONFIG_API_VERSION: &str = "apiserver.config.k8s.io/v1";
/// Expected `kind` for upstream `AuthenticationConfiguration`.
pub const AUTHENTICATION_CONFIG_KIND: &str = "AuthenticationConfiguration";
/// Maximum allowed OIDC JWT size in bytes (16 KiB, matching upstream).
const MAX_OIDC_JWT_BYTES: usize = 16 * 1024;
/// Allowed clock skew for `exp`/`nbf` checks (60 seconds).
const CLOCK_SKEW_SECS: i64 = 60;

/// Upstream `apiserver.config.k8s.io/v1` `AuthenticationConfiguration`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationConfiguration {
    /// API version (`apiserver.config.k8s.io/v1` or `v1beta1`).
    #[serde(default)]
    pub api_version: String,
    /// Kind (`AuthenticationConfiguration`).
    #[serde(default)]
    pub kind: String,
    /// External OIDC / JWT authenticators.
    #[serde(default)]
    pub jwt: Vec<JwtAuthenticatorConfig>,
    /// Optional anonymous authentication configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anonymous: Option<AnonymousAuthConfig>,
}

/// Anonymous authentication section of `AuthenticationConfiguration`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnonymousAuthConfig {
    /// Whether anonymous authentication is enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Path conditions under which anonymous access is allowed (empty = all paths).
    #[serde(default)]
    pub conditions: Vec<AnonymousAuthCondition>,
}

/// Path condition for anonymous authentication.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnonymousAuthCondition {
    /// Path prefix (e.g. `"/healthz"`, `"/livez"`, `"/readyz"`).
    pub path: String,
}

/// One `jwt[]` authenticator entry in `AuthenticationConfiguration`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtAuthenticatorConfig {
    /// Issuer metadata and audiences.
    pub issuer: OidcIssuerConfig,
    /// Claim-to-Identity mappings.
    pub claim_mappings: ClaimMappings,
    /// Additional claim validation rules (ANDed).
    #[serde(default)]
    pub claim_validation_rules: Vec<ClaimValidationRule>,
    /// User validation rules evaluated after mapping.
    #[serde(default)]
    pub user_validation_rules: Vec<UserValidationRule>,
}

/// OIDC issuer section of a [`JwtAuthenticatorConfig`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OidcIssuerConfig {
    /// Exact `iss` claim value (must be `https://...`).
    pub url: String,
    /// Optional discovery URL override (defaults to `url`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery_url: Option<String>,
    /// Optional PEM CA certificate bundle for fetching discovery / JWKS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_authority: Option<String>,
    /// Accepted audiences (must be non-empty).
    #[serde(default)]
    pub audiences: Vec<String>,
    /// Audience matching policy (`MatchAny` or `MatchAll`).
    #[serde(default)]
    pub audience_match_policy: AudienceMatchPolicy,
}

/// Upstream `AudienceMatchPolicyType`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum AudienceMatchPolicy {
    /// Token `aud` must contain at least one configured audience (default).
    #[default]
    MatchAny,
    /// Token `aud` must contain every configured audience.
    MatchAll,
}

/// Claim mappings for username, groups, uid, and extra attributes.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimMappings {
    /// Username claim mapping (required).
    pub username: PrefixedClaimOrExpression,
    /// Optional groups claim mapping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<PrefixedClaimOrExpression>,
    /// Optional UID claim mapping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<ClaimOrExpression>,
    /// Optional extra attribute mappings.
    #[serde(default)]
    pub extra: Vec<ExtraMapping>,
}

/// Claim name with optional prefix, or expression.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrefixedClaimOrExpression {
    /// JWT claim name (e.g. `"sub"`, `"email"`, `"groups"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<String>,
    /// Optional prefix prepended to extracted claim value(s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Optional simple expression (e.g. `claims.email` or `'oidc:' + claims.sub`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expression: Option<String>,
}

/// Claim name or expression without prefix.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimOrExpression {
    /// JWT claim name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<String>,
    /// Optional expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expression: Option<String>,
}

/// Extra user attribute mapping.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtraMapping {
    /// Extra attribute key (lowercase domain-prefixed in upstream).
    pub key: String,
    /// Expression or claim reference producing string or list of strings.
    pub value_expression: String,
}

/// Claim validation rule (either `claim` + `requiredValue` or `expression`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimValidationRule {
    /// Claim name to match against `required_value`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<String>,
    /// Required string value for `claim`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_value: Option<String>,
    /// Optional expression (e.g. `claims.email_verified == true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expression: Option<String>,
    /// Optional failure message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// User validation rule evaluated after identity mapping.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserValidationRule {
    /// Expression over the mapped user (`!user.username.startsWith('system:')`).
    pub expression: String,
    /// Optional failure message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl AuthenticationConfiguration {
    /// Parses an [`AuthenticationConfiguration`] from JSON and validates it.
    pub fn from_json(json: &str) -> AuthResult<Self> {
        let cfg: Self = serde_json::from_str(json).map_err(|e| {
            AuthError::invalid_argument(format!("invalid AuthenticationConfiguration JSON: {e}"))
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates API version, kind, and every configured JWT authenticator.
    pub fn validate(&self) -> AuthResult<()> {
        if !self.api_version.is_empty()
            && self.api_version != AUTHENTICATION_CONFIG_API_VERSION
            && self.api_version != "apiserver.config.k8s.io/v1beta1"
        {
            return Err(AuthError::invalid_argument(format!(
                "unsupported AuthenticationConfiguration apiVersion {:?}",
                self.api_version
            )));
        }
        if !self.kind.is_empty() && self.kind != AUTHENTICATION_CONFIG_KIND {
            return Err(AuthError::invalid_argument(format!(
                "unexpected AuthenticationConfiguration kind {:?}",
                self.kind
            )));
        }
        let mut issuers = Vec::with_capacity(self.jwt.len());
        for jwt in &self.jwt {
            jwt.validate()?;
            if issuers.iter().any(|u| u == &jwt.issuer.url) {
                return Err(AuthError::invalid_argument(format!(
                    "duplicate OIDC issuer URL {:?}",
                    jwt.issuer.url
                )));
            }
            issuers.push(jwt.issuer.url.clone());
        }
        Ok(())
    }
}

impl JwtAuthenticatorConfig {
    /// Validates issuer URL, audiences, and claim mappings.
    pub fn validate(&self) -> AuthResult<()> {
        let _ = validate_oidc_issuer_url(&self.issuer.url)?;
        if let Some(disc) = &self.issuer.discovery_url {
            let _ = validate_oidc_issuer_url(disc)?;
        }
        if self.issuer.audiences.is_empty() || self.issuer.audiences.iter().any(String::is_empty) {
            return Err(AuthError::invalid_argument(
                "OIDC issuer.audiences must be non-empty with non-empty entries",
            ));
        }
        if self.claim_mappings.username.claim.is_none()
            && self.claim_mappings.username.expression.is_none()
        {
            return Err(AuthError::invalid_argument(
                "OIDC claimMappings.username must specify claim or expression",
            ));
        }
        for rule in &self.claim_validation_rules {
            match (&rule.claim, &rule.expression) {
                (None, None) => {
                    return Err(AuthError::invalid_argument(
                        "OIDC claimValidationRule must specify claim or expression",
                    ));
                }
                (Some(c), _) if c.is_empty() => {
                    return Err(AuthError::invalid_argument(
                        "OIDC claimValidationRule claim must be non-empty",
                    ));
                }
                (Some(_), Some(_)) => {
                    return Err(AuthError::invalid_argument(
                        "OIDC claimValidationRule must not specify both claim and expression",
                    ));
                }
                (None, Some(expr)) => {
                    let _ = parse_claim_predicate(expr).map_err(|e| {
                        AuthError::invalid_argument(format!(
                            "unsupported OIDC claimValidationRule expression {expr:?}: {e}"
                        ))
                    })?;
                }
                (Some(_), None) => {}
            }
        }
        for rule in &self.user_validation_rules {
            let _ = parse_user_predicate(&rule.expression).map_err(|e| {
                AuthError::invalid_argument(format!(
                    "unsupported OIDC userValidationRule expression {:?}: {e}",
                    rule.expression
                ))
            })?;
        }
        Ok(())
    }
}

// ============================================================================
// Generic OIDC JWKS (EC P-256 / P-384 and RSA RS256 / RS384 / RS512)
// ============================================================================

/// Generic public JSON Web Key (RFC 7517) parsed from external OIDC JWKS endpoints.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct OidcJwk {
    /// Key type (`"EC"` or `"RSA"`).
    pub kty: String,
    /// Optional key use (`"sig"`).
    #[serde(rename = "use", default)]
    pub key_use: String,
    /// Optional key ID (`kid`).
    #[serde(default)]
    pub kid: String,
    /// Optional signing algorithm (`"ES256"`, `"ES384"`, `"RS256"`, `"RS384"`, `"RS512"`).
    #[serde(default)]
    pub alg: String,
    /// EC curve (`"P-256"` or `"P-384"`).
    #[serde(default)]
    pub crv: String,
    /// Base64url EC X coordinate.
    #[serde(default)]
    pub x: String,
    /// Base64url EC Y coordinate.
    #[serde(default)]
    pub y: String,
    /// Base64url RSA modulus (`n`).
    #[serde(default)]
    pub n: String,
    /// Base64url RSA public exponent (`e`).
    #[serde(default)]
    pub e: String,
}

/// Generic OIDC JWKS document returned by external OIDC providers.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct OidcJwksDocument {
    /// Public keys in the set.
    #[serde(default)]
    pub keys: Vec<OidcJwk>,
}

impl OidcJwksDocument {
    /// Parses a JWKS document from JSON.
    pub fn from_json(json: &str) -> AuthResult<Self> {
        serde_json::from_str(json)
            .map_err(|e| AuthError::invalid_argument(format!("invalid OIDC JWKS JSON: {e}")))
    }

    /// Converts every supported signing key in this JWKS into [`OidcVerificationKey`]s,
    /// skipping encryption (`use: "enc"`) or unrecognized key types like upstream OIDC clients.
    #[must_use]
    pub fn to_verification_keys(&self) -> Vec<OidcVerificationKey> {
        self.keys
            .iter()
            .filter_map(|jwk| OidcVerificationKey::from_jwk(jwk).ok())
            .collect()
    }
}

/// Supported JWS signing algorithms for external OIDC tokens.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OidcJwsAlg {
    /// ECDSA P-256 + SHA-256.
    Es256,
    /// ECDSA P-384 + SHA-384.
    Es384,
    /// RSASSA-PKCS1-v1_5 + SHA-256.
    Rs256,
    /// RSASSA-PKCS1-v1_5 + SHA-384.
    Rs384,
    /// RSASSA-PKCS1-v1_5 + SHA-512.
    Rs512,
}

impl OidcJwsAlg {
    fn parse(s: &str) -> AuthResult<Self> {
        match s {
            "ES256" => Ok(Self::Es256),
            "ES384" => Ok(Self::Es384),
            "RS256" => Ok(Self::Rs256),
            "RS384" => Ok(Self::Rs384),
            "RS512" => Ok(Self::Rs512),
            other => Err(AuthError::invalid_algorithm(format!(
                "unsupported OIDC JWT alg {other:?}"
            ))),
        }
    }
}

#[derive(Clone, Debug)]
enum KeyMaterial {
    EcP256(Vec<u8>),
    EcP384(Vec<u8>),
    Rsa { n: Vec<u8>, e: Vec<u8> },
}

/// Parsed public verification key for external OIDC JWTs.
#[derive(Clone, Debug)]
pub struct OidcVerificationKey {
    /// Key ID (`kid`), may be empty for legacy single-key providers.
    pub kid: String,
    /// Optional restricted algorithm from JWK `alg`.
    pub alg: Option<OidcJwsAlg>,
    material: KeyMaterial,
}

/// `jose.MaxRSAModulusBits`: Kubernetes v1.38 (go-jose v4.1.7) refuses to parse
/// a larger RSA JWK, so its issuer stops authenticating.
const MAX_RSA_MODULUS_BITS: usize = 4096;

/// `big.Int.BitLen` of a big-endian modulus: leading zeros do not count.
fn modulus_bits(n: &[u8]) -> usize {
    let mut rest = n;
    while let [0, tail @ ..] = rest {
        rest = tail;
    }
    rest.first().map_or(0, |top| {
        rest.len() * 8 - usize::try_from(top.leading_zeros()).unwrap_or(0)
    })
}

impl OidcVerificationKey {
    /// Parses a supported EC or RSA signing key from an [`OidcJwk`].
    pub fn from_jwk(jwk: &OidcJwk) -> AuthResult<Self> {
        if !jwk.key_use.is_empty() && jwk.key_use != "sig" {
            return Err(AuthError::invalid_argument(format!(
                "JWK use {:?} is not \"sig\"",
                jwk.key_use
            )));
        }
        let alg = if jwk.alg.is_empty() {
            None
        } else {
            Some(OidcJwsAlg::parse(&jwk.alg)?)
        };
        let material = match jwk.kty.as_str() {
            "EC" => {
                let x = B64URL
                    .decode(jwk.x.as_bytes())
                    .map_err(|_err| AuthError::invalid_argument("invalid base64url in JWK x"))?;
                let y = B64URL
                    .decode(jwk.y.as_bytes())
                    .map_err(|_err| AuthError::invalid_argument("invalid base64url in JWK y"))?;
                match jwk.crv.as_str() {
                    "P-256" if x.len() == 32 && y.len() == 32 => {
                        let mut pt = Vec::with_capacity(65);
                        pt.push(0x04);
                        pt.extend_from_slice(&x);
                        pt.extend_from_slice(&y);
                        KeyMaterial::EcP256(pt)
                    }
                    "P-384" if x.len() == 48 && y.len() == 48 => {
                        let mut pt = Vec::with_capacity(97);
                        pt.push(0x04);
                        pt.extend_from_slice(&x);
                        pt.extend_from_slice(&y);
                        KeyMaterial::EcP384(pt)
                    }
                    other => {
                        return Err(AuthError::invalid_algorithm(format!(
                            "unsupported EC JWK curve {other:?} or coordinate length"
                        )));
                    }
                }
            }
            "RSA" => {
                let n = B64URL
                    .decode(jwk.n.as_bytes())
                    .map_err(|_err| AuthError::invalid_argument("invalid base64url in JWK n"))?;
                let e = B64URL
                    .decode(jwk.e.as_bytes())
                    .map_err(|_err| AuthError::invalid_argument("invalid base64url in JWK e"))?;
                if n.len() < 256 || e.is_empty() {
                    return Err(AuthError::invalid_argument(
                        "RSA JWK modulus must be >= 2048 bits with non-empty exponent",
                    ));
                }
                if modulus_bits(&n) > MAX_RSA_MODULUS_BITS {
                    return Err(AuthError::invalid_argument(
                        "RSA JWK modulus must be <= 4096 bits",
                    ));
                }
                KeyMaterial::Rsa { n, e }
            }
            other => {
                return Err(AuthError::invalid_algorithm(format!(
                    "unsupported JWK kty {other:?}"
                )));
            }
        };
        Ok(Self {
            kid: jwk.kid.clone(),
            alg,
            material,
        })
    }

    fn matches_alg(&self, alg: OidcJwsAlg) -> bool {
        if let Some(pinned) = self.alg {
            if pinned != alg {
                return false;
            }
        }
        matches!(
            (&self.material, alg),
            (KeyMaterial::EcP256(_), OidcJwsAlg::Es256)
                | (KeyMaterial::EcP384(_), OidcJwsAlg::Es384)
                | (
                    KeyMaterial::Rsa { .. },
                    OidcJwsAlg::Rs256 | OidcJwsAlg::Rs384 | OidcJwsAlg::Rs512,
                )
        )
    }

    fn verify(&self, alg: OidcJwsAlg, signing_input: &[u8], sig: &[u8]) -> bool {
        if !self.matches_alg(alg) {
            return false;
        }
        match (&self.material, alg) {
            (KeyMaterial::EcP256(pt), OidcJwsAlg::Es256) => {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pt)
                    .verify(signing_input, sig)
                    .is_ok()
            }
            (KeyMaterial::EcP384(pt), OidcJwsAlg::Es384) => {
                UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, pt)
                    .verify(signing_input, sig)
                    .is_ok()
            }
            (KeyMaterial::Rsa { n, e }, OidcJwsAlg::Rs256) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA256, signing_input, sig)
                .is_ok(),
            (KeyMaterial::Rsa { n, e }, OidcJwsAlg::Rs384) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA384, signing_input, sig)
                .is_ok(),
            (KeyMaterial::Rsa { n, e }, OidcJwsAlg::Rs512) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA512, signing_input, sig)
                .is_ok(),
            _ => false,
        }
    }
}

// ============================================================================
// OidcJwtAuthenticator & OidcAuthenticatorChain
// ============================================================================

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: String,
    #[serde(default)]
    crit: Option<Vec<String>>,
}

/// Verified external OIDC token outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedOidcToken {
    /// Mapped Kubernetes [`Identity`].
    pub identity: Identity,
    /// Matched audiences from the token.
    pub matched_audiences: Vec<String>,
}

/// External OIDC JWT authenticator backed by hot-swappable JWKS verification keys.
#[derive(Debug)]
pub struct OidcJwtAuthenticator {
    config: JwtAuthenticatorConfig,
    keys: RwLock<Vec<OidcVerificationKey>>,
}

impl OidcJwtAuthenticator {
    /// Creates an authenticator from a validated [`JwtAuthenticatorConfig`] and initial keys.
    pub fn new(
        config: JwtAuthenticatorConfig,
        initial_keys: Vec<OidcVerificationKey>,
    ) -> AuthResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            keys: RwLock::new(initial_keys),
        })
    }

    /// Returns the authenticator configuration.
    #[must_use]
    pub fn config(&self) -> &JwtAuthenticatorConfig {
        &self.config
    }

    /// Replaces the active JWKS verification key set atomically.
    pub fn set_keys(&self, keys: Vec<OidcVerificationKey>) {
        let mut guard = self
            .keys
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = keys;
    }

    /// Parses a JWKS document and replaces the active key set.
    pub fn update_jwks(&self, doc: &OidcJwksDocument) {
        self.set_keys(doc.to_verification_keys());
    }

    /// Verifies an external OIDC JWT and maps its claims into a Kubernetes [`Identity`].
    pub fn verify_token(
        &self,
        token: &str,
        required_audiences: &[&str],
        clock: &dyn Clock,
    ) -> AuthResult<VerifiedOidcToken> {
        if token.len() > MAX_OIDC_JWT_BYTES {
            return Err(AuthError::invalid_token("OIDC JWT exceeds maximum size"));
        }
        let mut parts = token.split('.');
        let (Some(hdr_b64), Some(pay_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(AuthError::invalid_token(
                "OIDC JWT must have exactly 3 dot-separated segments",
            ));
        };
        let hdr_bytes = B64URL
            .decode(hdr_b64.as_bytes())
            .map_err(|_err| AuthError::invalid_token("invalid base64url in JWT header"))?;
        let header: JwtHeader = serde_json::from_slice(&hdr_bytes)
            .map_err(|e| AuthError::invalid_token(format!("invalid JWT header JSON: {e}")))?;
        if header.crit.as_ref().is_some_and(|c| !c.is_empty()) {
            return Err(AuthError::invalid_token(
                "unsupported critical JWS header extensions",
            ));
        }
        let alg = OidcJwsAlg::parse(&header.alg)?;
        let sig_bytes = B64URL
            .decode(sig_b64.as_bytes())
            .map_err(|_err| AuthError::invalid_token("invalid base64url in JWT signature"))?;
        let signing_input_len = hdr_b64.len() + 1 + pay_b64.len();
        let signing_input = token
            .as_bytes()
            .get(..signing_input_len)
            .ok_or_else(|| AuthError::invalid_token("invalid JWT framing"))?;

        // Verify signature against matching key(s).
        let verified_sig = {
            let guard = self
                .keys
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if header.kid.is_empty() {
                guard
                    .iter()
                    .any(|k| k.verify(alg, signing_input, &sig_bytes))
            } else {
                guard
                    .iter()
                    .filter(|k| k.kid == header.kid)
                    .any(|k| k.verify(alg, signing_input, &sig_bytes))
            }
        };
        if !verified_sig {
            return Err(AuthError::invalid_token(
                "OIDC JWT signature verification failed",
            ));
        }

        let pay_bytes = B64URL
            .decode(pay_b64.as_bytes())
            .map_err(|_err| AuthError::invalid_token("invalid base64url in JWT payload"))?;
        let claims: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(&pay_bytes)
            .map_err(|e| AuthError::invalid_token(format!("invalid JWT payload JSON: {e}")))?;

        self.validate_standard_claims(&claims, clock)?;
        let matched_audiences = self.validate_audiences(&claims, required_audiences)?;
        self.validate_claim_rules(&claims)?;
        let identity = self.map_identity(&claims)?;
        self.validate_user_rules(&identity)?;

        Ok(VerifiedOidcToken {
            identity,
            matched_audiences,
        })
    }

    fn validate_standard_claims(
        &self,
        claims: &serde_json::Map<String, serde_json::Value>,
        clock: &dyn Clock,
    ) -> AuthResult<()> {
        let iss = claims
            .get("iss")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| AuthError::invalid_token("OIDC token missing string iss claim"))?;
        if iss != self.config.issuer.url {
            return Err(AuthError::invalid_token(format!(
                "OIDC token issuer {iss:?} does not match {:?}",
                self.config.issuer.url
            )));
        }
        let now = clock.now_unix_secs();
        let exp = claims
            .get("exp")
            .and_then(serde_json::Value::as_i64)
            .ok_or_else(|| AuthError::invalid_token("OIDC token missing numeric exp claim"))?;
        if now >= exp.saturating_add(CLOCK_SKEW_SECS) {
            return Err(AuthError::expired_token("OIDC token has expired"));
        }
        if let Some(nbf) = claims.get("nbf").and_then(serde_json::Value::as_i64) {
            if now.saturating_add(CLOCK_SKEW_SECS) < nbf {
                return Err(AuthError::not_yet_valid(
                    "OIDC token is not yet valid (nbf)",
                ));
            }
        }
        Ok(())
    }

    fn validate_audiences(
        &self,
        claims: &serde_json::Map<String, serde_json::Value>,
        required_audiences: &[&str],
    ) -> AuthResult<Vec<String>> {
        let token_auds = extract_string_list(claims.get("aud"));
        if token_auds.is_empty() {
            return Err(AuthError::invalid_audience("OIDC token missing aud claim"));
        }
        let configured = &self.config.issuer.audiences;
        let matched: Vec<String> = match self.config.issuer.audience_match_policy {
            AudienceMatchPolicy::MatchAny => configured
                .iter()
                .filter(|c| token_auds.iter().any(|t| t == *c))
                .cloned()
                .collect(),
            AudienceMatchPolicy::MatchAll => {
                if configured.iter().all(|c| token_auds.iter().any(|t| t == c)) {
                    configured.clone()
                } else {
                    Vec::new()
                }
            }
        };
        if matched.is_empty() {
            return Err(AuthError::invalid_audience(
                "OIDC token aud claim does not satisfy issuer audience policy",
            ));
        }
        if required_audiences.is_empty() {
            return Ok(matched);
        }
        let narrowed: Vec<String> = matched
            .into_iter()
            .filter(|a| required_audiences.iter().any(|r| r == a))
            .collect();
        if narrowed.is_empty() {
            return Err(AuthError::invalid_audience(
                "OIDC token aud claim does not match required audiences",
            ));
        }
        Ok(narrowed)
    }

    fn validate_claim_rules(
        &self,
        claims: &serde_json::Map<String, serde_json::Value>,
    ) -> AuthResult<()> {
        for rule in &self.config.claim_validation_rules {
            if let Some(claim_name) = &rule.claim {
                let expected = rule.required_value.as_deref().unwrap_or("");
                let actual = claims
                    .get(claim_name)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if actual != expected {
                    let msg = rule.message.clone().unwrap_or_else(|| {
                        format!("OIDC claim {claim_name:?} did not match required value")
                    });
                    return Err(AuthError::invalid_token(msg));
                }
            }
            if let Some(expr) = &rule.expression {
                if !eval_simple_claim_predicate(expr, claims) {
                    let msg = rule
                        .message
                        .clone()
                        .unwrap_or_else(|| format!("OIDC claimValidationRule failed: {expr}"));
                    return Err(AuthError::invalid_token(msg));
                }
            }
        }
        Ok(())
    }

    fn map_identity(
        &self,
        claims: &serde_json::Map<String, serde_json::Value>,
    ) -> AuthResult<Identity> {
        let u_map = &self.config.claim_mappings.username;
        let raw_username =
            eval_claim_string(u_map.claim.as_deref(), u_map.expression.as_deref(), claims)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| AuthError::invalid_token("OIDC username claim missing or empty"))?;
        let username = match u_map.prefix.as_deref() {
            Some(prefix) => format!("{prefix}{raw_username}"),
            None => {
                // Upstream default: if claim is not "email" and expression is not used,
                // prepend `<issuer>#` when prefix is omitted.
                if u_map.expression.is_none() && u_map.claim.as_deref() != Some("email") {
                    format!("{}#{raw_username}", self.config.issuer.url)
                } else {
                    raw_username
                }
            }
        };

        let mut groups = Vec::new();
        if let Some(g_map) = &self.config.claim_mappings.groups {
            let raw_groups =
                eval_claim_list(g_map.claim.as_deref(), g_map.expression.as_deref(), claims);
            let prefix = g_map.prefix.as_deref().unwrap_or("");
            for g in raw_groups {
                if !g.is_empty() {
                    groups.push(format!("{prefix}{g}"));
                }
            }
        }
        if !groups.iter().any(|g| g == GROUP_SYSTEM_AUTHENTICATED) {
            groups.push(GROUP_SYSTEM_AUTHENTICATED.to_owned());
        }

        let uid = self
            .config
            .claim_mappings
            .uid
            .as_ref()
            .and_then(|u| eval_claim_string(u.claim.as_deref(), u.expression.as_deref(), claims))
            .unwrap_or_default();

        let mut extra: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for ex in self.config.extra_mappings() {
            let vals = eval_claim_list(None, Some(&ex.value_expression), claims);
            if !vals.is_empty() {
                extra.insert(ex.key.clone(), vals);
            }
        }

        Ok(Identity {
            username,
            uid,
            groups,
            extra,
        })
    }

    fn validate_user_rules(&self, identity: &Identity) -> AuthResult<()> {
        for rule in &self.config.user_validation_rules {
            if !eval_simple_user_predicate(&rule.expression, identity) {
                let msg = rule.message.clone().unwrap_or_else(|| {
                    format!("OIDC userValidationRule failed: {}", rule.expression)
                });
                return Err(AuthError::invalid_token(msg));
            }
        }
        Ok(())
    }
}

impl JwtAuthenticatorConfig {
    fn extra_mappings(&self) -> &[ExtraMapping] {
        &self.claim_mappings.extra
    }
}

/// Multi-issuer external OIDC authenticator chain built from [`AuthenticationConfiguration`].
#[derive(Debug, Default)]
pub struct OidcAuthenticatorChain {
    authenticators: Vec<Arc<OidcJwtAuthenticator>>,
}

impl OidcAuthenticatorChain {
    /// Creates a chain from individual [`OidcJwtAuthenticator`]s.
    #[must_use]
    pub fn new(authenticators: Vec<Arc<OidcJwtAuthenticator>>) -> Self {
        Self { authenticators }
    }

    /// Returns all configured authenticators (for background JWKS refreshers).
    #[must_use]
    pub fn authenticators(&self) -> &[Arc<OidcJwtAuthenticator>] {
        &self.authenticators
    }

    /// Authenticates `token` against the issuer-matching OIDC authenticator.
    pub fn authenticate(
        &self,
        token: &str,
        required_audiences: &[&str],
        clock: &dyn Clock,
    ) -> AuthResult<VerifiedOidcToken> {
        if self.authenticators.is_empty() {
            return Err(AuthError::invalid_token(
                "no OIDC authenticators configured",
            ));
        }
        let unverified_iss = peek_jwt_issuer(token);
        if let Some(iss) = unverified_iss.as_deref() {
            if let Some(auth) = self
                .authenticators
                .iter()
                .find(|a| a.config.issuer.url == iss)
            {
                return auth.verify_token(token, required_audiences, clock);
            }
        }
        Err(AuthError::invalid_token(
            "OIDC token issuer does not match any configured authenticator",
        ))
    }
}

fn peek_jwt_issuer(token: &str) -> Option<String> {
    let mut parts = token.split('.');
    let _hdr = parts.next()?;
    let pay = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let bytes = B64URL.decode(pay.as_bytes()).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    v.get("iss")?.as_str().map(str::to_owned)
}

fn extract_string_list(val: Option<&serde_json::Value>) -> Vec<String> {
    match val {
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

fn eval_claim_string(
    claim: Option<&str>,
    expr: Option<&str>,
    claims: &serde_json::Map<String, serde_json::Value>,
) -> Option<String> {
    if let Some(c) = claim {
        return claims.get(c).and_then(|v| match v {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Number(n) => Some(n.to_string()),
            serde_json::Value::Bool(b) => Some(b.to_string()),
            _ => None,
        });
    }
    let expr = expr?.trim();
    if let Some((lhs, rhs)) = expr.split_once('+') {
        let l = eval_expr_atom(lhs.trim(), claims)?;
        let r = eval_expr_atom(rhs.trim(), claims)?;
        return Some(format!("{l}{r}"));
    }
    eval_expr_atom(expr, claims)
}

fn eval_expr_atom(
    atom: &str,
    claims: &serde_json::Map<String, serde_json::Value>,
) -> Option<String> {
    if let Some(lit) = strip_quotes(atom) {
        return Some(lit.to_owned());
    }
    if let Some(key) = atom.strip_prefix("claims.") {
        return eval_claim_string(Some(key), None, claims);
    }
    None
}

fn eval_claim_list(
    claim: Option<&str>,
    expr: Option<&str>,
    claims: &serde_json::Map<String, serde_json::Value>,
) -> Vec<String> {
    if let Some(c) = claim {
        return extract_string_list(claims.get(c));
    }
    let Some(expr) = expr.map(str::trim) else {
        return Vec::new();
    };
    if let Some(key) = expr.strip_prefix("claims.") {
        return extract_string_list(claims.get(key));
    }
    eval_claim_string(None, Some(expr), claims)
        .into_iter()
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParsedClaimPredicate<'a> {
    EqBool { key: &'a str, expected: bool },
    NeqBool { key: &'a str, forbidden: bool },
    EqStr { key: &'a str, expected: &'a str },
    NeqStr { key: &'a str, forbidden: &'a str },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParsedUserInner<'a> {
    UsernameStartsWith(&'a str),
    GroupEquals(&'a str),
    GroupStartsWith(&'a str),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ParsedUserPredicate<'a> {
    negated: bool,
    inner: ParsedUserInner<'a>,
}

fn is_valid_claim_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':'))
}

fn parse_claim_predicate(expr: &str) -> Result<ParsedClaimPredicate<'_>, &'static str> {
    let e = expr.trim();
    if let Some((lhs, rhs)) = e.split_once("==") {
        let key = lhs
            .trim()
            .strip_prefix("claims.")
            .filter(|k| is_valid_claim_key(k))
            .ok_or("expected `claims.<key>` on left-hand side of `==`")?;
        let r = rhs.trim();
        return match r {
            "true" => Ok(ParsedClaimPredicate::EqBool {
                key,
                expected: true,
            }),
            "false" => Ok(ParsedClaimPredicate::EqBool {
                key,
                expected: false,
            }),
            _ => strip_quotes(r)
                .map(|expected| ParsedClaimPredicate::EqStr { key, expected })
                .ok_or(
                    "expected boolean or single quoted string literal on right-hand side of `==`",
                ),
        };
    }
    if let Some((lhs, rhs)) = e.split_once("!=") {
        let key = lhs
            .trim()
            .strip_prefix("claims.")
            .filter(|k| is_valid_claim_key(k))
            .ok_or("expected `claims.<key>` on left-hand side of `!=`")?;
        let r = rhs.trim();
        return match r {
            "true" => Ok(ParsedClaimPredicate::NeqBool {
                key,
                forbidden: true,
            }),
            "false" => Ok(ParsedClaimPredicate::NeqBool {
                key,
                forbidden: false,
            }),
            _ => strip_quotes(r)
                .map(|forbidden| ParsedClaimPredicate::NeqStr { key, forbidden })
                .ok_or(
                    "expected boolean or single quoted string literal on right-hand side of `!=`",
                ),
        };
    }
    Err("expected `claims.<key> == <lit>` or `claims.<key> != <lit>`")
}

fn eval_simple_claim_predicate(
    expr: &str,
    claims: &serde_json::Map<String, serde_json::Value>,
) -> bool {
    let Ok(pred) = parse_claim_predicate(expr) else {
        return false;
    };
    match pred {
        ParsedClaimPredicate::EqBool { key, expected } => {
            matches!(claims.get(key), Some(serde_json::Value::Bool(b)) if *b == expected)
        }
        ParsedClaimPredicate::NeqBool { key, forbidden } => {
            matches!(claims.get(key), Some(serde_json::Value::Bool(b)) if *b != forbidden)
        }
        ParsedClaimPredicate::EqStr { key, expected } => {
            matches!(claims.get(key), Some(serde_json::Value::String(s)) if s == expected)
        }
        ParsedClaimPredicate::NeqStr { key, forbidden } => match claims.get(key) {
            Some(serde_json::Value::String(s)) => s != forbidden,
            None => true,
            _ => false,
        },
    }
}

fn parse_user_predicate(expr: &str) -> Result<ParsedUserPredicate<'_>, &'static str> {
    let e = expr.trim();
    let (negated, inner_raw) = match e.strip_prefix('!') {
        Some(rest) => (true, rest.trim()),
        None => (false, e),
    };
    let inner = if let Some(arg) = inner_raw
        .strip_prefix("user.username.startsWith(")
        .and_then(|s| s.strip_suffix(')'))
        .and_then(|s| strip_quotes(s.trim()))
    {
        ParsedUserInner::UsernameStartsWith(arg)
    } else if let Some(arg) = inner_raw
        .strip_prefix("user.groups.exists(g, g == ")
        .and_then(|s| s.strip_suffix(')'))
        .and_then(|s| strip_quotes(s.trim()))
    {
        ParsedUserInner::GroupEquals(arg)
    } else if let Some(arg) = inner_raw
        .strip_prefix("user.groups.exists(g, g.startsWith(")
        .and_then(|s| s.strip_suffix("))"))
        .and_then(|s| strip_quotes(s.trim()))
    {
        ParsedUserInner::GroupStartsWith(arg)
    } else {
        return Err(
            "expected `[!]user.username.startsWith(<lit>)`, `[!]user.groups.exists(g, g == <lit>)`, or `[!]user.groups.exists(g, g.startsWith(<lit>))`",
        );
    };
    Ok(ParsedUserPredicate { negated, inner })
}

fn eval_simple_user_predicate(expr: &str, identity: &Identity) -> bool {
    let Ok(pred) = parse_user_predicate(expr) else {
        return false;
    };
    let matched = match pred.inner {
        ParsedUserInner::UsernameStartsWith(arg) => identity.username.starts_with(arg),
        ParsedUserInner::GroupEquals(arg) => identity.groups.iter().any(|g| g == arg),
        ParsedUserInner::GroupStartsWith(arg) => identity.groups.iter().any(|g| g.starts_with(arg)),
    };
    if pred.negated { !matched } else { matched }
}

fn strip_quotes(s: &str) -> Option<&str> {
    if let Some(inner) = s.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')) {
        return (!inner.contains('\'')).then_some(inner);
    }
    if let Some(inner) = s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        return (!inner.contains('"')).then_some(inner);
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::clock::FixedClock;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};

    #[test]
    fn modulus_bits_counts_from_the_highest_set_bit() {
        for (n, bits) in [
            (&[][..], 0),
            (&[0, 0][..], 0),
            (&[1][..], 1),
            (&[0, 1, 0][..], 9),
            (&[0x7f, 0xff][..], 15),
            (&[0x80, 0][..], 16),
        ] {
            assert_eq!(modulus_bits(n), bits, "{n:?}");
        }
    }

    fn make_es256_key() -> (EcdsaKeyPair, OidcJwk) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pub_bytes = kp.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 65);
        let jwk = OidcJwk {
            kty: "EC".to_owned(),
            key_use: "sig".to_owned(),
            kid: "k-es256-1".to_owned(),
            alg: "ES256".to_owned(),
            crv: "P-256".to_owned(),
            x: B64URL.encode(&pub_bytes[1..33]),
            y: B64URL.encode(&pub_bytes[33..65]),
            n: String::new(),
            e: String::new(),
        };
        (kp, jwk)
    }

    fn sign_es256_jwt(kp: &EcdsaKeyPair, header_json: &str, payload_json: &str) -> String {
        let rng = SystemRandom::new();
        let h = B64URL.encode(header_json.as_bytes());
        let p = B64URL.encode(payload_json.as_bytes());
        let signing_input = format!("{h}.{p}");
        let sig = kp.sign(&rng, signing_input.as_bytes()).unwrap();
        let s = B64URL.encode(sig.as_ref());
        format!("{signing_input}.{s}")
    }

    #[test]
    fn authentication_configuration_json_parses_and_verifies_oidc_jwt() {
        let (kp, jwk) = make_es256_key();
        let jwks = OidcJwksDocument { keys: vec![jwk] };
        let cfg_json = r#"{
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "AuthenticationConfiguration",
            "jwt": [{
                "issuer": {
                    "url": "https://dex.example.com",
                    "audiences": ["rustkube-api"],
                    "audienceMatchPolicy": "MatchAny"
                },
                "claimMappings": {
                    "username": { "claim": "email", "prefix": "oidc:" },
                    "groups": { "claim": "groups", "prefix": "oidc:" },
                    "uid": { "claim": "sub" },
                    "extra": [{ "key": "example.com/tenant", "valueExpression": "claims.tenant" }]
                },
                "claimValidationRules": [
                    { "expression": "claims.email_verified == true", "message": "email must be verified" }
                ],
                "userValidationRules": [
                    { "expression": "!user.username.startsWith('system:')", "message": "reserved prefix" }
                ]
            }]
        }"#;
        let cfg = AuthenticationConfiguration::from_json(cfg_json).unwrap();
        let auth = Arc::new(
            OidcJwtAuthenticator::new(cfg.jwt[0].clone(), jwks.to_verification_keys()).unwrap(),
        );
        let chain = OidcAuthenticatorChain::new(vec![auth]);

        let now = 1_750_000_000;
        let clock = FixedClock::new(now);
        let hdr = r#"{"alg":"ES256","kid":"k-es256-1"}"#;
        let pay = format!(
            r#"{{"iss":"https://dex.example.com","sub":"u-42","email":"alice@example.com","email_verified":true,"groups":["dev","sre"],"tenant":"acme","aud":["rustkube-api"],"exp":{},"nbf":{}}}"#,
            now + 300,
            now - 10
        );
        let tok = sign_es256_jwt(&kp, hdr, &pay);
        let verified = chain.authenticate(&tok, &[], &clock).unwrap();
        assert_eq!(verified.identity.username, "oidc:alice@example.com");
        assert_eq!(verified.identity.uid, "u-42");
        assert_eq!(
            verified.identity.groups,
            vec!["oidc:dev", "oidc:sre", GROUP_SYSTEM_AUTHENTICATED]
        );
        assert_eq!(
            verified.identity.extra.get("example.com/tenant"),
            Some(&vec!["acme".to_owned()])
        );
        assert_eq!(verified.matched_audiences, vec!["rustkube-api"]);

        // Also works through AuthenticatorChain::with_oidc.
        let full_chain = crate::chain::AuthenticatorChain::new().with_oidc(Arc::new(chain));
        let auth_hdr = format!("Bearer {tok}");
        let req = crate::chain::AuthRequest {
            authorization_header: Some(&auth_hdr),
            ..crate::chain::AuthRequest::default()
        };
        let out = full_chain
            .authenticate(&req, &crate::jwt::AllowAllBoundObjects, &clock)
            .unwrap();
        assert_eq!(out.method, crate::chain::AuthMethod::OidcJwt);
        assert_eq!(out.identity.username, "oidc:alice@example.com");

        // Unverified email fails claimValidationRules.
        let bad_pay = format!(
            r#"{{"iss":"https://dex.example.com","sub":"u-42","email":"alice@example.com","email_verified":false,"aud":["rustkube-api"],"exp":{}}}"#,
            now + 300
        );
        let bad_tok = sign_es256_jwt(&kp, hdr, &bad_pay);
        let bad_hdr = format!("Bearer {bad_tok}");
        let bad_req = crate::chain::AuthRequest {
            authorization_header: Some(&bad_hdr),
            ..crate::chain::AuthRequest::default()
        };
        assert!(
            full_chain
                .authenticate(&bad_req, &crate::jwt::AllowAllBoundObjects, &clock)
                .is_err()
        );

        // Expired token fails.
        let exp_pay = format!(
            r#"{{"iss":"https://dex.example.com","sub":"u-42","email":"alice@example.com","email_verified":true,"aud":["rustkube-api"],"exp":{}}}"#,
            now - 120
        );
        let exp_tok = sign_es256_jwt(&kp, hdr, &exp_pay);
        let exp_hdr = format!("Bearer {exp_tok}");
        let exp_req = crate::chain::AuthRequest {
            authorization_header: Some(&exp_hdr),
            ..crate::chain::AuthRequest::default()
        };
        assert!(
            full_chain
                .authenticate(&exp_req, &crate::jwt::AllowAllBoundObjects, &clock)
                .is_err()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn authentication_configuration_and_jwk_validation_edges() {
        let base_jwt = |url: &str| JwtAuthenticatorConfig {
            issuer: OidcIssuerConfig {
                url: url.to_owned(),
                audiences: vec!["api".to_owned()],
                ..OidcIssuerConfig::default()
            },
            claim_mappings: ClaimMappings {
                username: PrefixedClaimOrExpression {
                    claim: Some("sub".to_owned()),
                    ..PrefixedClaimOrExpression::default()
                },
                ..ClaimMappings::default()
            },
            ..JwtAuthenticatorConfig::default()
        };

        // Empty apiVersion/kind and v1beta1 are accepted; invalid apiVersion/kind rejected.
        let empty_meta = AuthenticationConfiguration {
            api_version: String::new(),
            kind: String::new(),
            jwt: vec![
                base_jwt("https://idp-a.example.com"),
                base_jwt("https://idp-b.example.com"),
            ],
            anonymous: None,
        };
        assert!(empty_meta.validate().is_ok());

        let v1beta1 = AuthenticationConfiguration {
            api_version: "apiserver.config.k8s.io/v1beta1".to_owned(),
            kind: AUTHENTICATION_CONFIG_KIND.to_owned(),
            jwt: vec![base_jwt("https://idp-a.example.com")],
            anonymous: None,
        };
        assert!(v1beta1.validate().is_ok());

        let bad_ver = AuthenticationConfiguration {
            api_version: "apiserver.config.k8s.io/v99".to_owned(),
            ..v1beta1.clone()
        };
        assert!(bad_ver.validate().is_err());

        let bad_kind = AuthenticationConfiguration {
            kind: "OtherKind".to_owned(),
            ..v1beta1.clone()
        };
        assert!(bad_kind.validate().is_err());

        // Duplicate issuer URLs are rejected.
        let dup_iss = AuthenticationConfiguration {
            jwt: vec![
                base_jwt("https://dup.example.com"),
                base_jwt("https://dup.example.com"),
            ],
            ..v1beta1
        };
        assert!(dup_iss.validate().is_err());

        // Non-empty audiences containing an empty string are rejected.
        let mut empty_aud_entry = base_jwt("https://idp.example.com");
        empty_aud_entry.issuer.audiences = vec!["ok".to_owned(), String::new()];
        assert!(empty_aud_entry.validate().is_err());

        // JWK key_use: empty accepted, "enc" rejected.
        let (_, mut jwk_p256) = make_es256_key();
        jwk_p256.key_use.clear();
        assert!(OidcVerificationKey::from_jwk(&jwk_p256).is_ok());
        let mut jwk_enc = jwk_p256.clone();
        jwk_enc.key_use = "enc".to_owned();
        assert!(OidcVerificationKey::from_jwk(&jwk_enc).is_err());

        // EC P-256 coordinate length checks (both x and y must be 32 bytes).
        let mut bad_p256_x = jwk_p256.clone();
        bad_p256_x.x = B64URL.encode([1u8; 31]);
        assert!(OidcVerificationKey::from_jwk(&bad_p256_x).is_err());
        let mut bad_p256_y = jwk_p256.clone();
        bad_p256_y.y = B64URL.encode([1u8; 31]);
        assert!(OidcVerificationKey::from_jwk(&bad_p256_y).is_err());

        // EC P-384 valid key + coordinate length checks (both x and y must be 48 bytes).
        let rng = SystemRandom::new();
        let p384_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ring::signature::ECDSA_P384_SHA384_FIXED_SIGNING, &rng)
                .unwrap();
        let p384_kp = EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P384_SHA384_FIXED_SIGNING,
            p384_pkcs8.as_ref(),
            &rng,
        )
        .unwrap();
        let p384_pub = p384_kp.public_key().as_ref();
        assert_eq!(p384_pub.len(), 97);
        let jwk_p384 = OidcJwk {
            kty: "EC".to_owned(),
            key_use: "sig".to_owned(),
            kid: "k-es384-1".to_owned(),
            alg: "ES384".to_owned(),
            crv: "P-384".to_owned(),
            x: B64URL.encode(&p384_pub[1..49]),
            y: B64URL.encode(&p384_pub[49..97]),
            n: String::new(),
            e: String::new(),
        };
        let p384_key = OidcVerificationKey::from_jwk(&jwk_p384).unwrap();
        assert!(p384_key.matches_alg(OidcJwsAlg::Es384));
        assert!(!p384_key.matches_alg(OidcJwsAlg::Es256));

        let msg = b"test-oidc-es384-msg";
        let sig_p384 = p384_kp.sign(&rng, msg).unwrap();
        assert!(p384_key.verify(OidcJwsAlg::Es384, msg, sig_p384.as_ref()));
        let mut tampered = sig_p384.as_ref().to_vec();
        tampered[0] ^= 0xff;
        assert!(!p384_key.verify(OidcJwsAlg::Es384, msg, &tampered));

        let mut bad_p384_x = jwk_p384.clone();
        bad_p384_x.x = B64URL.encode([2u8; 47]);
        assert!(OidcVerificationKey::from_jwk(&bad_p384_x).is_err());
        let mut bad_p384_y = jwk_p384;
        bad_p384_y.y = B64URL.encode([2u8; 47]);
        assert!(OidcVerificationKey::from_jwk(&bad_p384_y).is_err());

        // RSA modulus length & exponent bounds + RS256/RS384/RS512 verification.
        const RSA_N: &str = "0G8WM7HL3yQ3Acc2BOekRwdWj-Fhn3-J73l_trl15OAFF13NBrQOFTZQH6kIPkcZRTeRaHDET6nxaEaFLkWXL7p3_1WhNai_L2pthMe8c6ApPUfborYPBE1ERD65CwoSAEBvRQYqLjdSMKCLQbOgZ569BKtRA1XM8BlkgrbmmMJ9Jy4qzwaxM1wPPzEB3DqaCHHDTSlqLJa1NHl7Qq-cygEFGqQQpHM5XLNZNgbhITbxiuDyjI1uWmVswnaR6hFoaezwWdVNgXtaxlGXVIIyeBMb1cqzQStynJO3fdp9_CQk0YIxFXGXj0rqAaCQ91rGn4-s84-uz-SRkWAxITHMXQ";
        const RSA_E: &str = "AQAB";
        const RSA_SIG_256: &str = "hnl5dkNhhlYzhMYTA2yklT63KLepeS5teQje3aS7SCXSPqWJfUR7gFZxj1uIozaeIe80Y2lH4zzvB_b5iu7IzNXGiooR3OZK5Xf-BOA-XTzJ8l4QfRz9FNvwzaI_zhjAvJp59Wi3HKp365czlXyV0ONXCaUYpcxnODuoP6sHePWK9lGx9IYgjFkswVv_G3Tr_Z_h83gA_X97xz0-mG2jUxvc4KMFr_TEr6ktyZnYDLlqiRJd5Nn8431x4onCIItrMLojWNVCJxXc4pAcdA8Enaeqbhf4iu2VMm6gdYFtKazoBbF9EhwTmwE3wB71m-q7MrTqqfCnIanv2yreUKiTRA";
        const RSA_SIG_384: &str = "siRRAU2JhDgMJZlGRIfRuOUOroyZIP5cuXtk2MphHv7woupCXMJ0QqNj7dVLdmWLcXjVBSvz020ULO05PWPWiF-_U-D9UrBcUeWtcQrT8b0umMXZDe-Jfdi9Pk-UJZt1wGvIp5MY2GjJl3tnVF_5XHxYC34FDPxL3s7HtklsBBEr1ius_CPIMahILl44mMCsCKWm45OdCIH-tGAJ4PAFCJOba4ua8kH8_1VDDI5mugskSVfhzwkU-i1FxZfqlp2KA1anBxL7KHo0YP-igm82dqrczIloi_rH6ZaDI_jkMAyog71spvTJoyegbOae912L0Z4dYkWn5Xd4kYhj05pSOw";
        const RSA_SIG_512: &str = "WJjYCWRfuGk_YYxlniOngTm-fKN0YNnIMPpwL1yw42mbDG5UuqjGTO301k3mSlVi-c9-sr-O8ShXop2q1fG1druKCRklEBsJs1KKzHcfbLNRyIzymllmqJjZNnfIxuxE5T8IM_LmPs7NpK4-fYS94wupvYF4dget7ZvoWuVmMhu0c6Q2vphgO9fGMrlHjfMS07BpG3Efj2ZpNNpVvSW34NKEPv8B8YNo4xbpVDLwqPtQQkDiyvEQQGniiehfuDVEIwq02MGfRGcadd7RtM4W2rMrDwAxk06AGwFFQ6MMudvM6lppevWMkIavMaNGRwrx4OZ7P9TnYMcbamBkLA2wcQ";

        let rsa_jwk = OidcJwk {
            kty: "RSA".to_owned(),
            key_use: "sig".to_owned(),
            kid: "k-rsa-1".to_owned(),
            alg: String::new(),
            crv: String::new(),
            x: String::new(),
            y: String::new(),
            n: RSA_N.to_owned(),
            e: RSA_E.to_owned(),
        };
        let rsa_key = OidcVerificationKey::from_jwk(&rsa_jwk).unwrap();
        assert!(!rsa_key.matches_alg(OidcJwsAlg::Es256));
        assert!(rsa_key.matches_alg(OidcJwsAlg::Rs256));
        let rsa_msg = b"test-oidc-rsa-msg";
        let sig256 = B64URL.decode(RSA_SIG_256.as_bytes()).unwrap();
        let sig384 = B64URL.decode(RSA_SIG_384.as_bytes()).unwrap();
        let sig512 = B64URL.decode(RSA_SIG_512.as_bytes()).unwrap();
        assert!(rsa_key.verify(OidcJwsAlg::Rs256, rsa_msg, &sig256));
        assert!(rsa_key.verify(OidcJwsAlg::Rs384, rsa_msg, &sig384));
        assert!(rsa_key.verify(OidcJwsAlg::Rs512, rsa_msg, &sig512));
        assert!(!rsa_key.verify(OidcJwsAlg::Rs256, b"wrong-msg", &sig256));

        // RSA > 256 bytes accepted; < 256 bytes or empty e rejected.
        let mut rsa_384 = rsa_jwk.clone();
        rsa_384.n = B64URL.encode([0x11u8; 384]);
        assert!(OidcVerificationKey::from_jwk(&rsa_384).is_ok());

        // v1.38 (go-jose `MaxRSAModulusBits`): 4096 bits is the largest key.
        for (bytes, ok) in [
            (vec![0xffu8; 512], true),
            ([vec![0u8; 3], vec![0xff; 512]].concat(), true),
            ([vec![1u8], vec![0; 512]].concat(), false),
            (vec![0x11u8; 1024], false),
        ] {
            let mut rsa = rsa_jwk.clone();
            rsa.n = B64URL.encode(&bytes);
            assert_eq!(
                OidcVerificationKey::from_jwk(&rsa).is_ok(),
                ok,
                "{}-byte modulus",
                bytes.len()
            );
        }

        let mut rsa_short = rsa_jwk.clone();
        rsa_short.n = B64URL.encode([0x11u8; 255]);
        assert!(OidcVerificationKey::from_jwk(&rsa_short).is_err());

        let mut rsa_empty_e = rsa_jwk;
        rsa_empty_e.e.clear();
        assert!(OidcVerificationKey::from_jwk(&rsa_empty_e).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn oidc_authenticator_claims_boundaries_and_chain_fallback() {
        let (kp, jwk) = make_es256_key();
        let jwks = OidcJwksDocument { keys: vec![jwk] };
        let keys = jwks.to_verification_keys();
        let now = 1_750_000_000;
        let clock = FixedClock::new(now);

        let base_cfg = JwtAuthenticatorConfig {
            issuer: OidcIssuerConfig {
                url: "https://dex.example.com".to_owned(),
                audiences: vec!["api-a".to_owned(), "api-b".to_owned()],
                audience_match_policy: AudienceMatchPolicy::MatchAll,
                ..OidcIssuerConfig::default()
            },
            claim_mappings: ClaimMappings {
                username: PrefixedClaimOrExpression {
                    claim: Some("sub".to_owned()),
                    prefix: None,
                    expression: None,
                },
                groups: Some(PrefixedClaimOrExpression {
                    claim: Some("groups".to_owned()),
                    prefix: Some("oidc:".to_owned()),
                    expression: None,
                }),
                uid: None,
                extra: Vec::new(),
            },
            claim_validation_rules: vec![
                ClaimValidationRule {
                    claim: Some("tenant".to_owned()),
                    required_value: Some("acme".to_owned()),
                    expression: None,
                    message: None,
                },
                ClaimValidationRule {
                    claim: None,
                    required_value: None,
                    expression: Some("claims.disabled == false".to_owned()),
                    message: None,
                },
                ClaimValidationRule {
                    claim: None,
                    required_value: None,
                    expression: Some("claims.role == 'admin'".to_owned()),
                    message: None,
                },
                ClaimValidationRule {
                    claim: None,
                    required_value: None,
                    expression: Some("claims.ban != 'yes'".to_owned()),
                    message: None,
                },
            ],
            user_validation_rules: vec![
                UserValidationRule {
                    expression: "!user.username.startsWith('system:')".to_owned(),
                    message: None,
                },
                UserValidationRule {
                    expression: "user.groups.exists(g, g == 'oidc:dev')".to_owned(),
                    message: None,
                },
            ],
        };

        // Start with empty keys, verify failure, then update via set_keys and update_jwks.
        let auth = OidcJwtAuthenticator::new(base_cfg.clone(), Vec::new()).unwrap();
        assert_eq!(auth.config().issuer.url, "https://dex.example.com");

        let hdr_empty_crit = r#"{"alg":"ES256","kid":"k-es256-1","crit":[]}"#;
        let valid_pay = format!(
            r#"{{"iss":"https://dex.example.com","sub":"u-1","tenant":"acme","disabled":false,"role":"admin","groups":["dev"],"aud":["api-a","api-b"],"exp":{},"nbf":{}}}"#,
            now + 300,
            now + CLOCK_SKEW_SECS
        );
        let tok = sign_es256_jwt(&kp, hdr_empty_crit, &valid_pay);
        assert!(auth.verify_token(&tok, &[], &clock).is_err());

        auth.set_keys(keys);
        let verified = auth.verify_token(&tok, &["api-a"], &clock).unwrap();
        assert_eq!(verified.identity.username, "https://dex.example.com#u-1");
        assert_eq!(verified.matched_audiences, vec!["api-a"]);
        assert!(auth.verify_token(&tok, &["other"], &clock).is_err());

        // update_jwks restores verification after clearing keys.
        auth.set_keys(Vec::new());
        assert!(auth.verify_token(&tok, &[], &clock).is_err());
        auth.update_jwks(&jwks);
        assert!(auth.verify_token(&tok, &[], &clock).is_ok());

        // Non-empty crit header rejected.
        let tok_crit = sign_es256_jwt(
            &kp,
            r#"{"alg":"ES256","kid":"k-es256-1","crit":["b64"]}"#,
            &valid_pay,
        );
        assert!(auth.verify_token(&tok_crit, &[], &clock).is_err());

        // nbf 1 second past clock skew is rejected.
        let nbf_future_pay = format!(
            r#"{{"iss":"https://dex.example.com","sub":"u-1","tenant":"acme","disabled":false,"role":"admin","groups":["dev"],"aud":["api-a","api-b"],"exp":{},"nbf":{}}}"#,
            now + 300,
            now + CLOCK_SKEW_SECS + 1
        );
        assert!(
            auth.verify_token(
                &sign_es256_jwt(&kp, hdr_empty_crit, &nbf_future_pay),
                &[],
                &clock
            )
            .is_err()
        );

        // MatchAll rejects partial audience match and disjoint multi-audience tokens.
        let partial_aud_pay = format!(
            r#"{{"iss":"https://dex.example.com","sub":"u-1","tenant":"acme","disabled":false,"role":"admin","groups":["dev"],"aud":["api-a"],"exp":{}}}"#,
            now + 300
        );
        assert!(
            auth.verify_token(
                &sign_es256_jwt(&kp, hdr_empty_crit, &partial_aud_pay),
                &[],
                &clock
            )
            .is_err()
        );
        let disjoint_aud_pay = format!(
            r#"{{"iss":"https://dex.example.com","sub":"u-1","tenant":"acme","disabled":false,"role":"admin","groups":["dev"],"aud":["other-1","other-2"],"exp":{}}}"#,
            now + 300
        );
        assert!(
            auth.verify_token(
                &sign_es256_jwt(&kp, hdr_empty_crit, &disjoint_aud_pay),
                &[],
                &clock
            )
            .is_err()
        );

        // Claim validation rule mismatches: requiredValue, == false, == 'admin', != 'yes'.
        let bad_tenant = valid_pay.replace(r#""tenant":"acme""#, r#""tenant":"other""#);
        assert!(
            auth.verify_token(
                &sign_es256_jwt(&kp, hdr_empty_crit, &bad_tenant),
                &[],
                &clock
            )
            .is_err()
        );
        let bad_disabled = valid_pay.replace(r#""disabled":false"#, r#""disabled":true"#);
        assert!(
            auth.verify_token(
                &sign_es256_jwt(&kp, hdr_empty_crit, &bad_disabled),
                &[],
                &clock
            )
            .is_err()
        );
        let bad_role = valid_pay.replace(r#""role":"admin""#, r#""role":"guest""#);
        assert!(
            auth.verify_token(&sign_es256_jwt(&kp, hdr_empty_crit, &bad_role), &[], &clock)
                .is_err()
        );
        let banned = valid_pay.replace(r#""role":"admin""#, r#""role":"admin","ban":"yes""#);
        assert!(
            auth.verify_token(&sign_es256_jwt(&kp, hdr_empty_crit, &banned), &[], &clock)
                .is_err()
        );
        let not_banned = valid_pay.replace(r#""role":"admin""#, r#""role":"admin","ban":"no""#);
        assert!(
            auth.verify_token(
                &sign_es256_jwt(&kp, hdr_empty_crit, &not_banned),
                &[],
                &clock
            )
            .is_ok()
        );

        // User validation rules reject missing required group.
        let wrong_group = valid_pay.replace(r#""groups":["dev"]"#, r#""groups":["ops"]"#);
        assert!(
            auth.verify_token(
                &sign_es256_jwt(&kp, hdr_empty_crit, &wrong_group),
                &[],
                &clock
            )
            .is_err()
        );

        // Exact 16 KiB (MAX_OIDC_JWT_BYTES) token passes; 16 KiB + 1 fails.
        assert_eq!(MAX_OIDC_JWT_BYTES, 16_384);
        let hdr_plain = r#"{"alg":"ES256","kid":"k-es256-1"}"#;
        let hdr_spaced = r#"{"alg": "ES256","kid":"k-es256-1"}"#;
        let probe_tok = sign_es256_jwt(&kp, hdr_plain, &valid_pay);
        let pad_len = (MAX_OIDC_JWT_BYTES - probe_tok.len()) * 3 / 4;
        let mut exact_tok = String::new();
        'find_exact: for hdr_try in [hdr_plain, hdr_spaced] {
            for delta in 0..=24 {
                let p_len = pad_len.saturating_sub(16) + delta;
                let padded_pay = valid_pay.replace(
                    r#""role":"admin""#,
                    &format!(r#""role":"admin","pad":"{}""#, "a".repeat(p_len)),
                );
                let candidate = sign_es256_jwt(&kp, hdr_try, &padded_pay);
                if candidate.len() == MAX_OIDC_JWT_BYTES {
                    exact_tok = candidate;
                    break 'find_exact;
                }
            }
        }
        assert_eq!(exact_tok.len(), MAX_OIDC_JWT_BYTES);
        assert!(auth.verify_token(&exact_tok, &[], &clock).is_ok());

        let over_tok = format!("{}a", exact_tok);
        assert_eq!(over_tok.len(), MAX_OIDC_JWT_BYTES + 1);
        assert!(auth.verify_token(&over_tok, &[], &clock).is_err());

        // Username mapping without prefix: email claim (no issuer prefix) & expression (no issuer prefix).
        let mut email_cfg = base_cfg.clone();
        email_cfg.claim_mappings.username = PrefixedClaimOrExpression {
            claim: Some("email".to_owned()),
            prefix: None,
            expression: None,
        };
        email_cfg.claim_validation_rules.clear();
        email_cfg.user_validation_rules = vec![UserValidationRule {
            expression: "!user.username.startsWith('system:')".to_owned(),
            message: None,
        }];
        let email_auth = OidcJwtAuthenticator::new(email_cfg, jwks.to_verification_keys()).unwrap();
        let email_pay = format!(
            r#"{{"iss":"https://dex.example.com","email":"alice@example.com","aud":["api-a","api-b"],"exp":{}}}"#,
            now + 300
        );
        let email_ver = email_auth
            .verify_token(&sign_es256_jwt(&kp, hdr_plain, &email_pay), &[], &clock)
            .unwrap();
        assert_eq!(email_ver.identity.username, "alice@example.com");

        // User validation rule rejects system: username.
        let sys_pay = format!(
            r#"{{"iss":"https://dex.example.com","email":"system:evil","aud":["api-a","api-b"],"exp":{}}}"#,
            now + 300
        );
        assert!(
            email_auth
                .verify_token(&sign_es256_jwt(&kp, hdr_plain, &sys_pay), &[], &clock)
                .is_err()
        );

        // Expression username mapping with concatenation and claim scalar formatting.
        let mut expr_cfg = base_cfg;
        expr_cfg.claim_mappings.username = PrefixedClaimOrExpression {
            claim: None,
            prefix: None,
            expression: Some("'usr:' + claims.sub".to_owned()),
        };
        expr_cfg.claim_validation_rules.clear();
        expr_cfg.user_validation_rules.clear();
        let expr_auth = OidcJwtAuthenticator::new(expr_cfg, jwks.to_verification_keys()).unwrap();
        let expr_pay = format!(
            r#"{{"iss":"https://dex.example.com","sub":42,"aud":["api-a","api-b"],"exp":{}}}"#,
            now + 300
        );
        let expr_ver = expr_auth
            .verify_token(&sign_es256_jwt(&kp, hdr_plain, &expr_pay), &[], &clock)
            .unwrap();
        assert_eq!(expr_ver.identity.username, "usr:42");

        // Direct expression / scalar helpers.
        let mut c = serde_json::Map::new();
        c.insert("num".to_owned(), serde_json::json!(7));
        c.insert("flag".to_owned(), serde_json::json!(true));
        assert_eq!(
            eval_claim_string(Some("num"), None, &c).as_deref(),
            Some("7")
        );
        assert_eq!(
            eval_claim_string(Some("flag"), None, &c).as_deref(),
            Some("true")
        );
        assert_eq!(eval_expr_atom("'lit'", &c).as_deref(), Some("lit"));
        assert_eq!(eval_expr_atom("\"dq\"", &c).as_deref(), Some("dq"));
        assert_eq!(eval_expr_atom("claims.num", &c).as_deref(), Some("7"));
        assert_eq!(eval_expr_atom("unknown", &c), None);
        assert_eq!(strip_quotes("'a'"), Some("a"));
        assert_eq!(strip_quotes("\"b\""), Some("b"));
        assert_eq!(strip_quotes("plain"), None);

        // OidcAuthenticatorChain::authenticators + AuthenticatorChain SA -> OIDC fallback (dot_count == 2).
        let oidc_chain = Arc::new(OidcAuthenticatorChain::new(vec![Arc::new(auth)]));
        assert_eq!(oidc_chain.authenticators().len(), 1);
        let sa_key = crate::jwt::SigningKey::generate().unwrap();
        let sa_ring = Arc::new(crate::jwt::SigningKeyRing::new(sa_key));
        let sa_auth = Arc::new(
            crate::jwt::ServiceAccountTokenAuthenticator::new(
                "https://kubernetes.default.svc",
                sa_ring,
            )
            .unwrap(),
        );
        let full_chain = crate::chain::AuthenticatorChain::new()
            .with_service_account(sa_auth)
            .with_oidc(oidc_chain);
        let auth_hdr = format!("Bearer {tok}");
        let req = crate::chain::AuthRequest {
            authorization_header: Some(&auth_hdr),
            ..crate::chain::AuthRequest::default()
        };
        let out = full_chain
            .authenticate(&req, &crate::jwt::AllowAllBoundObjects, &clock)
            .unwrap();
        assert_eq!(out.method, crate::chain::AuthMethod::OidcJwt);
        assert_eq!(out.identity.username, "https://dex.example.com#u-1");
    }

    #[test]
    fn exploit_oidc_negated_unknown_user_rule_and_malformed_claim_neq_fail_closed() {
        let evil = Identity {
            username: "alice".to_owned(),
            uid: "u-1".to_owned(),
            groups: vec!["system:masters".to_owned()],
            extra: BTreeMap::new(),
        };
        assert!(
            !eval_simple_user_predicate("!user.groups.exists(g, g.startsWith('system:'))", &evil),
            "system:masters user must NOT bypass !user.groups.exists(g, g.startsWith('system:'))"
        );
        assert!(
            !eval_simple_user_predicate("!user.groups.exists(g, g.endsWith('masters'))", &evil),
            "negated unsupported user predicate must fail closed (false), never flip to true"
        );
        let empty_claims = serde_json::Map::new();
        assert!(
            !eval_simple_claim_predicate(
                "claims.role != 'admin' && claims.active == true",
                &empty_claims
            ),
            "compound/malformed != claim predicate must fail closed when claim is absent"
        );
        let cfg = JwtAuthenticatorConfig {
            issuer: OidcIssuerConfig {
                url: "https://idp.example.com".to_owned(),
                audiences: vec!["api".to_owned()],
                ..OidcIssuerConfig::default()
            },
            claim_mappings: ClaimMappings {
                username: PrefixedClaimOrExpression {
                    claim: Some("sub".to_owned()),
                    ..PrefixedClaimOrExpression::default()
                },
                ..ClaimMappings::default()
            },
            claim_validation_rules: vec![ClaimValidationRule {
                expression: Some("claims.role != 'admin' && claims.active == true".to_owned()),
                ..ClaimValidationRule::default()
            }],
            user_validation_rules: vec![UserValidationRule {
                expression: "!user.groups.exists(g, g.endsWith('masters'))".to_owned(),
                message: None,
            }],
        };
        assert!(
            cfg.validate().is_err(),
            "JwtAuthenticatorConfig::validate must reject unsupported claim/user rules"
        );
    }

    #[test]
    fn oidc_claim_validation_rule_key_and_bool_neq_edges() {
        let mut base = JwtAuthenticatorConfig {
            issuer: OidcIssuerConfig {
                url: "https://idp.example.com".to_owned(),
                audiences: vec!["api".to_owned()],
                ..OidcIssuerConfig::default()
            },
            claim_mappings: ClaimMappings {
                username: PrefixedClaimOrExpression {
                    claim: Some("sub".to_owned()),
                    ..PrefixedClaimOrExpression::default()
                },
                ..ClaimMappings::default()
            },
            ..JwtAuthenticatorConfig::default()
        };
        // Empty claim name, missing both, or specifying both must all fail validate().
        base.claim_validation_rules = vec![ClaimValidationRule {
            claim: Some(String::new()),
            required_value: Some("x".to_owned()),
            ..ClaimValidationRule::default()
        }];
        assert!(
            base.validate().is_err(),
            "empty claim name must be rejected"
        );
        base.claim_validation_rules = vec![ClaimValidationRule::default()];
        assert!(
            base.validate().is_err(),
            "empty claim rule must be rejected"
        );
        base.claim_validation_rules = vec![ClaimValidationRule {
            claim: Some("tenant".to_owned()),
            required_value: Some("acme".to_owned()),
            expression: Some("claims.tenant == 'acme'".to_owned()),
            message: None,
        }];
        assert!(
            base.validate().is_err(),
            "rule specifying both claim and expression must be rejected"
        );

        // is_valid_claim_key rejects BOTH empty key and non-empty invalid-char key.
        assert!(!is_valid_claim_key(""));
        assert!(!is_valid_claim_key("bad key"));
        assert!(!is_valid_claim_key("a&b"));
        assert!(is_valid_claim_key("email_verified"));
        assert!(parse_claim_predicate("claims. == 'x'").is_err());
        assert!(parse_claim_predicate("claims.bad key == 'x'").is_err());
        assert!(parse_claim_predicate("claims. != 'x'").is_err());
        assert!(parse_claim_predicate("claims.bad key != 'x'").is_err());

        // `!= true` and `!= false` boolean arms in parse_claim_predicate / eval_simple_claim_predicate.
        let mut bool_claims = serde_json::Map::new();
        bool_claims.insert("flag_t".to_owned(), serde_json::json!(true));
        bool_claims.insert("flag_f".to_owned(), serde_json::json!(false));
        assert!(eval_simple_claim_predicate(
            "claims.flag_f != true",
            &bool_claims
        ));
        assert!(!eval_simple_claim_predicate(
            "claims.flag_t != true",
            &bool_claims
        ));
        assert!(eval_simple_claim_predicate(
            "claims.flag_t != false",
            &bool_claims
        ));
        assert!(!eval_simple_claim_predicate(
            "claims.flag_f != false",
            &bool_claims
        ));
        assert!(!eval_simple_claim_predicate(
            "claims.missing != true",
            &bool_claims
        ));
        assert!(!eval_simple_claim_predicate(
            "claims.missing != false",
            &bool_claims
        ));

        // Positive group startsWith user rule (non-negated and negated on safe user).
        let safe = Identity {
            username: "alice".to_owned(),
            uid: "u-2".to_owned(),
            groups: vec!["devs".to_owned()],
            extra: BTreeMap::new(),
        };
        let evil = Identity {
            username: "alice".to_owned(),
            uid: "u-1".to_owned(),
            groups: vec!["system:masters".to_owned()],
            extra: BTreeMap::new(),
        };
        assert!(eval_simple_user_predicate(
            "!user.groups.exists(g, g.startsWith('system:'))",
            &safe
        ));
        assert!(eval_simple_user_predicate(
            "user.groups.exists(g, g.startsWith('system:'))",
            &evil
        ));
    }
}
