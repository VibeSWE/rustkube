//! Bound ServiceAccount JWT issuance, strict RFC 7519 / Kubernetes verification,
//! multi-key `kid` rotation, and `TokenRequest` / `TokenReview` handlers (`ring` ES256).

use core::fmt;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, RwLockWriteGuard};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _,
    UnparsedPublicKey,
};
use rk_api_authentication::defaults::{DEFAULT_EXPIRATION_SECONDS, apply_defaults_token_request};
use rk_api_authentication::{TokenRequest, TokenReview, TokenReviewStatus, UserInfo};
use rk_api_meta::Time;
use rk_client_api::Identity;
use serde::{Deserialize, Deserializer, Serialize};
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::der;
use crate::error::{AuthError, AuthResult};
use crate::oidc::{Jwk, JwksDocument, OidcDiscoveryDocument};

/// Minimum allowed `TokenRequest` expiration (10 minutes, matching Kubernetes).
pub const MIN_TOKEN_EXPIRATION_SECS: i64 = 600;
/// Maximum allowed `TokenRequest` expiration (1 year = 365 days).
pub const MAX_TOKEN_EXPIRATION_SECS: i64 = 365 * 24 * 60 * 60;
/// Default `TokenRequest` expiration (1 hour = 3600 s).
pub const DEFAULT_TOKEN_EXPIRATION_SECS: i64 = DEFAULT_EXPIRATION_SECONDS;
/// Default bound-object deletion grace period (60 s, matching upstream Kubernetes).
pub const DEFAULT_DELETION_GRACE_PERIOD_SECS: i64 = 60;

/// Extra claim key for bound pod name.
pub const EXTRA_POD_NAME: &str = "authentication.kubernetes.io/pod-name";
/// Extra claim key for bound pod UID.
pub const EXTRA_POD_UID: &str = "authentication.kubernetes.io/pod-uid";
/// Extra claim key for bound node name.
pub const EXTRA_NODE_NAME: &str = "authentication.kubernetes.io/node-name";
/// Extra claim key for bound node UID.
pub const EXTRA_NODE_UID: &str = "authentication.kubernetes.io/node-uid";
/// Extra claim key for JWT credential identifier (`JTI=<jti>`).
pub const EXTRA_CREDENTIAL_ID: &str = "authentication.kubernetes.io/credential-id";

/// Maximum accepted JWT byte length (16 KiB) to bound header/payload decoding work.
const MAX_JWT_BYTES: usize = 16 * 1024;

/// Stack scratch size for decoding the JWS header and signature segments:
/// holds every header RustKube issues (`alg` + 43-char `kid` + `typ`) and any
/// ES256 signature (64 bytes), so the common path decodes without a heap
/// allocation. Longer segments fall back to a heap `Vec`.
const JWS_STACK_DECODE_BYTES: usize = 256;

/// Decodes base64url `segment` with EXACTLY the accept / reject decision and
/// output bytes of `B64URL.decode(segment)`: into `stack` when the engine's
/// conservative decoded-length estimate fits (the same estimate `decode`
/// sizes its `Vec` with, so `decode_slice` can never report a short buffer),
/// otherwise into a heap `Vec`. `None` on any decode error.
fn decode_b64url_segment<'a>(segment: &str, stack: &'a mut [u8]) -> Option<Cow<'a, [u8]>> {
    if base64::decoded_len_estimate(segment.len()) <= stack.len() {
        let written = B64URL.decode_slice(segment.as_bytes(), &mut *stack).ok()?;
        let filled: &'a [u8] = stack;
        filled.get(..written).map(Cow::Borrowed)
    } else {
        B64URL.decode(segment.as_bytes()).ok().map(Cow::Owned)
    }
}

/// Supported JWS signing/verification algorithm.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum JwsAlgorithm {
    /// ECDSA using P-256 and SHA-256 (RFC 7518 §3.4).
    Es256,
}

const _: () = assert!(core::mem::size_of::<JwsAlgorithm>() == 1);

impl JwsAlgorithm {
    /// Canonical JWS `"alg"` header string.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
        }
    }

    fn parse(alg: &str) -> AuthResult<Self> {
        if alg.eq_ignore_ascii_case("none") {
            return Err(AuthError::invalid_algorithm(
                "JWS alg \"none\" is unconditionally rejected",
            ));
        }
        match alg {
            "ES256" => Ok(Self::Es256),
            other => Err(AuthError::invalid_algorithm(format!(
                "unsupported JWS algorithm {other:?}"
            ))),
        }
    }
}

/// Public EC P-256 verification key identified by `kid`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationKey {
    kid: String,
    alg: JwsAlgorithm,
    x: [u8; 32],
    y: [u8; 32],
    uncompressed_point: [u8; 65],
    /// Upstream `PublicKey.ExcludeFromOIDCDiscovery` (`pkg/serviceaccount/jwt.go:271`):
    /// still verifies tokens but is never published in `/openid/v1/jwks`.
    exclude_from_oidc_discovery: bool,
}

impl VerificationKey {
    /// Constructs a P-256 [`VerificationKey`] from its `kid` and 32-byte affine coordinates.
    pub fn from_p256_coordinates(
        kid: impl Into<String>,
        x: [u8; 32],
        y: [u8; 32],
    ) -> AuthResult<Self> {
        let kid = kid.into();
        if kid.is_empty() || kid.chars().any(char::is_control) {
            return Err(AuthError::invalid_argument(
                "verification key kid must be non-empty and contain no control characters",
            ));
        }
        let mut point = [0u8; 65];
        point[0] = 0x04;
        if let Some(dst_x) = point.get_mut(1..33) {
            dst_x.copy_from_slice(&x);
        }
        if let Some(dst_y) = point.get_mut(33..65) {
            dst_y.copy_from_slice(&y);
        }
        Ok(Self {
            kid,
            alg: JwsAlgorithm::Es256,
            x,
            y,
            uncompressed_point: point,
            exclude_from_oidc_discovery: false,
        })
    }

    /// Marks this key as verification-only for the OIDC documents: tokens
    /// signed under its `kid` still verify, but it is omitted from
    /// `/openid/v1/jwks` and the discovery algorithms (upstream
    /// `PublicKey.ExcludeFromOIDCDiscovery`, `pkg/serviceaccount/openidmetadata.go:85`).
    #[must_use]
    pub const fn excluded_from_oidc_discovery(mut self) -> Self {
        self.exclude_from_oidc_discovery = true;
        self
    }

    /// Whether this key is hidden from the OIDC discovery / JWKS documents.
    #[inline]
    #[must_use]
    pub const fn is_excluded_from_oidc_discovery(&self) -> bool {
        self.exclude_from_oidc_discovery
    }

    /// The RFC 7638 SHA-256 JWK thumbprint of this key: the `kid` RustKube
    /// derived for its ServiceAccount signing key before it adopted
    /// upstream's [`key_id_from_spki_der`] (kept so tokens minted under the
    /// old `kid` keep verifying across an upgrade).
    #[must_use]
    pub fn jwk_thumbprint(&self) -> String {
        compute_jwk_thumbprint(&self.x, &self.y)
    }

    /// Key identifier (`kid`).
    #[inline]
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Expected JWS algorithm for this key.
    #[inline]
    #[must_use]
    pub const fn algorithm(&self) -> JwsAlgorithm {
        self.alg
    }

    /// 32-byte big-endian X coordinate on P-256.
    #[inline]
    #[must_use]
    pub const fn x(&self) -> &[u8; 32] {
        &self.x
    }

    /// 32-byte big-endian Y coordinate on P-256.
    #[inline]
    #[must_use]
    pub const fn y(&self) -> &[u8; 32] {
        &self.y
    }

    /// Exports this public key as an RFC 7517 EC P-256 [`Jwk`].
    #[must_use]
    pub fn to_jwk(&self) -> Jwk {
        Jwk {
            kty: "EC".to_owned(),
            crv: "P-256".to_owned(),
            key_use: "sig".to_owned(),
            alg: self.alg.as_str().to_owned(),
            kid: self.kid.clone(),
            x: B64URL.encode(self.x),
            y: B64URL.encode(self.y),
        }
    }

    fn verify_signature(&self, signing_input: &[u8], signature: &[u8]) -> AuthResult<()> {
        let pub_key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &self.uncompressed_point);
        pub_key
            .verify(signing_input, signature)
            .map_err(|_err| AuthError::invalid_token("JWT signature verification failed"))
    }
}

/// Private ECDSA P-256 ServiceAccount JWT signing key (zeroized on drop).
pub struct SigningKey {
    kid: String,
    pkcs8_der: Zeroizing<Vec<u8>>,
    key_pair: EcdsaKeyPair,
    verifier: VerificationKey,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("kid", &self.kid)
            .field("alg", &self.verifier.alg)
            .field("pkcs8_der", &"[REDACTED]")
            .finish()
    }
}

impl SigningKey {
    /// Generates a new P-256 signing key whose `kid` is upstream's
    /// [`key_id_from_spki_der`] of its public key.
    pub fn generate() -> AuthResult<Self> {
        Self::generate_inner(None)
    }

    /// Generates a new P-256 signing key with an explicit `kid`.
    pub fn generate_with_kid(kid: impl Into<String>) -> AuthResult<Self> {
        Self::generate_inner(Some(kid.into()))
    }

    fn generate_inner(kid: Option<String>) -> AuthResult<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_err| AuthError::crypto("failed to generate P-256 JWT signing key"))?;
        Self::from_pkcs8_der(Zeroizing::new(pkcs8.as_ref().to_vec()), kid)
    }

    /// Loads a P-256 signing key from PKCS#8 DER bytes.
    pub fn from_pkcs8_der(pkcs8_der: Zeroizing<Vec<u8>>, kid: Option<String>) -> AuthResult<Self> {
        let rng = SystemRandom::new();
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8_der, &rng)
            .map_err(|_err| AuthError::crypto("invalid ECDSA P-256 PKCS#8 JWT signing key"))?;
        let (x, y) = split_uncompressed_p256(key_pair.public_key().as_ref())?;
        let resolved_kid = match kid {
            Some(k) => k,
            None => {
                key_id_from_spki_der(&der::encode_ec_p256_spki(key_pair.public_key().as_ref())?)
            }
        };
        let verifier = VerificationKey::from_p256_coordinates(&resolved_kid, x, y)?;
        Ok(Self {
            kid: resolved_kid,
            pkcs8_der,
            key_pair,
            verifier,
        })
    }

    /// Loads a P-256 signing key from PKCS#8 PEM text (`-----BEGIN PRIVATE KEY-----`).
    pub fn from_pem(pem: &str, kid: Option<String>) -> AuthResult<Self> {
        let der = der::decode_pem_single_secret(pem, "PRIVATE KEY")?;
        Self::from_pkcs8_der(der, kid)
    }

    /// Key identifier (`kid`).
    #[inline]
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Corresponding public [`VerificationKey`].
    #[inline]
    #[must_use]
    pub fn verification_key(&self) -> &VerificationKey {
        &self.verifier
    }

    /// PKCS#8 DER bytes of this signing key.
    #[inline]
    #[must_use]
    pub fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8_der
    }

    /// Encodes this signing key as zeroizing PKCS#8 PEM.
    #[must_use]
    pub fn to_pem(&self) -> Zeroizing<String> {
        der::encode_secret_pem("PRIVATE KEY", &self.pkcs8_der)
    }

    fn sign(&self, signing_input: &[u8]) -> AuthResult<Vec<u8>> {
        let rng = SystemRandom::new();
        let sig = self
            .key_pair
            .sign(&rng, signing_input)
            .map_err(|_err| AuthError::crypto("ES256 JWT signing failed"))?;
        Ok(sig.as_ref().to_vec())
    }
}

fn split_uncompressed_p256(point: &[u8]) -> AuthResult<([u8; 32], [u8; 32])> {
    if point.len() != 65 || point.first() != Some(&0x04) {
        return Err(AuthError::crypto(
            "expected 65-byte uncompressed P-256 public key",
        ));
    }
    let x_slice = point
        .get(1..33)
        .ok_or_else(|| AuthError::crypto("missing P-256 X coordinate"))?;
    let y_slice = point
        .get(33..65)
        .ok_or_else(|| AuthError::crypto("missing P-256 Y coordinate"))?;
    let x: [u8; 32] = x_slice
        .try_into()
        .map_err(|_err| AuthError::crypto("invalid P-256 X coordinate length"))?;
    let y: [u8; 32] = y_slice
        .try_into()
        .map_err(|_err| AuthError::crypto("invalid P-256 Y coordinate length"))?;
    Ok((x, y))
}

/// Upstream `keyIDFromPublicKey` (`pkg/serviceaccount/jwt.go:102`): the
/// unpadded base64url SHA-256 of the key's DER `SubjectPublicKeyInfo`
/// (`x509.MarshalPKIXPublicKey`). Kubernetes uses it as the `kid` of every
/// ServiceAccount token it mints and of every key in `/openid/v1/jwks`,
/// whatever the key type (RSA or ECDSA), so relying parties that pin or
/// cache key ids see the same value.
#[must_use]
pub fn key_id_from_spki_der(spki_der: &[u8]) -> String {
    B64URL.encode(digest(&SHA256, spki_der).as_ref())
}

/// Computes the RFC 7638 SHA-256 JWK thumbprint for an EC P-256 public key.
fn compute_jwk_thumbprint(x: &[u8; 32], y: &[u8; 32]) -> String {
    let x_b64 = B64URL.encode(x);
    let y_b64 = B64URL.encode(y);
    // RFC 7638 §3.2: lexicographically ordered required members with no whitespace.
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x_b64}","y":"{y_b64}"}}"#);
    let hash = digest(&SHA256, canonical.as_bytes());
    B64URL.encode(hash.as_ref())
}

#[derive(Debug)]
struct KeyRingSnapshot {
    active: Arc<SigningKey>,
    verifiers: BTreeMap<String, VerificationKey>,
}

/// Multi-key `kid`-indexed signing & verification key ring supporting zero-downtime rotation.
#[derive(Debug)]
pub struct SigningKeyRing {
    state: RwLock<Arc<KeyRingSnapshot>>,
    retire_gen: AtomicU64,
}

impl SigningKeyRing {
    /// Creates a new [`SigningKeyRing`] with `active` as the active signing and verification key.
    #[must_use]
    pub fn new(active: SigningKey) -> Self {
        let mut verifiers = BTreeMap::new();
        verifiers.insert(active.kid().to_owned(), active.verification_key().clone());
        let snap = KeyRingSnapshot {
            active: Arc::new(active),
            verifiers,
        };
        Self {
            state: RwLock::new(Arc::new(snap)),
            retire_gen: AtomicU64::new(0),
        }
    }

    /// Monotonically incremented whenever a verification key is retired via
    /// [`Self::retire_verification_key`]; used by [`TokenSuccessCache`] to
    /// invalidate cached JWT verifications immediately on key retirement.
    #[inline]
    #[must_use]
    pub fn retirement_generation(&self) -> u64 {
        self.retire_gen.load(Ordering::Acquire)
    }

    fn snapshot(&self) -> Arc<KeyRingSnapshot> {
        let guard = match self.state.read() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        Arc::clone(&guard)
    }

    fn write_lock(&self) -> RwLockWriteGuard<'_, Arc<KeyRingSnapshot>> {
        match self.state.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Returns the currently active signing key ID (`kid`).
    #[must_use]
    pub fn active_kid(&self) -> String {
        self.snapshot().active.kid().to_owned()
    }

    /// Returns all currently trusted public verification keys (deterministic `kid` order).
    #[must_use]
    pub fn verification_keys(&self) -> Vec<VerificationKey> {
        self.snapshot().verifiers.values().cloned().collect()
    }

    /// Looks up a trusted verification key by `kid`.
    #[must_use]
    pub fn get_verifier(&self, kid: &str) -> Option<VerificationKey> {
        self.snapshot().verifiers.get(kid).cloned()
    }

    /// Rotates the active signing key to `new_active` while preserving all previously
    /// trusted verification keys so in-flight tokens continue validating seamlessly.
    ///
    /// Rejects registering a different public key under an already-present `kid`.
    pub fn rotate_signing_key(&self, new_active: SigningKey) -> AuthResult<()> {
        let mut guard = self.write_lock();
        if let Some(existing) = guard.verifiers.get(new_active.kid()) {
            if existing != new_active.verification_key() {
                return Err(AuthError::invalid_argument(format!(
                    "conflicting public key already registered for kid {:?}",
                    new_active.kid()
                )));
            }
        }
        let mut next_verifiers = guard.verifiers.clone();
        next_verifiers.insert(
            new_active.kid().to_owned(),
            new_active.verification_key().clone(),
        );
        *guard = Arc::new(KeyRingSnapshot {
            active: Arc::new(new_active),
            verifiers: next_verifiers,
        });
        Ok(())
    }

    /// Adds an extra public verification key (e.g., from a previous signer or external issuer).
    ///
    /// Rejects registering a different public key under an already-present `kid`.
    pub fn add_verification_key(&self, verifier: VerificationKey) -> AuthResult<()> {
        let mut guard = self.write_lock();
        if let Some(existing) = guard.verifiers.get(verifier.kid()) {
            if existing != &verifier {
                return Err(AuthError::invalid_argument(format!(
                    "conflicting public key already registered for kid {:?}",
                    verifier.kid()
                )));
            }
            return Ok(());
        }
        let mut next_verifiers = guard.verifiers.clone();
        next_verifiers.insert(verifier.kid().to_owned(), verifier);
        *guard = Arc::new(KeyRingSnapshot {
            active: Arc::clone(&guard.active),
            verifiers: next_verifiers,
        });
        Ok(())
    }

    /// Retires an inactive verification key by `kid`. Refuses to retire the active signing key.
    pub fn retire_verification_key(&self, kid: &str) -> AuthResult<bool> {
        let mut guard = self.write_lock();
        if guard.active.kid() == kid {
            return Err(AuthError::invalid_argument(
                "cannot retire the currently active signing key",
            ));
        }
        let mut next_verifiers = guard.verifiers.clone();
        let removed = next_verifiers.remove(kid).is_some();
        if removed {
            *guard = Arc::new(KeyRingSnapshot {
                active: Arc::clone(&guard.active),
                verifiers: next_verifiers,
            });
            self.retire_gen.fetch_add(1, Ordering::AcqRel);
        }
        Ok(removed)
    }

    /// Exports every trusted verification key not excluded from OIDC
    /// discovery as an RFC 7517 [`JwksDocument`] (upstream
    /// `openidConfigProvider.Update`, `pkg/serviceaccount/openidmetadata.go:78`).
    #[must_use]
    pub fn jwks_document(&self) -> JwksDocument {
        JwksDocument {
            keys: self
                .verification_keys()
                .iter()
                .filter(|k| !k.is_excluded_from_oidc_discovery())
                .map(VerificationKey::to_jwk)
                .collect(),
        }
    }
}

// ============================================================================
// Kubernetes Bound ServiceAccount Claims & BoundObjectLookup
// ============================================================================

/// Name + UID pair inside the `kubernetes.io` JWT claim namespace.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectRef {
    /// Kubernetes object name.
    pub name: String,
    /// Kubernetes object UID.
    pub uid: String,
}

impl ObjectRef {
    /// Creates a new [`ObjectRef`].
    #[must_use]
    pub fn new(name: impl Into<String>, uid: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            uid: uid.into(),
        }
    }
}

/// Node reference inside the `kubernetes.io` JWT claim namespace.
///
/// For Pod-bound tokens, `node` is informational metadata about the Pod's scheduled Node
/// and `uid` may be omitted (`None`) when the Node UID is unavailable. Direct Node bindings
/// (without a Pod) strictly require a non-empty `uid`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeRef {
    /// Kubernetes Node name.
    pub name: String,
    /// Optional Kubernetes Node UID (omitted when unknown on Pod-bound tokens).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
}

impl NodeRef {
    /// Creates a new [`NodeRef`] with an optional `uid`.
    #[must_use]
    pub fn new(name: impl Into<String>, uid: Option<String>) -> Self {
        Self {
            name: name.into(),
            uid,
        }
    }

    /// Creates a [`NodeRef`] carrying only the Node `name` (omitting `uid`).
    #[must_use]
    pub fn name_only(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            uid: None,
        }
    }
}

impl From<ObjectRef> for NodeRef {
    fn from(obj: ObjectRef) -> Self {
        let uid = if obj.uid.is_empty() {
            None
        } else {
            Some(obj.uid)
        };
        Self {
            name: obj.name,
            uid,
        }
    }
}

/// Nested `kubernetes.io` claim object in Kubernetes bound ServiceAccount JWTs.
///
/// Unknown fields (such as unsupported v1.37 `webhook` bindings or `attestation`
/// extensions) are strictly denied during deserialization rather than silently dropped.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KubernetesClaims {
    /// ServiceAccount namespace.
    pub namespace: String,
    /// Bound ServiceAccount name + UID.
    pub serviceaccount: ObjectRef,
    /// Optional bound Pod name + UID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<ObjectRef>,
    /// Optional bound Secret name + UID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    // PERF-ALLOW(secret-derive-debug): ObjectRef holds only name and UID, not secret data.
    pub secret: Option<ObjectRef>,
    /// Optional bound Node name and optional UID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<NodeRef>,
    /// Optional Kubernetes `warnafter` timestamp (Unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warnafter: Option<i64>,
}

/// Standard RFC 7519 + Kubernetes bound ServiceAccount JWT payload claims.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceAccountClaims {
    /// Token issuer (`iss`).
    pub iss: String,
    /// Token subject (`system:serviceaccount:<namespace>:<name>`).
    pub sub: String,
    /// Token audience list (`aud`). Empty or omitted audiences fall back to
    /// the authenticator's implicit API audiences during verification
    /// (upstream `pkg/serviceaccount/jwt.go:388-394`).
    #[serde(default, deserialize_with = "deserialize_audiences")]
    pub aud: Vec<String>,
    /// Expiration timestamp (Unix seconds).
    pub exp: i64,
    /// Not-before timestamp (Unix seconds).
    pub nbf: i64,
    /// Issued-at timestamp (Unix seconds).
    pub iat: i64,
    /// Unique JWT ID (`jti`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub jti: String,
    /// Kubernetes-specific bound identity claims (`kubernetes.io`).
    #[serde(rename = "kubernetes.io")]
    pub kubernetes: KubernetesClaims,
}

fn deserialize_audiences<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    match OneOrMany::deserialize(deserializer)? {
        OneOrMany::One(s) => Ok(vec![s]),
        OneOrMany::Many(v) => Ok(v),
    }
}

/// Resource kind of an object bound to a ServiceAccount JWT.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u8)]
pub enum BoundObjectKind {
    /// `v1/ServiceAccount`
    ServiceAccount,
    /// `v1/Pod`
    Pod,
    /// `v1/Secret`
    Secret,
    /// `v1/Node`
    Node,
}

const _: () = assert!(core::mem::size_of::<BoundObjectKind>() == 1);

impl fmt::Display for BoundObjectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::ServiceAccount => "ServiceAccount",
            Self::Pod => "Pod",
            Self::Secret => "Secret",
            Self::Node => "Node",
        };
        f.write_str(s)
    }
}

/// Live metadata record returned by [`BoundObjectLookup::get`].
///
/// `Debug` is hand-written: it shows `secret_token` only as its length, so
/// a record (or a store holding one) in a log line, error or test failure
/// never leaks a live bearer token.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct BoundObjectRecord {
    /// Kubernetes object UID.
    pub uid: String,
    /// Optional `metadata.deletionTimestamp` (Unix seconds) if the object is terminating.
    pub deletion_timestamp: Option<i64>,
    /// For `Pod` objects: `spec.serviceAccountName` bound to this Pod.
    pub service_account_name: Option<String>,
    /// For `Pod` objects: scheduled `spec.nodeName`.
    pub node_name: Option<String>,
    /// For `Pod` objects: scheduled Node UID (if resolved).
    pub node_uid: Option<String>,
    /// For `Secret` objects: `type`.
    pub secret_type: Option<String>,
    /// For `Secret` objects: `data["token"]` (compared against a presented
    /// legacy token; never logged).
    pub secret_token: Option<Vec<u8>>,
    /// For `Secret` objects: the
    /// [`LEGACY_TOKEN_INVALID_SINCE_LABEL`](crate::legacy::LEGACY_TOKEN_INVALID_SINCE_LABEL)
    /// label is set.
    pub legacy_token_invalidated: bool,
}

/// `Debug` stand-in for secret bytes: only their length.
struct RedactedLen(usize);

impl fmt::Debug for RedactedLen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted {} bytes>", self.0)
    }
}

impl fmt::Debug for BoundObjectRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundObjectRecord")
            .field("uid", &self.uid)
            .field("deletion_timestamp", &self.deletion_timestamp)
            .field("service_account_name", &self.service_account_name)
            .field("node_name", &self.node_name)
            .field("node_uid", &self.node_uid)
            .field("secret_type", &self.secret_type)
            .field(
                "secret_token",
                &self.secret_token.as_ref().map(|t| RedactedLen(t.len())),
            )
            .field("legacy_token_invalidated", &self.legacy_token_invalidated)
            .finish()
    }
}

impl BoundObjectRecord {
    /// Creates a live [`BoundObjectRecord`] with the given `uid`.
    #[must_use]
    pub fn new(uid: impl Into<String>) -> Self {
        Self {
            uid: uid.into(),
            deletion_timestamp: None,
            service_account_name: None,
            node_name: None,
            node_uid: None,
            secret_type: None,
            secret_token: None,
            legacy_token_invalidated: false,
        }
    }

    /// Sets `deletion_timestamp` (Unix seconds) on this record.
    #[must_use]
    pub const fn with_deletion_timestamp(mut self, deletion_timestamp: i64) -> Self {
        self.deletion_timestamp = Some(deletion_timestamp);
        self
    }

    /// Sets the `spec.serviceAccountName` for a `Pod` record.
    #[must_use]
    pub fn with_service_account_name(mut self, sa_name: impl Into<String>) -> Self {
        self.service_account_name = Some(sa_name.into());
        self
    }

    /// Sets the scheduled `node_name` and optional `node_uid` for a `Pod` record.
    #[must_use]
    pub fn with_node(mut self, node_name: impl Into<String>, node_uid: Option<String>) -> Self {
        self.node_name = Some(node_name.into());
        self.node_uid = node_uid;
        self
    }

    /// Returns `true` when this object has a `deletion_timestamp` and `now_unix` is at or
    /// past `deletion_timestamp + grace_secs` (upstream Kubernetes default: 60 s).
    #[inline]
    #[must_use]
    pub const fn is_past_deletion_grace(&self, now_unix: i64, grace_secs: i64) -> bool {
        match self.deletion_timestamp {
            Some(del_ts) => now_unix >= del_ts.saturating_add(grace_secs),
            None => false,
        }
    }
}

/// Pluggable watch-cache lookup verifying that every object bound to a JWT still exists
/// and resolving live object records before signing `TokenRequest`s.
///
/// Returning `None` / `false` immediately revokes the token (e.g. on Pod or ServiceAccount
/// deletion or past the termination grace window).
pub trait BoundObjectLookup: Send + Sync {
    /// Looks up the single live [`BoundObjectRecord`] for `(kind, namespace, name)`.
    ///
    /// For cluster-scoped [`BoundObjectKind::Node`], `namespace` is `""`.
    fn get(&self, kind: BoundObjectKind, namespace: &str, name: &str) -> Option<BoundObjectRecord>;

    /// Returns `true` when the object `(kind, namespace, name)` currently exists with `uid`.
    ///
    /// For cluster-scoped [`BoundObjectKind::Node`], `namespace` is `""`.
    fn exists(&self, kind: BoundObjectKind, namespace: &str, name: &str, uid: &str) -> bool {
        self.get(kind, namespace, name)
            .is_some_and(|rec| rec.uid == uid)
    }

    /// Verifies that `(kind, namespace, name)` currently exists with `uid` and has not
    /// exceeded `deletion_grace_secs` past its `deletion_timestamp`.
    fn verify_bound_object(
        &self,
        kind: BoundObjectKind,
        namespace: &str,
        name: &str,
        uid: &str,
        now_unix: i64,
        deletion_grace_secs: i64,
    ) -> bool {
        self.get(kind, namespace, name).is_some_and(|rec| {
            rec.uid == uid && !rec.is_past_deletion_grace(now_unix, deletion_grace_secs)
        })
    }

    /// Verifies that the bound `Pod` `(namespace, name)` currently exists with `uid`,
    /// belongs to `service_account_name`, and has not exceeded `deletion_grace_secs`
    /// past its `deletion_timestamp`, checked against the same live Pod record.
    fn verify_bound_pod(
        &self,
        namespace: &str,
        name: &str,
        uid: &str,
        service_account_name: &str,
        now_unix: i64,
        deletion_grace_secs: i64,
    ) -> bool {
        self.get(BoundObjectKind::Pod, namespace, name)
            .is_some_and(|rec| {
                rec.uid == uid
                    && rec.service_account_name.as_deref() == Some(service_account_name)
                    && !rec.is_past_deletion_grace(now_unix, deletion_grace_secs)
            })
    }
}

/// Stateless [`BoundObjectLookup`] that treats every bound object as present during
/// signature verification (cannot be used to resolve live records for `handle_token_request`).
#[derive(Copy, Clone, Debug, Default)]
pub struct AllowAllBoundObjects;

const _: () = assert!(core::mem::size_of::<AllowAllBoundObjects>() == 0);

impl BoundObjectLookup for AllowAllBoundObjects {
    fn get(
        &self,
        _kind: BoundObjectKind,
        _namespace: &str,
        _name: &str,
    ) -> Option<BoundObjectRecord> {
        None
    }

    fn exists(&self, _kind: BoundObjectKind, _namespace: &str, _name: &str, _uid: &str) -> bool {
        true
    }

    fn verify_bound_object(
        &self,
        _kind: BoundObjectKind,
        _namespace: &str,
        _name: &str,
        _uid: &str,
        _now_unix: i64,
        _deletion_grace_secs: i64,
    ) -> bool {
        true
    }

    fn verify_bound_pod(
        &self,
        _namespace: &str,
        _name: &str,
        _uid: &str,
        _service_account_name: &str,
        _now_unix: i64,
        _deletion_grace_secs: i64,
    ) -> bool {
        true
    }
}

type BoundKey = (BoundObjectKind, String, String);

/// Thread-safe in-memory [`BoundObjectLookup`] store for tests and lightweight deployments.
///
/// Keyed by `(BoundObjectKind, namespace, name)` -> single [`BoundObjectRecord`] so replacing
/// an object atomically overwrites any previous UID (two UIDs can never coexist for one name).
#[derive(Debug, Default)]
pub struct InMemoryBoundObjectStore {
    entries: RwLock<BTreeMap<BoundKey, BoundObjectRecord>>,
}

impl InMemoryBoundObjectStore {
    /// Creates an empty [`InMemoryBoundObjectStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or replaces an active bound object `(kind, namespace, name)` with `uid`.
    pub fn insert(&self, kind: BoundObjectKind, namespace: &str, name: &str, uid: &str) {
        self.insert_record(kind, namespace, name, BoundObjectRecord::new(uid));
    }

    /// Registers or replaces an active bound object `(kind, namespace, name)` with a full
    /// [`BoundObjectRecord`] (overwriting any previous UID for the same name).
    pub fn insert_record(
        &self,
        kind: BoundObjectKind,
        namespace: &str,
        name: &str,
        record: BoundObjectRecord,
    ) {
        let key = (kind, namespace.to_owned(), name.to_owned());
        let mut guard = match self.entries.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(key, record);
    }

    /// Convenience helper registering a live `Pod` with its `serviceAccountName` and optional
    /// scheduled `(node_name, node_uid)`.
    pub fn insert_pod(
        &self,
        namespace: &str,
        name: &str,
        uid: &str,
        service_account_name: &str,
        node: Option<(&str, Option<&str>)>,
    ) {
        let mut rec = BoundObjectRecord::new(uid).with_service_account_name(service_account_name);
        if let Some((node_name, node_uid)) = node {
            rec = rec.with_node(node_name, node_uid.map(str::to_owned));
        }
        self.insert_record(BoundObjectKind::Pod, namespace, name, rec);
    }

    /// Updates `deletion_timestamp` on an existing `(kind, namespace, name)` entry.
    ///
    /// Returns `true` if the object existed and was updated.
    pub fn set_deletion_timestamp(
        &self,
        kind: BoundObjectKind,
        namespace: &str,
        name: &str,
        deletion_timestamp: Option<i64>,
    ) -> bool {
        let key = (kind, namespace.to_owned(), name.to_owned());
        let mut guard = match self.entries.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(rec) = guard.get_mut(&key) {
            rec.deletion_timestamp = deletion_timestamp;
            true
        } else {
            false
        }
    }

    /// Removes (revokes) a bound object `(kind, namespace, name)` if its current UID matches `uid`.
    pub fn remove(&self, kind: BoundObjectKind, namespace: &str, name: &str, uid: &str) -> bool {
        let key = (kind, namespace.to_owned(), name.to_owned());
        let mut guard = match self.entries.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.get(&key).is_some_and(|rec| rec.uid == uid) {
            guard.remove(&key).is_some()
        } else {
            false
        }
    }

    /// Removes (revokes) `(kind, namespace, name)` regardless of UID.
    pub fn remove_by_name(&self, kind: BoundObjectKind, namespace: &str, name: &str) -> bool {
        let key = (kind, namespace.to_owned(), name.to_owned());
        let mut guard = match self.entries.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.remove(&key).is_some()
    }
}

impl BoundObjectLookup for InMemoryBoundObjectStore {
    fn get(&self, kind: BoundObjectKind, namespace: &str, name: &str) -> Option<BoundObjectRecord> {
        let key = (kind, namespace.to_owned(), name.to_owned());
        let guard = match self.entries.read() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.get(&key).cloned()
    }
}

// ============================================================================
// Issuance & Verification Parameters
// ============================================================================

/// Parameters for minting a bound ServiceAccount JWT.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IssueTokenParams {
    /// ServiceAccount namespace.
    pub namespace: String,
    /// ServiceAccount name.
    pub service_account_name: String,
    /// ServiceAccount UID.
    pub service_account_uid: String,
    /// Token audiences (empty => authenticator's default API audiences).
    pub audiences: Vec<String>,
    /// Requested lifetime in seconds (`600..=31_536_000`, default `3600`).
    pub expiration_seconds: i64,
    /// Optional bound Pod reference.
    pub pod: Option<ObjectRef>,
    /// Optional bound Secret reference.
    // PERF-ALLOW(secret-derive-debug): ObjectRef holds only name and UID, not secret data.
    pub secret: Option<ObjectRef>,
    /// Optional bound Node reference (or Pod-scheduled Node metadata).
    pub node: Option<NodeRef>,
}

impl IssueTokenParams {
    /// Creates default token issuance parameters (1-hour expiration, default API audiences).
    #[must_use]
    pub fn new(
        namespace: impl Into<String>,
        service_account_name: impl Into<String>,
        service_account_uid: impl Into<String>,
    ) -> Self {
        Self {
            namespace: namespace.into(),
            service_account_name: service_account_name.into(),
            service_account_uid: service_account_uid.into(),
            audiences: Vec::new(),
            expiration_seconds: DEFAULT_TOKEN_EXPIRATION_SECS,
            pod: None,
            secret: None,
            node: None,
        }
    }

    /// Sets explicit token audiences.
    #[must_use]
    pub fn with_audiences(mut self, audiences: Vec<String>) -> Self {
        self.audiences = audiences;
        self
    }

    /// Sets the requested expiration lifetime in seconds (`600..=31_536_000`).
    #[must_use]
    pub const fn with_expiration_seconds(mut self, secs: i64) -> Self {
        self.expiration_seconds = secs;
        self
    }

    /// Binds this token to a Pod.
    #[must_use]
    pub fn with_pod(mut self, pod: ObjectRef) -> Self {
        self.pod = Some(pod);
        self
    }

    /// Binds this token to a Secret.
    #[must_use]
    pub fn with_secret(mut self, secret: ObjectRef) -> Self {
        self.secret = Some(secret);
        self
    }

    /// Binds this token to a Node (or attaches Pod-scheduled Node metadata).
    #[must_use]
    pub fn with_node(mut self, node: impl Into<NodeRef>) -> Self {
        self.node = Some(node.into());
        self
    }
}

/// Newly minted compact JWS token and its parsed claims metadata.
#[derive(Clone, Eq, PartialEq)]
pub struct IssuedToken {
    /// Compact JWS string (`header.payload.signature`).
    pub token: String,
    /// Signing key ID (`kid`) placed in the JWS header.
    pub kid: String,
    /// Expiration timestamp (Unix seconds).
    pub exp_unix: i64,
    /// Claims embedded in the JWT payload.
    pub claims: ServiceAccountClaims,
}

impl fmt::Debug for IssuedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedToken")
            .field("token", &"[REDACTED]")
            .field("kid", &self.kid)
            .field("exp_unix", &self.exp_unix)
            .field("claims", &self.claims)
            .finish()
    }
}

/// Result of successfully verifying a bound ServiceAccount JWT.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedToken {
    /// Authenticated Kubernetes [`Identity`].
    pub identity: Identity,
    /// Verified JWT claims.
    pub claims: ServiceAccountClaims,
    /// Intersection of token `aud` and required audiences.
    pub matched_audiences: Vec<String>,
    /// Key ID (`kid`) that verified the signature.
    pub kid: String,
}

/// A bound ServiceAccount JWT whose signature, issuer, validity window,
/// audience and ServiceAccount identity claims are verified, but whose bound
/// objects have NOT yet been checked
/// ([`ServiceAccountTokenAuthenticator::verify_signed_claims`]). Only
/// obtainable from a successful signature verification, so its claims are
/// safe to drive bound-object reads; finish with
/// [`ServiceAccountTokenAuthenticator::verify_bound_objects`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureVerifiedToken {
    pub(crate) identity: Identity,
    pub(crate) claims: Box<ServiceAccountClaims>,
    pub(crate) matched_audiences: Vec<String>,
    pub(crate) kid: String,
    pub(crate) now: i64,
    pub(crate) not_before_unix: i64,
    /// SHA-256 of the presented token when it is a legacy Secret-based
    /// token ([`crate::legacy`]); `None` for a bound token.
    pub(crate) legacy_token_sha256: Option<[u8; 32]>,
}

impl SignatureVerifiedToken {
    /// The signature-verified `kubernetes.io` claims naming the bound objects.
    #[must_use]
    pub fn kubernetes_claims(&self) -> &KubernetesClaims {
        &self.claims.kubernetes
    }

    /// The token's JWT `exp` claim (Unix epoch seconds).
    #[inline]
    #[must_use]
    pub fn expires_at_unix(&self) -> i64 {
        self.claims.exp
    }

    /// Effective lower validity boundary (`max(nbf, iat) - clock_skew_secs`)
    /// in Unix epoch seconds; cache hits reject any reading `< not_before_unix`.
    #[inline]
    #[must_use]
    pub const fn not_before_unix(&self) -> i64 {
        self.not_before_unix
    }

    /// `true` for a legacy Secret-based token ([`crate::legacy`]).
    #[must_use]
    pub fn is_legacy(&self) -> bool {
        self.legacy_token_sha256.is_some()
    }
}

/// Default TTL for [`TokenSuccessCache`] entries (10 s, matching upstream
/// Kubernetes `TokenSuccessCacheTTL`).
pub const DEFAULT_TOKEN_SUCCESS_CACHE_TTL: Duration = Duration::from_secs(10);

const TOKEN_CACHE_SHARDS: usize = 16;
const TOKEN_CACHE_SHARD_CAP: usize = 256;

/// MVCC revision witness for one bound Kubernetes object (ServiceAccount,
/// Secret, Pod, or Node) recorded when a ServiceAccount JWT was verified.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CachedBoundObjectRev {
    /// Kind of the bound object.
    pub kind: BoundObjectKind,
    /// Namespace (`""` for cluster-scoped `Node`).
    pub namespace: String,
    /// Object name.
    pub name: String,
    /// MVCC `mod_rev` observed when the object verified live without deletion.
    pub mod_rev: u64,
}

/// Cached verified ServiceAccount JWT identity plus its invalidation witnesses.
#[derive(Clone, Debug)]
pub struct CachedTokenEntry {
    /// Authenticated identity (shared via `Arc` to avoid per-request clones).
    pub identity: Arc<Identity>,
    /// Effective lower validity boundary (`max(nbf, iat) - clock_skew_secs`)
    /// in Unix seconds.
    pub not_before_unix: i64,
    /// Token `exp` claim in Unix seconds.
    pub expires_at_unix: i64,
    /// `SigningKeyRing::retirement_generation()` observed at verification time.
    pub key_retire_gen: u64,
    /// MVCC `mod_rev` witnesses of every bound object checked during verification.
    pub bound_revs: Arc<[CachedBoundObjectRev]>,
}

struct StoredTokenEntry {
    entry: CachedTokenEntry,
    cached_at: Instant,
}

#[derive(Default)]
struct TokenCacheShard {
    entries: HashMap<[u8; 32], StoredTokenEntry>,
}

/// Sharded, bounded, short-TTL success cache for verified ServiceAccount JWTs,
/// keyed by `SHA-256(token)` (never retaining raw bearer token bytes).
///
/// Entries are invalidated immediately when:
/// - the entry exceeds its bounded TTL (`DEFAULT_TOKEN_SUCCESS_CACHE_TTL`, 10 s),
/// - `now_unix >= entry.expires_at_unix` (JWT expiry),
/// - the signing key ring's `retirement_generation()` advances (key retirement), or
/// - the caller detects that any [`CachedBoundObjectRev`] disappeared or changed
///   `mod_rev` in MVCC storage (instant SA/Pod/Secret/Node deletion/revocation).
pub struct TokenSuccessCache {
    ttl: Duration,
    shards: [Mutex<TokenCacheShard>; TOKEN_CACHE_SHARDS],
}

impl fmt::Debug for TokenSuccessCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenSuccessCache")
            .field("ttl", &self.ttl)
            .field("shards", &TOKEN_CACHE_SHARDS)
            .finish()
    }
}

impl Default for TokenSuccessCache {
    fn default() -> Self {
        Self::new(DEFAULT_TOKEN_SUCCESS_CACHE_TTL)
    }
}

impl TokenSuccessCache {
    /// Creates an empty [`TokenSuccessCache`] with the given entry TTL.
    #[must_use]
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            shards: core::array::from_fn(|_| Mutex::new(TokenCacheShard::default())),
        }
    }

    /// Computes the cache key `SHA-256(token)` so raw bearer tokens are never
    /// retained in memory.
    #[must_use]
    pub fn hash_token(token: &str) -> [u8; 32] {
        let d = digest(&SHA256, token.as_bytes());
        let mut key = [0_u8; 32];
        key.copy_from_slice(d.as_ref());
        key
    }

    #[inline]
    fn shard(&self, key: &[u8; 32]) -> &Mutex<TokenCacheShard> {
        let idx = usize::from(key.first().copied().unwrap_or(0)) & (TOKEN_CACHE_SHARDS - 1);
        let [first, ..] = &self.shards;
        self.shards.get(idx).unwrap_or(first)
    }

    /// Looks up a cached entry, evicting it immediately if expired, past TTL,
    /// or invalidated by a key retirement.
    #[must_use]
    pub fn get(
        &self,
        token_hash: &[u8; 32],
        now_unix: i64,
        key_retire_gen: u64,
    ) -> Option<CachedTokenEntry> {
        if self.ttl.is_zero() {
            return None;
        }
        let mut guard = self
            .shard(token_hash)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let stored = guard.entries.get(token_hash)?;
        if stored.cached_at.elapsed() >= self.ttl
            || now_unix < stored.entry.not_before_unix
            || now_unix >= stored.entry.expires_at_unix
            || stored.entry.key_retire_gen != key_retire_gen
        {
            guard.entries.remove(token_hash);
            return None;
        }
        Some(stored.entry.clone())
    }

    /// Inserts or refreshes a verified token entry in its shard, evicting
    /// expired entries or the oldest entry if the shard is at capacity.
    pub fn insert(&self, token_hash: [u8; 32], entry: CachedTokenEntry) {
        if self.ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        let mut guard = self
            .shard(&token_hash)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.entries.len() >= TOKEN_CACHE_SHARD_CAP && !guard.entries.contains_key(&token_hash)
        {
            let ttl = self.ttl;
            guard
                .entries
                .retain(|_, v| now.saturating_duration_since(v.cached_at) < ttl);
            if guard.entries.len() >= TOKEN_CACHE_SHARD_CAP {
                if let Some(oldest_key) = guard
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.cached_at)
                    .map(|(k, _)| *k)
                {
                    guard.entries.remove(&oldest_key);
                }
            }
        }
        guard.entries.insert(
            token_hash,
            StoredTokenEntry {
                entry,
                cached_at: now,
            },
        );
    }

    /// Explicitly removes a single token hash (e.g. when a bound-object MVCC
    /// revision check fails).
    pub fn invalidate(&self, token_hash: &[u8; 32]) {
        let mut guard = self
            .shard(token_hash)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.entries.remove(token_hash);
    }

    /// Clears every shard.
    pub fn clear(&self) {
        for shard in &self.shards {
            let mut guard = shard
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.entries.clear();
        }
    }
}

#[derive(Serialize, Deserialize)]
struct JwsHeader {
    alg: String,
    #[serde(default)]
    kid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    typ: Option<String>,
    #[serde(
        default,
        rename = "crit",
        skip_serializing,
        deserialize_with = "deserialize_crit_present"
    )]
    crit_present: bool,
}

fn deserialize_crit_present<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    let _ = serde::de::IgnoredAny::deserialize(deserializer)?;
    Ok(true)
}

/// Bound ServiceAccount JWT issuer, verifier, `TokenRequest`/`TokenReview` handler,
/// and OIDC discovery/JWKS provider.
#[derive(Debug)]
pub struct ServiceAccountTokenAuthenticator {
    issuer: String,
    /// Further `--service-account-issuer` values accepted on verification
    /// (upstream: every issuer flag value is accepted, the first signs).
    extra_issuers: Vec<String>,
    jwks_uri: Option<String>,
    /// Upstream `c.Generic.ExternalAddress` (`host:port`), the default
    /// `jwks_uri` authority when no explicit one is configured; set once
    /// after the HTTPS listener knows its port.
    external_address: OnceLock<String>,
    default_audiences: Vec<String>,
    key_ring: Arc<SigningKeyRing>,
    clock_skew_secs: u64,
    deletion_grace_period_secs: i64,
}

impl ServiceAccountTokenAuthenticator {
    /// Creates a new [`ServiceAccountTokenAuthenticator`] for `issuer` backed by `key_ring`.
    ///
    /// Validates `issuer` per upstream `BuiltInAuthenticationOptions.Validate`
    /// (`pkg/kubeapiserver/options/authentication.go:257-276`): non-empty, and
    /// if it contains `':'` it must be a valid URL. Non-URL issuers (such as
    /// `"legacy-cluster"`) are accepted for token issuance and verification;
    /// [`Self::oidc_discovery`] then returns `None` so OIDC discovery routes
    /// are not installed. Default API audiences default to `[issuer]`.
    pub fn new(issuer: impl Into<String>, key_ring: Arc<SigningKeyRing>) -> AuthResult<Self> {
        let issuer = issuer.into();
        crate::oidc::validate_service_account_issuer(&issuer)?;
        let default_audiences = vec![issuer.clone()];
        Ok(Self {
            issuer,
            extra_issuers: Vec::new(),
            jwks_uri: None,
            external_address: OnceLock::new(),
            default_audiences,
            key_ring,
            clock_skew_secs: 0,
            deletion_grace_period_secs: DEFAULT_DELETION_GRACE_PERIOD_SECS,
        })
    }

    /// Sets an explicit HTTPS `jwks_uri` advertised in OIDC discovery. An empty
    /// string clears the override so `jwks_uri` is derived from the external
    /// address (upstream `pkg/kubeapiserver/options/authentication.go:288`,
    /// `pkg/serviceaccount/openidmetadata.go:143`).
    pub fn with_jwks_uri(mut self, jwks_uri: impl Into<String>) -> AuthResult<Self> {
        let uri = jwks_uri.into();
        if uri.is_empty() {
            self.jwks_uri = None;
            return Ok(self);
        }
        crate::oidc::validate_jwks_uri(&uri)?;
        self.jwks_uri = Some(uri);
        Ok(self)
    }

    /// Returns the signing key ring's retirement generation counter.
    #[inline]
    #[must_use]
    pub fn key_retirement_generation(&self) -> u64 {
        self.key_ring.retirement_generation()
    }

    /// Returns `true` if an explicit `--service-account-jwks-uri` is configured.
    #[inline]
    #[must_use]
    pub const fn has_explicit_jwks_uri(&self) -> bool {
        self.jwks_uri.is_some()
    }

    /// Also accepts tokens whose `iss` is one of `issuers` (the second and
    /// later upstream `--service-account-issuer` values,
    /// `pkg/kubeapiserver/options/authentication.go:257-276, :440`: "the first
    /// is used to generate tokens and all are used to determine which issuers
    /// are accepted"). New tokens keep being minted for [`Self::issuer`].
    pub fn with_additional_issuers(mut self, issuers: Vec<String>) -> AuthResult<Self> {
        let mut seen = Vec::with_capacity(issuers.len().saturating_add(1));
        seen.push(self.issuer.as_str());
        for iss in &issuers {
            crate::oidc::validate_service_account_issuer(iss)?;
            if seen.contains(&iss.as_str()) {
                return Err(AuthError::invalid_argument(format!(
                    "service-account-issuer {iss:?} is already specified"
                )));
            }
            seen.push(iss.as_str());
        }
        self.extra_issuers = issuers;
        Ok(self)
    }

    /// Records the apiserver's external address (`host:port`, IPv6 hosts
    /// bracketed): without an explicit [`Self::with_jwks_uri`], the
    /// discovery document advertises `https://<address>/openid/v1/jwks`
    /// (upstream `NewOpenIDMetadataProvider`,
    /// `pkg/serviceaccount/openidmetadata.go:143-174`). Settable once.
    ///
    /// # Errors
    /// The address does not form a valid `https` URL authority, or another
    /// address was already recorded.
    pub fn set_external_address(&self, host_port: &str) -> AuthResult<()> {
        crate::oidc::validate_jwks_uri(&format!(
            "https://{host_port}{}",
            crate::oidc::OIDC_JWKS_PATH
        ))?;
        if host_port.contains(['/', '?', '#']) {
            return Err(AuthError::invalid_argument(format!(
                "external address {host_port:?} must be a bare host:port"
            )));
        }
        if self.external_address.get().is_some_and(|a| a == host_port) {
            return Ok(());
        }
        self.external_address
            .set(host_port.to_owned())
            .map_err(|_already| {
                AuthError::invalid_argument("external address is already set to a different value")
            })
    }

    /// Overrides the default API audiences used when a request or review omits audiences.
    pub fn with_default_audiences(mut self, audiences: Vec<String>) -> AuthResult<Self> {
        if audiences.is_empty() || audiences.iter().any(String::is_empty) {
            return Err(AuthError::invalid_argument(
                "default_audiences must be non-empty with non-empty entries",
            ));
        }
        self.default_audiences = audiences;
        Ok(self)
    }

    /// Configures allowed clock skew in seconds for `nbf` / `exp` / `iat` checks (default `0`).
    #[must_use]
    pub const fn with_clock_skew_secs(mut self, skew_secs: u64) -> Self {
        self.clock_skew_secs = skew_secs;
        self
    }

    /// Configures the termination grace period in seconds after a bound object's
    /// `deletion_timestamp` (default `60` s, matching upstream Kubernetes).
    #[must_use]
    pub fn with_deletion_grace_period_secs(mut self, secs: u64) -> Self {
        self.deletion_grace_period_secs = i64::try_from(secs).unwrap_or(i64::MAX);
        self
    }

    /// Configured issuer URI (`iss`).
    #[inline]
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Configured default API audiences.
    #[inline]
    #[must_use]
    pub fn default_audiences(&self) -> &[String] {
        &self.default_audiences
    }

    /// Underlying multi-key [`SigningKeyRing`].
    #[inline]
    #[must_use]
    pub fn key_ring(&self) -> &Arc<SigningKeyRing> {
        &self.key_ring
    }

    /// Builds the OIDC discovery document served at
    /// `/.well-known/openid-configuration` (upstream `NewOpenIDMetadataProvider`
    /// and `openIDConfigJSON`, `pkg/serviceaccount/openidmetadata.go:113-235`):
    /// `jwks_uri` is the explicit `--service-account-jwks-uri`, else
    /// `https://<external address>/openid/v1/jwks`, and the signing
    /// algorithms are the sorted set of the published keys' `alg`s.
    ///
    /// `None` when the primary issuer is not a valid `https://` OIDC issuer
    /// URL (no query or fragment), when neither a JWKS URI nor an external
    /// address is known, or when no key is published: upstream then logs the
    /// error and skips installing the endpoints
    /// (`pkg/controlplane/apiserver/server.go:103-129`).
    #[must_use]
    pub fn oidc_discovery(&self) -> Option<OidcDiscoveryDocument> {
        if crate::oidc::validate_oidc_issuer_url(&self.issuer).is_err() {
            return None;
        }
        let jwks_uri = match (&self.jwks_uri, self.external_address.get()) {
            (Some(uri), _) => uri.clone(),
            (None, Some(addr)) => format!("https://{addr}{}", crate::oidc::OIDC_JWKS_PATH),
            (None, None) => return None,
        };
        let jwks = self.jwks();
        let mut algs: Vec<String> = jwks.keys.iter().map(|k| k.alg.clone()).collect();
        algs.sort_unstable();
        algs.dedup();
        if algs.is_empty() {
            return None;
        }
        Some(OidcDiscoveryDocument {
            issuer: self.issuer.clone(),
            jwks_uri,
            response_types_supported: vec!["id_token".to_owned()],
            subject_types_supported: vec!["public".to_owned()],
            id_token_signing_alg_values_supported: algs,
        })
    }

    /// Builds the JWKS document served at `/openid/v1/jwks`.
    #[must_use]
    pub fn jwks(&self) -> JwksDocument {
        self.key_ring.jwks_document()
    }

    /// Mints a signed ES256 bound ServiceAccount JWT using the currently active key.
    pub fn issue_token(
        &self,
        params: &IssueTokenParams,
        clock: &dyn Clock,
    ) -> AuthResult<IssuedToken> {
        // Validate namespace & SA name using canonical rk-client-api rules.
        let ident = Identity::service_account(&params.namespace, &params.service_account_name)
            .map_err(|e| AuthError::invalid_argument(e.to_string()))?;
        if params.service_account_uid.is_empty()
            || params.service_account_uid.chars().any(char::is_control)
        {
            return Err(AuthError::invalid_argument(
                "service_account_uid must be non-empty",
            ));
        }
        validate_optional_ref("pod", params.pod.as_ref())?;
        validate_optional_ref("secret", params.secret.as_ref())?;
        validate_optional_node_ref(params.node.as_ref(), params.pod.is_none())?;
        if params.secret.is_some() && (params.pod.is_some() || params.node.is_some()) {
            return Err(AuthError::invalid_argument(
                "cannot combine a Secret binding with a Pod or Node binding",
            ));
        }

        if !(MIN_TOKEN_EXPIRATION_SECS..=MAX_TOKEN_EXPIRATION_SECS)
            .contains(&params.expiration_seconds)
        {
            return Err(AuthError::invalid_argument(format!(
                "expiration_seconds {} outside allowed range {}..={}",
                params.expiration_seconds, MIN_TOKEN_EXPIRATION_SECS, MAX_TOKEN_EXPIRATION_SECS
            )));
        }

        let audiences = if params.audiences.is_empty() {
            self.default_audiences.clone()
        } else {
            if params.audiences.iter().any(String::is_empty) {
                return Err(AuthError::invalid_argument(
                    "token audiences must not contain empty strings",
                ));
            }
            params.audiences.clone()
        };

        let now = clock.now_unix_secs();
        let exp = now
            .checked_add(params.expiration_seconds)
            .ok_or_else(|| AuthError::invalid_argument("token expiration overflow"))?;
        let jti = generate_uuid_v4()?;

        let claims = ServiceAccountClaims {
            iss: self.issuer.clone(),
            sub: ident.username,
            aud: audiences,
            exp,
            nbf: now,
            iat: now,
            jti,
            kubernetes: KubernetesClaims {
                namespace: params.namespace.clone(),
                serviceaccount: ObjectRef::new(
                    params.service_account_name.clone(),
                    params.service_account_uid.clone(),
                ),
                pod: params.pod.clone(),
                secret: params.secret.clone(),
                node: params.node.clone(),
                warnafter: None,
            },
        };

        let (token, kid) = self.sign_claims(&claims)?;
        Ok(IssuedToken {
            token,
            kid,
            exp_unix: exp,
            claims,
        })
    }

    /// Signs `claims` as a compact ES256 JWS with the active key; returns
    /// `(token, kid)`.
    pub(crate) fn sign_claims<T: Serialize>(&self, claims: &T) -> AuthResult<(String, String)> {
        let snap = self.key_ring.snapshot();
        let active_key = Arc::clone(&snap.active);
        let kid = active_key.kid().to_owned();

        let header = JwsHeader {
            alg: JwsAlgorithm::Es256.as_str().to_owned(),
            kid: kid.clone(),
            typ: Some("JWT".to_owned()),
            crit_present: false,
        };

        let header_json = serde_json::to_vec(&header)
            .map_err(|e| AuthError::crypto(format!("failed to encode JWT header: {e}")))?;
        let payload_json = serde_json::to_vec(claims)
            .map_err(|e| AuthError::crypto(format!("failed to encode JWT claims: {e}")))?;

        let header_b64 = B64URL.encode(&header_json);
        let payload_b64 = B64URL.encode(&payload_json);

        let mut signing_input = String::with_capacity(header_b64.len() + 1 + payload_b64.len());
        signing_input.push_str(&header_b64);
        signing_input.push('.');
        signing_input.push_str(&payload_b64);

        let sig_bytes = active_key.sign(signing_input.as_bytes())?;
        let sig_b64 = B64URL.encode(&sig_bytes);

        let mut token = String::with_capacity(signing_input.len() + 1 + sig_b64.len());
        token.push_str(&signing_input);
        token.push('.');
        token.push_str(&sig_b64);

        if token.len() > MAX_JWT_BYTES {
            return Err(AuthError::invalid_argument(format!(
                "issued JWT size {} exceeds maximum {} bytes",
                token.len(),
                MAX_JWT_BYTES
            )));
        }
        Ok((token, kid))
    }

    /// Strictly verifies a compact ES256 bound ServiceAccount JWT.
    ///
    /// Enforces:
    /// 1. Exact 3-segment compact JWS format, bounded length (`<= 16 KiB`).
    /// 2. Rejects `"alg": "none"`, unsupported algorithms, and algorithm confusion.
    /// 3. Resolves `kid` against [`SigningKeyRing`] and verifies signature BEFORE decoding claims.
    /// 4. Validates `iss`, `exp` (`now >= exp`), `nbf` (`now < nbf`), `aud`, and `sub` consistency.
    /// 5. Queries `lookup` for the bound `ServiceAccount` plus any bound `Pod`/`Secret`/`Node`.
    /// 6. Populates canonical [`Identity`] with groups and Kubernetes `extra` attributes.
    ///
    /// Equivalent to [`Self::verify_signed_claims`] (steps 1-4, no lookup)
    /// followed by [`Self::verify_bound_objects`] (steps 5-6).
    pub fn verify_token(
        &self,
        token: &str,
        required_audiences: &[&str],
        lookup: &dyn BoundObjectLookup,
        clock: &dyn Clock,
    ) -> AuthResult<VerifiedToken> {
        let verified = self.verify_signed_claims(token, required_audiences, clock)?;
        self.verify_bound_objects(verified, lookup)
    }

    /// Lookup-free first phase of [`Self::verify_token`] (steps 1-4): the
    /// signature is verified BEFORE the payload is decoded, then `iss`, the
    /// validity window, `aud`, the ServiceAccount namespace/name/UID shape
    /// and `sub` consistency are checked.
    ///
    /// Callers that resolve bound objects asynchronously (the apiserver reads
    /// them from storage) MUST only derive those reads from the returned
    /// [`SignatureVerifiedToken::kubernetes_claims`], never from an
    /// unverified payload: a forged token then costs one signature check and
    /// zero storage reads.
    pub fn verify_signed_claims(
        &self,
        token: &str,
        required_audiences: &[&str],
        clock: &dyn Clock,
    ) -> AuthResult<SignatureVerifiedToken> {
        if token.is_empty() || token.len() > MAX_JWT_BYTES || !token.is_ascii() {
            return Err(AuthError::invalid_token(
                "JWT is empty, non-ASCII, or exceeds maximum length",
            ));
        }

        let mut parts = token.split('.');
        let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(AuthError::invalid_token(
                "JWT must contain exactly three dot-separated segments",
            ));
        };
        if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
            return Err(AuthError::invalid_token("JWT contains an empty segment"));
        }

        let mut header_scratch = [0u8; JWS_STACK_DECODE_BYTES];
        let header_bytes = decode_b64url_segment(header_b64, &mut header_scratch)
            .ok_or_else(|| AuthError::invalid_token("invalid base64url in JWT header"))?;
        let header: JwsHeader = serde_json::from_slice(&header_bytes)
            .map_err(|_err| AuthError::invalid_token("malformed JWT header JSON"))?;

        let alg = JwsAlgorithm::parse(&header.alg)?;
        if header.crit_present {
            return Err(AuthError::invalid_token(
                "JWT header contains unsupported crit extensions (RFC 7515 §4.1.11)",
            ));
        }
        if let Some(typ) = &header.typ {
            if !typ.eq_ignore_ascii_case("JWT") {
                return Err(AuthError::invalid_token(format!(
                    "unexpected JWT typ header {typ:?}"
                )));
            }
        }
        // Verify signature strictly over raw `<header_b64>.<payload_b64>` BEFORE trusting payload.
        let mut sig_scratch = [0u8; JWS_STACK_DECODE_BYTES];
        let sig_bytes = decode_b64url_segment(sig_b64, &mut sig_scratch)
            .ok_or_else(|| AuthError::invalid_token("invalid base64url in JWT signature"))?;
        let signing_input_len = header_b64.len() + 1 + payload_b64.len();
        let signing_input = token
            .as_bytes()
            .get(..signing_input_len)
            .ok_or_else(|| AuthError::invalid_token("truncated JWT signing input"))?;

        let verified_kid =
            self.verify_signature_for_header(header.kid, alg, signing_input, &sig_bytes)?;

        // Decode and validate claims (denying unknown `kubernetes.io` fields such as webhook bindings).
        let payload_bytes = B64URL
            .decode(payload_b64.as_bytes())
            .map_err(|_err| AuthError::invalid_token("invalid base64url in JWT payload"))?;
        if crate::legacy::has_legacy_issuer(&payload_bytes) {
            return self.verify_legacy_claims(
                token,
                &payload_bytes,
                verified_kid,
                required_audiences,
                clock,
            );
        }
        let claims: ServiceAccountClaims = serde_json::from_slice(&payload_bytes).map_err(|e| {
            AuthError::invalid_token(format!("malformed or unsupported JWT claims JSON: {e}"))
        })?;

        if claims.iss != self.issuer && !self.extra_issuers.contains(&claims.iss) {
            return Err(AuthError::invalid_token("JWT issuer mismatch"));
        }
        if claims.exp <= claims.nbf || claims.exp <= claims.iat {
            return Err(AuthError::invalid_token(
                "JWT expiration must be strictly after nbf and iat",
            ));
        }

        let now = clock.now_unix_secs();
        let skew = i64::try_from(self.clock_skew_secs).unwrap_or(i64::MAX);
        if now >= claims.exp.saturating_add(skew) {
            return Err(AuthError::expired_token("JWT has expired"));
        }
        if now.saturating_add(skew) < claims.nbf {
            return Err(AuthError::not_yet_valid("JWT is not valid yet (now < nbf)"));
        }
        if claims.iat > now.saturating_add(skew) {
            return Err(AuthError::not_yet_valid(
                "JWT issued-at (iat) is in the future",
            ));
        }

        if claims.aud.iter().any(String::is_empty) {
            return Err(AuthError::invalid_audience(
                "JWT aud claim must not contain empty strings",
            ));
        }
        // Match upstream `jwtTokenAuthenticator.AuthenticateToken`
        // (`pkg/serviceaccount/jwt.go:388-394`): a token with an empty `aud`
        // claim receives the apiserver's implicit default audiences.
        let token_auds: &[String] = if claims.aud.is_empty() {
            &self.default_audiences
        } else {
            &claims.aud
        };
        let matched_audiences =
            match_audiences(token_auds, required_audiences, &self.default_audiences);
        if matched_audiences.is_empty() {
            return Err(AuthError::invalid_audience(
                "JWT audience does not match any required audience",
            ));
        }

        let identity = sa_identity_from_claims(&claims)?;

        let not_before_unix = claims.nbf.max(claims.iat).saturating_sub(skew);

        Ok(SignatureVerifiedToken {
            identity,
            claims: Box::new(claims),
            matched_audiences,
            kid: verified_kid,
            now,
            not_before_unix,
            legacy_token_sha256: None,
        })
    }

    /// Second phase of [`Self::verify_token`] (steps 5-6): checks every
    /// object `verified` is bound to against `lookup` (UID match, Pod
    /// ownership, deletion grace) at the first phase's clock reading, and
    /// completes the [`Identity`] `extra` attributes.
    pub fn verify_bound_objects(
        &self,
        verified: SignatureVerifiedToken,
        lookup: &dyn BoundObjectLookup,
    ) -> AuthResult<VerifiedToken> {
        let SignatureVerifiedToken {
            identity,
            claims,
            matched_audiences,
            kid,
            now,
            not_before_unix: _,
            legacy_token_sha256,
        } = verified;
        let identity = match legacy_token_sha256 {
            Some(sha) => crate::legacy::verify_legacy_bound(identity, &claims, &sha, lookup)?,
            None => verify_bound_sa_identity(
                identity,
                &claims,
                lookup,
                now,
                self.deletion_grace_period_secs,
            )?,
        };
        Ok(VerifiedToken {
            identity,
            claims: *claims,
            matched_audiences,
            kid,
        })
    }

    /// Resolves `kid` against the key ring and verifies `sig_bytes` over
    /// `signing_input`, matching upstream `staticPublicKeysGetter.GetPublicKeys`
    /// (`pkg/serviceaccount/jwt.go:315-320, :366-381`): a non-empty `kid`
    /// selects only the matching key (unknown `kid` fails closed); an empty
    /// or omitted `kid` tries every trusted verification key in the ring.
    ///
    /// Keys are BORROWED from one ring snapshot (an `Arc` clone), never cloned
    /// per request (`get_verifier` / `verification_keys` copy the `kid` String
    /// and the 130-byte key of every candidate).
    fn verify_signature_for_header(
        &self,
        kid: String,
        alg: JwsAlgorithm,
        signing_input: &[u8],
        sig_bytes: &[u8],
    ) -> AuthResult<String> {
        let snap = self.key_ring.snapshot();
        if !kid.is_empty() {
            let verifier = snap
                .verifiers
                .get(kid.as_str())
                .ok_or_else(|| AuthError::unknown_key_id(format!("unknown JWT kid {kid:?}")))?;
            if verifier.algorithm() != alg {
                return Err(AuthError::invalid_algorithm(
                    "JWT header alg does not match verification key algorithm",
                ));
            }
            verifier.verify_signature(signing_input, sig_bytes)?;
            return Ok(kid);
        }
        let keys = &snap.verifiers;
        if keys.is_empty() {
            return Err(AuthError::unknown_key_id(
                "invalid signature, no keys found",
            ));
        }
        let mut last_err = None;
        for verifier in keys.values() {
            if verifier.algorithm() != alg {
                last_err.get_or_insert_with(|| {
                    AuthError::invalid_algorithm(
                        "JWT header alg does not match verification key algorithm",
                    )
                });
                continue;
            }
            match verifier.verify_signature(signing_input, sig_bytes) {
                Ok(()) => return Ok(verifier.kid().to_owned()),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            AuthError::invalid_token("JWT signature did not match any trusted key")
        }))
    }

    /// Handles a Kubernetes `authentication.k8s.io/v1` [`TokenRequest`] for the given
    /// ServiceAccount, resolving and verifying the live ServiceAccount and any bound
    /// object in `lookup` BEFORE signing, and returning a populated `TokenRequest`.
    pub fn handle_token_request(
        &self,
        request: &TokenRequest,
        namespace: &str,
        service_account_name: &str,
        lookup: &dyn BoundObjectLookup,
        clock: &dyn Clock,
    ) -> AuthResult<TokenRequest> {
        let mut resp = request.clone();
        apply_defaults_token_request(&mut resp);

        if resp
            .spec
            .attestations
            .as_ref()
            .is_some_and(|m| !m.is_empty())
        {
            return Err(AuthError::invalid_argument(
                "TokenRequest attestations are not supported",
            ));
        }

        // Validate caller-supplied ServiceAccount metadata preconditions.
        if !resp.metadata.name.is_empty() && resp.metadata.name != service_account_name {
            return Err(AuthError::invalid_argument(format!(
                "TokenRequest metadata.name {:?} does not match ServiceAccount {:?}",
                resp.metadata.name, service_account_name
            )));
        }
        if !resp.metadata.namespace.is_empty() && resp.metadata.namespace != namespace {
            return Err(AuthError::invalid_argument(format!(
                "TokenRequest metadata.namespace {:?} does not match namespace {:?}",
                resp.metadata.namespace, namespace
            )));
        }

        let now = clock.now_unix_secs();
        let sa_record = lookup
            .get(BoundObjectKind::ServiceAccount, namespace, service_account_name)
            .filter(|rec| {
                !rec.uid.is_empty()
                    && !rec.is_past_deletion_grace(now, self.deletion_grace_period_secs)
            })
            .ok_or_else(|| {
                AuthError::revoked_bound_object(format!(
                    "target ServiceAccount {namespace}/{service_account_name} not found or terminated"
                ))
            })?;

        if !resp.metadata.uid.is_empty() && resp.metadata.uid != sa_record.uid {
            return Err(AuthError::invalid_argument(format!(
                "TokenRequest metadata.uid {:?} does not match live ServiceAccount UID {:?}",
                resp.metadata.uid, sa_record.uid
            )));
        }

        // Populate omitted metadata and default audiences on the returned TokenRequest.
        service_account_name.clone_into(&mut resp.metadata.name);
        namespace.clone_into(&mut resp.metadata.namespace);
        resp.metadata.uid.clone_from(&sa_record.uid);

        let audiences = match resp.spec.audiences.as_ref() {
            Some(auds) if !auds.is_empty() => auds.clone(),
            _ => {
                resp.spec.audiences = Some(self.default_audiences.clone());
                self.default_audiences.clone()
            }
        };

        let expiration_seconds = resp
            .spec
            .expiration_seconds
            .unwrap_or(DEFAULT_TOKEN_EXPIRATION_SECS);

        let mut params = IssueTokenParams::new(namespace, service_account_name, &sa_record.uid)
            .with_audiences(audiences)
            .with_expiration_seconds(expiration_seconds);

        if let Some(bound) = resp.spec.bound_object_ref.as_deref_mut() {
            resolve_bound_object_ref(
                bound,
                namespace,
                service_account_name,
                lookup,
                now,
                self.deletion_grace_period_secs,
                &mut params,
            )?;
        }

        let issued = self.issue_token(&params, clock)?;
        resp.status.token = issued.token;
        resp.status.expiration_timestamp = Time::from_unix_seconds(issued.exp_unix);
        Ok(resp)
    }

    /// Handles a Kubernetes `authentication.k8s.io/v1` [`TokenReview`], populating
    /// `status.authenticated`, `status.user`, `status.audiences`, and `status.error`.
    #[must_use]
    pub fn handle_token_review(
        &self,
        review: &TokenReview,
        lookup: &dyn BoundObjectLookup,
        clock: &dyn Clock,
    ) -> TokenReview {
        let mut resp = review.clone();
        let req_auds: Vec<&str> = review.spec.audiences.iter().map(String::as_str).collect();
        match self.verify_token(&review.spec.token, &req_auds, lookup, clock) {
            Ok(verified) => {
                resp.status = TokenReviewStatus {
                    authenticated: true,
                    user: identity_to_user_info(&verified.identity),
                    audiences: verified.matched_audiences,
                    error: String::new(),
                };
            }
            Err(err) => {
                resp.status = TokenReviewStatus {
                    authenticated: false,
                    user: UserInfo::default(),
                    audiences: Vec::new(),
                    error: err.kind().public_token_review_message().to_owned(),
                };
            }
        }
        resp
    }
}

/// Converts an [`rk_client_api::Identity`] into a Kubernetes `authentication.k8s.io/v1` [`UserInfo`].
#[must_use]
pub fn identity_to_user_info(identity: &Identity) -> UserInfo {
    let extra = if identity.extra.is_empty() {
        None
    } else {
        let mut map = BTreeMap::new();
        for (k, v) in &identity.extra {
            map.insert(k.clone(), Some(v.clone()));
        }
        Some(map)
    };
    UserInfo {
        username: identity.username.clone(),
        uid: identity.uid.clone(),
        groups: identity.groups.clone(),
        extra,
    }
}

fn validate_optional_ref(label: &str, obj: Option<&ObjectRef>) -> AuthResult<()> {
    if let Some(r) = obj {
        if r.name.is_empty()
            || r.uid.is_empty()
            || r.name.chars().any(char::is_control)
            || r.uid.chars().any(char::is_control)
        {
            return Err(AuthError::invalid_argument(format!(
                "bound {label} reference must have non-empty name and uid"
            )));
        }
    }
    Ok(())
}

fn validate_optional_node_ref(obj: Option<&NodeRef>, require_uid: bool) -> AuthResult<()> {
    if let Some(r) = obj {
        if r.name.is_empty() || r.name.chars().any(char::is_control) {
            return Err(AuthError::invalid_argument(
                "bound node reference must have non-empty name",
            ));
        }
        match r.uid.as_deref() {
            Some(uid) if !uid.is_empty() => {
                if uid.chars().any(char::is_control) {
                    return Err(AuthError::invalid_argument(
                        "bound node reference uid contains control characters",
                    ));
                }
            }
            Some(_) => {
                return Err(AuthError::invalid_argument(
                    "bound node reference uid must be omitted or non-empty",
                ));
            }
            None if require_uid => {
                return Err(AuthError::invalid_argument(
                    "direct bound node reference must have non-empty uid",
                ));
            }
            None => {}
        }
    }
    Ok(())
}

/// Intersects `token_auds` with `required_audiences` (or `default_audiences`
/// when empty) preserving requested-audience order, matching upstream
/// `authenticator.Audiences(tokenAudiences).Intersect(requestedAudiences)`
/// (`pkg/serviceaccount/jwt.go:402`,
/// `staging/src/k8s.io/apiserver/pkg/authentication/authenticator/audiences.go:55`).
pub(crate) fn match_audiences(
    token_auds: &[String],
    required_audiences: &[&str],
    default_audiences: &[String],
) -> Vec<String> {
    let mut matched = Vec::new();
    if required_audiences.is_empty() {
        for req in default_audiences {
            if token_auds.iter().any(|t| t == req) && !matched.iter().any(|m| m == req) {
                matched.push(req.clone());
            }
        }
    } else {
        for &req in required_audiences {
            if token_auds.iter().any(|t| t == req) && !matched.iter().any(|m| m == req) {
                matched.push(req.to_owned());
            }
        }
    }
    matched
}

fn resolve_bound_object_ref(
    bound: &mut rk_api_authentication::BoundObjectReference,
    namespace: &str,
    service_account_name: &str,
    lookup: &dyn BoundObjectLookup,
    now_unix: i64,
    deletion_grace_secs: i64,
    params: &mut IssueTokenParams,
) -> AuthResult<()> {
    if !bound.api_version.is_empty() && bound.api_version != "v1" {
        return Err(AuthError::invalid_argument(format!(
            "unsupported boundObjectRef apiVersion {:?}",
            bound.api_version
        )));
    }
    if bound.name.is_empty() || bound.name.chars().any(char::is_control) {
        return Err(AuthError::invalid_argument(
            "boundObjectRef.name must be non-empty",
        ));
    }

    match bound.kind.as_str() {
        "Pod" => {
            let rec = lookup_live_record(
                lookup,
                BoundObjectKind::Pod,
                namespace,
                &bound.name,
                &bound.uid,
                now_unix,
                deletion_grace_secs,
            )?;
            if rec.service_account_name.as_deref() != Some(service_account_name) {
                return Err(AuthError::invalid_argument(format!(
                    "bound Pod {namespace}/{} does not belong to ServiceAccount {service_account_name:?}",
                    bound.name
                )));
            }
            bound.uid.clone_from(&rec.uid);
            params.pod = Some(ObjectRef::new(bound.name.clone(), rec.uid));

            if let Some(node_name) = rec.node_name.as_deref().filter(|s| !s.is_empty()) {
                let resolved_node_uid = rec
                    .node_uid
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .or_else(|| {
                        lookup
                            .get(BoundObjectKind::Node, "", node_name)
                            .map(|n| n.uid)
                    })
                    .filter(|s| !s.is_empty());
                params.node = Some(NodeRef::new(node_name.to_owned(), resolved_node_uid));
            }
            Ok(())
        }
        "Secret" => {
            let rec = lookup_live_record(
                lookup,
                BoundObjectKind::Secret,
                namespace,
                &bound.name,
                &bound.uid,
                now_unix,
                deletion_grace_secs,
            )?;
            bound.uid.clone_from(&rec.uid);
            params.secret = Some(ObjectRef::new(bound.name.clone(), rec.uid));
            Ok(())
        }
        "Node" => {
            let rec = lookup_live_record(
                lookup,
                BoundObjectKind::Node,
                "",
                &bound.name,
                &bound.uid,
                now_unix,
                deletion_grace_secs,
            )?;
            bound.uid.clone_from(&rec.uid);
            params.node = Some(NodeRef::new(bound.name.clone(), Some(rec.uid)));
            Ok(())
        }
        other => Err(AuthError::invalid_argument(format!(
            "unsupported boundObjectRef kind {other:?}: expected Pod, Secret, or Node"
        ))),
    }
}

fn lookup_live_record(
    lookup: &dyn BoundObjectLookup,
    kind: BoundObjectKind,
    namespace: &str,
    name: &str,
    expected_uid: &str,
    now_unix: i64,
    deletion_grace_secs: i64,
) -> AuthResult<BoundObjectRecord> {
    let rec = lookup
        .get(kind, namespace, name)
        .filter(|r| !r.uid.is_empty() && !r.is_past_deletion_grace(now_unix, deletion_grace_secs))
        .ok_or_else(|| {
            AuthError::revoked_bound_object(format!(
                "bound {kind} {namespace}/{name} not found or terminated"
            ))
        })?;
    if !expected_uid.is_empty() && expected_uid != rec.uid {
        return Err(AuthError::invalid_argument(format!(
            "bound {kind} {namespace}/{name} UID {expected_uid:?} does not match stored UID {:?}",
            rec.uid
        )));
    }
    Ok(rec)
}

/// Lookup-free ServiceAccount identity checks (UID shape, binding
/// combination, namespace/name validity, `sub` consistency).
fn sa_identity_from_claims(claims: &ServiceAccountClaims) -> AuthResult<Identity> {
    let k8s = &claims.kubernetes;
    let sa = &k8s.serviceaccount;
    if sa.uid.is_empty() || sa.uid.chars().any(char::is_control) {
        return Err(AuthError::invalid_token(
            "JWT kubernetes.io.serviceaccount.uid must be non-empty",
        ));
    }

    if k8s.secret.is_some() && (k8s.pod.is_some() || k8s.node.is_some()) {
        return Err(AuthError::invalid_token(
            "JWT cannot combine a Secret binding with a Pod or Node binding",
        ));
    }

    let identity = Identity::service_account(&k8s.namespace, &sa.name)
        .map_err(|_err| {
            AuthError::invalid_token("malformed serviceaccount namespace or name in JWT")
        })?
        .with_uid(sa.uid.clone());

    if claims.sub != identity.username {
        return Err(AuthError::invalid_token(
            "JWT sub claim does not match system:serviceaccount:<namespace>:<name>",
        ));
    }
    Ok(identity)
}

/// Bound-object half of ServiceAccount JWT verification: every object the
/// (already signature-verified) `claims` name must be live in `lookup`.
fn verify_bound_sa_identity(
    mut identity: Identity,
    claims: &ServiceAccountClaims,
    lookup: &dyn BoundObjectLookup,
    now_unix: i64,
    deletion_grace_secs: i64,
) -> AuthResult<Identity> {
    let k8s = &claims.kubernetes;
    let sa = &k8s.serviceaccount;

    // Verify bound ServiceAccount still exists with matching UID and is within deletion grace.
    if !lookup.verify_bound_object(
        BoundObjectKind::ServiceAccount,
        &k8s.namespace,
        &sa.name,
        &sa.uid,
        now_unix,
        deletion_grace_secs,
    ) {
        return Err(AuthError::revoked_bound_object(format!(
            "bound ServiceAccount {}/{} (uid={}) no longer exists",
            k8s.namespace, sa.name, sa.uid
        )));
    }

    if let Some(pod) = &k8s.pod {
        validate_claim_ref("pod", pod)?;
        if !lookup.verify_bound_pod(
            &k8s.namespace,
            &pod.name,
            &pod.uid,
            &sa.name,
            now_unix,
            deletion_grace_secs,
        ) {
            return Err(AuthError::revoked_bound_object(format!(
                "bound Pod {}/{} (uid={}) no longer exists or does not belong to ServiceAccount {}",
                k8s.namespace, pod.name, pod.uid, sa.name
            )));
        }
        identity = identity
            .with_extra(EXTRA_POD_NAME, vec![pod.name.clone()])
            .with_extra(EXTRA_POD_UID, vec![pod.uid.clone()]);
    }

    if let Some(secret) = &k8s.secret {
        validate_claim_ref("secret", secret)?;
        if !lookup.verify_bound_object(
            BoundObjectKind::Secret,
            &k8s.namespace,
            &secret.name,
            &secret.uid,
            now_unix,
            deletion_grace_secs,
        ) {
            return Err(AuthError::revoked_bound_object(format!(
                "bound Secret {}/{} (uid={}) no longer exists",
                k8s.namespace, secret.name, secret.uid
            )));
        }
    }

    if let Some(node) = &k8s.node {
        validate_claim_node_ref(node, k8s.pod.is_none())?;
        // Only require a live Node UID lookup for directly Node-bound tokens
        // (when `pod` is present, `node` is informational metadata about the Pod's node
        // and may omit `uid`).
        if k8s.pod.is_none() {
            let node_uid = node.uid.as_deref().unwrap_or("");
            if !lookup.verify_bound_object(
                BoundObjectKind::Node,
                "",
                &node.name,
                node_uid,
                now_unix,
                deletion_grace_secs,
            ) {
                return Err(AuthError::revoked_bound_object(format!(
                    "bound Node {} (uid={node_uid}) no longer exists",
                    node.name
                )));
            }
        }
        identity = identity.with_extra(EXTRA_NODE_NAME, vec![node.name.clone()]);
        if let Some(node_uid) = node.uid.as_deref().filter(|s| !s.is_empty()) {
            identity = identity.with_extra(EXTRA_NODE_UID, vec![node_uid.to_owned()]);
        }
    }

    if !claims.jti.is_empty() {
        identity = identity.with_extra(EXTRA_CREDENTIAL_ID, vec![format!("JTI={}", claims.jti)]);
    }

    Ok(identity)
}

fn validate_claim_ref(label: &str, r: &ObjectRef) -> AuthResult<()> {
    if r.name.is_empty()
        || r.uid.is_empty()
        || r.name.chars().any(char::is_control)
        || r.uid.chars().any(char::is_control)
    {
        return Err(AuthError::invalid_token(format!(
            "JWT bound {label} reference has empty or invalid name/uid"
        )));
    }
    Ok(())
}

fn validate_claim_node_ref(r: &NodeRef, require_uid: bool) -> AuthResult<()> {
    if r.name.is_empty() || r.name.chars().any(char::is_control) {
        return Err(AuthError::invalid_token(
            "JWT bound node reference has empty or invalid name",
        ));
    }
    match r.uid.as_deref() {
        Some(uid) if !uid.is_empty() => {
            if uid.chars().any(char::is_control) {
                return Err(AuthError::invalid_token(
                    "JWT bound node reference has invalid uid",
                ));
            }
            Ok(())
        }
        _ if require_uid => Err(AuthError::invalid_token(
            "JWT direct bound node reference requires a non-empty uid",
        )),
        _ => Ok(()),
    }
}

fn generate_uuid_v4() -> AuthResult<String> {
    let rng = SystemRandom::new();
    let mut b = [0u8; 16];
    rng.fill(&mut b)
        .map_err(|_err| AuthError::crypto("failed to sample random bytes for jti"))?;
    // RFC 4122 version 4 & variant 1 bits.
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    let hex = crate::ca::encode_hex(&b);
    let (Some(p1), Some(p2), Some(p3), Some(p4), Some(p5)) = (
        hex.get(0..8),
        hex.get(8..12),
        hex.get(12..16),
        hex.get(16..20),
        hex.get(20..32),
    ) else {
        return Err(AuthError::crypto("failed to format UUIDv4 jti"));
    };
    Ok(format!("{p1}-{p2}-{p3}-{p4}-{p5}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F-200: a live Secret record's token never reaches `Debug` output
    /// (log lines, errors, test failure messages), alone or via a store.
    #[test]
    fn bound_object_record_debug_redacts_the_secret_token() {
        let token = "eyJhbGciOiJFUzI1NiJ9.legacy-payload.signature-bytes";
        let mut rec = BoundObjectRecord::new("secret-uid");
        rec.secret_type = Some("kubernetes.io/service-account-token".to_owned());
        rec.secret_token = Some(token.as_bytes().to_vec());
        let store = InMemoryBoundObjectStore::new();
        store.insert_record(BoundObjectKind::Secret, "ns", "builder-token", rec.clone());
        let as_bytes = format!("{:?}", token.as_bytes());
        for out in [
            format!("{rec:?}"),
            format!("{rec:#?}"),
            format!("{store:?}"),
        ] {
            assert!(!out.contains(token), "{out}");
            assert!(!out.contains(&as_bytes), "{out}");
            assert!(!out.contains("legacy-payload"), "{out}");
            assert!(
                out.contains("secret-uid"),
                "other fields stay visible: {out}"
            );
        }
    }

    /// Pre-change reference for
    /// [`ServiceAccountTokenAuthenticator::verify_signature_for_header`]:
    /// resolves keys through the cloning `get_verifier` / `verification_keys`.
    fn verify_signature_reference(
        ring: &SigningKeyRing,
        kid: String,
        alg: JwsAlgorithm,
        signing_input: &[u8],
        sig_bytes: &[u8],
    ) -> AuthResult<String> {
        if !kid.is_empty() {
            let verifier = ring
                .get_verifier(&kid)
                .ok_or_else(|| AuthError::unknown_key_id(format!("unknown JWT kid {kid:?}")))?;
            if verifier.algorithm() != alg {
                return Err(AuthError::invalid_algorithm(
                    "JWT header alg does not match verification key algorithm",
                ));
            }
            verifier.verify_signature(signing_input, sig_bytes)?;
            return Ok(kid);
        }
        let keys = ring.verification_keys();
        if keys.is_empty() {
            return Err(AuthError::unknown_key_id(
                "invalid signature, no keys found",
            ));
        }
        let mut last_err = None;
        for verifier in &keys {
            if verifier.algorithm() != alg {
                last_err.get_or_insert_with(|| {
                    AuthError::invalid_algorithm(
                        "JWT header alg does not match verification key algorithm",
                    )
                });
                continue;
            }
            match verifier.verify_signature(signing_input, sig_bytes) {
                Ok(()) => return Ok(verifier.kid().to_owned()),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            AuthError::invalid_token("JWT signature did not match any trusted key")
        }))
    }

    /// Borrowing the verifier from the ring snapshot yields exactly the
    /// reference outcome (verified `kid`, or identical error kind AND
    /// message) for every `kid` shape x signature x signing input over a
    /// rotated ring holding an extra verification-only key.
    #[test]
    fn borrowed_verifier_matches_reference() {
        let old = SigningKey::generate_with_kid("old").unwrap();
        let active = SigningKey::generate().unwrap();
        let extra = SigningKey::generate_with_kid("extra-verify-only").unwrap();
        let outsider = SigningKey::generate_with_kid("outsider").unwrap();
        let ring = Arc::new(SigningKeyRing::new(old));
        ring.rotate_signing_key(active).unwrap();
        ring.add_verification_key(extra.verification_key().clone())
            .unwrap();
        let authn = ServiceAccountTokenAuthenticator::new(
            "https://kubernetes.default.svc.cluster.local",
            Arc::clone(&ring),
        )
        .unwrap();

        let snap = ring.snapshot();
        let active_kid = snap.active.kid().to_owned();
        let inputs: [&[u8]; 2] = [b"header.payload", b"header.other-payload"];
        let mut sigs: Vec<Vec<u8>> = Vec::new();
        for input in inputs {
            sigs.push(snap.active.sign(input).unwrap());
            sigs.push(extra.sign(input).unwrap());
            sigs.push(outsider.sign(input).unwrap());
        }
        sigs.extend([Vec::new(), vec![0u8; 63], vec![0u8; 64], vec![0xff; 64]]);
        let kids = [
            active_kid.as_str(),
            "old",
            "extra-verify-only",
            "outsider",
            "",
            "unknown",
        ];

        let mut outcomes = std::collections::BTreeSet::new();
        for kid in kids {
            for input in inputs {
                for sig in &sigs {
                    let got = authn.verify_signature_for_header(
                        kid.to_owned(),
                        JwsAlgorithm::Es256,
                        input,
                        sig,
                    );
                    let want = verify_signature_reference(
                        &ring,
                        kid.to_owned(),
                        JwsAlgorithm::Es256,
                        input,
                        sig,
                    );
                    assert_eq!(got, want, "kid {kid:?}");
                    outcomes.insert(match &got {
                        Ok(_) => "ok",
                        Err(e) if e.kind() == crate::error::AuthErrorKind::UnknownKeyId => {
                            "unknown-kid"
                        }
                        Err(_) => "rejected",
                    });
                }
            }
        }
        assert_eq!(
            outcomes.into_iter().collect::<Vec<_>>(),
            ["ok", "rejected", "unknown-kid"]
        );
    }

    /// Deterministic xorshift byte stream for the decode fixtures.
    fn fixture_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let [low, ..] = x.to_le_bytes();
                low
            })
            .collect()
    }

    /// `decode_b64url_segment` accepts / rejects exactly what
    /// `B64URL.decode` does and yields identical bytes, on both the stack
    /// path and the heap fallback (encoded lengths 0..=420 straddle the
    /// 256-byte scratch), for canonical, padded, non-canonical-trailing-bit,
    /// bad-length, foreign-alphabet and control-character segments.
    #[test]
    fn stack_segment_decode_matches_reference() {
        let mut segments: Vec<String> = Vec::new();
        for len in 0..=315 {
            let raw = fixture_bytes(len, u64::try_from(len).unwrap() + 7);
            let enc = B64URL.encode(&raw);
            segments.push(format!("{enc}A"));
            segments.push(format!("{enc}AB"));
            segments.push(format!("{enc}=="));
            segments.push(format!("{enc}+/"));
            segments.push(enc.replace('A', "\n"));
            if let Some(last) = enc.chars().next_back() {
                let mut tweaked = enc.clone();
                tweaked.pop();
                tweaked.push(if last == 'B' { 'C' } else { 'B' });
                segments.push(tweaked);
            }
            segments.push(enc);
        }
        let (mut stack_ok, mut heap_ok, mut rejected) = (0usize, 0usize, 0usize);
        for seg in &segments {
            let mut scratch = [0u8; JWS_STACK_DECODE_BYTES];
            let got = decode_b64url_segment(seg, &mut scratch);
            let want = B64URL.decode(seg.as_bytes()).ok();
            match (&got, &want) {
                (Some(Cow::Borrowed(g)), Some(w)) => {
                    assert_eq!(g, &w.as_slice(), "{seg:?}");
                    stack_ok += 1;
                }
                (Some(Cow::Owned(g)), Some(w)) => {
                    assert_eq!(g, w, "{seg:?}");
                    heap_ok += 1;
                }
                (None, None) => rejected += 1,
                _ => panic!("decode divergence for {seg:?}: {got:?} vs {want:?}"),
            }
        }
        assert!(stack_ok > 0 && heap_ok > 0 && rejected > 0);
    }

    #[test]
    fn token_success_cache_enforces_not_before_unix() {
        let cache = TokenSuccessCache::new(Duration::from_secs(60));
        let key = TokenSuccessCache::hash_token("header.payload.sig");
        cache.insert(
            key,
            CachedTokenEntry {
                identity: Arc::new(Identity::new("system:serviceaccount:default:app")),
                not_before_unix: 1_000,
                expires_at_unix: 2_000,
                key_retire_gen: 7,
                bound_revs: Arc::from([]),
            },
        );
        assert!(cache.get(&key, 1_000, 7).is_some());
        // Clock stepping backward below `not_before_unix` must miss and evict.
        assert!(cache.get(&key, 999, 7).is_none());
        assert!(cache.get(&key, 1_500, 7).is_none());
    }
}
