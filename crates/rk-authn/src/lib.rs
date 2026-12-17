//! # `rk-authn` — Tier 1 Zero-Trust Kubernetes Authentication & Local PKI
//!
//! Implements Track 04 §2.2 on a single `ring` crypto stack (ADR-020, zero async,
//! zero `rk-store-*`, `#![forbid(unsafe_code)]`):
//!
//! * [`ca`] — Self-signed ECDSA P-256 Cluster Root CA bootstrap, X.509 v3 server/client
//!   leaf certificate issuance, and atomic `0o600` private key persistence (`zeroize::Zeroizing`).
//! * [`kubeconfig`] — Stock `kubectl`-compatible admin kubeconfig (`CN=rustkube-admin`,
//!   `O=system:masters`) generation, YAML parsing, and cryptographic verification.
//! * [`x509`] — Hot-reloaded [`X509Authenticator`] backed by `rustls-webpki` (`ring`)
//!   mapping `Subject CN` -> username and `Subject O` -> groups with strict `clientAuth` EKU
//!   enforcement and automatic `system:authenticated` membership; a per-TLS-connection
//!   [`X509ConnCache`] memoizes a verified success while its CA bundle snapshot is active
//!   and its chain is within validity.
//! * [`jwt`] — Bound ServiceAccount ES256 JWT issuance & verification, multi-key `kid`
//!   rotation ([`SigningKeyRing`]), instant revocation via [`BoundObjectLookup`], and
//!   Kubernetes `authentication.k8s.io/v1` `TokenRequest` / `TokenReview` handlers.
//! * [`oidc`] — Upstream-compatible OIDC discovery (`/.well-known/openid-configuration`)
//!   and JWKS (`/openid/v1/jwks`) documents.
//! * [`csr`] — PKCS#10 kubelet CSR generation, strict signature-verified parsing, and
//!   upstream `IsKubeletClientCSR` / `IsKubeletServingCSR` validation (TLS bootstrap +
//!   client certificate rotation).
//! * [`chain`] — [`AuthenticatorChain`] composing X.509, ServiceAccount JWT, and
//!   constant-time (`subtle::ConstantTimeEq`) [`BootstrapTokenAuthenticator`] with
//!   **anonymous requests denied by default (HTTP 401)**.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

pub mod ca;
pub mod chain;
pub mod clock;
pub mod csr;
pub mod der;
pub mod error;
pub mod jwt;
pub mod kubeconfig;
pub mod legacy;
pub mod oidc;
pub mod oidc_auth;
pub mod x509;

pub use ca::{
    CaBootstrapConfig, ClusterCa, DEFAULT_CA_VALIDITY_SECS, DEFAULT_LEAF_VALIDITY_SECS,
    DEFAULT_NOT_BEFORE_SKEW_SECS, IssuedCertificate, KeyUsageBits, LeafCertSpec, LeafKeyUsage,
    SignedCertificate, time_ordered_serial, write_public_file_atomic, write_secret_file_atomic,
};
pub use chain::{
    AuthMethod, AuthOutcome, AuthRequest, AuthenticatorChain, BOOTSTRAP_EXTRA_GROUP_PREFIX,
    BOOTSTRAP_USER_PREFIX, BearerStep, BootstrapToken, BootstrapTokenAuthenticator,
    GROUP_SYSTEM_BOOTSTRAPPERS, StaticToken, StaticTokenAuthenticator, parse_bearer_header,
    token_review_response,
};
pub use clock::{Clock, FixedClock, SystemClock};
pub use csr::{
    CsrSubject, EXTRA_CLIENT_CERT_PUBKEY_SHA256, EXTRA_CLIENT_CERT_SHA256, GeneratedCsr,
    POD_CERTIFICATE_KEY_TYPES, ParsedCsr, SIGNER_KUBE_APISERVER_CLIENT,
    SIGNER_KUBE_APISERVER_CLIENT_KUBELET, SIGNER_KUBELET_SERVING, StubPkcs10, SubjectAttributes,
    basic_constraints_extension, canonical_ip, encode_subject_name, generate_csr,
    generate_csr_with_extensions, generate_csr_with_subject_der, generate_node_client_csr,
    generate_node_serving_csr, generate_stub_pkcs10_request, is_exact_dns_name, parse_csr_der,
    parse_csr_pem, parse_csr_pem_first, parse_csr_subject_der, parse_csr_subject_pem,
    pkcs10_pod_certificate_key_type, public_key_sha256_hex, sha256_hex, subject_alt_name_extension,
    subject_alt_name_extension_all, validate_kubelet_client_csr, validate_kubelet_serving_csr,
    verify_pkcs10_der, verify_pkcs10_pem,
};
pub use der::{
    ParsedCertificate, decode_pem_all, decode_pem_single_secret, encode_pem, encode_secret_pem,
    parse_certificate, parse_name_attributes,
};
pub use error::{AuthError, AuthErrorKind, AuthResult};
pub use jwt::{
    AllowAllBoundObjects, BoundObjectKind, BoundObjectLookup, BoundObjectRecord,
    CachedBoundObjectRev, CachedTokenEntry, DEFAULT_DELETION_GRACE_PERIOD_SECS,
    DEFAULT_TOKEN_EXPIRATION_SECS, DEFAULT_TOKEN_SUCCESS_CACHE_TTL, EXTRA_CREDENTIAL_ID,
    EXTRA_NODE_NAME, EXTRA_NODE_UID, EXTRA_POD_NAME, EXTRA_POD_UID, InMemoryBoundObjectStore,
    IssueTokenParams, IssuedToken, JwsAlgorithm, KubernetesClaims, MAX_TOKEN_EXPIRATION_SECS,
    MIN_TOKEN_EXPIRATION_SECS, NodeRef, ObjectRef, ServiceAccountClaims,
    ServiceAccountTokenAuthenticator, SignatureVerifiedToken, SigningKey, SigningKeyRing,
    TokenSuccessCache, VerificationKey, VerifiedToken, identity_to_user_info, key_id_from_spki_der,
};
pub use kubeconfig::{
    AdminKubeconfig, AdminKubeconfigOptions, DEFAULT_ADMIN_CN, DEFAULT_CLUSTER_NAME,
    DEFAULT_CONTEXT_NAME,
};
pub use legacy::{
    LEGACY_ISSUER, LEGACY_TOKEN_INVALID_SINCE_LABEL, LEGACY_TOKEN_LAST_USED_LABEL,
    SECRET_TYPE_SERVICE_ACCOUNT_TOKEN, legacy_token_invalidated,
};
pub use oidc::{
    Jwk, JwksDocument, OIDC_DISCOVERY_PATH, OIDC_JWKS_PATH, OidcDiscoveryDocument,
    validate_jwks_uri, validate_service_account_issuer,
};
pub use oidc_auth::{
    AUTHENTICATION_CONFIG_API_VERSION, AUTHENTICATION_CONFIG_KIND, AnonymousAuthCondition,
    AnonymousAuthConfig, AudienceMatchPolicy, AuthenticationConfiguration, ClaimMappings,
    ClaimOrExpression, ClaimValidationRule, ExtraMapping, JwtAuthenticatorConfig,
    OidcAuthenticatorChain, OidcIssuerConfig, OidcJwk, OidcJwksDocument, OidcJwsAlg,
    OidcJwtAuthenticator, OidcVerificationKey, PrefixedClaimOrExpression, UserValidationRule,
    VerifiedOidcToken,
};
pub use x509::{CaBundle, MemoLookup, X509Authenticator, X509ConnCache};
pub use zeroize::{Zeroize, Zeroizing};
