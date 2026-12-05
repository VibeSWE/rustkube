//! Compact, boxed [`AuthError`] (`<= 24 B`) for all authentication and PKI operations.
//!
//! Every error constructor is marked `#[cold] #[inline(never)]` so happy paths
//! stay small and never inline error formatting (`AGENTS.md` §3).

use core::fmt;

/// Fine-grained failure classification for [`AuthError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum AuthErrorKind {
    /// Request presented no credentials and anonymous access is disabled.
    Unauthenticated,
    /// Client certificate chain, signature, usage, or subject failed validation.
    InvalidCertificate,
    /// Bearer token or JWT structure/signature is invalid.
    InvalidToken,
    /// Token or certificate is expired (`now >= exp` / `now > notAfter`).
    ExpiredToken,
    /// Token or certificate is not yet valid (`now < nbf` / `now < notBefore`).
    NotYetValid,
    /// Token audience list does not intersect the required audience(s).
    InvalidAudience,
    /// Bound `ServiceAccount`, `Pod`, `Secret`, or `Node` UID no longer exists.
    RevokedBoundObject,
    /// JWT `kid` header did not match any trusted key in the key ring.
    UnknownKeyId,
    /// Disallowed or mismatched JWS algorithm (e.g. `alg: none` or algorithm confusion).
    InvalidAlgorithm,
    /// Malformed or unverifiable kubeconfig YAML.
    InvalidKubeconfig,
    /// Cryptographic key generation, parsing, or signing failure.
    Crypto,
    /// Filesystem I/O error while reading or atomically writing PKI files.
    Io,
    /// Invalid caller input or configuration parameter.
    InvalidArgument,
}

impl AuthErrorKind {
    /// Recommended HTTP status code for this authentication failure.
    #[inline]
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::Unauthenticated
            | Self::InvalidCertificate
            | Self::InvalidToken
            | Self::ExpiredToken
            | Self::NotYetValid
            | Self::InvalidAudience
            | Self::RevokedBoundObject
            | Self::UnknownKeyId
            | Self::InvalidAlgorithm => 401,
            Self::InvalidKubeconfig | Self::InvalidArgument => 400,
            Self::Crypto | Self::Io => 500,
        }
    }

    /// Generic public-facing error string for `TokenReview.status.error`.
    ///
    /// Never exposes internal verifier diagnostics, key IDs, bound-object UIDs,
    /// or parser details to API callers.
    #[inline]
    #[must_use]
    pub const fn public_token_review_message(self) -> &'static str {
        match self {
            Self::ExpiredToken => "token has expired",
            Self::NotYetValid => "token is not yet valid",
            Self::InvalidAudience => "token audience does not match required audiences",
            Self::Unauthenticated
            | Self::InvalidCertificate
            | Self::InvalidToken
            | Self::RevokedBoundObject
            | Self::UnknownKeyId
            | Self::InvalidAlgorithm
            | Self::InvalidKubeconfig
            | Self::Crypto
            | Self::Io
            | Self::InvalidArgument => "token authentication failed",
        }
    }
}

impl fmt::Display for AuthErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Unauthenticated => "unauthenticated",
            Self::InvalidCertificate => "invalid certificate",
            Self::InvalidToken => "invalid token",
            Self::ExpiredToken => "expired token",
            Self::NotYetValid => "not yet valid",
            Self::InvalidAudience => "invalid audience",
            Self::RevokedBoundObject => "revoked bound object",
            Self::UnknownKeyId => "unknown key id",
            Self::InvalidAlgorithm => "invalid algorithm",
            Self::InvalidKubeconfig => "invalid kubeconfig",
            Self::Crypto => "crypto error",
            Self::Io => "i/o error",
            Self::InvalidArgument => "invalid argument",
        };
        f.write_str(label)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AuthErrorInner {
    kind: AuthErrorKind,
    message: String,
}

/// Compact boxed authentication error (`size_of::<AuthError>() == 8 <= 24 B`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthError(Box<AuthErrorInner>);

const _: () = assert!(core::mem::size_of::<AuthError>() <= 24);
const _: () = assert!(core::mem::size_of::<AuthErrorKind>() == 1);

impl AuthError {
    #[cold]
    #[inline(never)]
    fn build(kind: AuthErrorKind, message: String) -> Self {
        Self(Box::new(AuthErrorInner { kind, message }))
    }

    /// Returns the coarse [`AuthErrorKind`].
    #[inline]
    #[must_use]
    pub fn kind(&self) -> AuthErrorKind {
        self.0.kind
    }

    /// Returns the human-readable error message (never includes secret key bytes).
    #[inline]
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.message
    }

    /// Returns the recommended HTTP status code (`401` for auth failures).
    #[inline]
    #[must_use]
    pub fn http_status(&self) -> u16 {
        self.0.kind.http_status()
    }

    /// Unauthenticated error (HTTP 401).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn unauthenticated(message: impl Into<String>) -> Self {
        Self::build(AuthErrorKind::Unauthenticated, message.into())
    }

    /// Invalid X.509 certificate error (HTTP 401).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn invalid_certificate(message: impl Into<String>) -> Self {
        Self::build(AuthErrorKind::InvalidCertificate, message.into())
    }

    /// Invalid bearer token / JWT error (HTTP 401).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn invalid_token(message: impl Into<String>) -> Self {
        Self::build(AuthErrorKind::InvalidToken, message.into())
    }

    /// Expired token or certificate error (HTTP 401).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn expired_token(message: impl Into<String>) -> Self {
        Self::build(AuthErrorKind::ExpiredToken, message.into())
    }

    /// Not-yet-valid token or certificate error (HTTP 401).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn not_yet_valid(message: impl Into<String>) -> Self {
        Self::build(AuthErrorKind::NotYetValid, message.into())
    }

    /// Token audience mismatch error (HTTP 401).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn invalid_audience(message: impl Into<String>) -> Self {
        Self::build(AuthErrorKind::InvalidAudience, message.into())
    }

    /// Bound object UID missing or revoked error (HTTP 401).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn revoked_bound_object(message: impl Into<String>) -> Self {
        Self::build(AuthErrorKind::RevokedBoundObject, message.into())
    }

    /// Unknown JWT `kid` header error (HTTP 401).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn unknown_key_id(message: impl Into<String>) -> Self {
        Self::build(AuthErrorKind::UnknownKeyId, message.into())
    }

    /// Disallowed or confused JWS algorithm error (HTTP 401).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn invalid_algorithm(message: impl Into<String>) -> Self {
        Self::build(AuthErrorKind::InvalidAlgorithm, message.into())
    }

    /// Malformed or invalid kubeconfig YAML error (HTTP 400).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn invalid_kubeconfig(message: impl Into<String>) -> Self {
        Self::build(AuthErrorKind::InvalidKubeconfig, message.into())
    }

    /// Cryptographic primitive error (HTTP 500).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn crypto(message: impl Into<String>) -> Self {
        Self::build(AuthErrorKind::Crypto, message.into())
    }

    /// Filesystem I/O error (HTTP 500).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn io(message: impl Into<String>) -> Self {
        Self::build(AuthErrorKind::Io, message.into())
    }

    /// Invalid argument or configuration error (HTTP 400).
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::build(AuthErrorKind::InvalidArgument, message.into())
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.kind, self.0.message)
    }
}

impl std::error::Error for AuthError {}

/// Convenience result alias using [`AuthError`].
pub type AuthResult<T> = Result<T, AuthError>;
