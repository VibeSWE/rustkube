//! The boxed, 8-byte [`KmsError`] (AGENTS.md template 2).
//!
//! Error details carry only static text, provider names and key ids (which are not
//! secret in KMS v2). They never carry key bytes, DEK seeds, wrapped DEKs, plaintext or
//! text received from a remote KMS plugin (remote failures map onto locally defined
//! static descriptions). Owned details are additionally bounded to
//! [`MAX_ERROR_DETAIL_LEN`] bytes of printable ASCII.

use std::borrow::Cow;
use std::fmt;

/// Machine-readable failure class of a [`KmsError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum KmsErrorKind {
    /// The stored value carries a `k8s:enc:` prefix that no configured provider owns.
    UnknownPrefix,
    /// The stored value is plaintext under an encrypted resource prefix and the chain
    /// has no explicit `identity` provider.
    UnencryptedValue,
    /// The KMS (or local keyring) does not know the `key_id` named by the envelope.
    UnknownKeyId,
    /// The envelope frame magic or version is not one this build understands (for
    /// example an upstream kube-apiserver protobuf `EncryptedObject`).
    UnsupportedFormat,
    /// The envelope is truncated or structurally malformed.
    CorruptEnvelope,
    /// AEAD authentication failed: tampered ciphertext, tampered header, or a
    /// ciphertext transplanted from another storage key (AAD mismatch).
    AuthenticationFailed,
    /// The KMS provider could not be reached or refused the request.
    ProviderUnavailable,
    /// The KMS provider answered but reported itself unhealthy or a wrong API version.
    ProviderUnhealthy,
    /// The KMS provider did not answer within its deadline.
    Timeout,
    /// The KMS provider sent a malformed response.
    ProtocolError,
    /// The encryption configuration is invalid.
    InvalidConfig,
    /// Key material has the wrong length or is otherwise unusable.
    InvalidKey,
    /// The operating system CSPRNG failed.
    RandomFailure,
    /// The AEAD seal operation failed.
    EncryptFailed,
    /// The write uses an option an encrypted resource cannot honour (a store TTL, or an
    /// in-place `resourceVersion` offset into a value that is about to be encrypted).
    UnsupportedWrite,
    /// A plaintext value starts with the reserved `k8s:enc:` prefix: storing it would
    /// make it indistinguishable from (and unreadable as) an encrypted envelope.
    ReservedPrefix,
}

impl KmsErrorKind {
    /// Stable, static, secret-free label (also used as the `503` storage reason).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownPrefix => "encryption: unknown storage prefix",
            Self::UnencryptedValue => "encryption: unencrypted value under encrypted resource",
            Self::UnknownKeyId => "encryption: unknown key id",
            Self::UnsupportedFormat => "encryption: unsupported envelope format",
            Self::CorruptEnvelope => "encryption: corrupt envelope",
            Self::AuthenticationFailed => "encryption: authentication failed",
            Self::ProviderUnavailable => "encryption: kms provider unavailable",
            Self::ProviderUnhealthy => "encryption: kms provider unhealthy",
            Self::Timeout => "encryption: kms provider timeout",
            Self::ProtocolError => "encryption: kms protocol error",
            Self::InvalidConfig => "encryption: invalid configuration",
            Self::InvalidKey => "encryption: invalid key material",
            Self::RandomFailure => "encryption: csprng failure",
            Self::EncryptFailed => "encryption: seal failed",
            Self::UnsupportedWrite => "encryption: write option unsupported on encrypted resource",
            Self::ReservedPrefix => "encryption: plaintext uses the reserved k8s:enc: prefix",
        }
    }
}

impl fmt::Display for KmsErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Encryption-at-rest error: one pointer wide, never contains secret bytes.
pub struct KmsError(Box<ErrorInner>);

struct ErrorInner {
    kind: KmsErrorKind,
    detail: Cow<'static, str>,
}

const _: () = assert!(core::mem::size_of::<KmsError>() <= 24);

/// Longest owned error detail kept (longer details are truncated).
pub const MAX_ERROR_DETAIL_LEN: usize = 128;

/// Bounds an owned detail to [`MAX_ERROR_DETAIL_LEN`] bytes of printable ASCII
/// (anything else becomes `?`), so a hostile key id or path cannot smuggle control
/// characters or unbounded text into logs.
fn sanitize(detail: Cow<'static, str>) -> Cow<'static, str> {
    match detail {
        Cow::Borrowed(s) => Cow::Borrowed(s),
        Cow::Owned(s) => {
            let clean = |c: char| c.is_ascii_graphic() || c == ' ';
            if s.len() <= MAX_ERROR_DETAIL_LEN && s.chars().all(clean) {
                return Cow::Owned(s);
            }
            let mut out = String::with_capacity(MAX_ERROR_DETAIL_LEN.min(s.len()));
            for c in s.chars() {
                if out.len() >= MAX_ERROR_DETAIL_LEN {
                    break;
                }
                out.push(if clean(c) { c } else { '?' });
            }
            Cow::Owned(out)
        }
    }
}

impl KmsError {
    /// Builds an error. `detail` must never contain key material, plaintext or text
    /// received from a remote plugin; owned details are bounded and sanitized.
    #[cold]
    #[inline(never)]
    pub fn new(kind: KmsErrorKind, detail: impl Into<Cow<'static, str>>) -> Self {
        Self(Box::new(ErrorInner {
            kind,
            detail: sanitize(detail.into()),
        }))
    }

    /// Failure class.
    #[must_use]
    pub fn kind(&self) -> KmsErrorKind {
        self.0.kind
    }

    /// Secret-free human-readable detail.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }

    /// A copy of this error (handed to every caller sharing one single-flight KMS call).
    #[cold]
    #[inline(never)]
    pub(crate) fn duplicate(&self) -> Self {
        Self(Box::new(ErrorInner {
            kind: self.0.kind,
            detail: self.0.detail.clone(),
        }))
    }
}

impl fmt::Debug for KmsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KmsError")
            .field("kind", &self.0.kind)
            .field("detail", &self.0.detail)
            .finish()
    }
}

impl fmt::Display for KmsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.kind, self.0.detail)
    }
}

impl std::error::Error for KmsError {}

/// Cold constructor shorthand used throughout the crate.
#[cold]
#[inline(never)]
pub(crate) fn err(kind: KmsErrorKind, detail: impl Into<Cow<'static, str>>) -> KmsError {
    KmsError::new(kind, detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_is_pointer_sized_and_renders_kind() {
        assert_eq!(core::mem::size_of::<KmsError>(), 8);
        let e = err(KmsErrorKind::UnknownKeyId, "key-v9");
        assert_eq!(e.kind(), KmsErrorKind::UnknownKeyId);
        assert_eq!(e.to_string(), "encryption: unknown key id: key-v9");
        assert!(format!("{e:?}").contains("UnknownKeyId"));

        // Owned details are bounded printable ASCII.
        let long = err(
            KmsErrorKind::UnknownKeyId,
            format!("k\n\u{1b}[31m{}", "x".repeat(500)),
        );
        assert_eq!(long.detail().len(), MAX_ERROR_DETAIL_LEN);
        assert!(long.detail().starts_with("k??[31m"));
        assert!(
            long.detail()
                .bytes()
                .all(|b| b.is_ascii_graphic() || b == b' ')
        );
    }
}
