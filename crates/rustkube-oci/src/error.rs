//! Structured boxed error type (`<= 24 B`) for `rustkube-oci`.

use core::fmt;
use std::path::PathBuf;

/// Result alias for `rustkube-oci` operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Compact boxed error type (`8 B` pointer, `<= 24 B` invariant enforced at
/// compile time) so `Result<T, Error>` never inflates async state machines or
/// return frames.
#[derive(Debug)]
pub struct Error(Box<ErrorKind>);

const _: () = assert!(core::mem::size_of::<Error>() <= 24);

/// Detailed error classification for `rustkube-oci`.
#[derive(Debug)]
pub enum ErrorKind {
    /// Invalid OCI image reference string.
    InvalidReference {
        /// Original reference input (truncated if excessively long).
        input: String,
        /// Reason the reference was rejected.
        reason: String,
    },
    /// Invalid OCI digest string.
    InvalidDigest {
        /// Original digest input.
        input: String,
        /// Validation failure reason.
        reason: String,
    },
    /// Invalid authentication configuration, `WWW-Authenticate` header, or token response.
    InvalidAuth {
        /// Description of the authentication failure.
        reason: String,
    },
    /// Invalid OCI manifest, image index, or image config JSON.
    InvalidManifest {
        /// Description of the manifest/config error.
        reason: String,
    },
    /// Target platform was not found in a multi-arch OCI Image Index / Docker Manifest List.
    PlatformNotFound {
        /// Requested target OS.
        os: String,
        /// Requested target architecture.
        architecture: String,
        /// Optional requested target variant.
        variant: Option<String>,
    },
    /// Transport, TLS, URL, redirect, or HTTP framing error.
    Http {
        /// Human-readable operation context.
        context: String,
        /// Underlying error detail.
        detail: String,
    },
    /// Registry returned an unexpected non-2xx HTTP status code.
    RegistryStatus {
        /// HTTP status code.
        status: u16,
        /// Request URI (redacted of any query credentials).
        uri: String,
        /// Bounded snippet of response body, if any.
        body: String,
    },
    /// Downloaded or decompressed content SHA-256 did not match expected digest.
    DigestMismatch {
        /// Expected canonical digest (`sha256:...`).
        expected: String,
        /// Computed actual digest (`sha256:...`).
        actual: String,
    },
    /// Downloaded manifest, config, blob, or unpacked layer exceeded configured size budget.
    SizeLimitExceeded {
        /// Resource description.
        resource: String,
        /// Maximum permitted byte count.
        limit: u64,
        /// Observed or declared byte count.
        actual: u64,
    },
    /// Malicious or unsafe tar archive entry rejected before touching the filesystem.
    UnsafeTarEntry {
        /// Entry path or link target that triggered rejection.
        entry: String,
        /// Security violation explanation.
        reason: String,
    },
    /// Syntactically invalid or corrupted tar/compressed stream.
    InvalidTar {
        /// Parsing or decompression failure reason.
        reason: String,
    },
    /// Layer or manifest media type is not supported.
    UnsupportedMediaType {
        /// Unsupported media type string.
        media_type: String,
    },
    /// OverlayFS mount, unmount, or option validation failure.
    Overlay {
        /// Operation description.
        context: String,
        /// Underlying reason or errno description.
        detail: String,
    },
    /// Content store invariant or corruption failure.
    Store {
        /// Path involved, if any.
        path: Option<PathBuf>,
        /// Description of the store failure.
        detail: String,
    },
    /// Singleflight leader failed or was cancelled before producing a result.
    Singleflight {
        /// Shared failure description from the leader task.
        detail: String,
    },
    /// Filesystem or OS I/O error.
    Io {
        /// Operation context.
        context: String,
        /// Underlying OS error.
        source: std::io::Error,
    },
}

impl Error {
    /// Returns a reference to the underlying [`ErrorKind`].
    #[must_use]
    pub fn kind(&self) -> &ErrorKind {
        &self.0
    }

    /// Cold constructor for [`ErrorKind::InvalidReference`].
    #[cold]
    #[inline(never)]
    pub fn invalid_reference(input: &str, reason: impl Into<String>) -> Self {
        let truncated: String = input.chars().take(256).collect();
        Self(Box::new(ErrorKind::InvalidReference {
            input: truncated,
            reason: reason.into(),
        }))
    }

    /// Cold constructor for [`ErrorKind::InvalidDigest`].
    #[cold]
    #[inline(never)]
    pub fn invalid_digest(input: &str, reason: impl Into<String>) -> Self {
        let truncated: String = input.chars().take(128).collect();
        Self(Box::new(ErrorKind::InvalidDigest {
            input: truncated,
            reason: reason.into(),
        }))
    }

    /// Cold constructor for [`ErrorKind::InvalidAuth`].
    #[cold]
    #[inline(never)]
    pub fn invalid_auth(reason: impl Into<String>) -> Self {
        Self(Box::new(ErrorKind::InvalidAuth {
            reason: reason.into(),
        }))
    }

    /// Cold constructor for [`ErrorKind::InvalidManifest`].
    #[cold]
    #[inline(never)]
    pub fn invalid_manifest(reason: impl Into<String>) -> Self {
        Self(Box::new(ErrorKind::InvalidManifest {
            reason: reason.into(),
        }))
    }

    /// Cold constructor for [`ErrorKind::PlatformNotFound`].
    #[cold]
    #[inline(never)]
    pub fn platform_not_found(
        os: impl Into<String>,
        architecture: impl Into<String>,
        variant: Option<String>,
    ) -> Self {
        Self(Box::new(ErrorKind::PlatformNotFound {
            os: os.into(),
            architecture: architecture.into(),
            variant,
        }))
    }

    /// Cold constructor for [`ErrorKind::Http`].
    #[cold]
    #[inline(never)]
    pub fn http(context: impl Into<String>, detail: impl Into<String>) -> Self {
        Self(Box::new(ErrorKind::Http {
            context: context.into(),
            detail: detail.into(),
        }))
    }

    /// Cold constructor for [`ErrorKind::RegistryStatus`].
    #[cold]
    #[inline(never)]
    pub fn registry_status(status: u16, uri: impl Into<String>, body: impl Into<String>) -> Self {
        let raw_body = body.into();
        let bounded_body: String = raw_body.chars().take(512).collect();
        Self(Box::new(ErrorKind::RegistryStatus {
            status,
            uri: uri.into(),
            body: bounded_body,
        }))
    }

    /// Cold constructor for [`ErrorKind::DigestMismatch`].
    #[cold]
    #[inline(never)]
    pub fn digest_mismatch(expected: impl Into<String>, actual: impl Into<String>) -> Self {
        Self(Box::new(ErrorKind::DigestMismatch {
            expected: expected.into(),
            actual: actual.into(),
        }))
    }

    /// Cold constructor for [`ErrorKind::SizeLimitExceeded`].
    #[cold]
    #[inline(never)]
    pub fn size_limit_exceeded(resource: impl Into<String>, limit: u64, actual: u64) -> Self {
        Self(Box::new(ErrorKind::SizeLimitExceeded {
            resource: resource.into(),
            limit,
            actual,
        }))
    }

    /// Cold constructor for [`ErrorKind::UnsafeTarEntry`].
    #[cold]
    #[inline(never)]
    pub fn unsafe_tar_entry(entry: impl Into<String>, reason: impl Into<String>) -> Self {
        Self(Box::new(ErrorKind::UnsafeTarEntry {
            entry: entry.into(),
            reason: reason.into(),
        }))
    }

    /// Cold constructor for [`ErrorKind::InvalidTar`].
    #[cold]
    #[inline(never)]
    pub fn invalid_tar(reason: impl Into<String>) -> Self {
        Self(Box::new(ErrorKind::InvalidTar {
            reason: reason.into(),
        }))
    }

    /// Cold constructor for [`ErrorKind::UnsupportedMediaType`].
    #[cold]
    #[inline(never)]
    pub fn unsupported_media_type(media_type: impl Into<String>) -> Self {
        Self(Box::new(ErrorKind::UnsupportedMediaType {
            media_type: media_type.into(),
        }))
    }

    /// Cold constructor for [`ErrorKind::Overlay`].
    #[cold]
    #[inline(never)]
    pub fn overlay(context: impl Into<String>, detail: impl Into<String>) -> Self {
        Self(Box::new(ErrorKind::Overlay {
            context: context.into(),
            detail: detail.into(),
        }))
    }

    /// Cold constructor for [`ErrorKind::Store`].
    #[cold]
    #[inline(never)]
    pub fn store(path: Option<PathBuf>, detail: impl Into<String>) -> Self {
        Self(Box::new(ErrorKind::Store {
            path,
            detail: detail.into(),
        }))
    }

    /// Cold constructor for [`ErrorKind::Singleflight`].
    #[cold]
    #[inline(never)]
    pub fn singleflight(detail: impl Into<String>) -> Self {
        Self(Box::new(ErrorKind::Singleflight {
            detail: detail.into(),
        }))
    }

    /// Cold constructor for [`ErrorKind::Io`].
    #[cold]
    #[inline(never)]
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self(Box::new(ErrorKind::Io {
            context: context.into(),
            source,
        }))
    }

    /// Cold constructor converting a [`rustix::io::Errno`] into [`ErrorKind::Io`].
    #[cold]
    #[inline(never)]
    pub fn errno(context: impl Into<String>, err: rustix::io::Errno) -> Self {
        Self::io(
            context,
            std::io::Error::from_raw_os_error(err.raw_os_error()),
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &*self.0 {
            ErrorKind::InvalidReference { input, reason } => {
                write!(f, "invalid OCI image reference `{input}`: {reason}")
            }
            ErrorKind::InvalidDigest { input, reason } => {
                write!(f, "invalid OCI digest `{input}`: {reason}")
            }
            ErrorKind::InvalidAuth { reason } => write!(f, "OCI registry auth error: {reason}"),
            ErrorKind::InvalidManifest { reason } => write!(f, "invalid OCI manifest: {reason}"),
            ErrorKind::PlatformNotFound {
                os,
                architecture,
                variant,
            } => {
                if let Some(v) = variant {
                    write!(
                        f,
                        "no matching manifest for platform {os}/{architecture}/{v}"
                    )
                } else {
                    write!(f, "no matching manifest for platform {os}/{architecture}")
                }
            }
            ErrorKind::Http { context, detail } => write!(f, "HTTP error ({context}): {detail}"),
            ErrorKind::RegistryStatus { status, uri, body } => {
                if body.is_empty() {
                    write!(f, "registry returned HTTP {status} for {uri}")
                } else {
                    write!(f, "registry returned HTTP {status} for {uri}: {body}")
                }
            }
            ErrorKind::DigestMismatch { expected, actual } => {
                write!(f, "digest mismatch: expected {expected}, computed {actual}")
            }
            ErrorKind::SizeLimitExceeded {
                resource,
                limit,
                actual,
            } => write!(
                f,
                "{resource} exceeded size limit ({actual} bytes > {limit} byte cap)"
            ),
            ErrorKind::UnsafeTarEntry { entry, reason } => {
                write!(f, "unsafe tar entry `{entry}` rejected: {reason}")
            }
            ErrorKind::InvalidTar { reason } => write!(f, "invalid tar layer: {reason}"),
            ErrorKind::UnsupportedMediaType { media_type } => {
                write!(f, "unsupported OCI media type `{media_type}`")
            }
            ErrorKind::Overlay { context, detail } => {
                write!(f, "overlayfs error ({context}): {detail}")
            }
            ErrorKind::Store { path, detail } => match path {
                Some(p) => write!(f, "OCI store error at `{}`: {detail}", p.display()),
                None => write!(f, "OCI store error: {detail}"),
            },
            ErrorKind::Singleflight { detail } => {
                write!(f, "singleflight leader failed: {detail}")
            }
            ErrorKind::Io { context, source } => write!(f, "I/O error ({context}): {source}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &*self.0 {
            ErrorKind::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
