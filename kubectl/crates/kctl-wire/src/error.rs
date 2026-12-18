//! Cold boxed wire error representation for `kctl-wire`.

use std::fmt;

/// Broad category of a [`WireError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum WireErrorKind {
    /// Input did not begin with the `k8s\0` protobuf magic prefix.
    InvalidMagic,
    /// Input ended before a complete field or frame was decoded.
    Truncated,
    /// A protobuf varint exceeded 64 bits.
    VarintOverflow,
    /// A protobuf field used an unsupported or mismatched wire type.
    InvalidWireType,
    /// A string field was not valid UTF-8.
    InvalidUtf8,
    /// A JSON payload could not be parsed or violated the expected schema.
    InvalidJson,
    /// A media type or parameter was malformed.
    InvalidMediaType,
    /// A media type was well-formed but not supported by this codec.
    UnsupportedFormat,
    /// A streamed frame exceeded the configured maximum frame size.
    FrameTooLarge,
    /// A required field was absent.
    MissingField,
    /// A field had an unexpected value or type.
    InvalidField,
    /// A watch event carried an unknown event type.
    InvalidWatchEvent,
    /// A `k8s\0` envelope was structurally invalid.
    InvalidEnvelope,
}

impl WireErrorKind {
    const fn message(self) -> &'static str {
        match self {
            Self::InvalidMagic => "missing or invalid k8s protobuf magic prefix",
            Self::Truncated => "unexpected end of input",
            Self::VarintOverflow => "protobuf varint overflow",
            Self::InvalidWireType => "invalid protobuf wire type",
            Self::InvalidUtf8 => "invalid UTF-8",
            Self::InvalidJson => "invalid JSON",
            Self::InvalidMediaType => "invalid media type",
            Self::UnsupportedFormat => "unsupported wire format",
            Self::FrameTooLarge => "stream frame exceeds maximum size",
            Self::MissingField => "missing required field",
            Self::InvalidField => "invalid field",
            Self::InvalidWatchEvent => "invalid watch event type",
            Self::InvalidEnvelope => "invalid k8s protobuf envelope",
        }
    }
}

impl fmt::Display for WireErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

#[derive(Debug)]
struct WireErrorInner {
    kind: WireErrorKind,
    offset: usize,
    detail: String,
}

/// Compact boxed wire error (`<= 24 B`) keeping hot `Result` paths small.
#[derive(Debug)]
pub struct WireError(Box<WireErrorInner>);

const _: () = assert!(core::mem::size_of::<WireError>() <= 24);

impl WireError {
    /// Returns the broad error category.
    #[must_use]
    pub fn kind(&self) -> WireErrorKind {
        self.0.kind
    }

    /// Returns the byte offset associated with the failure when applicable.
    #[must_use]
    pub fn offset(&self) -> usize {
        self.0.offset
    }

    /// Returns a human-readable detail message.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at byte {}: {}",
            self.0.kind, self.0.offset, self.0.detail
        )
    }
}

impl std::error::Error for WireError {}

#[cold]
#[inline(never)]
pub(crate) fn err_cold(kind: WireErrorKind, offset: usize, detail: impl Into<String>) -> WireError {
    WireError(Box::new(WireErrorInner {
        kind,
        offset,
        detail: detail.into(),
    }))
}
