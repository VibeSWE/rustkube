//! Cold boxed stream error representation for `kctl-stream`.

use std::fmt;

/// Broad category of a [`StreamError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum StreamErrorKind {
    /// Input ended before a complete header or frame was decoded.
    Truncated,
    /// A streamed frame or entry exceeded the configured maximum size.
    FrameTooLarge,
    /// A frame header used reserved, unknown, or malformed bits.
    InvalidFrame,
    /// A WebSocket opcode was not one of the RFC 6455 data/control opcodes.
    InvalidOpcode,
    /// A Kubernetes channel byte did not map to a known [`crate::ChannelId`].
    InvalidChannel,
    /// A resize channel frame was malformed or carried a non-16-bit dimension.
    InvalidResize,
    /// A JSON payload could not be parsed or violated its expected schema.
    InvalidJson,
    /// A Kubernetes `Status` payload from the error channel was invalid.
    InvalidStatus,
    /// WebSocket handshake key material or an accept token was malformed.
    InvalidHandshake,
    /// A tar header was structurally invalid (bad magic, field, or typeflag).
    InvalidTarHeader,
    /// A tar header checksum did not match its stored value.
    InvalidTarChecksum,
    /// A tar path or link target was absolute, contained `..`, or escaped root.
    InvalidTarPath,
    /// A tar entry used a typeflag not supported by the safe reader.
    UnsupportedTarEntry,
    /// An encoded tar path could not fit the ustar name/prefix fields.
    PathTooLong,
}

impl StreamErrorKind {
    const fn message(self) -> &'static str {
        match self {
            Self::Truncated => "unexpected end of stream input",
            Self::FrameTooLarge => "stream frame exceeds maximum size",
            Self::InvalidFrame => "invalid stream frame",
            Self::InvalidOpcode => "invalid WebSocket opcode",
            Self::InvalidChannel => "invalid Kubernetes channel id",
            Self::InvalidResize => "invalid terminal resize frame",
            Self::InvalidJson => "invalid JSON payload",
            Self::InvalidStatus => "invalid Kubernetes Status payload",
            Self::InvalidHandshake => "invalid WebSocket handshake material",
            Self::InvalidTarHeader => "invalid tar header",
            Self::InvalidTarChecksum => "tar header checksum mismatch",
            Self::InvalidTarPath => "unsafe tar path",
            Self::UnsupportedTarEntry => "unsupported tar entry type",
            Self::PathTooLong => "tar path exceeds ustar field limits",
        }
    }
}

impl fmt::Display for StreamErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

#[derive(Debug)]
struct StreamErrorInner {
    kind: StreamErrorKind,
    offset: usize,
    detail: String,
}

/// Compact boxed stream error (`<= 24 B`) keeping hot `Result` paths small.
#[derive(Debug)]
pub struct StreamError(Box<StreamErrorInner>);

const _: () = assert!(core::mem::size_of::<StreamError>() <= 24);

impl StreamError {
    /// Returns the broad error category.
    #[must_use]
    pub fn kind(&self) -> StreamErrorKind {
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

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at byte {}: {}",
            self.0.kind, self.0.offset, self.0.detail
        )
    }
}

impl std::error::Error for StreamError {}

#[cold]
#[inline(never)]
pub(crate) fn err_cold(
    kind: StreamErrorKind,
    offset: usize,
    detail: impl Into<String>,
) -> StreamError {
    StreamError(Box::new(StreamErrorInner {
        kind,
        offset,
        detail: detail.into(),
    }))
}
