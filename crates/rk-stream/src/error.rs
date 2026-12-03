//! Crate-wide error type.

use core::fmt;
use std::io;

/// Errors produced by the SPDY/3.1 session, the WebSocket codec and the channel adapters.
///
/// The type is `Clone` so a single connection-level failure can be fanned out to every
/// stream handle that is parked on the connection.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The underlying transport failed.
    Io(io::ErrorKind),
    /// The peer violated the wire protocol.
    Protocol(&'static str),
    /// A frame or message exceeded the configured bound.
    FrameTooLarge {
        /// Announced length.
        len: usize,
        /// Configured maximum.
        max: usize,
    },
    /// A compressed SPDY header block could not be decoded.
    HeaderBlock(&'static str),
    /// The stream was reset with the given SPDY `RST_STREAM` status code.
    StreamReset(u32),
    /// Write attempted after the local half of the stream was closed.
    StreamClosed,
    /// The connection is gone (EOF, I/O error or local shutdown).
    ConnectionClosed,
    /// The peer sent `GOAWAY`; no new streams may be opened.
    GoneAway,
    /// No mutually supported subprotocol / stream protocol.
    UnsupportedProtocol,
    /// A channel id that the negotiated protocol does not define.
    InvalidChannel(u8),
    /// A JSON payload (resize / status) was malformed.
    Json,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(kind) => write!(f, "transport error: {kind}"),
            Self::Protocol(what) => write!(f, "protocol error: {what}"),
            Self::FrameTooLarge { len, max } => {
                write!(f, "frame of {len} bytes exceeds limit {max}")
            }
            Self::HeaderBlock(what) => write!(f, "invalid SPDY header block: {what}"),
            Self::StreamReset(status) => write!(f, "stream reset by RST_STREAM status {status}"),
            Self::StreamClosed => f.write_str("stream closed for writing"),
            Self::ConnectionClosed => f.write_str("connection closed"),
            Self::GoneAway => f.write_str("peer sent GOAWAY"),
            Self::UnsupportedProtocol => f.write_str("no mutually supported stream protocol"),
            Self::InvalidChannel(ch) => write!(f, "invalid channel id {ch}"),
            Self::Json => f.write_str("malformed JSON channel payload"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::Io(err.kind())
    }
}

impl From<Error> for io::Error {
    fn from(err: Error) -> Self {
        let kind = match err {
            Error::Io(kind) => kind,
            Error::ConnectionClosed | Error::GoneAway => io::ErrorKind::ConnectionAborted,
            Error::StreamReset(_) => io::ErrorKind::ConnectionReset,
            Error::StreamClosed => io::ErrorKind::BrokenPipe,
            _ => io::ErrorKind::InvalidData,
        };
        io::Error::new(kind, err)
    }
}

/// Convenience alias.
pub type Result<T, E = Error> = core::result::Result<T, E>;
