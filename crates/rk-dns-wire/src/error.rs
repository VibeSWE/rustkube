//! Compact boxed error type (`8 B`) with `#[cold] #[inline(never)]` constructors.

use core::fmt;

/// Machine-readable category for [`DnsError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum DnsErrorKind {
    /// Incoming packet was shorter than the 12-byte DNS header.
    TruncatedHeader = 1,
    /// Packet had `QR = 1` (response) where a query was expected.
    NotAQuery = 2,
    /// Domain name wire encoding was malformed (bad label length or truncated).
    InvalidName = 3,
    /// RFC 1035 label compression pointer formed a cycle or exceeded jump limits.
    CompressionLoop = 4,
    /// Decoded domain name exceeded RFC 1035's 255-byte wire limit.
    NameTooLong = 5,
    /// Question section was missing, truncated, or had unsupported count.
    MalformedQuestion = 6,
    /// EDNS0 OPT pseudo-RR or additional section was malformed.
    MalformedOpt = 7,
    /// Caller-supplied output buffer was too small for the DNS frame.
    BufferTooSmall = 8,
    /// Catalog builder received invalid configuration or record input.
    InvalidCatalogInput = 9,
    /// Underlying socket / OS I/O error.
    Io = 10,
}

const _: () = assert!(core::mem::size_of::<DnsErrorKind>() == 1);

#[derive(Debug)]
struct DnsErrorInner {
    kind: DnsErrorKind,
    detail: String,
    io_source: Option<std::io::Error>,
}

/// Compact `8 B` boxed error returned by `rk-dns-wire` APIs.
#[derive(Debug)]
pub struct DnsError(Box<DnsErrorInner>);

const _: () = assert!(core::mem::size_of::<DnsError>() <= 24);
const _: () = assert!(core::mem::size_of::<DnsError>() == core::mem::size_of::<usize>());

impl DnsError {
    /// Constructs a new boxed error off the hot path.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn new(kind: DnsErrorKind, detail: impl Into<String>) -> Self {
        Self(Box::new(DnsErrorInner {
            kind,
            detail: detail.into(),
            io_source: None,
        }))
    }

    /// Constructs a boxed I/O error off the hot path.
    #[cold]
    #[inline(never)]
    #[must_use]
    pub fn io(context: &'static str, source: std::io::Error) -> Self {
        Self(Box::new(DnsErrorInner {
            kind: DnsErrorKind::Io,
            detail: format!("{context}: {source}"),
            io_source: Some(source),
        }))
    }

    /// Returns the error category.
    #[inline]
    #[must_use]
    pub fn kind(&self) -> DnsErrorKind {
        self.0.kind
    }

    /// Returns the human-readable detail string.
    #[inline]
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.0.kind, self.0.detail)
    }
}

impl std::error::Error for DnsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0
            .io_source
            .as_ref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

impl From<std::io::Error> for DnsError {
    #[cold]
    #[inline(never)]
    fn from(source: std::io::Error) -> Self {
        Self::io("dns io", source)
    }
}
