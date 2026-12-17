//! Cold boxed error representation for `kctl-table`.

use std::fmt;

/// Broad category of a [`TableError`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum TableErrorKind {
    /// A quantity string was malformed, negative, or had an unknown suffix.
    InvalidQuantity,
    /// A quantity magnitude or numeric intermediate exceeded supported range.
    QuantityOverflow,
}

impl TableErrorKind {
    const fn message(self) -> &'static str {
        match self {
            Self::InvalidQuantity => "invalid quantity",
            Self::QuantityOverflow => "quantity out of range",
        }
    }
}

impl fmt::Display for TableErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

#[derive(Debug)]
struct TableErrorInner {
    kind: TableErrorKind,
    detail: String,
}

/// Compact boxed table/quantity error (`<= 24 B`) keeping hot `Result` paths small.
#[derive(Debug)]
pub struct TableError(Box<TableErrorInner>);

const _: () = assert!(core::mem::size_of::<TableError>() <= 24);

impl TableError {
    /// Returns the broad error category.
    #[must_use]
    pub fn kind(&self) -> TableErrorKind {
        self.0.kind
    }

    /// Returns a human-readable detail message.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0.detail
    }
}

impl fmt::Display for TableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.kind, self.0.detail)
    }
}

impl std::error::Error for TableError {}

#[cold]
#[inline(never)]
pub(crate) fn err_cold(kind: TableErrorKind, detail: impl Into<String>) -> TableError {
    TableError(Box::new(TableErrorInner {
        kind,
        detail: detail.into(),
    }))
}
