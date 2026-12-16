//! Compact boxed error type (`<= 24 B`, 8 B pointer) and `#[cold] #[inline(never)]`
//! constructors for `rk-cel` (`AGENTS.md` §3(2)).

use std::fmt;

/// Machine-readable error category for CEL compilation and evaluation.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum CelErrorKind {
    /// Lexical or syntactic error in the CEL source text.
    SyntaxError,
    /// Expression source exceeded the configured byte length limit.
    LengthLimitExceeded,
    /// Expression AST or runtime evaluation exceeded the configured nesting depth limit.
    DepthLimitExceeded,
    /// Static type check error or runtime type mismatch.
    TypeError,
    /// Field selection on a closed schema or missing field at runtime.
    UnknownField,
    /// Reference to an undeclared variable, function, or overload.
    UnknownIdentifier,
    /// KEP-2876 static or runtime cost budget exceeded.
    CostBudgetExceeded,
    /// Integer division or modulo by zero.
    DivisionByZero,
    /// Checked integer overflow during arithmetic or negation.
    IntegerOverflow,
    /// List or string index out of bounds, or map key not found.
    IndexOutOfBounds,
    /// Invalid argument passed to a standard library function (regex, quantity, IP, CIDR, URL, duration, timestamp, format).
    InvalidArgument,
    /// Other deterministic runtime evaluation failure.
    RuntimeError,
}

impl CelErrorKind {
    /// Stable diagnostic code string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SyntaxError => "syntax_error",
            Self::LengthLimitExceeded => "length_limit_exceeded",
            Self::DepthLimitExceeded => "depth_limit_exceeded",
            Self::TypeError => "type_error",
            Self::UnknownField => "unknown_field",
            Self::UnknownIdentifier => "unknown_identifier",
            Self::CostBudgetExceeded => "cost_budget_exceeded",
            Self::DivisionByZero => "division_by_zero",
            Self::IntegerOverflow => "integer_overflow",
            Self::IndexOutOfBounds => "index_out_of_bounds",
            Self::InvalidArgument => "invalid_argument",
            Self::RuntimeError => "runtime_error",
        }
    }
}

impl fmt::Display for CelErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Sentinel indicating no source byte offset is attached to a [`CelError`].
const NO_OFFSET: u32 = u32::MAX;

#[derive(Clone, Debug, Eq, PartialEq)]
struct CelErrorInner {
    kind: CelErrorKind,
    offset: u32,
    message: String,
}

/// Compact boxed error returned by CEL compilation and evaluation (`8 B`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CelError(Box<CelErrorInner>);

const _: () = assert!(core::mem::size_of::<CelError>() <= 24);
const _: () = assert!(core::mem::size_of::<CelError>() == core::mem::size_of::<usize>());

impl CelError {
    /// Returns the structured [`CelErrorKind`].
    #[must_use]
    pub fn kind(&self) -> CelErrorKind {
        self.0.kind
    }

    /// Returns the 0-based byte offset into the CEL source, if available.
    #[must_use]
    pub fn offset(&self) -> Option<usize> {
        if self.0.offset == NO_OFFSET {
            None
        } else {
            Some(self.0.offset as usize)
        }
    }

    /// Returns the human-readable diagnostic message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0.message
    }

    /// Returns `true` if this error must NEVER be absorbed by CEL short-circuit
    /// operators (`||`, `&&`, `all`, `exists`).
    #[must_use]
    pub fn is_fatal(&self) -> bool {
        matches!(
            self.0.kind,
            CelErrorKind::CostBudgetExceeded | CelErrorKind::DepthLimitExceeded
        )
    }
}

impl fmt::Display for CelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.kind == CelErrorKind::SyntaxError {
            if self.0.offset != NO_OFFSET {
                return write!(
                    f,
                    "Syntax error: {} (at byte {})",
                    self.0.message, self.0.offset
                );
            }
            return write!(f, "Syntax error: {}", self.0.message);
        }
        if self.0.offset != NO_OFFSET {
            write!(
                f,
                "cel {}: {} (at byte {})",
                self.0.kind, self.0.message, self.0.offset
            )
        } else {
            write!(f, "cel {}: {}", self.0.kind, self.0.message)
        }
    }
}

impl std::error::Error for CelError {}

/// Cold constructor for errors without a byte offset.
#[cold]
#[inline(never)]
pub(crate) fn err_cold(kind: CelErrorKind, msg: &str) -> CelError {
    CelError(Box::new(CelErrorInner {
        kind,
        offset: NO_OFFSET,
        message: msg.to_owned(),
    }))
}

/// Cold constructor for errors with a source byte offset.
#[cold]
#[inline(never)]
pub(crate) fn err_at(kind: CelErrorKind, offset: usize, msg: &str) -> CelError {
    let off = u32::try_from(offset).unwrap_or(NO_OFFSET - 1);
    CelError(Box::new(CelErrorInner {
        kind,
        offset: off,
        message: msg.to_owned(),
    }))
}

/// Cold helper formatting a single-argument diagnostic.
#[cold]
#[inline(never)]
pub(crate) fn err_msg1(kind: CelErrorKind, prefix: &str, detail: &str) -> CelError {
    CelError(Box::new(CelErrorInner {
        kind,
        offset: NO_OFFSET,
        message: format!("{prefix}: {detail}"),
    }))
}

/// Cold helper formatting an offset diagnostic with one detail string.
#[cold]
#[inline(never)]
pub(crate) fn err_at1(kind: CelErrorKind, offset: usize, prefix: &str, detail: &str) -> CelError {
    let off = u32::try_from(offset).unwrap_or(NO_OFFSET - 1);
    CelError(Box::new(CelErrorInner {
        kind,
        offset: off,
        message: format!("{prefix}: {detail}"),
    }))
}

/// Cold helper formatting two detail strings.
#[cold]
#[inline(never)]
pub(crate) fn err_msg2(kind: CelErrorKind, a: &str, b: &str, c: &str) -> CelError {
    CelError(Box::new(CelErrorInner {
        kind,
        offset: NO_OFFSET,
        message: format!("{a}{b}{c}"),
    }))
}

/// Cold helper for KEP-2876 cost budget exhaustion.
#[cold]
#[inline(never)]
pub(crate) fn err_cost_budget(used: u64, budget: u64) -> CelError {
    CelError(Box::new(CelErrorInner {
        kind: CelErrorKind::CostBudgetExceeded,
        offset: NO_OFFSET,
        message: format!("cost {used} exceeds budget {budget}"),
    }))
}

/// Cold helper for KEP-2876 runtime call-cost exhaustion.
#[cold]
#[inline(never)]
pub(crate) fn err_call_cost_limit(used: u64, budget: u64) -> CelError {
    CelError(Box::new(CelErrorInner {
        kind: CelErrorKind::CostBudgetExceeded,
        offset: NO_OFFSET,
        message: format!("call cost exceeds limit: cost {used} exceeds budget {budget}"),
    }))
}

/// Cold helper for depth exhaustion.
#[cold]
#[inline(never)]
pub(crate) fn err_depth_limit(limit: usize) -> CelError {
    CelError(Box::new(CelErrorInner {
        kind: CelErrorKind::DepthLimitExceeded,
        offset: NO_OFFSET,
        message: format!("nesting depth exceeds limit {limit}"),
    }))
}

/// Cold helper for index out of bounds.
#[cold]
#[inline(never)]
pub(crate) fn err_oob(index: i64, len: usize) -> CelError {
    CelError(Box::new(CelErrorInner {
        kind: CelErrorKind::IndexOutOfBounds,
        offset: NO_OFFSET,
        message: format!("index {index} out of bounds for length {len}"),
    }))
}
