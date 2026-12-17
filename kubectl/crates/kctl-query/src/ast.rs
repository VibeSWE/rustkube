//! Compiled AST for Kubernetes `jsonpath` templates and path expressions.

/// One part of a compiled template expression.
#[derive(Debug, Clone)]
pub(crate) enum Part {
    /// Literal text emitted verbatim.
    Literal(String),
    /// A path expression whose selected nodes are space-joined.
    Expr(PathExpr),
    /// A `{range <source>}...{end}` loop evaluated from each selected node.
    Range {
        /// Path expression selecting the range items.
        source: PathExpr,
        /// Template parts executed for each range item.
        body: Vec<Part>,
    },
}

/// Where a path starts evaluating.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum PathRoot {
    /// The document root (`$`).
    Root,
    /// The current context node (`.`, `@`, or a leading bracket).
    Current,
}

/// A compiled path expression: a root plus an ordered list of steps.
#[derive(Debug, Clone)]
pub(crate) struct PathExpr {
    /// Root node selector.
    pub(crate) root: PathRoot,
    /// Ordered traversal steps.
    pub(crate) steps: Vec<Step>,
}

/// One step in a compiled path expression.
#[derive(Debug, Clone)]
pub(crate) enum Step {
    /// Object field selection (`.name`, `['key']`, or an escaped dotted field).
    Field(String),
    /// Array or object wildcard (`[*]` or `.*`).
    Wildcard,
    /// Signed array index (`[0]`, `[-1]`).
    Index(i64),
    /// Array slice (`[start:end:step]`).
    Slice(SliceSpec),
    /// Recursive descent selecting a field anywhere in the subtree (`..name`).
    RecursiveField(String),
    /// Recursive descent selecting all descendant values (`..*`).
    RecursiveWildcard,
    /// Filter expression (`[?(@.field=="value")]`).
    Filter(Box<FilterExpr>),
}

/// Bounds and step of an array slice.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct SliceSpec {
    /// Optional inclusive start index (negative counts from the end).
    pub(crate) start: Option<i64>,
    /// Optional exclusive end index (negative counts from the end).
    pub(crate) end: Option<i64>,
    /// Optional stride (must be positive when present).
    pub(crate) step: Option<i64>,
}

/// Boolean filter expression attached to a path step.
#[derive(Debug, Clone)]
pub(crate) enum FilterExpr {
    /// Logical OR of two filters.
    Or(Box<FilterExpr>, Box<FilterExpr>),
    /// Logical AND of two filters.
    And(Box<FilterExpr>, Box<FilterExpr>),
    /// Logical NOT of a filter.
    Not(Box<FilterExpr>),
    /// Binary comparison of two operands.
    Compare {
        /// Left operand.
        left: Operand,
        /// Comparison operator.
        op: CompareOp,
        /// Right operand.
        right: Operand,
    },
    /// Existence/truthiness test of one operand.
    Truthy(Operand),
}

/// Operand accepted by a filter expression.
#[derive(Debug, Clone)]
pub(crate) enum Operand {
    /// A path evaluated relative to the filter candidate.
    Path(PathExpr),
    /// A literal scalar value.
    Literal(LiteralValue),
}

/// Literal scalar value inside a filter expression.
#[derive(Debug, Clone)]
pub(crate) enum LiteralValue {
    /// String literal.
    Str(String),
    /// Signed integer literal.
    Int(i64),
    /// Floating-point literal.
    Float(f64),
    /// Boolean literal.
    Bool(bool),
    /// Null literal.
    Null,
}

/// Binary comparison operator in a filter expression.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum CompareOp {
    /// Equality (`==`).
    Eq,
    /// Inequality (`!=`).
    Ne,
    /// Less than (`<`).
    Lt,
    /// Less than or equal (`<=`).
    Le,
    /// Greater than (`>`).
    Gt,
    /// Greater than or equal (`>=`).
    Ge,
}
