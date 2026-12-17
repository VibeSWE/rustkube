//! Parsed template AST nodes shared by the parser and evaluator.

/// One node in a parsed template body.
#[derive(Clone, Debug)]
pub(crate) enum Node {
    /// Literal text emitted verbatim.
    Text(String),
    /// A value-producing or variable-declaring pipeline action.
    Action {
        /// Pipeline inside `{{ ... }}`.
        pipe: Pipeline,
        /// Source offset of the action.
        offset: usize,
    },
    /// `{{if ...}} ... {{else}} ... {{end}}`.
    If {
        /// Condition pipeline (with optional variable declaration).
        cond: Pipeline,
        /// Body executed when the condition is truthy.
        then: Vec<Node>,
        /// Body executed otherwise.
        else_: Vec<Node>,
        /// Source offset of the action.
        offset: usize,
    },
    /// `{{with ...}} ... {{else}} ... {{end}}`.
    With {
        /// Pipeline whose result replaces dot in the body when truthy.
        pipe: Pipeline,
        /// Body executed when the pipeline result is truthy.
        then: Vec<Node>,
        /// Body executed otherwise.
        else_: Vec<Node>,
        /// Source offset of the action.
        offset: usize,
    },
    /// `{{range ...}} ... {{else}} ... {{end}}`.
    Range {
        /// Pipeline producing the array, object, or list to iterate.
        pipe: Pipeline,
        /// Body executed for each element.
        body: Vec<Node>,
        /// Body executed when there are no elements.
        else_: Vec<Node>,
        /// Source offset of the action.
        offset: usize,
    },
    /// `{{template "name" pipeline}}`.
    Template {
        /// Referenced template name.
        name: String,
        /// Optional pipeline providing the invoked template's dot and `$`.
        pipe: Option<Pipeline>,
        /// Source offset of the action.
        offset: usize,
    },
    /// `{{break}}` inside a range body.
    Break {
        /// Source offset of the action.
        offset: usize,
    },
    /// `{{continue}}` inside a range body.
    Continue {
        /// Source offset of the action.
        offset: usize,
    },
}

/// A pipeline of commands separated by `|`, with an optional variable declaration.
#[derive(Clone, Debug)]
pub(crate) struct Pipeline {
    /// Variable names declared (`:=`) or assigned (`=`), without the leading `$`.
    pub(crate) decl: Vec<String>,
    /// `true` when the pipeline used `=` assignment instead of `:=`.
    pub(crate) assign: bool,
    /// Commands evaluated left to right.
    pub(crate) commands: Vec<Command>,
    /// Source offset of the enclosing action.
    pub(crate) offset: usize,
}

/// One command: a function call or a value expression with arguments.
#[derive(Clone, Debug)]
pub(crate) struct Command {
    /// Command operand followed by argument operands.
    pub(crate) args: Vec<Operand>,
}

/// One operand of a command.
#[derive(Clone, Debug)]
pub(crate) enum Operand {
    /// Current dot (`.`).
    Dot,
    /// A named variable (`$name`) or root variable (`$` when the name is empty).
    Var(String),
    /// Field access on a base operand (`.name`).
    Field {
        /// Receiver operand.
        base: Box<Operand>,
        /// Field name.
        name: String,
    },
    /// A literal value.
    Literal(Literal),
    /// A built-in function referenced as a value.
    Func(crate::builtins::Builtin),
    /// A parenthesized sub-pipeline.
    Paren(Box<Pipeline>),
}

/// Literal constants in template expressions.
#[derive(Clone, Debug)]
pub(crate) enum Literal {
    /// String constant (double-quoted or raw).
    Str(String),
    /// Signed 64-bit integer constant.
    Int(i64),
    /// Floating-point constant.
    Float(f64),
    /// Boolean constant.
    Bool(bool),
    /// `nil` constant.
    Nil,
}
