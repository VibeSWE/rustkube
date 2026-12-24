//! cel-go compatible type-check diagnostics.
//!
//! Kubernetes publishes the type-check result of every
//! `ValidatingAdmissionPolicy` expression in `status.typeChecking`
//! (`expressionWarnings[].warning`); the text is cel-go's
//! `Issues.String()`. [`check_diagnostics`] is a separate entry point from
//! [`crate::CompiledProgram::compile`]: it parses with a per-node source
//! offset table, type checks in a collecting mode (every node-local error is
//! recorded and the node typed `dyn`, so errors do not cascade), and renders
//! the issues byte-for-byte as cel-go does (location, source snippet and
//! caret line, location order, at most 100 issues). Compilation and evaluation
//! never take this path.
//!
//! Object types render with the name [`crate::ObjectSchema::with_type_name`]
//! gave them (see [`CelType::assign_type_names`]), else as `object`.

use crate::error::CelError;
use crate::parser::parse_expr_with_offsets;
use crate::program::CompileConfig;
use crate::schema::CelType;
use crate::suggest::suggestion_suffix;
use crate::typecheck::{CompileEnv, typecheck_collect};

/// cel-go `common.maxErrorsToReport`.
const MAX_ERRORS_TO_REPORT: usize = 100;
/// cel-go `common.maxSnippetLength` (bytes).
const MAX_SNIPPET_LENGTH: usize = 16384;

/// One type-check issue of an expression.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CelDiagnostic {
    /// Byte offset in the source of the token cel-go reports the issue at.
    pub offset: usize,
    /// cel-go's message, e.g. `undefined field 'x'`.
    pub message: String,
}

/// The type-check issues of one expression.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CelDiagnostics {
    source: String,
    issues: Vec<CelDiagnostic>,
    output_type: CelType,
}

impl CelDiagnostics {
    /// `true` when the expression type checked cleanly.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.issues.is_empty()
    }

    /// The issues, in check order.
    #[must_use]
    pub fn issues(&self) -> &[CelDiagnostic] {
        &self.issues
    }

    /// The expression's type after a clean check (cel-go `Ast.OutputType`),
    /// `None` when there are issues.
    #[must_use]
    pub fn output_type(&self) -> Option<&CelType> {
        self.issues.is_empty().then_some(&self.output_type)
    }

    /// The issues rendered exactly as cel-go's `Issues.String()`
    /// (`common.Errors.ToDisplayString`): each as
    /// `ERROR: <input>:LINE:COL: MESSAGE` plus the source line and a caret
    /// line, sorted by location, joined by `\n`, at most 100 of them.
    #[must_use]
    pub fn to_celgo_string(&self) -> String {
        self.to_celgo_string_within(usize::MAX).unwrap_or_default()
    }

    /// [`Self::to_celgo_string`], or `None` as soon as the rendering grows
    /// past `max_bytes` (checked after each issue, so at most one issue's
    /// rendering is built beyond the bound: its message plus a source line
    /// and caret line, each limited by cel-go's 16384-byte snippet cap).
    #[must_use]
    pub fn to_celgo_string_within(&self, max_bytes: usize) -> Option<String> {
        let mut shown: Vec<(usize, usize, &str)> = self
            .issues
            .iter()
            .take(MAX_ERRORS_TO_REPORT)
            .map(|d| {
                let (line, col) = location(&self.source, d.offset);
                (line, col, d.message.as_str())
            })
            .collect();
        shown.sort_by_key(|&(line, col, _)| (line, col));
        let mut out = String::new();
        for (i, (line, col, message)) in shown.into_iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            write_issue(&mut out, &self.source, line, col, message);
            if out.len() > max_bytes {
                return None;
            }
        }
        if self.issues.len() > MAX_ERRORS_TO_REPORT {
            out.push('\n');
            out.push_str(&(self.issues.len() - MAX_ERRORS_TO_REPORT).to_string());
            out.push_str(" more errors were truncated");
        }
        (out.len() <= max_bytes).then_some(out)
    }
}

/// Type checks `source` in `env` the way cel-go's checker does and returns
/// every issue (empty after a clean check).
///
/// # Errors
/// A syntax error, or a source / depth / node limit of `config`; an
/// expression that does not parse has no type-check result.
pub fn check_diagnostics(
    source: &str,
    env: &CompileEnv,
    config: &CompileConfig,
) -> Result<CelDiagnostics, CelError> {
    let (arena, offsets) = parse_expr_with_offsets(
        source,
        config.max_expr_bytes,
        config.max_ast_depth,
        config.max_ast_nodes,
        env.allows_cel_bind(),
    )?;
    let (issues, output_type) = typecheck_collect(&arena, env, config.max_ast_depth, offsets)?;
    let issues = issues
        .into_iter()
        .map(|(offset, message)| CelDiagnostic { offset, message })
        .collect();
    Ok(CelDiagnostics {
        source: source.to_owned(),
        issues,
        output_type,
    })
}

/// cel-go location of a byte offset: 1-based line and 0-based column, both
/// counted in code points, lines split at `\n` only.
fn location(source: &str, offset: usize) -> (usize, usize) {
    let mut line = 1;
    let mut col = 0;
    for (i, c) in source.char_indices() {
        if i >= offset {
            break;
        }
        if c == '\n' {
            line += 1;
            col = 0;
        } else {
            col += 1;
        }
    }
    (line, col)
}

/// cel-go `common.Error.ToDisplayString`.
fn write_issue(out: &mut String, source: &str, line: usize, col: usize, message: &str) {
    out.push_str("ERROR: <input>:");
    out.push_str(&line.to_string());
    out.push(':');
    out.push_str(&(col + 1).to_string());
    out.push_str(": ");
    out.push_str(message);
    if source.is_empty() {
        return;
    }
    let Some(snippet) = source.split('\n').nth(line.saturating_sub(1)) else {
        return;
    };
    if snippet.len() > MAX_SNIPPET_LENGTH {
        return;
    }
    let snippet = snippet.replace('\t', " ");
    out.push_str("\n | ");
    out.push_str(&snippet);
    out.push_str("\n | ");
    let mut chars = snippet.chars();
    for _ in 0..col {
        let Some(c) = chars.next() else {
            break;
        };
        out.push(if c.len_utf8() > 1 { '\u{ff0e}' } else { '.' });
    }
    out.push(match chars.next() {
        Some(c) if c.len_utf8() > 1 => '\u{ff3e}',
        _ => '^',
    });
}

/// cel-go `FormatCELType` rendering of a checked type.
pub(crate) fn celgo_type_name(t: &CelType) -> String {
    let mut out = String::new();
    write_type(&mut out, t);
    out
}

fn write_type(out: &mut String, t: &CelType) {
    match t {
        CelType::Dyn | CelType::IntOrString => out.push_str("dyn"),
        CelType::Null => out.push_str("null"),
        CelType::Bool => out.push_str("bool"),
        CelType::Int => out.push_str("int"),
        CelType::Uint => out.push_str("uint"),
        CelType::Double => out.push_str("double"),
        CelType::String { .. } => out.push_str("string"),
        CelType::Bytes { .. } => out.push_str("bytes"),
        CelType::Duration => out.push_str("duration"),
        CelType::Timestamp => out.push_str("timestamp"),
        CelType::Quantity => out.push_str("kubernetes.Quantity"),
        CelType::Semver => out.push_str("kubernetes.Semver"),
        CelType::Url => out.push_str("kubernetes.URL"),
        CelType::Ip => out.push_str("net.IP"),
        CelType::Cidr => out.push_str("net.CIDR"),
        CelType::Format => out.push_str("kubernetes.NamedFormat"),
        CelType::Type => out.push_str("type"),
        CelType::Optional(inner) => {
            out.push_str("optional_type(");
            write_type(out, inner);
            out.push(')');
        }
        CelType::List(ls) => {
            out.push_str("list(");
            write_type(out, &ls.elem);
            out.push(')');
        }
        CelType::Map(ms) => {
            out.push_str("map(");
            write_type(out, &ms.key);
            out.push_str(", ");
            write_type(out, &ms.value);
            out.push(')');
        }
        CelType::Object(obj) => out.push_str(obj.type_name().unwrap_or("object")),
    }
}

/// cel-go `isAssignable` between two operand types of a type-parameterised
/// overload (`_==_`, `_!=_`, `_?_:_`, `@in`, `_+_` on lists) or of aggregate
/// literal entries: `dyn` matches anything, `null` matches message-like types
/// (schema objects, timestamps, durations and the Kubernetes object types),
/// and otherwise the kinds and type parameters must agree.
pub(crate) fn celgo_assignable(a: &CelType, b: &CelType) -> bool {
    match (a, b) {
        (CelType::Dyn | CelType::IntOrString, _)
        | (_, CelType::Dyn | CelType::IntOrString)
        | (CelType::Null, CelType::Null)
        | (CelType::String { .. }, CelType::String { .. })
        | (CelType::Bytes { .. }, CelType::Bytes { .. }) => true,
        (CelType::Null, other) | (other, CelType::Null) => matches!(
            other,
            CelType::Object(_)
                | CelType::Timestamp
                | CelType::Duration
                | CelType::Quantity
                | CelType::Semver
                | CelType::Url
                | CelType::Format
        ),
        (CelType::Optional(x), CelType::Optional(y)) => celgo_assignable(x, y),
        (CelType::List(x), CelType::List(y)) => celgo_assignable(&x.elem, &y.elem),
        (CelType::Map(x), CelType::Map(y)) => {
            celgo_assignable(&x.key, &y.key) && celgo_assignable(&x.value, &y.value)
        }
        _ => a == b,
    }
}

/// cel-go `Type.IsEquivalentType` (exact type equality, used by the
/// homogeneous aggregate literal validator).
pub(crate) fn celgo_equivalent(a: &CelType, b: &CelType) -> bool {
    match (a, b) {
        (CelType::Object(x), CelType::Object(y)) => x == y,
        _ => celgo_type_name(a) == celgo_type_name(b),
    }
}

/// `undeclared reference to 'NAME'`, with cel-go's hint when `env` declares
/// something alike (` (did you mean 'OTHER'?)`).
pub(crate) fn msg_undeclared(name: &str, env: &CompileEnv) -> String {
    let hint = suggestion_suffix(name, env).unwrap_or_default();
    format!("undeclared reference to '{name}'{hint}")
}

/// [`msg_undeclared`] for a dotted name, which cel-go reports as a whole only
/// when its catalog has the name or something alike.
pub(crate) fn msg_undeclared_qualified(name: &str, env: &CompileEnv) -> Option<String> {
    let hint = suggestion_suffix(name, env)?;
    Some(format!("undeclared reference to '{name}'{hint}"))
}

/// `undefined field 'NAME'`.
pub(crate) fn msg_undefined_field(name: &str) -> String {
    format!("undefined field '{name}'")
}

/// `type 'T' does not support field selection`.
pub(crate) fn msg_unselectable(t: &CelType) -> String {
    format!(
        "type '{}' does not support field selection",
        celgo_type_name(t)
    )
}

/// `expected type 'E' but found 'A'`.
pub(crate) fn msg_expected_type(expected: &CelType, actual: &CelType) -> String {
    format!(
        "expected type '{}' but found '{}'",
        celgo_type_name(expected),
        celgo_type_name(actual)
    )
}

/// `expression of type 'T' cannot be range of a comprehension (must be list, map, or dynamic)`.
pub(crate) fn msg_not_a_range(t: &CelType) -> String {
    format!(
        "expression of type '{}' cannot be range of a comprehension (must be list, map, or dynamic)",
        celgo_type_name(t)
    )
}

/// `found no matching overload for 'FN' applied to '(A, B)'`, or for a
/// receiver call `'FN' applied to 'R.(A, B)'`.
pub(crate) fn msg_no_overload(func: &str, receiver: Option<&CelType>, args: &[CelType]) -> String {
    let mut sig = String::new();
    if let Some(r) = receiver {
        write_type(&mut sig, r);
        sig.push('.');
    }
    sig.push('(');
    for (i, a) in args.iter().enumerate() {
        if i > 0 {
            sig.push_str(", ");
        }
        write_type(&mut sig, a);
    }
    sig.push(')');
    format!("found no matching overload for '{func}' applied to '{sig}'")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn diags(source: &str, issues: &[(usize, &str)]) -> CelDiagnostics {
        CelDiagnostics {
            source: source.to_owned(),
            issues: issues
                .iter()
                .map(|&(offset, m)| CelDiagnostic {
                    offset,
                    message: m.to_owned(),
                })
                .collect(),
            output_type: CelType::Dyn,
        }
    }

    #[test]
    fn renders_like_celgo_display_string() {
        let d = diags("a.b > 'x'\n\tc.d == 1", &[(14, "second"), (4, "first")]);
        assert_eq!(
            d.to_celgo_string(),
            "ERROR: <input>:1:5: first\n | a.b > 'x'\n | ....^\n\
             ERROR: <input>:2:5: second\n |  c.d == 1\n | ....^"
        );
    }

    #[test]
    fn wide_runes_use_fullwidth_dots_and_caret() {
        let src = "'é' + ü";
        let d = diags(src, &[(src.find('ü').unwrap_or(0), "m")]);
        assert_eq!(
            d.to_celgo_string(),
            "ERROR: <input>:1:7: m\n | 'é' + ü\n | .\u{ff0e}....\u{ff3e}"
        );
    }

    #[test]
    fn truncates_after_one_hundred_issues() {
        let issues: Vec<(usize, &str)> = (0..102).map(|_| (0, "m")).collect();
        let s = diags("x", &issues).to_celgo_string();
        assert_eq!(s.matches("ERROR: ").count(), 100);
        assert!(s.ends_with("\n2 more errors were truncated"), "{s}");
    }
}
