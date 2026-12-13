//! Pre-compiled Kubernetes CRD JSONPath expressions for `subresources.scale`
//! and `additionalPrinterColumns`, evaluating directly over [`rk_dyndoc::DynDoc`].

use rk_dyndoc::{DynDoc, ValueRef};

use crate::error::{SchemaError, SchemaErrorKind, schema_err};
use crate::props::{PrinterColumnSpec, ScaleSubresourceSpec};

/// Literal filter value in `[?(@.field==<lit>)]` / `[?(@.field!=<lit>)]`.
#[derive(Clone, Debug, Eq, PartialEq)]
enum FilterLiteral {
    Str(String),
    Int(i64),
    Bool(bool),
    Null,
}

/// Comparison operator inside a JSONPath filter clause.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum FilterCmp {
    Eq,
    Ne,
}

/// Single comparison clause `@.<field> (== | !=) <literal>`.
#[derive(Clone, Debug, Eq, PartialEq)]
struct FilterClause {
    field: String,
    cmp: FilterCmp,
    value: FilterLiteral,
}

/// Compiled single navigation step in a Kubernetes CRD JSONPath expression.
#[derive(Clone, Debug, Eq, PartialEq)]
enum PathOp {
    Field(String),
    Index(usize),
    Wildcard,
    /// Conjunctive (`&&`) filter over array elements.
    Filter(Vec<FilterClause>),
}

/// Immutable, pre-compiled Kubernetes CRD JSONPath expression.
///
/// Supports dot fields (`.spec.replicas`), escaped dots in unquoted field names
/// (`.metadata.annotations.app\.kubernetes\.io/name`), quoted fields
/// (`['app.kubernetes.io/name']`), array indices (`[0]`), wildcards (`[*]`),
/// and filters (`[?(@.type=="Ready" && @.status!="Unknown")]`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompiledJsonPath {
    raw: String,
    ops: Vec<PathOp>,
}

impl CompiledJsonPath {
    /// Compiles a Kubernetes CRD JSONPath expression.
    pub fn compile(expr: &str) -> Result<Self, SchemaError> {
        let trimmed = expr.trim();
        let bytes = trimmed.as_bytes();
        let mut pos = 0usize;

        if bytes.get(pos) == Some(&b'$') {
            pos += 1;
        }
        if bytes.get(pos) != Some(&b'.') {
            return Err(schema_err(
                SchemaErrorKind::InvalidJsonPath,
                trimmed,
                "CRD JSONPath must start with '.'",
            ));
        }

        let mut ops = Vec::new();
        while pos < bytes.len() {
            match bytes.get(pos) {
                Some(&b'.') => {
                    pos += 1;
                    if pos >= bytes.len() {
                        if ops.is_empty() {
                            break;
                        }
                        return Err(schema_err(
                            SchemaErrorKind::InvalidJsonPath,
                            trimmed,
                            "trailing '.' in JSONPath",
                        ));
                    }
                    if bytes.get(pos) == Some(&b'[') {
                        continue;
                    }
                    let field = parse_unquoted_field(trimmed, bytes, &mut pos)?;
                    if field.is_empty() {
                        return Err(schema_err(
                            SchemaErrorKind::InvalidJsonPath,
                            trimmed,
                            "empty field name in JSONPath",
                        ));
                    }
                    ops.push(PathOp::Field(field));
                }
                Some(&b'[') => {
                    pos += 1;
                    ops.push(parse_bracket_op(trimmed, bytes, &mut pos)?);
                }
                _ => {
                    return Err(schema_err(
                        SchemaErrorKind::InvalidJsonPath,
                        trimmed,
                        format!("unexpected character at byte {pos} in JSONPath"),
                    ));
                }
            }
        }

        Ok(Self {
            raw: trimmed.to_owned(),
            ops,
        })
    }

    /// Returns the original normalized JSONPath expression string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Evaluates this JSONPath over `doc` and returns the first matching [`ValueRef`].
    ///
    /// Performs zero heap allocations for simple non-wildcard, non-filter paths; for
    /// filter and wildcard paths, checks subsequent matches if an earlier match lacks
    /// a downstream child field.
    #[must_use]
    pub fn eval_first<'a>(&self, doc: &'a DynDoc) -> Option<ValueRef<'a>> {
        // Fast path: no wildcards or filters -> direct single-cursor walk with 0 allocations.
        if !self
            .ops
            .iter()
            .any(|op| matches!(op, PathOp::Wildcard | PathOp::Filter(_)))
        {
            let mut cur = doc.root_ref();
            for op in &self.ops {
                cur = step_single(cur, op)?;
            }
            return Some(cur);
        }
        self.eval_all(doc).into_iter().next()
    }

    /// Evaluates this JSONPath over `doc` and returns all matching [`ValueRef`]s.
    #[must_use]
    pub fn eval_all<'a>(&self, doc: &'a DynDoc) -> Vec<ValueRef<'a>> {
        let mut current = vec![doc.root_ref()];
        let mut next = Vec::new();
        for op in &self.ops {
            next.clear();
            for &val in &current {
                match op {
                    PathOp::Field(k) => {
                        if let Some(child) = val.field(k) {
                            next.push(child);
                        }
                    }
                    PathOp::Index(idx) => {
                        if let Some(child) = val.index(*idx) {
                            next.push(child);
                        }
                    }
                    PathOp::Wildcard => {
                        for elem in val.array_iter() {
                            next.push(elem);
                        }
                    }
                    PathOp::Filter(clauses) => {
                        for elem in val.array_iter() {
                            if elem_matches_clauses(elem, clauses) {
                                next.push(elem);
                            }
                        }
                    }
                }
            }
            std::mem::swap(&mut current, &mut next);
            if current.is_empty() {
                break;
            }
        }
        current
    }
}

fn step_single<'a>(cur: ValueRef<'a>, op: &PathOp) -> Option<ValueRef<'a>> {
    match op {
        PathOp::Field(k) => cur.field(k),
        PathOp::Index(idx) => cur.index(*idx),
        PathOp::Filter(clauses) => cur
            .array_iter()
            .find(|&elem| elem_matches_clauses(elem, clauses)),
        PathOp::Wildcard => cur.array_iter().next(),
    }
}

fn elem_matches_clauses(elem: ValueRef<'_>, clauses: &[FilterClause]) -> bool {
    clauses.iter().all(|c| {
        let Some(v) = elem.field(&c.field) else {
            return false;
        };
        let eq = matches_filter(v, &c.value);
        match c.cmp {
            FilterCmp::Eq => eq,
            FilterCmp::Ne => !eq,
        }
    })
}

fn matches_filter(val: ValueRef<'_>, lit: &FilterLiteral) -> bool {
    match lit {
        FilterLiteral::Str(s) => val.as_str() == Some(s.as_str()),
        FilterLiteral::Int(n) => val.as_i64() == Some(*n),
        FilterLiteral::Bool(b) => val.as_bool() == Some(*b),
        FilterLiteral::Null => val.is_null(),
    }
}

fn parse_unquoted_field(expr: &str, bytes: &[u8], pos: &mut usize) -> Result<String, SchemaError> {
    let mut out = String::new();
    while let Some(&b) = bytes.get(*pos) {
        if b == b'.' || b == b'[' {
            break;
        }
        if b == b'\\' {
            *pos += 1;
            let Some(&next) = bytes.get(*pos) else {
                return Err(schema_err(
                    SchemaErrorKind::InvalidJsonPath,
                    expr,
                    "unterminated backslash escape in JSONPath field",
                ));
            };
            out.push(char::from(next));
            *pos += 1;
        } else {
            let rest = expr.get(*pos..).unwrap_or("");
            let Some(ch) = rest.chars().next() else {
                break;
            };
            out.push(ch);
            *pos += ch.len_utf8();
        }
    }
    Ok(out)
}

fn parse_bracket_op(expr: &str, bytes: &[u8], pos: &mut usize) -> Result<PathOp, SchemaError> {
    match bytes.get(*pos) {
        Some(&b'*') => {
            *pos += 1;
            expect_byte(bytes, pos, b']', expr)?;
            Ok(PathOp::Wildcard)
        }
        Some(&quote @ (b'\'' | b'"')) => {
            let s = parse_quoted(expr, bytes, pos, quote)?;
            expect_byte(bytes, pos, b']', expr)?;
            Ok(PathOp::Field(s))
        }
        Some(b'0'..=b'9') => {
            let start = *pos;
            while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
                *pos += 1;
            }
            let raw = expr.get(start..*pos).unwrap_or("");
            expect_byte(bytes, pos, b']', expr)?;
            let idx = raw.parse::<usize>().map_err(|_err| {
                schema_err(
                    SchemaErrorKind::InvalidJsonPath,
                    expr,
                    "array index out of range",
                )
            })?;
            Ok(PathOp::Index(idx))
        }
        Some(&b'?') => parse_filter_op(expr, bytes, pos),
        _ => Err(schema_err(
            SchemaErrorKind::InvalidJsonPath,
            expr,
            "invalid bracket expression in JSONPath",
        )),
    }
}

fn parse_filter_op(expr: &str, bytes: &[u8], pos: &mut usize) -> Result<PathOp, SchemaError> {
    *pos += 1; // '?'
    expect_byte(bytes, pos, b'(', expr)?;
    let mut clauses = Vec::new();
    loop {
        skip_spaces(bytes, pos);
        clauses.push(parse_filter_clause(expr, bytes, pos)?);
        skip_spaces(bytes, pos);
        if bytes.get(*pos) == Some(&b'&') && bytes.get(*pos + 1) == Some(&b'&') {
            *pos += 2;
            continue;
        }
        break;
    }
    expect_byte(bytes, pos, b')', expr)?;
    expect_byte(bytes, pos, b']', expr)?;
    Ok(PathOp::Filter(clauses))
}

fn parse_filter_clause(
    expr: &str,
    bytes: &[u8],
    pos: &mut usize,
) -> Result<FilterClause, SchemaError> {
    expect_byte(bytes, pos, b'@', expr)?;
    expect_byte(bytes, pos, b'.', expr)?;
    let start = *pos;
    while let Some(&b) = bytes.get(*pos) {
        if matches!(b, b'=' | b'!' | b' ') {
            break;
        }
        *pos += 1;
    }
    let field = expr.get(start..*pos).unwrap_or("");
    if field.is_empty() {
        return Err(schema_err(
            SchemaErrorKind::InvalidJsonPath,
            expr,
            "empty filter field name",
        ));
    }
    skip_spaces(bytes, pos);
    let cmp = match (bytes.get(*pos), bytes.get(*pos + 1)) {
        (Some(&b'='), Some(&b'=')) => {
            *pos += 2;
            FilterCmp::Eq
        }
        (Some(&b'!'), Some(&b'=')) => {
            *pos += 2;
            FilterCmp::Ne
        }
        _ => {
            return Err(schema_err(
                SchemaErrorKind::InvalidJsonPath,
                expr,
                format!("expected '==' or '!=' at byte {}", *pos),
            ));
        }
    };
    skip_spaces(bytes, pos);

    let value = match bytes.get(*pos) {
        Some(&quote @ (b'\'' | b'"')) => FilterLiteral::Str(parse_quoted(expr, bytes, pos, quote)?),
        _ => {
            let lit_start = *pos;
            while let Some(&b) = bytes.get(*pos) {
                if matches!(b, b')' | b' ' | b'&') {
                    break;
                }
                *pos += 1;
            }
            let raw = expr.get(lit_start..*pos).unwrap_or("");
            if raw == "true" {
                FilterLiteral::Bool(true)
            } else if raw == "false" {
                FilterLiteral::Bool(false)
            } else if raw == "null" {
                FilterLiteral::Null
            } else if let Ok(n) = raw.parse::<i64>() {
                FilterLiteral::Int(n)
            } else {
                return Err(schema_err(
                    SchemaErrorKind::InvalidJsonPath,
                    expr,
                    format!("unsupported filter literal {raw:?}"),
                ));
            }
        }
    };

    Ok(FilterClause {
        field: field.to_owned(),
        cmp,
        value,
    })
}

fn parse_quoted(
    expr: &str,
    bytes: &[u8],
    pos: &mut usize,
    quote: u8,
) -> Result<String, SchemaError> {
    *pos += 1; // opening quote
    let mut out = String::new();
    while let Some(&b) = bytes.get(*pos) {
        if b == b'\\' {
            *pos += 1;
            let Some(&next) = bytes.get(*pos) else {
                return Err(schema_err(
                    SchemaErrorKind::InvalidJsonPath,
                    expr,
                    "unterminated escape in JSONPath string",
                ));
            };
            out.push(char::from(next));
            *pos += 1;
        } else if b == quote {
            *pos += 1;
            return Ok(out);
        } else {
            let rest = expr.get(*pos..).unwrap_or("");
            let Some(ch) = rest.chars().next() else {
                break;
            };
            out.push(ch);
            *pos += ch.len_utf8();
        }
    }
    Err(schema_err(
        SchemaErrorKind::InvalidJsonPath,
        expr,
        "unterminated quoted string in JSONPath",
    ))
}

fn expect_byte(bytes: &[u8], pos: &mut usize, expected: u8, expr: &str) -> Result<(), SchemaError> {
    if bytes.get(*pos) == Some(&expected) {
        *pos += 1;
        Ok(())
    } else {
        Err(schema_err(
            SchemaErrorKind::InvalidJsonPath,
            expr,
            format!("expected '{}' at byte {}", char::from(expected), *pos),
        ))
    }
}

fn skip_spaces(bytes: &[u8], pos: &mut usize) {
    while bytes.get(*pos) == Some(&b' ') {
        *pos += 1;
    }
}

fn validate_scale_prefix(
    compiled: &CompiledJsonPath,
    required_prefix: &str,
    field_name: &str,
) -> Result<(), SchemaError> {
    let raw = compiled.as_str();
    let stripped = raw.strip_prefix('$').unwrap_or(raw);
    if !stripped.starts_with(required_prefix) || stripped.len() <= required_prefix.len() {
        return Err(schema_err(
            SchemaErrorKind::InvalidJsonPath,
            raw,
            format!("{field_name} must start with {required_prefix:?}"),
        ));
    }
    if compiled
        .ops
        .iter()
        .any(|op| !matches!(op, PathOp::Field(_)))
    {
        return Err(schema_err(
            SchemaErrorKind::InvalidJsonPath,
            raw,
            format!("{field_name} must be a simple dot-separated field path"),
        ));
    }
    Ok(())
}

/// Pre-compiled CRD `subresources.scale` paths.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompiledScalePaths {
    /// Compiled `specReplicasPath`.
    pub spec_replicas: CompiledJsonPath,
    /// Compiled `statusReplicasPath`.
    pub status_replicas: CompiledJsonPath,
    /// Optional compiled `labelSelectorPath`.
    pub label_selector: Option<CompiledJsonPath>,
}

impl CompiledScalePaths {
    /// Compiles a [`ScaleSubresourceSpec`], enforcing Kubernetes `.spec.` / `.status.` prefix rules.
    pub fn compile(spec: &ScaleSubresourceSpec) -> Result<Self, SchemaError> {
        let spec_replicas = CompiledJsonPath::compile(&spec.spec_replicas_path)?;
        let status_replicas = CompiledJsonPath::compile(&spec.status_replicas_path)?;
        let label_selector = spec
            .label_selector_path
            .as_deref()
            .map(CompiledJsonPath::compile)
            .transpose()?;
        Self::from_compiled(spec_replicas, status_replicas, label_selector)
    }

    /// Validates Kubernetes `.spec.` / `.status.` prefix rules on already-compiled
    /// scale JSONPaths without re-parsing them.
    pub fn from_compiled(
        spec_replicas: CompiledJsonPath,
        status_replicas: CompiledJsonPath,
        label_selector: Option<CompiledJsonPath>,
    ) -> Result<Self, SchemaError> {
        validate_scale_prefix(&spec_replicas, ".spec.", "specReplicasPath")?;
        validate_scale_prefix(&status_replicas, ".status.", "statusReplicasPath")?;
        if let Some(ref compiled) = label_selector {
            // Upstream `ValidateCustomResourceDefinitionSubresources`:
            // the selector may live under `.spec` or `.status`.
            validate_scale_prefix(compiled, ".status.", "labelSelectorPath")
                .or_else(|_| validate_scale_prefix(compiled, ".spec.", "labelSelectorPath"))?;
        }
        Ok(Self {
            spec_replicas,
            status_replicas,
            label_selector,
        })
    }

    /// Extracts `spec.replicas` integer from `doc`, if present.
    #[must_use]
    pub fn extract_spec_replicas(&self, doc: &DynDoc) -> Option<i64> {
        self.spec_replicas.eval_first(doc)?.as_i64()
    }

    /// Extracts `status.replicas` integer from `doc`, if present.
    #[must_use]
    pub fn extract_status_replicas(&self, doc: &DynDoc) -> Option<i64> {
        self.status_replicas.eval_first(doc)?.as_i64()
    }

    /// Extracts `labelSelector` string from `doc`, if configured and present.
    #[must_use]
    pub fn extract_label_selector<'a>(&self, doc: &'a DynDoc) -> Option<&'a str> {
        self.label_selector.as_ref()?.eval_first(doc)?.as_str()
    }
}

/// Pre-compiled CRD `additionalPrinterColumns` extractor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompiledPrinterColumn {
    /// Display column name.
    pub name: String,
    /// Column OpenAPI type (`string`, `integer`, `number`, `boolean`, `date`).
    pub column_type: String,
    /// Compiled JSONPath expression.
    pub json_path: CompiledJsonPath,
    /// Priority (`0` = default, `> 0` = wide).
    pub priority: i32,
}

impl CompiledPrinterColumn {
    /// Compiles a [`PrinterColumnSpec`].
    pub fn compile(spec: &PrinterColumnSpec) -> Result<Self, SchemaError> {
        Ok(Self {
            name: spec.name.clone(),
            column_type: spec.column_type.clone(),
            json_path: CompiledJsonPath::compile(&spec.json_path)?,
            priority: spec.priority,
        })
    }

    /// Evaluates the column JSONPath directly against `doc`.
    #[must_use]
    pub fn extract<'a>(&self, doc: &'a DynDoc) -> Option<ValueRef<'a>> {
        self.json_path.eval_first(doc)
    }
}

#[cfg(test)]
mod scale_path_tests {
    use super::*;

    fn spec(label: &str) -> ScaleSubresourceSpec {
        ScaleSubresourceSpec {
            spec_replicas_path: ".spec.replicas".to_owned(),
            status_replicas_path: ".status.replicas".to_owned(),
            label_selector_path: Some(label.to_owned()),
        }
    }

    #[test]
    fn label_selector_path_may_live_under_spec_or_status() {
        for ok in [".spec.selector", ".status.selector"] {
            let c = CompiledScalePaths::compile(&spec(ok)).unwrap();
            let doc = DynDoc::parse_str(
                r#"{"spec":{"replicas":2,"selector":"a=b"},"status":{"replicas":1,"selector":"a=b"}}"#,
            )
            .unwrap();
            assert_eq!(c.extract_label_selector(&doc), Some("a=b"), "{ok}");
        }
        for bad in [".metadata.labels", ".selector", ".spec."] {
            assert!(CompiledScalePaths::compile(&spec(bad)).is_err(), "{bad}");
        }
    }
}
