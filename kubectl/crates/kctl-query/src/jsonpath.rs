//! Public compiled Kubernetes `jsonpath` template interface.

use kctl_dyndoc::{DynDoc, NodeId, ScratchBuf};

use crate::ast::Part;
use crate::error::QueryError;
use crate::eval::{QueryScratch, execute_parts};
use crate::parser::{parse_path_expression, parse_quoted_string_only, parse_template};

/// A compiled Kubernetes `jsonpath` template ready for repeated evaluation.
#[derive(Debug, Clone)]
pub struct JsonPath {
    parts: Vec<Part>,
}

impl JsonPath {
    /// Compiles a Kubernetes `jsonpath` template or a standalone path expression.
    ///
    /// Expressions wrapped in `{...}` support literal text, quoted literals, filters,
    /// recursive descent, and nested `{range ...}...{end}` loops. Expressions without
    /// braces that start with `.`, `$`, `@`, or `[` are compiled as a single path.
    ///
    /// # Errors
    /// Returns a cold [`QueryError`] when the template or path syntax is malformed.
    pub fn compile(expr: &str) -> Result<Self, QueryError> {
        let trimmed = expr.trim();
        if trimmed.is_empty() {
            let parts = if expr.is_empty() {
                Vec::new()
            } else {
                vec![Part::Literal(expr.to_owned())]
            };
            return Ok(Self { parts });
        }
        let starts_path = trimmed.starts_with('.')
            || trimmed.starts_with('$')
            || trimmed.starts_with('@')
            || trimmed.starts_with('[');
        if starts_path {
            let path = parse_path_expression(trimmed, 0)?;
            return Ok(Self {
                parts: vec![Part::Expr(path)],
            });
        }
        if trimmed.starts_with('"') || trimmed.starts_with('\'') {
            let literal = parse_quoted_string_only(trimmed, 0)?;
            return Ok(Self {
                parts: vec![Part::Literal(literal)],
            });
        }
        if trimmed.starts_with('{') || expr.contains('{') {
            let parts = parse_template(expr)?;
            return Ok(Self { parts });
        }
        Ok(Self {
            parts: vec![Part::Literal(expr.to_owned())],
        })
    }

    /// Evaluates the compiled template against `doc`, appending rendered output to `out`.
    ///
    /// Multiple selected values from one expression are space-joined. Reusing a warmed
    /// [`QueryScratch`] and [`ScratchBuf`] performs no heap allocation in steady state.
    ///
    /// # Errors
    /// Returns a cold [`QueryError`] when evaluation cannot start from a valid node.
    pub fn eval(
        &self,
        doc: &DynDoc,
        scratch: &mut QueryScratch,
        out: &mut ScratchBuf,
    ) -> Result<(), QueryError> {
        self.eval_with_missing_keys(doc, scratch, out, true)
    }

    /// Evaluates the compiled template against `doc`, controlling whether missing keys fail.
    ///
    /// When `allow_missing_keys` is `false`, any field lookup whose non-empty input yields
    /// zero matches returns a [`crate::QueryErrorKind::MissingKey`] error matching upstream
    /// Kubernetes `client-go/util/jsonpath`.
    ///
    /// # Errors
    /// Returns a cold [`QueryError`] when evaluation fails or a required key is missing.
    pub fn eval_with_missing_keys(
        &self,
        doc: &DynDoc,
        scratch: &mut QueryScratch,
        out: &mut ScratchBuf,
        allow_missing_keys: bool,
    ) -> Result<(), QueryError> {
        execute_parts(
            &self.parts,
            doc,
            doc.root(),
            scratch,
            out,
            0,
            allow_missing_keys,
        )
    }

    /// Evaluates the compiled expression starting at `from`, replacing `out` with selected nodes.
    ///
    /// # Errors
    /// Returns a cold [`QueryError`] when evaluation fails.
    pub fn eval_nodes(
        &self,
        doc: &DynDoc,
        from: NodeId,
        out: &mut Vec<NodeId>,
    ) -> Result<(), QueryError> {
        self.eval_nodes_with_missing_keys(doc, from, out, true)
    }

    /// Evaluates the compiled expression starting at `from`, controlling whether missing keys fail.
    ///
    /// # Errors
    /// Returns a cold [`QueryError`] when evaluation fails or a required key is missing.
    pub fn eval_nodes_with_missing_keys(
        &self,
        doc: &DynDoc,
        from: NodeId,
        out: &mut Vec<NodeId>,
        allow_missing_keys: bool,
    ) -> Result<(), QueryError> {
        out.clear();
        let mut scratch = QueryScratch::new();
        self.collect_nodes(
            &self.parts,
            doc,
            from,
            &mut scratch,
            out,
            0,
            allow_missing_keys,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_nodes(
        &self,
        parts: &[Part],
        doc: &DynDoc,
        from: NodeId,
        scratch: &mut QueryScratch,
        out: &mut Vec<NodeId>,
        depth: usize,
        allow_missing_keys: bool,
    ) -> Result<(), QueryError> {
        for part in parts {
            match part {
                Part::Literal(_) => {}
                Part::Expr(path) => {
                    path.eval_from_with_missing_keys(
                        doc,
                        from,
                        scratch,
                        depth,
                        allow_missing_keys,
                    )?;
                    let slot = scratch.slot_mut(depth)?;
                    out.extend_from_slice(&slot.current);
                }
                Part::Range { source, body } => {
                    source.eval_from_with_missing_keys(
                        doc,
                        from,
                        scratch,
                        depth,
                        allow_missing_keys,
                    )?;
                    let source_nodes = scratch.take_current(depth)?;
                    let mut outcome: Result<(), QueryError> = Ok(());
                    for &item in &source_nodes {
                        if let Err(error) = self.collect_nodes(
                            body,
                            doc,
                            item,
                            scratch,
                            out,
                            depth + 1,
                            allow_missing_keys,
                        ) {
                            outcome = Err(error);
                            break;
                        }
                    }
                    scratch.restore_current(depth, source_nodes)?;
                    outcome?;
                }
            }
        }
        Ok(())
    }
}
