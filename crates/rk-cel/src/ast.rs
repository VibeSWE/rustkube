//! Flat arena-backed CEL AST (`ExprArena`) for cache-friendly, stack-safe compilation and evaluation.

use crate::error::{CelError, CelErrorKind, err_cold};

/// Compact 4-byte index into [`ExprArena::nodes`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub(crate) struct ExprId(pub(crate) u32);

/// Sentinel meaning "no expression" (avoids `Option<ExprId>` niche bloat).
pub(crate) const NO_EXPR: ExprId = ExprId(u32::MAX);

impl ExprId {
    #[inline]
    pub(crate) const fn is_present(self) -> bool {
        self.0 != u32::MAX
    }

    #[inline]
    pub(crate) const fn as_usize(self) -> usize {
        self.0 as usize
    }
}

/// Unary prefix operators.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) enum UnaryOp {
    Not,
    Neg,
}

/// Binary operators in CEL.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) enum BinaryOp {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
}

/// Standard CEL comprehension macro kind.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) enum CompKind {
    All,
    Exists,
    ExistsOne,
    Filter,
    Map,
    MapFilter,
}

/// Two-variable CEL comprehension macro kind (`ext.TwoVarComprehensions`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) enum CompKind2 {
    All,
    Exists,
    ExistsOne,
    TransformList,
    TransformListFilter,
    TransformMap,
    TransformMapFilter,
    TransformMapEntry,
    TransformMapEntryFilter,
}

/// Side-table payload for [`Expr::Comprehension2`], keeping `size_of::<Expr>() <= 24`.
#[derive(Copy, Clone, Debug)]
pub(crate) struct TwoVarComp {
    pub(crate) iter_range: ExprId,
    pub(crate) iter_var1: u32,
    pub(crate) iter_var2: u32,
    pub(crate) kind: CompKind2,
    pub(crate) filter: ExprId,
    pub(crate) body: ExprId,
}

/// Packed flag bits for [`Expr::Select`].
pub(crate) const SELECT_TEST_ONLY: u8 = 1 << 0;
pub(crate) const SELECT_OPTIONAL: u8 = 1 << 1;

/// Flat AST node stored inside [`ExprArena::nodes`].
#[derive(Copy, Clone, Debug)]
pub(crate) enum Expr {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Double(f64),
    /// Index into `ExprArena::strings`.
    StringLit(u32),
    /// Index into `ExprArena::bytes`.
    BytesLit(u32),
    /// Variable / namespace identifier index into `ExprArena::strings`.
    Ident(u32),
    /// List literal `[e0, e1, ...]`: slice inside `ExprArena::args`.
    List {
        start: u32,
        len: u32,
    },
    /// Map literal `{k0: v0, ...}`: slice inside `ExprArena::map_entries`.
    Map {
        start: u32,
        len: u32,
    },
    Unary {
        op: UnaryOp,
        operand: ExprId,
    },
    Binary {
        op: BinaryOp,
        lhs: ExprId,
        rhs: ExprId,
    },
    Ternary {
        cond: ExprId,
        then_br: ExprId,
        else_br: ExprId,
    },
    /// `operand.field`, `has(operand.field)`, or `operand.?field`.
    Select {
        operand: ExprId,
        field: u32,
        flags: u8,
    },
    /// `operand[index]` or `operand[?index]`.
    Index {
        operand: ExprId,
        index: ExprId,
        optional: bool,
    },
    /// Global (`target == NO_EXPR`) or receiver (`target != NO_EXPR`) function call.
    Call {
        target: ExprId,
        func: u32,
        args_start: u32,
        args_len: u32,
    },
    /// Expanded CEL macro comprehension (`all`, `exists`, `exists_one`, `filter`, `map`).
    Comprehension {
        iter_range: ExprId,
        iter_var: u32,
        kind: CompKind,
        filter: ExprId,
        body: ExprId,
    },
    /// Expanded two-variable CEL comprehension macro (`all`, `exists`, `exists_one`,
    /// `transformList`, `transformMap`, `transformMapEntry`): index into
    /// `ExprArena::two_var_comps`.
    Comprehension2(u32),
    /// Lazy lexical binding `cel.bind(var, init, body)` (also used by `sortBy`).
    Bind {
        var: u32,
        init: ExprId,
        body: ExprId,
    },
}

const _: () = assert!(core::mem::size_of::<Expr>() <= 24);

/// Key-value pair in a CEL map literal.
#[derive(Copy, Clone, Debug)]
pub(crate) struct MapEntryExpr {
    pub(crate) key: ExprId,
    pub(crate) value: ExprId,
}

/// Contiguous arena holding all AST nodes and literal pools of a compiled CEL expression.
#[derive(Clone, Debug)]
pub(crate) struct ExprArena {
    pub(crate) nodes: Vec<Expr>,
    pub(crate) args: Vec<ExprId>,
    pub(crate) map_entries: Vec<MapEntryExpr>,
    pub(crate) strings: Vec<String>,
    pub(crate) bytes: Vec<Vec<u8>>,
    /// Side-table payloads for [`Expr::Comprehension2`].
    pub(crate) two_var_comps: Vec<TwoVarComp>,
    pub(crate) root: ExprId,
}

impl ExprArena {
    pub(crate) fn new() -> Self {
        Self {
            nodes: Vec::with_capacity(16),
            args: Vec::with_capacity(8),
            map_entries: Vec::new(),
            strings: Vec::with_capacity(8),
            bytes: Vec::new(),
            two_var_comps: Vec::new(),
            root: NO_EXPR,
        }
    }

    pub(crate) fn push_two_var_comp(&mut self, comp: TwoVarComp) -> Result<u32, CelError> {
        let id = u32::try_from(self.two_var_comps.len()).map_err(|_err| {
            err_cold(
                CelErrorKind::DepthLimitExceeded,
                "two-var comp pool overflow",
            )
        })?;
        self.two_var_comps.push(comp);
        Ok(id)
    }

    #[inline]
    pub(crate) fn two_var_comp(&self, idx: u32) -> Option<TwoVarComp> {
        self.two_var_comps.get(idx as usize).copied()
    }

    pub(crate) fn push_node(&mut self, expr: Expr, max_nodes: usize) -> Result<ExprId, CelError> {
        if self.nodes.len() >= max_nodes {
            return Err(err_cold(
                CelErrorKind::DepthLimitExceeded,
                "CEL expression exceeds maximum AST node count",
            ));
        }
        let id = u32::try_from(self.nodes.len())
            .map_err(|_err| err_cold(CelErrorKind::DepthLimitExceeded, "AST arena overflow"))?;
        self.nodes.push(expr);
        Ok(ExprId(id))
    }

    pub(crate) fn intern_str(&mut self, s: &str) -> Result<u32, CelError> {
        for (i, existing) in self.strings.iter().enumerate() {
            if existing == s {
                return u32::try_from(i).map_err(|_err| {
                    err_cold(CelErrorKind::DepthLimitExceeded, "string pool overflow")
                });
            }
        }
        let id = u32::try_from(self.strings.len())
            .map_err(|_err| err_cold(CelErrorKind::DepthLimitExceeded, "string pool overflow"))?;
        self.strings.push(s.to_owned());
        Ok(id)
    }

    pub(crate) fn push_bytes(&mut self, b: Vec<u8>) -> Result<u32, CelError> {
        let id = u32::try_from(self.bytes.len())
            .map_err(|_err| err_cold(CelErrorKind::DepthLimitExceeded, "bytes pool overflow"))?;
        self.bytes.push(b);
        Ok(id)
    }

    pub(crate) fn push_args(&mut self, slice: &[ExprId]) -> Result<(u32, u32), CelError> {
        let start = u32::try_from(self.args.len())
            .map_err(|_err| err_cold(CelErrorKind::DepthLimitExceeded, "args pool overflow"))?;
        let len = u32::try_from(slice.len())
            .map_err(|_err| err_cold(CelErrorKind::DepthLimitExceeded, "args len overflow"))?;
        self.args.extend_from_slice(slice);
        Ok((start, len))
    }

    pub(crate) fn push_map_entries(
        &mut self,
        slice: &[MapEntryExpr],
    ) -> Result<(u32, u32), CelError> {
        let start = u32::try_from(self.map_entries.len())
            .map_err(|_err| err_cold(CelErrorKind::DepthLimitExceeded, "map pool overflow"))?;
        let len = u32::try_from(slice.len())
            .map_err(|_err| err_cold(CelErrorKind::DepthLimitExceeded, "map len overflow"))?;
        self.map_entries.extend_from_slice(slice);
        Ok((start, len))
    }

    #[inline]
    pub(crate) fn node(&self, id: ExprId) -> Option<Expr> {
        self.nodes.get(id.as_usize()).copied()
    }

    #[inline]
    pub(crate) fn str_at(&self, idx: u32) -> &str {
        self.strings.get(idx as usize).map_or("", String::as_str)
    }

    #[inline]
    pub(crate) fn bytes_at(&self, idx: u32) -> &[u8] {
        self.bytes.get(idx as usize).map_or(&[], Vec::as_slice)
    }

    #[inline]
    pub(crate) fn arg_slice(&self, start: u32, len: u32) -> &[ExprId] {
        let s = start as usize;
        let e = s.saturating_add(len as usize);
        self.args.get(s..e).unwrap_or(&[])
    }

    #[inline]
    pub(crate) fn map_slice(&self, start: u32, len: u32) -> &[MapEntryExpr] {
        let s = start as usize;
        let e = s.saturating_add(len as usize);
        self.map_entries.get(s..e).unwrap_or(&[])
    }

    /// Distinct field names selected directly on the top-level identifier `ident`
    /// (`ident.f`, `has(ident.f)`, `ident.?f`, `ident['f']`, `ident[?'f']`), in first-occurrence
    /// (left-to-right) order. Comprehension bodies whose iteration variable shadows `ident` are
    /// skipped (the iteration range is still visited).
    pub(crate) fn selected_fields(&self, ident: &str) -> Vec<String> {
        let mut out = Vec::new();
        self.collect_selected_fields(self.root, ident, 0, &mut out);
        out
    }

    fn is_ident(&self, id: ExprId, ident: &str) -> bool {
        matches!(self.node(id), Some(Expr::Ident(idx)) if self.str_at(idx) == ident)
    }

    fn collect_selected_fields(
        &self,
        id: ExprId,
        ident: &str,
        depth: usize,
        out: &mut Vec<String>,
    ) {
        // The parser bounds AST depth; this guard only protects against malformed arenas.
        const MAX_WALK_DEPTH: usize = 1024;
        if depth > MAX_WALK_DEPTH {
            return;
        }
        let Some(expr) = self.node(id) else {
            return;
        };
        let d = depth + 1;
        match expr {
            Expr::Null
            | Expr::Bool(_)
            | Expr::Int(_)
            | Expr::Uint(_)
            | Expr::Double(_)
            | Expr::StringLit(_)
            | Expr::BytesLit(_)
            | Expr::Ident(_) => {}
            Expr::Select { operand, field, .. } => {
                if self.is_ident(operand, ident) {
                    push_unique(out, self.str_at(field));
                } else {
                    self.collect_selected_fields(operand, ident, d, out);
                }
            }
            Expr::Index { operand, index, .. } => {
                if self.is_ident(operand, ident) {
                    if let Some(Expr::StringLit(s)) = self.node(index) {
                        push_unique(out, self.str_at(s));
                    }
                } else {
                    self.collect_selected_fields(operand, ident, d, out);
                }
                self.collect_selected_fields(index, ident, d, out);
            }
            Expr::List { start, len } => {
                for &e in self.arg_slice(start, len) {
                    self.collect_selected_fields(e, ident, d, out);
                }
            }
            Expr::Map { start, len } => {
                for e in self.map_slice(start, len) {
                    self.collect_selected_fields(e.key, ident, d, out);
                    self.collect_selected_fields(e.value, ident, d, out);
                }
            }
            Expr::Unary { operand, .. } => self.collect_selected_fields(operand, ident, d, out),
            Expr::Binary { lhs, rhs, .. } => {
                self.collect_selected_fields(lhs, ident, d, out);
                self.collect_selected_fields(rhs, ident, d, out);
            }
            Expr::Ternary {
                cond,
                then_br,
                else_br,
            } => {
                self.collect_selected_fields(cond, ident, d, out);
                self.collect_selected_fields(then_br, ident, d, out);
                self.collect_selected_fields(else_br, ident, d, out);
            }
            Expr::Call {
                target,
                args_start,
                args_len,
                ..
            } => {
                if target.is_present() {
                    self.collect_selected_fields(target, ident, d, out);
                }
                for &a in self.arg_slice(args_start, args_len) {
                    self.collect_selected_fields(a, ident, d, out);
                }
            }
            Expr::Comprehension {
                iter_range,
                iter_var,
                filter,
                body,
                ..
            } => {
                self.collect_selected_fields(iter_range, ident, d, out);
                if self.str_at(iter_var) != ident {
                    if filter.is_present() {
                        self.collect_selected_fields(filter, ident, d, out);
                    }
                    self.collect_selected_fields(body, ident, d, out);
                }
            }
            Expr::Comprehension2(idx) => {
                if let Some(c) = self.two_var_comp(idx) {
                    self.collect_selected_fields(c.iter_range, ident, d, out);
                    if self.str_at(c.iter_var1) != ident && self.str_at(c.iter_var2) != ident {
                        if c.filter.is_present() {
                            self.collect_selected_fields(c.filter, ident, d, out);
                        }
                        self.collect_selected_fields(c.body, ident, d, out);
                    }
                }
            }
            Expr::Bind { var, init, body } => {
                self.collect_selected_fields(init, ident, d, out);
                if self.str_at(var) != ident {
                    self.collect_selected_fields(body, ident, d, out);
                }
            }
        }
    }

    /// Collects every statically reachable string literal key when `id` is a string literal or a
    /// tree of ternaries whose branches are all string literals. Returns `None` if any branch is
    /// not a string literal or nesting exceeds `max_depth`.
    pub(crate) fn collect_reachable_string_literals(
        &self,
        id: ExprId,
        max_depth: usize,
    ) -> Option<Vec<&str>> {
        let mut out = Vec::with_capacity(2);
        self.collect_string_literals_rec(id, 0, max_depth, &mut out)?;
        if out.is_empty() { None } else { Some(out) }
    }

    fn collect_string_literals_rec<'a>(
        &'a self,
        id: ExprId,
        depth: usize,
        max_depth: usize,
        out: &mut Vec<&'a str>,
    ) -> Option<()> {
        if depth > max_depth {
            return None;
        }
        match self.node(id)? {
            Expr::StringLit(idx) => {
                let s = self.str_at(idx);
                if !out.contains(&s) {
                    out.push(s);
                }
                Some(())
            }
            Expr::Ternary {
                then_br, else_br, ..
            } => {
                self.collect_string_literals_rec(then_br, depth + 1, max_depth, out)?;
                self.collect_string_literals_rec(else_br, depth + 1, max_depth, out)?;
                Some(())
            }
            _ => None,
        }
    }
}

fn push_unique(out: &mut Vec<String>, name: &str) {
    if !out.iter().any(|f| f == name) {
        out.push(name.to_owned());
    }
}
