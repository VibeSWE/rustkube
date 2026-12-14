//! Recursive-descent / precedence-climbing CEL parser with depth bounds and macro expansion.

use crate::ast::{
    BinaryOp, CompKind, CompKind2, Expr, ExprArena, ExprId, MapEntryExpr, NO_EXPR, SELECT_OPTIONAL,
    SELECT_TEST_ONLY, TwoVarComp, UnaryOp,
};
use crate::error::{CelError, CelErrorKind, err_at, err_at1, err_depth_limit};
use crate::lexer::{Token, TokenKind, tokenize};

/// Parses a CEL source expression into an [`ExprArena`], enforcing byte length, depth, and node limits.
pub(crate) fn parse_expr(
    src: &str,
    max_bytes: usize,
    max_depth: usize,
    max_nodes: usize,
    cel_bind: bool,
) -> Result<ExprArena, CelError> {
    parse_inner(src, max_bytes, max_depth, max_nodes, cel_bind, None).map(|(arena, _)| arena)
}

/// [`parse_expr`] that also returns, for every node of the arena, the byte
/// offset of the source token cel-go positions that node at (the operator of a
/// unary, binary or ternary expression, the `.` of a selection, the `(` of a
/// call or macro, the `[` of an index or list, the `{` of a map, and the token
/// itself for literals and identifiers). Only the diagnostic entry point
/// ([`crate::diag`]) records offsets; compilation never pays for them.
pub(crate) fn parse_expr_with_offsets(
    src: &str,
    max_bytes: usize,
    max_depth: usize,
    max_nodes: usize,
    cel_bind: bool,
) -> Result<(ExprArena, Vec<usize>), CelError> {
    parse_inner(
        src,
        max_bytes,
        max_depth,
        max_nodes,
        cel_bind,
        Some(Vec::with_capacity(16)),
    )
    .map(|(arena, offsets)| (arena, offsets.unwrap_or_default()))
}

fn parse_inner(
    src: &str,
    max_bytes: usize,
    max_depth: usize,
    max_nodes: usize,
    cel_bind: bool,
    offsets: Option<Vec<usize>>,
) -> Result<(ExprArena, Option<Vec<usize>>), CelError> {
    let tokens = tokenize(src, max_bytes)?;
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        arena: ExprArena::new(),
        node_depths: Vec::with_capacity(16),
        depth: 0,
        max_depth,
        max_nodes,
        cel_bind,
        offsets,
    };
    let root = parser.parse_conditional()?;
    if !matches!(parser.peek_kind(), TokenKind::Eof) {
        return Err(err_at(
            CelErrorKind::SyntaxError,
            parser.peek_offset(),
            "unexpected trailing token in CEL expression",
        ));
    }
    parser.arena.root = root;
    Ok((parser.arena, parser.offsets))
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    arena: ExprArena,
    node_depths: Vec<usize>,
    depth: usize,
    max_depth: usize,
    max_nodes: usize,
    /// Whether `cel.bind(...)` is a macro in this environment.
    cel_bind: bool,
    /// Per-node source byte offsets, recorded only by [`parse_expr_with_offsets`].
    offsets: Option<Vec<usize>>,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn peek_kind(&self) -> &'a TokenKind {
        self.peek().map_or(&TokenKind::Eof, |t| &t.kind)
    }

    fn peek_offset(&self) -> usize {
        self.peek().map_or(0, |t| t.offset)
    }

    /// Byte offset of the most recently consumed token.
    fn prev_offset(&self) -> usize {
        self.pos
            .checked_sub(1)
            .and_then(|i| self.tokens.get(i))
            .map_or(0, |t| t.offset)
    }

    /// Overrides the recorded source offset of `id` (diagnostic parses only).
    fn set_offset(&mut self, id: ExprId, offset: usize) {
        if let Some(slot) = self.offsets.as_mut().and_then(|o| o.get_mut(id.as_usize())) {
            *slot = offset;
        }
    }

    /// [`Self::push`], positioned at `offset`.
    fn push_at(&mut self, expr: Expr, offset: usize) -> Result<ExprId, CelError> {
        let id = self.push(expr)?;
        self.set_offset(id, offset);
        Ok(id)
    }

    fn advance(&mut self) -> Option<&'a Token> {
        let tok = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(tok)
    }

    fn enter_depth(&mut self) -> Result<(), CelError> {
        self.depth += 1;
        if self.depth > self.max_depth {
            return Err(err_depth_limit(self.max_depth));
        }
        Ok(())
    }

    fn exit_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn depth_of(&self, id: ExprId) -> usize {
        if !id.is_present() {
            return 0;
        }
        self.node_depths.get(id.as_usize()).copied().unwrap_or(0)
    }

    fn push(&mut self, expr: Expr) -> Result<ExprId, CelError> {
        let child_max = match expr {
            Expr::Null
            | Expr::Bool(_)
            | Expr::Int(_)
            | Expr::Uint(_)
            | Expr::Double(_)
            | Expr::StringLit(_)
            | Expr::BytesLit(_)
            | Expr::Ident(_) => 0,
            Expr::Unary { operand, .. } | Expr::Select { operand, .. } => self.depth_of(operand),
            Expr::Binary { lhs, rhs, .. } => self.depth_of(lhs).max(self.depth_of(rhs)),
            Expr::Ternary {
                cond,
                then_br,
                else_br,
            } => self
                .depth_of(cond)
                .max(self.depth_of(then_br))
                .max(self.depth_of(else_br)),
            Expr::Index { operand, index, .. } => self.depth_of(operand).max(self.depth_of(index)),
            Expr::List { start, len } => self
                .arena
                .arg_slice(start, len)
                .iter()
                .map(|&id| self.depth_of(id))
                .max()
                .unwrap_or(0),
            Expr::Map { start, len } => self
                .arena
                .map_slice(start, len)
                .iter()
                .map(|e| self.depth_of(e.key).max(self.depth_of(e.value)))
                .max()
                .unwrap_or(0),
            Expr::Call {
                target,
                args_start,
                args_len,
                ..
            } => {
                let arg_max = self
                    .arena
                    .arg_slice(args_start, args_len)
                    .iter()
                    .map(|&id| self.depth_of(id))
                    .max()
                    .unwrap_or(0);
                self.depth_of(target).max(arg_max)
            }
            Expr::Comprehension {
                iter_range,
                filter,
                body,
                ..
            } => self
                .depth_of(iter_range)
                .max(self.depth_of(filter))
                .max(self.depth_of(body)),
            Expr::Comprehension2(idx) => match self.arena.two_var_comp(idx) {
                Some(c) => self
                    .depth_of(c.iter_range)
                    .max(self.depth_of(c.filter))
                    .max(self.depth_of(c.body)),
                None => 0,
            },
            Expr::Bind { init, body, .. } => self.depth_of(init).max(self.depth_of(body)),
        };
        let node_depth = child_max.saturating_add(1);
        if node_depth > self.max_depth {
            return Err(err_depth_limit(self.max_depth));
        }
        let id = self.arena.push_node(expr, self.max_nodes)?;
        self.node_depths.push(node_depth);
        if self.offsets.is_some() {
            let offset = self.prev_offset();
            if let Some(offsets) = self.offsets.as_mut() {
                offsets.push(offset);
            }
        }
        Ok(id)
    }

    // Precedence 1: `cond ? then_br : else_br` (right-associative)
    fn parse_conditional(&mut self) -> Result<ExprId, CelError> {
        self.enter_depth()?;
        let res = (|| {
            let cond = self.parse_or()?;
            if matches!(self.peek_kind(), TokenKind::Question) {
                let op_off = self.peek_offset();
                self.advance();
                let then_br = self.parse_or()?;
                if !matches!(self.peek_kind(), TokenKind::Colon) {
                    return Err(err_at(
                        CelErrorKind::SyntaxError,
                        self.peek_offset(),
                        "expected ':' in conditional expression",
                    ));
                }
                self.advance();
                let else_br = self.parse_conditional()?;
                self.push_at(
                    Expr::Ternary {
                        cond,
                        then_br,
                        else_br,
                    },
                    op_off,
                )
            } else {
                Ok(cond)
            }
        })();
        self.exit_depth();
        res
    }

    // Precedence 2: `||`
    fn parse_or(&mut self) -> Result<ExprId, CelError> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek_kind(), TokenKind::Or) {
            let op_off = self.peek_offset();
            self.advance();
            let rhs = self.parse_and()?;
            lhs = self.push_at(
                Expr::Binary {
                    op: BinaryOp::Or,
                    lhs,
                    rhs,
                },
                op_off,
            )?;
        }
        Ok(lhs)
    }

    // Precedence 3: `&&`
    fn parse_and(&mut self) -> Result<ExprId, CelError> {
        let mut lhs = self.parse_relation()?;
        while matches!(self.peek_kind(), TokenKind::And) {
            let op_off = self.peek_offset();
            self.advance();
            let rhs = self.parse_relation()?;
            lhs = self.push_at(
                Expr::Binary {
                    op: BinaryOp::And,
                    lhs,
                    rhs,
                },
                op_off,
            )?;
        }
        Ok(lhs)
    }

    // Precedence 4: `==`, `!=`, `<`, `<=`, `>`, `>=`, `in`
    fn parse_relation(&mut self) -> Result<ExprId, CelError> {
        let mut lhs = self.parse_addition()?;
        while let Some(op) = match self.peek_kind() {
            TokenKind::Eq => Some(BinaryOp::Eq),
            TokenKind::Ne => Some(BinaryOp::Ne),
            TokenKind::Lt => Some(BinaryOp::Lt),
            TokenKind::Le => Some(BinaryOp::Le),
            TokenKind::Gt => Some(BinaryOp::Gt),
            TokenKind::Ge => Some(BinaryOp::Ge),
            TokenKind::In => Some(BinaryOp::In),
            _ => None,
        } {
            let op_off = self.peek_offset();
            self.advance();
            let rhs = self.parse_addition()?;
            lhs = self.push_at(Expr::Binary { op, lhs, rhs }, op_off)?;
        }
        Ok(lhs)
    }

    // Precedence 5: `+`, `-`
    fn parse_addition(&mut self) -> Result<ExprId, CelError> {
        let mut lhs = self.parse_multiplication()?;
        while let Some(op) = match self.peek_kind() {
            TokenKind::Plus => Some(BinaryOp::Add),
            TokenKind::Minus => Some(BinaryOp::Sub),
            _ => None,
        } {
            let op_off = self.peek_offset();
            self.advance();
            let rhs = self.parse_multiplication()?;
            lhs = self.push_at(Expr::Binary { op, lhs, rhs }, op_off)?;
        }
        Ok(lhs)
    }

    // Precedence 6: `*`, `/`, `%`
    fn parse_multiplication(&mut self) -> Result<ExprId, CelError> {
        let mut lhs = self.parse_unary()?;
        while let Some(op) = match self.peek_kind() {
            TokenKind::Star => Some(BinaryOp::Mul),
            TokenKind::Slash => Some(BinaryOp::Div),
            TokenKind::Percent => Some(BinaryOp::Rem),
            _ => None,
        } {
            let op_off = self.peek_offset();
            self.advance();
            let rhs = self.parse_unary()?;
            lhs = self.push_at(Expr::Binary { op, lhs, rhs }, op_off)?;
        }
        Ok(lhs)
    }

    // Precedence 7: `!`, `-`
    fn parse_unary(&mut self) -> Result<ExprId, CelError> {
        match self.peek_kind() {
            TokenKind::Bang => {
                let op_off = self.peek_offset();
                self.advance();
                self.enter_depth()?;
                let operand = self.parse_unary();
                self.exit_depth();
                let operand = operand?;
                self.push_at(
                    Expr::Unary {
                        op: UnaryOp::Not,
                        operand,
                    },
                    op_off,
                )
            }
            TokenKind::Minus => {
                let minus_off = self.peek_offset();
                self.advance();
                // Special case: `-9223372036854775808` -> `i64::MIN` literal directly.
                if let TokenKind::Int(i64::MIN) = self.peek_kind() {
                    self.advance();
                    return self.push_at(Expr::Int(i64::MIN), minus_off);
                }
                self.enter_depth()?;
                let operand = self.parse_unary();
                self.exit_depth();
                let operand = operand?;
                self.push_at(
                    Expr::Unary {
                        op: UnaryOp::Neg,
                        operand,
                    },
                    minus_off,
                )
            }
            _ => self.parse_postfix(),
        }
    }

    // Precedence 8: `.field`, `.?field`, `.method(args)`, `[index]`, `[?index]`
    fn parse_postfix(&mut self) -> Result<ExprId, CelError> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek_kind() {
                TokenKind::Dot => {
                    let op_off = self.peek_offset();
                    self.advance();
                    expr = self.parse_dot_suffix(expr, false, op_off)?;
                }
                TokenKind::DotQuestion => {
                    let op_off = self.peek_offset();
                    self.advance();
                    expr = self.parse_dot_suffix(expr, true, op_off)?;
                }
                TokenKind::LBracket => {
                    let op_off = self.peek_offset();
                    self.advance();
                    expr = self.parse_index_suffix(expr, false, op_off)?;
                }
                TokenKind::BracketQuestion => {
                    let op_off = self.peek_offset();
                    self.advance();
                    expr = self.parse_index_suffix(expr, true, op_off)?;
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_dot_suffix(
        &mut self,
        target: ExprId,
        optional: bool,
        dot_off: usize,
    ) -> Result<ExprId, CelError> {
        let field_off = self.peek_offset();
        let field_name = match self.peek_kind() {
            TokenKind::Ident(s) => s.as_str(),
            // Allow `in` as a field name only? No, CEL reserves `in` as a keyword.
            _ => {
                return Err(err_at(
                    CelErrorKind::SyntaxError,
                    field_off,
                    "expected field or method identifier after '.'",
                ));
            }
        };
        self.advance();

        if !optional && matches!(self.peek_kind(), TokenKind::LParen) {
            let lparen_off = self.peek_offset();
            self.advance();
            let args = self.parse_arg_list()?;
            if self.cel_bind
                && field_name == "bind"
                && matches!(self.arena.node(target), Some(Expr::Ident(ns)) if self.arena.str_at(ns) == "cel")
            {
                let id = self.expand_bind(&args, field_off)?;
                self.set_offset(id, lparen_off);
                return Ok(id);
            }
            if let Some(comp) = self.try_expand_macro(target, field_name, &args, field_off)? {
                self.set_offset(comp, lparen_off);
                return Ok(comp);
            }
            let func = self.arena.intern_str(field_name)?;
            let (args_start, args_len) = self.arena.push_args(&args)?;
            self.push_at(
                Expr::Call {
                    target,
                    func,
                    args_start,
                    args_len,
                },
                lparen_off,
            )
        } else {
            let field = self.arena.intern_str(field_name)?;
            let flags = if optional { SELECT_OPTIONAL } else { 0 };
            self.push_at(
                Expr::Select {
                    operand: target,
                    field,
                    flags,
                },
                dot_off,
            )
        }
    }

    fn parse_index_suffix(
        &mut self,
        operand: ExprId,
        optional: bool,
        bracket_off: usize,
    ) -> Result<ExprId, CelError> {
        let index = self.parse_conditional()?;
        if !matches!(self.peek_kind(), TokenKind::RBracket) {
            return Err(err_at(
                CelErrorKind::SyntaxError,
                self.peek_offset(),
                "expected ']' after index expression",
            ));
        }
        self.advance();
        self.push_at(
            Expr::Index {
                operand,
                index,
                optional,
            },
            bracket_off,
        )
    }

    fn parse_primary(&mut self) -> Result<ExprId, CelError> {
        let off = self.peek_offset();
        match self.peek_kind() {
            TokenKind::Null => {
                self.advance();
                self.push(Expr::Null)
            }
            TokenKind::Bool(b) => {
                let b = *b;
                self.advance();
                self.push(Expr::Bool(b))
            }
            TokenKind::Int(v) => {
                let v = *v;
                self.advance();
                // Bare `9223372036854775808` without preceding `-` overflows i64.
                if v == i64::MIN {
                    return Err(err_at(
                        CelErrorKind::SyntaxError,
                        off,
                        "positive integer literal overflows i64",
                    ));
                }
                self.push(Expr::Int(v))
            }
            TokenKind::Uint(v) => {
                let v = *v;
                self.advance();
                self.push(Expr::Uint(v))
            }
            TokenKind::Double(v) => {
                let v = *v;
                self.advance();
                self.push(Expr::Double(v))
            }
            TokenKind::String(s) => {
                let s = s.as_str();
                self.advance();
                let idx = self.arena.intern_str(s)?;
                self.push(Expr::StringLit(idx))
            }
            TokenKind::Bytes(b) => {
                let b = b.clone();
                self.advance();
                let idx = self.arena.push_bytes(b)?;
                self.push(Expr::BytesLit(idx))
            }
            TokenKind::Ident(name) => {
                let name = name.as_str();
                self.advance();
                if matches!(self.peek_kind(), TokenKind::LParen) {
                    let lparen_off = self.peek_offset();
                    self.advance();
                    let args = self.parse_arg_list()?;
                    if name == "has" {
                        let id = self.expand_has(&args, off)?;
                        self.set_offset(id, lparen_off);
                        return Ok(id);
                    }
                    let func = self.arena.intern_str(name)?;
                    let (args_start, args_len) = self.arena.push_args(&args)?;
                    self.push_at(
                        Expr::Call {
                            target: NO_EXPR,
                            func,
                            args_start,
                            args_len,
                        },
                        lparen_off,
                    )
                } else if let Some(skip) = self.message_type_tail() {
                    // `Object{…}` / `Object.spec{…}` / `JSONPatch{…}` message
                    // construction (Kubernetes `MutatingAdmissionPolicy`
                    // `ApplyConfiguration` / `JSONPatch` mutations).
                    // Only those two message types exist in that environment.
                    let dotted = skip > 1;
                    if name != "Object" && (name != "JSONPatch" || dotted) {
                        return Err(self.err_unknown_message_type(name, skip, off));
                    }
                    self.pos += skip;
                    self.parse_message_literal()
                } else {
                    let idx = self.arena.intern_str(name)?;
                    self.push_at(Expr::Ident(idx), off)
                }
            }
            TokenKind::LParen => {
                self.advance();
                let inner = self.parse_conditional()?;
                if !matches!(self.peek_kind(), TokenKind::RParen) {
                    return Err(err_at(
                        CelErrorKind::SyntaxError,
                        self.peek_offset(),
                        "expected ')' after parenthesized expression",
                    ));
                }
                self.advance();
                Ok(inner)
            }
            TokenKind::LBracket => {
                self.advance();
                let id = self.parse_list_literal()?;
                self.set_offset(id, off);
                Ok(id)
            }
            TokenKind::LBrace => {
                self.advance();
                let id = self.parse_map_literal()?;
                self.set_offset(id, off);
                Ok(id)
            }
            _ => Err(err_at(
                CelErrorKind::SyntaxError,
                off,
                "expected expression",
            )),
        }
    }

    fn parse_arg_list(&mut self) -> Result<Vec<ExprId>, CelError> {
        let mut args = Vec::new();
        if matches!(self.peek_kind(), TokenKind::RParen) {
            self.advance();
            return Ok(args);
        }
        loop {
            args.push(self.parse_conditional()?);
            match self.peek_kind() {
                TokenKind::Comma => {
                    self.advance();
                    if matches!(self.peek_kind(), TokenKind::RParen) {
                        self.advance();
                        break;
                    }
                }
                TokenKind::RParen => {
                    self.advance();
                    break;
                }
                _ => {
                    return Err(err_at(
                        CelErrorKind::SyntaxError,
                        self.peek_offset(),
                        "expected ',' or ')' in argument list",
                    ));
                }
            }
        }
        Ok(args)
    }

    fn parse_list_literal(&mut self) -> Result<ExprId, CelError> {
        let mut elems = Vec::new();
        if matches!(self.peek_kind(), TokenKind::RBracket) {
            self.advance();
            return self.push(Expr::List { start: 0, len: 0 });
        }
        loop {
            elems.push(self.parse_conditional()?);
            match self.peek_kind() {
                TokenKind::Comma => {
                    self.advance();
                    if matches!(self.peek_kind(), TokenKind::RBracket) {
                        self.advance();
                        break;
                    }
                }
                TokenKind::RBracket => {
                    self.advance();
                    break;
                }
                _ => {
                    return Err(err_at(
                        CelErrorKind::SyntaxError,
                        self.peek_offset(),
                        "expected ',' or ']' in list literal",
                    ));
                }
            }
        }
        let (start, len) = self.arena.push_args(&elems)?;
        self.push(Expr::List { start, len })
    }

    fn parse_map_literal(&mut self) -> Result<ExprId, CelError> {
        let mut entries = Vec::new();
        if matches!(self.peek_kind(), TokenKind::RBrace) {
            self.advance();
            return self.push(Expr::Map { start: 0, len: 0 });
        }
        loop {
            let key = self.parse_conditional()?;
            if !matches!(self.peek_kind(), TokenKind::Colon) {
                return Err(err_at(
                    CelErrorKind::SyntaxError,
                    self.peek_offset(),
                    "expected ':' between map key and value",
                ));
            }
            self.advance();
            let value = self.parse_conditional()?;
            entries.push(MapEntryExpr { key, value });
            match self.peek_kind() {
                TokenKind::Comma => {
                    self.advance();
                    if matches!(self.peek_kind(), TokenKind::RBrace) {
                        self.advance();
                        break;
                    }
                }
                TokenKind::RBrace => {
                    self.advance();
                    break;
                }
                _ => {
                    return Err(err_at(
                        CelErrorKind::SyntaxError,
                        self.peek_offset(),
                        "expected ',' or '}' in map literal",
                    ));
                }
            }
        }
        let (start, len) = self.arena.push_map_entries(&entries)?;
        self.push(Expr::Map { start, len })
    }

    /// Number of tokens after a leading identifier that complete a message
    /// type name followed by `{` (`(.Ident)* {`), or `None` when the
    /// identifier does not start a message construction.
    fn message_type_tail(&self) -> Option<usize> {
        let mut i = self.pos;
        loop {
            match self.tokens.get(i).map(|t| &t.kind) {
                Some(TokenKind::LBrace) => return Some(i + 1 - self.pos),
                Some(TokenKind::Dot) => {
                    if !matches!(
                        self.tokens.get(i + 1).map(|t| &t.kind),
                        Some(TokenKind::Ident(_))
                    ) {
                        return None;
                    }
                    i += 2;
                }
                _ => return None,
            }
        }
    }

    /// Cold diagnostic for `Name{…}` / `Name.a.b{…}` with an unsupported message type
    /// (`skip` tokens after the leading identifier, as returned by [`Self::message_type_tail`]).
    #[cold]
    #[inline(never)]
    fn err_unknown_message_type(&self, name: &str, skip: usize, off: usize) -> CelError {
        let mut full = name.to_owned();
        for tok in self
            .tokens
            .iter()
            .skip(self.pos)
            .take(skip.saturating_sub(1))
        {
            match &tok.kind {
                TokenKind::Dot => full.push('.'),
                TokenKind::Ident(seg) => full.push_str(seg),
                _ => {}
            }
        }
        err_at1(
            CelErrorKind::SyntaxError,
            off,
            "unknown message type (expected Object, Object.<field>... or JSONPatch)",
            &full,
        )
    }

    /// Parses the field initializers of a message construction (after its
    /// `{`), desugared to a map literal with string keys: the message type
    /// name only documents intent (`Object.spec{replicas: 3}` evaluates to
    /// `{"replicas": 3}`), exactly the shape a JSON / apply-configuration
    /// consumer sees.
    fn parse_message_literal(&mut self) -> Result<ExprId, CelError> {
        let mut entries = Vec::new();
        loop {
            if matches!(self.peek_kind(), TokenKind::RBrace) {
                self.advance();
                break;
            }
            let off = self.peek_offset();
            let TokenKind::Ident(field) = self.peek_kind() else {
                return Err(err_at(
                    CelErrorKind::SyntaxError,
                    off,
                    "expected field name in message construction",
                ));
            };
            self.advance();
            let key_idx = self.arena.intern_str(field)?;
            let key = self.push(Expr::StringLit(key_idx))?;
            if !matches!(self.peek_kind(), TokenKind::Colon) {
                return Err(err_at(
                    CelErrorKind::SyntaxError,
                    self.peek_offset(),
                    "expected ':' after message field name",
                ));
            }
            self.advance();
            let value = self.parse_conditional()?;
            entries.push(MapEntryExpr { key, value });
            match self.peek_kind() {
                TokenKind::Comma => {
                    self.advance();
                }
                TokenKind::RBrace => {
                    self.advance();
                    break;
                }
                _ => {
                    return Err(err_at(
                        CelErrorKind::SyntaxError,
                        self.peek_offset(),
                        "expected ',' or '}' in message construction",
                    ));
                }
            }
        }
        let (start, len) = self.arena.push_map_entries(&entries)?;
        self.push(Expr::Map { start, len })
    }

    fn expand_has(&mut self, args: &[ExprId], off: usize) -> Result<ExprId, CelError> {
        let [arg] = args else {
            return Err(err_at(
                CelErrorKind::SyntaxError,
                off,
                "has() macro expects exactly 1 argument",
            ));
        };
        let Some(Expr::Select {
            operand,
            field,
            flags,
        }) = self.arena.node(*arg)
        else {
            return Err(err_at(
                CelErrorKind::SyntaxError,
                off,
                "has() argument must be a field selection (e.g. has(self.field))",
            ));
        };
        if (flags & SELECT_OPTIONAL) != 0 {
            return Err(err_at(
                CelErrorKind::SyntaxError,
                off,
                "has() cannot wrap an optional selection",
            ));
        }
        self.push(Expr::Select {
            operand,
            field,
            flags: SELECT_TEST_ONLY,
        })
    }

    /// `cel.bind(<name>, <init>, <expr>)` (cel-go `ext.Bindings`): `<expr>`
    /// with `<name>` lazily bound to `<init>` (evaluated at most once on first
    /// reference).
    fn expand_bind(&mut self, args: &[ExprId], off: usize) -> Result<ExprId, CelError> {
        let &[var_expr, init, body] = args else {
            return Err(err_at(
                CelErrorKind::SyntaxError,
                off,
                "cel.bind() macro expects exactly 3 arguments",
            ));
        };
        let Some(Expr::Ident(var)) = self.arena.node(var_expr) else {
            return Err(err_at(
                CelErrorKind::SyntaxError,
                off,
                "cel.bind() variable name must be a simple identifier",
            ));
        };
        self.push(Expr::Bind { var, init, body })
    }

    /// `list.sortBy(x, keyExpr)` (cel-go `ext.Lists` version >= 2):
    /// expanded to `cel.bind(@__sortBy_input__, list,
    /// @__sortBy_input__.@sortByAssociatedKeys(@__sortBy_input__.map(x, keyExpr)))`.
    fn expand_sort_by(
        &mut self,
        iter_range: ExprId,
        args: &[ExprId],
        off: usize,
    ) -> Result<ExprId, CelError> {
        let &[var_expr, key_expr] = args else {
            return Err(err_at1(
                CelErrorKind::SyntaxError,
                off,
                "invalid macro arity for",
                "sortBy",
            ));
        };
        if matches!(
            self.arena.node(iter_range),
            Some(
                Expr::Null
                    | Expr::Bool(_)
                    | Expr::Int(_)
                    | Expr::Uint(_)
                    | Expr::Double(_)
                    | Expr::StringLit(_)
                    | Expr::BytesLit(_)
                    | Expr::Map { .. }
            )
        ) {
            return Err(err_at(
                CelErrorKind::SyntaxError,
                off,
                "sortBy can only be applied to a list, identifier, comprehension, call or select expression",
            ));
        }
        let Some(Expr::Ident(iter_var)) = self.arena.node(var_expr) else {
            return Err(err_at1(
                CelErrorKind::SyntaxError,
                off,
                "first argument to comprehension macro must be an identifier",
                "sortBy",
            ));
        };
        let bind_var = self.arena.intern_str("@__sortBy_input__")?;
        let target_ref = self.push(Expr::Ident(bind_var))?;
        let map_range_ref = self.push(Expr::Ident(bind_var))?;
        let keys_map = self.push(Expr::Comprehension {
            iter_range: map_range_ref,
            iter_var,
            kind: CompKind::Map,
            filter: NO_EXPR,
            body: key_expr,
        })?;
        let func = self.arena.intern_str("@sortByAssociatedKeys")?;
        let (args_start, args_len) = self.arena.push_args(&[keys_map])?;
        let body = self.push(Expr::Call {
            target: target_ref,
            func,
            args_start,
            args_len,
        })?;
        self.push(Expr::Bind {
            var: bind_var,
            init: iter_range,
            body,
        })
    }

    /// Two-variable comprehension macros (`ext.TwoVarComprehensions`):
    /// `all(k, v, pred)`, `exists(k, v, pred)`, `exists_one(k, v, pred)` /
    /// `existsOne(k, v, pred)`, `transformList(k, v, [filter,] transform)`,
    /// `transformMap(k, v, [filter,] transform)`,
    /// `transformMapEntry(k, v, [filter,] transform)`.
    fn expand_two_var_macro(
        &mut self,
        iter_range: ExprId,
        name: &str,
        kind: CompKind2,
        args: &[ExprId],
        off: usize,
    ) -> Result<ExprId, CelError> {
        let Some(&var1_expr) = args.first() else {
            return Err(err_at1(
                CelErrorKind::SyntaxError,
                off,
                "invalid macro arity for",
                name,
            ));
        };
        let Some(&var2_expr) = args.get(1) else {
            return Err(err_at1(
                CelErrorKind::SyntaxError,
                off,
                "invalid macro arity for",
                name,
            ));
        };
        let Some(Expr::Ident(iter_var1)) = self.arena.node(var1_expr) else {
            return Err(err_at1(
                CelErrorKind::SyntaxError,
                off,
                "first argument to comprehension macro must be an identifier",
                name,
            ));
        };
        let Some(Expr::Ident(iter_var2)) = self.arena.node(var2_expr) else {
            return Err(err_at1(
                CelErrorKind::SyntaxError,
                off,
                "second argument to comprehension macro must be an identifier",
                name,
            ));
        };
        if iter_var1 == iter_var2 {
            return Err(err_at1(
                CelErrorKind::SyntaxError,
                off,
                "duplicate variable name",
                self.arena.str_at(iter_var2),
            ));
        }
        for idx in [iter_var1, iter_var2] {
            if matches!(self.arena.str_at(idx), "@result" | "__result__") {
                return Err(err_at(
                    CelErrorKind::SyntaxError,
                    off,
                    "iteration variable overwrites accumulator variable",
                ));
            }
        }
        let (filter, body) = match args {
            [_, _, b] => (NO_EXPR, *b),
            [_, _, f, b] => (*f, *b),
            _ => {
                return Err(err_at1(
                    CelErrorKind::SyntaxError,
                    off,
                    "invalid macro arity for",
                    name,
                ));
            }
        };
        let comp_idx = self.arena.push_two_var_comp(TwoVarComp {
            iter_range,
            iter_var1,
            iter_var2,
            kind,
            filter,
            body,
        })?;
        self.push(Expr::Comprehension2(comp_idx))
    }

    fn two_var_macro_kind(
        name: &str,
        arity: usize,
        off: usize,
    ) -> Result<Option<CompKind2>, CelError> {
        let kind = match (name, arity) {
            ("all", 3) => CompKind2::All,
            ("exists", 3) => CompKind2::Exists,
            ("exists_one" | "existsOne", 3) => CompKind2::ExistsOne,
            ("transformList", 3) => CompKind2::TransformList,
            ("transformList", 4) => CompKind2::TransformListFilter,
            ("transformMap", 3) => CompKind2::TransformMap,
            ("transformMap", 4) => CompKind2::TransformMapFilter,
            ("transformMapEntry", 3) => CompKind2::TransformMapEntry,
            ("transformMapEntry", 4) => CompKind2::TransformMapEntryFilter,
            ("transformList" | "transformMap" | "transformMapEntry", _) => {
                return Err(err_at1(
                    CelErrorKind::SyntaxError,
                    off,
                    "invalid macro arity for",
                    name,
                ));
            }
            _ => return Ok(None),
        };
        Ok(Some(kind))
    }

    fn try_expand_macro(
        &mut self,
        iter_range: ExprId,
        name: &str,
        args: &[ExprId],
        off: usize,
    ) -> Result<Option<ExprId>, CelError> {
        if name == "sortBy" {
            return self.expand_sort_by(iter_range, args, off).map(Some);
        }
        if let Some(kind2) = Self::two_var_macro_kind(name, args.len(), off)? {
            return self
                .expand_two_var_macro(iter_range, name, kind2, args, off)
                .map(Some);
        }

        let kind = match name {
            "all" => CompKind::All,
            "exists" => CompKind::Exists,
            "exists_one" | "existsOne" => CompKind::ExistsOne,
            "filter" => CompKind::Filter,
            "map" => {
                if args.len() == 3 {
                    CompKind::MapFilter
                } else {
                    CompKind::Map
                }
            }
            _ => return Ok(None),
        };

        let expected = if kind == CompKind::MapFilter { 3 } else { 2 };
        if args.len() != expected {
            return Err(err_at1(
                CelErrorKind::SyntaxError,
                off,
                "invalid macro arity for",
                name,
            ));
        }
        let Some(&var_expr) = args.first() else {
            return Ok(None);
        };
        let Some(Expr::Ident(iter_var)) = self.arena.node(var_expr) else {
            return Err(err_at1(
                CelErrorKind::SyntaxError,
                off,
                "first argument to comprehension macro must be an identifier",
                name,
            ));
        };

        let (filter, body) = if kind == CompKind::MapFilter {
            let f = args.get(1).copied().unwrap_or(NO_EXPR);
            let b = args.get(2).copied().unwrap_or(NO_EXPR);
            (f, b)
        } else {
            let b = args.get(1).copied().unwrap_or(NO_EXPR);
            (NO_EXPR, b)
        };

        let id = self.push(Expr::Comprehension {
            iter_range,
            iter_var,
            kind,
            filter,
            body,
        })?;
        Ok(Some(id))
    }
}
