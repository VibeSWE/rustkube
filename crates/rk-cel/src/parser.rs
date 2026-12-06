//! Recursive-descent / precedence-climbing CEL parser with depth bounds and macro expansion.

use crate::ast::{
    BinaryOp, CompKind, Expr, ExprArena, ExprId, MapEntryExpr, NO_EXPR, SELECT_OPTIONAL,
    SELECT_TEST_ONLY, UnaryOp,
};
use crate::error::{CelError, CelErrorKind, err_at, err_at1, err_depth_limit};
use crate::lexer::{Token, TokenKind, tokenize};

/// Parses a CEL source expression into an [`ExprArena`], enforcing byte length, depth, and node limits.
pub(crate) fn parse_expr(
    src: &str,
    max_bytes: usize,
    max_depth: usize,
    max_nodes: usize,
) -> Result<ExprArena, CelError> {
    let tokens = tokenize(src, max_bytes)?;
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        arena: ExprArena::new(),
        node_depths: Vec::with_capacity(16),
        depth: 0,
        max_depth,
        max_nodes,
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
    Ok(parser.arena)
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    arena: ExprArena,
    node_depths: Vec<usize>,
    depth: usize,
    max_depth: usize,
    max_nodes: usize,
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
        };
        let node_depth = child_max.saturating_add(1);
        if node_depth > self.max_depth {
            return Err(err_depth_limit(self.max_depth));
        }
        let id = self.arena.push_node(expr, self.max_nodes)?;
        self.node_depths.push(node_depth);
        Ok(id)
    }

    // Precedence 1: `cond ? then_br : else_br` (right-associative)
    fn parse_conditional(&mut self) -> Result<ExprId, CelError> {
        self.enter_depth()?;
        let res = (|| {
            let cond = self.parse_or()?;
            if matches!(self.peek_kind(), TokenKind::Question) {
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
                self.push(Expr::Ternary {
                    cond,
                    then_br,
                    else_br,
                })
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
            self.advance();
            let rhs = self.parse_and()?;
            lhs = self.push(Expr::Binary {
                op: BinaryOp::Or,
                lhs,
                rhs,
            })?;
        }
        Ok(lhs)
    }

    // Precedence 3: `&&`
    fn parse_and(&mut self) -> Result<ExprId, CelError> {
        let mut lhs = self.parse_relation()?;
        while matches!(self.peek_kind(), TokenKind::And) {
            self.advance();
            let rhs = self.parse_relation()?;
            lhs = self.push(Expr::Binary {
                op: BinaryOp::And,
                lhs,
                rhs,
            })?;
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
            self.advance();
            let rhs = self.parse_addition()?;
            lhs = self.push(Expr::Binary { op, lhs, rhs })?;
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
            self.advance();
            let rhs = self.parse_multiplication()?;
            lhs = self.push(Expr::Binary { op, lhs, rhs })?;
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
            self.advance();
            let rhs = self.parse_unary()?;
            lhs = self.push(Expr::Binary { op, lhs, rhs })?;
        }
        Ok(lhs)
    }

    // Precedence 7: `!`, `-`
    fn parse_unary(&mut self) -> Result<ExprId, CelError> {
        match self.peek_kind() {
            TokenKind::Bang => {
                self.advance();
                self.enter_depth()?;
                let operand = self.parse_unary();
                self.exit_depth();
                let operand = operand?;
                self.push(Expr::Unary {
                    op: UnaryOp::Not,
                    operand,
                })
            }
            TokenKind::Minus => {
                let minus_off = self.peek_offset();
                self.advance();
                // Special case: `-9223372036854775808` -> `i64::MIN` literal directly.
                if let TokenKind::Int(i64::MIN) = self.peek_kind() {
                    self.advance();
                    return self.push(Expr::Int(i64::MIN));
                }
                self.enter_depth()?;
                let operand = self.parse_unary();
                self.exit_depth();
                let operand = operand?;
                let _ = minus_off;
                self.push(Expr::Unary {
                    op: UnaryOp::Neg,
                    operand,
                })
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
                    self.advance();
                    expr = self.parse_dot_suffix(expr, false)?;
                }
                TokenKind::DotQuestion => {
                    self.advance();
                    expr = self.parse_dot_suffix(expr, true)?;
                }
                TokenKind::LBracket => {
                    self.advance();
                    expr = self.parse_index_suffix(expr, false)?;
                }
                TokenKind::BracketQuestion => {
                    self.advance();
                    expr = self.parse_index_suffix(expr, true)?;
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_dot_suffix(&mut self, target: ExprId, optional: bool) -> Result<ExprId, CelError> {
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
            self.advance();
            let args = self.parse_arg_list()?;
            if let Some(comp) = self.try_expand_macro(target, field_name, &args, field_off)? {
                return Ok(comp);
            }
            let func = self.arena.intern_str(field_name)?;
            let (args_start, args_len) = self.arena.push_args(&args)?;
            self.push(Expr::Call {
                target,
                func,
                args_start,
                args_len,
            })
        } else {
            let field = self.arena.intern_str(field_name)?;
            let flags = if optional { SELECT_OPTIONAL } else { 0 };
            self.push(Expr::Select {
                operand: target,
                field,
                flags,
            })
        }
    }

    fn parse_index_suffix(&mut self, operand: ExprId, optional: bool) -> Result<ExprId, CelError> {
        let index = self.parse_conditional()?;
        if !matches!(self.peek_kind(), TokenKind::RBracket) {
            return Err(err_at(
                CelErrorKind::SyntaxError,
                self.peek_offset(),
                "expected ']' after index expression",
            ));
        }
        self.advance();
        self.push(Expr::Index {
            operand,
            index,
            optional,
        })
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
                    self.advance();
                    let args = self.parse_arg_list()?;
                    if name == "has" {
                        return self.expand_has(&args, off);
                    }
                    let func = self.arena.intern_str(name)?;
                    let (args_start, args_len) = self.arena.push_args(&args)?;
                    self.push(Expr::Call {
                        target: NO_EXPR,
                        func,
                        args_start,
                        args_len,
                    })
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
                    self.push(Expr::Ident(idx))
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
                self.parse_list_literal()
            }
            TokenKind::LBrace => {
                self.advance();
                self.parse_map_literal()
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

    fn try_expand_macro(
        &mut self,
        iter_range: ExprId,
        name: &str,
        args: &[ExprId],
        off: usize,
    ) -> Result<Option<ExprId>, CelError> {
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
