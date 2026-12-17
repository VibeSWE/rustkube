//! Parser for Kubernetes `jsonpath` templates, paths, and filter expressions.

use crate::ast::{
    CompareOp, FilterExpr, LiteralValue, Operand, Part, PathExpr, PathRoot, SliceSpec, Step,
};
use crate::error::{QueryError, QueryErrorKind, err_cold};

/// Parses a full template expression (literal text and `{...}` actions).
pub(crate) fn parse_template(src: &str) -> Result<Vec<Part>, QueryError> {
    let bytes = src.as_bytes();
    let mut frames = vec![OpenFrame::Root { parts: Vec::new() }];
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some(brace_rel) = find_byte(bytes, pos, b'{') else {
            if let Some(text) = src.get(pos..) {
                if !text.is_empty() {
                    append_literal(&mut frames, text);
                }
            }
            break;
        };
        if brace_rel > pos {
            if let Some(text) = src.get(pos..brace_rel) {
                if !text.is_empty() {
                    append_literal(&mut frames, text);
                }
            }
        }
        let action_start = brace_rel + 1;
        let Some(action_end) = find_action_end(src, bytes, action_start) else {
            return Err(err_cold(
                QueryErrorKind::UnterminatedAction,
                brace_rel,
                "unterminated `{` action",
            ));
        };
        let content = src.get(action_start..action_end).unwrap_or("");
        parse_action_content(&mut frames, content, action_start, brace_rel)?;
        pos = action_end.saturating_add(1);
    }
    if frames.len() > 1 {
        let offset = frames
            .iter()
            .rev()
            .find_map(|frame| match frame {
                OpenFrame::Range { open_offset, .. } => Some(*open_offset),
                OpenFrame::Root { .. } => None,
            })
            .unwrap_or(0);
        return Err(err_cold(
            QueryErrorKind::UnterminatedRange,
            offset,
            "range block is missing `{end}`",
        ));
    }
    let Some(OpenFrame::Root { parts }) = frames.pop() else {
        return Err(err_cold(
            QueryErrorKind::State,
            0,
            "template parser lost its root frame",
        ));
    };
    Ok(parts)
}

enum OpenFrame {
    Root {
        parts: Vec<Part>,
    },
    Range {
        source: PathExpr,
        parts: Vec<Part>,
        open_offset: usize,
    },
}

impl OpenFrame {
    fn parts_mut(&mut self) -> &mut Vec<Part> {
        match self {
            Self::Root { parts } | Self::Range { parts, .. } => parts,
        }
    }
}

fn append_literal(frames: &mut [OpenFrame], text: &str) {
    let Some(frame) = frames.last_mut() else {
        return;
    };
    let parts = frame.parts_mut();
    if let Some(Part::Literal(existing)) = parts.last_mut() {
        existing.push_str(text);
    } else {
        parts.push(Part::Literal(text.to_owned()));
    }
}

fn append_part(frame: Option<&mut OpenFrame>, part: Part) -> Result<(), QueryError> {
    let Some(frame) = frame else {
        return Err(err_cold(
            QueryErrorKind::State,
            0,
            "template parser lost its active frame",
        ));
    };
    let parts = frame.parts_mut();
    match part {
        Part::Literal(text) => {
            if let Some(Part::Literal(existing)) = parts.last_mut() {
                existing.push_str(&text);
            } else {
                parts.push(Part::Literal(text));
            }
        }
        other => parts.push(other),
    }
    Ok(())
}

fn find_byte(bytes: &[u8], from: usize, needle: u8) -> Option<usize> {
    let mut index = from;
    while let Some(&byte) = bytes.get(index) {
        if byte == needle {
            return Some(index);
        }
        index = index.saturating_add(1);
    }
    None
}

fn find_action_end(src: &str, bytes: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    let mut quote: Option<u8> = None;
    while let Some(&byte) = bytes.get(pos) {
        let Some(active_quote) = quote else {
            match byte {
                b'"' | b'\'' => {
                    quote = Some(byte);
                    pos = pos.saturating_add(1);
                }
                b'}' => return Some(pos),
                _ => pos = pos.saturating_add(1),
            }
            continue;
        };
        if byte == b'\\' {
            let escaped_len = src
                .get(pos.saturating_add(1)..)
                .and_then(|rest| rest.chars().next())
                .map_or(0, char::len_utf8);
            pos = pos.saturating_add(1).saturating_add(escaped_len);
        } else if byte == active_quote {
            quote = None;
            pos = pos.saturating_add(1);
        } else {
            pos = pos.saturating_add(1);
        }
    }
    None
}

fn is_range_action(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix("range")?;
    if rest.is_empty() || rest.chars().next().is_some_and(char::is_whitespace) {
        Some(rest)
    } else {
        None
    }
}

fn parse_action_content(
    frames: &mut Vec<OpenFrame>,
    content: &str,
    action_start: usize,
    brace_offset: usize,
) -> Result<(), QueryError> {
    let trimmed = content.trim();
    let leading = content.len().saturating_sub(content.trim_start().len());
    let base = action_start.saturating_add(leading);
    if trimmed.is_empty() {
        return Err(err_cold(
            QueryErrorKind::UnexpectedToken,
            base,
            "empty template action",
        ));
    }
    if trimmed == "end" {
        if frames.len() <= 1 {
            return Err(err_cold(
                QueryErrorKind::UnexpectedEnd,
                base,
                "`{end}` without a matching `{range}`",
            ));
        }
        let Some(OpenFrame::Range { source, parts, .. }) = frames.pop() else {
            return Err(err_cold(
                QueryErrorKind::State,
                base,
                "unbalanced template frame",
            ));
        };
        let Some(parent) = frames.last_mut() else {
            return Err(err_cold(
                QueryErrorKind::State,
                base,
                "template parser lost its parent frame",
            ));
        };
        parent.parts_mut().push(Part::Range {
            source,
            body: parts,
        });
        return Ok(());
    }
    if let Some(rest) = is_range_action(trimmed) {
        let source_text = match rest.find(":=") {
            Some(index) => rest.get(index.saturating_add(2)..).unwrap_or("").trim(),
            None => rest.trim(),
        };
        if source_text.is_empty() {
            return Err(err_cold(
                QueryErrorKind::UnexpectedEof,
                base,
                "`range` requires a path expression",
            ));
        }
        let source = parse_path_expression(source_text, base)?;
        frames.push(OpenFrame::Range {
            source,
            parts: Vec::new(),
            open_offset: brace_offset,
        });
        return Ok(());
    }
    let part = if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        Part::Literal(parse_quoted_string_only(trimmed, base)?)
    } else {
        Part::Expr(parse_path_expression(trimmed, base)?)
    };
    append_part(frames.last_mut(), part)
}

/// Parses a standalone path expression, accepting optional surrounding whitespace.
pub(crate) fn parse_path_expression(src: &str, base: usize) -> Result<PathExpr, QueryError> {
    let mut parser = Parser::new(src, base);
    parser.skip_ws();
    let path = parser.parse_path()?;
    parser.skip_ws();
    if parser.pos < parser.bytes.len() {
        return Err(parser.err(
            QueryErrorKind::UnexpectedToken,
            "unexpected trailing characters in path",
        ));
    }
    Ok(path)
}

/// Parses a path expression that may optionally be wrapped in a single `{...}` pair.
pub(crate) fn parse_path_expression_maybe_braced(src: &str) -> Result<PathExpr, QueryError> {
    let trimmed = src.trim();
    if let Some(inner) = trimmed
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
    {
        parse_path_expression(inner.trim(), 0)
    } else {
        parse_path_expression(trimmed, 0)
    }
}

/// Parses exactly one quoted string literal with optional trailing whitespace.
pub(crate) fn parse_quoted_string_only(src: &str, base: usize) -> Result<String, QueryError> {
    let mut parser = Parser::new(src, base);
    parser.skip_ws();
    let text = parser.parse_quoted_string()?;
    parser.skip_ws();
    if parser.pos < parser.bytes.len() {
        return Err(parser.err(
            QueryErrorKind::UnexpectedToken,
            "unexpected trailing characters after string literal",
        ));
    }
    Ok(text)
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    base: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str, base: usize) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            base,
        }
    }

    fn err(&self, kind: QueryErrorKind, detail: impl Into<String>) -> QueryError {
        err_cold(kind, self.base.saturating_add(self.pos), detail)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos.saturating_add(offset)).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(byte) = self.peek() {
            if matches!(byte, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
    }

    fn consume_byte(&mut self, expected: u8) -> bool {
        if self.peek() == Some(expected) {
            self.pos = self.pos.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn consume_str(&mut self, pat: &str) -> bool {
        let Some(rest) = self.src.get(self.pos..) else {
            return false;
        };
        if rest.starts_with(pat) {
            self.pos = self.pos.saturating_add(pat.len());
            true
        } else {
            false
        }
    }

    fn expect_byte(&mut self, expected: u8, kind: QueryErrorKind) -> Result<(), QueryError> {
        if self.consume_byte(expected) {
            return Ok(());
        }
        if self.peek().is_none() {
            Err(self.err(QueryErrorKind::UnexpectedEof, "unexpected end of input"))
        } else {
            Err(self.err(kind, format!("expected `{}`", char::from(expected))))
        }
    }

    fn parse_path(&mut self) -> Result<PathExpr, QueryError> {
        let root = match self.peek() {
            Some(b'$') => {
                self.pos = self.pos.saturating_add(1);
                PathRoot::Root
            }
            Some(b'@') => {
                self.pos = self.pos.saturating_add(1);
                PathRoot::Current
            }
            Some(b'.' | b'[') => PathRoot::Current,
            _ => {
                return Err(self.err(
                    QueryErrorKind::UnexpectedToken,
                    "path must start with `.`, `$`, `@`, or `[`",
                ));
            }
        };
        let mut steps = Vec::new();
        loop {
            match self.peek() {
                Some(b'.') => self.parse_dot_step(&mut steps)?,
                Some(b'[') => {
                    let step = self.parse_bracket_step()?;
                    steps.push(step);
                }
                _ => break,
            }
        }
        Ok(PathExpr { root, steps })
    }

    fn parse_dot_step(&mut self, steps: &mut Vec<Step>) -> Result<(), QueryError> {
        self.pos = self.pos.saturating_add(1);
        match self.peek() {
            Some(b'.') => {
                self.pos = self.pos.saturating_add(1);
                if self.consume_byte(b'*') {
                    steps.push(Step::RecursiveWildcard);
                } else {
                    let name = self.parse_field_name()?;
                    steps.push(Step::RecursiveField(name));
                }
                Ok(())
            }
            Some(b'*') => {
                self.pos = self.pos.saturating_add(1);
                steps.push(Step::Wildcard);
                Ok(())
            }
            Some(b'[') => Ok(()),
            Some(byte) if !is_field_delimiter(byte) => {
                let name = self.parse_field_name()?;
                steps.push(Step::Field(name));
                Ok(())
            }
            None if steps.is_empty() => Ok(()),
            _ => Err(self.err(
                QueryErrorKind::UnexpectedToken,
                "expected field name or wildcard after `.`",
            )),
        }
    }

    fn parse_field_name(&mut self) -> Result<String, QueryError> {
        let mut out = String::new();
        while let Some(byte) = self.peek() {
            if byte == b'\\' {
                self.pos = self.pos.saturating_add(1);
                let Some(ch) = self.peek_char() else {
                    return Err(self.err(QueryErrorKind::InvalidEscape, "trailing backslash"));
                };
                out.push(ch);
                self.pos = self.pos.saturating_add(ch.len_utf8());
            } else if is_field_delimiter(byte) {
                break;
            } else {
                let Some(ch) = self.advance_char() else {
                    break;
                };
                out.push(ch);
            }
        }
        if out.is_empty() {
            Err(self.err(QueryErrorKind::UnexpectedToken, "empty field name"))
        } else {
            Ok(out)
        }
    }

    fn parse_bracket_step(&mut self) -> Result<Step, QueryError> {
        self.pos = self.pos.saturating_add(1);
        self.skip_ws();
        match self.peek() {
            Some(b'*') => {
                self.pos = self.pos.saturating_add(1);
                self.skip_ws();
                self.expect_byte(b']', QueryErrorKind::UnexpectedToken)?;
                Ok(Step::Wildcard)
            }
            Some(b'?') => {
                self.pos = self.pos.saturating_add(1);
                self.parse_filter_bracket()
            }
            Some(b'\'' | b'"') => {
                let key = self.parse_quoted_string()?;
                self.skip_ws();
                self.expect_byte(b']', QueryErrorKind::UnexpectedToken)?;
                Ok(Step::Field(key))
            }
            Some(_) => {
                let start = self.pos;
                while let Some(byte) = self.peek() {
                    if byte == b']' {
                        break;
                    }
                    if byte == b'[' {
                        return Err(self.err(
                            QueryErrorKind::UnexpectedToken,
                            "nested `[` inside index or slice",
                        ));
                    }
                    if self.advance_char().is_none() {
                        break;
                    }
                }
                let raw = self.src.get(start..self.pos).unwrap_or("").trim();
                let offset = self.base.saturating_add(start);
                self.expect_byte(b']', QueryErrorKind::UnexpectedToken)?;
                parse_index_or_slice(raw, offset)
            }
            None => Err(self.err(QueryErrorKind::UnexpectedEof, "unterminated `[` bracket")),
        }
    }

    fn parse_filter_bracket(&mut self) -> Result<Step, QueryError> {
        self.skip_ws();
        let parenthesized = self.consume_byte(b'(');
        if parenthesized {
            self.skip_ws();
        }
        let expr = self.parse_filter_or()?;
        self.skip_ws();
        if parenthesized {
            self.expect_byte(b')', QueryErrorKind::InvalidFilter)?;
            self.skip_ws();
        }
        self.expect_byte(b']', QueryErrorKind::InvalidFilter)?;
        Ok(Step::Filter(Box::new(expr)))
    }

    fn parse_filter_or(&mut self) -> Result<FilterExpr, QueryError> {
        let mut left = self.parse_filter_and()?;
        loop {
            self.skip_ws();
            if !self.consume_str("||") {
                break;
            }
            let right = self.parse_filter_and()?;
            left = FilterExpr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_filter_and(&mut self) -> Result<FilterExpr, QueryError> {
        let mut left = self.parse_filter_unary()?;
        loop {
            self.skip_ws();
            if !self.consume_str("&&") {
                break;
            }
            let right = self.parse_filter_unary()?;
            left = FilterExpr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_filter_unary(&mut self) -> Result<FilterExpr, QueryError> {
        self.skip_ws();
        if self.peek() == Some(b'!') && self.peek_at(1) != Some(b'=') {
            self.pos = self.pos.saturating_add(1);
            let inner = self.parse_filter_unary()?;
            return Ok(FilterExpr::Not(Box::new(inner)));
        }
        if self.consume_byte(b'(') {
            let inner = self.parse_filter_or()?;
            self.skip_ws();
            self.expect_byte(b')', QueryErrorKind::InvalidFilter)?;
            return Ok(inner);
        }
        self.parse_filter_comparison()
    }

    fn parse_filter_comparison(&mut self) -> Result<FilterExpr, QueryError> {
        let left = self.parse_operand()?;
        self.skip_ws();
        let Some(op) = self.try_parse_compare_op()? else {
            return Ok(FilterExpr::Truthy(left));
        };
        let right = self.parse_operand()?;
        Ok(FilterExpr::Compare { left, op, right })
    }

    fn try_parse_compare_op(&mut self) -> Result<Option<CompareOp>, QueryError> {
        if self.consume_str("==") {
            return Ok(Some(CompareOp::Eq));
        }
        if self.consume_str("!=") {
            return Ok(Some(CompareOp::Ne));
        }
        if self.consume_str("<=") {
            return Ok(Some(CompareOp::Le));
        }
        if self.consume_str(">=") {
            return Ok(Some(CompareOp::Ge));
        }
        match self.peek() {
            Some(b'<') => {
                self.pos = self.pos.saturating_add(1);
                Ok(Some(CompareOp::Lt))
            }
            Some(b'>') => {
                self.pos = self.pos.saturating_add(1);
                Ok(Some(CompareOp::Gt))
            }
            Some(b'=') => Err(self.err(
                QueryErrorKind::InvalidFilter,
                "use `==` for equality comparison",
            )),
            _ => Ok(None),
        }
    }

    fn parse_operand(&mut self) -> Result<Operand, QueryError> {
        self.skip_ws();
        match self.peek() {
            Some(b'@' | b'.' | b'$' | b'[') => {
                let path = self.parse_path()?;
                Ok(Operand::Path(path))
            }
            Some(b'\'' | b'"') => {
                let text = self.parse_quoted_string()?;
                Ok(Operand::Literal(LiteralValue::Str(text)))
            }
            Some(b'-' | b'0'..=b'9') => self.parse_number_literal(),
            Some(_) => {
                if self.consume_keyword("true") {
                    Ok(Operand::Literal(LiteralValue::Bool(true)))
                } else if self.consume_keyword("false") {
                    Ok(Operand::Literal(LiteralValue::Bool(false)))
                } else if self.consume_keyword("null") {
                    Ok(Operand::Literal(LiteralValue::Null))
                } else {
                    Err(self.err(QueryErrorKind::InvalidFilter, "expected filter operand"))
                }
            }
            None => Err(self.err(QueryErrorKind::UnexpectedEof, "expected filter operand")),
        }
    }

    fn consume_keyword(&mut self, keyword: &str) -> bool {
        let Some(rest) = self.src.get(self.pos..) else {
            return false;
        };
        if !rest.starts_with(keyword) {
            return false;
        }
        let next = rest.as_bytes().get(keyword.len()).copied();
        if next.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return false;
        }
        self.pos = self.pos.saturating_add(keyword.len());
        true
    }

    fn parse_number_literal(&mut self) -> Result<Operand, QueryError> {
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if is_filter_delimiter(byte) {
                break;
            }
            self.pos = self.pos.saturating_add(1);
        }
        let raw = self.src.get(start..self.pos).unwrap_or("");
        if raw.is_empty() {
            return Err(self.err(QueryErrorKind::InvalidFilter, "empty number literal"));
        }
        let is_float = raw.contains('.') || raw.contains('e') || raw.contains('E');
        if is_float {
            let value = raw.parse::<f64>().map_err(|_parse_error| {
                err_cold(
                    QueryErrorKind::InvalidFilter,
                    self.base.saturating_add(start),
                    format!("invalid float literal `{raw}`"),
                )
            })?;
            Ok(Operand::Literal(LiteralValue::Float(value)))
        } else {
            let value = raw.parse::<i64>().map_err(|_parse_error| {
                err_cold(
                    QueryErrorKind::InvalidFilter,
                    self.base.saturating_add(start),
                    format!("invalid integer literal `{raw}`"),
                )
            })?;
            Ok(Operand::Literal(LiteralValue::Int(value)))
        }
    }

    fn parse_quoted_string(&mut self) -> Result<String, QueryError> {
        let Some(quote) = self.peek() else {
            return Err(self.err(QueryErrorKind::UnexpectedEof, "expected string literal"));
        };
        if quote != b'"' && quote != b'\'' {
            return Err(self.err(QueryErrorKind::UnexpectedToken, "expected quoted string"));
        }
        let quote_offset = self.base.saturating_add(self.pos);
        self.pos = self.pos.saturating_add(1);
        let mut out = String::new();
        let mut chunk_start = self.pos;
        loop {
            let Some(byte) = self.peek() else {
                return Err(err_cold(
                    QueryErrorKind::UnterminatedString,
                    quote_offset,
                    "unterminated string literal",
                ));
            };
            if byte == quote {
                if self.pos > chunk_start {
                    if let Some(chunk) = self.src.get(chunk_start..self.pos) {
                        out.push_str(chunk);
                    }
                }
                self.pos = self.pos.saturating_add(1);
                return Ok(out);
            }
            if byte == b'\\' {
                if self.pos > chunk_start {
                    if let Some(chunk) = self.src.get(chunk_start..self.pos) {
                        out.push_str(chunk);
                    }
                }
                self.pos = self.pos.saturating_add(1);
                self.parse_escape_into(&mut out)?;
                chunk_start = self.pos;
            } else {
                self.pos = self.pos.saturating_add(1);
            }
        }
    }

    fn parse_escape_into(&mut self, out: &mut String) -> Result<(), QueryError> {
        let Some(ch) = self.peek_char() else {
            return Err(self.err(QueryErrorKind::InvalidEscape, "trailing backslash"));
        };
        let simple = match ch {
            'a' => Some('\u{0007}'),
            'b' => Some('\u{0008}'),
            'f' => Some('\u{000c}'),
            'n' => Some('\n'),
            'r' => Some('\r'),
            't' => Some('\t'),
            'v' => Some('\u{000b}'),
            '\\' => Some('\\'),
            '"' => Some('"'),
            '\'' => Some('\''),
            '/' => Some('/'),
            _ => None,
        };
        if let Some(decoded) = simple {
            out.push(decoded);
            self.pos = self.pos.saturating_add(ch.len_utf8());
            return Ok(());
        }
        let digit_count = match ch {
            'x' => 2,
            'u' => 4,
            'U' => 8,
            _ => {
                return Err(self.err(
                    QueryErrorKind::InvalidEscape,
                    format!("unknown string escape `\\{ch}`"),
                ));
            }
        };
        self.pos = self.pos.saturating_add(ch.len_utf8());
        let raw_start = self.pos;
        for _ in 0..digit_count {
            let Some(digit) = self.advance_char() else {
                return Err(self.err(
                    QueryErrorKind::InvalidEscape,
                    "incomplete unicode escape sequence",
                ));
            };
            if !digit.is_ascii_hexdigit() {
                return Err(self.err(
                    QueryErrorKind::InvalidEscape,
                    "non-hex digit in unicode escape sequence",
                ));
            }
        }
        let raw = self.src.get(raw_start..self.pos).unwrap_or("");
        let code = u32::from_str_radix(raw, 16).map_err(|_parse_error| {
            err_cold(
                QueryErrorKind::InvalidEscape,
                self.base.saturating_add(raw_start),
                "invalid unicode escape value",
            )
        })?;
        let Some(decoded) = char::from_u32(code) else {
            return Err(self.err(
                QueryErrorKind::InvalidEscape,
                "unicode escape is not a valid scalar value",
            ));
        };
        out.push(decoded);
        Ok(())
    }

    fn peek_char(&self) -> Option<char> {
        self.src.get(self.pos..)?.chars().next()
    }

    fn advance_char(&mut self) -> Option<char> {
        let ch = self.peek_char()?;
        self.pos = self.pos.saturating_add(ch.len_utf8());
        Some(ch)
    }
}

fn is_field_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b'.' | b'['
            | b']'
            | b'('
            | b')'
            | b','
            | b'\''
            | b'"'
            | b'='
            | b'!'
            | b'<'
            | b'>'
            | b'&'
            | b'|'
            | b'*'
            | b'?'
            | b':'
            | b' '
            | b'\t'
            | b'\n'
            | b'\r'
    )
}

fn is_filter_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b' ' | b'\t'
            | b'\n'
            | b'\r'
            | b')'
            | b']'
            | b'('
            | b','
            | b'&'
            | b'|'
            | b'='
            | b'!'
            | b'<'
            | b'>'
    )
}

fn parse_i64(raw: &str, offset: usize, kind: QueryErrorKind) -> Result<i64, QueryError> {
    let trimmed = raw.trim();
    trimmed.parse::<i64>().map_err(|_parse_error| {
        err_cold(kind, offset, format!("invalid integer index `{trimmed}`"))
    })
}

fn parse_opt_i64(
    raw: &str,
    offset: usize,
    kind: QueryErrorKind,
) -> Result<Option<i64>, QueryError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        parse_i64(trimmed, offset, kind).map(Some)
    }
}

fn parse_index_or_slice(raw: &str, offset: usize) -> Result<Step, QueryError> {
    if raw.is_empty() {
        return Err(err_cold(
            QueryErrorKind::InvalidIndex,
            offset,
            "empty array index",
        ));
    }
    if !raw.contains(':') {
        let index = parse_i64(raw, offset, QueryErrorKind::InvalidIndex)?;
        return Ok(Step::Index(index));
    }
    let mut parts = raw.split(':');
    let start_raw = parts.next().unwrap_or("");
    let end_raw = parts.next().unwrap_or("");
    let step_raw = parts.next();
    if parts.next().is_some() {
        return Err(err_cold(
            QueryErrorKind::InvalidSlice,
            offset,
            "slice has too many `:` separators",
        ));
    }
    let start = parse_opt_i64(start_raw, offset, QueryErrorKind::InvalidSlice)?;
    let end = parse_opt_i64(end_raw, offset, QueryErrorKind::InvalidSlice)?;
    let step = match step_raw {
        Some(value) if !value.trim().is_empty() => {
            Some(parse_i64(value, offset, QueryErrorKind::InvalidSlice)?)
        }
        _ => None,
    };
    if let Some(stride) = step {
        if stride <= 0 {
            return Err(err_cold(
                QueryErrorKind::InvalidSlice,
                offset,
                "slice step must be positive",
            ));
        }
    }
    Ok(Step::Slice(SliceSpec { start, end, step }))
}
