//! Template source scanner and action tokenizer for the Go `text/template` grammar.

use crate::error::{TemplateError, TemplateErrorKind, err_cold};

/// One flat item in a template source (text or a single `{{...}}` action).
#[derive(Clone, Debug)]
pub(crate) enum Item {
    /// Literal text between actions.
    Text(String),
    /// Action tokens with their source offset.
    Action {
        /// Tokenized action body.
        tokens: Vec<Token>,
        /// Byte offset of the opening `{{` in the template source.
        offset: usize,
    },
}

/// One lexical token inside an action.
#[derive(Clone, Debug)]
pub(crate) struct Token {
    /// Token category and payload.
    pub(crate) kind: TokKind,
    /// Byte offset in the original template source.
    pub(crate) offset: usize,
    /// Whether whitespace separated this token from the previous token.
    pub(crate) space_before: bool,
}

/// Lexical token categories inside `{{ ... }}`.
#[derive(Clone, Debug)]
pub(crate) enum TokKind {
    /// Identifier (function name or keyword).
    Ident(String),
    /// Field access token `.name`.
    Field(String),
    /// Standalone dot (`.`).
    Dot,
    /// Variable token `$name` (empty name for root `$`).
    Var(String),
    /// String literal.
    Str(String),
    /// Integer literal.
    Int(i64),
    /// Floating-point literal.
    Float(f64),
    /// Pipe separator `|`.
    Pipe,
    /// Left parenthesis `(`.
    LParen,
    /// Right parenthesis `)`.
    RParen,
    /// Comma `,`.
    Comma,
    /// Declaration operator `:=`.
    Declare,
    /// Assignment operator `=`.
    Assign,
}

struct ActionScan {
    trim_left: bool,
    trim_right: bool,
    tokens: Option<Vec<Token>>,
    next_pos: usize,
}

fn is_go_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

fn is_go_ws_char(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\r' | '\n')
}

fn skip_ws_pos(src: &str, mut pos: usize) -> usize {
    let bytes = src.as_bytes();
    while let Some(&byte) = bytes.get(pos) {
        if !is_go_space(byte) {
            break;
        }
        pos += 1;
    }
    pos
}

/// Scans a template source into literal text items and tokenized actions.
pub(crate) fn lex_template(src: &str) -> Result<Vec<Item>, TemplateError> {
    let mut items = Vec::new();
    let mut pos = 0usize;
    let mut trim_next = false;
    while let Some(rest) = src.get(pos..) {
        if rest.is_empty() {
            break;
        }
        let Some(rel) = rest.find("{{") else {
            let text = if trim_next {
                rest.trim_start_matches(is_go_ws_char)
            } else {
                rest
            };
            if !text.is_empty() {
                items.push(Item::Text(text.to_owned()));
            }
            break;
        };
        let action_start = pos + rel;
        let scan = scan_action(src, action_start)?;
        let mut text = src.get(pos..action_start).unwrap_or("");
        if trim_next {
            text = text.trim_start_matches(is_go_ws_char);
        }
        if scan.trim_left {
            text = text.trim_end_matches(is_go_ws_char);
        }
        if !text.is_empty() {
            items.push(Item::Text(text.to_owned()));
        }
        trim_next = scan.trim_right;
        pos = scan.next_pos;
        if let Some(tokens) = scan.tokens {
            items.push(Item::Action {
                tokens,
                offset: action_start,
            });
        }
    }
    Ok(items)
}

fn scan_action(src: &str, start: usize) -> Result<ActionScan, TemplateError> {
    let bytes = src.as_bytes();
    let mut pos = start + 2;
    let mut trim_left = false;
    if bytes.get(pos) == Some(&b'-') && bytes.get(pos + 1).copied().is_some_and(is_go_space) {
        trim_left = true;
        pos += 1;
    }
    let after_ws = skip_ws_pos(src, pos);
    if src.get(after_ws..).is_some_and(|s| s.starts_with("/*")) {
        return scan_comment(src, start, after_ws, trim_left);
    }
    scan_expression_action(src, start, pos, trim_left)
}

fn scan_comment(
    src: &str,
    start: usize,
    comment_start: usize,
    trim_left: bool,
) -> Result<ActionScan, TemplateError> {
    let body_start = comment_start + 2;
    let Some(close_rel) = src.get(body_start..).and_then(|s| s.find("*/")) else {
        return Err(err_cold(
            TemplateErrorKind::UnterminatedAction,
            start,
            "comment action is missing `*/`",
        ));
    };
    let after_comment = body_start + close_rel + 2;
    let bytes = src.as_bytes();
    let mut pos = skip_ws_pos(src, after_comment);
    let mut trim_right = false;
    if bytes.get(pos) == Some(&b'-')
        && bytes.get(pos + 1) == Some(&b'}')
        && bytes.get(pos + 2) == Some(&b'}')
        && pos > after_comment
    {
        trim_right = true;
        pos += 1;
    }
    if src.get(pos..).is_some_and(|s| s.starts_with("}}")) {
        return Ok(ActionScan {
            trim_left,
            trim_right,
            tokens: None,
            next_pos: pos + 2,
        });
    }
    Err(err_cold(
        TemplateErrorKind::UnterminatedAction,
        start,
        "comment action must end with `*/}}`",
    ))
}

fn scan_expression_action(
    src: &str,
    start: usize,
    content_start: usize,
    trim_left: bool,
) -> Result<ActionScan, TemplateError> {
    let bytes = src.as_bytes();
    let mut pos = content_start;
    let mut trim_right = false;
    let content_end;
    loop {
        let Some(&byte) = bytes.get(pos) else {
            return Err(err_cold(
                TemplateErrorKind::UnterminatedAction,
                start,
                "missing closing `}}`",
            ));
        };
        match byte {
            b'"' | b'\'' => {
                pos = skip_quoted(src, pos, byte, start)?;
            }
            b'`' => {
                pos = skip_raw_quoted(src, pos, start)?;
            }
            b'-' if bytes.get(pos + 1) == Some(&b'}')
                && bytes.get(pos + 2) == Some(&b'}')
                && pos > content_start
                && bytes.get(pos - 1).copied().is_some_and(is_go_space) =>
            {
                trim_right = true;
                content_end = pos;
                pos += 3;
                break;
            }
            b'}' if bytes.get(pos + 1) == Some(&b'}') => {
                content_end = pos;
                pos += 2;
                break;
            }
            _ => pos += 1,
        }
    }
    let content = src.get(content_start..content_end).unwrap_or("");
    let tokens = tokenize(content, content_start)?;
    Ok(ActionScan {
        trim_left,
        trim_right,
        tokens: Some(tokens),
        next_pos: pos,
    })
}

fn skip_quoted(src: &str, start: usize, quote: u8, action: usize) -> Result<usize, TemplateError> {
    let bytes = src.as_bytes();
    let mut pos = start + 1;
    loop {
        let Some(&byte) = bytes.get(pos) else {
            return Err(err_cold(
                TemplateErrorKind::UnterminatedString,
                action,
                "unterminated quoted literal",
            ));
        };
        if byte == b'\\' {
            pos += 2;
            continue;
        }
        pos += 1;
        if byte == quote {
            return Ok(pos);
        }
    }
}

fn skip_raw_quoted(src: &str, start: usize, action: usize) -> Result<usize, TemplateError> {
    let bytes = src.as_bytes();
    let mut pos = start + 1;
    loop {
        let Some(&byte) = bytes.get(pos) else {
            return Err(err_cold(
                TemplateErrorKind::UnterminatedString,
                action,
                "unterminated raw string literal",
            ));
        };
        pos += 1;
        if byte == b'`' {
            return Ok(pos);
        }
    }
}

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    base: usize,
}

fn tokenize(content: &str, base: usize) -> Result<Vec<Token>, TemplateError> {
    let mut lexer = Lexer {
        src: content,
        bytes: content.as_bytes(),
        pos: 0,
        base,
    };
    let mut tokens = Vec::new();
    let mut pending_space = true;
    while let Some(&byte) = lexer.bytes.get(lexer.pos) {
        if is_go_space(byte) {
            lexer.pos += 1;
            pending_space = true;
            continue;
        }
        let offset = lexer.base + lexer.pos;
        let space_before = !tokens.is_empty() && pending_space;
        let kind = match byte {
            b'|' => {
                lexer.pos += 1;
                TokKind::Pipe
            }
            b'(' => {
                lexer.pos += 1;
                TokKind::LParen
            }
            b')' => {
                lexer.pos += 1;
                TokKind::RParen
            }
            b',' => {
                lexer.pos += 1;
                TokKind::Comma
            }
            b':' => lexer.lex_colon(offset)?,
            b'=' => {
                lexer.pos += 1;
                TokKind::Assign
            }
            b'"' => TokKind::Str(lexer.lex_double_string(offset)?),
            b'`' => TokKind::Str(lexer.lex_raw_string(offset)?),
            b'\'' => TokKind::Int(lexer.lex_char_literal(offset)?),
            b'$' => lexer.lex_variable(),
            b'.' => lexer.lex_dot(offset)?,
            b'-' | b'+' if lexer.next_starts_number() => lexer.lex_number(offset)?,
            b'0'..=b'9' => lexer.lex_number(offset)?,
            _ => {
                let ch = lexer.peek_char().unwrap_or('\u{FFFD}');
                if ch.is_alphabetic() || ch == '_' {
                    lexer.lex_ident()
                } else {
                    return Err(err_cold(
                        TemplateErrorKind::Syntax,
                        offset,
                        format!("unexpected character `{ch}`"),
                    ));
                }
            }
        };
        tokens.push(Token {
            kind,
            offset,
            space_before,
        });
        pending_space = false;
    }
    Ok(tokens)
}

impl<'a> Lexer<'a> {
    fn peek_char(&self) -> Option<char> {
        self.src.get(self.pos..)?.chars().next()
    }

    fn char_at(&self, pos: usize) -> Option<char> {
        self.src.get(pos..)?.chars().next()
    }

    fn lex_colon(&mut self, offset: usize) -> Result<TokKind, TemplateError> {
        if self.bytes.get(self.pos + 1) == Some(&b'=') {
            self.pos += 2;
            Ok(TokKind::Declare)
        } else {
            Err(err_cold(
                TemplateErrorKind::Syntax,
                offset,
                "unexpected `:` (expected `:=`)",
            ))
        }
    }

    fn lex_ident(&mut self) -> TokKind {
        let start = self.pos;
        while let Some(ch) = self.peek_char() {
            if ch.is_alphanumeric() || ch == '_' {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        TokKind::Ident(self.src.get(start..self.pos).unwrap_or("").to_owned())
    }

    fn lex_variable(&mut self) -> TokKind {
        self.pos += 1;
        let start = self.pos;
        while let Some(ch) = self.peek_char() {
            if ch.is_alphanumeric() || ch == '_' {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        TokKind::Var(self.src.get(start..self.pos).unwrap_or("").to_owned())
    }

    fn lex_dot(&mut self, offset: usize) -> Result<TokKind, TemplateError> {
        if self
            .char_at(self.pos + 1)
            .is_some_and(|ch| ch.is_ascii_digit())
        {
            return self.lex_number(offset);
        }
        match self.char_at(self.pos + 1) {
            Some(ch) if ch.is_alphabetic() || ch == '_' => {
                self.pos += 1;
                let start = self.pos;
                while let Some(c) = self.peek_char() {
                    if c.is_alphanumeric() || c == '_' {
                        self.pos += c.len_utf8();
                    } else {
                        break;
                    }
                }
                Ok(TokKind::Field(
                    self.src.get(start..self.pos).unwrap_or("").to_owned(),
                ))
            }
            _ => {
                self.pos += 1;
                Ok(TokKind::Dot)
            }
        }
    }

    fn next_starts_number(&self) -> bool {
        match self.char_at(self.pos + 1) {
            Some(ch) if ch.is_ascii_digit() => true,
            Some('.') => self
                .char_at(self.pos + 2)
                .is_some_and(|ch| ch.is_ascii_digit()),
            _ => false,
        }
    }

    fn lex_number(&mut self, offset: usize) -> Result<TokKind, TemplateError> {
        let start = self.pos;
        let negative = match self.bytes.get(self.pos).copied() {
            Some(b'-') => {
                self.pos += 1;
                true
            }
            Some(b'+') => {
                self.pos += 1;
                false
            }
            _ => false,
        };
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            self.consume_digits();
            self.consume_exponent();
            return self.finish_float(start, offset);
        }
        let body_start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'0') {
            if let Some(prefix) = self.bytes.get(self.pos + 1).copied() {
                let base = match prefix {
                    b'x' | b'X' => Some(16u32),
                    b'o' | b'O' => Some(8u32),
                    b'b' | b'B' => Some(2u32),
                    _ => None,
                };
                if let Some(base) = base {
                    self.pos += 2;
                    let digits_start = self.pos;
                    self.consume_radix_digits(base);
                    if self.pos == digits_start {
                        return Err(err_cold(
                            TemplateErrorKind::Syntax,
                            offset,
                            "numeric literal has no digits",
                        ));
                    }
                    return self.finish_radix(digits_start, self.pos, base, negative, offset);
                }
            }
        }
        self.consume_digits();
        let mut is_float = false;
        if self.bytes.get(self.pos) == Some(&b'.') {
            is_float = true;
            self.pos += 1;
            self.consume_digits();
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            is_float = true;
            self.consume_exponent();
        }
        if self
            .peek_char()
            .is_some_and(|ch| ch.is_alphabetic() || ch == '_')
        {
            return Err(err_cold(
                TemplateErrorKind::Syntax,
                offset,
                "invalid numeric literal",
            ));
        }
        let raw = self.src.get(start..self.pos).unwrap_or("");
        if is_float {
            return parse_float_literal(raw, offset);
        }
        let body = self.src.get(body_start..self.pos).unwrap_or("");
        let unsigned_digits: String = body.chars().filter(|&ch| ch != '_').collect();
        if unsigned_digits.len() > 1 && unsigned_digits.starts_with('0') {
            return self.finish_radix(body_start, self.pos, 8, negative, offset);
        }
        self.finish_radix(body_start, self.pos, 10, negative, offset)
    }

    fn finish_float(&mut self, start: usize, offset: usize) -> Result<TokKind, TemplateError> {
        if self
            .peek_char()
            .is_some_and(|ch| ch.is_alphabetic() || ch == '_')
        {
            return Err(err_cold(
                TemplateErrorKind::Syntax,
                offset,
                "invalid numeric literal",
            ));
        }
        let raw = self.src.get(start..self.pos).unwrap_or("");
        parse_float_literal(raw, offset)
    }

    fn finish_radix(
        &mut self,
        body_start: usize,
        end: usize,
        base: u32,
        negative: bool,
        offset: usize,
    ) -> Result<TokKind, TemplateError> {
        if self
            .peek_char()
            .is_some_and(|ch| ch.is_alphabetic() || ch == '_')
        {
            return Err(err_cold(
                TemplateErrorKind::Syntax,
                offset,
                "invalid numeric literal",
            ));
        }
        let digits: String = self
            .src
            .get(body_start..end)
            .unwrap_or("")
            .chars()
            .filter(|&ch| ch != '_')
            .collect();
        let magnitude = u64::from_str_radix(&digits, base).map_err(|_error| {
            err_cold(TemplateErrorKind::Syntax, offset, "invalid integer literal")
        })?;
        if negative {
            if magnitude == (i64::MAX as u64) + 1 {
                Ok(TokKind::Int(i64::MIN))
            } else {
                let value = i64::try_from(magnitude).map_err(|_error| {
                    err_cold(TemplateErrorKind::Syntax, offset, "integer overflow")
                })?;
                Ok(TokKind::Int(-value))
            }
        } else {
            i64::try_from(magnitude)
                .map(TokKind::Int)
                .map_err(|_error| err_cold(TemplateErrorKind::Syntax, offset, "integer overflow"))
        }
    }

    fn consume_digits(&mut self) {
        while let Some(ch) = self.peek_char() {
            if ch.is_ascii_digit() || ch == '_' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn consume_radix_digits(&mut self, base: u32) {
        while let Some(ch) = self.peek_char() {
            if ch == '_' || (ch.is_ascii_hexdigit() && digit_value(ch).is_some_and(|v| v < base)) {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn consume_exponent(&mut self) {
        if !matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            return;
        }
        self.pos += 1;
        if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
            self.pos += 1;
        }
        self.consume_digits();
    }

    fn lex_double_string(&mut self, offset: usize) -> Result<String, TemplateError> {
        self.pos += 1;
        let mut out = Vec::new();
        let mut utf8_buf = [0u8; 4];
        loop {
            let Some(ch) = self.peek_char() else {
                return Err(err_cold(
                    TemplateErrorKind::UnterminatedString,
                    offset,
                    "unterminated string literal",
                ));
            };
            self.pos += ch.len_utf8();
            match ch {
                '"' => {
                    return String::from_utf8(out).map_err(|_error| {
                        err_cold(
                            TemplateErrorKind::InvalidEscape,
                            offset,
                            "string literal escapes do not form valid UTF-8",
                        )
                    });
                }
                '\n' => {
                    return Err(err_cold(
                        TemplateErrorKind::Syntax,
                        offset,
                        "newline in quoted string",
                    ));
                }
                '\\' => match self.read_escape_piece(offset)? {
                    EscapePiece::Char(escaped) => {
                        out.extend_from_slice(escaped.encode_utf8(&mut utf8_buf).as_bytes());
                    }
                    EscapePiece::Byte(byte) => out.push(byte),
                },
                other => out.extend_from_slice(other.encode_utf8(&mut utf8_buf).as_bytes()),
            }
        }
    }

    fn lex_raw_string(&mut self, offset: usize) -> Result<String, TemplateError> {
        self.pos += 1;
        let start = self.pos;
        loop {
            let Some(ch) = self.peek_char() else {
                return Err(err_cold(
                    TemplateErrorKind::UnterminatedString,
                    offset,
                    "unterminated raw string literal",
                ));
            };
            if ch == '`' {
                let text = self.src.get(start..self.pos).unwrap_or("").to_owned();
                self.pos += 1;
                return Ok(text);
            }
            self.pos += ch.len_utf8();
        }
    }

    fn lex_char_literal(&mut self, offset: usize) -> Result<i64, TemplateError> {
        self.pos += 1;
        let Some(ch) = self.peek_char() else {
            return Err(err_cold(
                TemplateErrorKind::UnterminatedString,
                offset,
                "unterminated character literal",
            ));
        };
        self.pos += ch.len_utf8();
        let value = if ch == '\\' {
            match self.read_escape_piece(offset)? {
                EscapePiece::Char(c) => i64::from(u32::from(c)),
                EscapePiece::Byte(b) => i64::from(b),
            }
        } else if ch == '\'' {
            return Err(err_cold(
                TemplateErrorKind::Syntax,
                offset,
                "empty character literal",
            ));
        } else {
            i64::from(u32::from(ch))
        };
        if self.peek_char() != Some('\'') {
            return Err(err_cold(
                TemplateErrorKind::Syntax,
                offset,
                "unterminated character literal",
            ));
        }
        self.pos += 1;
        Ok(value)
    }

    fn read_escape_piece(&mut self, offset: usize) -> Result<EscapePiece, TemplateError> {
        let Some(esc) = self.peek_char() else {
            return Err(err_cold(
                TemplateErrorKind::UnterminatedString,
                offset,
                "unterminated escape sequence",
            ));
        };
        self.pos += esc.len_utf8();
        match esc {
            'a' => Ok(EscapePiece::Char('\u{0007}')),
            'b' => Ok(EscapePiece::Char('\u{0008}')),
            'f' => Ok(EscapePiece::Char('\u{000C}')),
            'n' => Ok(EscapePiece::Char('\n')),
            'r' => Ok(EscapePiece::Char('\r')),
            't' => Ok(EscapePiece::Char('\t')),
            'v' => Ok(EscapePiece::Char('\u{000B}')),
            '\\' => Ok(EscapePiece::Char('\\')),
            '"' => Ok(EscapePiece::Char('"')),
            '\'' => Ok(EscapePiece::Char('\'')),
            'x' => self.read_hex_byte(offset).map(EscapePiece::Byte),
            'u' => self.read_hex_escape(4, offset).map(EscapePiece::Char),
            'U' => self.read_hex_escape(8, offset).map(EscapePiece::Char),
            '0'..='7' => self.read_octal_byte(esc, offset).map(EscapePiece::Byte),
            _ => Err(err_cold(
                TemplateErrorKind::InvalidEscape,
                offset,
                format!("invalid escape `\\{esc}`"),
            )),
        }
    }

    fn read_hex_byte(&mut self, offset: usize) -> Result<u8, TemplateError> {
        let mut value = 0u32;
        for _ in 0..2 {
            let Some(ch) = self.peek_char() else {
                return Err(err_cold(
                    TemplateErrorKind::InvalidEscape,
                    offset,
                    "incomplete hex escape",
                ));
            };
            let Some(digit) = digit_value(ch) else {
                return Err(err_cold(
                    TemplateErrorKind::InvalidEscape,
                    offset,
                    "invalid hex escape",
                ));
            };
            self.pos += ch.len_utf8();
            value = value * 16 + digit;
        }
        u8::try_from(value).map_err(|_error| {
            err_cold(
                TemplateErrorKind::InvalidEscape,
                offset,
                "invalid hex byte escape",
            )
        })
    }

    fn read_hex_escape(&mut self, digits: usize, offset: usize) -> Result<char, TemplateError> {
        let mut value = 0u32;
        for _ in 0..digits {
            let Some(ch) = self.peek_char() else {
                return Err(err_cold(
                    TemplateErrorKind::InvalidEscape,
                    offset,
                    "incomplete hex escape",
                ));
            };
            let Some(digit) = digit_value(ch) else {
                return Err(err_cold(
                    TemplateErrorKind::InvalidEscape,
                    offset,
                    "invalid hex escape",
                ));
            };
            self.pos += ch.len_utf8();
            value = value
                .checked_mul(16)
                .and_then(|v| v.checked_add(digit))
                .ok_or_else(|| {
                    err_cold(
                        TemplateErrorKind::InvalidEscape,
                        offset,
                        "invalid hex escape",
                    )
                })?;
        }
        char::from_u32(value).ok_or_else(|| {
            err_cold(
                TemplateErrorKind::InvalidEscape,
                offset,
                "escape is not a valid Unicode scalar",
            )
        })
    }

    fn read_octal_byte(&mut self, first: char, offset: usize) -> Result<u8, TemplateError> {
        let mut value = digit_value(first).unwrap_or(0);
        for _ in 0..2 {
            let Some(ch) = self.peek_char() else {
                break;
            };
            let Some(digit) = digit_value(ch) else {
                break;
            };
            if digit > 7 {
                break;
            }
            self.pos += ch.len_utf8();
            value = value * 8 + digit;
        }
        u8::try_from(value).map_err(|_error| {
            err_cold(
                TemplateErrorKind::InvalidEscape,
                offset,
                "octal escape exceeds byte range 0..=255",
            )
        })
    }
}

enum EscapePiece {
    Char(char),
    Byte(u8),
}

fn digit_value(ch: char) -> Option<u32> {
    ch.to_digit(16)
}

fn parse_float_literal(raw: &str, offset: usize) -> Result<TokKind, TemplateError> {
    let cleaned: String = raw.chars().filter(|&ch| ch != '_').collect();
    cleaned
        .parse::<f64>()
        .map(TokKind::Float)
        .map_err(|_error| {
            err_cold(
                TemplateErrorKind::Syntax,
                offset,
                "invalid floating-point literal",
            )
        })
}
